## Context

See proposal.md — Why. Three facts about the current code shape this design.

**`classify_entries` (`allow_cleanup.py`) already has a two-phase shape that separates structural classification from scan-dependent classification.** Repo entries are split into `duplicates`/`subsumed`/`survivors` by `_split_duplicates` and `_first_covering`, both operating purely on `AllowEntry`, `effective_scope()`, and `_subsumes()` — no scan involved. Only afterward does the stale pass run, judging `survivors` (and any structurally-removed entry that wasn't) against `scan_result.pre_dedup_findings`. `_repoint_removed_subsumers` runs last: if a `subsumed`/`duplicate` entry's covering survivor is *itself* later removed as stale, it re-points the removal's reported cover to another surviving repo entry, or falls back to `STALE`, because `cleanup-scope-preservation` forbids naming a gone entry as a cover.

**Org entries already have a defined, directory-free scope.** `allowlist._match_org_entry`'s docstring: "Org entries always apply across the whole scanned repo — there is no directory-of-allow-file scoping." `allowlist._load_org_allow_file(org_config_dir)` returns validated raw dicts (`rule_id`/`match`/`reason`/`path`) for the org file's `[[allow]]` array — the same shape `entry_validity_error`/`entry_covers` already consume for repo entries.

**Subsumption is transitive.** `_subsumes(outer, inner)` requires equal `rule_id`, `outer.match` no narrower than `inner.match` (`""` or equal), and `scope_contains(outer_scope, inner_scope)`. Both conditions compose: if A subsumes B and B subsumes C, then A's match is no narrower than B's which is no narrower than C's (chasing the `""`-or-equal cases shows A's match is `""` or equals C's either way), and scope containment is a plain superset relation, transitive by construction. So whenever an org entry subsumes a repo survivor, it also subsumes every repo entry that survivor already covers — without needing to check them individually.

## Goals / Non-Goals

**Goals:**
- Org entries act as read-only subsumers of repo entries when `--org-config` is given; without the flag, `clean` is byte-for-byte unchanged.
- Every removal's reported cover is something that is actually retained (repo entry or org entry), preserving `cleanup-scope-preservation` across the new category.
- Close the stale-removal hazard from an org-supplied config layer narrowing what `clean`'s own scan can find, without adding general per-layer config provenance.

**Non-Goals:**
- `--consolidate` (separate follow-up, per the archived change).
- General provenance for which config layer supplied any given field — the guards here answer narrow, closed questions (did *this run's* `plugins.enabled`/`exclude_paths`/`structured_pii.false_positive_hints` come only from `--org-config`?) without persisting anything new on `ZeppelinConfig`.
- Hand-enumerating which per-plugin config options are existence-gating. An exhaustive audit of every shipped plugin's `config_schema()` (pii-expert review, phase 3) found 19 `(plugin, option)` pairs beyond `plugins_enabled`/`exclude_paths` that gate a finding's existence with replace-on-merge semantics — `enabled_detectors` on three plugins, `presidio_pii.min_score`/`enabled_entities`/`languages` and its hint-penalty floors, `gitleaks.extra_args`/`binary`/`suppress_placeholder_values`, and a `max_file_size` on five plugins — against 18 verified-safe options. A hard-coded list of 19 fails open the moment a plugin adds a 20th. The guard below is generic specifically to avoid re-deriving this enumeration, and does not need to reason about which per-plugin options are dangerous — only about which layer set them.
- Any change to scan-time allow-list precedence — org still wins over repo when both match a finding, unchanged.
- Reading or writing anything under the org config directory beyond its `.zeppelin-allow` (already read today) and its `.zeppelin.toml` (already read today by `load_config` when `--org-config` is supplied to any command, `clean` now included — decision 6 adds one extra, narrow read of that same file's raw form, not a new file).

## Decisions

### Org entries are a distinct, minimal type — not `AllowEntry`

New frozen `OrgEntry` (`rule_id`, `match`, `path`) in `allow_cleanup.py`. It carries no `source_file` or `index_in_file`: org entries are never written, never resolution-ordered against repo entries, and the report must call them out as org-sourced rather than naming a file path.

*Alternative rejected:* wrap org dicts in `AllowEntry` with a synthetic `source_file` (e.g. `org_config_dir / ".zeppelin-allow"`). It would work for scope math by accident — the synthetic file's "directory" would need to be treated as imposing no constraint, which is only true if it's forced to resolve outside `root` or specially cased — but it plants a fake file identity that invites a future reader to display or resolution-order it as if it were a repo file, exactly the ambiguity `cleanup-repo-scope-only` exists to prevent.

### Org effective scope reuses the path half of `effective_scope`, with no directory term

`effective_scope(entry, root)` intersects the directory holding the entry's allow file with the entry's own `path`. Org entries have no such directory. Extract the path-only computation into a helper parameterised on `dir_parts: tuple[str, ...]`, call it with the real `allow_dir.parts` for repo entries (unchanged behavior) and with `()` for org entries — `()` is exactly the "no constraint" case `effective_scope` already produces for a repo entry at the scan root, so no new scope kind is needed.

### Only top-level repo survivors are checked against org entries

By the transitivity in Context, a repo entry already structurally subsumed by a repo survivor doesn't need an independent org check: it's removed either way, and its existing cover (the survivor) remains accurate and retained. Only `survivors` — entries no other repo entry covers — can be *newly* removed by this change, so the org-subsumption pass runs once, over `survivors`, immediately after the existing duplicate/subsumed pass and before the stale pass is set up. This keeps the new pass small and avoids re-deriving coverage for entries whose removal reason is already correct.

*Alternative rejected:* check every candidate entry against every org entry independently. Correct by transitivity but redundant — it would relabel already-correctly-removed entries without ever changing what gets removed, at the cost of an extra O(entries × org entries) pass.

### `_repoint_removed_subsumers` generalizes to any reason, not just stale

Today it only handles a survivor later removed as stale. A survivor removed as org-subsumed is the same shape of problem through a new door: a `subsumed`/`duplicate` entry's `covered_by` now points at something gone. Generalize its fallback order to: another remaining repo survivor (unchanged) → the first org entry that directly covers the entry, reclassifying it as `ORG_SUBSUMED` → `STALE` only if neither is found.

The org fallback is not a dead branch: by transitivity, whenever the original covering survivor was removed specifically as `ORG_SUBSUMED`, the org entry that subsumed the survivor also subsumes the entry being repointed, so this branch always finds a cover in that case. It only falls through to `STALE` in the original stale-survivor scenario, unchanged from today.

*Alternative rejected:* a second, org-specific repoint pass. Two functions deciding "what does a removed entry's cover become when its cover disappears" is the kind of duplication `cleanup-subsumption`'s own history (two disagreeing `_entry_matches` implementations, fixed in the archived change) warns against.

### Org-subsumption is classified before stale, in the same structural phase

`RemovalReason` gains `ORG_SUBSUMED`, ordered after `SUBSUMED` and before `STALE` — `invalid > duplicate > subsumed > org_subsumed > stale`, extending `cleanup-scope-preservation`'s existing precedence list. Because it is structural, it is decided before the stale pass's `judgeable` list is built, so an org-subsumed survivor is excluded from stale judgement entirely — it needs no scan to justify its removal, and correctness does not depend on trusting one.

### Stale-removal safety: a scoped presence check, not general provenance

First, the mechanism the hazard depends on: `clean --org-config` calls `load_config(root, org_config_dir=org_config)` for its own configuration — exactly as `scan --org-config` already does, and exactly what `clean-command`'s existing "resolve configuration exactly as the `scan` command does" already requires. This is the call that lets an org-supplied `plugins.enabled` actually narrow `config.plugins_enabled` for `clean`'s own scan; without it, org's `.zeppelin.toml` would never affect `clean`'s plugin set at all, and there would be nothing for the guard below to catch. This is separate from, and SHALL NOT be confused with, *not* passing `org_config_dir` to `Scanner(...)` (decision below on scan-time org allow entries) — one is config-layer merging (`load_config`), the other is scan-time allow-list resolution (`Scanner`), and only the first is in play here.

The hazard itself (see proposal.md): if the org config's `.zeppelin.toml` sets `plugins.enabled` and the repo's own does not, the resulting `config.plugins_enabled` — now genuinely narrowed, per the paragraph above — is an artifact of this invocation, and the plugins it drops read as the repo's own steady state to `cleanup-stale-requires-trustworthy-scan` when they are not.

New `config.toml_sets_plugins_enabled(raw: Mapping[str, Any]) -> bool` — `"plugins" in raw and "enabled" in raw["plugins"]`, mirroring `_apply_toml`'s own presence check exactly so the two can never disagree about what "sets" means. `clean` (with `--org-config`) parses `root / ".zeppelin.toml"` and `org_config_dir / ".zeppelin.toml"` a *second* time — this is the one extra, read-only, presence-only parse this design adds; it answers "which layer set this key", a question the merged `config.plugins_enabled` value alone cannot answer, without adding a field to `ZeppelinConfig`. Bundled with the exclude-paths check below into a single `OrgScanScopeRisk(narrowed_plugins: bool, added_excludes: tuple[str, ...], structured_hint_terms: tuple[str, ...])` so both raw files are parsed once, not twice. (`added_excludes` and `structured_hint_terms` carry the patterns/terms themselves, not just a bool, because the report has to name them.)

`narrowed_plugins` is passed into `classify_entries` **as a parameter**, which SHALL apply it — reassigning every `PluginSkip` with `reason == "config"` from `not_enabled_plugins` into the anomalous/blocking bucket — before its own stale pass runs, in the same structural phase as the org-subsumption pass. `classify_entries` is the only place that both assembles `not_enabled_plugins` and runs the stale pass that reads it, so the reassignment has to happen there, not in `cli.py` after the fact: `classify_entries` already returns a finished plan by the time any caller sees it, and `cli.py` writes that plan's removals to disk immediately. Doing the move afterward would be too late — the wrongly-stale-classified entries would already be gone. No new refusal mechanism is needed for this half; it only corrects which bucket "config"-reason skips fall into, so the existing whole-run `StaleRefusal.PLUGIN_ABSENT` mechanism does the refusing.

This does not need to attribute the refusal to specific plugins or rules — `cleanup-stale-requires-trustworthy-scan`'s existing design already rejected per-plugin/per-rule refusal as unimplementable (plugins don't enumerate their rule IDs), and that reasoning is unchanged here.

*Alternatives rejected* (user-confirmed scope decision, see proposal.md):
- General per-layer provenance in `config.py` (e.g. extending `list_field_provenance` to `plugins_enabled`) — the "real prerequisite" the issue names, and correctly so for a general solution, but oversized for what this change needs: a single yes/no read at `clean` time answers the question this change actually has.
- Blanket-refuse stale removal whenever `--org-config` is supplied, regardless of whether it touches `plugins.enabled` — simpler, but disables `clean`'s stale-removal for every team that adopts org config even when irrelevant to them, which is worse than the risk it avoids (mirrors the rejected "`--force-stale`"/"refuse whenever `plugins_skipped` is non-empty" alternatives already on record in the archived change's design.md).

### Stale-removal safety also covers an org-added `exclude_paths` pattern

`exclude_paths` merges additively across layers (`config.py`: `config.exclude_paths = list(config.exclude_paths) + list(raw["exclude_paths"])`, applied identically regardless of `layer`) — unlike `plugins_enabled`'s full-replace semantics, the repository's own `.zeppelin.toml` **cannot** cancel a pattern the org layer adds; both layers' patterns are always in effect together. The archived `allow-file-clean-command` change accepted "excluded paths look empty" as a low risk specifically because `clean` resolved configuration identically to a plain `zeppelin scan`. With `--org-config` now loaded through the same layered `load_config` (previous decision), that is no longer true whenever the org config contributes any `exclude_paths` pattern: a repo entry scoped under a newly-excluded tree covers no finding in `clean`'s scan for a reason that has nothing to do with the finding no longer existing, and gets removed as stale — then a plain `zeppelin scan` (no `--org-config`) scans that tree normally, re-detects the finding, and finds nothing left to suppress it.

Unlike the `plugins_enabled` check, this one needs no "does the repo independently set it too" branch: because the merge is additive, the org's contribution is never neutralized by anything the repo config does. `OrgScanScopeRisk.added_excludes` is simply "does the org `.zeppelin.toml` set a non-empty `exclude_paths`" — read from the same raw parse as `narrowed_plugins`.

When `added_excludes` is true, `classify_entries` SHALL append a new `StaleRefusal.ORG_EXCLUDES_NARROWED` to its refusals, refusing stale removal for the whole run, independent of `scan_result` content — this is a config-shape check, not a scan-outcome check, so it applies before and regardless of what the scan found. The report SHALL name the org-contributed exclude patterns responsible.

This is deliberately whole-run, not per-path: attributing a specific stale entry to a specific excluded path would need per-entry evaluation against `exclude_paths` patterns cleanup does not otherwise perform, for a refinement of a safety check — the same shape of alternative `cleanup-stale-requires-trustworthy-scan`'s design already rejected for per-plugin/per-rule attribution.

*Alternative rejected:* only refuse for allow entries whose scope actually falls under one of the newly-added patterns. Correct in principle, but it duplicates the exclude-matching logic the scanner's own exclusion already implements, for a benefit that only matters on repositories large enough that a whole-run refusal is a real inconvenience — not proven to matter yet, and easy to add later without a spec change if it does.

### Stale-removal safety also covers an org-contributed `structured_pii.false_positive_hints` term — but not presidio's

`_ADDITIVE_LIST_FIELDS` (`config.py`) is a closed, already-enumerated set of five `(plugin, field)` pairs whose terms accumulate across layers with per-term layer attribution already recorded in `config.list_field_provenance` — no new raw parsing needed; the real org-layered `load_config` call already populates it. Checking whether any term in this set has `list_field_provenance[...][term] == "org"` is a bounded check of a set the codebase already tracks, not an open-ended audit.

Of the five, only one actually gates a finding's *existence* the way `exclude_paths` does: `structured_pii.false_positive_hints`, whose matching path (`structured_pii.py`) `continue`s past a cell before any `Finding` is constructed — no `Finding` object, no `technical_terms_exclude`-style counterpart to cancel an org-contributed hint, so an org-only term here is exactly the same shape of hazard as an org-only exclude pattern.

The other four — `presidio_pii.technical_terms`, `presidio_pii.false_positive_hints`, and their two `_exclude` counterparts — do **not** need this guard:
- `presidio_pii.technical_terms`/`false_positive_hints` apply a *confidence penalty*, not a skip — the `Finding` is still constructed at the penalized confidence, and `pre_dedup_findings` is captured before confidence-threshold filtering (`cleanup-stale-entries`), so a penalized finding is still present for `_covers_any` to match regardless of the penalty. This holds at the shipped default penalties (`hint_penalty_single`/`hint_penalty_multiple` = 0.25/0.35): presidio_pii's own confidence floor (below which it drops a `Finding` outright) is 0.05, and the lowest pre-penalty PERSON confidence is 0.52, leaving a margin of 0.17. A large enough org-supplied `hint_penalty_multiple` (the option itself is not additive, and its schema permits up to 1.0) could close that margin — which is exactly why `hint_penalty_single`/`hint_penalty_multiple` are covered by the generic per-plugin-config guard below like any other non-additive option, even though `technical_terms`/`false_positive_hints` themselves (additive, confidence-only at any value) need no guard at all.
- The two `_exclude` counterparts (`technical_terms_exclude`, `false_positive_hints_exclude`) only *remove* terms from the merged hint set, which widens detection, not narrows it — the safe direction, same as `use_default_excludes=false`.

`OrgScanScopeRisk.structured_hint_terms` carries every term in `config.list_field_provenance.get(("structured_pii", "false_positive_hints"), {})` whose value is `== "org"`, read from the already-loaded `ZeppelinConfig` — `org_scan_scope_risk()` therefore takes the loaded config as a parameter alongside `root`/`org_config_dir`, in addition to the raw re-parse the other two checks need. When non-empty, `classify_entries` SHALL append a new `StaleRefusal.ORG_HINTS_NARROWED`, the same whole-run, unconditional shape as `ORG_EXCLUDES_NARROWED` (first-layer-wins provenance stamping means a repo entry that happens to independently list the same term would not be distinguishable from one that doesn't — erring toward refusing is the safe direction, consistent with the whole-run design elsewhere in this section).

### Stale-removal safety also covers every other per-plugin config option, generically

Per-plugin config merges one level deep, per key: a repo layer's key overrides the org layer's same key, but a key the repo never mentions leaves whatever the org layer set standing for this invocation (`_merge_plugin_configs`) — the identical shape as `plugins_enabled`, just one level down and per-plugin instead of per-run. The exhaustive audit (previous decision) found 19 options across 7 plugins with this shape and existence-gating effect, and 18 without — but that split is a property of today's plugin code, not something the guard can rely on staying true.

So the guard does not rely on it: for every plugin the org config's `.zeppelin.toml` sets any option for, if the repository's own `.zeppelin.toml` does not independently set that same option, and the plugin actually ran this scan, treat the plugin as anomalously absent for stale-removal purposes — the same `PLUGIN_ABSENT` bucket a per-run override already lands in. This asks only "which layer set this key", never "does this key gate a finding's existence" — so it needs no re-audit when a plugin adds an option, and it is correct even for the 18 options the audit found safe, at the cost of an occasional unnecessary refusal (accepted, same trade-off as the whole-run `exclude_paths`/hint-term refusals).

Additive fields (`_ADDITIVE_LIST_FIELDS`) are excluded from this check: an additive field's org contribution is safe on its own terms regardless of what the repo sets, which is why `structured_pii.false_positive_hints` needs its own provenance-based check rather than this presence-diff one, and why the other four additive fields need no check at all (confidence-only, per the earlier decision).

Scoped to plugins that ran: an org config narrowing a plugin's options that never ran this scan at all (disabled, errored, unresolvable) is moot — the existing plugin-absence checks already refuse stale removal for that plugin's rules for their own reasons.

*Alternative rejected:* keep the 19-item enumeration, updated whenever a plugin changes. This is exactly the enumeration the audit was commissioned to produce and immediately warned against relying on — it is precise today and wrong the next time someone adds an option, silently reopening the hole this section exists to close.

*Alternative rejected:* refuse whenever the org config sets anything under `[plugins.<name>]` at all, without checking whether the repo also sets that specific key. Simpler, but over-refuses when the repo has already independently re-specified the exact option the org touched — the per-key check costs little more and preserves that case, matching the precision `plugins_enabled`'s own check already has.

### `clean`'s own scan does not pass `org_config_dir` to `Scanner`

`clean --org-config` loads its **configuration** through the org layer (previous decision), but its internal `Scanner(...)` call — the full scan that backs stale detection — is constructed without `org_config_dir`, unlike `scan`/`baseline`. Stale-detection coverage (`_covers_any`, via `entry_covers`) matches a repo entry against `pre_dedup_findings` by rule, path and match; it does not read a finding's `allowed`/`allow_source` annotation, so whether `Scanner` applies org-level allow suppression to those findings has no effect on stale classification either way — the findings a repo entry needs to be checked against are the same set regardless. Given that, the simpler choice is not to thread `org_config_dir` through to `Scanner`, so `clean`'s org-awareness has exactly one path — the structural `cleanup-org-subsumption` pass — rather than two mechanisms (scan-time org-allow annotation and cleanup's own org-subsumption) that happen to agree only because neither one currently depends on the other's output.

*Alternative rejected:* also pass `org_config_dir` to `Scanner`, matching `scan`'s full behavior. Not wrong, but adds a second, redundant org-awareness path to reason about and test for a command whose report never surfaces per-finding `allow_source` in the first place.

### CLI: flip the prohibition, keep the plugin-selection-flag prohibition

`clean-ignores-org-config` (cli-interface) is removed and replaced by a requirement that `clean` accepts `--org-config`, mirroring `scan`/`baseline`. `clean-command`'s existing "SHALL NOT accept plugin-selection flags" sentence is untouched: a direct `--enable-plugin`/`--disable-plugin` on `clean` still narrows the plugin set for this run with no safety net, which is exactly what that rule exists to prevent, and it is orthogonal to the org-config guard above.

### Report wording

A repo entry removed because an org entry covers it is reported under its own heading, distinct from repo-`subsumed`, naming the org entry's `rule_id`/redacted `match`/`path` and stating it came from the org allow list — matching the format used for repo-subsumed removals ("Removed 1 entry subsumed by org-level allow list: ... — covered by org entry"). Exact heading text is an implementation/tasks-level detail, not a spec-level one.

## Risks / Trade-offs

- **Re-reading `root/.zeppelin.toml` and `org_config_dir/.zeppelin.toml` a second time, outside `load_config`** → mildly redundant IO, negligible for a single small file read once per `clean` invocation. Accepted in exchange for not threading a new field through `ZeppelinConfig`.
- **The repoint fallback's `STALE` backstop would silently mask a bug if a future change broke the transitivity proof** (e.g. redefining "no narrower match") by reporting an inaccurate reason instead of failing loudly → mitigated with a dedicated test asserting the org-covering entry is always found (never the `STALE` backstop) when a chain's covering survivor is itself org-subsumed.
- **The guard only protects `clean`** — no other consumer reads `plugins_enabled` under `--org-config` today, so nothing else needs it; a future one would need its own equivalent check. Accepted as out of scope.
- **The `exclude_paths`, `structured_pii.false_positive_hints`, and generic per-plugin-config guards are whole-run, not per-entry** — a repository whose org config narrows one plugin's options, or adds one narrow exclude pattern or hint term, loses stale removal entirely for that `clean --org-config` run, even for entries unrelated to it. Accepted for the same reason the plugin case is whole-run: per-entry attribution needs matching logic cleanup does not otherwise perform, and the cost is an occasionally-skipped optimization, not a correctness risk in either direction.
- **`list_field_provenance`'s first-layer-wins stamping can't tell "org-only" from "org and repo independently agree"** — a term the org contributes and the repo also happens to list separately still reads as `"org"` provenance, so the guard fires even though the repo would have contributed it anyway. Accepted: it only makes the guard occasionally over-cautious (refuses stale removal when it technically didn't need to), never under-cautious.
- **The generic per-plugin-config guard over-refuses on the 18 options the audit found safe** (confidence/severity-only, additive, or widen-only) — any one of them set by the org with the repo silent blocks stale removal for the whole run, exactly as it would for one of the 19 that actually matter. Accepted: distinguishing them needs the same enumeration the guard exists to avoid depending on.

## Migration Plan

Additive. No schema or field changes; `clean` without `--org-config` is byte-for-byte unaffected — covered explicitly by a regression test in tasks.md. No rollback beyond reverting the commit.
