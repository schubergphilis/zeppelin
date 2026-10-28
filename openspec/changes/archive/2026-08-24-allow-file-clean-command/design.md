## Context

See proposal.md — Why. Two facts about the current code shape this design.

**Entry coverage is implemented twice and the copies disagree.** `allowlist._entry_matches` treats an absent or empty `match` as a wildcard; `tui/allowlist_ops._entry_matches_finding` compares `match` for equality. Verified against the running code: an entry `rule_id = "public-ip", path = "terraform/"` suppresses a finding in `terraform/main.tf` through `apply_allow_list`, while `mark_stale_entries` reports it `is_stale=True, affected_count=0`. A third copy inside a command that *deletes* entries would turn a display bug into data loss.

**The file-editing machinery already exists** in `tui/allowlist_ops.py`: `AllowEntry` with `source_file`/`index_in_file`, `load_allow_entries`, `_find_block_bounds` line-level TOML surgery, and `remove_entries_bulk`. It is pure Python with no Textual dependency, but it lives under `tui/`, and a CLI command must not depend on the TUI package.

## Goals / Non-Goals

**Goals:**
- One implementation of entry coverage, shared by the scanner, the TUI, and cleanup.
- Removal decisions that are provably suppression-preserving, unconditionally.
- Cleanup usable from CI: non-interactive, plain stdout, no TLP-based exit code.

**Non-Goals:**
- Reformatting or canonicalising allow files. Cleanup deletes entry blocks; everything else is left byte-for-byte.
- Creating, widening or relocating an entry. Cleanup is removal-only.
- A rule-to-plugin registry. See the stale-safety decision below.
- Any TUI surface for `clean`.

## Decisions

### Move the shared allow-entry machinery out of `tui/`

`AllowEntry`, `load_allow_entries`, `mark_stale_entries`, `redact_match`, the TOML escape helper, and the block-bounds/removal functions move to a new `src/zeppelin/allow_entries.py`. `tui/allowlist_ops.py` keeps only what is genuinely TUI-display-specific — `InlineAllowEntry`, `OrgAllowEntry`, `collect_inline_entries`, `collect_org_entries` — and imports the rest. Call sites in `tui/screens.py` and the existing tests are updated to the new module.

*Alternative rejected:* leave the code where it is and have the CLI import `zeppelin.tui.allowlist_ops`. It works today because the module has no Textual import, but it makes the CLI depend on the TUI package by accident, and the next person to add a Textual import to that module breaks `zeppelin clean`.

*Alternative rejected:* leave a re-export shim behind in `allowlist_ops.py`. Two import paths for one symbol is exactly the drift that produced the coverage bug.

### Coverage lives in `allowlist.py` and everything calls it

`allowlist.py` gains a public coverage function expressing the scan-time semantics (rule, match-or-wildcard, entry path scope, allow-file directory scope). `_entry_matches`/`_match_allow_entry` are refactored onto it so scan-time behavior is defined by the same code, not merely consistent with it. `mark_stale_entries` and cleanup call it.

Coverage must be evaluable for an entry that is *not* being resolved during a scan, so it takes the entry's allow-file directory as an explicit parameter rather than reading it from a resolution context.

*Alternative rejected:* give cleanup its own correct copy and fix the TUI separately. Three implementations of one rule, and nothing stops them diverging again.

### Subsumption is structural, not finding-based

Entry B subsumes A when they share a `rule_id`, B's match constraint is no narrower, and B's effective scope is a superset. Effective scope is derived from the allow file's directory intersected with the entry's `path` — never from the findings a scan happened to produce.

*Alternative rejected:* compute each entry's covered-finding set from the scan and remove any entry whose set is a subset of another's. This deletes entries for the wrong reason: two unrelated entries that happen to cover the same one finding today would look subsumed, and the narrower entry would be removed even though it constrains a different region of the repo. It also makes a static, safe operation depend on scan completeness.

### One removal rule, with resolution order as the tie-break

An entry is removed only when a **retained** entry subsumes it. Mutual subsumption (equal scope and match constraint) is broken by allow-list resolution order — lexicographic allow-file path, then array index — retaining the first.

This single rule gives three properties for free: at least one entry of any mutually-subsuming group always survives, so identical entries can never all be deleted; the retained entry is the one the engine already picks the reported reason from, so deduplication does not change any finding's reason; and the suppression set is preserved by construction, since every removed entry's coverage is a subset of a surviving entry's.

Reporting still distinguishes the cases — mutual subsumption is reported as `duplicate`, strict as `subsumed` — because they mean different things to the user.

Strict subsumption *can* change a reported reason when the removed entry was earlier in resolution order than its subsumer. The finding stays suppressed and the surviving justification is the broader one, which is the accurate description of why it is suppressed. Specified in `cleanup-subsumption`.

### Distinguish anomalous plugin absence from standing configuration

Stale removal is refused when a plugin is absent *anomalously* — it raised, it was not found in the registry, or it was dropped by a per-run override. It proceeds when a plugin is simply not in the project's `plugins_enabled`, naming those plugins in the report.

The distinction matters because the two cases are not the same risk. A transient absence means the entries for that plugin's rules are unverifiable right now, and deleting them destroys suppression the project still relies on. A plugin the project never enables produces no findings in any of its scans, so its entries suppress nothing for this project; the report names them so the user can see the basis for the judgement.

This rule is sound only because `clean` takes no `--org-config`. `plugins_enabled` is *assigned* per configuration layer rather than merged, with no provenance recorded, so under an org config a `PluginSkip(reason="config")` could mean the org narrowed the plugin set for this invocation — not that the repository omits the plugin. Distinguishing those needs layer provenance the config system does not currently carry, which is one of the reasons org support is deferred.

*Alternative rejected:* refuse whenever `plugins_skipped` is non-empty. `scanner.py` records `PluginSkip(reason="config")` for **every** default plugin absent from `plugins_enabled`, so any repository that pins its plugin list — which USERMANUAL.md documents as normal practice — would see "stale removal skipped" on every run forever. That makes this change's headline removal class permanently unreachable, which is worse than the risk it avoids.

*Alternative rejected:* refuse only for entries whose `rule_id` belongs to a plugin that did not run. This is the precise rule and it is not implementable: plugins do not enumerate their rule IDs, and a stale entry by definition has no finding to learn the owning plugin from. Adding a `rule_ids()` member to the plugin protocol would touch every plugin and force version bumps across all of them, for a refinement of a safety check.

*Alternative rejected:* a `--force-stale` override. It hands the user a switch whose only function is "delete suppressions I could not verify", in a tool whose failure mode is undetected sensitive data.

### A failed plugin must be visible in the result

`scanner.py` catches non-fatal plugin exceptions, logs them, and continues; the plugin stays in `plugins_ran` and nothing lands in `plugins_skipped`. From a `ScanResult` alone, a plugin that crashed after its first file is indistinguishable from one that found nothing.

`ScanResult` therefore gains `plugin_errors: list[PluginError]`, recorded in the existing exception handler. Without it the safety rule above has a hole precisely where the danger is greatest: a plugin crashing mid-scan yields near-zero findings, the scan reads as complete, and every entry for that plugin's rules is deleted as stale.

The catch-and-continue contract in `pipeline-scanning`'s `sequential-execution` is deliberate and unchanged — this only makes an already-tolerated failure legible to callers. The field is diagnostic only, like `plugins_skipped`.

*Alternative rejected:* drop "failed" from the safety rule and rely on `plugins_skipped`. That leaves the worst failure mode unguarded to avoid a small model change.

*Out of scope:* surfacing `plugin_errors` in `scan`'s own output. A plugin silently failing during a normal scan is its own defect with its own blast radius; deferred to a follow-up issue.

*Out of scope:* unifying the two allow-entry writers (`tui/dialogs.append_allow_entry` and `cli._baseline_append_entries`). Cleanup writes no entries, so it needs neither. Deferred to a follow-up issue.

### Anchor to the project root, not the path argument

Entry `path` values are scan-root-relative. Scanning a subdirectory produces finding paths relative to that subdirectory, so an entry written against the repository root matches nothing — and in a command that deletes what matches nothing, that is a deletion, not a miss. `scan` has the same frame-of-reference property but only under-suppresses; `clean` would destroy the entry.

`clean` resolves the nearest ancestor holding `.zeppelin.toml`, falling back to the enclosing git top level, then to the path itself, and reports what it resolved.

`.zeppelin.toml` outranks the git top level because `load_config` reads `<root>/.zeppelin.toml` and nothing else. In a monorepo where `services/api` is its own Zeppelin project, resolving to the git root would load the wrong configuration *and* put finding paths in a different frame from that subdirectory's allow entries — deleting all of them.

*Alternative rejected:* reuse `find_project_root`. It returns a directory target unchanged, and `shared-config/project-root-detection` **requires** that, so for `zeppelin clean services/api` it is a no-op — the fix would silently not apply. Changing it instead would alter `scan`'s config resolution, which is out of scope.

*Alternative rejected:* marker walking over the existing marker set. `.zeppelin-allow` is one of those markers, so walking up from a subdirectory that has one resolves to that subdirectory — exactly the case this rule exists to correct. Only `.zeppelin.toml` counts here.

*Alternative rejected:* exit non-zero when the path argument is not the repository root. Anchoring costs the user nothing and refusing would make `zeppelin clean` fail in exactly the working directory people run it from.

### Judge staleness before cross-plugin deduplication

`_deduplicate_cross_plugin` groups by file, line, matched value and CSV column, keeping the highest-confidence finding and discarding the losers — including their `rule_id`, which is not part of the grouping key. The repo's own test fixture is the case: `email` at 0.85 from `regex_pii` and `EMAIL_ADDRESS` at 0.95 from `presidio_pii` at the same location, and only `EMAIL_ADDRESS` survives.

An allow entry naming `email` therefore covers nothing in the deduplicated set while still describing a value that is present in the codebase. Judging staleness against that set deletes the entry, and the value re-appears unsuppressed as soon as `presidio_pii` stops winning — a config change away. Staleness is therefore evaluated against the pre-dedup findings.

*Alternative rejected:* accept the deduplicated set and document the limitation. The whole point of the trustworthy-scan rule is that absent findings and resolved findings are not the same thing; dedup is a third way for a finding to be absent while the data is still there.

Transport is an **opt-in** `pre_dedup_findings` field, populated only when the caller asks for it. The retained list is a second copy of the whole finding set, and the TUI holds a `ScanResult` for an entire session, so an always-populated field would double every consumer's memory to serve one command. Confidence filtering runs after dedup, so the pre-dedup set already contains the below-threshold findings — cleanup uses it alone rather than unioning it with `suppressed`.

### Cache flags on a destructive command

`clean` accepts `--no-cache` and `--refresh-cache` with `scan`'s semantics and mutual exclusion. Staleness is judged from scan results, so a stale or poisoned cache produces false staleness and deletions. Telling the user to prime the cache with a separate `zeppelin scan --refresh-cache` is not equivalent: that run has to resolve the same root and the same config hash to populate the entries `clean` will read, and `clean` deliberately resolves its root differently.

### Reuse line-level TOML surgery; never round-trip the file

Removal deletes the line range of the entry block, exactly as the TUI's bulk delete does. Retained entries keep their comments, key order and spacing.

*Alternative rejected:* parse to a dict and re-serialise. `tomllib` is read-only, so this needs a TOML writer dependency, and it would discard every comment in the file — including the reviewer notes teams put above allow entries.

The reused range-finder is wrong at both ends, and the forward end is the worse of the two. `_find_block_bounds` returns `end` = the next `[[allow]]` header, so an entry's removal range already swallows the blank line and comment run that document the *following* entry: for two entries with a two-line note above the second, `_find_block_bounds(lines, 0)` returns `(0, 7)`. Removing the first entry deletes the second's justification today, in the TUI. Backwards, the range starts at the header, so a note above a removed entry is left to re-attach to whatever follows.

Both are fixed in the shared helper, so the TUI's bulk delete inherits the fixes. `end` is trimmed back over trailing blank and comment lines. `start` is extended over the preceding comment run only when every entry that run documents is also being removed — this repository's own `.zeppelin-allow` opens a group of eight sibling `hardcoded-secret` entries with a note explaining why they are global, and removing the first must not take the note with it.

### Order of the pipeline

Load entries → classify invalid → static classification (duplicate, subsumed) → full scan with pre-dedup retention → stale classification → apply removals (unless `--dry-run`) → report.

The scan runs even under `--dry-run`, because the dry-run report must include stale entries; that is what makes it a useful preview.

Writes happen **before** the report, and the report states what actually happened. The report is the only audit trail of a destructive run, so it must not claim removals that a read-only file prevented.

Entry positions are captured at load time and used for line surgery at write time, with a full scan in between — minutes on a large repository. Before removing an entry its file is re-read and the entry at that position is checked against the classified `rule_id`/`match`/`path`; a mismatch means someone edited the file underneath us and every later position has shifted, so the file is skipped and reported rather than cut at stale offsets.

### Scope cut: no consolidation, no org subsumption

Both are in the original issue (consolidation in the body, org subsumption in the comment) and both are deferred to follow-up issues after five rounds of artifact review kept finding defects in them rather than in the core removal logic.

Consolidation is the only part of the original issue that *widens* suppression, and doing it safely needs an escaped write path, a guard against a repo-wide entry that already covers the group, and a dry-run that shows the entry it would create. Org subsumption is the only non-consolidation path that shrinks the repo's own suppression set, and deciding it needs configuration-layer provenance that does not exist yet.

Cutting both makes one guarantee unconditional that was previously riddled with exceptions: **cleanup only ever removes entries whose coverage a surviving entry already provides, or which cover nothing at all.** `cleanup-scope-preservation` now has no exceptions, which is a much stronger property to test and to trust.

## Risks / Trade-offs

- **A poisoned cache produces false staleness** → entries deleted for findings that do exist. The cache already invalidates on file hash, plugin version and config hash, and `clean` accepts `--refresh-cache` and `--no-cache` as the in-command remedy.
- **Excluded paths look empty** → entries scoped to an excluded directory cover nothing and read as stale. Cleanup resolves configuration exactly as `scan` does, so its view matches the team's normal scan rather than a different one; a path the team never scans is a path whose entries genuinely do nothing.
- **Strict subsumption can change a finding's reported reason** → suppression is unchanged and the surviving reason is the broader, accurate one. Called out in the spec rather than mitigated.
- **Full scan on every run is slow on large repos** → accepted as a known trade-off; the cache absorbs repeat runs.

## Migration Plan

Additive. No configuration, allow-file format, or scan behavior changes, so no migration and nothing to roll back beyond reverting the commit. The TUI staleness correction changes which entries carry the `⚠` badge; entries that stop being marked stale are entries that were never stale.
