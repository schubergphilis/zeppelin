## MODIFIED Requirements

### Requirement: cleanup-repo-scope-only

Cleanup SHALL consider only repo-level `.zeppelin-allow` entries — those found under the resolved root — when deciding what to remove, and SHALL only ever write to repo-level allow files. Org-level allow files SHALL NOT be modified under any circumstance.

When `--org-config`'s directory lies inside the resolved root — including when it *is* the resolved root — the repo-level allow-file walk SHALL exclude the org directory's own `.zeppelin-allow` file, whether or not any entry in it would otherwise be classified as removable. Without this exclusion, the org allow file would be discovered twice — once correctly, as a read-only subsumer, and once incorrectly, as an ordinary repo-level file whose entries an org entry (itself) trivially subsumes — and the second path deletes it, which no amount of read-only treatment on the first path prevents. This exclusion identifies the org file itself, not a subtree: an unrelated `.zeppelin-allow` nested elsewhere inside the org config directory is still an ordinary repo-level file.

Without `--org-config`, org-level entries SHALL NOT be loaded, SHALL NOT act as subsumers of repo-level entries, and a repo-level entry that an org-level entry would cover SHALL be retained.

With `--org-config`, org-level entries MAY act as subsumers of repo-level entries, per `cleanup-org-subsumption`. This is the only way `--org-config` changes cleanup's decisions — the org allow file itself remains read-only either way.

Allow files inside a directory tree the scan excludes wholesale SHALL NOT be classified or written. A tree counts as excluded only when a subtree-terminated pattern covers it — one whose last segment is `**`, such as `.git/**` or `**/node_modules/**`. A pattern like `fixtures/*` excludes a directory's own files but not its subdirectories, so it says nothing about the whole tree and does not take an allow file out of scope.

Findings honour those excludes, so an allow file inside such a tree could never be judged against anything and would read as stale on every run. Writing inside vendored or virtual-environment trees is also not something a repository maintenance command should do.

Removing a repo-level entry because an org-level entry covers it makes that finding's continued suppression conditional on `--org-config` being supplied consistently: a subsequent `zeppelin scan` invoked without `--org-config` has nothing suppressing that finding, since neither the org allow file nor the removed repo copy is consulted. This is a deliberate, accepted trade-off of supplying `--org-config` to `clean` — the only case in which `cleanup-scope-preservation`'s guarantee has an exception, and it exists only because the user asked for it by passing the flag. Without `--org-config`, the guarantee remains unconditional.

#### Scenario: org-covered repo entry is retained without the flag

- GIVEN an org-level `.zeppelin-allow` entry that covers a repo-level entry
- WHEN cleanup runs without `--org-config`
- THEN the repo-level entry is retained

#### Scenario: org allow file is never written

- GIVEN an org config directory containing a `.zeppelin-allow`
- WHEN cleanup runs, with or without `--org-config`
- THEN that file is byte-for-byte unchanged

#### Scenario: a nested org config directory's allow file is excluded from the repo-level walk

- GIVEN an org config directory located inside the resolved root, containing a `.zeppelin-allow` with an entry
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN that file is not discovered as a repo-level allow file
- AND it is byte-for-byte unchanged
- AND the entry it holds is not reported as removed under any reason

#### Scenario: an org config directory that coincides with the resolved root is excluded the same way

- GIVEN `--org-config` points at the same directory as the resolved root, which holds a `.zeppelin-allow` with an entry
- WHEN cleanup runs
- THEN that file is not discovered as a repo-level allow file
- AND it is byte-for-byte unchanged

#### Scenario: org allow file does not influence removals without the flag

- GIVEN an org config directory containing a `.zeppelin-allow`
- WHEN cleanup runs without `--org-config`
- THEN no entry from that file influences any removal decision

#### Scenario: an allow file in an excluded tree is untouched

- GIVEN a `.zeppelin-allow` inside a default-excluded directory such as `node_modules/`
- WHEN cleanup runs
- THEN none of its entries is classified
- AND the file is byte-for-byte unchanged

#### Scenario: a configured subtree exclude is out of scope

- GIVEN `exclude_paths` containing a subtree-terminated pattern covering a directory that holds a `.zeppelin-allow`
- WHEN cleanup runs
- THEN that file is neither classified nor written

#### Scenario: a non-subtree exclude pattern does not take an allow file out of scope

- GIVEN `exclude_paths` containing `fixtures/*`, which does not cover the whole tree
- AND `fixtures/.zeppelin-allow` exists
- WHEN cleanup runs
- THEN that file is still classified

### Requirement: cleanup-stale-requires-trustworthy-scan

Stale detection is only as trustworthy as the scan behind it: a plugin that did not run produces no findings, making every entry for its rules appear stale. Removing those entries would silently re-expose real findings on the next full scan.

The system SHALL distinguish a plugin absent by the project's standing configuration from a plugin absent because something went wrong or was overridden for this run:

- **Anomalous absence** — a plugin that raised an error during the scan, a plugin missing from the registry despite being expected (named in the enabled set with no match, or a module that failed to import — regardless of whether `plugins_enabled` was set or mentioned that name), or a plugin removed from the effective set by a per-run override rather than by the project's configuration. These are transient or broken states, and the entries for their rules are unverifiable. The system SHALL refuse to remove any stale entry, SHALL report that stale removal was skipped, and SHALL name the plugins responsible and why.
- **Standing configuration** — a plugin the project's configuration does not enable. This is the repository's steady state, so findings from that plugin never appear in this project's scans and its entries genuinely suppress nothing. The system SHALL evaluate and remove stale entries, and SHALL report which plugins were not enabled so the user can see the basis on which staleness was judged.

A plugin raising an error SHALL be treated as anomalous even though the scan continued, because the findings it did not reach are indistinguishable from findings that no longer exist.

**An org-narrowed plugin set is an anomalous absence, not standing configuration.** `plugins_enabled` is assigned per configuration layer rather than merged: when `--org-config` is supplied and its `.zeppelin.toml` sets `[plugins] enabled`, that value stands for the whole run unless the repository's own `.zeppelin.toml` independently sets `[plugins] enabled` too. When the repository's configuration does not independently set it, the resulting omission is a property of this invocation, not of the repository's committed configuration, and the system SHALL treat every plugin it drops as an anomalous absence — refusing stale removal and naming those plugins — exactly as it would a per-run override. When the repository's own configuration does independently set `[plugins] enabled` — whether or not `--org-config` was also supplied — the plugins it omits remain standing configuration, because the repository's committed configuration is what determines the omission regardless of the org layer.

**An org-added `exclude_paths` pattern makes the scan's scope untrustworthy too, unconditionally.** `exclude_paths` merges additively across every configuration layer — the repository's own `.zeppelin.toml` cannot cancel a pattern the org layer adds, unlike `plugins_enabled`'s full-replace semantics. When `--org-config` is supplied and its `.zeppelin.toml` sets a non-empty `exclude_paths`, the system SHALL refuse to remove any stale entry for the whole run and SHALL name the org-contributed patterns, regardless of what the repository's own configuration sets: there is no repository-side setting that neutralizes an org-added exclude pattern, so — unlike the plugin case — this refusal does not depend on what the repository's own `.zeppelin.toml` does or does not set.

**An org-contributed `structured_pii.false_positive_hints` term is the same hazard, and it too has no repository-side override.** That option accumulates across layers with no `_exclude` counterpart, and a matching cell is skipped before any finding is constructed for it — the same existence-gating shape as an excluded path. When an org-supplied `.zeppelin.toml` contributes a `false_positive_hints` term to `structured_pii` that the built-in defaults did not already carry, the system SHALL refuse to remove any stale entry for the whole run and SHALL name the plugin and the responsible terms.

This does not extend to `presidio_pii`'s `technical_terms` or `false_positive_hints`, or either plugin's `_exclude` counterpart fields: all four accumulate across layers and only ever adjust confidence or widen detection, never gate a finding's existence, so no org contribution to them can make a finding disappear from the pre-deduplication set staleness is judged from.

**Any other per-plugin configuration option the org config sets, and the repository's own configuration does not, makes the scan's scope untrustworthy for that plugin, without regard to whether the specific option is known to gate a finding's existence.** Per-plugin configuration merges one key at a time: a repository-set key overrides the org-set value for that same key, but a key the repository never mentions leaves the org's value standing for this invocation alone — the same shape of risk as `plugins_enabled`, one level down. The system SHALL treat such a plugin, when it ran this scan, as anomalously absent for stale-removal purposes, refusing to remove any stale entry for the whole run and naming the plugin.

This guard does not depend on classifying which options gate existence and which only affect confidence — a per-option audit is a property of the plugins shipped today, not a stable boundary a future plugin or option is bound to respect. It SHALL NOT apply to a key registered as an additive list field, since an additive field's org contribution stands on its own terms regardless of what the repository sets, and separately from the `structured_pii.false_positive_hints` case above, which needs its own check for exactly that reason.

**An empty scan is never evidence.** A scan that produced nothing is far more often a scan that never happened, and it makes every entry in the repository look stale at once. The system SHALL additionally refuse to remove any stale entry, naming the reason, when:

- **No plugin ran.** No detector was present to detect anything — an empty enabled set, or a registry left empty by a failed plugin import.
- **The scan produced no finding at all** while there is at least one entry to judge.
- **Findings exist but the pre-deduplication set is empty.** That combination means the scan was run without requesting retention, which is a defect in the caller rather than an empty repository.

Each reason SHALL be reported distinctly, so the user learns which one applied rather than an unqualified "skipped".

Refusing stale removal SHALL NOT prevent duplicate, subsumed, org-subsumed, or invalid processing, which are static analyses of the allow files and do not depend on a scan.

#### Scenario: plugin error blocks stale removal

- GIVEN a plugin raises an error during the scan
- AND an allow entry covers no finding in the resulting scan
- WHEN cleanup runs
- THEN no entry is removed as stale
- AND the report states that stale removal was skipped and names the failing plugin

#### Scenario: per-run override absence blocks stale removal

- GIVEN a scan result in which a plugin is absent by per-run override rather than by project configuration
- WHEN cleanup classifies its entries
- THEN no entry is removed as stale
- AND the report names that plugin

#### Scenario: unresolvable plugin blocks stale removal

- GIVEN a plugin is named in the enabled set but is not present in the registry
- WHEN cleanup runs
- THEN no entry is removed as stale

#### Scenario: a failed-import module blocks stale removal even on the default path

- GIVEN a default-enabled plugin's module fails to import and `plugins_enabled` is not set
- AND an allow entry covers no finding in the resulting scan
- WHEN cleanup runs
- THEN no entry is removed as stale
- AND the report names that module

#### Scenario: plugin disabled by project configuration permits stale removal

- GIVEN the project's configuration does not enable a plugin
- AND an allow entry covers no finding
- WHEN cleanup runs
- THEN the entry is removed as stale
- AND the report names the plugins that were not enabled

#### Scenario: org-narrowed plugin set blocks stale removal

- GIVEN an org config directory whose `.zeppelin.toml` sets `plugins.enabled` to a set that omits a plugin
- AND the repository's own `.zeppelin.toml` does not set `plugins.enabled`
- AND an allow entry for that plugin's rule covers no finding in the resulting scan
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN no entry is removed as stale
- AND the report names that plugin

#### Scenario: repo configuration overriding org's plugin set is still standing configuration

- GIVEN an org config directory whose `.zeppelin.toml` sets `plugins.enabled` to a set that omits a plugin
- AND the repository's own `.zeppelin.toml` independently sets `plugins.enabled` to a different set that also omits that plugin
- AND an allow entry for that plugin's rule covers no finding
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the entry is removed as stale
- AND the report names that plugin as not enabled

#### Scenario: an org-added exclude pattern blocks stale removal

- GIVEN an org config directory whose `.zeppelin.toml` sets `exclude_paths = ["vendor/"]`
- AND a repo-level entry scoped under `vendor/` that covers no finding because `vendor/` was excluded from the scan
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN no entry is removed as stale
- AND the report names `vendor/` among the org-contributed exclude patterns responsible

#### Scenario: an org-added exclude pattern blocks stale removal even when the repository sets its own excludes

- GIVEN an org config directory whose `.zeppelin.toml` sets `exclude_paths = ["vendor/"]`
- AND the repository's own `.zeppelin.toml` independently sets a different, unrelated `exclude_paths`
- AND an allow entry covers no finding
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN no entry is removed as stale

Unlike the plugin case, the repository's own `exclude_paths` cannot cancel the org's contribution — both apply together — so this refusal does not have a "repository overrides it" counterpart scenario.

#### Scenario: an org-contributed structured_pii false-positive hint blocks stale removal

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.structured_pii] false_positive_hints = ["acme"]`
- AND a repo-level entry that covers no finding because a matching cell was skipped due to that hint
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN no entry is removed as stale
- AND the report names `structured_pii` and the responsible term

#### Scenario: an org-contributed presidio technical term does not block stale removal

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.presidio_pii] technical_terms = ["acme"]`
- AND a repo-level entry covers a finding whose confidence was penalized by that term but which is still present in the pre-deduplication set
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the entry is not classified as stale on the basis of that term alone

#### Scenario: an org-set plugin option the repository does not independently set blocks stale removal

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.regex_pii] enabled_detectors = ["bsn"]`
- AND the repository's own `.zeppelin.toml` does not set `enabled_detectors` for `regex_pii`
- AND a repo-level entry for a `regex_pii` rule other than `bsn` covers no finding because that rule never ran
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN no entry is removed as stale
- AND the report names `regex_pii`

#### Scenario: the repository's own setting of the same plugin option is standing configuration

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.regex_pii] enabled_detectors = ["bsn"]`
- AND the repository's own `.zeppelin.toml` independently sets `[plugins.regex_pii] enabled_detectors` to a different set
- AND an allow entry covers no finding
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the entry is removed as stale

#### Scenario: an org-set additive plugin option is not treated as narrowing

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.presidio_pii] technical_terms_exclude = ["acme"]`
- AND the repository's own `.zeppelin.toml` does not set that option
- AND an allow entry covers no finding for an unrelated reason
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the entry is removed as stale, unaffected by the additive option

#### Scenario: static removals still run when stale removal is refused

- GIVEN a plugin raises an error during the scan
- AND the allow files contain a duplicate entry, a subsumed entry, and an invalid entry
- WHEN cleanup runs
- THEN the duplicate, subsumed, and invalid entries are removed
- AND no entry is removed as stale

#### Scenario: complete scan permits stale removal

- GIVEN every configured plugin ran successfully
- AND an allow entry covers no finding
- WHEN cleanup runs
- THEN the entry is removed as stale

#### Scenario: no plugin ran blocks stale removal

- GIVEN a scan in which no plugin ran at all
- AND allow entries exist
- WHEN cleanup runs
- THEN no entry is removed as stale
- AND every allow file still exists
- AND the report states that no plugin ran

#### Scenario: a scan with no findings blocks stale removal

- GIVEN a scan that produced no finding at all
- AND at least one entry to judge
- WHEN cleanup runs
- THEN no entry is removed as stale
- AND the report states that the scan produced no findings

#### Scenario: unretained findings block stale removal

- GIVEN a scan result with findings but an empty pre-deduplication set
- WHEN cleanup runs
- THEN no entry is removed as stale
- AND the report states that findings were not retained

#### Scenario: the whole allow list survives empty evidence

- GIVEN allow entries across two allow files
- AND a scan carrying no evidence
- WHEN cleanup runs
- THEN every entry is retained
- AND both allow files still exist

### Requirement: cleanup-scope-preservation

Cleanup SHALL NOT change which findings the allow list suppresses while the same flags that produced its removals continue to be supplied. For every finding suppressed before cleanup, a retained entry — a surviving repo-level entry, or, when `--org-config` was supplied and used for a removal, the covering org-level entry — SHALL still cover it afterwards under that same invocation. This guarantee is unconditional without `--org-config`. With it, an org-subsumed removal is the one deliberate exception: a subsequent `zeppelin scan` invoked without `--org-config` no longer has anything suppressing that finding, per `cleanup-repo-scope-only`.

Cleanup SHALL NOT create an allow entry, widen an existing entry's scope, or relocate an entry between files. It only removes entries whose coverage a surviving entry already provides, or which cover nothing at all.

The system SHALL classify each removed entry under exactly one reason, in the order invalid, duplicate, subsumed, org-subsumed, stale. Org-subsumed only applies when `--org-config` is supplied.

A removal reported as duplicate, subsumed, or org-subsumed SHALL name a covering entry that is actually retained. Where a later pass removes an entry that was named as a subsumer — the stale pass, or, under `--org-config`, the org-subsumption pass removing a repo-level entry that had itself been named as a subsumer — the system SHALL re-point the affected removal to a surviving subsumer (repo-level or org-level), or reclassify it as stale when none survives. This changes only what is reported, never which entries are removed: a removed entry's coverage is a subset of its subsumer's, so a subsumer's removal for any reason implies the same fate for what it covered. The report is the only record of a destructive run, and one naming a covering entry that is gone is worse than no report at all.

#### Scenario: suppression set is preserved

- GIVEN an allow list containing duplicate, subsumed, and stale entries
- AND a set of findings suppressed before cleanup
- WHEN cleanup runs and removes entries
- THEN every finding that was suppressed before cleanup and still exists remains suppressed

#### Scenario: no entry is created or widened

- GIVEN any allow list
- WHEN cleanup runs
- THEN no `.zeppelin-allow` file gains an entry
- AND no retained entry's `rule_id`, `match`, `path`, or `reason` is altered

#### Scenario: each removal is reported once

- GIVEN an entry that is both invalid and a duplicate of another entry
- WHEN cleanup runs
- THEN the entry is reported once, under a single reason

#### Scenario: a duplicate whose twin is stale is reported stale

- GIVEN two entries with identical coverage, neither covering any finding
- WHEN cleanup runs
- THEN both are reported as stale
- AND neither is reported as a duplicate of the other

Duplicates share coverage exactly, so an entry can only be a stale duplicate when its twin is stale too. The duplicate label describes a removal justified by a retained entry, and there is none here.

#### Scenario: invalid takes precedence over other reasons

- GIVEN an entry with no `reason` that is also a duplicate of another entry
- WHEN cleanup runs
- THEN the entry is reported once, as invalid

#### Scenario: a removal never names a deleted entry as its cover

- GIVEN an entry reported as subsumed by another entry
- AND that subsumer is itself removed as stale
- WHEN cleanup runs
- THEN the subsumed entry is reported as stale, or as covered by a retained entry
- AND the same set of entries is removed either way

#### Scenario: a removal never names an org-subsumed entry as its cover

- GIVEN a repo-level entry reported as subsumed by another repo-level entry
- AND that subsumer is itself removed as org-subsumed
- WHEN cleanup runs with `--org-config`
- THEN the subsumed entry is reported as org-subsumed, naming the org entry as its cover
- AND the same set of entries is removed either way

## ADDED Requirements

### Requirement: cleanup-org-subsumption

When `--org-config <path>` is supplied, the system SHALL load the org-level `.zeppelin-allow` file from that directory — the same file `scan` and `baseline` load — and treat each of its structurally valid entries as a candidate subsumer of repo-level entries, under the same predicate as `cleanup-subsumption`: the same `rule_id`, the org entry's `match` no narrower than the repo entry's, and the org entry's effective scope a superset of, or equal to, the repo entry's effective scope. An org entry's effective scope is derived from its `path` alone — absent or empty admits everything, a trailing `/` admits that subtree, anything else admits exactly one file — with no directory-of-allow-file constraint, since the org allow file does not live inside the scanned repository tree.

An org-level entry the allow-list engine would reject as structurally invalid SHALL NOT be loaded as a candidate subsumer, matching how such an entry is already excluded from scan-time resolution.

Org-level entries SHALL be read-only in this process: never loaded as duplicates, never a candidate for removal, never rewritten, and never themselves a target that another entry — org-level or repo-level — can subsume. They act solely as a subsumer source for repo-level entries.

A repo-level entry an org-level entry subsumes SHALL be removed and reported as **org-subsumed**, distinct from a removal reported as subsumed by a repo-level entry. The report SHALL name the covering org entry by its `rule_id`, redacted `match`, and `path`.

The system SHALL classify org-subsumption before stale detection. An entry an org-level entry subsumes needs no scan to justify its removal and SHALL NOT depend on one — it is removed on structural grounds even when stale removal is refused for the run.

When a repo-level entry is subsumed by another repo-level entry whose only removal reason is that an org-level entry subsumes it in turn, the subsumed entry SHALL be reclassified as org-subsumed, naming the same covering org entry, per `cleanup-scope-preservation`.

When the org `.zeppelin-allow` file cannot be parsed, the system SHALL report the file and the parse error, and SHALL proceed as if it held no entries — no repo-level entry is removed as org-subsumed on the strength of a file that could not be read.

Without `--org-config`, this requirement does not apply: `cleanup-repo-scope-only` governs, and no org entry is loaded or consulted.

#### Scenario: org-wide entry subsumes a path-scoped repo entry

- GIVEN an org-level entry with `rule_id` "aws-account-id", `match` "123456789012", and no `path`
- AND a repo-level entry with the same `rule_id` and `match` and `path` "src/"
- WHEN cleanup runs with `--org-config` pointing at that org entry's directory
- THEN the repo-level entry is removed and reported as org-subsumed
- AND the report names the org entry as its cover

#### Scenario: org entry with a narrower match does not subsume a wildcard repo entry

- GIVEN an org-level entry with `rule_id` "public-ip", `path` "terraform/", and `match` "203.0.113.7"
- AND a repo-level entry with the same `rule_id` and `path`, and no `match`
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is not removed as org-subsumed

#### Scenario: a structurally invalid org entry is not a subsumer

- GIVEN an org-level entry with a `rule_id` and `match` but no `reason`
- AND a repo-level entry that the invalid org entry would otherwise subsume
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is not removed as org-subsumed

#### Scenario: org allow file is never written

- GIVEN an org config directory containing a `.zeppelin-allow` with an entry that subsumes a repo-level entry
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the repo-level entry is removed
- AND the org `.zeppelin-allow` file is byte-for-byte unchanged

#### Scenario: an org-subsumed repo entry is never removed without the flag

- GIVEN the same allow files as the previous scenario
- WHEN cleanup runs without `--org-config`
- THEN the repo-level entry is retained, per `cleanup-repo-scope-only`

#### Scenario: a repo entry subsumed only through another repo entry's org-subsumption is still reported org-subsumed

- GIVEN a repo-wide entry A with `rule_id` "bsn" and `match` "123456782"
- AND a path-scoped repo entry B with the same `rule_id` and `match`, subsumed by A
- AND an org-level entry with the same `rule_id` and `match`, and no `path`, subsuming A
- WHEN cleanup runs with `--org-config`
- THEN both A and B are removed
- AND B is reported as org-subsumed, naming the org entry as its cover — not as subsumed by A, and not as stale

#### Scenario: org-subsumption does not require a scan

- GIVEN a scan result that carries a stale-removal refusal because a plugin errored
- AND a repo-level entry an org-level entry subsumes
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is still removed and reported as org-subsumed

#### Scenario: an unparseable org allow file is reported and treated as empty

- GIVEN an org config directory whose `.zeppelin-allow` contains invalid TOML
- AND a repo-level entry that a valid entry in that file would have subsumed
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the report names the org file and the parse error
- AND the repo-level entry is retained
