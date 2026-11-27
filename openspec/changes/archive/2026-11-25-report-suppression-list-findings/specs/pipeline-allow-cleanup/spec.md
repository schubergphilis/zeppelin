## MODIFIED Requirements

### Requirement: cleanup-stale-requires-trustworthy-scan

Stale detection is only as trustworthy as the scan behind it: a plugin that did not run produces no findings, making every entry for its rules appear stale. Removing those entries would silently re-expose real findings on the next full scan.

The system SHALL distinguish a plugin absent by the project's standing configuration from a plugin absent because something went wrong or was overridden for this run:

- **Anomalous absence** — a plugin that raised an error during the scan, a plugin missing from the registry despite being expected (named in the enabled set with no match, or a module that failed to import — regardless of whether `plugins_enabled` was set or mentioned that name), or a plugin removed from the effective set by a per-run override rather than by the project's configuration. These are transient or broken states, and the entries for their rules are unverifiable. The system SHALL refuse to remove any stale entry, SHALL report that stale removal was skipped, and SHALL name the plugins responsible and why.
- **Standing configuration** — a plugin the project's configuration does not enable. This is the repository's steady state, so findings from that plugin never appear in this project's scans and its entries genuinely suppress nothing. The system SHALL evaluate and remove stale entries, and SHALL report which plugins were not enabled so the user can see the basis on which staleness was judged.

A plugin raising an error SHALL be treated as anomalous even though the scan continued, because the findings it did not reach are indistinguishable from findings that no longer exist.

**An org-narrowed plugin set is an anomalous absence, not standing configuration.** `plugins_enabled` is assigned per configuration layer rather than merged: when `--org-config` is supplied and its `.zeppelin.toml` sets `[plugins] enabled`, that value stands for the whole run unless the repository's own `.zeppelin.toml` independently sets `[plugins] enabled` too. When the repository's configuration does not independently set it, the resulting omission is a property of this invocation, not of the repository's committed configuration, and the system SHALL treat every plugin it drops as an anomalous absence — refusing stale removal and naming those plugins — exactly as it would a per-run override. When the repository's own configuration does independently set `[plugins] enabled` — whether or not `--org-config` was also supplied — the plugins it omits remain standing configuration, because the repository's committed configuration is what determines the omission regardless of the org layer.

**An org-added `exclude_paths` pattern makes the scan's scope untrustworthy too, unconditionally.** `exclude_paths` merges additively across every configuration layer — the repository's own `.zeppelin.toml` cannot cancel a pattern the org layer adds, unlike `plugins_enabled`'s full-replace semantics. When `--org-config` is supplied and its `.zeppelin.toml` sets a non-empty `exclude_paths`, the system SHALL refuse to remove any stale entry for the whole run and SHALL name the org-contributed patterns, regardless of what the repository's own configuration sets: there is no repository-side setting that neutralizes an org-added exclude pattern, so — unlike the plugin case — this refusal does not depend on what the repository's own `.zeppelin.toml` does or does not set.

**An org-contributed `structured_pii.false_positive_hints` term is the same hazard, and it too has no repository-side override.** That option accumulates across layers with no `_exclude` counterpart, and a matching cell produces no finding in the set staleness is judged from: its finding is reported as suppressed and is not retained (`pre-dedup-finding-retention` in `pipeline-scanning`) — the same existence-gating shape as an excluded path. When an org-supplied `.zeppelin.toml` contributes a `false_positive_hints` term to `structured_pii` that the built-in defaults did not already carry, the system SHALL refuse to remove any stale entry for the whole run and SHALL name the plugin and the responsible terms.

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
- AND a repo-level entry that covers no retained finding because that hint suppressed the finding of the matching cell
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
