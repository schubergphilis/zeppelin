## MODIFIED Requirements

### Requirement: cleanup-stale-requires-trustworthy-scan

Stale detection is only as trustworthy as the scan behind it: a plugin that did not run produces no findings, making every entry for its rules appear stale. Removing those entries would silently re-expose real findings on the next full scan.

The system SHALL distinguish a plugin absent by the project's standing configuration from a plugin absent because something went wrong or was overridden for this run:

- **Anomalous absence** — a plugin that raised an error during the scan, a plugin missing from the registry despite being expected (named in the enabled set with no match, or a module that failed to import — regardless of whether `plugins_enabled` was set or mentioned that name), or a plugin removed from the effective set by a per-run override rather than by the project's configuration. These are transient or broken states, and the entries for their rules are unverifiable. The system SHALL refuse to remove any stale entry, SHALL report that stale removal was skipped, and SHALL name the plugins responsible and why.
- **Standing configuration** — a plugin the project's configuration does not enable. This is the repository's steady state, so findings from that plugin never appear in this project's scans and its entries genuinely suppress nothing. The system SHALL evaluate and remove stale entries, and SHALL report which plugins were not enabled so the user can see the basis on which staleness was judged.

A plugin raising an error SHALL be treated as anomalous even though the scan continued, because the findings it did not reach are indistinguishable from findings that no longer exist.

**An empty scan is never evidence.** A scan that produced nothing is far more often a scan that never happened, and it makes every entry in the repository look stale at once. The system SHALL additionally refuse to remove any stale entry, naming the reason, when:

- **No plugin ran.** No detector was present to detect anything — an empty enabled set, or a registry left empty by a failed plugin import.
- **The scan produced no finding at all** while there is at least one entry to judge.
- **Findings exist but the pre-deduplication set is empty.** That combination means the scan was run without requesting retention, which is a defect in the caller rather than an empty repository.

Each reason SHALL be reported distinctly, so the user learns which one applied rather than an unqualified "skipped".

Refusing stale removal SHALL NOT prevent duplicate, subsumed, or invalid processing, which are static analyses of the allow files and do not depend on a scan.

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
