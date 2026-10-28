## ADDED Requirements

### Requirement: plugin-error-recording

When the system catches a non-fatal exception from an individual plugin, it SHALL record a `PluginError` naming that plugin and the exception message in `ScanResult.plugin_errors`, in addition to logging it.

This does not change the catch-and-continue contract in `sequential-execution`: the scan still proceeds with the remaining plugins, and `FatalPluginError` still propagates. It makes an already-tolerated failure visible to callers, because a plugin that raised partway through contributes an unknown subset of its findings, and a caller that treats those findings as complete will draw wrong conclusions from their absence.

A plugin that raised SHALL remain in `plugins_ran` and SHALL NOT be added to `plugins_skipped`.

#### Scenario: non-fatal plugin exception is recorded

- GIVEN a configured plugin whose `scan()` raises a non-fatal exception
- WHEN the scan runs
- THEN `plugin_errors` contains an entry naming that plugin
- AND the scan completes with findings from the remaining plugins

#### Scenario: failing plugin still appears as run

- GIVEN a configured plugin whose `scan()` raises a non-fatal exception
- WHEN the scan runs
- THEN `plugins_ran` contains that plugin
- AND `plugins_skipped` does not contain that plugin

#### Scenario: successful scan records no errors

- GIVEN every configured plugin completes without raising
- WHEN the scan runs
- THEN `plugin_errors` is empty

#### Scenario: fatal plugin errors still propagate

- GIVEN a configured plugin raises `FatalPluginError`
- WHEN the scan runs
- THEN the error propagates out of the scan and is not recorded in `plugin_errors`

### Requirement: pre-dedup-finding-retention

The scan SHALL accept an opt-in request to retain the plugin-produced findings before cross-plugin deduplication, populating `ScanResult.pre_dedup_findings` when requested and leaving it empty otherwise.

Retention is opt-in rather than always-on because the retained list is a second copy of the entire finding set. Only allow-file cleanup needs it, and the TUI holds a `ScanResult` for a whole session.

The retained set SHALL be the findings as the plugins produced them — after the same-plugin deduplication that precedes the cross-plugin pass, and before cross-plugin deduplication, confidence adjustment, allow-list resolution, and confidence filtering.

#### Scenario: retention requested populates the field

- GIVEN two plugins report the same matched value at the same file and line with different rule identifiers
- WHEN a scan runs with pre-deduplication retention requested
- THEN `pre_dedup_findings` contains both findings
- AND `findings` contains only the higher-confidence one

#### Scenario: retention not requested leaves the field empty

- WHEN a scan runs without pre-deduplication retention requested
- THEN `pre_dedup_findings` is empty

#### Scenario: retention does not change the reported findings

- GIVEN any repository
- WHEN a scan runs with and without retention requested
- THEN `findings`, `suppressed`, and the TLP level are identical in both
