## ADDED Requirements

### Requirement: history-only-in-full-scans

The scanner SHALL set `ScanContext.scan_history` to the configured `scan_history` only when it walked the scan root itself. A diff scan, a single-file scan and an explicit-target scan cover a chosen file set and SHALL get `scan_history` False. Every scan SHALL pass its exclude patterns, defaults included, as `ScanContext.exclude_patterns`.

#### Scenario: full walk

- GIVEN `scan_history = true` and `exclude_paths = ["vendor/**"]`
- WHEN a directory is scanned without changed files or targets
- THEN plugins get scan_history True and exclude_patterns holding `vendor/**` and the default excludes

#### Scenario: diff, single-file and explicit-target scans

- GIVEN `scan_history = true`
- WHEN the scan is given changed files, a single file, or explicit targets
- THEN plugins get scan_history False
