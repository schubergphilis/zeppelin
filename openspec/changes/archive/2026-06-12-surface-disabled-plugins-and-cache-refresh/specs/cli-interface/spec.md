# Delta: cli-interface

## ADDED Requirements

### Requirement: skipped-plugins-warning

The scan command SHALL write a single warning line to stderr when `ScanResult.plugins_skipped` is non-empty, regardless of the selected `--format` (stderr keeps stdout machine-readable for JSON formats).

The line SHALL name every skipped plugin with a human-readable reason: `disabled by --disable-plugin` (reason code `cli_flag`), `disabled by configuration` (`config`), or `unknown plugin name` (`unknown`). Example: `Warning: 1 plugin did not run: presidio_pii (disabled by --disable-plugin)`.

The warning SHALL NOT be written when no plugins were skipped.

#### Scenario: warning on disabled plugin in terminal mode

- GIVEN a repository scanned with `zeppelin scan --disable-plugin presidio_pii`
- WHEN the scan completes
- THEN stderr contains a single warning line naming "presidio_pii" with reason "disabled by --disable-plugin"

#### Scenario: warning goes to stderr with JSON formats

- GIVEN a repository scanned with `zeppelin scan --disable-plugin gitleaks --format result-json --non-interactive`
- WHEN the scan completes
- THEN stdout contains only the valid JSON payload
- AND stderr contains the warning line naming "gitleaks"

#### Scenario: typo'd plugin name is surfaced

- GIVEN configuration with `plugins_enabled = ["presidio-pii"]` (typo)
- WHEN the user runs `zeppelin scan`
- THEN stderr contains a warning naming "presidio-pii" with reason "unknown plugin name"

#### Scenario: no warning when nothing skipped

- GIVEN a default scan with all default-enabled plugins running
- WHEN the scan completes
- THEN no skipped-plugin warning appears on stderr

### Requirement: result-json-plugins-skipped

The `result-json` format SHALL include a top-level `plugins_skipped` array, always present, containing one `{"name": <str>, "reason": <code>}` object per skipped plugin (reason codes: `cli_flag`, `config`, `unknown`) and `[]` when nothing was skipped.

The existing `plugins_enabled` and `plugin_versions` fields SHALL be sourced from `ScanResult.plugins_ran` (the plugins that actually executed). This field addition is additive; `schema_version` remains 1, following the `timing` and `active_by_trust` precedent.

#### Scenario: skipped plugin appears in result-json

- GIVEN a scan run with `--disable-plugin presidio_pii --format result-json`
- WHEN the payload is inspected
- THEN `plugins_skipped` equals `[{"name": "presidio_pii", "reason": "cli_flag"}]`
- AND "presidio_pii" does not appear in `plugins_enabled` or `plugin_versions`

#### Scenario: empty array when nothing skipped

- GIVEN a default scan with `--format result-json`
- WHEN the payload is inspected
- THEN `plugins_skipped` is `[]`
- AND `schema_version` is 1

## MODIFIED Requirements

### Requirement: cache-control

The `--no-cache` flag SHALL disable the scan cache entirely, forcing a full scan.

The `--cache-readonly` flag SHALL allow reading from cache but prevent writing to it.

The `--refresh-cache` flag SHALL force a full rescan that overwrites the cache: the scanner runs with cache mode "refresh" (no lookups served, fresh results written back). This is the recovery path for poisoned or stale cache entries, which `--no-cache` cannot repair because mode "off" never writes.

The flags `--no-cache`, `--cache-readonly`, and `--refresh-cache` SHALL be mutually exclusive: specifying more than one SHALL fail with a usage error (exit code 2) before any scanning starts. (Previously `--no-cache --cache-readonly` was accepted with silent `--no-cache` precedence; that contradictory combination now fails loudly.)

The default cache behavior SHALL follow the project configuration.

#### Scenario: --no-cache forces full scan

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --no-cache`
- THEN the scanner runs with cache mode "off"

#### Scenario: --cache-readonly reads but does not write

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --cache-readonly`
- THEN the scanner runs with cache mode "read-only"

#### Scenario: --refresh-cache rescans and rewrites

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --refresh-cache`
- THEN the scanner runs with cache mode "refresh"

#### Scenario: conflicting cache flags fail with usage error

- GIVEN the user runs `zeppelin scan --no-cache --refresh-cache`
- WHEN the command is invoked
- THEN it exits with code 2 and a usage error naming the conflicting flags
- AND no scan is performed

#### Scenario: default cache follows config

- GIVEN no cache flags are specified
- WHEN the user runs `zeppelin scan`
- THEN the scanner runs with the cache mode from project configuration
