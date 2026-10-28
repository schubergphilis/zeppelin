## MODIFIED Requirements

### Requirement: skipped-plugins-warning

The scan command SHALL write a single warning line to stderr when `ScanResult.plugins_skipped` is non-empty, regardless of the selected `--format` (stderr keeps stdout machine-readable for JSON formats).

The line SHALL name every skipped plugin with a human-readable reason: `disabled by --disable-plugin` (reason code `cli_flag`), `disabled by configuration` (`config`), or `not found in the registry` (`unknown`). Example: `Warning: 1 plugin did not run: presidio_pii (disabled by --disable-plugin)`.

The `unknown` label covers two distinct causes under one reason code: a configured name with no matching plugin, and a plugin module that failed to import. The warning line does not distinguish between them — both read as "not found in the registry," because from the scan's perspective neither one produced a usable plugin.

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
- THEN stderr contains a warning naming "presidio-pii" with reason "not found in the registry"

#### Scenario: a failed-import module is surfaced the same way

- GIVEN a plugin module that raises on import
- WHEN the user runs `zeppelin scan`
- THEN stderr contains a warning naming that module with reason "not found in the registry"

#### Scenario: no warning when nothing skipped

- GIVEN a default scan with all default-enabled plugins running
- WHEN the scan completes
- THEN no skipped-plugin warning appears on stderr

## ADDED Requirements

### Requirement: plugin-errors-warning

The scan command SHALL write a single warning line to stderr when `ScanResult.plugin_errors` is non-empty, regardless of the selected `--format` (stderr keeps stdout machine-readable for JSON formats), mirroring `skipped-plugins-warning`'s treatment of `plugins_skipped`.

The line SHALL name every plugin that raised, by name only — never the exception message, which may embed file paths or other repository detail. Example: `Warning: 1 plugin raised an error and contributed no findings: presidio_pii`.

This warning is independent of `skipped-plugins-warning`: a plugin in `plugin_errors` was invoked (it is also in `plugins_ran`), whereas a plugin in `plugins_skipped` never started. Both warnings SHALL be written when both conditions hold, as two separate lines.

The warning SHALL NOT be written when no plugin raised.

#### Scenario: warning on plugin error in terminal mode

- GIVEN a scan in which a plugin raises a non-fatal exception
- WHEN the scan completes
- THEN stderr contains a single warning line naming that plugin

#### Scenario: warning goes to stderr with JSON formats

- GIVEN a scan in which a plugin raises a non-fatal exception, run with `--format result-json --non-interactive`
- WHEN the scan completes
- THEN stdout contains only the valid JSON payload
- AND stderr contains the plugin-error warning line

#### Scenario: both warnings appear together when applicable

- GIVEN a scan in which one plugin was disabled via configuration and a different plugin raised a non-fatal exception
- WHEN the scan completes
- THEN stderr contains both the skipped-plugins warning and the plugin-errors warning, as separate lines

#### Scenario: no warning when nothing raised

- GIVEN a default scan where every plugin completes without raising
- WHEN the scan completes
- THEN no plugin-error warning appears on stderr

### Requirement: result-json-plugin-errors

The `result-json` format SHALL include a top-level `plugin_errors` array, always present, containing one `{"name": <str>}` object per entry in `ScanResult.plugin_errors`, and `[]` when no plugin raised. The object SHALL carry only the plugin's name — never the exception message. `result-json` is a repository-level summary forwarded to a central aggregator (see `output-formats`'s "no matched text, no file paths, no line numbers" guarantee), and an exception's rendered text is free-form: it can embed a file path, a config value, or other repository detail that guarantee exists to keep out.

This field is additive; `schema_version` remains 1, following the `plugins_skipped` and `scan_mode` precedent.

#### Scenario: plugin error appears in result-json

- GIVEN a scan run with `--format result-json` in which a plugin raised a non-fatal exception
- WHEN the payload is inspected
- THEN `plugin_errors` contains one object naming that plugin
- AND that object has no `message` key or other field derived from the exception text

#### Scenario: empty array when nothing raised

- GIVEN a default scan with `--format result-json`
- WHEN the payload is inspected
- THEN `plugin_errors` is `[]`
- AND `schema_version` is 1
