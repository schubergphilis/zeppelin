## MODIFIED Requirements

### Requirement: scan-result-plugin-run-metadata

`ScanResult` SHALL carry three diagnostic plugin-run metadata fields, all defaulting to empty lists:

- `plugins_ran: list[str]` — the names of the plugins that executed, in execution order.
- `plugins_skipped: list[PluginSkip]` — plugins that were configured off or could not be resolved.
- `plugin_errors: list[PluginError]` — plugins that raised a non-fatal exception during the scan and were skipped over while the scan continued.

The system SHALL define `PluginSkip` as a frozen dataclass with fields `name: str` and `reason: str`, where `reason` is one of the machine-readable codes `"cli_flag"` (removed via `--disable-plugin`), `"config"` (absent from `plugins_enabled` in configuration), or `"unknown"` (a plugin expected to register but missing from the registry — either named in the enabled set without a match, or a module that failed to import, in which case `name` is the module's filename).

The system SHALL define `PluginError` as a frozen dataclass with fields `name: str` (the plugin that raised) and `message: str` (the exception rendered as text).

Plugin-run metadata SHALL be diagnostic only: it MUST NOT affect the TLP level, `active_findings`, `allowed_findings`, or the process exit code (the same contract as `timings`).

An entry in `plugin_errors` is distinct from an entry in `plugins_skipped`. A plugin that raised appears in `plugins_ran` because it was invoked, whereas a skipped plugin was never started. A raised plugin contributes no findings for that run — including any cache hits already resolved for it, which are discarded along with its fresh results — so `plugins_ran` alone overstates what was scanned. A consumer that needs to know whether a scan's findings are complete SHALL consult both fields.

#### Scenario: defaults are empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `plugins_ran`, `plugins_skipped`, and `plugin_errors` are inspected
- THEN all three are empty lists

#### Scenario: PluginSkip is immutable

- GIVEN a `PluginSkip` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: PluginError is immutable

- GIVEN a `PluginError` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: metadata does not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `plugins_skipped`
- WHEN `tlp_level`, `active_findings`, and `allowed_findings` are compared
- THEN they are identical

#### Scenario: plugin errors do not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `plugin_errors`
- WHEN `tlp_level`, `active_findings`, and `allowed_findings` are compared
- THEN they are identical

#### Scenario: unknown reason covers a failed-import module, not only a typo'd name

- GIVEN a `PluginSkip` with `reason="unknown"` where `name` is a plugin module's filename
- WHEN the reason is interpreted
- THEN it denotes "expected to register but did not" — a typo'd config name and a failed module import both use this same reason
