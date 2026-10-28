# Delta: shared-data-models

## ADDED Requirements

### Requirement: scan-result-plugin-run-metadata

`ScanResult` SHALL carry two diagnostic plugin-run metadata fields, both defaulting to empty lists:

- `plugins_ran: list[str]` — the names of the plugins that executed, in execution order.
- `plugins_skipped: list[PluginSkip]` — plugins that were configured off or could not be resolved.

The system SHALL define `PluginSkip` as a frozen dataclass with fields `name: str` and `reason: str`, where `reason` is one of the machine-readable codes `"cli_flag"` (removed via `--disable-plugin`), `"config"` (absent from `plugins_enabled` in configuration), or `"unknown"` (listed in the enabled set but not found in the registry).

Plugin-run metadata SHALL be diagnostic only: it MUST NOT affect the TLP level, `active_findings`, `allowed_findings`, or the process exit code (the same contract as `timings`).

#### Scenario: defaults are empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `plugins_ran` and `plugins_skipped` are inspected
- THEN both are empty lists

#### Scenario: PluginSkip is immutable

- GIVEN a `PluginSkip` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: metadata does not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `plugins_skipped`
- WHEN `tlp_level`, `active_findings`, and `allowed_findings` are compared
- THEN they are identical
