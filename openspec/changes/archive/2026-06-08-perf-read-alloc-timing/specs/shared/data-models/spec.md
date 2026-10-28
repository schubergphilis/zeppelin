## ADDED Requirements

### Requirement: scan-result-timings

The system SHALL provide two optional diagnostic timing fields on `ScanResult`:

- `timings: dict[str, float]` — maps plugin name to the wall-clock seconds that plugin's `scan()` took during the scan. Defaults to an empty dict.
- `total_seconds: float` — the grand-total wall-clock seconds for the whole scan pipeline (discovery through classification), the denominator that makes the per-plugin `timings` interpretable. Defaults to `0.0`.

Both fields default such that constructing a `ScanResult` without timing data remains valid and backward-compatible. They carry diagnostic measurement only and MUST NOT influence classification, `active_findings`, `allowed_findings`, the overall TLP level, or the process exit code.

#### Scenario: timings populated from a scan

- GIVEN a scan that executed two plugins
- WHEN the resulting ScanResult.timings is inspected
- THEN it contains one entry per executed plugin, keyed by plugin name, each value a non-negative float of elapsed seconds

#### Scenario: total_seconds populated from a scan

- GIVEN a completed scan
- WHEN ScanResult.total_seconds is inspected
- THEN it is a non-negative float covering the whole pipeline, not merely the sum of per-plugin timings

#### Scenario: timing fields default to empty

- GIVEN a ScanResult constructed without timing arguments
- WHEN timings and total_seconds are accessed
- THEN timings is an empty dict and total_seconds is 0.0

#### Scenario: timing does not affect classification

- GIVEN two ScanResults with identical findings but different timings and total_seconds values
- WHEN their TLP level, active_findings, and allowed_findings are compared
- THEN they are equal — timing data has no effect on classification or exit code
