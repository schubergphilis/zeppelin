## MODIFIED Requirements

### Requirement: timing-output

The scan command SHALL accept an opt-in `--timing` flag. When `--timing` is absent, output across every format SHALL be byte-for-byte unchanged from current behavior. `--timing` surfaces the scan timing data the pipeline already produces (`ScanResult.timings`, `ScanResult.phase_timings`, and `ScanResult.total_seconds`) in two formats: `terminal` and `result-json`. `--format json` and `--format sarif` SHALL NOT include timing data under any circumstances — timing is run-level diagnostics, not finding data.

**Terminal + `--timing`:** after the normal scan output, the system SHALL print a timing summary listing each plugin that executed `scan()` this run, its wall-clock seconds and its percentage of `total_seconds`, sorted by seconds descending, followed by the total. Plugins that did not execute `scan()` (fully served from cache, or not loaded) SHALL be shown distinctly as `cached/not run` rather than omitted or shown as zero, so an absent timing is not read as "instant". The summary SHALL include a one-line hint that `--no-cache` produces timings for every plugin. The summary SHALL additionally present a scan-phase breakdown listing each executed pipeline phase (`discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, `classification`) with its wall-clock seconds and percentage of `total_seconds`, ordered by the canonical pipeline sequence (not by duration). A phase that did not execute (e.g. `discovery` in single-file mode) SHALL be shown distinctly (e.g. `n/a`) rather than as zero.

**`result-json` + `--timing`:** the payload SHALL gain a top-level `timing` object with `total_seconds` (number), `plugins` (object mapping plugin name to elapsed seconds for plugins that executed), and `phases` (object mapping executed pipeline phase name to elapsed seconds). This block SHALL be present only when `--timing` is passed and SHALL sit alongside the existing repository-summary metadata without removing or altering any existing field.

Timing output is diagnostic only and SHALL NOT change the exit code, the TLP classification, or any finding data.

#### Scenario: terminal timing table shown only with the flag

- GIVEN any scan
- WHEN the user runs `zeppelin scan --timing` (terminal format)
- THEN after the normal output a timing summary lists each executed plugin with its seconds and percentage of the total, sorted descending, plus the total elapsed
- AND running the same scan without `--timing` produces no timing summary

#### Scenario: cached plugins are shown as not timed, with a hint

- GIVEN a scan where some plugins are fully served from cache (their `scan()` did not run)
- WHEN the user runs `zeppelin scan --timing`
- THEN the cached plugins appear in the summary marked as `cached/not run` (not omitted, not shown as 0.000s)
- AND the summary includes a hint to re-run with `--no-cache` to time every plugin

#### Scenario: terminal summary shows the scan-phase breakdown

- GIVEN any multi-file scan
- WHEN the user runs `zeppelin scan --timing` (terminal format)
- THEN the summary includes a scan-phase breakdown listing the executed pipeline phases in pipeline order, each with its seconds and percentage of the total
- AND running the same scan without `--timing` produces no phase breakdown

#### Scenario: result-json gains a timing block only with the flag

- GIVEN any scan
- WHEN the user runs `zeppelin scan --format result-json --timing --non-interactive`
- THEN the JSON payload contains a top-level `timing` object with a numeric `total_seconds`, a `plugins` map of executed plugin names to seconds, and a `phases` map of executed phase names to seconds
- AND all pre-existing result-json keys remain present and unchanged
- AND running the same command without `--timing` produces a payload with no `timing` key

#### Scenario: json and sarif never include timing

- GIVEN a scan with populated timing data
- WHEN the user runs `zeppelin scan --format json --timing` or `zeppelin scan --format sarif --timing`
- THEN no timing-related key (`timing`, `timings`, `total_seconds`, `phases`, …) appears anywhere in the output at any nesting depth

#### Scenario: timing output does not affect classification or exit code

- GIVEN two otherwise identical scans, one with `--timing` and one without
- WHEN their TLP classification and process exit code are compared
- THEN they are identical — `--timing` only adds diagnostic output
