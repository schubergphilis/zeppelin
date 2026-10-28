## ADDED Requirements

### Requirement: phase-timing

The scanner SHALL measure the wall-clock duration of each non-plugin pipeline phase using a monotonic clock (`time.perf_counter`) and accumulate the values into a `name -> seconds` mapping attached to the produced `ScanResult` as `phase_timings` (see the `shared-data-models` `scan-result-timings` requirement).

The measured phases mirror the pipeline's existing progress taxonomy: `discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, and `classification`. The `plugins` phase spans the whole plugin-execution step, so the per-plugin `timings` are nested within it. Plugin loading and cache I/O are intentionally not measured as phases; they remain part of the residual between `total_seconds` and the sum of `phase_timings`.

Phase timing is measurement only: it MUST NOT change pipeline control flow, which files are scanned, or the findings produced (count, content, or order). Each recorded value SHALL be a non-negative float, and the sum of `phase_timings` SHALL NOT exceed `total_seconds` — the phases are a breakdown of, not a partition of, the total. Measurement MUST be structured (e.g. via a `finally`) so that a phase which raises still records its elapsed time without corrupting the other phases' accumulation.

In single-file scan mode, file discovery does not run, so `phase_timings` SHALL contain no `discovery` entry — consistent with the convention that an absent timing entry is meaningful rather than zero.

#### Scenario: phase durations recorded for a multi-file scan

- **WHEN** a multi-file scan completes
- **THEN** `ScanResult.phase_timings` contains an entry for each executed phase keyed by phase name, each a non-negative float of elapsed seconds, and their sum is less than or equal to `total_seconds`

#### Scenario: per-plugin timings nest within the plugins phase

- **WHEN** a scan executes one or more plugins
- **THEN** the `plugins` entry in `phase_timings` is greater than or equal to the sum of the per-plugin `timings` values

#### Scenario: single-file mode omits the discovery phase

- **WHEN** a single file is scanned (discovery does not run)
- **THEN** `phase_timings` contains no `discovery` key, while the other executed phases are still recorded

#### Scenario: phase timing does not alter findings or their order

- **WHEN** the same repository is scanned with phase-timing instrumentation active
- **THEN** the findings — their count, content, and order — are identical to a scan performed without measuring phase time
