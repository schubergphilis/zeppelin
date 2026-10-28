## Why

`--timing` surfaces per-plugin `scan()` durations and a grand `total_seconds`, but every non-plugin pipeline phase — file discovery, deduplication, confidence adjustment, allow-list application, classification — is folded silently into the gap between "sum of plugin times" and the total. A user cannot see where that residual time goes. Concretely, the file-discovery optimization in the `prune-excluded-dirs-discovery` change is invisible to `--timing` today: discovery is never reported as its own line. Breaking the pipeline into named phases makes that (and any future pipeline-phase work) observable.

## What Changes

- Add a `phase_timings: dict[str, float]` diagnostic field to `ScanResult`, mapping pipeline phase name to wall-clock seconds. Phases mirror the existing `_progress(...)` taxonomy: `discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, `classification`.
- Instrument `Scanner.scan()` to record each phase's wall-clock duration with `time.perf_counter`, without changing control flow, findings, or order. Per-plugin `timings` continue to be measured and nest inside the `plugins` phase.
- Extend `--timing` output: the terminal summary gains a scan-phase section, and the `result-json` `timing` block gains a `phases` object. `--format json`/`sarif` remain timing-free. Without `--timing`, all output is byte-for-byte unchanged.

Phase timing is diagnostic only — like the existing timing fields it MUST NOT affect findings, classification, TLP level, or exit code. No new dependency; no cache-format change.

## Capabilities

### New Capabilities
<!-- none -->

### Modified Capabilities
- `shared-data-models`: extend the `scan-result-timings` requirement to add the optional `phase_timings: dict[str, float]` field (defaults to empty dict; backward-compatible; diagnostic only).
- `performance`: add a `phase-timing` requirement specifying that the scanner measures per-phase wall-clock durations covering the named pipeline phases, as measurement-only instrumentation that does not alter findings or their order, with the `discovery` phase absent in single-file mode.
- `cli-interface`: extend the `timing-output` requirement so the terminal summary renders a scan-phase breakdown and the `result-json` `timing` block carries a `phases` object, both gated on `--timing`, with `json`/`sarif` still excluding all timing data.

## Impact

- **Code**: `src/zeppelin/models.py` (`ScanResult` field), `src/zeppelin/scanner.py` (`scan()` instrumentation), `src/zeppelin/cli.py` (`_output_timing`), `src/zeppelin/result_json.py` (timing block).
- **Tests**: phase-timing presence/non-negativity/sum-bound, single-file mode omits `discovery`, terminal + result-json rendering, `json`/`sarif` exclusion, no-`--timing` byte-identical output.
- **Docs**: USERMANUAL `--timing` section.
- **Dependencies / cache format**: unchanged.
