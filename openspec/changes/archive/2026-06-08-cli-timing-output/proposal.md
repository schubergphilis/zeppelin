## Why

The `perf-read-alloc-timing` change added per-plugin and total scan timing, but it is only reachable via `-v` DEBUG logs (per-plugin lines, no total, no breakdown) or the library `ScanResult` — there is no first-class way for a user to see where scan time goes. Users debugging slow runs (especially in CI/CD) need a clear, structured timing view, and need to understand why a plugin may show no time (cache). This is the deferred CLI surfacing the original change explicitly punted.

## What Changes

- Add an opt-in `--timing` flag to `zeppelin scan`. Default output is unchanged when the flag is absent.
- **Terminal format + `--timing`**: after the scan, print a timing table — per-plugin wall-clock seconds and % of total, sorted descending, with `total_seconds`. Plugins that did not run (fully cached / not loaded) are shown as `cached (not timed)` so an absent time is not mistaken for zero, plus a one-line hint to re-run with `--no-cache` for a complete picture.
- **`result-json` format + `--timing`**: add an optional top-level `timing` block (`total_seconds` plus a `plugins` map of name→seconds) alongside the existing run metadata. Absent unless `--timing` is passed.
- `--format json` and `--format sarif` remain timing-free in all cases (timing is run-level diagnostics, not findings).
- Add a "Debugging slow scans" section to `docs/USERMANUAL.md`: how to run for timing (`--timing`, `-v`, `--no-cache`), why fully-cached plugins show no time, and remedies (commit `.zeppelin-cache.json` for CI/CD reuse; cache invalidation on changed files and bumped plugin versions; Presidio/NER is the usual hot spot).

Not breaking: `--timing` is opt-in and additive; the existing terminal/json/sarif/result-json output is unchanged without it.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `cli/interface`: Add a `timing-output` requirement — the `--timing` flag, the terminal timing table (per-plugin seconds + % of total + `total_seconds`, cached-plugin indication, `--no-cache` hint), and the opt-in `timing` block in `result-json`. Default output across all formats is unchanged when `--timing` is absent; `json`/`sarif` never carry timing.

## Impact

- **Affected code:**
  - `src/zeppelin/cli.py` — new `--timing` option on `scan`; render the terminal table (plain + rich paths); thread the flag into result-json emission.
  - `src/zeppelin/result_json.py` — `build_result_json` gains an optional `timing` block, populated only when timing is requested.
  - `docs/USERMANUAL.md` — new debugging section.
- **Tests:** `tests/test_timing_not_in_output.py` changes from "timing never in result-json" to "absent by default, present only under `--timing`" (json/sarif stay always-clean). New tests for the terminal table and the result-json `timing` block.
- **No change** to detection, the scanning pipeline, `ScanResult` (already carries `timings`/`total_seconds`), dependencies, or the cache format. Reads the timing data the pipeline already produces.
- Ships in the same PR/branch as `perf-read-alloc-timing`; this is its deferred follow-up.
