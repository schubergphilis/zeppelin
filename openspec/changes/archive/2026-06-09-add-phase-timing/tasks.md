## 1. Data model (engine)

- [x] 1.1 Add `phase_timings: dict[str, float] = field(default_factory=dict)` to `ScanResult` (`src/zeppelin/models.py`), as a sibling diagnostic field to `timings`/`total_seconds`; update the docstring to note it is diagnostic-only and does not affect classification.

## 2. Instrumentation (engine)

- [x] 2.1 In `Scanner.scan()` (`src/zeppelin/scanner.py`), add a `phase_timings: dict[str, float]` dict and a small `_phase(name)` context manager (using `contextlib.contextmanager`, recording elapsed in a `finally` so a raising phase still records).
- [x] 2.2 Wrap each pipeline stage: `discovery` (only the non-single-file `_discover_files` branch), `plugins` (the `_run_plugins` call), `deduplication` (`_deduplicate` + `_assign_csv_columns` + `_deduplicate_cross_plugin`), `confidence_adjustment` (`_adjust_confidence`), `allow_list` (`_apply_allow_list`), `classification` (`_filter_by_confidence` + `_classify`). Pass `phase_timings` into the returned `ScanResult`. Do not change control flow, findings, or order.

## 3. Output (engine)

- [x] 3.1 Extend `_output_timing` (`src/zeppelin/cli.py`) to render a scan-phase breakdown after the plugin table, in canonical pipeline order, each row showing seconds and % of total; show a non-executed phase (e.g. `discovery` in single-file mode) as `n/a`. Cover both terminal (Rich table) and plain branches.
- [x] 3.2 Add a `"phases": dict(result.phase_timings)` key to the `timing` object in `result_json.py` (`build_result_json`), alongside `total_seconds` and `plugins`. Do not alter existing keys.
- [x] 3.3 Run `ruff check` and `ruff format` on touched files until clean.

## 4. Tests (quality)

- [x] 4.1 Model: `ScanResult()` defaults `phase_timings` to `{}`; constructing with phase data does not affect TLP/active/allowed.
- [x] 4.2 Scanner: a multi-file scan populates `phase_timings` with non-negative floats, the `plugins` phase ≥ sum of per-plugin `timings`, and sum of phases ≤ `total_seconds`.
- [x] 4.3 Scanner: single-file scan produces no `discovery` phase key while other phases are present.
- [x] 4.4 Scanner: findings (count, content, order) are identical with and without inspecting phase timings (instrumentation is neutral).
- [x] 4.5 CLI: terminal `--timing` output includes the phase breakdown in pipeline order; without `--timing` output is byte-identical (no phase rows).
- [x] 4.6 result-json: `--timing` adds `timing.phases`; `--format json`/`sarif` with `--timing` contain no `phases`/timing keys at any depth.

## 5. Docs (quality)

- [x] 5.1 Update the USERMANUAL `--timing` section to describe the scan-phase breakdown and the `result-json` `timing.phases` block.

## 6. Verify

- [x] 6.1 `pytest` for the timing/model/CLI suites — all green.
- [x] 6.2 Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache --timing` and confirm a `discovery` phase line appears and findings are unchanged versus `../sample-datasets/docs/synthetic-sensitive-data.md`.
- [x] 6.3 `openspec validate "add-phase-timing"` passes; tick all tasks.
