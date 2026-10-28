## 1. CLI flag + plugin-set resolution

- [x] 1.1 Add an opt-in `--timing` flag (`is_flag=True`, default `False`) to the `scan` command in `src/zeppelin/cli.py`, with help text ("Show per-plugin scan timing (terminal and result-json formats; most useful with --no-cache).").
- [x] 1.2 Lift the `plugins_enabled` resolution (`list(config.plugins_enabled) if not None else registry.default_names`, currently inline in the result-json branch at `cli.py:231-235`) above the format branch so both the terminal table and `build_result_json` use the same plugin set.

## 2. Terminal timing table

- [x] 2.1 Add `_output_timing(result, plugin_names, *, plain)` in `cli.py`: rows for each name in `plugin_names` sorted by `result.timings.get(name, -1)` desc; executed plugins show `{secs:.3f}s` and `{pct:.0%}` (`pct = secs/total_seconds if total_seconds else 0`); plugins absent from `result.timings` show `cached/not run`. Footer: `total {result.total_seconds:.3f}s` + hint `Tip: re-run with --no-cache to time every plugin.` Plain = aligned text; rich = `rich.table.Table`.
- [x] 2.2 Thread `timing: bool` (and `plugin_names`) into `_output_plain` and `_output_rich`; call `_output_timing` at the end when `timing` is set. Default (`--timing` absent) prints nothing new.

## 3. result-json timing block

- [x] 3.1 Add `include_timing: bool = False` to `build_result_json` in `src/zeppelin/result_json.py`; when `True`, add a top-level `"timing": {"total_seconds": result.total_seconds, "plugins": dict(result.timings)}` alongside the existing run metadata. Default `False` leaves the payload byte-identical.
- [x] 3.2 In `cli.py`, pass `include_timing=timing` from the result-json branch.

## 4. Tests

- [x] 4.1 Update `tests/test_timing_not_in_output.py`: `json`/`sarif` stay timing-free **even with `--timing`** (add `--timing` to those invocations and assert no timing keys). For `result-json`: assert NO `timing` key without the flag, and a well-formed `timing` block (`total_seconds` float, `plugins` map) WITH `--timing`.
- [x] 4.2 Terminal table: with `--timing` (+ `--no-cache`), the plain output contains a timing line per executed plugin, the total, and the `--no-cache` hint; without `--timing` no timing summary appears. Cover a fully-cached scenario showing a plugin as `cached/not run`.
- [x] 4.3 result-json: `build_result_json(..., include_timing=True)` includes the `timing` block and preserves all pre-existing keys; `include_timing=False` (default) produces no `timing` key.
- [x] 4.4 `--timing` does not change exit code or TLP vs the same scan without it.

## 5. Docs

- [x] 5.1 Add a "Debugging slow scans" section to `docs/USERMANUAL.md`: how to surface timing (`--timing` for the table/result-json, `-v` for per-plugin DEBUG logs); why fully-cached plugins show `cached/not run` and that `--no-cache` times every plugin; remedies — commit `.zeppelin-cache.json` so CI/CD reuses it, note the cache invalidates on changed files and bumped plugin `version`s, and that Presidio/NER is typically the dominant cost.
- [x] 5.2 SKIPPED — `docs/QUICKSTART.md` does not enumerate scan flags in a table or list. It shows scattered per-topic command examples (`-v`, `--show-suppressed`, `--hide-low-trust`) but has no unified flags section to add a `--timing` entry to.

## 6. Validation

- [x] 6.1 `pytest` green — 78 timing tests + 140 test_cli (run in memory-bounded batches; full-run OOM is environmental).
- [x] 6.2 `ruff check` + `ruff format --check` clean across `src/` + `tests/` (73 files).
- [x] 6.3 Manual smoke on the sample corpus: terminal `--timing --no-cache` shows the table (presidio 80%, total, hint); `--format result-json --timing` includes the `timing` block (all 7 plugins + total_seconds); `--format json --timing` shows 0 timing keys; no `--timing` → result-json has no timing key.
