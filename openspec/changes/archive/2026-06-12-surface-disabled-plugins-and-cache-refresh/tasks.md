# Tasks: surface-disabled-plugins-and-cache-refresh

## 1. Data models and plugin contract

- [x] 1.1 Add `PluginSkip` frozen dataclass (`name`, `reason`) and `ScanResult.plugins_ran` / `ScanResult.plugins_skipped` fields (default empty) to `src/zeppelin/models.py`, with docstring stating the diagnostic-only contract (mirroring `timings`)
- [x] 1.2 Move `PluginInitError` to `src/zeppelin/plugins/base.py`; re-export from `src/zeppelin/scanner.py`; update `presidio_pii.py` to import from `plugins.base`; verify existing imports (cli, tui, tests) still resolve
- [x] 1.3 Add `plugins_disabled_via_cli: list[str]` (default empty, programmatic-only) to `ZeppelinConfig` in `src/zeppelin/config.py`; ensure `load_config` never reads it from TOML
- [x] 1.4 Generalize to a fatal-error family in `plugins/base.py`: add `FatalPluginError` base (carries `plugin_name`), make `PluginInitError(FatalPluginError)`, add `PluginExecutionError(FatalPluginError)`; re-export `FatalPluginError` and `PluginExecutionError` from `scanner.py`. Change the scanner's per-plugin re-raise from `PluginInitError` to `FatalPluginError`. Change `cli.py`/TUI catch from `except PluginInitError` to `except FatalPluginError`, rendering `e.plugin_name`. Update sibling tests: add `FatalPluginError`/`PluginExecutionError` subclass-identity assertions and a `PluginExecutionError`-aborts-scan test

## 2. Scanner: plugin-run metadata and refresh cache mode

- [x] 2.1 In `scanner.py`, compute and populate `plugins_ran` (execution order) and `plugins_skipped`: default-enabled plugins absent from the effective set (`cli_flag` if in `config.plugins_disabled_via_cli`, else `config`) plus enabled-but-unregistered names (`unknown`)
- [x] 2.2 Implement cache mode `refresh` in `scanner.py`: cache file still loaded, per-plugin lookups bypassed (`use_cache` false for lookup), fresh results stored, save extended to `mode in ("auto", "refresh")`
- [x] 2.3 Engine tests: `tests/test_scanner.py` for skip recording (config, cli_flag, unknown, none-skipped) and `tests/test_cache.py`/`test_scanner.py` for refresh mode — poisoned-entry-overwritten scenario, cache-file-written scenario, single-file refresh preserving other entries

## 3. CLI: flag, warning line, result-json

- [x] 3.1 Add `--refresh-cache` flag to `scan` in `cli.py` mapping to cache mode "refresh"; raise `click.UsageError` when more than one of `--no-cache` / `--cache-readonly` / `--refresh-cache` is given; populate `config.plugins_disabled_via_cli` when applying `--disable-plugin`
- [x] 3.2 Emit the single stderr warning line (`Warning: N plugin(s) did not run: name (reason), ...`) after every scan with non-empty `plugins_skipped`, for all formats; human-readable reason mapping (`cli_flag` → "disabled by --disable-plugin", `config` → "disabled by configuration", `unknown` → "unknown plugin name")
- [x] 3.3 In `result_json.py`: add always-present `plugins_skipped` array; source `plugins_enabled` / `plugin_versions` from `result.plugins_ran`; drop the now-redundant `plugins_enabled` parameter and update `cli.py` call sites (terminal timing table keeps working off `result.plugins_ran`)
- [x] 3.5 De-dup the skipped-plugin reason→label map and rendering: move them next to `PluginSkip` in `models.py` (`reason_label` property + `format_skipped_plugins()`), and have both `cli.py` (`Warning: ` prefix) and `tui/screens.py` (`⚠ ` prefix) call the shared helper. Output wording unchanged. (Review follow-up #4 — prevents CLI/TUI label drift.)
- [x] 3.4 CLI tests: `tests/test_cli.py` for flag mutual exclusion (exit 2, no scan), refresh mode wiring, stderr warning presence/absence and stdout-purity with `--format result-json`; `tests/test_result_json.py` for the `plugins_skipped` payload field and sourcing from `plugins_ran`

## 4. TUI banner

- [x] 4.1 Render the skipped-plugins warning banner in `ResultsScreen` (`src/zeppelin/tui/screens.py`) when `result.plugins_skipped` is non-empty, above the findings table, same reason wording as the CLI line
- [x] 4.2 TUI tests: banner shown with skipped plugins, absent without, and no effect on displayed TLP/counts (`tests/test_tui.py`)

## 5. Documentation

- [x] 5.1 ARCHITECTURE.md: document the strict-init contract for plugin authors (`PluginInitError` in `plugins/base`, never return `[]` on init failure), the `ScanResult` plugin-run metadata, the result-json `plugins_skipped` field, and the four cache modes
- [x] 5.2 USERMANUAL.md: `--refresh-cache` (when to use it vs `--no-cache`, poisoned-cache recovery), cache-flag mutual exclusion, and the skipped-plugins warning line; QUICKSTART.md: show the warning the `--disable-plugin presidio_pii` fast path now prints (reinforces reduced coverage)

## 6. Verification

- [x] 6.1 `ruff check` and `ruff format` clean; targeted test files pass locally (full suite in CI per container memory constraint)
- [x] 6.2 Sample-data validation: `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --refresh-cache` then a plain cached run — confirm findings match `../sample-datasets/docs/synthetic-sensitive-data.md`, no unexpected suppressions, and the cache round-trips; also run once with `--disable-plugin presidio_pii` to eyeball the warning line
- [x] 6.3 pii-expert review not required (no detection-logic changes) — confirm diff touches no rules/confidence; quality review of tests against the spec scenarios (each scenario has a corresponding test)
