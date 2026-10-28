## 1. Registry: detect unregistered plugin modules (engine)

- [x] 1.1 Add a `PluginRegistry` method (e.g. `unregistered_modules`) that walks `zeppelin.plugins`' on-disk modules via `pkgutil.iter_modules`, and returns those absent from `registry.available` — a stateless set difference, no new mutable state (design D1). Extract the "not a plugin module" exclusion (currently just `base`, hardcoded in `discover_plugins()`) into one shared module-level constant in `plugins/base.py` and have both `discover_plugins()` and this new method read it, so a future non-plugin helper module only needs excluding in one place. This implements `shared-plugin-system`'s new `plugin-registry-unregistered-modules` requirement.
- [x] 1.2 Unit-test it directly with `registry._plugins.pop(name)` / restore-in-`finally` (the pattern already used in `tests/test_scanner.py` around line 2834), not by patching `importlib.import_module`: `registry` is a process-wide singleton populated once at `conftest.py` import time, so a real plugin like `regex_pii` is already registered before any test runs, and patching its import afterward cannot un-register it. Cover: every module registered → empty set; a known module popped from `_plugins` → its name appears; `base` never appears.

## 2. Scanner: widen unknown-skip recording (engine)

- [x] 2.1 In `_load_plugins()` (`scanner.py`), merge `registry.unregistered_modules` into `skipped` as `PluginSkip(name=modname, reason="unknown")` on the default path (`plugins_enabled is None`).
- [x] 2.2 On the explicit-list path, merge the same set in, excluding names already flagged by the existing "listed but not found" loop (design D4) — no plugin gets two `PluginSkip` entries for the same reason.
- [x] 2.3 Confirm (by reading, not by guessing) that an opt-in plugin's (`default_enabled=False`) failed import is still recorded as `"unknown"` — the existing "don't record unenabled opt-ins" exclusion must not accidentally swallow this case.
- [x] 2.4 Bump `plugin-loading`/scanner-affecting plugin version fields if applicable — N/A here (no plugin's detection logic changes; this is scanner plumbing, not a plugin), but double check no cache-key assumptions break.

## 3. Human-readable label update (engine)

- [x] 3.1 In `models.py`, update `_SKIP_REASON_LABELS["unknown"]` from `"unknown plugin name"` to `"not found in the registry"` so the stderr warning and TUI banner read correctly for both a typo'd config name and a failed-import module. Also update `PluginSkip`'s class docstring, which still describes `"unknown"` as "listed in the enabled set but not found in the registry" — the same narrow phrasing the spec widened.
- [x] 3.2 Update `tests/test_models.py`'s `test_reason_label_maps_known_codes` and the `format_skipped_plugins` string-format test to expect the new label text.

## 4. CLI: surface `plugin_errors` (engine)

- [x] 4.1 Add a `format_plugin_errors` (or equivalent) helper analogous to `format_skipped_plugins`, rendering `ScanResult.plugin_errors` as a single stderr warning line.
- [x] 4.2 Wire it into the `scan` command in `cli.py` right after the existing `plugins_skipped` stderr warning, so both can appear as separate lines in the same run.
- [x] 4.3 Add a `plugin_errors` array to `build_result_json` (`result_json.py`): `[{"name": e.name} for e in result.plugin_errors]` — name only, no `message` (design D6: `result-json` must stay free of exception text, which can embed file paths). Additive, `SCHEMA_VERSION` unchanged.

## 5. Tests (quality)

- [x] 5.1 `tests/test_scanner.py`: simulate a failed-import module by popping a real registered plugin (e.g. `regex_pii`) from `registry._plugins` for the duration of the test (restore in `finally`) rather than patching `importlib.import_module` — `discover_plugins()` already ran at `conftest.py` import time, so import-patching after the fact cannot un-register an already-registered plugin. Cover: default-path scan records `PluginSkip(name, "unknown")` in `plugins_skipped`; explicit-list scan with an unlisted popped plugin also records it; a popped plugin that IS listed in `plugins_enabled` produces exactly one `PluginSkip` entry, not two; an opt-in (`default_enabled=False`) plugin popped the same way is still recorded `"unknown"` on both paths (closes task 2.3's manual check with an actual regression guard).
- [x] 5.2 `tests/test_scanner.py`: "nothing skipped on a default scan" still holds when every module imports cleanly (regression guard for the now-conditional invariant).
- [x] 5.3 `tests/test_cli.py`: `zeppelin scan` emits the plugin-errors stderr warning when `plugin_errors` is non-empty, in both terminal and `result-json` modes; no warning when empty; both the skipped-plugins and plugin-errors warnings appear together when both apply.
- [x] 5.4 `tests/test_cli.py` or a `result_json`-specific test file: `plugin_errors` field present and correctly shaped (`{"name": <str>}` only, no `message` key) in `result-json` output, `[]` when empty, `schema_version` stays `1`.
- [x] 5.5 `tests/test_allow_cleanup.py`: a failed-import module on the default path is treated as an anomalous absence by `_stale_refusals` (reuses existing `PluginSkip(reason="unknown")` handling — add a scenario using a module-derived skip rather than only a config-name-typo skip, to prove the widened source feeds the existing mechanism correctly).
- [x] 5.6 `tests/test_tui.py`: the scan-results screen's plugin-skip banner renders the updated `"unknown"` label ("not found in the registry") — the banner calls `format_skipped_plugins`, which reads the same shared `_SKIP_REASON_LABELS` the CLI stderr warning uses, so it changes text even though no TUI change is proposed.
- [x] 5.7 Run the targeted test files above (not the full suite — this container OOMs on it); let CI run the full suite.

## 6. Documentation (quality)

- [x] 6.1 Update `docs/design/ARCHITECTURE.md`: the `PluginSkip`/`"unknown"` description and the `plugin_errors` section — note it is now surfaced by the `scan` command (stderr + result-json), not diagnostic-only.
- [x] 6.2 Update `docs/USERMANUAL.md` if it documents the skipped-plugins warning or result-json fields, to mention `plugin_errors` and the widened `"unknown"` reason.

## 7. Review (pii-expert)

- [x] 7.1 Review the uniform "every unregistered module is `unknown`" decision (design D2) for false-negative risk in `zeppelin clean`'s evidence floor: confirm this can only make stale-removal MORE conservative (never removes an entry that should have been removed, at worst retains one that could have gone), consistent with "when in doubt, flag it." — **Confirmed** by pii-expert: skip recording is append-only, refusals are append-only, and new "unknown" skips never enter the `not_enabled`/`"config"` set, so the change can only shrink the stale-removal set, never widen it. See design.md D3 for a sharper statement of the filename/`.name` divergence risk this review also surfaced (pre-existing, out of scope to fix here).

## 8. Verification

- [x] 8.1 `ruff check` and `ruff format` clean on all touched source/test files.
- [x] 8.2 Ran `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache --disable-plugin gitleaks` (gitleaks binary unavailable in this container, unrelated to this change) on this branch and on the pre-change commit (via `git stash`): `findings`, `counts`, `counts_by_category`, and `counts_by_rule` are byte-identical between the two runs. `plugins_skipped`/`plugin_errors` are empty in both — no plugin fails to import in this environment.
