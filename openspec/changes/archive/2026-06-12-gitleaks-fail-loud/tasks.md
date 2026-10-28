# Tasks: gitleaks-fail-loud

## 1. Plugin: fail loud on every non-completion path

- [x] 1.1 In `src/zeppelin/plugins/gitleaks.py`, import `PluginInitError` and `PluginExecutionError` from `zeppelin.plugins.base`; in `scan()` raise `PluginInitError` (plugin name "gitleaks") instead of `return []` when `shutil.which` finds no binary (cannot start), with a message including install guidance and the `--disable-plugin gitleaks` opt-out
- [x] 1.2 In `_run_scan()`, raise `PluginExecutionError` (plugin name "gitleaks") instead of `return []` for: `TimeoutExpired` (timeout message), the generic `except` (unexpected subprocess error), and `returncode > 1` (include the exit code and stderr) — the tool started but did not complete. Leave exit 0/1 and the missing-report-after-0/1 path returning findings/`[]` unchanged

  Depends on sibling task 1.4 (the `FatalPluginError` / `PluginExecutionError` family must exist in `plugins/base.py` first).
- [x] 1.3 Bump `GitleaksPlugin.version` `0.1.1` → `0.2.0` (behavior change)

## 2. CLI message wording

- [x] 2.1 In `src/zeppelin/cli.py`, change `_exit_plugin_init_error` prefix from `failed to initialize:` to `failed:` so the line reads correctly for runtime failures as well as init failures (applies to all plugins)

## 3. CI composite action

- [x] 3.1 In `.github/actions/scan/action.yml`, extend the scan step's `DISABLE_ARGS` logic: when `inputs.gitleaks != 'true'`, append `--disable-plugin gitleaks` (mirror the existing presidio handling)

## 4. Tests

- [x] 4.1 `tests/test_gitleaks_plugin.py`: convert the four graceful-skip tests to assert a fatal error is raised — binary-not-found → `PluginInitError`; exit code > 1, timeout (`TimeoutExpired`), unexpected subprocess error (`OSError`) → `PluginExecutionError`; verify plugin name "gitleaks" and a meaningful message substring. Keep/confirm exit 0 (clean → `[]`), exit 1 (findings), and missing-report-after-0/1 (→ `[]`) as non-raising completions
- [x] 4.2 `tests/test_cli.py`: update the existing init-error message assertion to the new `failed:` wording; add a test that a scan with gitleaks enabled but binary absent exits non-zero with the one-line message (mock `shutil.which` → None). Confirm `--disable-plugin gitleaks` lets the scan complete

## 5. Documentation

- [x] 5.1 QUICKSTART.md and USERMANUAL.md: state that gitleaks (like presidio) fails the scan if its binary is missing — install gitleaks or run `--disable-plugin gitleaks`; there is no silent-skip. Mention the action's `gitleaks: false` input wires the disable automatically

## 6. Verification

- [x] 6.1 `ruff check` / `ruff format` clean; run targeted `pytest tests/test_gitleaks_plugin.py tests/test_cli.py -q` (not the full suite — container OOM)
- [x] 6.2 Sample-data validation with gitleaks NOT installed: confirm the default scan now exits non-zero with the friendly gitleaks message, and that `--disable-plugin gitleaks` completes with the skipped-plugin warning from the sibling change. Confirm no detection regression on the plugins that do run
- [x] 6.3 Confirm this change's spec deltas stay limited to `plugins-gitleaks` + `ci-scan-action` (the fatal-error taxonomy is consumed from the sibling change, not redefined here) — no overlap with the sibling change's spec surfaces
