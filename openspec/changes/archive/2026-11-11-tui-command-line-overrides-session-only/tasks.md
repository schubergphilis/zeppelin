## 1. Reproduce

- [x] 1.1 (engine) List every option of `zeppelin interactive` / `zeppelin ui` and check which change the configuration the settings screen sees: `--enable-plugin` and `--disable-plugin` do; `PATH` and `--org-config` are layers the save already handles; `--exclude`, `--no-default-excludes`, `--no-cache`, `--refresh-cache`, `--cache-readonly` and `--scan-history` are rejected with "No such option"; `load_config` reads no environment variables.
- [x] 1.2 (engine) Reproduce through the real binary in a pseudo-terminal: a repository file with only `exclude_paths`, `zeppelin interactive repo --disable-plugin presidio_pii --disable-plugin gitleaks`, `3`, `s`. Verify the file gains `plugins.enabled` without the two plugins.

## 2. Override object and session split

- [x] 2.1 (engine) Add `CommandLineOverrides` to `src/zeppelin/config.py` with `plugins_enabled()`, `apply_to()` and `applied()` (design Decision 1). Replace `_apply_plugin_overrides` in `cli.py`; `scan` uses `apply_to`.
- [x] 2.2 (engine) `_launch_tui` passes the overrides to `ZeppelinApp` instead of applying them. `ZeppelinApp` holds `file_config` and `config` and gets `set_file_config()`; the main menu opens Settings on `file_config`; `SettingsScreen.action_save` calls `set_file_config` (design Decision 2).
- [x] 2.3 (engine) Session markers on the plugins list and the plugin panel, and the flags line on the plugins list (design Decision 4).

## 3. Tests

- [x] 3.1 (quality) `TestCommandLinePluginFlagsAreNotSaved` in `tests/test_tui.py`, key-driven through the real `zeppelin interactive` path: an untouched save is byte-identical for four flag combinations with and without an org layer, and a reload without flags gives the layers' plugin set; a repository `plugins.enabled` list is kept; no repository file gets no `[plugins]` table; a scan after a save honours the flags (with and without org); editing `regex_pii` under `--disable-plugin gitleaks`; switching the flagged plugin off and an opt-in plugin on; markers on the list and the panel; no marker for a flag without effect. Verify against the base branch: 19 of 21 fail; the two that pass are the org cases with `--disable-plugin gitleaks`, where the org layer already drops gitleaks.
- [x] 3.2 (quality) Adapt `TestUiPluginControl` in `tests/test_cli.py`: the configuration handed to the app carries no flag provenance, and the effective configuration is `cli_overrides.applied(config)`.
- [x] 3.3 (quality) After review: `TestCommandLinePluginFlagsApplyToSession`, with the first scan of a session (no save) under `--disable-plugin gitleaks --enable-plugin test_plugin` asserting plugins run and skipped with reason, plus the "Command-line flags for this session" line and its absence without flags (design Decision 5). Verify against a full copy of the tree with `ZeppelinApp.__init__` changed to `self.config = config`: the first-scan test fails (`'gitleaks' not in [... 'gitleaks' ...]`); it passes on the fix.

## 4. Docs

- [x] 4.1 (quality) `docs/design/SETTINGS_SCREEN.md`: new section 4.6 (command-line overrides are never saved) and section 5 (in-memory model with `file_config` and `config`).
- [x] 4.2 (quality) `docs/design/ARCHITECTURE.md`: a paragraph under "Saving from the TUI settings screen".
- [x] 4.3 (quality) `docs/USERMANUAL.md`: "Controlling plugins at runtime" and the settings-screen section; `docs/QUICKSTART.md`: one sentence in the settings section.

## 5. Verification

- [x] 5.1 (quality) `ruff check` and `ruff format --check` over `src` and `tests` (CI-pinned version); `pytest tests/test_tui.py tests/test_tui_sort.py` (571 passed) and `pytest tests/test_cli.py tests/test_config.py tests/test_scanner.py` (710 passed).
- [x] 5.2 (quality) Real binary in a pseudo-terminal after the fix: the reproduction from 1.2 leaves the file unchanged, and the plugins list shows the markers and the flags line.
- [x] 5.3 (quality) Confirm detection is unaffected: no file under `src/zeppelin/plugins/` changed, so no plugin `version` bump is required. Run `zeppelin scan <sample-datasets>/synthetic-sensitive-data/ --no-cache --format json --non-interactive` (the corpus normally at `../sample-datasets/`; in this environment it was in the home directory) on the base branch and on this change, without flags and with `--disable-plugin gitleaks --enable-plugin test_plugin`. Without flags both report TLP RED with 705 findings, with the same findings (gitleaks reports them in a different order between runs) and the same other fields. With flags both report TLP RED with 694 findings and identical JSON. Stderr is identical in both cases. No pii-expert review was needed, since no detection rule or confidence value changed.
- [x] 5.4 (quality) `openspec validate --specs` passes, and this change validates with `--strict`.
