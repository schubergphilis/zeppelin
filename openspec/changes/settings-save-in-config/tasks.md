## 1. Reproduce

- [ ] 1.1 (engine) Through the real `zeppelin interactive repo --org-config org` path (keys `3`, the presidio_pii panel, Enter on `technical_terms`, `a`, `newterm`, Enter, Enter, `s`): with an org layer adding `orgterm` and an empty repository file, the session list drops from 77 terms to `['newterm']`, and a restart loads 78. With a repository file listing `orgterm` and `repoterm`, the save writes `["repoterm", "newterm"]`.
- [ ] 1.2 (engine) Check the other additive lists (`technical_terms_exclude`, both `false_positive_hints` fields, `false_positive_hints_exclude`, `exclude_paths`) the same way with an entry that org and repository both list: the session list equals a fresh load and the file keeps every repository entry, so they are not affected.
- [ ] 1.3 (engine) Clear `structured_pii.pii_dataset_threshold`, Enter, `s`: the configuration holds `None` and the save fails with "Object of type 'NoneType' is not TOML serializable". The file is not truncated on this base.
- [ ] 1.4 (engine) Save with no changes under `--org-config` with an org layer that sets excludes, hints, `scan_history`, a threshold, a context-adjustment value, `plugins.enabled`, a plugin option and technical terms: the repository file keeps only its own `exclude_paths`, so the org leak does not reproduce on this base.

## 2. Move the save into `config.py`

- [ ] 2.1 (engine) Move the save helpers from `tui/settings.py` to `config.py` unchanged; add `save_repo_config` and `RepoConfigSave` (design Decision 1). `SettingsScreen.action_save` keeps the threshold check, the call and the notification.
- [ ] 2.2 (quality) `tests/test_config_save.py`: Textual-free tests for the save, its errors, failures at every write step, what a save keeps of a hand-written file, and a subprocess check that saving does not import `textual`. The serialiser unit tests in `tests/test_tui.py` import from `zeppelin.config`; nothing else in them changes.
- [ ] 2.3 (engine) Rename `allowlist._load_org_allow_file` to `load_org_allow_file` and `net_classify._EXCLUDED_NETWORKS` to `EXCLUDED_NETWORKS`; move `cli._clean_root` to `config.resolve_clean_root`. Separate commits.

## 3. Technical terms

- [ ] 3.1 (engine) `ZeppelinConfig.repo_list_entries`, filled by `load_config` (design Decision 2). The editor's "yours" section, the summary line, the edit callback and the save use it.
- [ ] 3.2 (quality) Key-driven tests through `zeppelin interactive`: adding a term under an org layer keeps the effective list equal to a restart and to what a plugin is configured with; a repository term the org also lists survives an edit; removing a repository term the org also lists keeps it effective; the summary counts it as yours. Fail on the unfixed code.

## 4. Empty inputs

- [ ] 4.1 (engine) Empty inline input resets to the default for thresholds and plugin `int`, `float` and `str` options; the placeholder says so (design Decision 3).
- [ ] 4.2 (quality) Key-driven tests: clear each option type (int, float, str, threshold), check the panel shows the default and the save succeeds; empty list and "no detectors" still save as empty lists. Fail on the unfixed code.

## 5. Docs

- [ ] 5.1 (quality) `docs/design/SETTINGS_SCREEN.md`, `docs/design/ARCHITECTURE.md`, `docs/USERMANUAL.md`.

## 6. Verification

- [ ] 6.1 (quality) `ruff check` and `ruff format --check` (CI-pinned version) on `src` and `tests`; targeted pytest files one at a time.
- [ ] 6.2 (quality) Real round trip: save from the screen (Pilot, real `zeppelin interactive` path), then `zeppelin scan` on the repository with and without `--org-config`.
- [ ] 6.3 (quality) No detection change: `pytest tests/test_corpus_regression.py` passes and the sample corpus scan is unchanged.
- [ ] 6.4 (quality) `openspec validate settings-save-in-config --strict`, archive, `openspec validate --specs`.
