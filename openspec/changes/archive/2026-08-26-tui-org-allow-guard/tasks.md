## 1. Implementation (engine)

- [x] 1.1 In `src/zeppelin/tui/screens.py`'s `_load_and_populate` (on `AllowListManagementScreen`), resolve the org config directory via `getattr(self.app, "_org_config_dir", None)` and, when present, exclude its own `.zeppelin-allow` file — identified by resolved file path, not by subtree pattern — from `self._entries` after `load_allow_entries(self.scan_path)`. Mirror the shape of `src/zeppelin/cli.py`'s `org_allow_file` resolved-path filter in the `clean --org-config` path.
- [x] 1.2 Check every other place `AllowListManagementScreen` repopulates `self._entries` from disk (e.g. any rescan path feeding back into `_load_and_populate`) picks up the same exclusion rather than reintroducing it after a rescan.

## 2. Tests (quality)

- [x] 2.1 Add a test: an org config directory nested inside the scanned path, with a `.zeppelin-allow` entry that matches a finding — assert the entry appears only in the org-level-allow-entries section (`_org_row_keys`/`OrgAllowEntry`) and that no entry in `self._entries` has that file as its `source_file`.
- [x] 2.2 Add a test for the same assertion when `--org-config` points at the exact same directory as the scanned path.
- [x] 2.3 Add a test: a separate `.zeppelin-allow` nested in a subdirectory of the org config directory (not the org directory's own top-level file) still loads as an ordinary local entry, editable as usual.
- [x] 2.4 Add a test with no `--org-config` supplied at all, confirming a `.zeppelin-allow` anywhere under the scan path still loads as a local entry exactly as before (no regression to the no-org-config path).
- [x] 2.5 Confirm (via existing or a new assertion) that with the fix in place, `action_delete_entry` has no path left in these scenarios that can write to the org config's own `.zeppelin-allow` file.
- [x] 2.6 Add a test: a nested or root-coincident org config directory's `.zeppelin-allow` entry that matches no finding in the current scan — assert it appears in neither the local rows nor the org-level-allow-entries section, matching the pre-existing visibility rule for non-matching org entries in the non-nested case (`collect_org_entries` only surfaces entries whose finding has `allow_source == ORG_FILE`; see delta spec scenario "an org entry that matches no finding this scan is absent from both sections when nested").

## 3. Docs check (quality)

- [x] 3.1 Check `docs/USERMANUAL.md`'s allow-list management screen section and `docs/design/ARCHITECTURE.md` for any statement about the TUI and nested/coincident `--org-config` layouts. No user-visible behavior is changing — the screen already documents org entries as read-only — so update only if a doc passage would otherwise mislead the reader.

## 4. Verification (quality, engine)

- [x] 4.1 Run `ruff check` and `ruff format` on changed files.
- [x] 4.2 Run the targeted test files covering the allow-management screen and allow entry loading (e.g. `tests/test_tui.py`, `tests/test_allowlist_ops.py`, `tests/test_allow_cleanup.py` as relevant) locally rather than the full suite.
- [x] 4.3 Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` as a regression sanity check. This change has no detection-logic impact (no plugin, rule, or confidence change), so no output difference is expected — this only confirms the change hasn't broken the scan pipeline the TUI depends on.
