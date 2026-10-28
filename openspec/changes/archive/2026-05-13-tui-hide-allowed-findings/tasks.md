## 1. Config plumbing (engine)

- [x] 1.1 Add a `TuiConfig` dataclass and a `tui: TuiConfig` field on the top-level `ZeppelinConfig` in `src/zeppelin/config.py` with `hide_allowed_after_action: bool = True`.
- [x] 1.2 Parse `[tui]` from `.zeppelin.toml` in `config.py` — recognise `hide_allowed_after_action`, raise a configuration error with the file path on unknown keys or wrong types.
- [x] 1.3 Wire the new section into the layered merge so org → repo override happens field-by-field, matching the existing nested-section behaviour for `[thresholds]`.
- [x] 1.4 Add the `[tui]` section to the example config in `docs/design/ARCHITECTURE.md` and to the user manual configuration reference.

## 2. Allow-list re-resolve entry point (engine)

- [x] 2.1 Extract or expose a callable in `src/zeppelin/allowlist.py` (or `scanner.py`) that takes `(findings, repo_root, org_config_dir)` and returns the list with `allowed`, `allow_reason`, `allow_source` re-applied. Reuse the same code path the full scan uses; do not duplicate matching logic.
- [x] 2.2 Confirm the entry point reloads `.zeppelin-allow` files from disk on every call (no in-memory caching of allow entries) so writes performed by the TUI take effect immediately.
- [x] 2.3 Verify it does not touch the scan cache — add a unit test that asserts `.zeppelin-cache.json` mtime is unchanged across a re-resolve call.

## 3. TUI scan-results refresh (quality + engine)

- [x] 3.1 In `src/zeppelin/tui/screens.py`, hold the unfiltered finding list as the source of truth and derive the rendered rows from a view filter that respects `hide_allowed`.
- [x] 3.2 Add a `_refresh_after_allowlist_write()` method on the scan-results screen that calls the re-resolve entry point from §2.1, recomputes summary counts from the unfiltered list, redraws the table, and applies the cursor preservation rule.
- [x] 3.3 Wire `_refresh_after_allowlist_write()` into the success paths of `action_allow_list` (single `a`) and `action_allow_list_bulk` (bulk `A`) in `src/zeppelin/tui/allowlist_ops.py` / `screens.py`.
- [x] 3.4 Implement cursor preservation: choose the first remaining visible row whose original-list index is `>= previous_cursor_finding.index`; fall back to the last visible row; move focus off the table when empty.
- [x] 3.5 Ensure the existing `r` (rescan) binding still triggers the full pipeline — do not let the re-resolve replace it.

## 4. TUI hide-allowed view mode (quality + engine)

- [x] 4.1 Add a `Binding("h", "toggle_hide_allowed", "Toggle Hidden Allowed", show=False, priority=True)` to the scan-results screen's `BINDINGS` list.
- [x] 4.2 Implement `action_toggle_hide_allowed()` — flip the in-session `hide_allowed` flag, redraw the table, update the header indicator, leave config files untouched.
- [x] 4.3 Initialise the in-session `hide_allowed` flag from `config.tui.hide_allowed_after_action` on screen mount.
- [x] 4.4 Render a header indicator showing `Allowed: hidden` or `Allowed: shown` and update it on every toggle and every refresh.

## 5. Tests (quality)

- [x] 5.1 Config tests: default value, explicit `false`, wrong type raises, unknown key raises, org-only set propagates when repo unset (in `tests/test_config.py` or equivalent module).
- [x] 5.2 Allow-list re-resolve tests: re-running on an in-memory finding list updates `allowed` correctly for both exact-match and rule-scoped wildcard entries, without touching the scan cache file.
- [x] 5.3 TUI tests using Textual's `Pilot`: single `a` action hides the row when `hide_allowed=true`, bulk `A` hides every selected row in one redraw, `h` toggles visibility without writing to disk, header indicator updates, cursor lands on the next row, cursor falls back when bulk-allowing the tail, focus moves off the table when the list empties.
- [x] 5.4 Negative test: pressing `h` on the menu screen does nothing (binding not active outside scan-results).
- [x] 5.5 Regression: pressing `r` after a successful in-memory re-resolve still triggers a full pipeline rescan.

## 6. Documentation (quality)

- [x] 6.1 Update `docs/USERMANUAL.md` interactive mode section: list the new `h` binding, describe the hide-allowed view, document `[tui] hide_allowed_after_action`.
- [x] 6.2 Update `docs/QUICKSTART.md` if it references the interactive screen or its keybindings.
- [x] 6.3 Update `docs/design/ARCHITECTURE.md` to mention the TUI's in-memory allow-list re-resolution path as distinct from `[Allow-list check]` in the scan pipeline (one sentence is enough).

## 7. Verify (quality)

- [x] 7.1 Run `ruff check` and `ruff format` on every modified file; resolve any findings.
- [x] 7.2 Run the full test suite (`pytest`) and confirm green.
- [x] 7.3 Manual TUI smoke test on a small repo: scan, allow-list a single finding (row disappears), allow-list a bulk selection (rows disappear together), toggle `h` (rows return with `[accepted]`), press `r` (full rescan still works).
- [x] 7.4 Run detection against the sample dataset with no cache to confirm no regression in scanning behaviour: `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` and compare against `../sample-datasets/docs/synthetic-sensitive-data.md`. (No detection logic changed in this change, so no diff is expected — this is a guard against accidental coupling.)
