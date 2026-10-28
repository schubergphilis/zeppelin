## 1. Config plumbing (engine)

- [x] 1.1 Add a `hide_low_trust: bool = False` field to `TuiConfig` in `src/zeppelin/config.py`. Default is `False` (LOW-trust findings are visible unless the user opts in).
- [x] 1.2 Add `"hide_low_trust"` to `_TUI_KNOWN_KEYS` in `src/zeppelin/config.py` so the strict-key validator accepts it.
- [x] 1.3 Extend the `[tui]` parsing block in `config.py` (alongside the existing `hide_allowed_after_action` parsing) to read `hide_low_trust`, validate the type is `bool`, and raise `ZeppelinConfigError` with the source path on type mismatch.
- [x] 1.4 Confirm the existing layered-merge code path covers the new field with no changes (it operates field-by-field on the dataclass and does not need awareness of which fields exist).
- [x] 1.5 Update the `[tui]` example block in `docs/design/ARCHITECTURE.md` and the user manual configuration reference to include `hide_low_trust`.

## 2. TUI scan-results filter (engine + quality)

- [x] 2.1 In `src/zeppelin/tui/screens.py`, add `self._hide_low_trust: bool = config.tui.hide_low_trust` in `ScanResultsScreen.__init__` (next to the existing `self._hide_allowed`).
- [x] 2.2 Update `_visible_findings()` so a finding is rendered iff `(not self._hide_allowed or not f.allowed) and (not self._hide_low_trust or f.trust_level != TrustLevel.LOW)`. Keep the `(original_index, finding)` tuple shape so cursor preservation continues to work.
- [x] 2.3 Confirm `_populate_visible_rows`, `_rebuild_table`, `_refresh_all_rows`, and `_restore_cursor` need no changes — they all read from `_visible_findings()` and remain agnostic to which filter produced the result.

## 3. TUI hide-low-trust view mode (engine + quality)

- [x] 3.1 Add a binding pair to the scan-results screen `BINDINGS`:
  - `Binding("l", "toggle_hide_low_trust", "Show low-trust", priority=True)`
  - `Binding("l", "toggle_hide_low_trust_off", "Hide low-trust", priority=True)`
- [x] 3.2 Implement `action_toggle_hide_low_trust()` mirroring `action_toggle_hide_allowed`: capture `previous_index = self._current_cursor_idx()`, flip `self._hide_low_trust`, call `_rebuild_table()`, `_refresh_status_bar()`, `refresh_bindings()`, then `_restore_cursor(previous_index)`. Never write to disk, never re-run plugins, never touch the cache.
- [x] 3.3 Alias `action_toggle_hide_low_trust_off = action_toggle_hide_low_trust` so both binding labels route to the same handler.
- [x] 3.4 Extend `check_action` to emit the correct label for the binding pair:
  - `toggle_hide_low_trust` returns `True` when `self._hide_low_trust is True` (label `"Show low-trust"`)
  - `toggle_hide_low_trust_off` returns `True` when `self._hide_low_trust is False` (label `"Hide low-trust"`)
- [x] 3.5 Confirm `_EMPTY_TABLE_HIDDEN` does NOT include `toggle_hide_low_trust` or `toggle_hide_low_trust_off` — the user must be able to toggle the filter off when the table is empty as a result of the filter.

## 4. Status-bar indicator (engine + quality)

- [x] 4.1 Update `_build_status_text()` to append a `Low-trust: hidden` / `Low-trust: shown` token after the existing `Allowed: ...` token, using the same `\u2502` (`|`) separator as the existing indicator.
- [x] 4.2 Confirm every code path that calls `_refresh_status_bar()` still writes the new combined indicator (the helper rebuilds the full string each time, so no per-callsite changes should be needed).

## 5. Tests (quality)

- [x] 5.1 Config tests in `tests/test_config.py`: default value (`False`), explicit `true` accepted, explicit `false` accepted, wrong type raises `ZeppelinConfigError` with the source path, `tui.hide_low_trust` set in org config propagates when repo config does not override it, `tui.hide_low_trust` and `tui.hide_allowed_after_action` set together both round-trip correctly.
- [x] 5.2 TUI tests using Textual's `Pilot` covering:
  - Default render shows LOW-trust rows when config default is used.
  - `[tui] hide_low_trust = true` hides LOW-trust rows on initial mount.
  - Pressing `l` flips the view; status bar updates from `Low-trust: shown` to `Low-trust: hidden` (or vice versa) synchronously.
  - Pressing `l` does not write to any file on disk (verify `.zeppelin.toml` mtime unchanged).
  - Pressing `l` then `l` returns to the original view with the same finding count.
  - Cursor lands on the first remaining visible row whose original index is `>= previous` after a toggle; falls back to the last visible row when no such row exists.
- [x] 5.3 Filter-composition tests:
  - `hide_allowed=true, hide_low_trust=true` shows only non-allowed, non-LOW findings.
  - `hide_allowed=true, hide_low_trust=false` matches today's behaviour for the `h`-only case.
  - `hide_allowed=false, hide_low_trust=true` shows allowed findings AND non-LOW non-allowed findings; LOW-trust rows are hidden regardless of allow state.
  - Toggling `h` and `l` independently produces the four-state cross product correctly.
- [x] 5.4 Empty-table tests:
  - Scenario where every finding is LOW-trust and the user enables `hide_low_trust` — the table becomes empty, the empty-state footer rule kicks in (`Inspect`, `Select`, etc. removed), but `Show low-trust` remains in the footer.
  - Pressing `l` from the empty-state footer restores the table.
  - Combined: every finding is allow-listed AND/OR LOW-trust, and both filters are on — empty table, both `Show accepted` and `Show low-trust` remain available.
- [x] 5.5 Negative tests:
  - Pressing `l` on the menu screen does nothing (binding scoped to scan-results).
  - Pressing `l` on the allow-list-management screen does nothing.
- [x] 5.6 Regression: TLP score in `result.tlp_level` is unchanged whether the filter is on or off — the filter is purely a render concern and `_classify` is unaffected. Verify by toggling `l` and asserting the status-bar TLP token does not change.

## 6. Documentation (quality)

- [x] 6.1 Update `docs/USERMANUAL.md` interactive mode section: list the new `l` binding, explain that it hides findings whose trust level is `LOW` (i.e. those that are reported but do not affect TLP classification), and document the `[tui] hide_low_trust` config option. Cross-reference the `Trust` column documentation so users understand what `LOW` means.
- [x] 6.2 Update `docs/QUICKSTART.md` if it lists the interactive-mode keybindings.
- [x] 6.3 Update `docs/design/ARCHITECTURE.md` `[tui]` example to include the new key. Add one sentence in the section that describes `_classify` noting that the TUI offers a view-mode toggle to hide LOW-trust findings, distinct from the `_classify` participation rule.

## 7. Verify (quality)

- [x] 7.1 Run `ruff check` and `ruff format` on every modified file; resolve any findings.
- [x] 7.2 Run the full test suite (`pytest`) and confirm green.
- [x] 7.3 Manual TUI smoke test on a small repo with a mix of `CONFIRMED`, `REVIEW`, and `LOW`-trust findings: scan, press `l` (LOW rows disappear, status bar shows `Low-trust: hidden`), press `l` again (rows return), combine with `h` in all four states and confirm the table contents match expectations.
- [x] 7.4 Run detection against the sample dataset with no cache to confirm no regression in scanning behaviour: `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` and compare against `../sample-datasets/docs/synthetic-sensitive-data.md`. (No detection logic changed in this change, so no diff is expected — guard against accidental coupling.)
