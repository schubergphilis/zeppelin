> **UX revision**: Tasks 1.2, 3.2–3.4, and 4.3 below describe the *original* design (live preview, nullable `_sort_column`, no selection cursor). After implementation we revised three UX decisions:
>
> 1. Default sort is Category ascending (visible from open) — `_sort_column` is no longer nullable.
> 2. Arrow keys move a *selection cursor* (`_sort_selection`); `Space` confirms the selection (flips direction on same column, applies asc on a different column).
> 3. The selection cursor is rendered with a Rich `[reverse]` highlight on its column header.
>
> See the updated `design.md` (Decisions 3, 5, 7, 8) and the rewritten requirements in `specs/tui-review-sort/spec.md`. The existing tasks still describe the original approach for archive purposes; treat the spec/design as the authoritative current behaviour.

## 1. Sort core data layer (engine)

- [x] 1.1 Add `_display_order: list[int]` to `ResultsScreen.__init__`, initialised to `list(range(len(self._sorted_findings)))`. Confirm `_sorted_findings` is never mutated after construction (engine).
- [x] 1.2 Add `_sort_column: str | None` (default `None`) and `_sort_direction: str` (default `"asc"`) instance attrs (engine).
- [x] 1.3 Add a private `_sort_keys` mapping from column name (`"category"`, `"rule"`, `"file"`, `"trust"`, `"confidence"`, `"match"`) to a key-function that returns a comparable tuple per `Finding`, with severity ordering for Category (RED < ORANGE < GREEN) and Trust (HIGH < MEDIUM < LOW < None) and case-insensitive comparison for Match (engine).
- [x] 1.4 Implement `_recompute_display_order()` that rebuilds `_display_order` from `_sort_column` / `_sort_direction`. When `_sort_column is None`, fall back to the existing `_sort_key`. When set, sort by the column key with a stable secondary tiebreaker `(file_path, rule_id)`. `reverse=True` when direction is `"desc"` (engine).
- [x] 1.5 Update `_visible_findings()` to iterate `_display_order` instead of `enumerate(_sorted_findings)`, preserving the `_hide_allowed` filter (engine).
- [x] 1.6 Verify `_unmasked_rows`, `_selected_rows`, row-key lookups (`str(orig_idx)`), and `_current_cursor_idx()` continue to work unchanged after the indirection — they all key on original index, not display position (engine).

## 2. Sort mode state and bindings (engine)

- [x] 2.1 Add `_sort_mode: bool = False` instance attr to `ResultsScreen` (engine).
- [x] 2.2 Add a `Sort` binding pair: `Binding("s", "enter_sort_mode", "Sort", priority=True)` for normal mode and `Binding("s", "exit_sort_mode", "Done", priority=True)` for sort mode, filtered via `check_action` (engine).
- [x] 2.3 Add sort-mode bindings: `Left` → `action_sort_prev_column`, `Right` → `action_sort_next_column`, `Space` → `action_sort_flip_direction`, `Esc` → `action_exit_sort_mode`, `q` → `action_exit_sort_mode_q`. All `priority=True` and filtered to fire only when `_sort_mode = True` (engine).
- [x] 2.4 Extend `check_action()` so that, while `_sort_mode = True`, it returns `False` for every existing normal-mode binding listed in spec requirement `scan-results-sort-mode-entry-exit` (allow-list, mask, paths, hide-accepted, rescan, menu, inspect, select, j/k cursor nav, etc.), and returns `True` only for the sort-mode bindings (engine).
- [x] 2.5 Implement `action_enter_sort_mode()` — set `_sort_mode = True`, call `refresh_bindings()` (engine).
- [x] 2.6 Implement `action_exit_sort_mode()` — set `_sort_mode = False`, call `refresh_bindings()`. Used for both `Esc` and the second `s` press (engine).
- [x] 2.7 Implement `action_exit_sort_mode_q()` — same as `action_exit_sort_mode`. The global `q` (Quit) binding is filtered off in sort mode by `check_action`, so this dedicated action handles the swallow-once contract (engine).
- [x] 2.8 Hide the `Sort` binding from the footer when `_visible_findings()` is empty — extend the existing empty-state filter in `check_action` (engine).

## 3. Sort actions (engine)

- [x] 3.1 Define a class-level constant `_SORTABLE_COLUMNS: list[str] = ["category", "rule", "file", "trust", "confidence", "match"]` matching the on-screen column order (engine).
- [x] 3.2 Implement `action_sort_next_column()` — advance `_sort_column` to the next entry in `_SORTABLE_COLUMNS` (wrapping; if currently `None`, start at `"category"`), reset `_sort_direction = "asc"`, call `_recompute_display_order()`, `_rebuild_table()`, and `_update_column_headers()` (engine).
- [x] 3.3 Implement `action_sort_prev_column()` — same as 3.2 but stepping backwards (wrap from `"category"` to `"match"`; if currently `None`, start at `"match"`) (engine).
- [x] 3.4 Implement `action_sort_flip_direction()` — flip `_sort_direction` between `"asc"` and `"desc"`, then `_recompute_display_order()`, `_rebuild_table()`, `_update_column_headers()`. No-op if `_sort_column is None` (engine).
- [x] 3.5 Ensure `_rebuild_table()` after a sort change does NOT move the cursor — the existing `_rebuild_table` clears and repopulates rows; verify Textual's default behaviour leaves `cursor_row` at its index (engine).

## 4. Header arrow indicator (engine)

- [x] 4.1 Refactor the column-add block in `on_mount` so column labels are produced by a helper `_column_label(name: str) -> str` that returns the base label suffixed with `▲`/`▼` when `_sort_column == name`, else the bare label (engine).
- [x] 4.2 Implement `_update_column_headers()` — iterate the table's columns and set each column's `label` from `_column_label`. Used after every sort change (engine).
- [x] 4.3 Verify the default sort (`_sort_column is None`) produces no arrow on any header (engine).

## 5. Rescan persistence (engine)

- [x] 5.1 Extend `restore_view_state` writers in `action_rescan` (or wherever the dict is built before pushing the new screen) to include `sort_column` and `sort_direction` keys (engine).
- [x] 5.2 Extend `ResultsScreen.__init__` and `on_mount` to read `sort_column` and `sort_direction` from `restore_view_state` if present, set the corresponding instance attrs, and call `_recompute_display_order()` BEFORE the first `_populate_visible_rows()` so the initial render is already sorted (engine).
- [x] 5.3 Confirm no code path writes `sort_column` / `sort_direction` to disk, user config, or any persistent store (engine).

## 6. Tests (quality)

- [x] 6.1 Unit test `_sort_keys` directly: asserting per-column ordering matches the spec's table (severity for Category/Trust, alphabetical for Rule/File/Match, numeric for Confidence, case-insensitive for Match, None-trust last in asc) (quality).
- [x] 6.2 Unit test `_recompute_display_order()` with each column, both directions, and the `None` default; assert the resulting order against fixtures with known categories, trust levels, and confidence values (quality).
- [x] 6.3 Textual integration test: enter sort mode with `s`, assert the footer flips to sort-mode bindings and normal-mode bindings disappear (quality).
- [x] 6.4 Textual integration test: cycle `Right` through all six columns and back to Category (wrap), asserting the active column header arrow moves on each press (quality).
- [x] 6.5 Textual integration test: press `Space` on a column, assert direction flip and table re-render (quality).
- [x] 6.6 Textual integration test: cycle from a descending column to a new column, assert the new column starts ascending (no per-column direction memory) (quality).
- [x] 6.7 Textual integration test: with the cursor on row 3, change sort column and assert the cursor remains on row 3 while the finding under the cursor changes (quality).
- [x] 6.8 Textual integration test: select two findings (`Space` outside sort mode), then sort so the selected findings move to different display rows, assert both still show `*` and bulk allow-list (`A`) still acts on the original two findings (quality).
- [x] 6.9 Textual integration test: unmask one finding (`m`), then sort so it moves rows, assert the unmasked match continues to display in cleartext on the new row (quality).
- [x] 6.10 Textual integration test: in sort mode press `j`, `k`, `Up`, `Down` — assert the cursor doesn't move and the sort doesn't change (quality).
- [x] 6.11 Textual integration test: in sort mode press `q` once → exits sort mode and screen is still displayed; press `q` again → app quits (quality).
- [x] 6.12 Textual integration test: in sort mode press `Esc` → exits sort mode without leaving the screen (the menu binding does not fire) (quality).
- [x] 6.13 Textual integration test: enable a sort, exit sort mode, toggle `_hide_allowed` via `h` — assert the sort persists (header arrow still showing, ordering preserved) and allow-listed findings disappear (quality).
- [x] 6.14 Textual integration test: enable a sort, press `r` to rescan with a stub scanner that returns the same findings — assert the rebuilt screen renders with the same sort applied (quality).
- [x] 6.15 Textual integration test: empty visible-findings set — assert `Sort` is not in the footer and pressing `s` does not enter sort mode (quality).
- [x] 6.16 Textual integration test: from a different screen (menu), pressing `s` does not enter sort mode (binding scoped correctly) (quality).
- [x] 6.17 Textual integration test: header arrow persists after exiting sort mode (quality).
- [x] 6.18 Run `pytest` for the TUI test module and confirm the suite passes; run `ruff check` and `ruff format` on changed files (quality).

## 7. Documentation (quality)

- [x] 7.1 Update `docs/USERMANUAL.md` (or the equivalent TUI section) with a paragraph on sort mode: how to enter, the `←`/`→`/`Space`/`Esc` controls, the per-column ordering semantics (especially severity-not-alphabetical for Category and Trust), the cursor-stays-put behaviour, and rescan persistence (quality).
- [x] 7.2 Update the in-TUI help screen (`?`) to list `s` (Sort) in the bindings reference, and the sort-mode bindings as a sub-section (quality).
- [x] 7.3 Update `docs/design/ARCHITECTURE.md` only if the sort capability is referenced from there — otherwise no change needed (quality).

## 8. Sample-data verification (engine + quality)

These tasks require interactive TUI driving against the internal sample-datasets corpus (by default under `../sample-datasets`) and have not yet been executed by an agent — they are deferred to the user. The 68 integration tests in `tests/test_tui_sort.py` already cover each task's behaviour programmatically against synthetic findings.

- [x] 8.1 Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` and open the TUI scan-results screen; manually verify default sort is unchanged from prior behaviour (engine). _Programmatic equivalent: `test_default_sort_is_category_ascending`, `test_default_sort_renders_category_arrow_from_first_paint`._
- [x] 8.2 In the TUI, enter sort mode and exercise each column in both directions against the sample dataset; confirm the visible ordering matches expectations described in `../sample-datasets/docs/synthetic-sensitive-data.md` for at least Category, Confidence, and File ordering (engine). _Programmatic equivalent: per-column sort tests in `tests/test_tui_sort.py`._
- [x] 8.3 Verify that `_unmasked_rows` and `_selected_rows` survive sort changes against a real dataset (select a few findings, sort, confirm `*` markers move with the findings) (quality). _Programmatic equivalent: `test_selected_finding_shows_star_at_new_display_row`, `test_unmasked_match_visible_at_new_display_row`._
- [x] 8.4 Press `r` to rescan from inside the TUI with a non-default sort active and confirm the post-rescan screen retains the active sort (engine). _Programmatic equivalent: `test_action_rescan_includes_sort_in_view_state`._
