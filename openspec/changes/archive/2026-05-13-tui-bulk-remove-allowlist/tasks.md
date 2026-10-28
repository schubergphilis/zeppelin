## 1. Selection state plumbing (engine)

- [x] 1.1 Add `_selected_entry_ids: set[int]` and `_collapsed_groups: set[str]` to `AllowListManagementScreen.__init__`. (Selection keyed by `id(entry)` rather than row-key string — entry-row keys get re-minted by `_rebuild_table` so a row-key keyed selection wouldn't survive a delete or fold.)
- [x] 1.2 Materialise a `_header_key_to_group_key: dict[str, str]` during `_rebuild_table` for local-file groups so header rows can resolve back to their `source_file_rel`.
- [x] 1.3 Update `_rebuild_table` to skip emitting child rows whose group is in `_collapsed_groups`, and render the header chevron as `▾` (expanded) or `▸` (collapsed). Default behaviour (empty set) MUST match today's output exactly.
- [x] 1.4 Update `_rebuild_table` to render the `*` marker in the status column for any local-entry row whose entry id is in `_selected_entry_ids`. Composition with stale `⚠`: `*` → selected only; `⚠` → stale only; `*⚠` → both. (Width 3 column accommodates both glyphs.)
- [x] 1.5 Append `" | N selected"` to the status-bar string in `_rebuild_table` when the selection set is non-empty.

## 2. `space` binding — toggle selection or fold (engine)

- [x] 2.1 Add `Binding("space", "toggle_selection_or_fold", "Select", priority=True)` to `AllowListManagementScreen.BINDINGS`.
- [x] 2.2 Implement `action_toggle_selection_or_fold` dispatching on the cursor row's key prefix (entry → selection toggle + cursor advance; local-file header → fold toggle + rebuild + reanchor; org/inline rows and section headers → no-op).
- [x] 2.3 Confirm cursor advance after entry-row toggle skips the next header row if it lands on one.

## 3. `R` smart-toggle by rule within group (engine)

- [x] 3.1 Add `Binding("R", "select_same_rule", "Same rule", priority=True)` to BINDINGS.
- [x] 3.2 Implement `action_select_same_rule`: smart-toggle every local entry sharing the cursor row's `(source_file_rel, rule_id)` pair.
- [x] 3.3 Refresh markers on every affected row and update the status-bar suffix via the shared `_apply_smart_toggle` helper.
- [x] 3.4 No-op when cursor is on header / inline / org row (helper returns when `_get_current_entry()` returns `None`).

## 4. `S` smart-toggle for stale entries (engine)

- [x] 4.1 Add `Binding("S", "select_stale", "Stale", priority=True)` to BINDINGS.
- [x] 4.2 Implement `action_select_stale` via the shared `_apply_smart_toggle` helper.
- [x] 4.3 Auto-expand: before applying the toggle in the additive case, drop any collapsed groups containing target rows and rebuild the table.
- [x] 4.4 Refresh markers and status-bar suffix via `_apply_smart_toggle`.

## 5. Repurpose `D` to delete-selected (engine)

- [x] 5.1 Replace `Binding("D", "delete_all_stale", ...)` with `Binding("D", "delete_selected", "Delete selected", priority=True)`. Remove the old `action_delete_all_stale` method.
- [x] 5.2 Implement `action_delete_selected`: empty-selection notify, dialog body with cap-at-20 + `… and N more` overflow, on-confirm bulk-remove + selection-clear + rebuild + drained-file message.

## 6. Empty-state and footer dynamics (engine)

- [x] 6.1 Add `check_action` mirroring the scan-results pattern. Hide selection-and-bulk bindings (`toggle_selection_or_fold`, `select_same_rule`, `select_stale`, `delete_selected`, `edit_reason`, `delete_entry`) when no local entry row is visible. (Mask actions intentionally NOT in the hide set — they still operate on inline/org rows. Spec scenarios updated to reflect this.)
- [x] 6.2 Call `self.refresh_bindings()` after every state change that affects visibility: selection toggles, smart-toggles, group fold, single-row delete, bulk delete.
- [x] 6.3 Confirmed that the inherited `Esc Menu` and `r Re-scan` bindings remain visible (they're not in the hide set).

## 7. Rescan resets selection and fold state (engine)

- [x] 7.1 No code change needed — neither `_selected_entry_ids` nor `_collapsed_groups` is part of `restore_view_state`, so the post-rescan screen mounts with empty defaults.
- [x] 7.2 Comment on `_selected_entry_ids` and `_collapsed_groups` (in `__init__`) documents the intentional exclusion.

## 8. Tests (quality)

- [x] 8.1 Tests added in `tests/test_tui.py::TestAllowListManagementBulkRemove` (matches existing project convention of one TUI test file).
- [x] 8.2 `test_space_toggles_selection_on_entry` + `test_space_advances_cursor_after_select` cover toggle + cursor advance + status-bar suffix.
- [x] 8.3 `test_space_twice_deselects` covers second-press deselection and suffix removal.
- [x] 8.4 `test_space_on_inline_row_is_noop` and `test_space_on_org_row_is_noop`.
- [x] 8.5 `test_space_on_local_header_collapses_then_expands`.
- [x] 8.6 `test_collapse_preserves_selection`.
- [x] 8.7 `test_R_selects_same_rule_in_group_only`.
- [x] 8.8 `test_R_smart_deselect_when_subset` + `test_R_extends_partial_selection`.
- [x] 8.9 `test_S_selects_all_stale` covers stale-only selection across groups, exclusion of non-stale and inline.
- [x] 8.10 `test_S_auto_expands_collapsed_group`.
- [x] 8.11 `test_D_with_empty_selection_notifies`.
- [x] 8.12 `test_D_confirm_removes_selected_and_clears_set` covers confirm, removal, selection clear, table rebuild, file mutation.
- [x] 8.13 `test_D_cancel_preserves_selection`.
- [x] 8.14 `test_D_dialog_caps_long_list_at_20`.
- [x] 8.15 `test_rescan_clears_selection_and_fold` covers the contract that `restore_view_state` excludes the new keys.
- [x] 8.16 `test_footer_hides_local_only_actions_when_no_local_entries` confirms mask actions stay active.
- [x] 8.17 Full suite green: 2474 passed, 74 skipped (pre-existing).

## 9. Documentation (quality)

- [x] 9.1 USERMANUAL.md keybindings table updated; new "Bulk selection and delete" and "Group fold" subsections added; the `D` semantics change is called out in a `> Note for existing users:` callout.
- [x] 9.2 QUICKSTART.md allow-list-management line updated with the new bindings.
- [x] 9.3 No standalone CHANGELOG file in the repo — release notes are drafted by `.github/workflows/release-drafter.yml` from PR titles/labels. The PR description must call out the `D` repurpose explicitly so it appears in the release notes.

## 10. Verify and ship (engine + quality)

- [x] 10.1 `ruff check` and `ruff format --check` pass for changed files (`src/zeppelin/tui/screens.py`, `tests/test_tui.py`).
- [x] 10.2 Full test suite green: 2474 passed, 74 skipped (pre-existing).
- [x] 10.3 Sample dataset (`../sample-datasets/synthetic-sensitive-data/`) not present in this environment. Skipped — this change has no detection-pipeline impact (TUI-only, no plugin or scanner code touched). Recommend the reviewer runs the sample scan before merge.
- [x] 10.4 Manual smoke-test deferred to reviewer — requires a real TTY to exercise `zeppelin interactive` end-to-end.
- [x] 10.5 Open PR with the `D` semantics change called out in the description.
