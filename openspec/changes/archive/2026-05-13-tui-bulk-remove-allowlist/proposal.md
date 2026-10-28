## Why

The TUI scan-results screen lets users bulk-allow-list findings via row selection (space) and a bulk action key (`A`), but the inverse — bulk-removing allow-list entries on the `AllowListManagementScreen` — has no equivalent. Today the only paths are `d` (delete the row under the cursor) and `D` (delete all stale entries). Users cleaning up a `.zeppelin-allow` file after rule changes, fixture rotations, or a copy-paste sandbox have to delete entries one at a time. That is slow, error-prone, and breaks the symmetry users have already learned from the bulk-add flow.

## What Changes

- Add three selection primitives to `AllowListManagementScreen`:
  - **`space`** on an entry row — toggle selection of that row, then advance the cursor (mirrors scan-results bulk-add). On a group header it instead **collapses/expands** that group; on a read-only row (inline / org) it is a no-op.
  - **`R`** — smart-toggle every entry in the cursor row's group that shares the cursor row's `rule_id`. If all matching rows are already selected, deselect them; otherwise add the missing ones. No-op on header / read-only rows.
  - **`S`** — smart-toggle every stale entry across all local groups (cross-group). Same selection-symmetric semantics as `R`.
- Add group-fold state: each local-file group can be collapsed (`▸`) or expanded (`▾`). Default is expanded. Collapsing hides child rows entirely from the `DataTable`. Selecting an entry inside a collapsed group via `R` or `S` auto-expands the group so the user can see what is selected. Selection survives manual collapse/expand via `space` (selection is keyed by entry, not by visible row).
- **REPURPOSE** `D` — `D` now means **"delete selected"** (with confirmation) instead of "delete all stale". The old one-shot stale cleanup becomes `S` then `D`. This is a deliberate UX change for a behaviour that was already a special case of the new uniform flow; flagged in the proposal so users with muscle memory are notified via release notes.
- Add a `"… | N selected"` suffix to the `AllowListManagementScreen` status bar when at least one entry is selected.
- The `D` confirmation dialog reuses the existing stale-delete dialog pattern — a compact `rule "match" in file` list capped at 20 lines with `… and N more` overflow.
- Read-only entries (`INLINE`, `ORG`) are excluded from every selection primitive: `space` is a no-op on those rows, `R` ignores them when computing the rule-set, `S` only considers local entries (org/inline cannot be stale in the same sense, and they are not user-editable from the TUI). The selection set therefore can only ever contain entries removable by the existing `remove_entries_bulk` API.
- Selection state is **not preserved across rescans** (`r`). After a rescan the new screen mounts with an empty selection. This matches the scan-results screen's decision and is the safer default — entries may shift stale/non-stale status, scope paths may change, and silently re-targeting a selection across the boundary risks deleting entries the user did not mean to.

No backend changes — `zeppelin.tui.allowlist_ops.remove_entries_bulk` already accepts a list of `AllowEntry` and handles file deletion when a file is fully drained. This change is TUI-only.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `tui`: Add requirements covering `AllowListManagementScreen` selection primitives (space / `R` / `S`), group folding, the repurposed `D` bulk-delete action, the `N selected` status-bar suffix, and the rescan-clears-selection rule. The capability was introduced by `tui-hide-allowed-findings` (in flight) covering scan-results screen behaviour; this change extends it to a second screen. Existing requirements about scan-results allow-list refresh and hide-allowed view mode are unchanged.

## Impact

- **Code**: `src/zeppelin/tui/screens.py` — new key bindings, selection-set tracking on `AllowListManagementScreen`, group-fold state, repurposed `action_delete_all_stale` → `action_delete_selected`, status-bar suffix rendering, smart-toggle helpers for `R` and `S`. No changes to `allowlist_ops.py` (the bulk-remove API already exists).
- **Tests**: New TUI tests using Textual `Pilot` covering: per-row toggle and cursor advance, header collapse/expand, `R` smart-toggle in mixed selection states, `S` smart-toggle, read-only rows refusing selection, `D` empty-selection notify, `D` confirm-and-delete flow, status-bar suffix, selection-cleared-by-rescan, selection survives manual collapse.
- **Docs**: `USERMANUAL.md` (allow-list management screen keybindings — describe new primitives and the `D` semantics change), `QUICKSTART.md` if it references the management screen, and the `tui` capability spec delta. No changes to `ARCHITECTURE.md` (no architectural concept added — it is a UX layer on top of existing operations).
- **No detection-quality impact**. No plugin code changes. No CLI flag changes. No changes to `.zeppelin-allow` file format or the on-disk allow-list semantics.
- **Behaviour change for existing users**: `D` no longer one-shot-deletes all stale entries. Release notes / changelog entry must call this out, and the post-merge release should mention the equivalent `S` then `D` flow.
