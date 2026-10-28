## Context

`AllowListManagementScreen` (`src/zeppelin/tui/screens.py:1043`) renders a single Textual `DataTable` populated by `_rebuild_table()`. Rows are keyed by stable string identifiers:

- `header-{idx}` — group headers (one per local `.zeppelin-allow` file, plus `header-org` and `header-inline`)
- `entry-{idx}` — local entries (only these are user-deletable)
- `org-{idx}`, `inline-{idx}` — read-only sources

Entry row keys map to in-memory entries via `_row_key_to_entry`, `_org_row_key_to_entry`, and `_inline_row_key_to_entry`. The screen already supports single-row delete (`d`), all-stale delete (`D`), reason edit (`e`), unmask (`m`/`M`), and rescan (`r`). Backend deletion is `zeppelin.tui.allowlist_ops.remove_entries_bulk(entries) -> list[Path]` which removes entries and returns paths of files that were fully drained and deleted.

The bulk-add flow on `ScanResultsScreen` (`screens.py:421` onwards) is the reference pattern: a `_selected_rows: set[int]` set, `space` toggle-and-advance via `action_toggle_selection`, a status-bar `(N selected)` suffix, a `check_action` filter that hides selection-dependent bindings when the visible table is empty, and an action (`A`) that operates on the selection.

## Goals / Non-Goals

**Goals:**
- Add three selection primitives (`space`, `R`, `S`) to `AllowListManagementScreen` with the same toggle-and-advance ergonomics as the scan-results screen.
- Add per-group collapse/expand on local-file headers via `space` on a header row, persisting only for the lifetime of the screen instance.
- Repurpose `D` to "delete selected" while keeping the existing single-row `d` flow untouched.
- Reuse the existing `remove_entries_bulk` API, the existing `DeleteConfirmDialog`, and the existing `_rebuild_table` mechanism.

**Non-Goals:**
- No persistent collapse state across screen lifetimes or rescans.
- No keyboard shortcut to "clear all selection". Per-row `space` already deselects; `D` consumes the selection; `Esc` exits.
- No selection round-trip across rescans. The scan-results screen made the same call (its `restore_view_state` does not include selection); we follow suit here.
- No new selection primitives for org or inline rows. Those remain read-only.
- No changes to `remove_entries_bulk`, `.zeppelin-allow` file format, or non-TUI code.
- No new capability spec — the change extends the in-flight `tui` capability introduced by `tui-hide-allowed-findings`.

## Decisions

### 1. Selection set keyed by entry-row key, not by row index

Track `_selected_entry_keys: set[str]` containing stable `entry-{N}` keys.

**Why:** Row index is unstable across collapse/expand and across `_rebuild_table` calls. Entry-row keys are minted once per entry and persist for the screen's lifetime. Keying by row-key means selection automatically survives a `_rebuild_table` (used today for delete, and required for collapse). `space` on a row maps cell coordinate → row key → membership toggle in the set.

**Alternative considered:** keying by `AllowEntry` object reference. Rejected — `_rebuild_table` does not re-create entry instances, so this would technically work, but the row-key approach lines up cleanly with the existing dispatch pattern (`_row_key_to_entry[key]`) and avoids a second indirection on every redraw. Only local entries get an `entry-` prefix, so the set type-system-encodes the "no read-only rows in the selection" invariant.

### 2. Smart-toggle for `R` and `S`

```python
def _smart_toggle(target_keys: set[str]) -> None:
    if target_keys.issubset(self._selected_entry_keys):
        self._selected_entry_keys -= target_keys
    else:
        self._selected_entry_keys |= target_keys
```

`R` computes `target_keys` = `{key for key, entry in self._row_key_to_entry.items() if entry.source_file_rel == cursor_entry.source_file_rel and entry.rule_id == cursor_entry.rule_id}`.

`S` computes `target_keys` = `{key for key, entry in self._row_key_to_entry.items() if entry.is_stale}`.

**Why:** Symmetric with `space`'s toggle nature. If everything matching is already selected, the user is likely correcting course — pressing the same key undoes it. If the selection is partial, the user is extending it, not contracting it. This matches typical bulk-select UX (file managers, IDEs).

**Alternative considered:** Strictly additive (`R`/`S` only ever add). Rejected — required a separate "clear all" key for the only-stale-was-wrong correction case, and felt asymmetric with `space`.

### 3. Group fold state via existing `_rebuild_table`

Track `_collapsed_groups: set[str]` keyed by `source_file_rel` (the same key used to build groups today). During `_rebuild_table`, when a group's `source_file_rel` is in `_collapsed_groups`, emit only the header row and skip the child rows entirely. Header label uses `▾` when expanded (default) and `▸` when collapsed.

`space` dispatch:
- On an `entry-` row → toggle that row in the selection set; advance cursor (mirrors scan-results).
- On a `header-{idx}` row that maps to a local-file group → toggle group fold via `_collapsed_groups`; rebuild table; cursor stays on the header row by row-key.
- On `header-org`, `header-inline`, or any read-only `org-`/`inline-` row → no-op (footer doesn't even need a notify; user gets immediate visual confirmation by absence of state change).

A `_header_key_to_group_key: dict[str, str]` mapping is already implicit in `_rebuild_table` (the iteration order matches `seen_files`). We materialise it explicitly during rebuild so the `space` handler can resolve `header-3` → `src/.zeppelin-allow`.

**Why rebuild over row-level `add_row`/`remove_row`:** the existing screen already rebuilds wholesale on delete (`action_delete_entry` calls `_rebuild_table`). Keeping a single render path is simpler than introducing a partial mutation path that has to stay consistent with the rebuild path. The rebuild is cheap — typically <100 rows total.

**Alternative considered:** Track collapse with Textual's `DataTable.move_row` or `display=False` per row. Rejected — Textual's `DataTable` does not support per-row visibility, only column visibility, so any row-level mutation would still mean removing and re-adding rows, which is essentially what `_rebuild_table` does for the whole table.

### 4. Repurpose `D` instead of introducing a new key

`D` previously bound `action_delete_all_stale`. After this change, `D` binds `action_delete_selected`. The old behaviour is reachable as `S` then `D` (one extra keystroke).

**Why:** The user's pre-existing keymap is small and uppercase letters are scarce. Introducing a third bulk-delete key (`X` was discussed) crowds the footer for no benefit — the old `D` flow is a strict subset of the new flow, and having one bulk-delete key is more learnable than two with overlapping semantics.

**Trade-off:** Behaviour change for users with `D`-as-stale-cleanup muscle memory. Mitigated by:
- Footer label updates from `D Delete stale` → `D Delete selected` so the very first press is informative.
- Release notes call out the change explicitly.
- `D` with an empty selection notifies `"No entries selected"` (matches `action_allow_list_bulk` pattern) — it does not silently fall back to deleting all stale, which would be a foot-gun.

**Alternative considered:** Add `X` as a second bulk-delete key, leaving `D` alone. Rejected per user direction in exploration ("keep the change as small as possible").

### 5. Auto-expand on R/S, preserve manual collapse on space

When `R` or `S` would add at least one entry whose group is currently in `_collapsed_groups`, remove those groups from the set before redrawing. The user just expressed intent to operate on those rows, so hiding them is a foot-gun.

When `space` toggles a row's selection, the row is already visible (the user just navigated to it). No fold mutation is needed.

When `space` collapses a group that contains selected rows, the selection set is preserved unchanged. Re-expansion restores the `*` markers. The `N selected` status-bar suffix continues to reflect the truth.

### 6. Status bar suffix and footer dynamic labels

Append `" | N selected"` to the existing status string in `_rebuild_table` when `len(self._selected_entry_keys) > 0`.

Add the binding `Binding("D", "delete_selected", "Delete selected", priority=True)`. The footer always shows it; the action handles the empty-selection case via `notify`.

Add bindings for `space`, `R`, `S` with priority=True. `space`'s footer label remains `"Select"` (label is per-binding-key, and the binding always toggles selection on entry rows; the header-collapse case is the same key, so a single label is fine).

**`check_action` policy:**
- Selection-dependent labels (`R`, `S`, `D`, `space`) hide from the footer when the visible local-entry set is empty (no `entry-` rows remain — only org/inline left).
- Existing `e`/`d`/`m`/`r` labels behave as today.

### 7. Status-column composition

The status column (key `status`, width 3) currently renders `⚠` when an entry is stale, otherwise empty. With selection layered on top, the column composes as:

| State | Render |
|---|---|
| neither | `""` |
| selected only | `"*"` |
| stale only | `"⚠"` |
| selected and stale | `"*⚠"` |

Width 3 is sufficient. No column split needed.

### 8. Selection iteration order

When the bulk-delete dialog lists selected entries (and when the cap-at-20 truncation applies), entries are iterated in the order they appear in `_row_key_to_entry`, which CPython preserves as the rebuild insertion order — i.e., grouped by `source_file_rel` (in the order groups were discovered) and within a group in the order entries were parsed from the allow file. This matches the visual order in the table, so the user reads the dialog list in the same order they see in the screen.

The selection set itself remains a `set[str]` (no ordering guarantee), but the list-rendering step always projects the selection through the ordered dict.

### 9. Confirmation dialog

Reuse `DeleteConfirmDialog`. Body composition mirrors `action_delete_all_stale`:

```
  Remove N entries?

  Selected entries:
    AWS_KEY "AKIA…REDACTED" in .zeppelin-allow
    SSN "***-**-1234" in src/.zeppelin-allow
    … and 17 more
```

The line cap is 20 visible entries plus an overflow line `… and N more`. `affected_count` aggregation across the selection is passed to the dialog so the warning text adapts (e.g. "currently covers 42 findings across N entries").

## Risks / Trade-offs

- **`D` semantics change** → mitigated by footer label, notify on empty selection, release notes. No silent data loss path.
- **Selection lost on rescan** → documented behaviour, matches scan-results screen. Alternative (preserving by content key) was rejected for the same reason as scan-results: stale-status flips between scans would mistarget.
- **Smart-toggle on `R` with very large groups** → O(n) over local entries on each press; trivial at realistic sizes (the screen caps out at a few hundred rows).
- **Auto-expand on `R`/`S` is lossy of fold state** → user collapses a group, presses `S`, the group expands. Acceptable: fold is a viewing aid, not a persistent setting, and the user just expressed cross-group intent. They can recollapse explicitly with `space`.
- **`space` overload (toggle on entry, collapse on header)** → the cursor position disambiguates; users learn it within one or two presses. The two outcomes are visually unambiguous (`*` marker vs `▸`/`▾` chevron). No notify needed.

## Open Questions

None blocking. The design reuses every backend hook the screen already has; the only new state is `_selected_entry_keys`, `_collapsed_groups`, and a small map from header keys to group keys.
