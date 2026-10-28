## ADDED Requirements

### Requirement: allow-list-mgmt-row-selection

The `AllowListManagementScreen` SHALL maintain a selection set of local-entry rows. Selection state SHALL be keyed by stable per-entry row identifiers so it survives table redraws (delete, group fold, mask toggle).

The screen SHALL bind `space` with `priority=True` to a toggle-and-advance action. When the cursor is on a local entry row, pressing `space` SHALL:
- Add the row's identifier to the selection set if not present, or remove it if present.
- Render a visible `*` marker in the row's status column when selected, and clear the marker when deselected.
- Compose with the existing stale `⚠` icon: when a row is both selected and stale, the status column renders `*⚠`; when only selected, `*`; when only stale, `⚠`.
- Advance the cursor down by one row (matching the scan-results bulk-add ergonomic), unless the cursor is already on the last visible row.

The screen's status bar SHALL append `" | N selected"` to the existing summary line when the selection set is non-empty, and omit the suffix when the set is empty. The suffix SHALL update synchronously with every selection change.

#### Scenario: space toggles selection on a local entry row

- **GIVEN** the cursor is on a local entry row in `AllowListManagementScreen` with no rows selected
- **WHEN** the user presses `space`
- **THEN** the row's status column shows `*`
- **AND** the status bar reads `… | 1 selected`
- **AND** the cursor has advanced to the next visible row

#### Scenario: space deselects a previously selected row

- **GIVEN** the cursor is on a row whose status column already shows `*`
- **WHEN** the user presses `space`
- **THEN** the `*` marker is cleared
- **AND** the row identifier is no longer in the selection set
- **AND** the status bar suffix reflects the decremented count or omits the suffix when the set is empty

#### Scenario: selection survives mask toggle

- **GIVEN** two rows are selected
- **WHEN** the user presses `M` (toggle mask all)
- **THEN** both rows still show their `*` markers and the status bar still reads `… | 2 selected`

### Requirement: allow-list-mgmt-readonly-protection

The selection set SHALL contain only local entry rows. Inline (`INLINE`) and org-level (`ORG`) entries are read-only and SHALL never enter the selection set, regardless of selection primitive.

`space` on an inline or org row SHALL be a no-op (no marker, no cursor advance, no status bar change).

The smart-toggle target sets for `R` and `S` (see `allow-list-mgmt-rule-select`, `allow-list-mgmt-stale-select`) SHALL exclude inline and org rows by construction.

#### Scenario: space on an inline row is a no-op

- **GIVEN** the cursor is on a row in the inline-source-comments section
- **WHEN** the user presses `space`
- **THEN** no marker appears, the cursor does not advance, and the status bar is unchanged

#### Scenario: space on an org row is a no-op

- **GIVEN** the cursor is on a row in the org-level-allow-entries section
- **WHEN** the user presses `space`
- **THEN** no marker appears, the cursor does not advance, and the status bar is unchanged

### Requirement: allow-list-mgmt-rule-select

The screen SHALL bind `R` with `priority=True` to a smart-toggle action over local entries that share the cursor row's `rule_id` AND `source_file_rel`.

The action SHALL:
- Compute the target set as `{ row | row is a local entry AND row.rule_id == cursor.rule_id AND row.source_file_rel == cursor.source_file_rel }`.
- If the target set is a subset of the current selection, remove every target from the selection (smart deselect).
- Otherwise, add every target to the selection (smart select; the cursor row is included).
- Refresh `*` markers on every affected row and update the status bar suffix.

`R` SHALL be a no-op when the cursor is on a header row, an inline row, or an org row.

#### Scenario: R selects all matching entries in the cursor's group

- **GIVEN** the cursor is on an `AWS_KEY` entry in `.zeppelin-allow` and the group contains three `AWS_KEY` entries plus one `SSN` entry, none selected
- **WHEN** the user presses `R`
- **THEN** all three `AWS_KEY` entries show `*` and the `SSN` entry does not
- **AND** the status bar reads `… | 3 selected`

#### Scenario: R deselects when target set is already fully selected

- **GIVEN** all three `AWS_KEY` entries in the cursor's group are selected
- **WHEN** the user presses `R` while the cursor is on one of them
- **THEN** all three `AWS_KEY` entries are deselected
- **AND** the status bar suffix reflects the new count or is omitted when empty

#### Scenario: R extends a partial selection

- **GIVEN** two of three `AWS_KEY` entries in the cursor's group are selected
- **WHEN** the user presses `R` while the cursor is on one of them
- **THEN** the third `AWS_KEY` entry is also selected (target was not a subset, so action adds the missing rows)

#### Scenario: R does not cross group boundaries

- **GIVEN** `.zeppelin-allow` and `src/.zeppelin-allow` each contain `AWS_KEY` entries
- **WHEN** the user presses `R` on an `AWS_KEY` entry in `.zeppelin-allow`
- **THEN** only the `AWS_KEY` entries in `.zeppelin-allow` are toggled — entries in `src/.zeppelin-allow` are unchanged

#### Scenario: R is a no-op on a header row

- **GIVEN** the cursor is on a group header row
- **WHEN** the user presses `R`
- **THEN** the selection set is unchanged

### Requirement: allow-list-mgmt-stale-select

The screen SHALL bind `S` with `priority=True` to a smart-toggle action over all stale local entries across all groups.

The action SHALL:
- Compute the target set as `{ row | row is a local entry AND row.is_stale }`.
- If the target set is a subset of the current selection, remove every target (smart deselect).
- Otherwise, add every target to the selection (smart select).
- Refresh `*` markers and update the status bar suffix.

If at least one stale entry's group is in the collapsed-groups set, the action SHALL auto-expand those groups so newly-selected rows are visible (see `allow-list-mgmt-group-fold`).

#### Scenario: S selects all stale entries across groups

- **GIVEN** four stale entries exist across two groups, none selected
- **WHEN** the user presses `S`
- **THEN** all four stale entries show `*`
- **AND** the status bar reads `… | 4 selected`

#### Scenario: S excludes non-stale entries

- **GIVEN** a group contains two stale and three non-stale local entries, none selected
- **WHEN** the user presses `S`
- **THEN** the two stale entries are selected and the three non-stale entries are not

#### Scenario: S deselects when stale target set is already fully selected

- **GIVEN** every stale entry is currently selected
- **WHEN** the user presses `S`
- **THEN** every stale entry is deselected (other selections are untouched)

#### Scenario: S auto-expands collapsed groups containing stale entries

- **GIVEN** a group containing stale entries is currently collapsed
- **WHEN** the user presses `S`
- **THEN** the group expands and the stale rows render with `*` markers

#### Scenario: S excludes inline and org entries

- **GIVEN** the screen contains stale local entries, plus inline and org entries
- **WHEN** the user presses `S`
- **THEN** only the local stale entries are added to the selection — no inline or org row is selected

### Requirement: allow-list-mgmt-group-fold

The screen SHALL maintain a per-screen-instance set of collapsed local-file groups. The default state for every group is expanded.

When a local-file group is in the collapsed set:
- The group's header row SHALL render with a `▸` chevron prefix.
- The group's child rows SHALL be omitted from the rendered table.

When a local-file group is not in the collapsed set:
- The group's header row SHALL render with a `▾` chevron prefix.
- The group's child rows SHALL render as today.

`space` on a local-file header row SHALL toggle that group's membership in the collapsed set and rebuild the table. The cursor SHALL remain on the same header row across the rebuild.

`space` on the inline-section header row or the org-section header row MAY follow the same fold behaviour or be a no-op; in either case it SHALL NOT modify the selection set.

The selection set SHALL NOT be modified by collapse or expand operations. When a previously collapsed group is re-expanded, child rows SHALL re-render with their existing `*` markers if they are in the selection set.

#### Scenario: space on an expanded local-file header collapses the group

- **GIVEN** the cursor is on the header for `.zeppelin-allow` and the group is expanded
- **WHEN** the user presses `space`
- **THEN** the header chevron flips from `▾` to `▸` and the group's child rows disappear from the table
- **AND** the cursor remains on the header row

#### Scenario: space on a collapsed header expands the group

- **GIVEN** the cursor is on a collapsed header
- **WHEN** the user presses `space`
- **THEN** the header chevron flips from `▸` to `▾` and the child rows reappear

#### Scenario: collapse preserves selection markers

- **GIVEN** two rows in `src/.zeppelin-allow` are selected (both show `*`)
- **WHEN** the user collapses the group, then expands it
- **THEN** the same two rows still show `*` and the selection set is unchanged

#### Scenario: collapse does not change the selected count

- **GIVEN** the status bar reads `… | 2 selected`
- **WHEN** the user collapses a group containing both selected rows
- **THEN** the status bar still reads `… | 2 selected`

### Requirement: allow-list-mgmt-bulk-delete

The screen SHALL bind `D` with `priority=True` to action `delete_selected`. The action's footer label SHALL read `Delete selected`.

When the selection set is non-empty:
- The action SHALL open a confirmation dialog using the existing `DeleteConfirmDialog`.
- The dialog body SHALL begin with `"Remove N entries?"` where N is the selection size.
- The dialog body SHALL list each selected entry as `"<rule_id> \"<redacted_match>\" in <source_file_rel>"`.
- If the selection contains more than 20 entries, the dialog SHALL list the first 20 (in `_row_key_to_entry` insertion order — i.e. table-render order, grouped by source file) and append a single line `"… and M more"` where M is the remainder.
- On confirm, the action SHALL invoke `zeppelin.tui.allowlist_ops.remove_entries_bulk` with the corresponding `AllowEntry` list, drop the deleted entries from the screen's in-memory entries list, clear the selection set, and rebuild the table.
- On confirm, the action SHALL emit a notify message `"Removed N entries"` (singular `"entry"` when N == 1), and append `" (K file(s) deleted)"` when `remove_entries_bulk` returns one or more drained file paths.
- On cancel, the selection set SHALL remain unchanged and no entries SHALL be removed.

When the selection set is empty:
- The action SHALL emit a notify message `"No entries selected"` with severity `warning`.
- The action SHALL NOT open the confirmation dialog and SHALL NOT modify any allow-list file.

The previous one-shot `D` behaviour ("delete all stale") is removed by this change. Equivalent behaviour is reachable via `S` then `D`.

#### Scenario: D with selection opens confirm dialog

- **GIVEN** three entries are selected
- **WHEN** the user presses `D`
- **THEN** a confirmation dialog opens with body containing `"Remove 3 entries?"` and one line per selected entry

#### Scenario: D with empty selection notifies and does nothing

- **GIVEN** no entries are selected
- **WHEN** the user presses `D`
- **THEN** a warning notification reads `"No entries selected"`
- **AND** no dialog is opened
- **AND** no allow-list file on disk has been modified

#### Scenario: D confirm removes entries and clears selection

- **GIVEN** the user pressed `D` on a 3-entry selection and confirms the dialog
- **WHEN** `remove_entries_bulk` returns successfully
- **THEN** the three entries are removed from the in-memory entries list
- **AND** the selection set is empty
- **AND** the table is rebuilt without those rows
- **AND** a notification reads `"Removed 3 entries"`

#### Scenario: D confirm reports drained files

- **GIVEN** the user confirms a delete that empties one `.zeppelin-allow` file completely
- **WHEN** `remove_entries_bulk` returns one drained file path
- **THEN** the notification reads `"Removed N entries (1 file deleted)"`

#### Scenario: D cancel preserves selection

- **GIVEN** three entries are selected and the confirm dialog is open
- **WHEN** the user cancels the dialog
- **THEN** the selection set still contains the three entries
- **AND** no allow-list file on disk has been modified

#### Scenario: large selection truncates the confirm dialog list

- **GIVEN** 30 entries are selected
- **WHEN** the user presses `D`
- **THEN** the dialog body lists the first 20 entries and ends with the line `"… and 10 more"`

### Requirement: allow-list-mgmt-rescan-clears-selection

The selection set SHALL NOT be preserved across rescans. When the user presses `r` on `AllowListManagementScreen`, the screen that mounts after the rescan completes SHALL initialise with an empty selection set.

The collapsed-groups set SHALL also reset on rescan — every group SHALL render expanded after the rescan.

#### Scenario: rescan clears selection

- **GIVEN** the user has selected three entries on `AllowListManagementScreen`
- **WHEN** the user presses `r` and the rescan completes
- **THEN** the new management screen renders with no `*` markers and no selected-count suffix

#### Scenario: rescan resets fold state

- **GIVEN** the user has collapsed two groups
- **WHEN** the user presses `r` and the rescan completes
- **THEN** every group renders expanded on the new screen

### Requirement: allow-list-mgmt-footer-dynamic-visibility

The screen's `Footer` widget SHALL hide selection-dependent bindings when no local entry rows are visible.

When at least one local entry row is visible, the footer SHALL include `Select` (space), `Same rule` (`R`), `Stale` (`S`), `Delete selected` (`D`), in addition to the existing `Edit reason` (`e`), `Delete` (`d`), `Unmask`/`Unmask all` (`m`/`M`), `Re-scan` (`r`), and `Menu` (`Esc`) bindings.

When no local entry row is visible (all entries deleted, or the screen contains only inline / org rows), the footer SHALL hide `Select`, `Same rule`, `Stale`, `Delete selected`, `Edit reason`, and `Delete`. The mask actions (`Unmask`, `Unmask all`) SHALL remain visible — they still operate on inline and org rows, which retain mask state independently of local entries. `Re-scan`, `Menu`, and the always-on shell bindings (`Quit`, `Help`) remain visible.

The footer SHALL be re-evaluated on every state change that affects the visible-entry set: initial mount, single-row delete, bulk delete, group fold, and rescan-restored mount. Implementations call Textual's `refresh_bindings()` after such changes.

#### Scenario: full footer with at least one local entry visible

- **GIVEN** the screen has at least one local entry row visible
- **WHEN** the screen is rendered
- **THEN** the footer contains `Select`, `Same rule`, `Stale`, `Delete selected`, `Edit reason`, `Delete`, mask actions, `Re-scan`, and `Menu`

#### Scenario: empty-state footer after deleting the last local entry

- **GIVEN** the screen has exactly one local entry and no inline or org sections
- **WHEN** the user deletes that entry
- **THEN** the footer contains only `Re-scan`, `Menu`, and shell-level bindings — `Select`, `Same rule`, `Stale`, `Delete selected`, `Edit reason`, and `Delete` are hidden

#### Scenario: read-only-only screen hides local-only bindings but keeps mask actions

- **GIVEN** the screen has zero local entries but contains inline or org entries
- **WHEN** the screen is rendered
- **THEN** the footer hides `Select`, `Same rule`, `Stale`, `Delete selected`, `Edit reason`, and `Delete`
- **AND** the footer still contains `Unmask` / `Unmask all` so the user can unmask inline / org match values
