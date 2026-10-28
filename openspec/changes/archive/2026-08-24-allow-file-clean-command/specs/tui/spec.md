## ADDED Requirements

### Requirement: allow-list-mgmt-stale-definition

The allow-list management screen SHALL determine whether an entry is stale using entry coverage as defined by the `entry-coverage` requirement, evaluated against the scan's findings and its below-threshold suppressed findings. An entry is stale when it covers none of them.

The screen SHALL NOT use a separate matching rule for staleness. The stale `⚠` indicator, the `S` select-stale target set, and the affected-finding count all derive from the same coverage definition the scanner uses, so an entry the scanner is actively applying is never shown as stale.

The screen judges coverage against the deduplicated findings it already holds, whereas `zeppelin clean` judges it against the pre-deduplication set. This divergence is deliberate: retaining the pre-deduplication findings doubles the memory held for the finding set, and the screen keeps a scan result for an entire session where `clean` exits. The consequence is that an entry naming a cross-plugin-deduplicated `rule_id` is still shown as stale here while `clean` retains it. It is acceptable because bulk deletion from this screen is gated behind a confirmation dialog listing every entry, which `clean` has no equivalent of.

This corrects wildcard entries — those with `match` absent or empty. Such an entry suppresses every finding of its `rule_id` within its path scope, but was previously reported as stale with an affected count of zero, which offered a live entry for bulk deletion.

#### Scenario: live wildcard entry is not stale

- GIVEN an entry with `rule_id` "public-ip", `path` "terraform/", and no `match`
- AND a finding with rule "public-ip" in `terraform/main.tf` that the entry suppresses
- WHEN the allow-list management screen loads
- THEN the entry is not marked stale
- AND its affected-finding count is at least one

#### Scenario: live wildcard entry is excluded from select-stale

- GIVEN a live wildcard entry and a genuinely stale exact-match entry
- WHEN the user presses `S`
- THEN only the exact-match entry is selected

#### Scenario: wildcard entry covering nothing is stale

- GIVEN an entry with `rule_id` "public-ip", `path` "terraform/", and no `match`
- AND no finding with rule "public-ip" exists under `terraform/`
- WHEN the allow-list management screen loads
- THEN the entry is marked stale

#### Scenario: exact-match staleness is unchanged

- GIVEN an entry with `rule_id` "bsn" and `match` "123456782"
- AND no finding has that rule and value
- WHEN the allow-list management screen loads
- THEN the entry is marked stale

## MODIFIED Requirements

### Requirement: allow-list-mgmt-bulk-delete

The screen SHALL bind `D` with `priority=True` to action `delete_selected`. The action's footer label SHALL read `Delete selected`.

When the selection set is non-empty:
- The action SHALL open a confirmation dialog using the existing `DeleteConfirmDialog`.
- The dialog body SHALL begin with `"Remove N entries?"` where N is the selection size.
- The dialog body SHALL list each selected entry as `"<rule_id> \"<redacted_match>\" in <source_file_rel>"`.
- If the selection contains more than 20 entries, the dialog SHALL list the first 20 (in `_row_key_to_entry` insertion order — i.e. table-render order, grouped by source file) and append a single line `"… and M more"` where M is the remainder.
- On confirm, the action SHALL invoke `zeppelin.allow_entries.remove_entries_bulk` with the corresponding `AllowEntry` list, drop the deleted entries from the screen's in-memory entries list, clear the selection set, and rebuild the table.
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
