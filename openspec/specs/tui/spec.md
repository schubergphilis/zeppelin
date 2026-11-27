# TUI: Scan-Results Screen

## Purpose

Defines the interactive scan-results screen behaviour: allow-list action flow with in-memory re-resolve (no plugin re-execution after an allow-list write), the hide-allowed view mode togglable at runtime, dynamic footer binding visibility via `check_action`, cursor preservation after table redraws, and bulk row selection and deletion on the allow-list management screen. The per-trust-level view filter that supersedes the former hide-low-trust boolean is specified by the `tui-trust-filter` capability; this spec retains only the `[tui] hide_low_trust` mount-time contract that seeds its LOW facet.
## Requirements
### Requirement: scan-results-allow-list-refresh

The interactive scan-results screen SHALL re-resolve the allow-list against the in-memory finding set and redraw the findings table after every successful allow-list write performed via the screen's allow-list bindings (single `a`, bulk `A`).

The re-resolution SHALL NOT re-execute scanner plugins or invalidate the scan cache.

The summary panel's counts (`active`, `allowed`, `total`) SHALL be recomputed from the re-resolved finding set so they reflect the new allow state immediately.

#### Scenario: single allow-list action triggers in-memory re-resolve

- **GIVEN** the scan-results screen is open with a scanned finding set in memory
- **WHEN** the user presses `a` on a finding and the allow-list write succeeds
- **THEN** the screen re-resolves the allow-list against the existing in-memory findings without invoking plugins
- **AND** the table is redrawn with the updated `allowed` state
- **AND** the summary panel's `allowed` count has incremented and `active` has decremented by the corresponding number of newly-allowed findings

#### Scenario: bulk allow-list action triggers a single re-resolve

- **GIVEN** the user has selected multiple findings on the scan-results screen
- **WHEN** the user presses `A` and the bulk allow-list write succeeds
- **THEN** the screen performs exactly one allow-list re-resolution after the write returns
- **AND** every newly-allowed finding has `allowed = True` in the in-memory list

#### Scenario: wildcard rule allows additional findings

- **GIVEN** the user adds a rule-scoped wildcard allow entry (omitting `match`) via the screen's allow-list flow
- **WHEN** the allow-list write succeeds and the screen re-resolves
- **THEN** every finding in the in-memory set whose `rule_id` and `path` match the wildcard entry is marked `allowed = True`

#### Scenario: rescan key still rescans

- **GIVEN** a successful allow-list action has already triggered an in-memory re-resolve
- **WHEN** the user presses `r`
- **THEN** the scanner re-runs its full pipeline (plugins included) as today, regardless of the in-memory re-resolve having already occurred

### Requirement: scan-results-hide-allowed-view-mode

The scan-results screen SHALL support a `hide_allowed` view mode. When the mode is enabled, findings with `allowed = True` SHALL be excluded from the rendered table. When the mode is disabled, allowed findings SHALL be rendered with their `[accepted]` marker as today.

The view mode SHALL be initialised on screen load from the value of `tui.hide_allowed_after_action` in the merged configuration. When that key is unset, the mode SHALL default to enabled.

The view mode SHALL be runtime-toggleable via the binding `h` (action `toggle_hide_allowed`). Toggling at runtime SHALL NOT modify any configuration file.

The header of the scan-results screen SHALL display `Allowed: hidden` when the mode is enabled and `Allowed: shown` when the mode is disabled. The indicator SHALL update synchronously with every toggle and every re-resolve.

The full in-memory finding set SHALL be retained when the mode is enabled — toggling back SHALL re-render the previously hidden allowed findings without rescanning.

#### Scenario: default mode hides allowed findings

- **GIVEN** a scan completes with two active findings and one allowed finding
- **AND** the user has not configured `tui.hide_allowed_after_action`
- **WHEN** the scan-results screen renders
- **THEN** the table shows exactly two rows (the active findings) and the header shows `Allowed: hidden`

#### Scenario: explicit config disables hiding

- **GIVEN** the merged configuration has `[tui] hide_allowed_after_action = false`
- **WHEN** the scan-results screen renders
- **THEN** allowed findings are visible with their `[accepted]` marker and the header shows `Allowed: shown`

#### Scenario: runtime toggle does not write config

- **GIVEN** the screen is in the default (hidden) mode
- **WHEN** the user presses `h`
- **THEN** the table redraws to include allowed findings, the header reads `Allowed: shown`, and no file on disk has been modified

#### Scenario: toggle-back restores allowed rows from memory

- **GIVEN** the user toggled `h` to show allowed findings, then pressed `h` again to hide them
- **WHEN** the user presses `h` a third time
- **THEN** the previously hidden allowed findings are rendered again without any rescan

### Requirement: scan-results-cursor-preservation

After the scan-results table redraws because of an allow-list re-resolve or a view-mode toggle, the cursor SHALL land on the first remaining visible finding whose original index in the unfiltered list is greater than or equal to the previously selected finding's index.

If no such row exists, the cursor SHALL fall back to the last visible row.

If the redrawn table is empty, the screen SHALL render correctly without raising and the status bar SHALL continue to update — no special focus shift is required because the keybindings bar (see `scan-results-keybindings-bar`) communicates the available actions for the empty state.

#### Scenario: cursor advances to next remaining row

- **GIVEN** the cursor is on row 3 of a 10-row table
- **WHEN** the user allow-lists row 3 and the table redraws with row 3 hidden
- **THEN** the cursor is on the row that was previously row 4

#### Scenario: cursor falls back to last row when nothing remains after the previous index

- **GIVEN** the cursor is on the last visible row of the table
- **WHEN** the user allow-lists that row and it is hidden
- **THEN** the cursor is on the new last visible row

#### Scenario: empty table renders without raising

- **GIVEN** the cursor is on the only remaining visible row
- **WHEN** the user allow-lists that row and the table becomes empty
- **THEN** the screen redraws without raising and the status bar shows the updated counts

### Requirement: scan-results-keybindings-bar

The scan-results screen's `Footer` widget SHALL display only the keybindings that are meaningful for the current view state, using Textual's `check_action` mechanism to filter them dynamically.

When the visible-findings set is non-empty, the footer SHALL include navigation, inspect, select, allow-list, mask, paths, hide-accepted toggle, the three trust-filter toggles (`1 CONFIRMED`, `2 REVIEW`, `3 LOW`), sort, rescan, back, quit, and help.

The three trust-filter labels SHALL be static — they SHALL NOT flip with filter state. Current filter state is reported by the status-bar `Trust:` indicator. The `l` alias for the LOW facet SHALL NOT occupy a footer entry.

When the visible-findings set is empty (the initial scan was clean, all findings have been allow-listed and the hide-accepted view mode is on, or the trust filter hides every classified row), the footer SHALL hide every binding whose action is a no-op in that state — `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, `Sort` — leaving only the bindings that still do something useful: `h` (toggle hide-accepted), `1` / `2` / `3` (trust-filter toggles), `r` (rescan), `Esc` (back), `q` (quit), and `?` (help).

The trust-filter toggles SHALL remain in the empty-state footer for the same reason `h` does: the empty state is reachable through those controls, so they must be usable from it.

The footer SHALL be re-evaluated on every state change that affects the visible-findings set: initial mount, allow-list re-resolve, hide-accepted toggle, and trust-facet toggle. Implementations call Textual's `refresh_bindings()` after such changes so the `Footer` re-queries `check_action`.

#### Scenario: full footer when findings are visible

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the screen is rendered
- **THEN** the footer contains `Inspect`, `Select`, `Allow-list`, mask actions, `Paths`, `Show accepted` or `Hide accepted`, `CONFIRMED`, `REVIEW`, `LOW`, `Sort`, `Re-scan`, `Menu`, `Quit`, `Help`

#### Scenario: empty-state footer after allow-listing the last finding

- **GIVEN** the scan-results screen has exactly one visible finding and `_hide_allowed=True`
- **WHEN** the user allow-lists that finding and the table becomes empty
- **THEN** the footer no longer contains `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, or `Sort`
- **AND** the footer still contains `Show accepted`, `CONFIRMED`, `REVIEW`, `LOW`, `Re-scan`, `Menu`, `Quit`, and `Help`

#### Scenario: empty-state footer after the trust filter hides everything

- **GIVEN** every finding in the scan carries a classified trust level
- **WHEN** the user hides all three trust facets and the table becomes empty
- **THEN** the footer still contains `CONFIRMED`, `REVIEW`, and `LOW`
- **AND** the row-action bindings and `Sort` are hidden

#### Scenario: footer restores when toggling accepted back into view

- **GIVEN** the table is empty and the footer is in its empty state
- **WHEN** the user presses `h` and previously-hidden accepted findings reappear
- **THEN** the footer reverts to the full set of bindings

#### Scenario: trust-filter labels do not change with state

- **GIVEN** the scan-results screen has at least one visible finding and every facet visible
- **WHEN** the user presses `1`, then `2`, then `3`
- **THEN** after every press the footer still reads `CONFIRMED`, `REVIEW`, and `LOW` for those three keys

### Requirement: scan-results-keybinding-h

The scan-results screen SHALL bind the key `h` to the action `toggle_hide_allowed` with `priority=True`. The binding SHALL appear in the `Footer` with a dynamic label: `Show accepted` while accepted findings are hidden, and `Hide accepted` while they are shown — implemented as a binding pair filtered by `check_action`, mirroring the `m` / `M` mask-toggle pattern already on the screen.

The binding SHALL only be active on the scan-results screen — the menu, settings, and allow-list manager screens are unaffected.

#### Scenario: binding is registered on scan-results screen only

- **GIVEN** the user is on the menu screen
- **WHEN** the user presses `h`
- **THEN** no view-mode change occurs (the binding is not active outside the scan-results screen)

#### Scenario: footer label flips with view state

- **GIVEN** the scan-results screen has `_hide_allowed=True`
- **WHEN** the screen is rendered
- **THEN** the footer shows `Show accepted` for the `h` key

- **GIVEN** the scan-results screen has `_hide_allowed=False`
- **WHEN** the screen is rendered
- **THEN** the footer shows `Hide accepted` for the `h` key

### Requirement: scan-results-hide-low-trust-view-mode

The scan-results screen's LOW-trust view mode is now the LOW facet of the per-trust-level filter defined by the `tui-trust-filter` capability. It is no longer an independent boolean.

The screen SHALL NOT maintain a standalone `hide_low_trust` flag. The single trust-filter state — a set of visible trust levels — is the only representation (see `scan-results-trust-filter-state`).

The mount-time behaviour of `tui.hide_low_trust` in the merged configuration SHALL be preserved exactly: when the key is `true`, findings whose `trust_level` equals `TrustLevel.LOW` SHALL be excluded from the rendered table on initial load; when the key is `false` or unset, LOW-trust findings SHALL be rendered. The key seeds the LOW facet and nothing else.

The LOW facet SHALL be runtime-toggleable via the binding `3` and, equivalently, via the legacy binding `l` (see the modified `scan-results-keybinding-l`). Toggling at runtime SHALL NOT modify any configuration file, SHALL NOT re-execute scanner plugins, and SHALL NOT touch the scan cache.

The LOW facet SHALL compose with the `hide_allowed` filter as a logical AND, alongside the CONFIRMED and REVIEW facets. The full predicate is specified by `scan-results-trust-filter-composition`.

The status bar SHALL NOT display `Low-trust: hidden` or `Low-trust: shown`. That indicator is replaced by the `Trust:` indicator specified in `scan-results-trust-filter-status-indicator`, which occupies the same position after the `Allowed: …` indicator and reports all three facets. The screen SHALL NOT render both indicators.

The full in-memory finding set SHALL be retained when the LOW facet is hidden — toggling it back SHALL re-render the previously hidden LOW-trust findings without rescanning.

The summary `total`, `active`, and `allowed` counts in the status bar SHALL continue to be computed from the unfiltered finding set.

The LOW facet SHALL remain a pure render concern: it SHALL NOT affect `result.tlp_level`, the contents of `result.active_findings`, or any non-interactive output format. The CLI `--hide-low-trust` flag remains a separate, independent knob.

#### Scenario: default mode shows LOW-trust findings

- **GIVEN** a scan completes with one CONFIRMED finding, one REVIEW finding, and one LOW-trust finding
- **AND** the user has not configured `tui.hide_low_trust`
- **WHEN** the scan-results screen renders
- **THEN** the table shows all three rows and the status bar shows `Trust: all`
- **AND** the status bar does not contain `Low-trust:`

#### Scenario: explicit config enables hiding

- **GIVEN** the merged configuration has `[tui] hide_low_trust = true`
- **AND** the scan produced one CONFIRMED finding and two LOW-trust findings
- **WHEN** the scan-results screen renders
- **THEN** the table shows exactly one row (the CONFIRMED finding) and the status bar shows `Trust: CONFIRMED+REVIEW`

#### Scenario: runtime toggle does not write config

- **GIVEN** the screen is rendered with `Trust: all` (the default)
- **WHEN** the user presses `3`
- **THEN** the table redraws without LOW-trust findings, the status bar shows `Trust: CONFIRMED+REVIEW`, and no file on disk is modified

#### Scenario: toggle-back restores LOW-trust rows from memory

- **GIVEN** the user pressed `3` to hide LOW-trust findings, then pressed `3` again to show them
- **WHEN** the user presses `3` a third time
- **THEN** the previously hidden LOW-trust findings are removed from the table again without any rescan
- **AND** the same set of LOW-trust findings reappears when `3` is pressed once more

#### Scenario: filter composes with hide_allowed

- **GIVEN** the scan produced one CONFIRMED non-allowed finding, one CONFIRMED allowed finding, one LOW-trust non-allowed finding, and one LOW-trust allowed finding
- **WHEN** the user enables `hide_allowed` and hides the LOW facet
- **THEN** the table shows exactly one row — the CONFIRMED non-allowed finding

#### Scenario: TLP score unaffected by filter

- **GIVEN** a scan produced findings whose computed TLP level is AMBER
- **WHEN** the user toggles the LOW facet on and off any number of times
- **THEN** `result.tlp_level` remains AMBER and the status-bar TLP token is unchanged

#### Scenario: counts reflect the unfiltered finding set

- **GIVEN** a scan produced 5 active findings of which 3 are LOW-trust and 1 is allow-listed
- **AND** `hide_allowed` is enabled and the LOW facet is hidden
- **WHEN** the scan-results screen renders
- **THEN** the table shows 1 row
- **AND** the status bar's `total`, `active`, and `allowed` counts are computed from all 5 findings (they do not change when filters toggle)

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

### Requirement: allow-list-mgmt-invalid-entries

The allow-list management screen SHALL list every `[[allow]]` table in a local allow file, including entries the allow-list engine rejects as invalid (see `entry-validity` in the allow-list capability). It SHALL NOT raise on an entry whatever the TOML types of its fields; a field that is not a string is displayed as text, and a non-string `match` is masked like a string one.

An invalid entry suppresses nothing, so it SHALL cover no finding on this screen: its affected-finding count is zero and it is stale (and so part of the `S` target set). Its source column SHALL read `INVALID` instead of `STALE`, and the detail bar SHALL show its 1-based position in its file and the reason it is invalid. When at least one local entry is invalid, the screen's warning line SHALL state how many, alongside any unparseable-file warning.

After any action on this screen that rewrites an allow file (editing a reason, deleting entries), the screen SHALL re-read the validity of the affected entries from the file and refresh their coverage, stale mark, source column and the warning line, so that it never shows an entry as it was before the edit. Adding the reason an entry lacked makes it valid, and the screen SHALL then show it covering its findings and exclude it from `S`.

The `e` (edit reason) action SHALL refuse, without modifying the file and with a message telling the user to correct the entry in the file, when the entry already has a `reason` key whose value is not a string: replacing it in place is not supported, and inserting a second `reason` key would make the whole file unparseable. An entry with no `reason` key SHALL remain editable.

The `e`, `d` (delete) and `D` (delete selected) actions SHALL edit and remove entries as the `file-writing` requirement of the allow-list capability specifies. When an entry cannot be located in its file, or the result would not hold exactly the expected entries, the action SHALL show a warning that names the file and says why, SHALL leave the file byte-for-byte unchanged, SHALL keep the entry in the list, and SHALL NOT report the edit or removal as done. For `e` the refusal SHALL come before the edit dialog opens when the file already shows it.

After a removal the screen SHALL renumber the positions of the entries that remain in that file, so that a second edit or removal in the same session reaches the entry under the cursor.

#### Scenario: a mistyped entry is listed as invalid

- GIVEN a local `.zeppelin-allow` whose first entry has `match = 123456782` (an unquoted integer) and whose second entry is valid and covers a finding
- WHEN the allow-list management screen loads
- THEN the screen opens without error
- AND the first entry's source column reads `INVALID` and the second entry's does not read `INVALID` or `STALE`
- AND the warning line states that 1 entry is invalid
- AND with the cursor on the first entry, the detail bar shows "(entry 1)" and "a non-string match (integer)"

#### Scenario: adding the missing reason makes an invalid entry live

- GIVEN a local entry with `rule_id` "bsn" and `match` "123456782" but no `reason`, shown as `INVALID`
- AND a finding with that rule and value
- WHEN the user presses `e` and enters a reason
- THEN the entry no longer reads `INVALID` or `STALE`, its affected-finding count is 1, and the warning line is hidden
- AND pressing `S` selects nothing

#### Scenario: editing a non-string reason is refused

- GIVEN a local entry with `reason = true`
- WHEN the user presses `e`
- THEN no edit dialog opens, a message says to correct the entry in the file by hand, and the file is byte-for-byte unchanged

#### Scenario: editing a single-quoted reason keeps the file valid

- GIVEN a local entry written with `reason = 'Company name, not a person'`
- WHEN the user presses `e` and enters a new reason
- THEN the file parses as TOML, the entry has the new reason, and a notification reads "Reason updated"

#### Scenario: deleting two entries one after the other

- GIVEN a local allow file with entries a, b, c and d
- WHEN the user deletes b with `d`, and then deletes c with `d`
- THEN the file holds exactly a and d

#### Scenario: an entry that cannot be located is not edited or removed

- GIVEN a local allow file that writes its entries as an inline array
- WHEN the user presses `e`, or confirms `d`, or confirms `D` with its entries selected
- THEN a warning names the file and says its entries are not written as `[[allow]]` blocks
- AND the file is byte-for-byte unchanged and its entries are still listed

#### Scenario: an entry the scanner rejects is not counted as covering findings

- GIVEN a local entry with a `rule_id` and a reason but neither `match` nor `path`
- AND a finding with that rule in the entry's directory
- WHEN the allow-list management screen loads
- THEN the entry's affected-finding count is zero and it is marked stale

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
- On confirm, the action SHALL invoke `zeppelin.allow_entries.apply_removals` with the corresponding `AllowEntry` list, drop the entries that were removed from the screen's in-memory entries list, clear the selection set, and rebuild the table.
- On confirm, the action SHALL emit a notify message `"Removed N entries"` (singular `"entry"` when N == 1), where N counts the entries actually removed, and append `" (K file(s) deleted)"` when one or more files were drained and deleted.
- For every file whose entries could not be removed, the action SHALL emit a warning `"Nothing removed from <file>: it <why>"`, leave that file unchanged and keep its entries in the list. When no entry at all was removed, no `"Removed …"` message SHALL be emitted.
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
- **WHEN** every selected entry is removed
- **THEN** the three entries are removed from the in-memory entries list
- **AND** the selection set is empty
- **AND** the table is rebuilt without those rows
- **AND** a notification reads `"Removed 3 entries"`

#### Scenario: D confirm reports drained files

- **GIVEN** the user confirms a delete that empties one `.zeppelin-allow` file completely
- **WHEN** the removal drains one file
- **THEN** the notification reads `"Removed N entries (1 file deleted)"`

#### Scenario: D confirm reports a file it could not change

- **GIVEN** the selection spans two allow files, one of which writes its entries as an inline array
- **WHEN** the user confirms the delete
- **THEN** the entries of the other file are removed and reported as `"Removed N entries"`
- **AND** a warning reads `"Nothing removed from <file>: it …"` for the inline-array file, which is unchanged and whose entries are still listed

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

### Requirement: scan-results-skipped-plugins-banner

The scan results screen SHALL display a single-line warning banner when `ScanResult.plugins_skipped` is non-empty, rendered above the findings table.

The banner SHALL name every skipped plugin with the same human-readable reasons as the CLI warning line (e.g. `⚠ 1 plugin did not run: presidio_pii (disabled by configuration)`).

The banner SHALL NOT be displayed when no plugins were skipped. The banner is informational only — it SHALL NOT change the displayed TLP level, finding counts, or any interaction.

#### Scenario: banner shown for disabled plugin

- GIVEN an interactive scan where configuration disables default-enabled plugin "presidio_pii"
- WHEN the results screen is displayed
- THEN a warning banner names "presidio_pii" with reason "disabled by configuration"
- AND the banner appears above the findings table

#### Scenario: no banner on a full scan

- GIVEN an interactive scan where all default-enabled plugins ran
- WHEN the results screen is displayed
- THEN no skipped-plugins banner is rendered

#### Scenario: banner does not alter results

- GIVEN a scan with skipped plugins and three active findings
- WHEN the results screen is displayed
- THEN the TLP level and finding counts are identical to what the same findings would show without skipped plugins

### Requirement: allow-list-mgmt-org-file-exclusion

When the `ui`/`interactive` commands are launched with `--org-config <path>`, the `AllowListManagementScreen`'s repo-level entry load SHALL exclude the org config directory's own `.zeppelin-allow` file, identified by resolved file path, from the entries it treats as local (editable) rows — whether that directory lies inside the scanned path or coincides with it exactly.

This exclusion identifies the org directory's own top-level allow file, not its subtree: a `.zeppelin-allow` nested elsewhere inside the org config directory is still an ordinary repo-level file, loaded and treated as a local row.

Without this exclusion, the org allow file's entries could be discovered twice: once correctly, contributing to the read-only org-level-allow-entries section (per `allow-list-mgmt-readonly-protection`), and once incorrectly, as local rows the screen treats as editable — letting `action_delete_entry` / `action_delete_selected` write a deletion straight through to the org file, which is read-only from the TUI's perspective.

When `--org-config` is not supplied, this requirement does not apply: no org directory is known, so no file is excluded on this basis.

#### Scenario: a nested org config directory's allow file is excluded from the local rows

- **GIVEN** an org config directory located inside the scanned path, containing a `.zeppelin-allow` with an entry that matches a finding
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the entry appears only in the read-only org-level-allow-entries section
- **AND** no local row in the screen has that file as its source

#### Scenario: an org config directory that coincides with the scanned path is excluded the same way

- **GIVEN** `--org-config` points at the same directory as the scanned path, which holds a `.zeppelin-allow` with an entry that matches a finding
- **WHEN** the user opens the allow-list management screen
- **THEN** the entry appears only in the read-only org-level-allow-entries section
- **AND** no local row in the screen has that file as its source

#### Scenario: an unrelated allow file nested inside the org config directory is still a local row

- **GIVEN** an org config directory containing its own `.zeppelin-allow`, and a separate `.zeppelin-allow` nested in a subdirectory of that org config directory
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the nested, unrelated allow file's entries appear as ordinary local rows, editable as usual

#### Scenario: without --org-config, no exclusion applies

- **GIVEN** a `.zeppelin-allow` file anywhere under the scanned path
- **WHEN** the user opens the allow-list management screen without `--org-config`
- **THEN** the file's entries are loaded as local rows exactly as before this requirement existed

#### Scenario: an org entry that matches no finding this scan is absent from both sections when nested

- **GIVEN** a nested or root-coincident org config directory whose `.zeppelin-allow` contains an entry that matches no finding in the current scan
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the entry does not appear as a local row (excluded by this requirement)
- **AND** the entry does not appear in the org-level-allow-entries section either, because that section is populated from findings the current scan matched to an org entry, not from the org file's contents directly — the same visibility rule that already applies to a non-matching org entry when the org config directory is not nested or coincident at all

### Requirement: repository-text-shown-as-written

Every TUI screen SHALL show text that comes from the scanned repository, its configuration or an allow file in the terminal-safe spelling (`shared-data-models` / `terminal-safe-spelling`) and SHALL NOT read it as markup: it cannot style the screen, add a link that runs an action, or stop a screen from rendering.

#### Rule: what is covered

The results table and its status bar, the finding inspector (title, source context, match, details, metadata, allow-list status), the allow-list dialog (finding summary, scope options), the allow-list management screen (rows, group headers, detail bar, edit and delete dialogs), the list values and option values of the settings screen, and notifications that quote such text.

#### Rule: what stays exact

A revealed match SHALL be shown exactly as matched apart from the escapes of the terminal-safe spelling, brackets and backslashes included. Source context lines are shown with tabs expanded. What the TUI writes to an allow file or to `.zeppelin.toml` is unaffected.

#### Rule: edit fields

A value loaded into an edit field (an allow entry's reason, a settings list item, a string option) is shown in the terminal-safe spelling. Submitted as it was shown, it SHALL stand for the stored value itself, so confirming without typing never changes what is stored, control characters included. Once the user changes the text, the field is saved as typed: an escape left in it is saved as its literal text (`\x1b` as a backslash, `x`, `1`, `b`), not as the control character.

#### Scenario: inspector for a finding with hostile fields

- **GIVEN** a finding whose rule id, description, metadata values and allow reason contain ESC, a newline, U+202E and `[bold red]B[/bold red] [/]`, in a file whose source lines contain them too
- **WHEN** the user opens the finding inspector
- **THEN** the screen renders and writes none of those characters to the terminal
- **AND** each field is one line that shows the escapes and the brackets as text

#### Scenario: file path that reads as a closing markup tag

- **GIVEN** a finding in the file `]name.env` inside the directory `dir[`
- **WHEN** the results table is shown
- **THEN** the File:Line cell and the status bar read `dir[/]name.env:1`

#### Scenario: revealed match with markup

- **GIVEN** a finding whose match is `[bold red]B[/bold red] [/] \[x]`
- **WHEN** the user reveals it in the results table
- **THEN** the Match cell shows exactly that text

#### Scenario: allow entry with hostile fields

- **GIVEN** a `.zeppelin-allow` entry whose rule id, match, reason and path contain ESC and `[/]`
- **WHEN** the user opens the allow-list management screen, moves to the entry and opens the delete confirmation
- **THEN** the table, the detail bar and the dialog show the escapes and the brackets as text

#### Scenario: confirming an edit without typing

- **GIVEN** an allow entry whose reason contains a tab and ESC, or a settings list item `vendor`, ESC, `[2J/**`
- **WHEN** the user opens it for editing and confirms without typing
- **THEN** the allow file, or the list handed back by the editor, holds exactly the value it held before

#### Scenario: changing a value that was shown escaped

- **GIVEN** an allow entry whose reason is `old`, ESC, `esc`
- **WHEN** the user opens it for editing, appends `!` and confirms
- **THEN** the stored reason is the literal text `old\x1besc!`

### Requirement: scan-results-files-not-read-line

The scan results screen SHALL show one line above the findings table when the scan result lists files that were not read, with the wording of the CLI line without its `--verbose` hint (for example `3 files not read: 2 binary, 1 over the size limit`). The line SHALL NOT be shown when every file was read. It is informational: it is not styled as a warning and SHALL NOT change the displayed TLP level, the finding counts, or any interaction.

#### Scenario: line shown

- GIVEN a scan result that lists two binary files and one file over a size limit
- WHEN the results screen is displayed
- THEN a line reads `3 files not read: 2 binary, 1 over the size limit`

#### Scenario: no line when every file was read

- GIVEN a scan result with an empty list of files that were not read
- WHEN the results screen is displayed
- THEN no such line is rendered

#### Scenario: line shown without findings

- GIVEN a scan result with no findings that lists one binary file
- WHEN the results screen is displayed
- THEN the line reads `1 file not read: 1 binary` and the TLP level shown is GREEN

### Requirement: scan-results-narrowing-line

The scan results screen SHALL show one line above the findings table when the scan was narrowed by the repository's configuration (`scan-result-narrowing` in `shared-data-models`), with the wording of the CLI line without its `--verbose` hint. The line SHALL NOT be shown when nothing was narrowed. It is informational: it is not styled as a warning and SHALL NOT change the displayed TLP level, the finding counts, or any interaction.

#### Scenario: line shown

- GIVEN a scan result whose narrowing has two options, 12 files excluded and one plugin switched off
- WHEN the results screen is displayed
- THEN a line reads `Scan narrowed by 2 settings of .zeppelin.toml: 12 files excluded, 1 plugin off`, without the `--verbose` hint

#### Scenario: no line when nothing was narrowed

- GIVEN a scan result with an empty narrowing
- WHEN the results screen is displayed
- THEN no such line is rendered

#### Scenario: line shown without findings

- GIVEN a scan result with no findings whose narrowing has one option and one file excluded
- WHEN the results screen is displayed
- THEN the line reads `Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded` and the TLP level shown is GREEN

#### Scenario: line next to the other notes

- GIVEN a scan result with skipped plugins, files that were not read and a non-empty narrowing
- WHEN the results screen is displayed
- THEN the skipped-plugins banner, the scan-narrowing line and the files-not-read line are all shown above the findings table
