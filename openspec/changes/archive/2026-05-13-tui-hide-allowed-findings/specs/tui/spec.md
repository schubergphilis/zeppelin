## ADDED Requirements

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

When the visible-findings set is non-empty, the footer SHALL include navigation, inspect, select, allow-list, mask, paths, hide-accepted toggle, rescan, back, quit, and help.

When the visible-findings set is empty (the initial scan was clean, or all findings have been allow-listed and the hide-accepted view mode is on), the footer SHALL hide every binding whose action is a no-op in that state — `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths` — leaving only the bindings that still do something useful: `h` (toggle hide-accepted), `r` (rescan), `Esc` (back), `q` (quit), and `?` (help).

The footer SHALL be re-evaluated on every state change that affects the visible-findings set: initial mount, allow-list re-resolve, and view-mode toggle. Implementations call Textual's `refresh_bindings()` after such changes so the `Footer` re-queries `check_action`.

#### Scenario: full footer when findings are visible

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the screen is rendered
- **THEN** the footer contains `Inspect`, `Select`, `Allow-list`, mask actions, `Paths`, `Show accepted` or `Hide accepted`, `Re-scan`, `Menu`, `Quit`, `Help`

#### Scenario: empty-state footer after allow-listing the last finding

- **GIVEN** the scan-results screen has exactly one visible finding and `_hide_allowed=True`
- **WHEN** the user allow-lists that finding and the table becomes empty
- **THEN** the footer no longer contains `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, or `Paths`
- **AND** the footer still contains `Show accepted`, `Re-scan`, `Menu`, `Quit`, and `Help`

#### Scenario: footer restores when toggling accepted back into view

- **GIVEN** the table is empty and the footer is in its empty state
- **WHEN** the user presses `h` and previously-hidden accepted findings reappear
- **THEN** the footer reverts to the full set of bindings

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
