## MODIFIED Requirements

### Requirement: scan-results-sort-mode-entry-exit

The interactive scan-results screen SHALL provide a `sort mode` sub-state that is entered by pressing the binding `s` and exited by pressing `s` again or `Esc`.

While sort mode is active, the screen's `Footer` SHALL display only the sort-mode bindings (`Left`, `Right`, `Space Apply`, `Esc Done`) and SHALL hide every binding that is meaningful only outside sort mode (`Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, `Show accepted` / `Hide accepted`, the three trust-filter toggles `CONFIRMED` / `REVIEW` / `LOW`, `Re-scan`, `Menu`).

The enumerated list above is illustrative, not exhaustive. The governing rule is the word *only*: any binding added to the scan-results screen that is meaningful outside sort mode SHALL be hidden while sort mode is active, whether or not it is named here. The trust-filter bindings are named explicitly because they were added after this requirement was first written (see `scan-results-trust-filter-sort-interaction`).

While sort mode is inactive, the screen's `Footer` SHALL display the sort-mode-entry binding (`Sort`) alongside the existing scan-results bindings, and SHALL hide the sort-mode bindings.

The `s` binding SHALL only be active on the scan-results screen — the menu, settings, allow-list manager, and inspector screens are unaffected.

On entering sort mode, the sort-mode selection cursor (see `scan-results-sort-mode-column-cycling`) SHALL be initialised to the active sort column.

#### Scenario: pressing s enters sort mode

- **GIVEN** the scan-results screen is displayed with at least one visible finding and sort mode is inactive
- **WHEN** the user presses `s`
- **THEN** sort mode becomes active
- **AND** the footer displays the sort-mode bindings (`Left`, `Right`, `Space Apply`, `Esc Done`)
- **AND** the footer no longer displays `Inspect`, `Select`, `Allow-list`, `Unmask`, `Paths`, `Re-scan`, or `Menu`
- **AND** the footer no longer displays the trust-filter labels `CONFIRMED`, `REVIEW`, or `LOW`
- **AND** the selection cursor is on the active sort column

#### Scenario: pressing s while in sort mode exits sort mode

- **GIVEN** sort mode is active on the scan-results screen
- **WHEN** the user presses `s`
- **THEN** sort mode becomes inactive
- **AND** the footer reverts to the normal scan-results bindings, including the `Sort` entry-binding label and the three trust-filter labels

#### Scenario: pressing Esc while in sort mode exits sort mode without leaving the screen

- **GIVEN** sort mode is active on the scan-results screen
- **WHEN** the user presses `Esc`
- **THEN** sort mode becomes inactive
- **AND** the scan-results screen remains displayed (the `Esc`-as-back-to-menu binding does NOT fire)

#### Scenario: s binding is not active on other screens

- **GIVEN** the user is on the main menu screen
- **WHEN** the user presses `s`
- **THEN** no sort mode is entered (the binding is scoped to the scan-results screen)
