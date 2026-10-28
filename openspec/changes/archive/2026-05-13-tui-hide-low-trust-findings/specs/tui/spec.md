## ADDED Requirements

### Requirement: scan-results-hide-low-trust-view-mode

The scan-results screen SHALL support a `hide_low_trust` view mode. When the mode is enabled, findings whose `trust_level` equals `TrustLevel.LOW` SHALL be excluded from the rendered table. When the mode is disabled, LOW-trust findings SHALL be rendered as today.

The view mode SHALL be initialised on screen load from the value of `tui.hide_low_trust` in the merged configuration. When that key is unset, the mode SHALL default to disabled (LOW-trust findings visible).

The view mode SHALL be runtime-toggleable via the binding `l` (action `toggle_hide_low_trust`). Toggling at runtime SHALL NOT modify any configuration file, SHALL NOT re-execute scanner plugins, and SHALL NOT touch the scan cache.

The `hide_low_trust` filter SHALL compose with the `hide_allowed` filter as a logical AND. A finding is rendered iff it passes both filters: `(not hide_allowed or not finding.allowed) and (not hide_low_trust or finding.trust_level != TrustLevel.LOW)`. Either, both, or neither filter may be active.

The status bar of the scan-results screen SHALL display `Low-trust: hidden` when the mode is enabled and `Low-trust: shown` when the mode is disabled. The indicator SHALL appear after the existing `Allowed: ...` indicator using the same `|` separator. The indicator SHALL update synchronously with every toggle.

The full in-memory finding set SHALL be retained when the mode is enabled — toggling back SHALL re-render the previously hidden LOW-trust findings without rescanning.

The summary `total`, `active`, and `allowed` counts in the status bar SHALL be computed from the unfiltered finding set so they reflect reality regardless of which filters are active.

The `hide_low_trust` filter SHALL be a pure render concern. It SHALL NOT affect the TLP score in `result.tlp_level`, the contents of `result.active_findings`, or any non-interactive output format.

#### Scenario: default mode shows LOW-trust findings

- **GIVEN** a scan completes with one CONFIRMED finding, one REVIEW finding, and one LOW-trust finding
- **AND** the user has not configured `tui.hide_low_trust`
- **WHEN** the scan-results screen renders
- **THEN** the table shows all three rows and the status bar shows `Low-trust: shown`

#### Scenario: explicit config enables hiding

- **GIVEN** the merged configuration has `[tui] hide_low_trust = true`
- **AND** the scan produced one CONFIRMED finding and two LOW-trust findings
- **WHEN** the scan-results screen renders
- **THEN** the table shows exactly one row (the CONFIRMED finding) and the status bar shows `Low-trust: hidden`

#### Scenario: runtime toggle does not write config

- **GIVEN** the screen is rendered with `Low-trust: shown` (the default)
- **WHEN** the user presses `l`
- **THEN** the table redraws without LOW-trust findings, the status bar shows `Low-trust: hidden`, and no file on disk is modified

#### Scenario: toggle-back restores LOW-trust rows from memory

- **GIVEN** the user pressed `l` to hide LOW-trust findings, then pressed `l` again to show them
- **WHEN** the user presses `l` a third time
- **THEN** the previously hidden LOW-trust findings are removed from the table again without any rescan
- **AND** the same set of LOW-trust findings reappears when `l` is pressed once more

#### Scenario: filter composes with hide_allowed

- **GIVEN** the scan produced one CONFIRMED non-allowed finding, one CONFIRMED allowed finding, one LOW-trust non-allowed finding, and one LOW-trust allowed finding
- **WHEN** the user enables both `hide_allowed` and `hide_low_trust`
- **THEN** the table shows exactly one row — the CONFIRMED non-allowed finding

#### Scenario: TLP score unaffected by filter

- **GIVEN** a scan produced findings whose computed TLP level is ORANGE
- **WHEN** the user toggles `hide_low_trust` on and off any number of times
- **THEN** `result.tlp_level` remains ORANGE and the status-bar TLP token is unchanged

#### Scenario: counts reflect the unfiltered finding set

- **GIVEN** a scan produced 5 active findings of which 3 are LOW-trust and 1 is allow-listed
- **AND** both `hide_low_trust` and `hide_allowed` are enabled
- **WHEN** the scan-results screen renders
- **THEN** the table shows 1 row
- **AND** the status bar's `total`, `active`, and `allowed` counts are computed from all 5 findings (they do not change when filters toggle)

### Requirement: scan-results-keybinding-l

The scan-results screen SHALL bind the key `l` to the action `toggle_hide_low_trust` with `priority=True`. The binding SHALL appear in the `Footer` with a dynamic label: `Show low-trust` while LOW-trust findings are hidden, and `Hide low-trust` while they are shown — implemented as a binding pair filtered by `check_action`, mirroring the `h` (accepted) and `m` / `M` (mask) patterns already on the screen.

The binding SHALL only be active on the scan-results screen — the menu, settings, allow-list manager, and finding-inspector screens are unaffected.

The `l` binding SHALL remain visible in the footer when the visible-findings set is empty, so the user can always toggle the filter back on and recover the hidden rows. Specifically, neither `toggle_hide_low_trust` nor `toggle_hide_low_trust_off` SHALL be added to the `_EMPTY_TABLE_HIDDEN` set used by `check_action`.

#### Scenario: binding is registered on scan-results screen only

- **GIVEN** the user is on the menu screen
- **WHEN** the user presses `l`
- **THEN** no view-mode change occurs and no error is raised

#### Scenario: footer label flips with view state

- **GIVEN** the scan-results screen has `_hide_low_trust=False`
- **WHEN** the screen is rendered
- **THEN** the footer shows `Hide low-trust` for the `l` key

- **GIVEN** the scan-results screen has `_hide_low_trust=True`
- **WHEN** the screen is rendered
- **THEN** the footer shows `Show low-trust` for the `l` key

#### Scenario: filter binding remains available when table is empty

- **GIVEN** every finding in the scan is LOW-trust
- **AND** the user enables `hide_low_trust` so the visible table is empty
- **WHEN** the footer is re-evaluated
- **THEN** the footer still contains `Show low-trust`, `Re-scan`, `Menu`, `Quit`, and `Help`
- **AND** the row-action bindings (`Inspect`, `Select`, `Allow-list`, mask actions, `Paths`) are hidden as in the existing empty-state footer rule
- **AND** pressing `l` restores the table

#### Scenario: cursor preservation reuses existing strategy

- **GIVEN** the scan-results screen shows 10 rows and the cursor is on row 4 (a LOW-trust finding) with `_hide_low_trust=False`
- **WHEN** the user presses `l` to enable `hide_low_trust`
- **THEN** the table redraws without the previously LOW-trust rows
- **AND** the cursor lands on the first remaining visible finding whose original index is `>= 4`, falling back to the last visible row if no such row exists
- **AND** when no rows remain, the screen renders without raising
