## MODIFIED Requirements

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

- **GIVEN** a scan produced findings whose computed TLP level is AMBER
- **WHEN** the user toggles `hide_low_trust` on and off any number of times
- **THEN** `result.tlp_level` remains AMBER and the status-bar TLP token is unchanged

#### Scenario: counts reflect the unfiltered finding set

- **GIVEN** a scan produced 5 active findings of which 3 are LOW-trust and 1 is allow-listed
- **AND** both `hide_low_trust` and `hide_allowed` are enabled
- **WHEN** the scan-results screen renders
- **THEN** the table shows 1 row
- **AND** the status bar's `total`, `active`, and `allowed` counts are computed from all 5 findings (they do not change when filters toggle)
