## ADDED Requirements

### Requirement: tui-section-hide-low-trust-key

The `[tui]` section of `.zeppelin.toml` SHALL accept an additional key `hide_low_trust` of type `bool` with default `false`.

When `hide_low_trust` is `true`, the scan-results screen of the interactive TUI SHALL hide findings whose `trust_level` is `TrustLevel.LOW` from the rendered table on initial load. When `false`, LOW-trust findings SHALL render as today.

The system SHALL raise a configuration error with the file path and the offending key when `hide_low_trust` has a value of the wrong type.

The system SHALL preserve the existing layered-merge behaviour established for the `[tui]` section: field-level merge across built-in defaults, org `.zeppelin.toml`, repo `.zeppelin.toml`, with later layers overriding individual fields.

The `hide_low_trust` setting SHALL have no effect on scanning, classification, allow-list resolution semantics, the TLP score in `result.tlp_level`, or any non-interactive output format. It is read only by the TUI.

The `hide_low_trust` setting SHALL be independent of the `hide_allowed_after_action` setting. Both keys may be set together; both default to their own documented defaults when absent. The strict-key validator established for the `[tui]` section SHALL accept both keys without raising an unknown-key error.

The `hide_low_trust` setting SHALL be independent of the CLI `--show-low-confidence` flag. The CLI flag controls inclusion of `SUPPRESSED` findings (confidence below `thresholds.low`) in non-interactive output; the TUI setting controls visibility of `LOW`-trust findings (confidence above `thresholds.low` but below `thresholds.medium`) in the interactive scan-results screen. The two settings target different finding sets and never interact.

#### Scenario: default value is false when key absent

- **GIVEN** a project directory with a `.zeppelin.toml` whose `[tui]` section omits `hide_low_trust`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: default value is false when section absent

- **GIVEN** a project directory with a `.zeppelin.toml` that does not contain a `[tui]` section
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: explicit true overrides default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `true`

#### Scenario: explicit false matches default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: wrong type raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = "yes"`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the key name `hide_low_trust`

#### Scenario: repo config overrides org config field-level

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_low_trust = true`
- **AND** a repo `.zeppelin.toml` with `[tui] hide_low_trust = false`
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_low_trust` resolves to `false` (repo overrides org)

#### Scenario: org config propagates when repo unset

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_low_trust = true`
- **AND** a repo `.zeppelin.toml` with no `hide_low_trust` key (the rest of `[tui]` may be present or absent)
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_low_trust` resolves to `true` (org value retained because repo did not set it)

#### Scenario: hide_low_trust and hide_allowed_after_action coexist

- **GIVEN** a `.zeppelin.toml` containing `[tui]` with both `hide_low_trust = true` and `hide_allowed_after_action = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `true`
- **AND** `tui.hide_allowed_after_action` resolves to `false`
- **AND** no configuration error is raised

#### Scenario: tui section does not affect non-interactive output

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** the user runs `zeppelin scan --non-interactive`
- **THEN** the non-interactive output continues to display LOW-trust findings as today (the `[tui]` section is ignored outside the TUI)

#### Scenario: tui setting does not interact with CLI show-low-confidence flag

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** the user runs `zeppelin scan --show-low-confidence`
- **THEN** the CLI output includes `SUPPRESSED` findings (those below `thresholds.low`) as today
- **AND** the `[tui]` setting has no bearing on which findings the CLI includes
