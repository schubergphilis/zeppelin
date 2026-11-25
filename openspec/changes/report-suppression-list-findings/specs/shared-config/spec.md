## MODIFIED Requirements

### Requirement: tui-section-hide-low-trust-key

The `[tui]` section of `.zeppelin.toml` SHALL accept an additional key `hide_low_trust` of type `bool` with default `false`.

When `hide_low_trust` is `true`, the scan-results screen of the interactive TUI SHALL hide findings whose `trust_level` is `TrustLevel.LOW` from the rendered table on initial load. When `false`, LOW-trust findings SHALL render as today.

The system SHALL raise a configuration error with the file path and the offending key when `hide_low_trust` has a value of the wrong type.

The system SHALL preserve the existing layered-merge behaviour established for the `[tui]` section: field-level merge across built-in defaults, org `.zeppelin.toml`, repo `.zeppelin.toml`, with later layers overriding individual fields.

The `hide_low_trust` setting SHALL have no effect on scanning, classification, allow-list resolution semantics, the TLP score in `result.tlp_level`, or any non-interactive output format. It is read only by the TUI.

The `hide_low_trust` setting SHALL be independent of the `hide_allowed_after_action` setting. Both keys may be set together; both default to their own documented defaults when absent. The strict-key validator established for the `[tui]` section SHALL accept both keys without raising an unknown-key error.

The `hide_low_trust` setting SHALL be independent of the CLI `--show-suppressed` flag. `--show-suppressed` controls inclusion of `SUPPRESSED` findings (confidence below `thresholds.low`, or suppressed by a plugin's suppression list: `show-suppressed-flag` in `cli-interface`) in non-interactive output; the TUI setting controls visibility of `LOW`-trust findings (confidence above `thresholds.low` but below `thresholds.medium`) in the interactive scan-results screen. The two settings target different finding sets and never interact.

The `hide_low_trust` setting SHALL be independent of the CLI `--hide-low-trust` flag. Both target the same finding set — findings whose `trust_level` is `TrustLevel.LOW` — but they take effect on different surfaces. `[tui] hide_low_trust` affects only the interactive TUI's scan-results screen. `--hide-low-trust` affects only the non-interactive terminal (rich) and plain output of the `scan` command. Neither knob reads the other; a user who wants the LOW-trust filter active on both surfaces SHALL set both. This separation preserves the contract that the `[tui]` section is read only by the TUI and does not bleed into non-interactive output.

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

#### Scenario: tui setting does not interact with CLI show-suppressed flag

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** the user runs `zeppelin scan --show-suppressed`
- **THEN** the CLI output includes `SUPPRESSED` findings (those below `thresholds.low` and those suppressed by a suppression list) as today
- **AND** the `[tui]` setting has no bearing on which findings the CLI includes

#### Scenario: tui setting does not interact with CLI hide-low-trust flag

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **AND** a scan that produces at least one LOW-trust finding
- **WHEN** the user runs `zeppelin scan` (without `--hide-low-trust`)
- **THEN** the CLI output continues to display the LOW-trust finding (the `[tui]` setting does not propagate to CLI output)

#### Scenario: CLI hide-low-trust flag does not modify TUI config

- **GIVEN** a `.zeppelin.toml` whose `[tui]` section has `hide_low_trust = false` (or omits the key)
- **WHEN** the user runs `zeppelin scan --hide-low-trust`
- **THEN** the `.zeppelin.toml` file is not modified
- **AND** a subsequent `zeppelin interactive` session reads `tui.hide_low_trust` as `false`
