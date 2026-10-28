## ADDED Requirements

### Requirement: tui-section-parsing

The system SHALL accept an optional `[tui]` section in `.zeppelin.toml` containing user-interface preferences for the interactive `zeppelin interactive` TUI.

The system SHALL accept the following keys under `[tui]`:

| Key | Type | Default | Description |
|---|---|---|---|
| `hide_allowed_after_action` | bool | `true` | When `true`, the scan-results screen hides allow-listed findings from the table. When `false`, they remain visible with their `[accepted]` marker. |

The system SHALL raise a configuration error with the file path and the offending key when `[tui]` contains a key that is not recognised, or when a recognised key has a value of the wrong type.

The system SHALL preserve the existing layered-merge behaviour for the `[tui]` section: field-level merge across built-in defaults, org `.zeppelin.toml`, repo `.zeppelin.toml`, with later layers overriding individual fields.

The settings exposed under `[tui]` SHALL have no effect on scanning, classification, allow-list resolution semantics, or any non-interactive output format. They are read only by the TUI.

#### Scenario: default value is true when section absent

- **GIVEN** a project directory with a `.zeppelin.toml` that does not contain a `[tui]` section
- **WHEN** configuration is loaded
- **THEN** `tui.hide_allowed_after_action` resolves to `true`

#### Scenario: explicit false overrides default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_allowed_after_action` resolves to `false`

#### Scenario: wrong type raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = "yes"`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the key name

#### Scenario: unknown key raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] no_such_option = true`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the unknown key name

#### Scenario: repo config overrides org config field-level

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_allowed_after_action = false`
- **AND** a repo `.zeppelin.toml` with no `[tui]` section
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_allowed_after_action` resolves to `false` (org value retained because repo did not set it)

#### Scenario: tui section does not affect non-interactive output

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = true`
- **WHEN** the user runs `zeppelin scan --non-interactive --show-allowed`
- **THEN** the non-interactive output continues to display allow-listed findings as today (the `[tui]` section is ignored outside the TUI)
