## ADDED Requirements

### Requirement: plugin-control-per-invocation

`--enable-plugin` and `--disable-plugin` SHALL apply to the invocation they were given for only. For `ui` and `interactive` they apply to every scan of that TUI session and SHALL NOT be written to the repository `.zeppelin.toml` when the settings screen saves (see the cli-tui-shell requirement settings-command-line-overrides-not-saved).

#### Scenario: ui disable-plugin flag is not saved

- **GIVEN** a plugin `regex_pii` that is enabled by default
- **WHEN** the user runs `zeppelin ui --disable-plugin regex_pii` and saves in the settings screen
- **THEN** `regex_pii` is removed from the active plugin set for the TUI session
- **AND** the repository `.zeppelin.toml` does not record the flag
