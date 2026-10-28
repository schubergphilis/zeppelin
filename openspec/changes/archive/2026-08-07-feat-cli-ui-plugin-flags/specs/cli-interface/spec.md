## MODIFIED Requirements

### Requirement: plugin-control

The scan command SHALL accept `--enable-plugin` and `--disable-plugin` options, each repeatable.

`--enable-plugin` SHALL add the named plugin to the active set (configuration or defaults).

`--disable-plugin` SHALL remove the named plugin from the active set.

When both are specified, enables are applied before disables.

The `ui` command SHALL also accept `--enable-plugin` and `--disable-plugin` options, each repeatable, with the same behavior as the `scan` command.

#### Scenario: enable a non-default plugin

- **GIVEN** a plugin `test_plugin` that is disabled by default
- **WHEN** the user runs `zeppelin scan --enable-plugin test_plugin`
- **THEN** `test_plugin` is included in the active plugin set

#### Scenario: disable a default plugin

- **GIVEN** a plugin `regex_pii` that is enabled by default
- **WHEN** the user runs `zeppelin scan --disable-plugin regex_pii`
- **THEN** `regex_pii` is removed from the active plugin set

#### Scenario: disable all plugins produces GREEN

- **GIVEN** all default plugins are disabled via repeated `--disable-plugin`
- **WHEN** the scan runs
- **THEN** no findings are produced and the result is GREEN

#### Scenario: enable and disable together

- **GIVEN** `--enable-plugin test_plugin --disable-plugin regex_pii --disable-plugin gitleaks`
- **WHEN** the scan runs
- **THEN** the active set contains `test_plugin` but not `regex_pii` or `gitleaks`

#### Scenario: ui command accepts enable-plugin flag

- **GIVEN** a plugin `test_plugin` that is disabled by default
- **WHEN** the user runs `zeppelin ui --enable-plugin test_plugin`
- **THEN** `test_plugin` is included in the active plugin set for the TUI session

#### Scenario: ui command accepts disable-plugin flag

- **GIVEN** a plugin `regex_pii` that is enabled by default
- **WHEN** the user runs `zeppelin ui --disable-plugin regex_pii`
- **THEN** `regex_pii` is removed from the active plugin set for the TUI session

#### Scenario: ui command enable and disable together

- **GIVEN** `--enable-plugin test_plugin --disable-plugin regex_pii`
- **WHEN** the user runs `zeppelin ui` with these flags
- **THEN** the active plugin set contains `test_plugin` but not `regex_pii`
