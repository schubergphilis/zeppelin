## ADDED Requirements

### Requirement: allowlist-parse-error-warnings

The CLI SHALL warn users when `.zeppelin-allow` files fail to parse, since broken allow-list files affect which findings are marked as allowed.

The system SHALL print a warning to stderr for each `.zeppelin-allow` file that fails to parse during scanning.

The system SHALL include the file path in the warning message.

#### Scenario: CLI warns on unparseable allow-list file

- **WHEN** a non-interactive scan encounters a `.zeppelin-allow` file with invalid TOML
- **THEN** a warning is printed to stderr that includes the file path

#### Scenario: no warning when all allow-list files are valid

- **WHEN** all `.zeppelin-allow` files under the scan root contain valid TOML
- **THEN** no allow-list parse warnings are printed

#### Scenario: valid entries still loaded despite one broken file

- **WHEN** one `.zeppelin-allow` file fails to parse and another is valid
- **THEN** a warning is printed for the broken file
- **AND** entries from the valid file are applied normally
