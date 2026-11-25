# Spec Delta

## MODIFIED Requirements

### Requirement: default-excludes

The system SHALL exclude `.git/`, `.venv/`, `venv/`, `node_modules/`, and `__pycache__/` from scanning by default.

The system SHALL also leave a `.zeppelin-allow` file and a `.zeppelin-cache.json` file out of the scan by default, but only when the file is what its name says (`zeppelin-named-files` in `pipeline-scanning`). A file with one of those names that is not is scanned.

The `--no-default-excludes` flag SHALL disable all default path exclusions, causing the scanner to process every file.

#### Scenario: default excludes are active

- GIVEN a repository with `.git/`, `.venv/`, and `node_modules/` directories
- WHEN the user runs `zeppelin scan` without `--no-default-excludes`
- THEN files in those directories are not scanned

#### Scenario: --no-default-excludes disables exclusions

- GIVEN a repository with `.git/` and `.venv/` directories
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN the scanner configuration has `use_default_excludes` set to False

#### Scenario: a file named like an allow file that is not one turns the scan RED

- GIVEN a repository whose only content is `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the findings are listed under `sub/.zeppelin-allow` and the exit code is 2

#### Scenario: --no-default-excludes scans a real allow file

- GIVEN a repository whose `.zeppelin-allow` is an allow file with a match value a detector reports
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN findings are reported in `.zeppelin-allow`

### Requirement: allowlist-parse-error-warnings

The CLI SHALL warn users when a `.zeppelin-allow` file is not an allow file (`allow-file-recognition` in `pipeline-allow-list`), which includes a file that fails to parse, since its entries are not used and that changes which findings are marked as allowed.

The system SHALL print one warning line to stderr for each such file during scanning, in every output format: `Warning: <path> is not a Zeppelin allow file, so its entries are not used: <reason>`.

The system SHALL include the file path in the warning message, and the reason given by `allow-file-recognition`.

The warning SHALL NOT change the exit code: it stays the code of the scan's TLP level. Standard output SHALL be unchanged by it, so JSON output stays parseable; the JSON report does not carry the warning.

#### Scenario: CLI warns on unparseable allow-list file

- **WHEN** a non-interactive scan encounters a `.zeppelin-allow` file with invalid TOML
- **THEN** a warning is printed to stderr that includes the file path

#### Scenario: no warning when all allow-list files are valid

- **WHEN** all `.zeppelin-allow` files under the scan root are allow files
- **THEN** no allow-file warnings are printed

#### Scenario: valid entries still loaded despite one broken file

- **WHEN** one `.zeppelin-allow` file fails to parse and another is valid
- **THEN** a warning is printed for the broken file
- **AND** entries from the valid file are applied normally

#### Scenario: warning for valid TOML that is not an allow file

- **GIVEN** `sub/.zeppelin-allow` holding `db_password = "<credential>"` and no `allow` key
- **WHEN** the user runs `zeppelin scan --format json --non-interactive`
- **THEN** stderr holds one line starting `Warning: ` that names `sub/.zeppelin-allow`, says it is not a Zeppelin allow file and that its entries are not used, and names the key `db_password` but not its value
- **AND** standard output is the JSON report, and the exit code is that of the findings

#### Scenario: an invalid entry in an allow file adds no file warning

- **GIVEN** a `.zeppelin-allow` that is an allow file with one invalid entry and one valid entry
- **WHEN** a non-interactive scan runs
- **THEN** the invalid entry is reported once, by the entry warning of `entry-validity`
- **AND** no warning says the file is not an allow file
