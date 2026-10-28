## MODIFIED Requirements

### Requirement: scan-exit-codes

The scan command SHALL exit with code 0 when the repository TLP level is
GREEN (no active findings).

The scan command SHALL exit with code 1 when the repository TLP level is
AMBER (active findings present, but none classify as RED).

The scan command SHALL exit with code 2 when the repository TLP level is
RED (secrets / credentials or payment & cardholder (PCI) data present).

The exit codes follow the standard `0 = ok, 1 = warning, 2 = error`
convention.

The exit code SHALL reflect the TLP level regardless of the output format selected.

#### Scenario: GREEN scan exits 0

- GIVEN a repository with no findings
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 0

#### Scenario: AMBER scan exits 1

- GIVEN a repository with a confirmed INFRASTRUCTURE finding and no SECRET / PCI findings
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 1

#### Scenario: RED scan exits 2

- GIVEN a repository with a confirmed SECRET finding
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 2

#### Scenario: exit code consistent across output formats

- GIVEN a RED scan result
- WHEN the user runs `zeppelin scan --format json` or `zeppelin scan --format sarif`
- THEN the process still exits with code 2
