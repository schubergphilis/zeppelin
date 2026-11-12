## ADDED Requirements

### Requirement: printable-spelling-matching

An allow file is UTF-8 TOML, so `path` and `match` SHALL be compared with the printable spelling of the finding's file path and match (`undecodable-file-names` in `shared-data-models`). For a file name that is valid UTF-8 the printable spelling is the name itself; for one that is not, it is the spelling every report prints, so the name can be copied from a report into an entry. Names are compared exactly, never Unicode-normalised.

#### Scenario: entry for a file name that is not valid UTF-8

- GIVEN a finding in a file whose name is the bytes `schl\xfcssel.jks`
- AND an entry with `path = "schl\\xfcssel.jks"` (TOML for the printed name)
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed
