## ADDED Requirements

### Requirement: undecodable-file-discovery

The system SHALL discover and scan a file whose name is not valid UTF-8, never skip it; its path is held as Python decodes it (surrogate escapes), see `undecodable-file-names` in `shared-data-models`. An exclude pattern SHALL exclude such a path when it matches either the path as held or its printable spelling, so a name copied from a report into `exclude_paths` takes effect. For every other path the two are the same string.

#### Scenario: file name that is not valid UTF-8 is scanned and excludable by its printable spelling

- GIVEN a scan root containing a file whose name is the bytes `schl\xfcssel.jks`
- WHEN file discovery runs
- THEN the file is in the file list
- AND with `exclude_paths=["schl\\xfcssel.jks"]` (the name as reports print it) it is excluded
