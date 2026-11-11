## ADDED Requirements

### Requirement: Crash file encoding
The crash file SHALL be written as UTF-8 with any character UTF-8 cannot encode written as a backslash escape, so a traceback that quotes a file name that is not valid UTF-8 cannot make the crash handler itself fail.

#### Scenario: Traceback quoting a file name that is not valid UTF-8
- **WHEN** the crash handler writes a report for an exception whose message holds the surrogate escape U+DCFC (`schl\udcfcssel.jks`)
- **THEN** the system SHALL write the crash file without raising
- **AND** the file SHALL decode as strict UTF-8 and contain `schl\udcfcssel.jks` as backslash-escaped text
