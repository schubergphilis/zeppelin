## MODIFIED Requirements

### Requirement: directory-scoped-files

Changed: "The system SHALL skip `.zeppelin-allow` files that cannot be parsed" now also requires reporting the file path and error to the caller, rather than silently skipping.

The system SHALL skip `.zeppelin-allow` files that cannot be parsed and SHALL report the file path and error to the caller.

#### Scenario: malformed file is skipped with error reported

- GIVEN a `.zeppelin-allow` file that contains invalid TOML
- AND a finding in that directory
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed
- AND the parse error is reported to the caller with the file path and error message

## ADDED Requirements

### Requirement: file-writing

The write contract for `.zeppelin-allow` files was missing entirely. This caused encoding mismatches on Windows (cp1252 vs UTF-8) when predefined reasons contained non-ASCII characters (em dashes). Adds encoding, character restriction, and resilience requirements.

The system SHALL write `.zeppelin-allow` files with explicit UTF-8 encoding.

The system SHALL read existing `.zeppelin-allow` files with UTF-8 encoding and replacement-character error handling when appending entries, so that a file with encoding errors does not prevent adding new entries.

The system SHALL restrict reason strings to ASCII characters only (code points 0-127).

All predefined allow-list reason suggestions SHALL contain only ASCII characters.

The allow-list dialog and edit-reason dialog SHALL validate that custom reason input contains only ASCII characters. Non-ASCII input SHALL be rejected with a visible error message.

The system SHALL raise an error if `append_allow_entry` is called with a non-ASCII reason string (defense in depth).

### Requirement: parse-error-reporting

Parse errors were silently swallowed. The allow-list loading function now returns parse error information alongside successfully loaded entries.

### Requirement: parse-error-display

Parse errors affect which findings are marked as allowed. Users must see broken files. Adds TUI warning banners on scan results and manage allow-list screens.
