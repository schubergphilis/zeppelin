# File Utilities

## Purpose

Provides a single entry point for reading file contents as text, with consistent binary detection, size enforcement, and encoding handling, so that all scanning plugins share the same file-reading logic and failure semantics.

## Requirements

### Requirement: utf8-text-reading

The system SHALL read a file and return its contents as a UTF-8 string.

The system SHALL replace any bytes that are not valid UTF-8 with the Unicode replacement character (U+FFFD) rather than raising an error.

#### Scenario: valid UTF-8 file is read successfully

- GIVEN a file containing valid UTF-8 text
- WHEN the file is read
- THEN the full contents are returned as a string

#### Scenario: non-UTF-8 bytes are replaced

- GIVEN a file containing bytes that are not valid UTF-8 (e.g., Latin-1 encoded text)
- WHEN the file is read
- THEN the valid portions are preserved and invalid bytes are replaced with U+FFFD

#### Scenario: empty file returns empty string

- GIVEN a file with zero bytes
- WHEN the file is read
- THEN an empty string is returned

### Requirement: binary-detection

The system SHALL detect binary files by checking for null bytes (0x00) in the first 512 bytes of the file.

The system SHALL return None for any file identified as binary.

The system SHALL NOT treat null bytes beyond the first 512 bytes as evidence of a binary file.

#### Scenario: null byte in first 512 bytes

- GIVEN a file whose first 512 bytes contain at least one null byte
- WHEN the file is read
- THEN None is returned

#### Scenario: null byte at position 511

- GIVEN a file with a null byte at exactly byte position 511 (the last byte of the detection window)
- WHEN the file is read
- THEN None is returned

#### Scenario: null byte only after first 512 bytes

- GIVEN a file whose first 512 bytes contain no null bytes but byte 513 or later contains a null byte
- WHEN the file is read
- THEN the file contents are returned as a string (not rejected as binary)

#### Scenario: file consisting entirely of null bytes

- GIVEN a file containing only null bytes
- WHEN the file is read
- THEN None is returned

### Requirement: size-limit

The system SHALL enforce a configurable maximum file size.

The system SHALL return None for any file whose size strictly exceeds the maximum.

The system SHALL accept a file whose size is exactly equal to the maximum.

The system SHALL default to a maximum size of 1,000,000 bytes when no limit is specified.

#### Scenario: file within size limit

- GIVEN a file of 100 bytes and a maximum size of 100
- WHEN the file is read
- THEN the file contents are returned

#### Scenario: file exceeding size limit

- GIVEN a file of 101 bytes and a maximum size of 100
- WHEN the file is read
- THEN None is returned

#### Scenario: default size limit applies

- GIVEN a file of 1,000,001 bytes and no explicit size limit
- WHEN the file is read
- THEN None is returned

#### Scenario: zero maximum size

- GIVEN a maximum size of 0
- WHEN a non-empty file is read
- THEN None is returned

### Requirement: graceful-failure

The system SHALL return None when a file cannot be read, rather than raising an exception.

This SHALL cover at minimum: missing files, permission-denied errors, and paths that are not regular files.

#### Scenario: file does not exist

- GIVEN a path that does not exist on the filesystem
- WHEN the file is read
- THEN None is returned

#### Scenario: permission denied

- GIVEN a file that exists but the process lacks read permission
- WHEN the file is read
- THEN None is returned

#### Scenario: path is a directory

- GIVEN a path that refers to a directory rather than a file
- WHEN the file is read
- THEN None is returned

### Requirement: no-follow-reading

The system SHALL NOT read a file through a symbolic link: `read_text` SHALL return None for a path that is a symlink, whatever it points to, exactly as for a missing file or a directory. The type SHALL be checked without following links (`lstat`), and again on the opened descriptor, with the open itself refusing a link (`O_NOFOLLOW`) and never blocking (`O_NONBLOCK`) where the platform provides those flags.

#### Rule: one reader for every re-read

Every component that re-reads a scanned file by its path after discovery (plugins, cache file hashing, CSV column assignment, context adjustment, the inline-allow comment check, the TUI source view) SHALL use this reader, or the same checks, so a file replaced by a symlink after discovery is not read either. This covers the file itself, not a parent directory replaced by a symlink (`O_NOFOLLOW` applies to the last component only).

#### Scenario: symlink to a regular file is not read

- GIVEN a symlink to a regular file
- WHEN the file is read
- THEN None is returned

#### Scenario: broken and looping symlinks do not raise

- GIVEN a dangling symlink and two symlinks pointing at each other
- WHEN each is read
- THEN None is returned and nothing is raised

#### Scenario: path replaced by a symlink after the type check

- GIVEN a regular file that is replaced by a symlink after its `lstat` and before it is opened
- WHEN the file is read on a platform with `O_NOFOLLOW`
- THEN None is returned

#### Scenario: FIFO is not opened in a blocking way

- GIVEN a FIFO
- WHEN it is read
- THEN None is returned at once
