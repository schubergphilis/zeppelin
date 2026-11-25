## MODIFIED Requirements

### Requirement: bounded-binary-read

`read_text` SHALL reject a binary file without reading it fully into memory. The text-or-binary decision (`binary-detection` in `shared-fileutil`) uses the sniff window, the leading 8192 bytes: for a binary file `read_text` SHALL return `None` after reading at most that window, and MUST NOT read the remainder of the file.

This requirement constrains read volume only:

- a file exceeding the size limit returns `None` via the `stat()` size guard, without being opened for reading;
- an unreadable file (raising `OSError`) returns `None`;
- a text file is read once, in full, and decoded as `utf8-text-reading` in `shared-fileutil` says.

#### Scenario: large binary rejected without full read

- **WHEN** `read_text` is called on a binary file within the size limit whose total size far exceeds the sniff window
- **THEN** it returns `None` and reads at most the leading sniff window — it does not read the entire file into memory

#### Scenario: text file decoded byte-identically

- **WHEN** `read_text` is called on a UTF-8 file within the size limit that holds no NUL byte and no byte order mark
- **THEN** it returns the UTF-8 decoding of the whole file, with invalid bytes replaced

#### Scenario: oversized file rejected by size guard

- **WHEN** `read_text` is called on a file whose size exceeds the maximum
- **THEN** it returns `None` without opening the file for reading

#### Scenario: unreadable file returns None

- **WHEN** `read_text` is called on a path that raises `OSError` on stat or open
- **THEN** it returns `None`
