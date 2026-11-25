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

### Requirement: own-file-no-follow

The system SHALL NOT read or write `.zeppelin.toml` or `.zeppelin-allow` of a scanned repository, at its root or nested, through a symbolic link, whatever the link points to: a file outside or inside the repository, a missing target, a directory or another link. One reader and one writer SHALL serve every command that reads or writes these two files.

#### Rule: reading

The reader SHALL raise an error that identifies a symlink as such, so that each caller says why the file was not used (`toml-parsing` in `shared-config`, `allow-file-recognition` in `pipeline-allow-list`). It SHALL make the checks of `no-follow-reading`: the type without following links, the open refusing a link, and the type again on the opened descriptor, so a path replaced by a link after the first check is not read either. Every message about a refused link SHALL tell the user to replace the link with a regular file.

The reader SHALL return the content of a regular file only. The open SHALL NOT block, and the type SHALL be decided on the opened descriptor, so a FIFO, a socket, a device or a directory with one of the two names is refused at once with an error that says what it is (`Is a FIFO`, `Is a socket`, `Is a device`, `Is a directory`), not the system's text for the failed open; a command never waits on one. This holds where a link is followed as well (the org directory, below): the link's target has to be a regular file.

#### Rule: writing

The writer SHALL refuse a path that is a symlink and write nothing; no file is created where a dangling link points. It SHALL also refuse, and leave in place, anything else at the path that is not a regular file. Otherwise it SHALL write the complete content to a new file in the same directory, flush it to disk, give it the mode of the file it replaces and rename it over the path. A rename replaces the directory entry itself, so a link put at the path after the check is replaced, not written through. A write that fails SHALL leave the existing file unchanged and no temporary file behind. An existing file that is not writable SHALL be refused.

Replacing a file needs a directory that can be written: a writable file in a directory that is not writable is refused, where a write in place would have succeeded. Every command SHALL report that, like any other error of the writer, as an error of the write with the system's error text, never as an unhandled error; adding an allow entry adds the hint that the file and its directory must be writable (`file-writing` in `pipeline-allow-list`).

#### Rule: the temporary file

The temporary file is named `<file name>.<random>.tmp`. Only a process killed between creating and renaming it leaves one behind. Such a file is then scanned like any other, as a leftover of a cache write is (`cache-file-safety` in `pipeline-cache`): a name alone hides nothing from a scan. `.zeppelin.toml.*.tmp` and `.zeppelin-allow.*.tmp` belong in `.gitignore`.

#### Rule: hard links

A hard link cannot be told from the file it names and is read like any regular file. A file with more than one hard link SHALL be written in place, so every name sees the new content, and the old bytes SHALL be written back (best effort) if that write fails part-way. Git does not record hard links, so a checkout never holds one to a file outside the repository: a hard link there was made by the operator of the machine.

#### Rule: what is the operator's own

The directory given with `--org-config` is named by the operator and lies outside the scanned repository: its `.zeppelin.toml` and `.zeppelin-allow` MAY be symlinks (a mounted or shared configuration) and are followed. So is a symlink in a directory above the scan root (`symlink-path-arguments` in `cli-interface`).

#### Rule: known limits

The checks cover the last path component only. A directory inside the repository that is replaced by a symlink while a command runs is not detected, as for scanned files (`no-follow-reading`): closing that needs a descriptor-relative open per directory level, and it takes write access to the working tree during the run. On a platform without `O_NOFOLLOW` the first type check still applies, with the window between check and open that implies.

#### Scenario: symlink is not read

- GIVEN a path that is a symlink to a regular file, a dangling symlink, a symlink to a directory, or a symlink to another symlink
- WHEN the reader is called
- THEN it raises the symlink error and reads nothing

#### Scenario: path replaced by a symlink after the type check is not read

- GIVEN a regular file that is replaced by a symlink after the first type check and before it is opened
- WHEN the reader is called on a platform with `O_NOFOLLOW`
- THEN it raises the symlink error

#### Scenario: FIFO, socket or directory is not read

- GIVEN a path that is a FIFO without a writer, a socket or a directory
- WHEN the reader is called, with or without following links
- THEN it raises an error at once and does not block

#### Scenario: FIFO, socket or directory is not replaced

- GIVEN a path that is a FIFO, a socket or a directory
- WHEN the writer is called
- THEN it raises an error, the path is what it was and no temporary file is left

#### Scenario: writable file in a directory that is not writable

- GIVEN a writable regular file in a directory without write permission
- WHEN the writer is called
- THEN it raises a permission error, the file holds its old bytes and no temporary file is left

#### Scenario: symlink is not written through

- GIVEN a path that is a symlink to a file outside the repository, or a dangling symlink
- WHEN the writer is called
- THEN it raises the symlink error, the target is unchanged or still missing, the link is kept and no temporary file is left

#### Scenario: regular file is replaced atomically

- GIVEN an existing regular file with mode 0600
- WHEN the writer is called
- THEN the path holds the new content in a new file with mode 0600 and the directory holds no other new file

#### Scenario: symlink put at the path during the write

- GIVEN a regular file that is replaced by a symlink to a file outside the repository after the writer checked it
- WHEN the write completes
- THEN the path is a regular file with the new content and the outside file is unchanged

#### Scenario: failed write

- GIVEN an existing regular file
- WHEN the write fails at flushing to disk, at setting the mode or at the rename
- THEN the error is raised, the file holds its old bytes and no temporary file is left

#### Scenario: hard-linked file

- GIVEN a file with a second hard link
- WHEN the writer is called
- THEN both names hold the new content
