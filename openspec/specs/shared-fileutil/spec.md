# File Utilities

## Purpose

Provides a single entry point for reading file contents as text, with consistent binary detection, size enforcement, and encoding handling, so that all scanning plugins share the same file-reading logic and failure semantics.

## Requirements

### Requirement: utf8-text-reading

The system SHALL read a file and return its contents as text, decoded with the encoding that `binary-detection` finds: UTF-8, unless a byte order mark or the UTF-16 shape says otherwise.

The system SHALL replace any bytes that are not valid in that encoding with the Unicode replacement character (U+FFFD) rather than raising an error.

#### Rule: byte order mark and NUL characters

The system SHALL leave a byte order mark out of the returned text, and SHALL return a space in place of every NUL character (U+0000): the NUL is dropped, and the words on either side of it stay apart.

#### Rule: positions refer to the decoded text

A line number, a match and a match length that a plugin derives from the returned text refer to that text: a line is a line of text and a length is a number of characters, whatever the encoding of the file.

#### Rule: one decoding for every re-read

Every component that turns a finding's line number back into a line of the file (CSV column assignment, context adjustment, the inline-allow comment check, the TUI source view) SHALL decode the file the same way, so it reads the line the finding was reported on. A file that `binary-detection` calls binary, on which only an external tool such as gitleaks can report, SHALL be decoded as UTF-8 by the inline-allow comment check and the TUI source view.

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

#### Scenario: UTF-16 with a byte order mark

- GIVEN the text `token = "abc"` on line 3 of a file saved as UTF-16, little-endian or big-endian, with a byte order mark and CR LF line ends
- WHEN the file is read
- THEN the returned text equals the original text, without the mark, and `token` is on line 3

#### Scenario: UTF-16 without a byte order mark

- GIVEN the same text saved as UTF-16 without a byte order mark, little-endian or big-endian
- WHEN the file is read
- THEN the returned text equals the original text

#### Scenario: UTF-32 with a byte order mark

- GIVEN the same text saved as UTF-32 with a byte order mark
- WHEN the file is read
- THEN the returned text equals the original text, without the mark

#### Scenario: UTF-8 byte order mark is left out

- GIVEN a UTF-8 file that starts with a byte order mark followed by `key=value`
- WHEN the file is read
- THEN the returned text starts with `key`

#### Scenario: a stray NUL byte becomes a space

- GIVEN a UTF-8 file `ab<NUL>cd`
- WHEN the file is read
- THEN the returned text is `ab cd`

#### Scenario: values separated by NUL bytes stay apart

- GIVEN a file of 600 bytes of text followed by `id<NUL>TOKEN<NUL>name`, where TOKEN is a synthetic GitHub token
- WHEN the file is read and scanned with the default plugins
- THEN the token is reported, as it is when the two NUL bytes are spaces

#### Scenario: NUL bytes beyond the sniffed bytes become spaces

- GIVEN a UTF-8 text file whose only NUL byte is at byte position 20000
- WHEN the file is read
- THEN the returned text has a space at that position and no NUL character

#### Scenario: characters outside the basic plane count once

- GIVEN a UTF-16 file whose text holds one emoji that takes two 16-bit units
- WHEN the file is read
- THEN the emoji is one character of the returned text

#### Scenario: inline allow comment in a UTF-16 file

- GIVEN a UTF-16 file with a finding on line 2 and a `zeppelin:allow` comment for its rule on that line
- WHEN the allow-list is applied
- THEN the finding is accepted with the comment's reason

#### Scenario: source view of a UTF-16 file

- GIVEN a finding on line 2 of a UTF-16 file
- WHEN the TUI source view reads the lines around it
- THEN line 2 is the decoded text of the finding's line

### Requirement: binary-detection

The system SHALL decide from the first bytes of a file whether it is text, and in which encoding, by the first rule of the order below that applies.

The system SHALL return None for any file identified as binary.

#### Rule: order

1. It starts with a byte order mark for UTF-32, UTF-16 or UTF-8 (UTF-32 is tested before UTF-16): text in that encoding.
2. Its first 8192 bytes have the UTF-16 shape (see the rule below): text, UTF-16 in that byte order.
3. None of its first 512 bytes is NUL: text, UTF-8.
4. Its first 8192 bytes hold at most 8 NUL bytes: text, UTF-8.
5. Otherwise: binary.

#### Rule: UTF-16 shape

The first 8192 bytes, cut to an even length, have the UTF-16 shape in a byte order when, read as 16-bit units in that order, all of this holds:

- the bytes are well-formed UTF-16 (a surrogate pair cut in two by the end of the window does not count against it);
- the decoded text holds no control character (U+0000 to U+001F, U+007F to U+009F) other than tab, line feed, form feed and carriage return;
- the units with a NUL high byte (a character below U+0100: in text these are the spaces, digits, punctuation, line ends and Latin letters) outnumber the units made of two printable ASCII bytes (0x20 to 0x7E), which is what 8-bit text looks like when it is read two bytes at a time.

Both byte orders are tried. When both have the shape, the order with more spaces, tabs and line ends (U+0020, U+0009, U+000A, U+000D and no other character) is taken, then the order with more units with a NUL high byte; when they are still equal, the bytes do not have the UTF-16 shape.

Text without a byte order mark that fails the last test in both orders (Chinese or Japanese prose, in which few characters are below U+0100 and many look like two ASCII bytes) is not recognised and falls to rules 3 to 5. It is binary when a NUL byte is among its first 512 bytes, which a line end, a space, a digit or a character such as U+3000 among the first 256 characters gives. Without one, rule 3 reads it as UTF-8: the returned text is not the text of the file, and the file is not reported as binary.

#### Rule: a file that was read before is still read

Rules 2 and 3 keep every file with no NUL among its first 512 bytes text, whatever follows: NUL bytes beyond the first 512 bytes are not evidence of a binary file. They can be evidence of UTF-16.

#### Rule: UTF-32 without a byte order mark

UTF-32 text without a byte order mark is not recognised: three of every four bytes are NUL, so it is binary by rule 5.

#### Scenario: null byte in first 512 bytes

- GIVEN a UTF-8 text file with the bytes 0x00 0x01 0x02 in front
- WHEN the file is read
- THEN the text is returned, with a space in place of the NUL character

#### Scenario: null byte at position 511

- GIVEN a UTF-8 text file of 10000 bytes whose only NUL bytes are nine in a row, the last at byte position 511 (the last byte of the first window)
- WHEN the file is read
- THEN None is returned
- AND when the nine NUL bytes start at byte position 512 instead, the text is returned

#### Scenario: null byte only after first 512 bytes

- GIVEN a file whose first 512 bytes contain no null bytes and whose later bytes are all null bytes
- WHEN the file is read
- THEN the file contents are returned as a string (not rejected as binary)

#### Scenario: eight NUL bytes are text, nine are binary

- GIVEN a UTF-8 text file of 10000 bytes with 8 NUL bytes in front, and the same file with 9
- WHEN each is read
- THEN the first returns its text and the second returns None

#### Scenario: NUL bytes beyond the first 8192 bytes do not count

- GIVEN a UTF-8 text file with one NUL byte at position 0 and 1000 NUL bytes from position 9000
- WHEN the file is read
- THEN the text is returned

#### Scenario: file consisting entirely of null bytes

- GIVEN a file of more than 8 bytes containing only null bytes
- WHEN the file is read
- THEN None is returned

#### Scenario: real binary formats are binary

- GIVEN a PNG image, a ZIP archive, a SQLite database, an ELF executable, a compiled Python file and a gzip stream of more than 8192 bytes
- WHEN each is read
- THEN None is returned for each

#### Scenario: UTF-16 text in a non-Latin script

- GIVEN Russian, Greek, Arabic and Korean sentences with spaces and line ends, each saved as UTF-16 without a byte order mark in both byte orders
- WHEN each file is read
- THEN the original text is returned

#### Scenario: UTF-16 text with some characters whose low byte is NUL

- GIVEN a directory listing drawn with U+2500 box characters, saved as UTF-16 without a byte order mark
- WHEN the file is read
- THEN the original text is returned

#### Scenario: more NUL low bytes than NUL high bytes

- GIVEN a table of e-mail addresses drawn with so many U+2500 box characters that more units have a NUL low byte than a NUL high byte, saved as UTF-16 without a byte order mark in both byte orders
- WHEN each file is read
- THEN the original text is returned

#### Scenario: UTF-16 text whose first 512 bytes hold no NUL byte

- GIVEN 340 Chinese characters without a line end, none of which has a NUL byte, followed by lines of ASCII settings, saved as UTF-16 without a byte order mark in both byte orders
- WHEN each file is read
- THEN the original text is returned

#### Scenario: Chinese prose with no NUL byte among its first 512 bytes

- GIVEN Chinese prose whose first 256 characters hold no line end and no character with a NUL byte, and whose only characters below U+0100 are later line ends, saved as UTF-16 without a byte order mark
- WHEN the file is read
- THEN a text is returned that is not the text of the file (the file is read as UTF-8, not reported as binary)

#### Scenario: Chinese prose without a byte order mark is binary

- GIVEN Chinese prose whose only characters below U+0100 are its line ends, with a line end among its first 256 characters, saved as UTF-16 without a byte order mark
- WHEN the file is read
- THEN None is returned
- AND with a byte order mark the original text is returned

#### Scenario: Chinese text with ASCII structure is recognised

- GIVEN CSV rows of Chinese names and addresses with ASCII commas, digits and e-mail addresses, saved as UTF-16 without a byte order mark in both byte orders
- WHEN each file is read
- THEN the original text is returned

#### Scenario: UTF-8 byte order mark makes a file text

- GIVEN a file that starts with a UTF-8 byte order mark and holds text with 20 NUL bytes in its first 512 bytes
- WHEN the file is read
- THEN the text is returned, with spaces in place of the NUL characters

#### Scenario: text with a stray NUL at an odd position is not UTF-16

- GIVEN the 15 bytes `abc<NUL>defghijklmn`
- WHEN the file is read
- THEN `abc defghijklmn` is returned

#### Scenario: 16-bit binary data is not UTF-16

- GIVEN a file of 16-bit little-endian numbers below 256 that include values below 32
- WHEN the file is read
- THEN None is returned

#### Scenario: NUL-separated strings are not UTF-16

- GIVEN 40 strings of the form `KEY=value` separated by NUL bytes, with every NUL byte at an odd position
- WHEN the file is read
- THEN None is returned

#### Scenario: UTF-32 without a byte order mark is binary

- GIVEN text saved as UTF-32 without a byte order mark
- WHEN the file is read
- THEN None is returned

#### Scenario: a short UTF-16 file without a byte order mark

- GIVEN the 5 characters `hello` saved as UTF-16 without a byte order mark
- WHEN the file is read
- THEN `hello` is returned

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

#### Rule: not a file a plugin did not read

A `.zeppelin.toml` or `.zeppelin-allow` that is refused here is reported by its own error or warning (`toml-parsing`, `allow-file-recognition`). It SHALL NOT be listed among the scanned files a plugin could not read: a link, a FIFO or a socket with one of the names is not in the scanned file set, so no plugin asked for its content.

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
