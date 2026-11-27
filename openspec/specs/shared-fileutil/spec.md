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
