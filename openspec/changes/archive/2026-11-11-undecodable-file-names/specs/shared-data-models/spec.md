## ADDED Requirements

### Requirement: finding-id-encoding

The string SHALL be hashed as its UTF-8 bytes, except that a code point UTF-8 cannot encode (a surrogate, which is how Python holds a file-name byte that is not valid UTF-8) SHALL be encoded as Python's `surrogatepass` error handler does. Computing an ID SHALL never raise.

#### Scenario: ID of a file name that is not valid UTF-8

- GIVEN a Finding whose file_path holds the byte `0xfc` as the surrogate escape U+DCFC (`schl\udcfcssel.jks`)
- WHEN its ID is computed
- THEN no exception is raised and the ID is 16 hexadecimal characters
- AND it differs from the ID of an otherwise identical Finding whose file_path is the printable spelling `schl\xfcssel.jks`

### Requirement: finding-id-stable-for-valid-text

For every string that is valid Unicode the hashed bytes SHALL be exactly the plain UTF-8 encoding, so the ID of every finding in a validly named file is unchanged; and the encoding is lossless, so a file name that is not valid UTF-8 never shares an ID with a file literally named by its printable spelling (see `undecodable-file-names`).

#### Scenario: ID of a validly named finding is the plain UTF-8 hash

- GIVEN a Finding with file_path `docs/caf\u00e9/notes.md`, line_number 3, commit `abc123`, match `example-match` and rule_id `person_name`
- WHEN its ID is computed
- THEN it equals the first 16 hex characters of the SHA-256 of the plain UTF-8 encoding of `"{file_path}:{line_number}:{commit}:{match}:{rule_id}"`

### Requirement: redacted-match-printable

The redaction SHALL be applied to the printable spelling of the match (see `undecodable-file-names`), so the redacted text is always valid UTF-8 even when a plugin reports a file name that is not valid UTF-8 as the match. For any other match the printable spelling is the match itself.

#### Scenario: match holding a surrogate escape

- GIVEN a Finding whose match starts with the surrogate escape U+DCFC
- WHEN the redacted match is computed
- THEN it starts with `\xfc` and is valid UTF-8

### Requirement: undecodable-file-names

On POSIX a file name is a byte string, and Python presents a name whose bytes are not valid UTF-8 as a `str` in which each undecodable byte `0xNN` is the surrogate escape U+DCNN. Such a string opens the file but cannot be written as UTF-8.

`Finding.file_path` SHALL hold the operating-system name unchanged (with surrogate escapes), so that the pipeline can reopen, cache and deduplicate the file losslessly.

#### Scenario: file_path keeps the operating-system name

- GIVEN a file whose name is the bytes `schl\xfcssel.jks`
- WHEN a plugin reports a finding in it
- THEN the finding's file_path is `schl\udcfcssel.jks` and the file opens under that name

### Requirement: printable-spelling

The system SHALL define one printable spelling of any text (`zeppelin.pathutil.escape_undecodable`): each surrogate escape U+DC80..U+DCFF becomes `\xNN` (the original byte, two lowercase hex digits), any other surrogate becomes `\uNNNN`, and every other character is kept. `Finding.display_path` SHALL be the printable spelling of `file_path`.

#### Scenario: lone surrogate from another source

- GIVEN text containing U+D800, which no file-name byte decodes to
- WHEN its printable spelling is computed
- THEN U+D800 is written as `\ud800` and the result is valid UTF-8

### Requirement: printable-spelling-keeps-valid-text

Text that is valid Unicode SHALL be returned unchanged by the printable spelling — a literal backslash is not escaped and a name is never Unicode-normalised (an NFD name stays NFD) — so nothing changes for a validly named file.

#### Scenario: valid names are never altered

- GIVEN file names `docs/caf\u00e9/notes.md`, its NFD form, `data\\export.csv` and a name containing a literal U+FFFD
- WHEN their printable spelling is computed
- THEN each is returned unchanged

### Requirement: printable-spelling-everywhere

Every place a person reads a file name or writes one into a UTF-8 file SHALL use the printable spelling, so the name shown in a report can be copied verbatim into configuration: terminal and non-interactive output, `--format json` (`file_path`), SARIF (`artifactLocation.uri`), baseline output and the entries it writes, `clean` output, warnings and error messages, the TUI (labels, scope options and the entries it writes), allow-list matching of `path` and `match`, and `exclude_paths` matching.

#### Scenario: undecodable byte is printed as a hex escape

- GIVEN a file whose name is the bytes `schl\xfcssel.jks`
- WHEN it is scanned and reported in any output format
- THEN the scan completes and the file is reported as `schl\xfcssel.jks` (a backslash, `x`, `fc`)
- AND every output is valid UTF-8

### Requirement: no-invalid-utf8-written

Nothing SHALL write invalid UTF-8 to a report, allow file or cache file.

#### Scenario: files written for an undecodable name stay valid UTF-8

- GIVEN a repository with a finding in a file whose name is the bytes `schl\xfcssel.jks`
- WHEN it is scanned with the cache enabled and `zeppelin baseline` writes its allow entry
- THEN the cache file and the `.zeppelin-allow` file decode as strict UTF-8 and the allow file parses as TOML

### Requirement: cli-stream-error-handler

The CLI entry point SHALL also install the printable spelling as the encoding error handler of stdout and stderr, so that text reaching them without passing through it first — log messages and exception text quoting a path — is written in the same spelling and the CLI's output streams are always valid UTF-8.

#### Scenario: a log line quoting an undecodable path

- GIVEN an allow file that does not parse inside a directory named with the bytes `b\xe8d`
- WHEN `zeppelin scan` logs the parse failure on stderr
- THEN the path reads `b\xe8d/.zeppelin-allow` and stderr decodes as strict UTF-8

### Requirement: undecodable-files-reported

A file whose name is not valid UTF-8 SHALL be scanned and reported, never skipped.

#### Scenario: keystore with an undecodable name

- GIVEN a keystore file whose name is the bytes `schl\xfcssel.jks`
- WHEN the repository is scanned
- THEN a `binary-keystore` finding is reported for `schl\xfcssel.jks` and the TLP is RED

### Requirement: printable-spelling-collision

Two different names can share a printable spelling only when one of them literally contains the escape text (a file named `a\xfc` with a backslash, beside a file named `a` plus byte `0xfc`). They SHALL remain two files with two IDs; only an allow entry or exclude pattern written in that spelling applies to both.

#### Scenario: literal escape text beside an undecodable byte

- GIVEN a file named `a\xfc` (with a backslash) and a file named `a` plus the byte `0xfc`, each with the same finding
- WHEN both are scanned
- THEN both are reported, as `a\xfc`, with two different IDs
