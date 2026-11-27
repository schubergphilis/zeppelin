## ADDED Requirements

### Requirement: files-not-read-report

When the scan result lists files that were not read (`scan-result-files-not-read` in `shared-data-models`), the scan command SHALL report them: one line in terminal output, the list of files with `--verbose`, and a `scan_coverage` object in every machine output. It is information, not a warning: nothing is written to stderr for it and the exit code does not change. When every file was read, terminal output SHALL be the same as without this requirement.

#### Rule: terminal line

In plain and rich terminal output the line is printed directly above the TLP summary line, which stays the last line of the report. It gives the number of files and the number per reason, in the order binary, over the size limit, unreadable, leaving out a reason with no file:

`3 files not read: 2 binary, 1 over the size limit (--verbose lists them)`

One file reads `1 file not read: 1 binary (--verbose lists them)`.

#### Rule: list with --verbose

With `--verbose` the hint in brackets is left out and one line per file follows the line, ordered by path: two spaces, the reason, a colon and the path (`  binary: assets/logo.png`). A path is printed in its terminal-safe spelling (`terminal-safe-output`).

#### Rule: machine outputs

`--format json` SHALL have a top-level `scan_coverage` object with one member, `files_not_read`:

- `total`: the number of files;
- `by_reason`: an object with the integer members `binary`, `too_large` and `unreadable`, all three always present;
- `files`: an array, ordered by path, of objects with `path` (spelled like a finding's `file_path`), `reason` and `plugins` (the names of the plugins that did not read the file).

`--format result-json` and `--summary-json-out` SHALL have the same `scan_coverage.files_not_read` object with `total` and `by_reason` only: this payload holds no file path. `schema_version` stays 1.

`--format sarif` SHALL have `scanCoverage.filesNotRead` in the run's `properties`, with `total`, `byReason` and `files`, where a file is an object with `uri` (spelled like a result's artifact URI), `reason` and `plugins`.

The object is present in every machine output of every scan, with zero counts and an empty array when every file was read. No existing field of any output changes.

#### Scenario: line in plain output

- GIVEN a repository with one text file, two PNG images and one file over a plugin's size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `3 files not read: 2 binary, 1 over the size limit (--verbose lists them)` directly above the TLP summary line
- AND stderr has no line about it

#### Scenario: line in rich output

- GIVEN the same repository
- WHEN the user runs `zeppelin scan`
- THEN the output has the same sentence above the TLP summary line

#### Scenario: nothing printed when every file was read

- GIVEN a repository of text files within every size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `not read`

#### Scenario: list with --verbose

- GIVEN a repository with `assets/logo.png` and a text file
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN stdout has `1 file not read: 1 binary` followed by the line `  binary: assets/logo.png`, above the TLP summary line

#### Scenario: control characters in a listed path

- GIVEN a binary file whose name holds an escape character and a line break
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN the file is listed on one line with the characters shown as `\x1b` and `\n`

#### Scenario: exit code is unchanged

- GIVEN a repository whose only file is a PNG image
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has `1 file not read: 1 binary (--verbose lists them)` and `TLP: GREEN`, and the exit code is 0

#### Scenario: JSON output

- GIVEN a repository with `assets/logo.png` and a text file with one finding
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read.total` is 1, `by_reason` is `{"binary": 1, "too_large": 0, "unreadable": 0}` and `files` holds one object with `path` `assets/logo.png`, `reason` `binary` and a non-empty `plugins` array
- AND the finding keeps every field it had, `match_redacted` and `match_length` included

#### Scenario: JSON output when every file was read

- GIVEN a repository of text files
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read` is `{"total": 0, "by_reason": {"binary": 0, "too_large": 0, "unreadable": 0}, "files": []}`

#### Scenario: result-json has counts and no paths

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`, or any format with `--summary-json-out`
- THEN the payload's `scan_coverage.files_not_read` has `total` 1 and `by_reason.binary` 1, no `files` member, and the text `logo.png` appears nowhere in the payload
- AND `schema_version` is 1

#### Scenario: SARIF output

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the run's `properties.scanCoverage.filesNotRead` has `total` 1 and one file with `uri` `assets/logo.png` and `reason` `binary`
- AND `properties.tlpLevel` is unchanged

#### Scenario: machine formats print nothing else

- GIVEN a repository with a binary file
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout is one valid JSON document and stderr has no line about files that were not read
