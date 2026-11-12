## ADDED Requirements

### Requirement: lossy-report-names

gitleaks writes its report through Go's JSON encoder, which replaces every byte of a file name that is not valid UTF-8 with U+FFFD, one per byte, so such a reported name is in no file list and several files can share it. A reported name without U+FFFD SHALL be compared with context.files exactly, as in `excluded-path-filtering`. A reported name containing U+FFFD SHALL be attributed by the `lossy-name-*` requirements below.

#### Scenario: finding in a file whose name is not valid UTF-8 is kept

- GIVEN context.files contains the file named with the bytes `conf\xe9.env`
- AND gitleaks reports a finding in `conf\ufffd.env` (its lossy spelling)
- WHEN excluded-path filtering runs
- THEN the finding is returned with file_path set to the in-scope file's name

### Requirement: lossy-name-candidates

The candidates SHALL be the in-scope files whose report spelling (each surrogate escape replaced by U+FFFD) equals the reported name, including a file literally named with U+FFFD. With no candidate the item SHALL be dropped. A file outside the scan (excluded, or unchanged in a diff scan) SHALL never be read and SHALL never take an item from a candidate. A candidate that is not a regular file SHALL never be opened in a way that can block, and SHALL count as not holding the secret.

#### Scenario: no file with the reported name is in scope

- GIVEN `conf\xe9.env` is the only file whose report spelling is `conf�.env`, and it is excluded
- WHEN gitleaks reports a finding in `conf�.env` and excluded-path filtering runs
- THEN no finding is returned

#### Scenario: a FIFO candidate does not block the scan

- GIVEN `conf\xe9.env` holds the secret and `conf\xe8.env` is a FIFO
- WHEN excluded-path filtering runs
- THEN it completes and returns the finding for `conf\xe9.env`

### Requirement: lossy-name-single-candidate

A candidate whose reported name no other path under the scan root shares, in scope or not, SHALL take the finding without a content check: there is nothing to tell apart.

#### Scenario: the only file with its reported name

- GIVEN in-scope `conf\xe9.env` is the only file whose report spelling is `conf�.env`, and it holds the secret base64-encoded
- WHEN gitleaks reports the decoded secret in `conf�.env` and excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-confirmed-on-line

Otherwise, the system SHALL attribute the finding to the candidates whose raw bytes hold the secret starting on the reported line (raw bytes, so file size and binary content do not prevent the check).

#### Scenario: ambiguous lossy name is attributed by content

- GIVEN in-scope files named with the bytes `conf\xe9.env` (containing the secret) and `conf\xe8.env` (not containing it)
- AND gitleaks reports the secret in `conf�.env`
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: the reported line picks the twin

- GIVEN the same secret on line 1 of `conf\xe9.env` and on line 5 of `conf\xe8.env`
- AND gitleaks reports it twice under `conf�.env`, on lines 1 and 5
- WHEN excluded-path filtering runs
- THEN exactly two findings are returned: `conf\xe9.env` line 1 and `conf\xe8.env` line 5

#### Scenario: the in-scope twin of an excluded file holds the secret

- GIVEN in-scope `conf\xe9.env` holds the secret on line 1 and `conf\xe8.env` is excluded
- AND gitleaks reports the secret in `conf�.env` on line 1
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-confirmed-anywhere

Otherwise, the finding SHALL be attributed to the candidates whose raw bytes hold the secret anywhere.

#### Scenario: line numbers disagree

- GIVEN in-scope twins where only `conf\xe9.env` holds the secret, but not on the line gitleaks reports
- WHEN excluded-path filtering runs
- THEN the finding is returned for `conf\xe9.env` only

#### Scenario: the value sits on the line after the one gitleaks reports

- GIVEN in-scope `conf\xe9.env` holds only a key name and `=` on line 1 and the quoted value on line 2, and in-scope `conf\xe8.env` is clean
- AND gitleaks reports the value under `conf�.env` on line 1 (where its match starts)
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-ambiguous-flag

Otherwise (a secret gitleaks decoded from base64, or one held only by a file outside the scan), the finding SHALL be reported against every candidate, with `metadata["file_attribution"] = "ambiguous-file-name"`, `metadata["file_attribution_candidates"]` listing the candidates' printable spellings, and a note in `description` that the secret was not found in them. When a path outside the scan shares the reported name, the note SHALL say that such a file may hold the secret, without naming it.

#### Scenario: an unconfirmable secret is reported for each twin and flagged

- GIVEN in-scope twins `conf\xe9.env` and `conf\xe8.env` and a reported secret found in the raw bytes of neither
- WHEN excluded-path filtering runs
- THEN one finding per twin is returned, each with `metadata["file_attribution"] == "ambiguous-file-name"`, the candidates listed in `metadata["file_attribution_candidates"]`, a note in `description`, and its confidence unchanged

#### Scenario: only an excluded twin holds the secret

- GIVEN `conf\xe9.env` holds the secret and is excluded, and the clean `conf\xe8.env` is in scope
- AND gitleaks reports the secret in `conf�.env`
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe8.env`, flagged `ambiguous-file-name`, with only `conf\xe8.env` in its candidates
- AND its note says a file outside the scan shares the name and may hold the secret, and does not name `conf\xe9.env`

#### Scenario: diff scan in which only the unchanged twin holds the secret

- GIVEN `conf\xe9.env` holds the secret and is unchanged, and the clean `conf\xe8.env` is changed
- WHEN `zeppelin scan --changed-since` runs with gitleaks enabled
- THEN one finding is reported, for `conf\xe8.env`, flagged `ambiguous-file-name`, and the classification is RED

### Requirement: lossy-name-ambiguous-display

The confidence of a finding flagged `ambiguous-file-name` SHALL NOT be changed. Terminal and TUI output SHALL mark such a finding `[ambiguous-file]`.

#### Scenario: flagged finding in non-interactive output

- GIVEN two in-scope twins and a secret gitleaks decoded from base64 in one of them
- WHEN `zeppelin scan --non-interactive` runs
- THEN both findings are printed with `[ambiguous-file]` and keep gitleaks' confidence

### Requirement: lossy-name-linear-cost

The candidate index and directory listings SHALL be built once per scan, so the cost grows with findings plus files, not their product.

#### Scenario: many undecodable names in one directory

- GIVEN 300 in-scope files with undecodable names in one directory and one finding reported for each
- WHEN excluded-path filtering runs
- THEN the directory is listed once and each name's report spelling is computed a bounded number of times

### Requirement: lossy-name-never-dropped

Filtering SHALL never drop a report item whose lossy name has at least one candidate: the item is confirmed in a candidate, or reported against every candidate, flagged. A finding SHALL be unflagged only when its file holds the secret or is the only path with that reported name, so a guess is always flagged. An absolute reported path SHALL also be made relative when the scan root's own name appears in its report spelling.

#### Scenario: every item reaches an in-scope candidate

- GIVEN any set of files sharing the report spelling `conf�.env`, at least one of them in scope, whatever each holds
- AND a report item under `conf�.env`, with or without a commit, on any line
- WHEN excluded-path filtering runs
- THEN at least one finding is returned, only for in-scope files
- AND each returned finding is flagged `ambiguous-file-name` unless its file holds the secret or no other file shares the name

#### Scenario: an excluded twin holding the secret does not hide an encoded in-scope copy

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 3 and excluded `conf\xe8.env` holds it literally on line 1
- AND gitleaks reports the secret under `conf�.env` on lines 1 and 3
- WHEN excluded-path filtering runs
- THEN both items are returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: an excluded twin that gitleaks itself skipped

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1
- AND excluded `conf\xe8.env` holds it literally on line 1 but gitleaks does not report that file (its line carries `gitleaks:allow`, it is or lies behind a symbolic link, or the repository's `.gitleaks.toml` or `.gitleaksignore` mutes it), so gitleaks reports the secret once
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a value on the line after its key beside a muted excluded twin

- GIVEN in-scope `conf\xe9.env` holds a key name and `=` on line 1 and the quoted value on line 2, and excluded `conf\xe8.env` holds the same value on line 1
- AND an allow-list in the repository's `.gitleaks.toml` makes gitleaks skip the excluded file's line, so gitleaks reports the value once under `conf�.env`, on line 1
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: a history finding whose secret is gone from the working tree

- GIVEN an item with a commit reported under `conf�.env`, an in-scope `conf\xe9.env` that no longer holds the secret, and an excluded `conf\xe8.env` that holds it on the reported line
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: scan root whose name is not valid UTF-8

- GIVEN a scan root named with the bytes `r\xe9po` and gitleaks reporting the absolute path `r�po/app.env` under its parent
- WHEN the report is parsed and filtered
- THEN the finding is returned for `app.env`
