## ADDED Requirements

### Requirement: lossy-report-names

gitleaks writes its report through Go's JSON encoder, which replaces every byte of a file name that is not valid UTF-8 with U+FFFD, one per byte, so such a reported name is in no file list and several files can share it. A reported name without U+FFFD SHALL be compared with context.files exactly, as in `excluded-path-filtering`. A reported name containing U+FFFD SHALL be attributed by the `lossy-name-*` requirements below.

#### Scenario: finding in a file whose name is not valid UTF-8 is kept

- GIVEN context.files contains the file named with the bytes `conf\xe9.env`
- AND gitleaks reports a finding in `conf\ufffd.env` (its lossy spelling)
- WHEN excluded-path filtering runs
- THEN the finding is returned with file_path set to the in-scope file's name

### Requirement: lossy-name-candidates

The candidates SHALL be every path under the scan root — in scope or not — whose report spelling (each surrogate escape replaced by U+FFFD) equals the reported name, including a file literally named with U+FFFD. A path that is not a regular file SHALL never be opened in a way that can block, and SHALL count as not holding the secret.

#### Scenario: a FIFO candidate does not block the scan

- GIVEN `conf\xe9.env` holds the secret and `conf\xe8.env` is a FIFO
- WHEN excluded-path filtering runs
- THEN it completes and returns the finding for `conf\xe9.env`

### Requirement: lossy-name-single-candidate

With one candidate, the finding SHALL be attributed to it when it is in scope, and dropped otherwise.

#### Scenario: the only candidate is out of scope

- GIVEN `conf\xe9.env` is the only file whose report spelling is `conf\ufffd.env`, and it is excluded
- WHEN gitleaks reports a finding in `conf\ufffd.env` and excluded-path filtering runs
- THEN no finding is returned

### Requirement: lossy-name-confirmed-on-line

With several candidates, the system SHALL attribute the finding to the in-scope candidates whose raw bytes hold the secret starting on the reported line (raw bytes, so file size and binary content do not prevent the check).

#### Scenario: ambiguous lossy name is attributed by content

- GIVEN in-scope files named with the bytes `conf\xe9.env` (containing the secret) and `conf\xe8.env` (not containing it)
- AND gitleaks reports the secret in `conf\ufffd.env`
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: the reported line picks the twin

- GIVEN the same secret on line 1 of `conf\xe9.env` and on line 5 of `conf\xe8.env`
- AND gitleaks reports it twice under `conf\ufffd.env`, on lines 1 and 5
- WHEN excluded-path filtering runs
- THEN exactly two findings are returned: `conf\xe9.env` line 1 and `conf\xe8.env` line 5

### Requirement: lossy-name-out-of-scope-absorption

Otherwise, an out-of-scope candidate holding the secret on the reported line SHALL absorb the report item (it is dropped as that file's finding), but only for an item without a commit and without a `decoded:*` tag, and each out-of-scope file SHALL absorb at most one item per (line, rule, secret). A candidate gitleaks visibly did not report SHALL NOT absorb: one that is, or lies behind, a symbolic link, or whose lines holding the secret contain `gitleaks:allow`.

#### Scenario: an out-of-scope twin's secret is not moved to a clean file

- GIVEN `conf\xe9.env` holds the secret and is excluded, and the clean `conf\xe8.env` is in scope
- AND gitleaks reports the secret in `conf\ufffd.env`
- WHEN excluded-path filtering runs
- THEN no finding is returned

#### Scenario: an excluded literal copy does not hide an unconfirmable in-scope secret

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 3 and excluded `conf\xe8.env` holds it literally on line 1
- AND gitleaks reports the secret under `conf\ufffd.env` on lines 1 and 3
- WHEN excluded-path filtering runs
- THEN the line-1 item is absorbed by the excluded twin
- AND the line-3 item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`, with only `conf\xe9.env` in its candidates

#### Scenario: a history finding is never absorbed

- GIVEN an item with a commit reported under `conf\ufffd.env`, an in-scope `conf\xe9.env` that no longer holds the secret, and an excluded `conf\xe8.env` that holds it on the reported line
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: an item gitleaks decoded is never absorbed

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1 and excluded `conf\xe8.env` holds it literally on line 1
- AND gitleaks reports the secret under `conf\ufffd.env` on line 1 once, tagged `decoded:base64` (an allow-list in the repository's `.gitleaks.toml` made it skip the excluded file's line)
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a decoded item and its undecoded double

- GIVEN the same files and no allow-list, so gitleaks reports the secret under `conf\ufffd.env` on line 1 twice, once tagged `decoded:base64` and once untagged
- WHEN excluded-path filtering runs, with the two items in either order
- THEN the untagged item is absorbed by the excluded twin
- AND the tagged item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: decoded tags are not reported

- GIVEN a report item tagged `decoded:hex`
- WHEN it is converted and returned as a finding
- THEN neither the finding's `metadata` nor any output contains the tag

#### Scenario: a twin muted by an inline ignore comment absorbs nothing

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1
- AND excluded `conf\xe8.env` holds it literally on line 1, on a line that also contains `gitleaks:allow` (so gitleaks reports the secret once, not twice)
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a symbolic-link twin absorbs nothing

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1
- AND excluded `conf\xe8.env` is a symbolic link to an excluded file holding it literally on line 1 (gitleaks does not follow the link)
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a twin behind a symbolic-link directory absorbs nothing

- GIVEN in-scope `d\xe9/app.env` holds the secret base64-encoded on line 1
- AND excluded `d\xe8` is a symbolic link to a directory whose `app.env` holds it literally on line 1
- WHEN excluded-path filtering runs
- THEN the item is returned for `d\xe9/app.env`, flagged `ambiguous-file-name`

#### Scenario: an ignore comment on another line does not prevent absorption

- GIVEN excluded `conf\xe8.env` holds the secret on line 2 and `gitleaks:allow` only on lines 1 and 3, and the in-scope `conf\xe9.env` is clean
- AND gitleaks reports the secret under `conf\ufffd.env` on line 2
- WHEN excluded-path filtering runs
- THEN no finding is returned

### Requirement: lossy-name-confirmed-anywhere

Otherwise, the finding SHALL be attributed to the in-scope candidates whose raw bytes hold the secret anywhere.

#### Scenario: line numbers disagree

- GIVEN in-scope twins where only `conf\xe9.env` holds the secret, but not on the line gitleaks reports
- AND no out-of-scope candidate holds it on that line
- WHEN excluded-path filtering runs
- THEN the finding is returned for `conf\xe9.env` only

#### Scenario: the value sits on the line after the one gitleaks reports

- GIVEN in-scope `conf\xe9.env` holds only a key name and `=` on line 1 and the quoted value on line 2, and in-scope `conf\xe8.env` is clean
- AND gitleaks reports the value under `conf\ufffd.env` on line 1 (where its match starts)
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-ambiguous-flag

Otherwise (for example a secret gitleaks decoded from base64), the finding SHALL be reported against every in-scope candidate, with `description` extended by a note that the secret could not be pinned to one of the files sharing the reported name, `metadata["file_attribution"] = "ambiguous-file-name"`, and `metadata["file_attribution_candidates"]` listing the printable spellings of the in-scope candidates only.

#### Scenario: an unconfirmable secret is reported for each twin and flagged

- GIVEN in-scope twins `conf\xe9.env` and `conf\xe8.env` and a reported secret found in the raw bytes of neither
- WHEN excluded-path filtering runs
- THEN one finding per twin is returned, each with `metadata["file_attribution"] == "ambiguous-file-name"`, the candidates listed in `metadata["file_attribution_candidates"]`, a note in `description`, and its confidence unchanged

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

Filtering SHALL drop an item whose lossy name has an in-scope candidate only through `lossy-name-out-of-scope-absorption`. Residual: a `.gitleaksignore` entry or gitleaks configuration allow-list muting the absorbing file is not evaluated, so an undecoded item reported on that file's line for an in-scope candidate holding the secret on another line MAY be dropped. An absolute reported path SHALL also be made relative when the scan root's own name appears in its report spelling.

#### Scenario: every item that is not absorbed reaches an in-scope candidate

- GIVEN in-scope twins `conf\xe9.env` and `conf\xe8.env`, and a report item under `conf\ufffd.env` that no out-of-scope candidate absorbs
- WHEN excluded-path filtering runs
- THEN at least one finding is returned for an in-scope twin, whether or not the secret is found in either

#### Scenario: residual case — the out-of-scope holder is muted by a rule that is not evaluated

- GIVEN in-scope `conf\xe9.env` holds a key name and `=` on line 1 and the quoted value on line 2, and excluded `conf\xe8.env` holds the key and the same value together on line 1
- AND an allow-list in the repository's `.gitleaks.toml` makes gitleaks skip the excluded file's line, so gitleaks reports the value once under `conf\ufffd.env`, on line 1 (where its match in the in-scope file starts), without a `decoded:*` tag
- WHEN excluded-path filtering runs
- THEN the item is absorbed and no finding is returned: a known limitation, not a guarantee

#### Scenario: scan root whose name is not valid UTF-8

- GIVEN a scan root named with the bytes `r\xe9po` and gitleaks reporting the absolute path `r\ufffdpo/app.env` under its parent
- WHEN the report is parsed and filtered
- THEN the finding is returned for `app.env`
