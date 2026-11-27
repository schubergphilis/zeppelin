# Pipeline: Allow-list

## Purpose

Suppresses known false positives and accepted risks so they do not affect repository classification. Every suppression requires a mandatory justification to maintain an auditable trail. Allow-list rules are evaluated after scanning and before classification.

## Requirements

### Requirement: entry-coverage

The system SHALL define **entry coverage** as the single authority for which findings an allow entry applies to. Every consumer that needs to answer "which findings does this entry apply to?" — allow-list resolution at scan time, allow-file cleanup, and the TUI's allow-list management screen — SHALL use this definition. Consumers SHALL NOT re-derive it.

An allow entry covers a finding when ALL of the following hold:

- The entry's `rule_id` equals the finding's rule identifier.
- The entry's `match` is absent or empty, OR equals the finding's matched value. An absent or empty `match` is a wildcard covering any matched value for that `rule_id` within the entry's path scope.
- The entry's `path` scope is satisfied: absent or empty imposes no constraint; a value ending with `/` requires the finding's file path to be under that directory; any other value requires the finding's file path to equal it exactly.
- For a repo-level entry, the finding's file path is within the directory containing the entry's `.zeppelin-allow` file or a subdirectory of it. A `.zeppelin-allow` file at the scan root imposes no directory constraint. For an org-level entry, no allow-file directory constraint applies and `path` resolves against the scanned repo root.

Coverage is a property of an entry and a finding alone. It is independent of which entry actually suppressed the finding: when several entries cover the same finding, every one of them covers it, while only the first in resolution order supplies the reported reason.

This requirement names the semantics allow-list resolution already has. It changes no scan-time behavior, no precedence, and no reported reason.

#### Scenario: wildcard entry covers any value for its rule within scope

- GIVEN an entry with `rule_id` "public-ip", `path` "terraform/", and no `match`
- AND a finding with rule "public-ip" and matched value "203.0.113.7" in `terraform/main.tf`
- WHEN coverage is evaluated
- THEN the entry covers the finding

#### Scenario: wildcard entry does not cover outside its path scope

- GIVEN an entry with `rule_id` "public-ip", `path` "terraform/", and no `match`
- AND a finding with rule "public-ip" in `src/app.py`
- WHEN coverage is evaluated
- THEN the entry does not cover the finding

#### Scenario: exact-match entry covers only its value

- GIVEN an entry with `rule_id` "bsn" and `match` "123456782"
- AND a finding with rule "bsn" and matched value "999999999"
- WHEN coverage is evaluated
- THEN the entry does not cover the finding

#### Scenario: entry does not cover a different rule

- GIVEN an entry with `rule_id` "ssn" and `match` "123456782"
- AND a finding with rule "bsn" and matched value "123456782"
- WHEN coverage is evaluated
- THEN the entry does not cover the finding

#### Scenario: allow-file directory constrains a repo-level entry

- GIVEN a `.zeppelin-allow` file in `src/` containing an entry with `rule_id` "bsn" and `match` "123456782"
- AND a finding with rule "bsn" and matched value "123456782" in `tests/fixtures/data.csv`
- WHEN coverage is evaluated
- THEN the entry does not cover the finding

#### Scenario: root-level allow file imposes no directory constraint

- GIVEN a `.zeppelin-allow` file at the scan root containing an entry with `rule_id` "bsn" and `match` "123456782"
- AND a finding with rule "bsn" and matched value "123456782" in `src/deep/nested/file.py`
- WHEN coverage is evaluated
- THEN the entry covers the finding

#### Scenario: coverage is independent of which entry suppressed the finding

- GIVEN two entries in different `.zeppelin-allow` files that both cover the same finding
- WHEN coverage is evaluated for each entry
- THEN both entries cover the finding
- AND the finding's reported allow reason is unchanged from the entry that wins resolution order

#### Scenario: org entry path scope resolves against the repo root

- GIVEN an org-level entry with `rule_id` "aws-account-id", `match` "123456789012", and `path` "src/"
- AND a finding with that rule and matched value in `src/config.py` of the scanned repo
- WHEN coverage is evaluated
- THEN the entry covers the finding

### Requirement: directory-scoped-files

The system SHALL load `.zeppelin-allow` files in TOML format from any directory under the scan root. Only a file that is an allow file (see `allow-file-recognition`) is loaded. The expected schema is an `[[allow]]` array-of-tables where each entry has:

- `rule_id` (string, required) -- the finding's rule identifier to match
- `match` (string, optional) -- the exact matched text to match; when omitted or empty, the entry acts as a wildcard matching any finding of `rule_id` within the entry's path scope
- `reason` (string, required) -- justification for suppression; entries without a reason, or with one that is only whitespace, are skipped
- `path` (string, optional when `match` is provided; required when `match` is omitted) -- scope restriction; a file path for exact-file scoping, or a path ending with `/` for directory scoping

These four keys are the whole entry format. An entry with any other key is invalid (see `entry-validity`); a note about an entry belongs in a TOML comment.

Example (exact match):

```toml
[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Test fixture BSN"
```

Example (rule-scoped wildcard):

```toml
[[allow]]
rule_id = "public-ip"
path = "terraform/dev/main.tf"
reason = "Known infrastructure IPs, reviewed 2026-04-21"
```

The system SHALL apply entries from a `.zeppelin-allow` file to findings in that file's directory and all subdirectories.

The system SHALL apply entries from a root-level `.zeppelin-allow` file to findings anywhere in the repository.

The system SHALL match an entry to a finding exactly when the entry covers it per the `entry-coverage` requirement, which is the single authority for that rule.

The system SHALL skip allow entries where both `match` and `path` are omitted or empty, and SHALL log a warning identifying the entry's `rule_id`. Such entries never mark any finding as allowed.

The system SHALL use no entry of a `.zeppelin-allow` file that is not an allow file (see `allow-file-recognition`), which includes a file that cannot be parsed, and SHALL report the file path and the reason to the caller.

The system SHALL treat an `allow` key that is not an array of tables — written `[allow]` rather than `[[allow]]`, or given a scalar value — as a file that is not an allow file, reporting it through the same channel and suppressing nothing from it. It SHALL skip any member of the array that is not a table. A structural mistake in an allow file must degrade to a reported skip, never to an exception out of allow-list resolution.

When more than one entry matches a finding, the system SHALL mark the finding allowed using the reason from the first matching entry in iteration order (array-of-tables order within a file; lexicographic file path order across multiple `.zeppelin-allow` files). Exact-match entries do not automatically take precedence over wildcard entries -- ordering is the user's control point.

Per-directory `.zeppelin-allow` files in TOML format define allow entries. Each file's entries apply to findings in that directory and all its subdirectories.

#### Scenario: entry in same directory allows finding

- GIVEN a `.zeppelin-allow` file in `src/` with an entry for rule "bsn" and match "123456782"
- AND a finding with rule "bsn" and match "123456782" in `src/app.py`
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: root-level entry applies to deeply nested finding

- GIVEN a `.zeppelin-allow` file at the repository root with an entry for rule "bsn" and match "123456782"
- AND a finding in `src/deep/nested/file.py`
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: entry does not match different rule identifier

- GIVEN an entry for rule "ssn" and match "123456782"
- AND a finding with rule "bsn" and match "123456782"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: entry does not match different matched value

- GIVEN an entry for rule "bsn" and match "999999999"
- AND a finding with rule "bsn" and match "123456782"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: second entry in multi-entry file matches

- GIVEN a `.zeppelin-allow` file with two entries, where the second matches the finding
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed with the reason from the second entry

#### Scenario: no allow files present

- GIVEN no `.zeppelin-allow` files exist under the scan root
- AND a finding exists
- WHEN allow-list resolution runs
- THEN no findings are marked as allowed

#### Scenario: allow key that is not an array of tables is reported

- GIVEN a `.zeppelin-allow` file whose `allow` key is a table (`[allow]`) or a scalar
- AND a finding in that directory
- WHEN allow-list resolution runs
- THEN resolution completes without raising
- AND the finding is not marked as allowed
- AND the file path and error are reported to the caller

#### Scenario: non-table member of the allow array is skipped

- GIVEN a `.zeppelin-allow` file whose `[[allow]]` array contains a member that is not a table
- WHEN allow-list resolution runs
- THEN that member is skipped
- AND resolution completes without raising

#### Scenario: malformed file is skipped with error reported

- GIVEN a `.zeppelin-allow` file that contains invalid TOML
- AND a finding in that directory
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed
- AND the parse error is reported to the caller with the file path and error message

#### Scenario: multiline match value

- GIVEN a `.zeppelin-allow` entry whose match value contains newline characters
- AND a finding whose matched value contains the same newline characters
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: wildcard entry scoped to a file matches any value for the rule

- GIVEN a `.zeppelin-allow` entry with `rule_id = "public-ip"`, `path = "terraform/dev/main.tf"`, no `match` field, and a reason
- AND two findings with rule "public-ip" and different match values in `terraform/dev/main.tf`
- AND a finding with rule "public-ip" in `terraform/prod/main.tf`
- WHEN allow-list resolution runs
- THEN both findings in `terraform/dev/main.tf` are marked as allowed with the entry's reason
- AND the finding in `terraform/prod/main.tf` is not marked as allowed

#### Scenario: wildcard entry scoped to a directory matches any value for the rule

- GIVEN a `.zeppelin-allow` entry with `rule_id = "bsn"`, `path = "tests/fixtures/"`, no `match` field, and a reason
- AND three findings with rule "bsn" and different match values in files under `tests/fixtures/`
- AND a finding with rule "bsn" in `src/app.py`
- WHEN allow-list resolution runs
- THEN all three findings under `tests/fixtures/` are marked as allowed
- AND the finding in `src/app.py` is not marked as allowed

#### Scenario: entry with neither match nor path is skipped with warning

- GIVEN a `.zeppelin-allow` entry with `rule_id = "public-ip"` and a reason, but no `match` and no `path`
- AND a finding with rule "public-ip" in any file
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed by this entry
- AND a warning is logged identifying the entry's `rule_id` and the missing fields

#### Scenario: exact-match and wildcard entries coexist

- GIVEN a `.zeppelin-allow` file with an exact-match entry for rule "public-ip", match "203.0.113.5", and reason "specific"
- AND a wildcard entry for rule "public-ip", `path = "terraform/dev/main.tf"`, reason "generic"
- AND findings in `terraform/dev/main.tf` for "203.0.113.5" and "203.0.113.9"
- WHEN allow-list resolution runs
- THEN both findings are marked as allowed
- AND at least one finding uses the reason supplied by the first matching entry in iteration order

#### Scenario: a top-level key other than allow stops the whole file from applying

- GIVEN a `.zeppelin-allow` file with `title = "accepted findings"` above a valid `[[allow]]` entry for rule "bsn" and match "123456782"
- AND a finding with rule "bsn" and match "123456782" in that directory
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed
- AND the file path and a reason saying that the file holds a top-level key other than `allow` are reported to the caller

### Requirement: inline-comments

The system SHALL recognize `# zeppelin: allow(<rule_id>, reason="<reason>")` in hash-comment languages.

The system SHALL recognize `// zeppelin: allow(<rule_id>, reason="<reason>")` in C-style-comment languages.

The system SHALL recognize `<!-- zeppelin: allow(<rule_id>, reason="<reason>")` in HTML/XML markup.

The system SHALL match an inline comment to a finding on the same line.

The system SHALL match an inline comment to a finding on the line immediately below it.

The system SHALL not match an inline comment when the rule identifier differs from the finding.

The system SHALL skip inline checking when a finding has no line number, and for a finding from git history (`commit` set), whose line number is that of a past commit (see `plugins-gitleaks` / `history-not-judged-by-working-tree`).

The system SHALL not crash when a finding is on line 1 and no line above exists.

Inline comments in source files suppress individual findings on the same line or the line immediately below the comment.

#### Scenario: hash comment on same line

- GIVEN a Python file with `# zeppelin: allow(bsn, reason="test fixture")` on the same line as the finding
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed with reason "test fixture"

#### Scenario: C-style comment on line above

- GIVEN a JavaScript file with `// zeppelin: allow(bsn, reason="js test fixture")` on the line above the finding
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: HTML comment

- GIVEN a Markdown file with `<!-- zeppelin: allow(bsn, reason="docs example") -->` on the finding line
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: wrong rule identifier in inline comment

- GIVEN an inline comment allowing rule "ssn" but the finding has rule "bsn"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: comment on line above with wrong rule

- GIVEN an inline comment on the line above allowing a different rule than the finding
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: finding without line number

- GIVEN a finding with no line number
- AND an inline allow comment in the same file
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: finding on line 1 with no line above

- GIVEN a finding on line 1 and no inline comment on that line
- WHEN allow-list resolution runs
- THEN no crash occurs and the finding is not marked as allowed

### Requirement: entry-validity

The system SHALL define **entry validity** as the single authority for whether an allow entry is structurally usable. Allow-list resolution at scan time (repo-level and org-level files alike), `zeppelin baseline`'s "already covered" check, allow-file cleanup, and the TUI's allow-list management screen SHALL all use this definition. Consumers SHALL NOT re-derive it.

An entry is valid when ALL of the following hold, checked in this order; the first that fails is the reason reported:

- It is a table.
- It has no key other than `rule_id`, `match`, `path` and `reason`. Key names are compared exactly, case-sensitively and without Unicode normalisation, so `Match`, `paths` and a spelling with a look-alike letter are unknown keys. An unknown key is never ignored, whatever its value: reading `mach = "123456782"` next to `path = "data/"` as "no match" would turn an exact-value entry into a wildcard for every finding of its rule under `data/`, and an ignored `expires` would leave in force an entry its author believed would lapse.
- Each of `rule_id`, `match`, `path` and `reason` that is present is a string. A value of any other TOML type — integer, float, boolean, array, table, date, date-time or time — makes the entry invalid; it is never read as if the key were absent. Reading an unquoted `match = 123456782` as "no match" would turn an exact-value entry into a wildcard, and reading `path = 123` as "no path" would widen a file-scoped entry to the whole allow-file directory.
- `rule_id` is non-empty after stripping leading and trailing whitespace.
- `reason` is non-empty after stripping leading and trailing whitespace (see `mandatory-justification`).
- `match` or `path` is non-empty (see `path-scoping`).

An invalid entry SHALL suppress nothing, and SHALL NOT cause allow-list resolution, `baseline`, `clean` or the TUI to raise. Validity is judged per entry: the valid entries in the same file, before or after the invalid one, SHALL still apply.

For each invalid entry, the system SHALL log a warning naming the allow file, the entry's 1-based position among that file's `[[allow]]` entries, its `rule_id` when that is a string that is not blank, and the reason it is invalid. For unknown keys the reason SHALL name every unknown key of the entry, with non-ASCII and control characters written as escapes so that a look-alike spelling is visible; it SHALL suggest the field a key closely resembles ("did you mean 'match'?") only when the entry does not already have that field, since renaming the key to a field that is present would give a duplicate key and an unparseable file, and SHALL list the four fields when a key gets no suggestion. The warning SHALL NOT include the entry's `match` value, nor the value of an unknown key. Entry coverage (see `entry-coverage`) SHALL treat a non-string `match` or `path` as covering nothing, so a caller that bypasses validity still cannot suppress a finding through one.

#### Scenario: a mistyped field invalidates only its entry

- GIVEN a `.zeppelin-allow` file whose first entry has `rule_id = "bsn"`, `match = 123456782` (an unquoted integer), and a reason
- AND whose second entry is a valid entry for rule "bsn" and match "111222333"
- AND findings with rule "bsn" and matched values "123456782" and "111222333"
- WHEN allow-list resolution runs
- THEN the finding with "123456782" is not marked as allowed
- AND the finding with "111222333" is marked as allowed
- AND a warning names the file, "allow entry 1 for 'bsn'", and "a non-string match (integer)"

#### Scenario: a non-string path does not widen the entry

- GIVEN an entry with `rule_id = "bsn"`, `match = "123456782"`, `path = 123`, and a reason
- AND a finding with rule "bsn" and matched value "123456782"
- WHEN allow-list resolution runs
- THEN resolution completes without raising
- AND the finding is not marked as allowed

#### Scenario: a non-string reason is not a justification

- GIVEN an entry with `rule_id = "bsn"`, `match = "123456782"`, and `reason = true`
- WHEN allow-list resolution runs
- THEN the entry is skipped with a warning naming "a non-string reason (boolean)"

#### Scenario: an entry without a rule_id is invalid

- GIVEN an entry with a `match` and a reason but no `rule_id`, or an empty one
- WHEN allow-list resolution runs
- THEN the entry is skipped with a warning naming "no rule_id (mandatory)"

#### Scenario: an invalid org-level entry is skipped like a repo-level one

- GIVEN an org config directory whose `.zeppelin-allow` holds an entry with `path = 123` and a valid entry after it
- WHEN a repository is scanned with that org config
- THEN the scan completes
- AND the valid org entry still applies
- AND a warning names the org allow file and the invalid entry

#### Scenario: a misspelt match does not leave a wildcard

- GIVEN a `.zeppelin-allow` entry with `rule_id = "bsn"`, `mach = "123456782"`, `path = "data/"` and a reason
- AND three findings with rule "bsn" in files under `data/`, one of them with matched value "123456782"
- WHEN allow-list resolution runs
- THEN none of the three findings is marked as allowed
- AND a warning names the file, "allow entry 1 for 'bsn'", and "an unknown key 'mach' (did you mean 'match'?)"
- AND the warning does not contain "123456782"

#### Scenario: a key that is not part of the format invalidates the entry

- GIVEN an entry with a `rule_id`, a `match`, a reason, and also `ticket = "SEC-1234"` or `expires = 2026-01-01`
- AND a finding the entry would cover without that key
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed
- AND a warning names the unknown key and lists `rule_id`, `match`, `path` and `reason` as the keys an entry takes

#### Scenario: a key that differs only in case or by a look-alike letter is unknown

- GIVEN an entry that spells `match` as `Match`, or with the Cyrillic small letter a (U+0430) in place of the Latin "a"
- WHEN allow-list resolution runs
- THEN the entry is skipped
- AND the warning shows the key as written, the Cyrillic letter as `\u0430`, and suggests `match`

#### Scenario: a whitespace-only reason is not a justification

- GIVEN an entry with `rule_id = "bsn"`, `match = "123456782"` and `reason = "   "`, or a reason holding only a tab or a line break
- AND a finding with rule "bsn" and matched value "123456782"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed
- AND a warning names "no reason (mandatory)"

#### Scenario: a whitespace-only rule_id is no rule_id

- GIVEN an entry with `rule_id = "  "`, a `match` and a reason
- WHEN allow-list resolution runs
- THEN the entry is skipped with a warning naming "allow entry 1" by position alone and "no rule_id (mandatory)"

### Requirement: mandatory-justification

The system SHALL skip file-based allow entries that have no reason, an empty reason, or a reason that consists only of whitespace.

The system SHALL provide a default reason for inline comments that omit the reason parameter.

Every allow entry requires a reason explaining why the suppression is acceptable.

#### Scenario: file entry without reason is skipped

- GIVEN a `.zeppelin-allow` entry with rule and match but no reason field
- AND a finding that matches the rule and value
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: inline comment without reason uses default

- GIVEN an inline comment `# zeppelin: allow(bsn)` with no reason parameter
- AND a finding with rule "bsn" on that line
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed with a default reason indicating no reason was given

### Requirement: path-scoping

The system SHALL apply a file-scoped entry only to findings in that exact file.

The system SHALL apply a directory-scoped entry (path ending with `/`) only to findings under that directory.

The system SHALL apply entries without a path scope to all findings within the allow file's directory scope, provided the entry has an exact `match` value.

Path scoping is one facet of entry coverage; the `entry-coverage` requirement is the single authority and this requirement SHALL NOT be read as an independent definition. The path check applies identically to exact-match and wildcard entries, running before and independently of the `match` comparison.

File-based allow entries can optionally restrict their scope to a specific file or directory subtree. When `match` is omitted, the `path` field is required -- an entry without either `match` or `path` is skipped with a warning.

#### Scenario: entry scoped to specific file

- GIVEN an entry with path "src/config.py" and a matching finding in "src/config.py"
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: file-scoped entry does not match other files

- GIVEN an entry with path "src/config.py" and a matching finding in "src/other.py"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: directory-scoped entry matches finding in subdirectory

- GIVEN an entry with path "src/" and a matching finding in "src/deep/file.py"
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: directory-scoped entry does not match outside directory

- GIVEN an entry with path "src/" and a matching finding in "lib/file.py"
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: wildcard entry with file path matches any match value

- GIVEN an entry with `rule_id = "public-ip"`, `path = "terraform/dev/main.tf"`, and no `match` field
- AND a finding with rule "public-ip" and any match value in `terraform/dev/main.tf`
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: wildcard entry with directory path matches any match value in subtree

- GIVEN an entry with `rule_id = "bsn"`, `path = "tests/fixtures/"`, and no `match` field
- AND a finding with rule "bsn" and any match value in `tests/fixtures/data/batch.csv`
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: wildcard entry without path is rejected

- GIVEN an entry with `rule_id = "public-ip"`, a reason, but no `match` and no `path`
- WHEN allow-list resolution runs
- THEN the entry is ignored and no finding is marked as allowed by it
- AND a warning is logged

### Requirement: allowed-finding-marking

The system SHALL set `allowed` to true on matched findings.

The system SHALL set `allow_reason` to the justification string on matched findings.

The system SHALL leave `allowed` as false on findings that do not match any entry.

When a finding matches an allow-list entry, the finding is mutated in place to record the suppression and its justification.

#### Scenario: matched finding is marked

- GIVEN a finding that matches a file-based allow entry with reason "Test fixture"
- WHEN allow-list resolution runs
- THEN the finding has allowed=true and allow_reason="Test fixture"

#### Scenario: unmatched finding is unchanged

- GIVEN a finding that does not match any allow entry
- WHEN allow-list resolution runs
- THEN the finding has allowed=false

### Requirement: file-writing

The system writes `.zeppelin-allow` files when users add allow-list entries (via the TUI or the `zeppelin baseline` command). Written entries follow the same `[[allow]]` schema defined in `directory-scoped-files` (`rule_id`, `match`, `reason`, optional `path`). Every written value (`rule_id`, `match`, `reason` and `path`) SHALL be encoded as a single-line TOML basic string that parses back to exactly the original value. The encoding SHALL escape the double quote and the backslash, write newline, carriage return and tab as `\n`, `\r` and `\t`, and write every other character TOML forbids unescaped (U+0000 to U+001F and U+007F) as `\uXXXX`. U+0085, U+2028 and U+2029 are legal in TOML but are treated as line breaks by editors and line-oriented tools, so they SHALL also be written as `\uXXXX`; every written entry therefore occupies whole lines. All other characters, including those outside the Basic Multilingual Plane, are written as-is. A value that cannot be encoded as UTF-8 (such as a lone surrogate) SHALL raise an error without modifying the file. The TUI and `zeppelin baseline` SHALL write entries the same way. All writes must produce cross-platform-safe TOML that parses back on any OS.

Editing and removing entries SHALL locate `[[allow]]` blocks by splitting the file into lines at LF (CRLF) only, as TOML defines lines, so that a hand-written value containing a raw U+000B, U+000C, U+001C to U+001E, U+0085, U+2028 or U+2029 cannot shift the position of later entries.

Editing a reason and removing entries, from the TUI and from `zeppelin clean` alike, SHALL locate the target entry from a TOML parse of the file. An entry is identified by its position in the parsed `allow` array, and the file's `[[allow]]` header lines SHALL delimit blocks that each parse, on their own, to exactly the entry at that position. A header line MAY be indented, have spaces or tabs inside the brackets, quote the key (`[["allow"]]`, `[['allow']]`) and carry a trailing comment. The entry at the target position SHALL still have the `rule_id`, `match`, `reason`, `path` and validity it was loaded with; the reason is part of the comparison so that, of two entries alike in everything else, the one that moved into a vacated position is not taken for the other.

An entry's own lines run from its header to the end of its last key. The blank and comment lines after them belong to no entry. Which lines those are SHALL be decided by parsing, never by how a line begins: a line inside a multi-line string may read as a comment or as blank, the last line of the value included (`# tail'''`), and it is part of the entry. Trailing lines are treated as blank or comment lines only where the block without them still parses to the same entry, and a comment run above a header never reaches into the lines of the entry before it.

When an entry cannot be located this way, the system SHALL refuse the edit or removal with a message that names the file and says why, and SHALL leave the file byte-for-byte unchanged. This covers a file that writes the array inline (`allow = [ { ... } ]`), a header-shaped line inside a multi-line string, a header spelling the system does not recognise, a table other than an entry after the entries (the message SHALL name that table, since cutting the last entry's block would take it along; a file that holds one when it is loaded is not an allow file under `allow-file-recognition` and none of its entries is loaded, so this is a table that appeared after loading), a file that starts with a byte order mark or is not valid UTF-8 (which the scanner cannot parse either), and a file that changed since it was loaded. The system SHALL NOT edit or remove a different entry than the one aimed at, and SHALL NOT report an edit or removal that did not happen.

Replacing a reason SHALL work for every TOML string style the existing value can be written in: basic, literal (single-quoted), multi-line basic and multi-line literal. The new reason SHALL be written as a single-line basic string, encoded as described above, so that it parses back to exactly the text entered. An entry without a `reason` key gets one inserted after its last key, using the file's line ending. Everything outside the replaced value SHALL be kept byte for byte: the key's spelling and indentation, a trailing comment, comments and blank lines, key order, line endings (LF or CRLF), a missing final newline, and every other entry.

Before an edited or cut file replaces the one on disk, the system SHALL parse the result and confirm it holds exactly the expected entries: every other entry unchanged, and the target entry with the new reason or gone. When it does not, nothing SHALL be written and the edit or removal SHALL be refused.

A parser does not see comments, so that comparison cannot tell whether part of a removed entry was left behind as a line that reads as one. The system SHALL therefore also confirm, before writing, that the lines cut for each removed entry, from its header on, parse on their own to exactly that entry, and that the text replaced by a new reason parses to exactly the old reason. No part of a removed entry's `match`, `reason` or other value SHALL remain in the file.

Appending SHALL NOT modify existing content: new entries are added after a blank line, using CRLF line endings if the file already contains CRLF and LF otherwise.

Every write of a `.zeppelin-allow` file (appending, editing a reason, removing entries) SHALL go through the writer of `own-file-no-follow` in `shared-fileutil`, and every read that precedes one through its reader. A `.zeppelin-allow` that is a symbolic link SHALL NOT be written, whatever it points to: nothing is appended to, rewritten at, created at or deleted at the link's target, and the link is kept. Appending through a link would put unmasked `match` values in a file of the link's choosing. Any other file SHALL be replaced atomically with its mode kept, so a failed write leaves it as it was; the checks that precede a rewrite are unchanged. The commands report a refused link as follows:

- A `.zeppelin-allow` that is a symbolic link is not an allow file (`allow-file-recognition`), so adding an entry is refused by the rule "no entry is added to a file that is not an allow file", in the same line and with the same exit code: `zeppelin baseline` exits 1 before it scans, also with `--dry-run`, with `Error: <path> is not a Zeppelin allow file, so no entry can be added to it: it is a symbolic link, which is not followed; replace the link with a regular file. Fix or remove the file, then run baseline again.`, and the TUI shows its error notification and leaves the findings not allow-listed.
- Whether the path exists SHALL be judged without following a link, so the refusal covers a dangling link and a link to a directory, and likewise a FIFO, a socket or a directory at the path (reason `cannot be read: ...`); none of them is opened in a way that can block.
- Editing or removing an entry of a file that became a link after it was loaded SHALL be refused as for any file that can no longer be read, with the file named and the reason given.
- A file that stops being an allow file, or becomes a link, while `zeppelin baseline` scans SHALL give the same line and exit code as the check before the scan, not an unhandled error.
- When the write itself fails (the file or its directory is not writable, the disk is full), nothing is written and no temporary file is left. `zeppelin baseline` SHALL print one line on stderr, `Error: no entry can be added to <path>: <system error text>. The file and its directory must be writable; fix that, then run baseline again.`, and exit 1. The TUI SHALL show the error notification `No entry can be added to <path>: <system error text>. The file and its directory must be writable.` and keep running, with the findings not allow-listed. This includes a writable `.zeppelin-allow` in a directory that is not writable (`own-file-no-follow` in `shared-fileutil`).

#### Rule: a location typed in the allow dialog stays inside the scanned directory

The allow dialog lets the user type the directory of the `.zeppelin-allow` to write. The TUI SHALL refuse a typed location when a directory on the way from the scan root to it is a symbolic link, wherever the link points, or when it resolves outside the scan root (`..`, an absolute path elsewhere). Such a link is repository content, and an entry written behind it would put an unmasked `match` where the link points. The dialog SHALL stay open, an error notification SHALL say which link or that the location lies outside the scanned directory, and nothing SHALL be written or created. A directory inside the scan root that does not exist yet is created as before.

The system SHALL write `.zeppelin-allow` files with explicit UTF-8 encoding.

The system SHALL NOT append an entry to an existing `.zeppelin-allow` that is not an allow file (see `allow-file-recognition`), which includes a file with encoding errors: none of that file's entries is used and the file is scanned, so the new entry would suppress nothing and its `match` would be reported as a finding. The file SHALL be left byte-for-byte unchanged and the user SHALL be told why. A file that does not exist yet is created as before.

The system SHALL restrict reason strings to ASCII characters only (code points 0-127). Non-ASCII characters in reasons cause encoding mismatches on platforms where the default encoding is not UTF-8 (e.g., cp1252 on Windows).

All predefined allow-list reason suggestions SHALL contain only ASCII characters. No em dashes, curly quotes, or other non-ASCII Unicode characters are permitted in predefined reasons.

The allow-list dialog and edit-reason dialog SHALL validate that custom reason input contains only ASCII characters. Non-ASCII input SHALL be rejected with a visible error message.

The system SHALL raise an error if `append_allow_entry` is called with a non-ASCII reason string (defense in depth).

#### Scenario: baseline does not append through a symbolic link

- **GIVEN** a repository with a finding whose root `.zeppelin-allow` is a symlink to a file outside the repository
- **WHEN** the user runs `zeppelin baseline --reason "Initial baseline"`, with or without `--dry-run`
- **THEN** the command exits 1 with the one-line error on stderr, which gives the symbolic-link reason, and prints no entry
- **AND** the outside file is byte-for-byte unchanged and the link is kept

#### Scenario: baseline does not create the target of a dangling link

- **GIVEN** a repository with a finding whose root `.zeppelin-allow` is a symlink to a path that does not exist
- **WHEN** the user runs `zeppelin baseline --reason "Initial baseline"`
- **THEN** the command exits 1 with the same error and no file exists at that path

#### Scenario: baseline does not wait on a FIFO

- **GIVEN** a repository with a finding whose root `.zeppelin-allow` is a FIFO without a writer, a socket or a directory
- **WHEN** the user runs `zeppelin baseline --reason "Initial baseline"`
- **THEN** the command exits 1 at once with the one-line error, whose reason starts `cannot be read:`

#### Scenario: the TUI does not append through a symbolic link

- **GIVEN** a results screen for a repository whose root `.zeppelin-allow` is a symlink
- **WHEN** the user allow-lists a finding, or a selection of findings, into that file
- **THEN** the error notification of the rule above names the file and says it is a symbolic link
- **AND** the link's target is unchanged and the findings stay not allow-listed

#### Scenario: baseline in a directory that is not writable

- **GIVEN** a repository with a finding, a writable root `.zeppelin-allow`, and a repository directory without write permission
- **WHEN** the user runs `zeppelin baseline --reason "Initial baseline"`
- **THEN** the command exits 1 with the one-line error giving `Permission denied` and the writable hint
- **AND** the file is byte-for-byte unchanged, no temporary file is left and no crash report is written

#### Scenario: the TUI in a directory that is not writable

- **GIVEN** a results screen for such a repository
- **WHEN** the user allow-lists a finding, or a selection of findings
- **THEN** an error notification gives `Permission denied` and the writable hint, the application keeps running and the findings stay not allow-listed

#### Scenario: a typed location behind a directory link

- **GIVEN** a repository holding `linked`, a symlink to a directory outside the repository
- **WHEN** the user opens the allow dialog, presses `l`, enters `linked/.zeppelin-allow` and confirms
- **THEN** an error notification says that `linked` is a symbolic link, and the dialog stays open
- **AND** no file is created in the outside directory and the finding stays not allow-listed

#### Scenario: a typed location above the scan root

- **GIVEN** the allow dialog with the location `../elsewhere`
- **WHEN** the user confirms
- **THEN** an error notification says the location lies outside the scanned directory, and nothing is written

#### Scenario: an append replaces the file atomically

- **GIVEN** a `.zeppelin-allow` with CRLF line endings and mode 0640
- **WHEN** an entry is appended
- **THEN** the file starts with its previous bytes, holds the new entry, has mode 0640, and no temporary file is left
- **AND** when the write fails, the file holds its previous bytes and no temporary file is left

#### Scenario: written values round-trip

- **GIVEN** an entry whose `match` is a multi-line PEM block with CRLF line endings, whose `rule_id` contains a double quote, or whose `match` is a file name containing a control character such as U+0001 or U+007F
- **WHEN** the entry is appended to `.zeppelin-allow`
- **THEN** the file parses as TOML
- **AND** each written field reads back exactly equal to the value that was written
- **AND** every entry already in the file still parses and still applies

#### Scenario: edit and remove hit the right entry when a value holds a line separator

- **GIVEN** an allow file with entries for `a<U+2028>[[allow]]<U+2028>.jks`, `prod.jks` and `test.jks`, the first value either escaped or written raw
- **WHEN** the user removes, or edits the reason of, the `test.jks` entry
- **THEN** only the `test.jks` entry is removed or edited
- **AND** the other two entries are unchanged

#### Scenario: editing a single-quoted or multi-line reason keeps the file valid

- **GIVEN** an entry written with `reason = 'Company name, not a person'`, or with the reason as a multi-line basic or multi-line literal string
- **WHEN** the user edits its reason
- **THEN** the entry has exactly one `reason` key, holding the new text
- **AND** the file parses as TOML and every other entry is byte-for-byte unchanged

#### Scenario: a new reason with special characters reads back exactly

- **GIVEN** an entry whose reason is written in any TOML string style
- **WHEN** its reason is replaced by text containing double quotes, single quotes, backslashes, newlines or control characters
- **THEN** the file parses as TOML and the entry's reason equals the text entered

#### Scenario: a header with a comment or inner spaces does not shift positions

- **GIVEN** an allow file with entries a, b and c whose first header is written `[[allow]] # legacy` or `[[ allow ]]`
- **WHEN** the user removes entry b
- **THEN** entry b is removed and entries a and c are unchanged

#### Scenario: a removed entry leaves nothing of a value that ends in a comment-shaped line

- **GIVEN** an entry whose last key is a multi-line `match` with the last line `# tail-9f8e7d'''`, followed by another entry
- **WHEN** the first entry is removed
- **THEN** no line of its `match` remains in the file
- **AND** the other entry is byte-for-byte unchanged

#### Scenario: the entry below a value that ends in a comment-shaped line is removed

- **GIVEN** the same file
- **WHEN** the second entry is removed, or a reason is added to the first
- **THEN** the action succeeds and the multi-line `match` is byte-for-byte unchanged

#### Scenario: a twin that moved into the position is not edited

- **GIVEN** two entries with the same `rule_id`, `match` and `path` and different reasons, loaded by the allow-list screen
- **AND** the first is deleted from the file by someone else
- **WHEN** the user edits or removes the entry the screen still shows first
- **THEN** the action is refused and the file is byte-for-byte unchanged

#### Scenario: a table after the entries is refused by name

- **GIVEN** an allow file to which `[settings]` is added, after its entries, once the allow-list screen or `zeppelin clean` has loaded it
- **WHEN** the user edits or removes an entry, or `zeppelin clean` has an entry to remove from it
- **THEN** the action is refused with a message that names the table `settings`
- **AND** the file is byte-for-byte unchanged

#### Scenario: an inline array is refused

- **GIVEN** an allow file that writes its entries as `allow = [ { ... }, { ... } ]`
- **WHEN** the user edits the reason of an entry, or removes one
- **THEN** the action is refused with a message naming the file
- **AND** the file is byte-for-byte unchanged

#### Scenario: line endings and a missing final newline are kept

- **GIVEN** an allow file with CRLF line endings, or one whose last line has no newline
- **WHEN** the user edits a reason or removes an entry
- **THEN** every line that was not edited or removed is byte-for-byte unchanged

#### Scenario: duplicate identical entries are told apart by position

- **GIVEN** an allow file holding the same entry twice
- **WHEN** the user edits or removes the second of them
- **THEN** only the second is edited or removed

#### Scenario: file written with UTF-8 encoding

- **GIVEN** a user adds an allow-list entry via the TUI
- **WHEN** the `.zeppelin-allow` file is written
- **THEN** the file is encoded as UTF-8

#### Scenario: append to file with invalid UTF-8 bytes

- **WHEN** a user adds an allow-list entry and the target `.zeppelin-allow` file contains non-UTF-8 bytes
- **THEN** nothing is appended and the file is byte-for-byte unchanged
- **AND** the user is told that the file is not an allow file

#### Scenario: append to valid file

- **WHEN** a user adds an allow-list entry and the target `.zeppelin-allow` file is valid UTF-8
- **THEN** the new entry is appended successfully

#### Scenario: append creates new file

- **WHEN** a user adds an allow-list entry and the target `.zeppelin-allow` file does not yet exist
- **THEN** the file is created with the entry in valid UTF-8 TOML

#### Scenario: append to valid file works cleanly

- **WHEN** a user adds an allow-list entry and the target `.zeppelin-allow` file is valid UTF-8
- **THEN** the new entry is appended successfully

#### Scenario: append creates new file

- **WHEN** a user adds an allow-list entry and the target `.zeppelin-allow` file does not yet exist
- **THEN** the file is created with valid UTF-8 TOML

#### Scenario: predefined reasons contain no non-ASCII characters

- **WHEN** the reason suggestion system generates suggestions for any combination of findings
- **THEN** every returned reason string contains only ASCII characters

#### Scenario: em dashes replaced with ASCII dashes

- **WHEN** a predefined reason would semantically need a dash separator
- **THEN** the reason uses an ASCII hyphen-minus surrounded by spaces (` - `) instead of an em dash

#### Scenario: ASCII custom reason is accepted

- **WHEN** a user enters a custom reason containing only ASCII characters
- **THEN** the reason is accepted and the dialog proceeds

#### Scenario: non-ASCII custom reason is rejected

- **WHEN** a user enters a custom reason containing non-ASCII characters (e.g., em dash, curly quotes, accented letters)
- **THEN** the dialog displays an error message indicating that only ASCII characters are allowed
- **AND** the dialog does not dismiss

#### Scenario: empty custom reason is rejected

- **WHEN** a user submits an empty custom reason
- **THEN** the dialog displays an error message indicating that a reason is required

### Requirement: dialog-display

The allow-list dialog SHALL truncate the finding summary display when the matched value exceeds either 4 lines or 200 characters (whichever limit is reached first). When character-based truncation cuts mid-line in a multi-line value, the partial trailing line SHALL be dropped to avoid displaying fragments. Truncated summaries SHALL end with a "... (truncated)" indicator. The full matched value remains visible in the Finding Inspector.

The allow-list dialog content SHALL be wrapped in a scrollable container so that all interactive controls (reason selector, scope options, keybindings) remain reachable regardless of content length.

The allow-list dialog must remain usable regardless of the length of the finding's matched value. Findings such as private keys can produce matched values spanning dozens of lines, which would push interactive controls (reason selector, scope options, keybindings) off-screen and make the dialog unusable.

#### Scenario: large match value is truncated and controls remain reachable

- **GIVEN** a finding whose matched value spans many lines (e.g., a private key)
- **WHEN** the allow-list dialog is opened for that finding
- **THEN** the finding summary is truncated to at most 4 lines with a "... (truncated)" indicator
- **AND** all interactive controls (reason selector, scope options, keybindings) are visible and reachable

#### Scenario: normal-length match value is displayed in full

- **GIVEN** a finding whose matched value fits within 4 lines
- **WHEN** the allow-list dialog is opened for that finding
- **THEN** the finding summary is displayed in full without truncation
- **AND** all interactive controls are visible and reachable

### Requirement: parse-error-reporting

When `.zeppelin-allow` files fail to parse, the system SHALL report these errors to the user instead of silently skipping them. The allow-list loading function SHALL return parse error information alongside successfully loaded entries.

#### Scenario: parse errors returned from allow-list loading

- **WHEN** a `.zeppelin-allow` file contains invalid TOML
- **THEN** the allow-list loading function returns the file path and error message in its error output
- **AND** entries from other valid `.zeppelin-allow` files are still loaded successfully

#### Scenario: multiple parse errors reported

- **WHEN** two `.zeppelin-allow` files contain invalid TOML and one is valid
- **THEN** both error file paths and messages are returned
- **AND** entries from the valid file are loaded successfully

### Requirement: parse-error-display

The TUI SHALL display a visible warning banner when `.zeppelin-allow` files fail to parse.

Parse errors affect which findings are marked as allowed. Users must be aware of broken files to avoid false confidence in their allow-list coverage.

#### Scenario: scan results screen shows parse error warning

- **WHEN** the scan results screen loads and one or more `.zeppelin-allow` files failed to parse
- **THEN** a warning banner is displayed indicating which files could not be parsed

#### Scenario: manage allow-list screen shows parse error warning

- **WHEN** the manage allow-list screen loads and one or more `.zeppelin-allow` files failed to parse
- **THEN** a warning banner is displayed indicating which files could not be parsed

#### Scenario: no warning when all files parse successfully

- **WHEN** all `.zeppelin-allow` files parse successfully
- **THEN** no parse error warning is displayed

### Requirement: source-attribution

The system SHALL set the allow source to ORG_FILE when matched by an entry from an org-level `.zeppelin-allow` (loaded from the `--org-config` directory).

The system SHALL set the allow source to FILE when matched by an entry from a repo-level `.zeppelin-allow`.

The system SHALL set the allow source to INLINE when matched by an inline comment.

The system SHALL leave the allow source unset when no match occurs.

The system SHALL prioritize file-based matching over inline comments. When a file-based entry matches, inline comment checking is skipped.

When both an org-level and a repo-level entry match the same finding, the system SHALL set the allow source to ORG_FILE.

The `ORG_FILE` value SHALL appear in JSON output, SARIF output, and the TUI alongside `FILE` and `INLINE`.

Each allowed finding records whether it was matched by a file-based entry or an inline comment, and for file-based entries, whether the source was org-level or repo-level. The `AllowSource` enum includes the value `ORG_FILE` to distinguish org-level file matches from repo-level file matches. Org-level file matches take precedence over repo-level file matches when both would apply. File-based matching (including `ORG_FILE`) continues to take precedence over inline comments.

#### Scenario: file-based match records FILE source

- GIVEN a finding matched by a repo-level `.zeppelin-allow` entry
- WHEN allow-list resolution runs
- THEN the allow source is FILE

#### Scenario: inline match records INLINE source

- GIVEN a finding matched by an inline comment
- WHEN allow-list resolution runs
- THEN the allow source is INLINE

#### Scenario: no match leaves source unset

- GIVEN a finding that matches no entry
- WHEN allow-list resolution runs
- THEN the allow source is unset

#### Scenario: file-based match takes precedence over inline

- GIVEN a finding that matches both a `.zeppelin-allow` entry and an inline comment
- WHEN allow-list resolution runs
- THEN the allow source is FILE and the reason comes from the file-based entry

#### Scenario: org-level match records ORG_FILE source

- GIVEN a finding matched by an org-level `.zeppelin-allow` entry
- WHEN allow-list resolution runs
- THEN the allow source is ORG_FILE

#### Scenario: org match takes precedence over repo match

- GIVEN a finding that matches both an org-level and a repo-level entry
- WHEN allow-list resolution runs
- THEN the allow source is ORG_FILE

### Requirement: org-allow-list

The system SHALL load `.zeppelin-allow` files from an optional org config directory (the same directory passed via `--org-config`) in addition to the repo-level `.zeppelin-allow` files. Both sets of entries apply (union semantics).

Org-level allow entries with `path` scoping SHALL resolve paths relative to the scanned repo root, not the org config directory.

When `--org-config` is not provided, org-level allow-list loading is skipped.

#### Rule: the org allow file may be a symbolic link

The org config directory is the operator's own path, outside the scanned repository. Its `.zeppelin-allow` MAY be a symlink and is followed; the rule against links (`allow-file-recognition`) is for allow files in the scanned repository.

#### Scenario: symlinked org allow file is used

- GIVEN an org config directory whose `.zeppelin-allow` is a symlink to an allow file with an entry that covers a finding
- WHEN a repository is scanned with that org config
- THEN the finding is marked as allowed and no error is reported for the org file

#### Scenario: org allow entry suppresses repo finding

- GIVEN an org `.zeppelin-allow` with an entry for rule "aws-account-id" and match "123456789012"
- AND a finding with rule "aws-account-id" and match "123456789012" in the scanned repo
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: org and repo entries both apply

- GIVEN an org `.zeppelin-allow` with entry A
- AND a repo `.zeppelin-allow` with entry B
- AND findings matching both A and B
- WHEN allow-list resolution runs
- THEN both findings are marked as allowed

#### Scenario: org entry with path scoping resolves against repo root

- GIVEN an org `.zeppelin-allow` with an entry scoped to path "src/"
- AND a finding in "src/app.py" in the scanned repo
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

#### Scenario: org entry does not match outside scoped path

- GIVEN an org `.zeppelin-allow` with an entry scoped to path "src/"
- AND a finding in "lib/app.py" in the scanned repo
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed

#### Scenario: no org config means no org allow entries

- GIVEN no `--org-config` flag
- WHEN allow-list resolution runs
- THEN only repo-level `.zeppelin-allow` files are loaded

### Requirement: printable-spelling-matching

An allow file is UTF-8 TOML, so `path` and `match` SHALL be compared with the printable spelling of the finding's file path and match (`undecodable-file-names` in `shared-data-models`). For a file name that is valid UTF-8 the printable spelling is the name itself; for one that is not, it is the spelling every report prints, so the name can be copied from a report into an entry. Names are compared exactly, never Unicode-normalised.

#### Scenario: entry for a file name that is not valid UTF-8

- GIVEN a finding in a file whose name is the bytes `schl\xfcssel.jks`
- AND an entry with `path = "schl\\xfcssel.jks"` (TOML for the printed name)
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed

### Requirement: allow-file-recognition

The system SHALL define an **allow file** as UTF-8 TOML whose top level has no key other than `allow`, with `allow`, when present, an array. This is the single authority for whether a `.zeppelin-allow` file is one: the scan's decision to skip it (`zeppelin-named-files` in `pipeline-scanning`), scan-time resolution of repo-level and org-level files, `baseline`, `clean` and the TUI allow-list screen SHALL all use it and SHALL NOT re-derive it.

#### Rule: what is an allow file

- An empty file, a file holding only comments or whitespace, `allow = []`, and an `allow` written as an inline array are allow files.
- Entries are not judged here. An allow file with invalid entries, including an array member that is not a table, stays an allow file; each invalid entry is reported by `entry-validity` and by nothing else.
- Not an allow file: invalid TOML, including content the parser cannot finish (nesting too deep to parse); bytes that are not UTF-8; any top-level key other than `allow`, compared exactly (`Allow`, `title = "..."`, a `[settings]` table); an `allow` that is a table or a scalar; a path that cannot be read as a file.
- Not an allow file either: a `.zeppelin-allow` in the scanned repository, at the root or nested, that is a symbolic link, whatever it points to (a file outside or inside the repository, a missing target, a directory, another link). It is not opened (`own-file-no-follow` in `shared-fileutil`); its reason is `it is a symbolic link, which is not followed; replace the link with a regular file`. The link is repository content and its target is not: entries read through it were reviewed by nobody who reviewed the repository. The link is not scanned as content either (`symlinks-not-followed` in `pipeline-scanning`); a target inside the repository is scanned under its own path like any file.
- There is no size limit, as for the loaders before this requirement.
- No content SHALL make the decision raise: whatever the parser cannot handle is "not an allow file", with a reason.

#### Rule: a file that is not an allow file

No consumer SHALL use any entry of it. It SHALL be reported, with its path and a reason, wherever a file that fails to parse is reported: the errors of allow-list resolution (so the CLI warning and the TUI banners) and the `clean` report, which leaves it unchanged. The reason SHALL name the first defect and SHALL NOT repeat text of the file as written, since the content of such a file is untrusted and a key can itself be a secret: for invalid TOML it gives the line and column the parser reports, not the parser's message, which can quote a key; for other top-level keys it gives only their number, since masked output shows no character of text that may be a credential; it never holds a key or a value. The path and the reason SHALL be made terminal-safe wherever they are shown to a person (`terminal-safe-output` in `cli-interface`).

#### Rule: no entry is added to a file that is not an allow file

An entry appended to such a file would not be used, and because the file is scanned its `match` would come back as a new finding, so that each further `baseline` run would add entries for the entries of the run before. `zeppelin baseline` SHALL therefore refuse, before it scans and also with `--dry-run`, when the `.zeppelin-allow` it writes to exists and is not an allow file: it writes nothing, prints one line on stderr, `Error: <path> is not a Zeppelin allow file, so no entry can be added to it: <reason>. Fix or remove the file, then run baseline again.`, and exits 1, the code `clean` uses for an allow file it could not rewrite. The TUI SHALL refuse in the same way when the user confirms the allow dialog for such a file: an error notification that names the file and the reason, nothing written, the finding unchanged.

#### Rule: what "parse" means for an allow file

Wherever a requirement says that a `.zeppelin-allow` file "cannot be parsed", "fails to parse", "could not be parsed" or is "unparseable", it SHALL be read as "is not an allow file" under this requirement, and "parses" or "is valid" as "is an allow file". A file that is valid TOML but not an allow file is therefore treated by every such requirement (`parse-error-reporting`, `parse-error-display`, `allowlist-parse-error-warnings` in `cli-interface`, the `clean` requirements) as a file that failed to parse, and "contains valid TOML" there means "is an allow file".

#### Rule: the CLI warning

`zeppelin scan` and `zeppelin baseline` SHALL print, for each such file, exactly one line on stderr in every output format, and no second line for it from a log: `Warning: <path> is not a Zeppelin allow file, so its entries are not used: <reason>`. The warning SHALL NOT change the exit code, which stays that of the scan's TLP level, and SHALL NOT change standard output, so JSON output stays parseable; the JSON report does not carry the warning.

#### Rule: an allow file is trusted content

An allow file is committed and reviewed. Its content, including `match` values, `reason` texts and comments, SHALL NOT be scanned and SHALL NOT produce a warning by itself.

#### Scenario: a symlinked allow file is not used

- GIVEN a repository with a finding, whose root `.zeppelin-allow` or nested `sub/.zeppelin-allow` is a symlink to a file outside the repository holding an entry that covers the finding
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the finding is active and the exit code is that of the findings
- AND stderr holds one line `Warning: <path> is not a Zeppelin allow file, so its entries are not used: it is a symbolic link, which is not followed; replace the link with a regular file`

#### Scenario: a FIFO, socket or directory named like an allow file

- GIVEN a repository with a finding, whose root `.zeppelin-allow` or nested `sub/.zeppelin-allow` is a FIFO without a writer, a socket or a directory
- WHEN the user runs `zeppelin scan --non-interactive` or `zeppelin clean`
- THEN the command completes without waiting on it, with the exit code it would have without it
- AND the path is reported as not a Zeppelin allow file with a reason starting `cannot be read:`

#### Scenario: any kind of link is not an allow file

- GIVEN a `.zeppelin-allow` that is a symlink to an allow file inside the repository, a dangling symlink, a symlink to a directory, or a symlink to another symlink
- WHEN allow-list resolution, `baseline`, `clean` or the TUI allow-list screen loads allow files
- THEN no entry is loaded from it and it is reported with the symbolic-link reason

#### Scenario: a file with no entries is an allow file

- GIVEN a `.zeppelin-allow` that is empty, or holds only comment lines, or holds `allow = []`
- WHEN allow-list resolution runs
- THEN no error is reported for the file and it supplies no entry

#### Scenario: an inline array of entries is an allow file

- GIVEN a `.zeppelin-allow` holding `allow = [{rule_id = "bsn", match = "123456782", reason = "Test fixture"}]`
- AND a finding with rule "bsn" and match "123456782"
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed and no error is reported for the file

#### Scenario: an invalid entry does not make the file something else

- GIVEN a `.zeppelin-allow` whose first entry has an unknown key and whose second entry is valid and covers a finding
- WHEN allow-list resolution runs
- THEN the finding is marked as allowed
- AND one warning names the invalid entry, and no error is reported for the file

#### Scenario: valid TOML without an allow list is not an allow file

- GIVEN `sub/.zeppelin-allow` holding `db_password = "<credential>"` and `api_token = "<credential>"`
- WHEN allow-list resolution runs
- THEN an error is reported for the file whose reason says it holds 2 top-level keys other than `allow` and holds neither key nor credential

#### Scenario: warning for valid TOML that is not an allow file

- GIVEN `sub/.zeppelin-allow` holding `db_password = "<credential>"` and no `allow` key
- WHEN the user runs `zeppelin scan --format json --non-interactive`
- THEN stderr holds one line starting `Warning: ` that names `sub/.zeppelin-allow`, says it is not a Zeppelin allow file and that its entries are not used, and holds neither the key `db_password` nor its value
- AND standard output is the JSON report, and the exit code is that of the findings

#### Scenario: an invalid entry in an allow file adds no file warning

- GIVEN a `.zeppelin-allow` that is an allow file with one invalid entry and one valid entry
- WHEN a non-interactive scan runs
- THEN the invalid entry is reported once, by the entry warning of `entry-validity`
- AND no warning says the file is not an allow file

#### Scenario: a key that is itself a secret is not printed

- GIVEN `sub/.zeppelin-allow` holding one line whose key is a token a detector reports and whose value is `"deploy-bot"`
- AND `sub2/.zeppelin-allow` declaring a table twice whose name is such a token, so that it is invalid TOML
- WHEN a non-interactive scan runs
- THEN the first file's findings are reported with the match masked
- AND neither warning, on stderr or in the log, holds the token or a part of it: the first counts the key, the second gives a line and column

#### Scenario: org allow file with another top-level key is not used

- GIVEN an org config directory whose `.zeppelin-allow` holds `version = 1` above an entry that would cover a finding
- WHEN a repository is scanned with that org config
- THEN the finding is not marked as allowed and an error names the org file and says it holds a top-level key other than `allow`

#### Scenario: baseline refuses to add to a file that is not an allow file

- GIVEN a root `.zeppelin-allow` holding `title = "x"`, or one that is not valid TOML, and a file with a finding
- WHEN `zeppelin baseline --reason r` runs three times, with or without `--dry-run`
- THEN each run exits 1 with one stderr line that names the file, the reason and what to do
- AND the `.zeppelin-allow` is byte-for-byte unchanged after the third run

#### Scenario: the TUI refuses to add to a file that is not an allow file

- GIVEN a `.zeppelin-allow` holding `title = "accepted"`
- WHEN the user confirms the allow dialog with that file as the target, from the results screen or the finding inspector
- THEN an error notification names the file and the reason
- AND the file is byte-for-byte unchanged and the finding stays active

#### Scenario: a banner is shown for valid TOML that is not an allow file

- GIVEN a `.zeppelin-allow` holding `title = "accepted"` above a valid entry
- WHEN the scan results screen or the manage allow-list screen loads
- THEN the warning banner of `parse-error-display` is displayed

#### Scenario: content nested too deep to parse is not an allow file

- GIVEN `sub/.zeppelin-allow` holding `x = ` followed by `[` repeated 200000 times
- WHEN a scan runs
- THEN the scan completes with its TLP exit code
- AND the file is reported as not an allow file and is in the scanned file set

#### Scenario: clean leaves a file that is not an allow file unchanged

- GIVEN a `.zeppelin-allow` with a top-level key other than `allow` and a duplicate entry
- WHEN `zeppelin clean` runs
- THEN the file is byte-for-byte unchanged and the report names it with the reason

#### Scenario: a repository with ordinary allow files gets no new output

- GIVEN a repository whose `.zeppelin-allow` files are all allow files with valid entries
- WHEN a scan runs
- THEN no allow-file error is reported and no finding references an allow file
