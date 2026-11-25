# Spec Delta

## ADDED Requirements

### Requirement: allow-file-recognition

The system SHALL define an **allow file** as UTF-8 TOML whose top level has no key other than `allow`, with `allow`, when present, an array. This is the single authority for whether a `.zeppelin-allow` file is one: the scan's decision to skip it (`zeppelin-named-files` in `pipeline-scanning`), scan-time resolution of repo-level and org-level files, `baseline`, `clean` and the TUI allow-list screen SHALL all use it and SHALL NOT re-derive it.

#### Rule: what is an allow file

- An empty file, a file holding only comments or whitespace, `allow = []`, and an `allow` written as an inline array are allow files.
- Entries are not judged here. An allow file with invalid entries, including an array member that is not a table, stays an allow file; each invalid entry is reported by `entry-validity` and by nothing else.
- Not an allow file: invalid TOML, including content the parser cannot finish (nesting too deep to parse); bytes that are not UTF-8; any top-level key other than `allow`, compared exactly (`Allow`, `title = "..."`, a `[settings]` table); an `allow` that is a table or a scalar; a path that cannot be read as a file.
- There is no size limit, as for the loaders before this requirement.
- No content SHALL make the decision raise: whatever the parser cannot handle is "not an allow file", with a reason.

#### Rule: a file that is not an allow file

No consumer SHALL use any entry of it. It SHALL be reported, with its path and a reason, wherever a file that fails to parse is reported: the errors of allow-list resolution (so the CLI warning and the TUI banners) and the `clean` report, which leaves it unchanged. The reason SHALL name the first defect: the parser's message for invalid TOML; for other top-level keys, at most three of them, with non-ASCII and control characters written as escapes, and never a value.

#### Rule: no entry is added to a file that is not an allow file

An entry appended to such a file would not be used. `zeppelin baseline` SHALL refuse before it scans, name the file and the reason on stderr, write nothing and exit non-zero, also with `--dry-run`. The TUI SHALL refuse to add an entry to such a file, with an error notification that names the file and the reason, and SHALL leave the file and the finding unchanged. A file that does not exist yet is created as before.

#### Rule: an allow file is trusted content

An allow file is committed and reviewed. Its content, including `match` values, `reason` texts and comments, SHALL NOT be scanned and SHALL NOT produce a warning by itself.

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
- THEN an error is reported for the file whose reason names the keys `db_password` and `api_token` and holds neither credential

#### Scenario: org allow file with another top-level key is not used

- GIVEN an org config directory whose `.zeppelin-allow` holds `version = 1` above an entry that would cover a finding
- WHEN a repository is scanned with that org config
- THEN the finding is not marked as allowed and an error names the org file and the key `version`

#### Scenario: baseline refuses to add to a file that is not an allow file

- GIVEN a root `.zeppelin-allow` with `title = "accepted"` above its entries, or one that is not valid TOML
- WHEN `zeppelin baseline --reason "initial"` runs, with or without `--dry-run`
- THEN it exits non-zero with a message naming the file and the reason
- AND the file is byte-for-byte unchanged

#### Scenario: the TUI refuses to add to a file that is not an allow file

- GIVEN a `.zeppelin-allow` with a top-level key other than `allow`
- WHEN the user confirms the allow dialog with that file as the target
- THEN an error notification names the file and the reason
- AND the file is byte-for-byte unchanged and the finding stays active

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

## MODIFIED Requirements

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
- AND the file path and a reason naming the key `title` are reported to the caller
