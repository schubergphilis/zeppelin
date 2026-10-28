## MODIFIED Requirements

### Requirement: directory-scoped-files

Changed: `match` becomes optional. When `match` is omitted or empty and `path` is set, the
entry matches every finding of `rule_id` within the path scope (a rule-scoped wildcard). An
entry with neither `match` nor `path` is skipped with a warning.

Per-directory `.zeppelin-allow` files in TOML format define allow entries. Each file's
entries apply to findings in that directory and all its subdirectories.

The system SHALL load `.zeppelin-allow` files in TOML format from any directory under the
scan root. The expected schema is an `[[allow]]` array-of-tables where each entry has:

- `rule_id` (string, required) -- the finding's rule identifier to match
- `match` (string, optional) -- the exact matched text to match; when omitted or empty, the
  entry acts as a wildcard matching any finding of `rule_id` within the entry's path scope
- `reason` (string, required) -- justification for suppression; entries without a reason are
  skipped
- `path` (string, optional when `match` is provided; required when `match` is omitted) --
  scope restriction; a file path for exact-file scoping, or a path ending with `/` for
  directory scoping

Example (exact match, unchanged):

```toml
[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Test fixture BSN"
```

Example (rule-scoped wildcard, new):

```toml
[[allow]]
rule_id = "public-ip"
path = "terraform/dev/main.tf"
reason = "Known infrastructure IPs, reviewed 2026-04-21"
```

The system SHALL apply entries from a `.zeppelin-allow` file to findings in that file's
directory and all subdirectories.

The system SHALL apply entries from a root-level `.zeppelin-allow` file to findings anywhere
in the repository.

The system SHALL match an entry to a finding when the rule identifier is equal AND either
the entry's `match` equals the finding's matched value OR the entry's `match` is omitted or
empty and the entry's `path` scope is satisfied by the finding's file path.

The system SHALL skip allow entries where both `match` and `path` are omitted or empty, and
SHALL log a warning identifying the entry's `rule_id`. Such entries never mark any finding
as allowed.

The system SHALL skip `.zeppelin-allow` files that cannot be parsed and SHALL report the
file path and error to the caller.

When more than one entry matches a finding, the system SHALL mark the finding allowed using
the reason from the first matching entry in iteration order (array-of-tables order within a
file; lexicographic file path order across multiple `.zeppelin-allow` files). Exact-match
entries do not automatically take precedence over wildcard entries — ordering is the
user's control point.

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

- GIVEN a `.zeppelin-allow` entry with `rule_id = "public-ip"`, `path = "terraform/dev/main.tf"`,
  no `match` field, and a reason
- AND two findings with rule "public-ip" and different match values in `terraform/dev/main.tf`
- AND a finding with rule "public-ip" in `terraform/prod/main.tf`
- WHEN allow-list resolution runs
- THEN both findings in `terraform/dev/main.tf` are marked as allowed with the entry's reason
- AND the finding in `terraform/prod/main.tf` is not marked as allowed

#### Scenario: wildcard entry scoped to a directory matches any value for the rule

- GIVEN a `.zeppelin-allow` entry with `rule_id = "bsn"`, `path = "tests/fixtures/"`, no
  `match` field, and a reason
- AND three findings with rule "bsn" and different match values in files under `tests/fixtures/`
- AND a finding with rule "bsn" in `src/app.py`
- WHEN allow-list resolution runs
- THEN all three findings under `tests/fixtures/` are marked as allowed
- AND the finding in `src/app.py` is not marked as allowed

#### Scenario: entry with neither match nor path is skipped with warning

- GIVEN a `.zeppelin-allow` entry with `rule_id = "public-ip"` and a reason, but no `match`
  and no `path`
- AND a finding with rule "public-ip" in any file
- WHEN allow-list resolution runs
- THEN the finding is not marked as allowed by this entry
- AND a warning is logged identifying the entry's `rule_id` and the missing fields

#### Scenario: exact-match and wildcard entries coexist

- GIVEN a `.zeppelin-allow` file with an exact-match entry for rule "public-ip", match
  "203.0.113.5", and reason "specific"
- AND a wildcard entry for rule "public-ip", `path = "terraform/dev/main.tf"`, reason
  "generic"
- AND findings in `terraform/dev/main.tf` for "203.0.113.5" and "203.0.113.9"
- WHEN allow-list resolution runs
- THEN both findings are marked as allowed
- AND at least one finding uses the reason supplied by the first matching entry in iteration
  order

### Requirement: path-scoping

Changed: path-scoping now covers wildcard entries (entries with no `match`) as well as
exact-match entries. The `path` field is required when `match` is omitted.

File-based allow entries can optionally restrict their scope to a specific file or directory
subtree. When `match` is omitted, the `path` field is required — an entry without either
`match` or `path` is skipped with a warning.

The system SHALL apply a file-scoped entry only to findings in that exact file.

The system SHALL apply a directory-scoped entry (path ending with `/`) only to findings
under that directory.

The system SHALL apply entries without a path scope to all findings within the allow file's
directory scope, provided the entry has an exact `match` value.

The system SHALL treat the path-scoping rules identically for exact-match and wildcard
entries — the path check runs before (and independently of) the `match` comparison.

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

- GIVEN an entry with `rule_id = "public-ip"`, `path = "terraform/dev/main.tf"`, and no
  `match` field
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
