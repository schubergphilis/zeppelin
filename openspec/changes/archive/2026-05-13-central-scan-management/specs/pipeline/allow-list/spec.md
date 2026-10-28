## ADDED Requirements

### Requirement: org-allow-list

The system SHALL load `.zeppelin-allow` files from an optional org config directory (the same directory passed via `--org-config`) in addition to the repo-level `.zeppelin-allow` files. Both sets of entries apply (union semantics).

Org-level allow entries with `path` scoping SHALL resolve paths relative to the scanned repo root, not the org config directory.

When `--org-config` is not provided, org-level allow-list loading is skipped.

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

## MODIFIED Requirements

### Requirement: source-attribution

Changed: the `AllowSource` enum gains a new value `ORG_FILE` to distinguish org-level file matches from repo-level file matches. Org-level file matches take precedence over repo-level file matches when both would apply. File-based matching (including `ORG_FILE`) continues to take precedence over inline comments.

Each allowed finding records whether it was matched by a file-based entry or an inline comment, and for file-based entries, whether the source was org-level or repo-level.

The system SHALL set the allow source to ORG_FILE when matched by an entry from an org-level `.zeppelin-allow` (loaded from the `--org-config` directory).

The system SHALL set the allow source to FILE when matched by an entry from a repo-level `.zeppelin-allow`.

The system SHALL set the allow source to INLINE when matched by an inline comment.

The system SHALL leave the allow source unset when no match occurs.

The system SHALL prioritize file-based matching over inline comments. When a file-based entry matches, inline comment checking is skipped.

When both an org-level and a repo-level entry match the same finding, the system SHALL set the allow source to ORG_FILE.

The `ORG_FILE` value SHALL appear in JSON output, SARIF output, and the TUI alongside `FILE` and `INLINE`.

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
