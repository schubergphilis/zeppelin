# shared-gitutil Specification

## Purpose
TBD - created by archiving change diff-scan-mode. Update Purpose after archive.
## Requirements
### Requirement: changed-files-helper

The system SHALL provide a helper that resolves a git base ref to the set of
files changed since that ref, for use by diff-scoped scans.

The helper SHALL compute the merge-base of the base ref and `HEAD`, then list the
files changed between that merge-base and `HEAD` (three-dot / pull-request diff
semantics) so that changes made on the target branch after divergence are not
included.

The helper SHALL include Added, Copied, Modified, Renamed (reporting the new
path), and Type-changed files, and SHALL exclude Deleted files (a deleted file
has nothing to scan). This corresponds to `git diff --name-only
--diff-filter=ACMRT`.

The helper SHALL return repository-relative paths.

The helper SHALL signal failure (distinct from an empty result) when the change
set cannot be computed — when the path is not a git working tree, when the base
ref cannot be resolved, when git is unavailable, or when no merge-base exists
(e.g. a too-shallow checkout). This fail-loud contract is deliberately different
from the fail-soft git-metadata helpers, because a silently-empty change set
would cause a diff scan to report a false all-clear.

#### Scenario: changed files between branch and base

- GIVEN a git repo where the current branch added `a.py` and modified `b.py`
  since diverging from `main`
- WHEN the helper is called with base ref `main`
- THEN it returns `a.py` and `b.py` as repository-relative paths

#### Scenario: deleted files are excluded

- GIVEN a branch that deletes `gone.py` and adds `new.py` since `main`
- WHEN the helper is called with base ref `main`
- THEN the result includes `new.py`
- AND the result does not include `gone.py`

#### Scenario: renamed file reports the new path

- GIVEN a branch that renames `old/name.py` to `new/name.py` since `main`
- WHEN the helper is called with base ref `main`
- THEN the result includes `new/name.py`
- AND the result does not include `old/name.py`

#### Scenario: unresolvable base ref fails loud

- GIVEN a git repo with no ref named `does-not-exist`
- WHEN the helper is called with base ref `does-not-exist`
- THEN it signals failure rather than returning an empty set

#### Scenario: not a git repository fails loud

- GIVEN a directory that is not inside a git working tree
- WHEN the helper is called with any base ref
- THEN it signals failure rather than returning an empty set

### Requirement: git-metadata-helpers

The system SHALL provide fail-soft helpers that extract repository metadata
(owner/repo slug, current ref, HEAD SHA) from a scanned root, returning `None`
for any value that cannot be determined.

These helpers SHALL degrade gracefully — returning `None` rather than raising —
when git is not installed, the path is not a git working tree, or the requested
metadata is unavailable. This best-effort contract is intentional: missing
metadata must not abort a scan.

#### Scenario: metadata extracted from a git repo

- GIVEN a scan root inside a git working tree with an `origin` remote
- WHEN git metadata is inspected
- THEN the owner/repo slug, ref, and HEAD SHA are returned when available

#### Scenario: metadata degrades to None outside a git repo

- GIVEN a scan root that is not inside a git working tree
- WHEN git metadata is inspected
- THEN all metadata values are `None` and no error is raised

### Requirement: file-content-at-commit

The system SHALL provide a fail-soft helper that returns the bytes of a file as stored in a given commit, for a path relative to a directory inside the working tree, or `None` when they cannot be read. It SHALL find `git` in the absolute `PATH` entries only, SHALL read the object without applying any filter or text conversion, and SHALL NOT fetch a missing object from a remote. A commit that is not a hexadecimal object name SHALL yield `None` without running git.

#### Scenario: content of a file in an earlier commit

- GIVEN a repository in which `sub/notes.txt` held "old" in an earlier commit and holds "new" now
- WHEN the helper is called for that commit and `notes.txt` relative to `sub`
- THEN it returns the bytes of "old"

#### Scenario: unreadable content yields None

- GIVEN a directory that is not in a git repository, a commit that does not exist, a path the commit does not hold, or a commit that is not a hexadecimal object name
- WHEN the helper is called
- THEN it returns `None` and raises nothing
