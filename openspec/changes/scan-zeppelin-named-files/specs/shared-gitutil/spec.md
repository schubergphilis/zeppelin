# Spec Delta

## ADDED Requirements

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
