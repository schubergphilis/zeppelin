## ADDED Requirements

### Requirement: no-follow-reading

The system SHALL NOT read a file through a symbolic link: `read_text` SHALL return None for a path that is a symlink, whatever it points to, exactly as for a missing file or a directory. The type SHALL be checked without following links (`lstat`), and again on the opened descriptor, with the open itself refusing a link (`O_NOFOLLOW`) and never blocking (`O_NONBLOCK`) where the platform provides those flags.

#### Rule: one reader for every re-read

Every component that re-reads a scanned file by its path after discovery (plugins, CSV column assignment, context adjustment, the inline-allow comment check, the TUI source view) SHALL use this reader, or the same checks, so a path replaced by a symlink after discovery is not read either.

#### Scenario: symlink to a regular file is not read

- GIVEN a symlink to a regular file
- WHEN the file is read
- THEN None is returned

#### Scenario: broken and looping symlinks do not raise

- GIVEN a dangling symlink and two symlinks pointing at each other
- WHEN each is read
- THEN None is returned and nothing is raised

#### Scenario: path replaced by a symlink after the type check

- GIVEN a regular file that is replaced by a symlink after its `lstat` and before it is opened
- WHEN the file is read on a platform with `O_NOFOLLOW`
- THEN None is returned

#### Scenario: FIFO is not opened in a blocking way

- GIVEN a FIFO
- WHEN it is read
- THEN None is returned at once
