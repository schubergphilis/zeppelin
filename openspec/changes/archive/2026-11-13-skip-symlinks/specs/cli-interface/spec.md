## ADDED Requirements

### Requirement: symlink-path-arguments

The scan command SHALL follow a PATH argument that is a symbolic link only when it points to a directory; that directory is then used exactly as if its real path had been given. A PATH that is a symlink to anything else SHALL NOT be scanned, and a warning naming it SHALL be printed to stderr. When no PATH remains, the command SHALL exit with a usage error (exit code 2) rather than scan nothing.

#### Rule: why named files are not followed

Path lists are often derived from the repository itself (for example `git diff --name-only` piped into the command), so a link named that way is as untrusted as one found by discovery. Exiting with a usage error when nothing remains avoids a GREEN result for zero files.

#### Scenario: symlinked scan root directory

- GIVEN a symlink to a repository directory
- WHEN `zeppelin scan <link>` runs
- THEN the repository is scanned as if its real path had been given

#### Scenario: only PATH is a symlink to a file

- GIVEN `notes.txt`, a symlink to a file
- WHEN `zeppelin scan notes.txt` runs
- THEN stderr warns that `notes.txt` is not scanned because it is a symbolic link
- AND the command exits with code 2 without scanning

#### Scenario: symlink among several PATHs

- GIVEN `notes.txt`, a symlink to a file, and a regular file `plain.txt`
- WHEN `zeppelin scan notes.txt plain.txt` runs
- THEN stderr warns that `notes.txt` is not scanned
- AND `plain.txt` is scanned and determines the exit code
