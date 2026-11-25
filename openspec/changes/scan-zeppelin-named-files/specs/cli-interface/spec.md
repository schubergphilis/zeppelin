# Spec Delta

## MODIFIED Requirements

### Requirement: default-excludes

The system SHALL exclude `.git/`, `.venv/`, `venv/`, `node_modules/`, and `__pycache__/` from scanning by default.

The system SHALL also leave a `.zeppelin-allow` file and a `.zeppelin-cache.json` file out of the scan by default, but only when the file is what its name says (`zeppelin-named-files` in `pipeline-scanning`). A file with one of those names that is not is scanned.

The `--no-default-excludes` flag SHALL disable all default path exclusions, causing the scanner to process every file.

#### Scenario: default excludes are active

- GIVEN a repository with `.git/`, `.venv/`, and `node_modules/` directories
- WHEN the user runs `zeppelin scan` without `--no-default-excludes`
- THEN files in those directories are not scanned

#### Scenario: --no-default-excludes disables exclusions

- GIVEN a repository with `.git/` and `.venv/` directories
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN the scanner configuration has `use_default_excludes` set to False

#### Scenario: a file named like an allow file that is not one turns the scan RED

- GIVEN a repository whose only content is `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the findings are listed under `sub/.zeppelin-allow` and the exit code is 2

#### Scenario: --no-default-excludes scans a real allow file

- GIVEN a repository whose `.zeppelin-allow` is an allow file with a match value a detector reports
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN findings are reported in `.zeppelin-allow`
