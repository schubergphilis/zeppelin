## MODIFIED Requirements

### Requirement: scan-context

The system SHALL define a `ScanContext` dataclass that is passed to each plugin's `scan()` method.

`ScanContext` SHALL have the following fields:

- `root: Path` -- the absolute path to the repository root
- `files: list[Path]` -- relative paths to the files to scan, post-exclusion filtering (default: empty list)
- `scan_history: bool` -- whether to include git history in scanning, in addition to the working tree (default: False)
- `exclude_patterns: list[str]` -- the exclude globs, defaults included, that produced `files`, for plugins that report paths not on disk such as files of past commits (default: empty list)

Internal plugins iterate over `files` and read content themselves. Wrapper plugins typically invoke an external CLI against `root`.

#### Scenario: ScanContext created with defaults

- GIVEN a ScanContext created with only root specified
- WHEN files, scan_history and exclude_patterns are inspected
- THEN files and exclude_patterns are empty lists and scan_history is False

#### Scenario: ScanContext files are relative paths

- GIVEN a ScanContext with root=/repo and files=[Path("src/app.py")]
- WHEN a plugin accesses context.root / context.files[0]
- THEN the result is the absolute path /repo/src/app.py
