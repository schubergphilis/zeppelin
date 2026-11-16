## Why

Three ways the gitleaks plugin could miss or leak a secret, reproduced with gitleaks 8.30.0:

- **`scan_history` replaced the working-tree scan instead of adding to it.** With `scan_history = true` the plugin ran gitleaks once, in git mode, and filtered its findings to the files on disk. A secret in a file that was committed and later deleted was dropped by that filter, which is the case history scanning exists for, and files that were not committed were not scanned by gitleaks at all. A repository with a token in a deleted `old/.env` and another in an uncommitted `new.env` came out GREEN. A scan root outside git came out GREEN too (gitleaks scans no commits and exits 0), and a scan root below the repository top level lost every gitleaks finding, because gitleaks reports history paths relative to the top level.
- **A corrupt report counted as zero findings.** An unreadable or invalid JSON report was logged as a warning and treated as empty; an item that could not be converted was skipped. A truncated report after exit 1 came out GREEN.
- **The error for a failed gitleaks run quoted gitleaks' stderr.** At trace level that holds matched values: `gitleaks exited with code 3: ... finding=<password> ...` reached the CI log.

## What Changes

- The working tree is always scanned (`--no-git`). With `scan_history` a second gitleaks run scans the git history and adds its findings. History findings are rebased onto the scan root, filtered by the exclude patterns (not by whether the file still exists), dropped when the working tree already reports the same file, rule and value, and marked: `commit` set, a note in the description, `[history]` in the terminal, plain output and TUI.
- History is scanned only when the scanner walked the root itself: diff, single-file and explicit-target scans scan the working tree only. `ScanContext` gains `exclude_patterns`.
- A report that is missing or empty after exit 1, unreadable, not valid JSON, not a list, or holding an item that cannot be converted fails the scan (`PluginExecutionError`, exit 255). The message carries no report content.
- A gitleaks exit code other than 0 or 1 fails with a fixed message naming the code, the run and the command to re-run by hand; gitleaks' output is never included.
- gitleaks plugin version 0.2.2 → 0.3.0.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plugins-gitleaks`: two runs, history filtering, deduplication and presentation; fail-loud report parsing; error message without gitleaks output.
- `pipeline-scanning`: history only for full walks; exclude patterns passed to plugins.
- `shared-data-models`: `ScanContext.exclude_patterns`, `scan_history` meaning.

## Impact

`src/zeppelin/plugins/gitleaks.py`, `src/zeppelin/models.py`, `src/zeppelin/scanner.py`, `src/zeppelin/cli.py` and `src/zeppelin/tui/screens.py` (the `[history]` flag), tests, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`. A scan with `scan_history` runs gitleaks twice and takes longer. A diff scan with `scan_history` no longer runs gitleaks in git mode.
