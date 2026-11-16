## 1. Reproduce

- [x] 1.1 (plugins) With gitleaks 8.30.0: a deleted `old/.env` token and an uncommitted `new.env` token with `scan_history = true` give GREEN; the same repository without history finds `new.env` only; a non-git root with history gives GREEN; a subdirectory root with history drops every gitleaks finding.
- [x] 1.2 (plugins) A stand-in gitleaks writing a truncated report and exiting 1 gives GREEN.
- [x] 1.3 (plugins) Real gitleaks with `--log-level trace --exit-code 3` puts `finding=<password>` in Zeppelin's error.

## 2. Implement

- [x] 2.1 (engine) `ScanContext.exclude_patterns`; scanner sets `scan_history` for full walks only and passes the exclude patterns.
- [x] 2.2 (plugins) Working-tree run always; history run in addition, rebased, filtered by pattern, de-duplicated, annotated.
- [x] 2.3 (plugins) Fail loud on unreadable, invalid, non-list or empty-after-exit-1 reports and on unconvertible items, with content-free messages.
- [x] 2.4 (plugins) Fixed error message for exit codes other than 0 and 1, without gitleaks output.
- [x] 2.5 (engine) `[history]` flag in the terminal table, plain output and TUI results table.
- [x] 2.6 (plugins) Bump the gitleaks plugin version to 0.3.0.

## 3. Test and document

- [x] 3.1 (quality) Real-gitleaks tests for deleted, uncommitted, rotated, duplicate, excluded, subdirectory and non-git cases; stubbed tests for rebasing, lossy names and duplicates; scanner tests for the scan modes; CLI tests for corrupt reports, unconvertible items, stderr not echoed and the `[history]` flag. Each fails on the unfixed code.
- [x] 3.2 (quality) USERMANUAL: history semantics, performance and shallow-clone notes, fail-loud errors; ARCHITECTURE: `ScanContext`, history scanning.
- [x] 3.3 (quality) Verify: `pytest tests/test_corpus_regression.py` passes unchanged; a `--no-cache` scan of the sample corpus loses no finding with and without `scan_history`.
