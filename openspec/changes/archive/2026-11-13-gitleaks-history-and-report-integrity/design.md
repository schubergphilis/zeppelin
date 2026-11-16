## Context

`gitleaks detect` scans either the files under `--source` (`--no-git`) or the commits of the git repository `--source` is in. The plugin used the second mode alone when `scan_history` was on, then applied the working-tree filter (keep a finding only if its path is in `context.files`) to commit findings. Commit findings are about files as they were; many of those files are gone, and gitleaks reports their paths relative to the repository top level, not to `--source`.

## Goals / Non-Goals

**Goals**: history adds coverage and never removes any; a history finding is visible as one; nothing a report holds is silently lost; no matched value reaches an error message.

**Non-Goals**: history for other plugins; deciding which layer may set `binary` or `extra_args` (a follow-up); de-duplicating the same secret across several commits (cross-plugin deduplication already collapses identical file, line and value).

## Decisions

1. **Two runs.** The working-tree run is unchanged. The history run is a second `gitleaks detect` without `--no-git`. One combined run is not possible: gitleaks has no mode that scans both.
2. **Full walks only.** The scanner decides: `scan_history` reaches plugins only when it walked the root. A diff scan exists to be fast and to judge a change; a single file or explicit targets are not the repository. The plugin does not inspect the scan mode.
3. **Filtering history.** Paths are rebased with the root's position under `git rev-parse --show-toplevel` (report spelling, so an undecodable directory name still matches); findings outside the root are dropped. Exclude patterns come from the scanner through `ScanContext.exclude_patterns`, so the same globs, defaults included, apply. Existence on disk and `context.files` are not consulted: a deleted file is the main case. A lossy name is kept as reported; there is no working-tree file to map it to with certainty. A root outside git logs a warning and skips the history run: there is no history to miss. A top level that does not contain the root fails loud.
4. **Duplicates.** A secret still in the same file is found by both runs. The history copy is dropped when a working-tree finding has the same file, rule and value, so it is reported once, without a commit, and an allow entry for it keeps working. Line numbers are not compared: they move between commits. A rotated value differs and is kept.
5. **Presentation.** `Finding.commit` already exists and is in JSON and the finding id. The description gets a note with the short SHA and that file and line are as of that commit; the terminal, plain output and TUI show `[history]`. No new metadata key.
6. **Report integrity.** Missing or empty-like reports are accepted only after exit 0. Everything else that prevents reading every item raises `PluginExecutionError`, as the missing-report guard already did. Messages name the failure kind and, for an item, the content-free type description that the skip warning used; exceptions are not chained, because a parser's text can quote input.
7. **No gitleaks output in errors.** Lines at error level could be shown, but gitleaks does not promise they never quote a finding, so none are. The message names the command to run by hand instead.

## Risks / Trade-offs

- Longer scans with `scan_history` (two runs, each with its own 300-second timeout). Documented.
- A shallow CI clone scans little history. Documented.
- A malformed report item now aborts the scan where it used to cost one finding. That is the intent: an aborted scan is visible, a dropped finding is not.
- Context adjustment and inline allow comments read the working-tree file at a history finding's line. That predates this change.
