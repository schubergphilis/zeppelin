# Proposal

## Why

A repository's own `.zeppelin.toml` can reduce what a scan reports, and for most of its options nothing in the result says so (the issue "Repository config can reduce the result without a trace: add one scan-narrowing report" in the project's tracker, whose comments hold the maintainer's decisions this change implements). Reproduced on the unmodified code with one file holding a synthetic token, an e-mail address and a BSN, which is RED with 5 findings without any configuration:

| Setting in the repository's `.zeppelin.toml` | Result | Trace today |
|---|---|---|
| `exclude_paths` for the file | GREEN, 0 findings | none |
| `[plugins] enabled` without the secret plugins | AMBER, 2 findings | a warning that names the plugins |
| `[thresholds]` `high` and `medium` raised to 0.999 and 0.998 | GREEN, 5 findings shown as LOW | none |
| all three thresholds raised | GREEN | `5 suppressed` in the summary |
| `enabled_detectors` with one detector per plugin | 3 findings fewer | none |
| `max_file_size = 1` for three plugins | 4 findings fewer | the files-not-read line, not that the limit was lowered |
| a value added to gitleaks `suppress_placeholder_values` or to `structured_pii` `false_positive_hints` | the finding is dropped | none (after the change `report-suppression-list-findings`: counted as suppressed, without a word on who extended the list) |

A reader of such a result, on a terminal or on a dashboard that only sees the result-json summary, cannot tell it from the result of a scan that looked at everything. GREEN then promises more than the scan checked (`CLAUDE.md`, *What's at Stake*).

This is the second of two changes for that issue. The first, `report-suppression-list-findings`, makes a finding that a suppression list matches a suppressed finding that names its option; this change builds on it.

The decision is "visible, not forbidden". `.zeppelin.toml` is committed and peer reviewed, so a repository may narrow its own scan; what is required is a trace in the result. No option moves to the org layer, nothing is refused, and no exit code changes. This fits the project's principles: the repository's configuration stays trusted and configurable (*Configurable*), the result is honest about what it covers (*Accurate*, *Actionable*), and the added output is one short informational line that a repository without narrowing configuration never sees (*Easy to use*).

## What Changes

- **One scan-narrowing report.** A scan records what the repository's own configuration layer did to it, compared with the configuration the repository inherits (the built-in defaults plus the org layer, when one is given):
  - the number of files left out by the repository's own `exclude_paths` patterns, counted apart from the default excludes, the org layer's patterns and `--exclude`;
  - the plugins the repository's `[plugins] enabled` switched off, and the detectors switched off inside a plugin (`enabled_detectors`);
  - the number of findings suppressed by a suppression list the repository extended (`suppress_placeholder_values`, `structured_pii` `false_positive_hints`);
  - every other option whose repository value is on the narrowing side of the inherited value: a threshold raised, a size limit or a confidence value lowered, a hint list extended, a detector flag switched off. Every option of `.zeppelin.toml` and of every plugin's `config_schema()` is classified in `design.md`; an option nobody classified is reported whenever the repository changes it.
- **Where the report appears.** Terminal: one line directly above the TLP summary line, only when something was narrowed (`Scan narrowed by 2 settings of .zeppelin.toml: 12 files excluded, 1 plugin off (--verbose lists them)`); `--verbose` lists the options. `--format json`, `--format result-json` and `--summary-json-out`: `scan_coverage.narrowed_by_repo_config`, next to `files_not_read`, always present, with zero and empty members when nothing was narrowed. SARIF: `scanCoverage.narrowedByRepoConfig` in the run properties. TUI: the same line above the findings table. It is information, not a warning: nothing goes to stderr for it. The existing warning about plugins that did not run stays as it is.
- **Counts and names only.** The report holds numbers, plugin and detector names, and option names. It never holds an exclude pattern, a hint, a placeholder value, a file path or a match, so the result-json summary stays free of repository content.

Detection quality. No detector, pattern, confidence value or finding changes, and no plugin version: the change only adds a record of what the configuration did. False negatives and false positives: none added or removed. A scan of a repository whose configuration narrows nothing gives byte-identical output in every format except for the added, empty member.

Not part of this change: how the fleet dashboard shows the report (tracked as its own issue; the fields added here are its input); a way for the org layer to lock options against a repository; a report for the org layer or for command-line flags (`--exclude`, `--disable-plugin`), which are the choices of whoever runs the scan.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-config`: which options of the repository layer narrow a scan, and against which baseline.
- `shared-data-models`: the scan result records the narrowing of a scan.
- `performance`: a subtree excluded only by the repository's own patterns is walked to count its files.
- `cli-interface`: the scan-narrowing line, the `--verbose` list, and the fields in the machine outputs (`scan_coverage` gets a second member).
- `tui`: the scan-narrowing line on the results screen.

## Impact

- Code: `src/zeppelin/config.py` (classification of options, the repository layer's narrowing), `models.py` (result field, wording), `scanner.py` (excluded-file count, the record), `cli.py` (terminal, JSON, SARIF), `result_json.py`, `tui/screens.py` (the line), `tui/settings.py` (the record follows a save).
- Outputs: one added member, `narrowed_by_repo_config`, in the existing `scan_coverage` object of `--format json`, `result-json` and `--summary-json-out`, and `narrowedByRepoConfig` in SARIF's `scanCoverage`. No existing field changes; `match_redacted` and `match_length` are untouched; `result-json` `schema_version` stays 1.
- Cache: no change. The record is made from discovery, the configuration and the findings, so a warm cache gives the same report.
- Scan time: unchanged for a repository whose configuration adds no exclude pattern. A subtree that only the repository's own patterns exclude is enumerated (not read) to count its files.
- Docs: `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md` where they describe the summary, the outputs and `exclude_paths`.
