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
| gitleaks `suppress_placeholder_values` with the value | the finding is dropped | none, `0 suppressed` |
| `structured_pii` `false_positive_hints` with a word of the value | the finding is dropped | none, `0 suppressed` |

A reader of such a result, on a terminal or on a dashboard that only sees the result-json summary, cannot tell it from the result of a scan that looked at everything. GREEN then promises more than the scan checked (`CLAUDE.md`, *What's at Stake*).

The decision is "visible, not forbidden". `.zeppelin.toml` is committed and peer reviewed, so a repository may narrow its own scan; what is required is a trace in the result. No option moves to the org layer, nothing is refused, and no exit code changes. This fits the project's principles: the repository's configuration stays trusted and configurable (*Configurable*), the result is honest about what it covers (*Accurate*, *Actionable*), and the added output is one short informational line that a repository without narrowing configuration never sees (*Easy to use*).

## What Changes

- **One scan-narrowing report.** A scan records what the repository's own configuration layer did to it, compared with the configuration the repository inherits (the built-in defaults plus the org layer, when one is given):
  - the number of files left out by the repository's own `exclude_paths` patterns, counted apart from the default excludes, the org layer's patterns and `--exclude`;
  - the plugins the repository's `[plugins] enabled` switched off, and the detectors switched off inside a plugin (`enabled_detectors`);
  - the number of findings suppressed by a suppression list the repository extended (next point);
  - every other option whose repository value is on the narrowing side of the inherited value: a threshold raised, a size limit or a confidence value lowered, a hint list extended, a detector flag switched off. Every option of `.zeppelin.toml` and of every plugin's `config_schema()` is classified in `design.md`; an option nobody classified is reported whenever the repository changes it.
- **Findings dropped by a suppression list are reported as suppressed.** gitleaks `suppress_placeholder_values` and `structured_pii` `false_positive_hints` drop a finding when its value is listed. Such a finding is no longer discarded inside the plugin: it is counted as suppressed in every output and listed with `--show-suppressed`, with the option that suppressed it. It never becomes active and never affects the TLP level. This applies to the built-in placeholder list too, so the suppressed count of a repository with `CHANGEME`-style values goes up.
- **Where the report appears.** Terminal: one line directly above the TLP summary line, only when something was narrowed (`Scan narrowed by 2 settings of .zeppelin.toml: 12 files excluded, 1 plugin off (--verbose lists them)`); `--verbose` lists the options. `--format json`, `--format result-json` and `--summary-json-out`: `scan_coverage.narrowed_by_repo_config`, next to `files_not_read`, always present, with zero and empty members when nothing was narrowed. SARIF: `scanCoverage.narrowedByRepoConfig` in the run properties. TUI: the same line above the findings table. It is information, not a warning: nothing goes to stderr for it. The existing warning about plugins that did not run stays as it is.
- **Counts and names only.** The report holds numbers, plugin and detector names, and option names. It never holds an exclude pattern, a hint, a placeholder value, a file path or a match, so the result-json summary stays free of repository content.
- **Plugin versions are bumped** for `gitleaks` and `structured_pii`, whose output changes.

Detection quality. No detector, pattern or confidence value changes. False negatives: none added; the change makes existing, configured reductions visible. False positives: none added; a finding that a suppression list drops is reported in the suppressed bucket only, which does not take part in classification. The one number an existing user sees change without any configuration is the suppressed count, by the findings the built-in gitleaks placeholder list drops.

Not part of this change: how the fleet dashboard shows the report (tracked as its own issue; the fields added here are its input); a way for the org layer to lock options against a repository; a report for the org layer or for command-line flags (`--exclude`, `--disable-plugin`), which are the choices of whoever runs the scan.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-data-models`: the scan result records the narrowing of a scan: which options of the repository layer narrow it, against which baseline, and what is counted.
- `pipeline-classification`: a finding suppressed by a suppression list is a suppressed finding, whatever its confidence.
- `performance`: a subtree excluded only by the repository's own patterns is walked to count its files.
- `shared-plugin-system`: the two metadata flags by which a plugin marks such a finding.
- `plugins-gitleaks`: a placeholder finding is reported as suppressed, not dropped.
- `plugins-structured-pii`: a finding matched by a false-positive hint is reported as suppressed, not dropped.
- `cli-interface`: the scan-narrowing line, the `--verbose` list, the fields in the machine outputs (`scan_coverage` gets a second member), and suppressed findings that name their option.
- `tui`: the scan-narrowing line on the results screen.

## Impact

- Code: `src/zeppelin/config.py` (classification of options, the repository layer's narrowing), `models.py` (result field, wording), `scanner.py` (excluded-file count, suppressed findings, the record), `cli.py` (terminal, JSON, SARIF, `--show-suppressed`, the `baseline` note), `result_json.py`, `tui/screens.py` (the line; stale marking keeps looking at findings below the threshold only), `tui/settings.py` (the record follows a save), `plugins/gitleaks.py`, `plugins/structured_pii.py`.
- Outputs: one added member, `narrowed_by_repo_config`, in the existing `scan_coverage` object of `--format json`, `result-json` and `--summary-json-out`, and `narrowedByRepoConfig` in SARIF's `scanCoverage`; a `suppressed_by` member on a suppressed finding in `--format json`. No existing field changes its meaning; `match_redacted` and `match_length` are untouched; `result-json` `schema_version` stays 1. The suppressed counts (`counts.suppressed`, `summary.suppressed`, the summary line) now include findings dropped by a suppression list. `zeppelin clean` and the stale marking of the allow-list screen are unchanged: for them such a finding still does not exist.
- Cache: no format change. A suppressed finding of `structured_pii` is stored like any other finding, so a warm cache gives the same report; the plugin version bump discards the entries written before.
- Scan time: unchanged for a repository whose configuration adds no exclude pattern. A subtree that only the repository's own patterns exclude is enumerated (not read) to count its files.
- Docs: `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md` where they describe the summary, the outputs, `exclude_paths`, the two suppression lists and `--show-suppressed`.
