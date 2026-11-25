## ADDED Requirements

### Requirement: scan-narrowing-report

When a scan was narrowed by the repository's configuration (`scan-result-narrowing` in `shared-data-models`), the scan command SHALL report it: one line in terminal output, the list of options with `--verbose`, and a `narrowed_by_repo_config` member of `scan_coverage` in every machine output. It is information, not a warning: nothing is written to stderr for it and the exit code does not change. When nothing was narrowed, terminal output SHALL be the same as without this requirement.

#### Rule: terminal line

In plain and rich terminal output the line is printed directly above the files-not-read line (`files-not-read-report`) when there is one, else directly above the TLP summary line, which stays the last line of the report. It gives the number of narrowing options and, after a colon, the parts below that are not zero, in this order:

- `N files excluded` (`1 file excluded`);
- `N plugins off` (`1 plugin off`);
- `N detectors off` (`1 detector off`), the detectors of all plugins together;
- `N findings suppressed` (`1 finding suppressed`).

`Scan narrowed by 4 settings of .zeppelin.toml: 12 files excluded, 1 plugin off, 2 detectors off, 3 findings suppressed (--verbose lists them)`

One option reads `1 setting`. When every part is zero the colon and the parts are left out: `Scan narrowed by 2 settings of .zeppelin.toml (--verbose lists them)`.

#### Rule: list with --verbose

With `--verbose` the hint in brackets is left out and one line per option follows the line, in the order of the record: `exclude_paths`, `plugins.enabled`, the other top-level options, `[thresholds]`, `[context_adjustment]`, then the plugin options by plugin name. A line is two spaces, the option's TOML path, a colon and what it did:

- `exclude_paths`: the number of files (`  exclude_paths: 12 files excluded`), or `patterns added` when no file counts;
- `plugins.enabled`: the plugins, by name (`  plugins.enabled: gitleaks, presidio_pii off`);
- an `enabled_detectors` option: the detectors, in the order of the record (`  plugins.regex_pii.enabled_detectors: bsn, iban off`);
- any other option: its change in words — `raised`, `lowered`, `entries added`, `entries removed`, `switched on`, `switched off` or `changed` (`  thresholds.medium: raised`).

Every line is printed in its terminal-safe spelling (`terminal-safe-output`).

#### Rule: machine outputs

`--format json`, `--format result-json` and `--summary-json-out` SHALL have the same object `scan_coverage.narrowed_by_repo_config`, next to `files_not_read`:

- `narrowed`: `true` when `options` is not empty;
- `files_excluded`: integer;
- `plugins_disabled`: array of plugin names, ordered by name;
- `detectors_disabled`: object from plugin name to an array of detector names, both in the order of the record (plugins by name, detectors as the plugin's schema lists them);
- `findings_suppressed`: integer;
- `options`: array of objects with `option` (the TOML path) and `change` (the change code), in the order of the record.

`--format sarif` SHALL have `scanCoverage.narrowedByRepoConfig` in the run's `properties`, with `narrowed`, `filesExcluded`, `pluginsDisabled`, `detectorsDisabled`, `findingsSuppressed` and `options`.

The object is present in every machine output of every scan; when nothing was narrowed it is `{"narrowed": false, "files_excluded": 0, "plugins_disabled": [], "detectors_disabled": {}, "findings_suppressed": 0, "options": []}`. `schema_version` stays 1. No existing field of any output changes.

#### Rule: names and counts only

The report holds numbers, plugin names, detector names, option paths and change codes. It SHALL NOT hold a value the repository's configuration supplies — an exclude pattern, a hint, a placeholder value, a number — nor a file path or a match. The result-json payload therefore still carries nothing of the repository's content.

#### Rule: the repository layer only

The report covers the repository's own configuration. What the org layer or a command-line option narrowed (`--exclude`, `--disable-plugin`) is not in it. The skipped-plugins warning (`skipped-plugins-warning`) is unchanged and still names every plugin that did not run, whatever switched it off.

#### Scenario: line in plain output

- GIVEN a repository with `app.py`, `vendor/a.py` and `vendor/b.py`, whose `.zeppelin.toml` sets `exclude_paths = ["vendor/**"]`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 1 setting of .zeppelin.toml: 2 files excluded (--verbose lists them)` directly above the TLP summary line
- AND stderr has no line about it

#### Scenario: line in rich output

- GIVEN the same repository
- WHEN the user runs `zeppelin scan`
- THEN the output has the same sentence above the TLP summary line

#### Scenario: nothing printed without repository configuration

- GIVEN a repository without a `.zeppelin.toml`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `Scan narrowed`

#### Scenario: nothing printed when the configuration narrows nothing

- GIVEN a repository whose `.zeppelin.toml` sets `cache = "off"`, lowers `[thresholds] low` and sets `exclude_paths = ["build/**"]` with no `build` directory
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `Scan narrowed`

#### Scenario: only settings without a count

- GIVEN a repository whose `.zeppelin.toml` raises `[thresholds] medium` and lowers `[plugins.regex_pii] max_file_size`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 2 settings of .zeppelin.toml (--verbose lists them)`

#### Scenario: every part

- GIVEN a repository whose `.zeppelin.toml` excludes two files, sets `[plugins] enabled = ["regex_pii", "structured_pii"]`, leaves two detectors out of `[plugins.regex_pii] enabled_detectors` and adds a `[plugins.structured_pii] false_positive_hints` entry that matches one value
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 4 settings of .zeppelin.toml: 2 files excluded, 5 plugins off, 2 detectors off, 1 finding suppressed (--verbose lists them)`

#### Scenario: list with --verbose

- GIVEN a repository whose `.zeppelin.toml` excludes two files with `vendor/**`, sets `[plugins.regex_pii] enabled_detectors = ["email", "iban", "bsn", "ssn", "cpr", "phone", "steuer_id"]` and raises `[thresholds] medium`
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN stdout has `Scan narrowed by 3 settings of .zeppelin.toml: 2 files excluded, 2 detectors off` followed by the lines `  exclude_paths: 2 files excluded`, `  thresholds.medium: raised` and `  plugins.regex_pii.enabled_detectors: personnummer, foedselsnummer off`, above the TLP summary line

#### Scenario: above the files-not-read line

- GIVEN a repository with a PNG image whose `.zeppelin.toml` excludes one other file
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the last three lines of stdout are the scan-narrowing line, the files-not-read line and the TLP summary line, in that order

#### Scenario: exit code is unchanged

- GIVEN a repository whose only file with a secret is excluded by its own `exclude_paths`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has `Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded (--verbose lists them)` and `TLP: GREEN`, and the exit code is 0

#### Scenario: plugin switched off keeps its warning

- GIVEN a repository whose `.zeppelin.toml` sets `[plugins] enabled = ["regex_pii"]`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stderr has the skipped-plugins warning naming the six other default-enabled plugins
- AND stdout has `Scan narrowed by 1 setting of .zeppelin.toml: 6 plugins off (--verbose lists them)`

#### Scenario: JSON output

- GIVEN a repository whose `.zeppelin.toml` excludes two files with `vendor/**`, sets `[plugins] enabled = ["regex_pii", "infrastructure"]` and `[plugins.regex_pii] enabled_detectors = ["email"]`, and raises `[thresholds] medium`
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.narrowed_by_repo_config` has `narrowed` `true`, `files_excluded` 2, `plugins_disabled` with the five other default-enabled plugins, `detectors_disabled.regex_pii` with the eight other detectors, `findings_suppressed` 0 and `options` with `exclude_paths` (`added`), `plugins.enabled` (`removed`), `thresholds.medium` (`raised`) and `plugins.regex_pii.enabled_detectors` (`removed`)
- AND `scan_coverage.files_not_read` and every finding keep every field they had

#### Scenario: JSON output when nothing was narrowed

- GIVEN a repository without a `.zeppelin.toml`
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.narrowed_by_repo_config` is `{"narrowed": false, "files_excluded": 0, "plugins_disabled": [], "detectors_disabled": {}, "findings_suppressed": 0, "options": []}`

#### Scenario: result-json has names and counts, no values

- GIVEN a repository whose `.zeppelin.toml` sets `exclude_paths = ["vendor/**"]` (two files), top-level `false_positive_hints = ["exampleco"]` and `[thresholds] medium = 0.75`
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`, or any format with `--summary-json-out`
- THEN the payload's `scan_coverage.narrowed_by_repo_config` has `files_excluded` 2 and the options `exclude_paths`, `thresholds.medium` and the `false_positive_hints` option of each PII plugin that ran
- AND the texts `vendor`, `exampleco` and `0.75` appear nowhere in the payload
- AND `schema_version` is 1

#### Scenario: SARIF output

- GIVEN a repository whose `.zeppelin.toml` excludes two files
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the run's `properties.scanCoverage.narrowedByRepoConfig` has `narrowed` `true`, `filesExcluded` 2 and one option, `exclude_paths` with `added`
- AND `properties.scanCoverage.filesNotRead` and `properties.tlpLevel` are unchanged

#### Scenario: machine formats print nothing else

- GIVEN a repository whose `.zeppelin.toml` excludes two files
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout is one valid JSON document and stderr has no line about the narrowing

#### Scenario: org layer and command line are not reported

- GIVEN a repository without a `.zeppelin.toml`, an org layer that excludes `dist/**` and raises a threshold, and a file under `dist`
- WHEN the user runs `zeppelin scan --non-interactive --org-config <dir> --exclude 'docs/**' --disable-plugin gitleaks`
- THEN the output has no line containing `Scan narrowed`
- AND with `--format json`, `scan_coverage.narrowed_by_repo_config.narrowed` is `false`

## MODIFIED Requirements

### Requirement: files-not-read-report

When the scan result lists files that were not read (`scan-result-files-not-read` in `shared-data-models`), the scan command SHALL report them: one line in terminal output, the list of files with `--verbose`, and a `scan_coverage` object in every machine output. It is information, not a warning: nothing is written to stderr for it and the exit code does not change. When every file was read, terminal output SHALL be the same as without this requirement.

#### Rule: terminal line

In plain and rich terminal output the line is printed directly above the TLP summary line, which stays the last line of the report. It gives the number of files and the number per reason, in the order binary, over the size limit, unreadable, leaving out a reason with no file:

`3 files not read: 2 binary, 1 over the size limit (--verbose lists them)`

One file reads `1 file not read: 1 binary (--verbose lists them)`.

#### Rule: list with --verbose

With `--verbose` the hint in brackets is left out and one line per file follows the line, ordered by path: two spaces, the reason, a colon and the path (`  binary: assets/logo.png`). A path is printed in its terminal-safe spelling (`terminal-safe-output`).

#### Rule: machine outputs

`--format json` SHALL have a top-level `scan_coverage` object with the member `files_not_read` (and the member of `scan-narrowing-report`):

- `total`: the number of files;
- `by_reason`: an object with the integer members `binary`, `too_large` and `unreadable`, all three always present;
- `files`: an array, ordered by path, of objects with `path` (spelled like a finding's `file_path`), `reason` and `plugins` (the names of the plugins that did not read the file).

`--format result-json` and `--summary-json-out` SHALL have the same `scan_coverage.files_not_read` object with `total` and `by_reason` only: this payload holds no file path. `schema_version` stays 1.

`--format sarif` SHALL have `scanCoverage.filesNotRead` in the run's `properties`, with `total`, `byReason` and `files`, where a file is an object with `uri` (spelled like a result's artifact URI), `reason` and `plugins`.

The `files_not_read` object is present in every machine output of every scan, with zero counts and an empty array when every file was read. No existing field of any output changes.

#### Scenario: line in plain output

- GIVEN a repository with one text file, two PNG images and one file over a plugin's size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `3 files not read: 2 binary, 1 over the size limit (--verbose lists them)` directly above the TLP summary line
- AND stderr has no line about it

#### Scenario: line in rich output

- GIVEN the same repository
- WHEN the user runs `zeppelin scan`
- THEN the output has the same sentence above the TLP summary line

#### Scenario: nothing printed when every file was read

- GIVEN a repository of text files within every size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `not read`

#### Scenario: list with --verbose

- GIVEN a repository with `assets/logo.png` and a text file
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN stdout has `1 file not read: 1 binary` followed by the line `  binary: assets/logo.png`, above the TLP summary line

#### Scenario: control characters in a listed path

- GIVEN a binary file whose name holds an escape character and a line break
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN the file is listed on one line with the characters shown as `\x1b` and `\n`

#### Scenario: exit code is unchanged

- GIVEN a repository whose only file is a PNG image
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has `1 file not read: 1 binary (--verbose lists them)` and `TLP: GREEN`, and the exit code is 0

#### Scenario: JSON output

- GIVEN a repository with `assets/logo.png` and a text file with one finding
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read.total` is 1, `by_reason` is `{"binary": 1, "too_large": 0, "unreadable": 0}` and `files` holds one object with `path` `assets/logo.png`, `reason` `binary` and a non-empty `plugins` array
- AND the finding keeps every field it had, `match_redacted` and `match_length` included

#### Scenario: JSON output when every file was read

- GIVEN a repository of text files
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read` is `{"total": 0, "by_reason": {"binary": 0, "too_large": 0, "unreadable": 0}, "files": []}`

#### Scenario: result-json has counts and no paths

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`, or any format with `--summary-json-out`
- THEN the payload's `scan_coverage.files_not_read` has `total` 1 and `by_reason.binary` 1, no `files` member, and the text `logo.png` appears nowhere in the payload
- AND `schema_version` is 1

#### Scenario: SARIF output

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the run's `properties.scanCoverage.filesNotRead` has `total` 1 and one file with `uri` `assets/logo.png` and `reason` `binary`
- AND `properties.tlpLevel` is unchanged

#### Scenario: machine formats print nothing else

- GIVEN a repository with a binary file
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout is one valid JSON document and stderr has no line about files that were not read
