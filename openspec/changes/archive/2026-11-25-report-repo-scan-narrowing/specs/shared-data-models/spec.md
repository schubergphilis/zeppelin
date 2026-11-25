## ADDED Requirements

### Requirement: scan-result-narrowing

`ScanResult` SHALL carry `narrowing`, a `ScanNarrowing` that defaults to empty: what the repository's own configuration layer did to this scan (`repo-scan-narrowing` in `shared-config`). It is diagnostic only: it MUST NOT affect the TLP level, the findings, `counts` or the exit code. It tells a consumer what the repository's configuration kept out of the result, next to `files_not_read` and `plugins_skipped`.

#### Rule: ScanNarrowing

`ScanNarrowing` is a frozen dataclass with:

- `files_excluded`: the number of files the repository's own exclude patterns left out;
- `plugins_disabled`: the names of the plugins the repository's configuration switched off, ordered by name;
- `detectors_disabled`: per plugin name, the names of the detectors it switched off, in the order of the configuration's record;
- `findings_suppressed`: the number of findings suppressed by a suppression list it extended;
- `options`: the narrowing options in effect for this scan, each a frozen `NarrowedOption` with `option` (the TOML path) and `change` (a change code of `repo-scan-narrowing`), with `exclude_paths` first and the others in the order of the configuration's record.

Every narrowing has an entry in `options`: a scan was narrowed exactly when `options` is not empty, and a `ScanNarrowing` is true in a boolean context exactly then.

#### Rule: files excluded

A file counts when it is a regular file (not a symbolic link) that an own exclude pattern of the repository matches and no other exclude pattern in effect matches: not a default exclude, not a pattern of the org layer, not a pattern given with `--exclude`. It is the number of files the scan would have scanned without the repository's patterns. A pattern the repository lists that another source gives too, in the same spelling, stays in effect from that source, so the files it covers do not count. A file that is a Zeppelin allow file or cache (`zeppelin-named-files` in `pipeline-scanning`) is left out of a scan for what it is and does not count either; only a file with one of those two names is read to tell. No other file is opened for the count.

`options` holds `exclude_paths` with `added` when at least one file counts, or when the repository has an own pattern that no other source gives and a plugin scanned git history in this scan: history paths are filtered by the same patterns and are not counted.

#### Rule: every scan mode

- full scan: the files under the scan root;
- `changed_files` scan: the changed files the own patterns dropped;
- explicit-target scan: the files under the named directories, each once; a file named as a target is scanned as named and does not count;
- single-file scan: none.

#### Rule: plugins, detectors and options of this scan

A plugin is in `plugins_disabled` when the repository's configuration switched it off and it did not run, so a plugin switched back on with `--enable-plugin` is not listed. `options` holds `plugins.enabled` exactly when `plugins_disabled` is not empty. The options and the switched-off detectors of a plugin that did not run are left out, and so is `cache` when the scan ran without the cache: they changed nothing in this scan. Every other recorded option is in `options`.

#### Rule: findings suppressed

`findings_suppressed` is the number of suppressed findings that a suppression list suppressed (`confidence-determines-trust` in `pipeline-classification`) and whose option is in `options`. It counts every finding that option suppressed, also one that an inherited entry of the list matched: the result cannot tell the entries apart.

#### Rule: same record from the cache

A scan served from the cache SHALL give the same record as a scan without the cache.

#### Scenario: default is empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `narrowing` is inspected
- THEN every count is zero, every collection is empty, and it is false in a boolean context

#### Scenario: ScanNarrowing is immutable

- GIVEN a `ScanNarrowing` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: nothing recorded without repository configuration

- GIVEN a repository without a `.zeppelin.toml`, with a `.git` directory and a `node_modules` directory
- WHEN it is scanned
- THEN `narrowing` is empty

#### Scenario: files excluded by the repository's patterns

- GIVEN a repository with `app.py`, `vendor/a.py`, `vendor/b/c.py`, `vendor/node_modules/x.js` and `.git/config`, whose file sets `exclude_paths = ["vendor/**"]`
- WHEN it is scanned
- THEN `files_excluded` is 2 and `options` holds `exclude_paths` with `added`

#### Scenario: a symbolic link does not count

- GIVEN the same repository with a symbolic link `vendor/link.py`
- WHEN it is scanned
- THEN `files_excluded` is still 2

#### Scenario: files excluded by another layer do not count

- GIVEN a repository with `dist/a.js` and `docs/b.md`, an org layer with `exclude_paths = ["dist/**"]` and a repository file without `exclude_paths`
- WHEN it is scanned with `--exclude 'docs/**'`
- THEN `narrowing` is empty

#### Scenario: an own pattern that another source also gives

- GIVEN a repository with `node_modules/a.js` and `vendor/b.py`, whose file sets `exclude_paths = ["**/node_modules/**", "vendor/**"]`
- WHEN it is scanned with `--exclude 'vendor/**'`
- THEN `narrowing` is empty, and `node_modules` is not walked

#### Scenario: a real allow file under an own pattern

- GIVEN a repository whose file sets `exclude_paths = ["vendor/**"]`, with `vendor/a.py`, a real allow file `vendor/.zeppelin-allow`, and a file `vendor/sub/.zeppelin-allow` that is not an allow file
- WHEN it is scanned
- THEN `files_excluded` is 2: the real allow file does not count

#### Scenario: a pattern that matches no file

- GIVEN a repository file with `exclude_paths = ["build/**"]` and no `build` directory
- WHEN it is scanned without git history
- THEN `narrowing` is empty

#### Scenario: own patterns and a history scan

- GIVEN the same repository scanned with `scan_history = true`
- WHEN gitleaks runs and scans git history
- THEN `files_excluded` is 0 and `options` holds `exclude_paths` with `added`
- AND when no plugin that scans history runs, `narrowing` is empty

#### Scenario: changed-files scan

- GIVEN a repository file with `exclude_paths = ["vendor/**"]` and a changed-file set of `app.py`, `vendor/a.py` and the deleted `vendor/gone.py`
- WHEN a `changed_files` scan runs
- THEN `files_excluded` is 1

#### Scenario: explicit targets

- GIVEN a repository file with `exclude_paths = ["vendor/**"]` and the files `vendor/a.py` and `vendor/b/c.py`
- WHEN the targets are the directories `vendor` and `vendor/b` and the file `vendor/a.py`
- THEN `vendor/a.py` is scanned and `files_excluded` is 1

#### Scenario: single-file scan

- GIVEN a repository file with `exclude_paths = ["vendor/**"]`
- WHEN the scan root is the file `vendor/a.py`
- THEN the file is scanned and `files_excluded` is 0

#### Scenario: plugin switched off and detectors switched off

- GIVEN a repository file with `[plugins] enabled = ["regex_pii", "infrastructure"]` and `[plugins.regex_pii] enabled_detectors = ["email"]`
- WHEN it is scanned
- THEN `plugins_disabled` names the other default-enabled plugins, `detectors_disabled` names the eight other detectors of `regex_pii`, and `options` holds `plugins.enabled` and `plugins.regex_pii.enabled_detectors`

#### Scenario: plugin switched back on for one invocation

- GIVEN a repository file with `[plugins] enabled = ["regex_pii"]`
- WHEN it is scanned with `--enable-plugin secrets_regex`
- THEN `plugins_disabled` names the five other default-enabled plugins and not `secrets_regex`

#### Scenario: options of a plugin that did not run

- GIVEN a repository file that leaves `regex_pii` out of `[plugins] enabled` and sets `[plugins.regex_pii] max_file_size = 1`
- WHEN it is scanned
- THEN `options` holds `plugins.enabled` and not `plugins.regex_pii.max_file_size`

#### Scenario: cache option in a scan without the cache

- GIVEN an org layer with `cache = "off"` and a repository file with `cache = "auto"`
- WHEN it is scanned with `--no-cache`
- THEN `options` does not hold `cache`
- AND scanned without a cache flag, `options` holds `cache` with `enabled`

#### Scenario: every plugin switched off

- GIVEN a repository file with `[plugins] enabled = []`
- WHEN it is scanned
- THEN the TLP level is GREEN and `plugins_disabled` names every default-enabled plugin

#### Scenario: findings suppressed by an extended list

- GIVEN a repository file that adds a word to `[plugins.structured_pii] false_positive_hints`, and a CSV file with two values in a name column that hold the word
- WHEN it is scanned
- THEN `findings_suppressed` is 2 and `options` holds `plugins.structured_pii.false_positive_hints` with `added`

#### Scenario: findings suppressed by an inherited list only

- GIVEN a repository without a `.zeppelin.toml` and a file with a value of the built-in gitleaks placeholder list that gitleaks reports
- WHEN it is scanned
- THEN the finding is in the suppressed list and `narrowing` is empty

#### Scenario: warm cache gives the same record

- GIVEN a repository whose file excludes a directory, lowers a size limit and adds a `structured_pii` hint that matches a value, scanned once so that the cache is written
- WHEN it is scanned again and every cached plugin is served from the cache
- THEN `narrowing` is equal to that of the first scan

#### Scenario: the record does not change the classification

- GIVEN a repository file that raises `thresholds.medium`, and the same values given as a configuration built in code
- WHEN both are scanned
- THEN the TLP level, the findings and the counts are identical, and only the first has a non-empty `narrowing`
