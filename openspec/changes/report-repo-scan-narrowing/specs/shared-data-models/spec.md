## ADDED Requirements

### Requirement: scan-result-narrowing

`ScanResult` SHALL carry `narrowing`, a `ScanNarrowing` that defaults to empty: what the repository's own `.zeppelin.toml` did to this scan, compared with the configuration the repository inherits. It is diagnostic only: it MUST NOT affect the TLP level, the findings, `counts` or the exit code. It tells a consumer what the repository's configuration kept out of the result, next to `files_not_read` and `plugins_skipped`.

#### Rule: ScanNarrowing

`ScanNarrowing` is a frozen dataclass with:

- `files_excluded`: the number of files the repository's own exclude patterns left out;
- `plugins_disabled`: the names of the plugins the repository's configuration switched off;
- `detectors_disabled`: per plugin name, the names of the detectors it switched off;
- `findings_suppressed`: the number of findings suppressed by a suppression list it extended;
- `options`: the narrowing options in effect for this scan, each a frozen `NarrowedOption` with `option` (the TOML path) and `change` (a change code of the table below).

Every narrowing has an entry in `options`: a scan was narrowed exactly when `options` is not empty, and a `ScanNarrowing` is true in a boolean context exactly then.

#### Rule: the baseline is the inherited configuration

`load_config` records on the loaded configuration every option whose value in the repository layer can reduce what a scan reports. A configuration loaded without a repository file, and one built in code, records nothing.

The inherited configuration is what `load_config` would return without the repository file: the built-in defaults, plus the org layer when one is given. With no org layer it is the built-in defaults.

- A value the org layer sets and the repository does not is the org's choice and is not recorded.
- A repository value equal to the inherited value is not recorded.
- A repository value on the other side of the inherited value (a threshold lowered, a limit raised, a list entry removed from a suppression list) is not recorded.

The record is made from the configuration files only. Command-line options are applied afterwards and do not change it.

#### Rule: what the configuration records

- the repository's own exclude patterns: the entries of `exclude_paths` that no inherited layer contributes;
- the plugins switched off: the registered plugins of the inherited plugin set (the org layer's `[plugins] enabled`, else the default-enabled plugins) that the repository's `[plugins] enabled` leaves out;
- the detectors switched off, per plugin: the detectors of the inherited `enabled_detectors` (all of the plugin's detectors when it is unset) that the repository's list leaves out;
- the narrowing options: each such option by its TOML path (`thresholds.medium`, `plugins.enabled`, `plugins.regex_pii.max_file_size`) with one change code from the table below. `exclude_paths` is not among them here; whether it narrowed a scan depends on the files of that scan (see *files excluded*).

| Change code | Recorded when the repository value, compared with the inherited value, |
|---|---|
| `raised` | is a higher number |
| `lowered` | is a lower number, or sets a limit where none is inherited |
| `added` | is a list with an entry the inherited list does not have |
| `removed` | is a list without an entry the inherited list has |
| `enabled` | switches on what the inherited value has off |
| `disabled` | switches off what the inherited value has on |
| `changed` | differs in any way |

#### Rule: the direction of each option

| Option | Recorded as |
|---|---|
| `[plugins] enabled`; `enabled_detectors` of `infrastructure`, `regex_pii`, `secrets_regex`; `presidio_pii` `enabled_entities`, `languages`; `infrastructure` `internal_domains` | `removed` |
| `[thresholds]` `high`, `medium`, `low`; `presidio_pii` `min_score`, `hint_penalty_single`, `hint_penalty_multiple` | `raised` |
| `max_file_size` of every plugin that has it; `gitleaks` `min_confidence`; `presidio_pii` `ner_confidence_factor`, `single_name_penalty`; `structured_pii` `name_confidence`, `name_ambiguous_confidence`, `address_confidence`, `address_ambiguous_confidence`, `dob_confidence`, `sibling_boost_per_key`, `sibling_boost_cap`; `test_plugin` `count`; every number of `[context_adjustment]` | `lowered` |
| `gitleaks` `suppress_placeholder_values`; `structured_pii` `false_positive_hints`; `presidio_pii` `technical_terms`, `false_positive_hints` | `added` |
| `[context_adjustment] structured_lowering_enabled`; `use_default_excludes`; `cache`, when the inherited value is `off` and the repository's is not (a cache can leave findings out) | `enabled` |
| `scan_history`; `infrastructure` `flag_common_defaults`, `flag_well_known_dns` | `disabled` |
| `[context_adjustment] file_type_adjustment_enabled` (it switches boosts and a lowering together) | `changed` |
| the legacy `gitleaks` key `confidence`, under the key as written (`plugins.gitleaks.confidence`) | `lowered` |
| a plugin option with no direction assigned | `changed` |
| `[tui]`; `[context_adjustment] test_context_enabled`; `gitleaks` `timeout`; `presidio_pii` `technical_terms_exclude`, `false_positive_hints_exclude`; `structured_pii` `pii_dataset_threshold` | never recorded: they cannot reduce what a scan reports |

The top-level `false_positive_hints` shorthand is recorded under the two plugin options it fills. An option only the trusted layers may set (`trusted-layer-only-options` in `shared-config`) is never recorded. Every option of every built-in plugin SHALL have a direction assigned.

#### Rule: the record follows an in-session save

When the settings screen saves an edited configuration, the record of the configuration the session goes on scanning with SHALL be made again by the same rules, so the next scan in the session reports the saved values.

#### Rule: files excluded

A file counts when it is a regular file (not a symbolic link) that an own exclude pattern of the repository matches and no other exclude pattern in effect matches: not a default exclude, not a pattern of the org layer, not a pattern given with `--exclude`. It is the number of files the scan would have scanned without the repository's patterns. Counted files are never opened.

`options` holds `exclude_paths` with `added` when at least one file counts, or when the repository has own patterns and the scan covered git history: history paths are filtered by the same patterns and are not counted.

#### Rule: every scan mode

- full scan: the files under the scan root;
- `changed_files` scan: the changed files the own patterns dropped;
- explicit-target scan: the files under the named directories, each once; a file named as a target is scanned as named and does not count;
- single-file scan: none.

#### Rule: plugins, detectors and options of this scan

The record of a scan is made from the record of its configuration. A plugin is in `plugins_disabled` when the repository's configuration switched it off and it did not run, so a plugin switched back on with `--enable-plugin` is not listed. `options` holds `plugins.enabled` exactly when `plugins_disabled` is not empty. The options and the switched-off detectors of a plugin that did not run are left out, and so is `cache` when the scan ran without the cache: they changed nothing in this scan. Every other recorded option is in `options`.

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

#### Scenario: a pattern that matches no file

- GIVEN a repository file with `exclude_paths = ["build/**"]` and no `build` directory
- WHEN it is scanned without git history
- THEN `narrowing` is empty

#### Scenario: own patterns and a history scan

- GIVEN the same repository scanned with `scan_history = true`
- WHEN the scan covers git history
- THEN `files_excluded` is 0 and `options` holds `exclude_paths` with `added`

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

#### Scenario: no repository file, with an org layer

- GIVEN a project without a `.zeppelin.toml`, loaded with an org layer that disables a plugin and raises a threshold
- WHEN the configuration is loaded
- THEN nothing is recorded

#### Scenario: threshold raised

- GIVEN a repository file with `[thresholds] medium = 0.7`
- WHEN the configuration is loaded
- THEN the narrowing options are `thresholds.medium` with `raised`

#### Scenario: threshold lowered is not recorded

- GIVEN a repository file with `[thresholds] low = 0.2`
- WHEN the configuration is loaded
- THEN nothing is recorded

#### Scenario: size limit lowered

- GIVEN a repository file with `[plugins.regex_pii] max_file_size = 1000` and `[plugins.secrets_regex] max_file_size = 32000000`
- WHEN the configuration is loaded
- THEN the narrowing options are `plugins.regex_pii.max_file_size` with `lowered`, and nothing for `secrets_regex`

#### Scenario: plugin switched off by the repository

- GIVEN a repository file with `[plugins] enabled = ["regex_pii", "infrastructure"]`
- WHEN the configuration is loaded
- THEN the plugins switched off are the other default-enabled plugins
- AND the narrowing options hold `plugins.enabled` with `removed`

#### Scenario: plugin switched off by the org layer only

- GIVEN an org layer with `[plugins] enabled = ["regex_pii"]` and a repository file that sets only `scan_history = true`
- WHEN the configuration is loaded
- THEN nothing is recorded

#### Scenario: detectors switched off

- GIVEN a repository file with `[plugins.regex_pii] enabled_detectors = ["email", "iban"]`
- WHEN the configuration is loaded
- THEN the detectors switched off for `regex_pii` are its seven other detectors
- AND the narrowing options hold `plugins.regex_pii.enabled_detectors` with `removed`

#### Scenario: detectors compared with the org layer's list

- GIVEN an org layer with `[plugins.regex_pii] enabled_detectors = ["email", "iban", "bsn"]` and a repository file with `enabled_detectors = ["email", "iban"]`
- WHEN the configuration is loaded
- THEN the detectors switched off for `regex_pii` are `bsn` only

#### Scenario: the baseline is the org layer's value

- GIVEN an org layer with `[thresholds] medium = 0.7`
- WHEN the repository file sets `medium = 0.65`
- THEN nothing is recorded
- AND when it sets `medium = 0.75`, `thresholds.medium` is recorded with `raised`

#### Scenario: restoring a built-in default over a wider org value

- GIVEN an org layer with `[thresholds] medium = 0.5` and a repository file with `medium = 0.6`
- WHEN the configuration is loaded
- THEN `thresholds.medium` is recorded with `raised`

#### Scenario: own exclude patterns

- GIVEN an org layer with `exclude_paths = ["dist/**"]` and a repository file with `exclude_paths = ["dist/**", "vendor/**"]`
- WHEN the configuration is loaded
- THEN the repository's own exclude patterns are `vendor/**` only

#### Scenario: hint shorthand

- GIVEN a repository file with top-level `false_positive_hints = ["exampleco"]`
- WHEN the configuration is loaded
- THEN the narrowing options are `plugins.presidio_pii.false_positive_hints` and `plugins.structured_pii.false_positive_hints`, both with `added`

#### Scenario: placeholder list extended and emptied

- GIVEN a repository file with `[plugins.gitleaks] suppress_placeholder_values = ["CHANGEME", "EXAMPLECO_SENTINEL"]`
- WHEN the configuration is loaded
- THEN `plugins.gitleaks.suppress_placeholder_values` is recorded with `added`
- AND with `suppress_placeholder_values = []` nothing is recorded

#### Scenario: switches

- GIVEN an org layer with `scan_history = true` and `[plugins.infrastructure] flag_common_defaults = true`
- WHEN the repository file sets both to `false`
- THEN `scan_history` and `plugins.infrastructure.flag_common_defaults` are recorded with `disabled`

#### Scenario: cache turned on against the org layer

- GIVEN an org layer with `cache = "off"`
- WHEN the repository file sets `cache = "read-only"`
- THEN `cache` is recorded with `enabled`
- AND without the org layer, where the inherited value is `auto`, nothing is recorded

#### Scenario: an option that works both ways

- GIVEN a repository file with `[context_adjustment] file_type_adjustment_enabled = false`
- WHEN the configuration is loaded
- THEN `context_adjustment.file_type_adjustment_enabled` is recorded with `changed`

#### Scenario: an option with no direction assigned

- GIVEN a registered plugin with an option that has no direction assigned, and a repository file that sets it to a value other than its default
- WHEN the configuration is loaded
- THEN the option is recorded with `changed`

#### Scenario: options that cannot narrow

- GIVEN a repository file with `cache = "off"`, `[tui] hide_low_trust = true`, `[plugins.gitleaks] timeout = 10` and `[plugins.presidio_pii] technical_terms_exclude = ["key"]`
- WHEN the configuration is loaded
- THEN nothing is recorded

#### Scenario: every built-in option has a direction

- GIVEN the options every built-in plugin declares in its `config_schema()`
- WHEN each is looked up
- THEN each has a direction assigned or is listed as never recorded

#### Scenario: command-line options do not change the record

- GIVEN a repository file with `exclude_paths = ["vendor/**"]`, scanned with `--exclude 'docs/**' --disable-plugin gitleaks`
- WHEN the scan's configuration is built
- THEN the repository's own exclude patterns are `vendor/**` only and no plugin is recorded as switched off

#### Scenario: record after a save in the settings screen

- GIVEN an interactive session on a repository without narrowing configuration
- WHEN the user raises the medium threshold in the settings screen and saves
- THEN the configuration the session scans with records `thresholds.medium` with `raised`

#### Scenario: the legacy gitleaks key

- GIVEN a repository file with `[plugins.gitleaks] confidence = 0.05`
- WHEN the configuration is loaded
- THEN `plugins.gitleaks.confidence` is recorded with `lowered`
