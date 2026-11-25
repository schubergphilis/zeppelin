## ADDED Requirements

### Requirement: repo-scan-narrowing

`load_config` SHALL record on the loaded configuration how the repository's own `.zeppelin.toml` narrows a scan: every option whose value in the repository layer can reduce what a scan reports, compared with the configuration the repository inherits. A configuration loaded without a repository file, and one built in code, SHALL record nothing.

#### Rule: the baseline is the inherited configuration

The inherited configuration is what `load_config` would return without the repository file: the built-in defaults, plus the org layer when one is given. With no org layer it is the built-in defaults.

- A value the org layer sets and the repository does not is the org's choice and is not recorded.
- A repository value equal to the inherited value is not recorded.
- A repository value on the other side of the inherited value (a threshold lowered, a limit raised, a list entry removed from a suppression list) is not recorded.

The record is made from the configuration files only. Command-line options are applied afterwards and do not change it.

#### Rule: what is recorded

- the repository's own exclude patterns: the entries of `exclude_paths` that no inherited layer contributes;
- the plugins switched off, ordered by name: the registered plugins of the inherited plugin set (the org layer's `[plugins] enabled`, else the default-enabled plugins) that the repository's `[plugins] enabled` leaves out;
- the detectors switched off, per plugin, in the order in which the plugin's `config_schema()` lists its detectors: the detectors of the inherited `enabled_detectors` (all of the plugin's detectors when it is unset) that the repository's list leaves out;
- the narrowing options: each such option by its TOML path (`thresholds.medium`, `plugins.enabled`, `plugins.regex_pii.max_file_size`) with one change code from the table below, in this order: `plugins.enabled`, the other top-level options, `[thresholds]`, `[context_adjustment]`, then the plugin options by plugin name. `exclude_paths` is not among them here; whether it narrowed a scan depends on the files of that scan (`scan-result-narrowing` in `shared-data-models`).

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
| any option with no direction assigned: a plugin option, a `[context_adjustment]` key, a top-level key | `changed` |
| `[tui]`; `[context_adjustment] test_context_enabled`; `gitleaks` `timeout`; `presidio_pii` `technical_terms_exclude`, `false_positive_hints_exclude`; `structured_pii` `pii_dataset_threshold` | never recorded: they cannot reduce what a scan reports |

The top-level `false_positive_hints` shorthand is recorded under the two plugin options it fills. An option only the trusted layers may set (`trusted-layer-only-options`) is never recorded. Every option a `.zeppelin.toml` can hold that takes part in scanning — every top-level key, every `[thresholds]` and `[context_adjustment]` key, and every option of every built-in plugin — SHALL have a direction assigned or be listed as never recorded, so that the fallback is only ever reached by an option added later or by a plugin that is not built in.

#### Rule: the record follows an in-session save

When the settings screen saves an edited configuration, the record of the configuration the session goes on scanning with SHALL be made again by the same rules, so the next scan in the session reports the saved values.

#### Scenario: no repository file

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
- THEN the detectors switched off for `regex_pii` are its seven other detectors, in the order `bsn`, `steuer_id`, `personnummer`, `foedselsnummer`, `cpr`, `ssn`, `phone`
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

#### Scenario: every option has a direction

- GIVEN the options every built-in plugin declares in its `config_schema()`, the fields of the thresholds and of the context adjustment, and the top-level scalar options
- WHEN each is looked up
- THEN each has a direction assigned or is listed as never recorded

#### Scenario: a context-adjustment key with no direction assigned

- GIVEN a `[context_adjustment]` key for which no direction is assigned, set by the repository file to a value other than the inherited one
- WHEN the configuration is loaded
- THEN the key is recorded with `changed`

#### Scenario: the legacy gitleaks key

- GIVEN a repository file with `[plugins.gitleaks] confidence = 0.05`
- WHEN the configuration is loaded
- THEN `plugins.gitleaks.confidence` is recorded with `lowered`

#### Scenario: command-line options do not change the record

- GIVEN a repository file with `exclude_paths = ["vendor/**"]`, scanned with `--exclude 'docs/**' --disable-plugin gitleaks`
- WHEN the scan's configuration is built
- THEN the repository's own exclude patterns are `vendor/**` only and no plugin is recorded as switched off

#### Scenario: record after a save in the settings screen

- GIVEN an interactive session on a repository without narrowing configuration
- WHEN the user raises the medium threshold in the settings screen and saves
- THEN the configuration the session scans with records `thresholds.medium` with `raised`
