# Configuration System

## Purpose

Provides layered configuration for Zeppelin scans, merging built-in defaults with project-level TOML overrides and CLI arguments, so that zero configuration is required to get started while every setting can be customized per project.

## Requirements

### Requirement: built-in-defaults

The system SHALL provide a complete, valid configuration when no project configuration file or CLI overrides are present.

Default values SHALL include: confidence thresholds (high=0.8, medium=0.6, low=0.4), no excluded paths, all plugins enabled, no plugin-specific config, scan_history disabled, default excludes enabled, cache mode "auto", and default context adjustment values.

#### Scenario: no config file produces defaults

- GIVEN a project directory that contains no `.zeppelin.toml` file
- WHEN configuration is loaded from that directory
- THEN the returned configuration uses all built-in default values

#### Scenario: plugin config for unconfigured plugin returns empty

- GIVEN a configuration with no plugin-specific config
- WHEN the config for a named plugin is requested
- THEN an empty dictionary is returned

### Requirement: toml-parsing

The system SHALL load and parse a `.zeppelin.toml` file from the project root directory using TOML syntax.

The system SHALL raise a configuration error with the file path and parse failure details when the TOML file is syntactically invalid.

The system SHALL raise a configuration error with the file path when anything at the `.zeppelin.toml` path of either layer cannot be read as a TOML file (directory, dangling symlink, no permission, not UTF-8).

#### Rule: the repository file is not read through a symbolic link

A `.zeppelin.toml` in the scanned repository that is a symbolic link SHALL NOT be read, whatever it points to (`own-file-no-follow` in `shared-fileutil`). It SHALL be a configuration error, in one line that names the path, says it is a symbolic link and tells the user to replace the link with a regular file; the commands exit 255 as for any configuration error (`scan-exit-codes` in `cli-interface`) rather than run with defaults. The link's target SHALL NOT be opened, so the error never quotes it or names a position in it. Every read of the repository file SHALL follow this rule, including the read before a save (`repo-config-save`) and the re-read for `zeppelin clean`.

The link is repository content: whoever can commit chooses its target, which may lie outside the repository and hold settings nobody reviewed with it. A configuration shared between repositories belongs in the org layer.

The org layer's `.zeppelin.toml` is exempt: the `--org-config` directory is the operator's own path, and a symlink there (to a file that exists) is followed.

#### Scenario: valid TOML is loaded

- GIVEN a project directory containing a syntactically valid `.zeppelin.toml`
- WHEN configuration is loaded
- THEN values from the file override the corresponding defaults

#### Scenario: malformed TOML raises error

- GIVEN a project directory containing a `.zeppelin.toml` with invalid TOML syntax
- WHEN configuration is loaded
- THEN a configuration error is raised with a message containing the file path

#### Scenario: unreadable file raises error

- GIVEN a project directory whose `.zeppelin.toml` is not readable, is a directory, or is not valid UTF-8
- WHEN configuration is loaded
- THEN a configuration error is raised with a message containing the file path, and the layer is not skipped

#### Scenario: symlinked repository file is a configuration error

- GIVEN a repository with a credential in `real/creds.txt` whose `.zeppelin.toml` is a symlink to a file outside the repository holding `exclude_paths = ["real/**"]`
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 255 and stderr holds one line: `Configuration error: Failed to read <path>/.zeppelin.toml: it is a symbolic link, which is not followed; replace the link with a regular file`
- AND no TLP level is reported

#### Scenario: any kind of link is refused the same way

- GIVEN a repository whose `.zeppelin.toml` is a symlink to a file inside the repository, a dangling symlink, a symlink to a directory, or a symlink to another symlink
- WHEN configuration is loaded
- THEN the same configuration error is raised

#### Scenario: the link's target is not quoted

- GIVEN a repository whose `.zeppelin.toml` is a symlink to a file outside the repository that is not TOML
- WHEN configuration is loaded
- THEN the configuration error names no line or column

#### Scenario: a FIFO or socket at the path does not block

- GIVEN a `.zeppelin.toml` path, of the repository or of the org layer, that is a FIFO without a writer or a socket
- WHEN the user runs `zeppelin scan`
- THEN the process exits at once with code 255 and a configuration error naming the path

#### Scenario: symlinked org file is followed

- GIVEN an `--org-config` directory whose `.zeppelin.toml` is a symlink to a file holding `exclude_paths = ["vendor/**"]`
- WHEN configuration is loaded with that org layer
- THEN `vendor/**` is excluded

### Requirement: layered-merge

The system SHALL apply configuration in order: built-in defaults, then `.zeppelin.toml` overrides. Only values explicitly present in the TOML file SHALL override defaults; absent values SHALL retain their defaults.

`exclude_paths` is the one exception to "override": its built-in default is the empty list, and a `.zeppelin.toml` that sets it is appended to that empty list rather than replacing it — observably identical to a replace in the single-layer case this requirement covers, but the underlying rule is additive accumulation, as `org-config-merge` specifies for the multi-layer case. The two requirements SHALL NOT be read as describing different merge rules for the same field.

#### Scenario: partial threshold override preserves other defaults

- GIVEN a `.zeppelin.toml` that sets only `high` and `low` thresholds
- WHEN configuration is loaded
- THEN the `medium` threshold retains its default value

#### Scenario: exclude_paths set in a single config file accumulates with the (empty) built-in default

- GIVEN a `.zeppelin.toml` that sets `exclude_paths`
- WHEN configuration is loaded
- THEN the exclude paths equal exactly the values from the file, because the built-in default it accumulates with is empty — not because the merge rule is replace

### Requirement: threshold-validation

The system SHALL validate that all confidence thresholds are within the range [0.0, 1.0] inclusive.

The system SHALL validate that thresholds are strictly ordered: high > medium > low.

The system SHALL raise a configuration error when thresholds violate bounds or ordering.

#### Scenario: valid custom thresholds pass

- GIVEN thresholds high=0.9, medium=0.7, low=0.5
- WHEN validation is performed
- THEN no error is raised

#### Scenario: inverted high and medium raises error

- GIVEN thresholds high=0.5, medium=0.8, low=0.3
- WHEN validation is performed
- THEN a configuration error is raised mentioning ordering

#### Scenario: equal high and medium raises error

- GIVEN thresholds high=0.8, medium=0.8, low=0.4
- WHEN validation is performed
- THEN a configuration error is raised mentioning ordering

#### Scenario: threshold above 1.0 raises error

- GIVEN a threshold value of 1.5
- WHEN validation is performed
- THEN a configuration error is raised mentioning the valid range

#### Scenario: negative threshold raises error

- GIVEN a threshold value of -0.1
- WHEN validation is performed
- THEN a configuration error is raised mentioning the valid range

#### Scenario: thresholds at boundaries pass

- GIVEN thresholds high=1.0, medium=0.5, low=0.0
- WHEN validation is performed
- THEN no error is raised

#### Scenario: invalid thresholds in TOML are caught on load

- GIVEN a `.zeppelin.toml` with high=0.5, medium=0.8, low=0.3
- WHEN configuration is loaded
- THEN a configuration error is raised (validation runs during load)

### Requirement: plugin-config-dispatch

The system SHALL support a `[plugins]` table in TOML with an `enabled` key that lists which plugins to activate.

The system SHALL treat subtables under `[plugins]` (other than `enabled`) as plugin-specific configuration, keyed by plugin name.

#### Scenario: enabled plugin list is loaded

- GIVEN a `.zeppelin.toml` with `[plugins]` containing `enabled = ["regex_pii", "gitleaks"]`
- WHEN configuration is loaded
- THEN the enabled plugins list equals `["regex_pii", "gitleaks"]`

#### Scenario: plugin-specific subtable is dispatched

- GIVEN a `.zeppelin.toml` with `[plugins.gitleaks]` containing `binary = "/opt/acme/bin/gitleaks"`
- WHEN the configuration for plugin "gitleaks" is requested
- THEN it returns `{"binary": "/opt/acme/bin/gitleaks"}`

#### Scenario: enabled list and plugin config coexist

- GIVEN a `.zeppelin.toml` with both `enabled` and a plugin subtable under `[plugins]`
- WHEN configuration is loaded
- THEN both the enabled list and the plugin-specific config are populated

### Requirement: top-level-false-positive-hints

The system SHALL accept a top-level `false_positive_hints` list that fans out additively into both the `presidio_pii` and `structured_pii` plugin configs.

The system SHALL merge the top-level list additively with any plugin-specific `false_positive_hints` present under `[plugins.presidio_pii]` or `[plugins.structured_pii]` — top-level hints do not replace plugin-specific hints.

The system SHALL apply top-level `false_positive_hints` at both the org configuration layer and the repo configuration layer, with standard additive semantics (org hints accumulate with repo hints).

The system SHALL raise a configuration error with the file path in the message when the `false_positive_hints` value is present but is not a list.

#### Scenario: top-level list populates both plugins

- GIVEN a `.zeppelin.toml` with `false_positive_hints = ["acmecorp"]`
- WHEN configuration is loaded
- THEN `"acmecorp"` appears in the `false_positive_hints` of both `presidio_pii` and `structured_pii` plugin configs

#### Scenario: additive with plugin-specific hints

- GIVEN a `.zeppelin.toml` with `false_positive_hints = ["globalterm"]` and `[plugins.presidio_pii]` containing `false_positive_hints = ["presidioterm"]`
- WHEN configuration is loaded
- THEN both `"globalterm"` and `"presidioterm"` appear in the `presidio_pii` plugin config (neither replaces the other)

#### Scenario: works at org layer

- GIVEN an org-level `.zeppelin.toml` with `false_positive_hints = ["orgterm"]`
- WHEN configuration is loaded for a repo under that org
- THEN `"orgterm"` appears in both `presidio_pii` and `structured_pii` plugin configs

#### Scenario: works at repo layer

- GIVEN a repo-level `.zeppelin.toml` with `false_positive_hints = ["repoterm"]`
- WHEN configuration is loaded
- THEN `"repoterm"` appears in both `presidio_pii` and `structured_pii` plugin configs

#### Scenario: invalid non-list value raises error with file path

- GIVEN a `.zeppelin.toml` with `false_positive_hints = "acme"` (a string, not a list)
- WHEN configuration is loaded
- THEN a configuration error is raised and the message contains the path to the `.zeppelin.toml` file

### Requirement: cache-mode-validation

The system SHALL accept cache mode values "auto", "off", and "read-only".

The system SHALL raise a configuration error for any other cache mode value.

#### Scenario: valid cache modes accepted

- GIVEN a `.zeppelin.toml` setting cache to "auto", "off", or "read-only"
- WHEN configuration is loaded
- THEN the cache setting is accepted without error

#### Scenario: invalid cache mode rejected

- GIVEN a `.zeppelin.toml` setting cache to "never"
- WHEN configuration is loaded
- THEN a configuration error is raised listing the valid options

### Requirement: context-adjustment-config

The system SHALL support a `[context_adjustment]` table in TOML for configuring context-aware confidence adjustment parameters.

The system SHALL apply partial overrides — only the fields present in the TOML override defaults.

The system SHALL support all context adjustment parameters: co-occurrence boosts (same_line, adjacent, nearby), boost cap, structured lowering (factor, enabled), test context (enabled), file-type adjustment (enabled), and per-file-type boost/lowering values for env, csv, json/yaml, ini, and credential files.

#### Scenario: partial context adjustment override

- GIVEN a `.zeppelin.toml` that sets only `boost_same_line` under `[context_adjustment]`
- WHEN configuration is loaded
- THEN `boost_same_line` has the new value and all other context adjustment fields retain defaults

#### Scenario: boolean context adjustment fields

- GIVEN a `.zeppelin.toml` that sets `structured_lowering_enabled = false` under `[context_adjustment]`
- WHEN configuration is loaded
- THEN `structured_lowering_enabled` is false

#### Scenario: all file-type boost fields configurable

- GIVEN a `.zeppelin.toml` that sets any file-type boost field (env, csv, json_yaml, ini, credential_file)
- WHEN configuration is loaded
- THEN the corresponding context adjustment field is updated

### Requirement: project-root-detection

The system SHALL detect the project root for file scan targets by walking up from the file's parent directory.

The system SHALL recognize the following markers: `.zeppelin.toml`, `.zeppelin-allow`, `.zeppelin-cache.json`.

The system SHALL return the first directory containing any marker when scanning a file.

The system SHALL return the file's parent directory when no marker is found.

The system SHALL return the directory itself (unchanged) when the scan target is a directory.

#### Scenario: directory target returns itself

- GIVEN a scan target that is a directory
- WHEN the project root is determined
- THEN the directory itself is returned

#### Scenario: marker in parent directory

- GIVEN a file nested inside a directory that contains `.zeppelin.toml`
- WHEN the project root is determined
- THEN the directory containing `.zeppelin.toml` is returned

#### Scenario: marker in grandparent directory

- GIVEN a file nested two levels below a directory containing `.zeppelin-allow`
- WHEN the project root is determined
- THEN the grandparent directory containing the marker is returned

#### Scenario: no marker found returns file parent

- GIVEN a file in a directory with no Zeppelin markers anywhere in the path
- WHEN the project root is determined
- THEN the file's immediate parent directory is returned

#### Scenario: multiple markers — first match wins

- GIVEN a file in `a/b/c/file.txt` where both `a/` and `a/b/` contain markers
- WHEN the project root is determined
- THEN `a/b/` is returned (closest marker to the file)

### Requirement: scan-options

The system SHALL support boolean scan options: `scan_history` (default false) and `use_default_excludes` (default true).

The system SHALL load these from the TOML file when present.

#### Scenario: scan_history loaded from TOML

- GIVEN a `.zeppelin.toml` with `scan_history = true`
- WHEN configuration is loaded
- THEN `scan_history` is true

#### Scenario: use_default_excludes loaded from TOML

- GIVEN a `.zeppelin.toml` with `use_default_excludes = false`
- WHEN configuration is loaded
- THEN `use_default_excludes` is false

### Requirement: org-config-merge

The system SHALL accept an optional org config directory via the `--org-config <path>` CLI flag. When provided, Zeppelin loads `.zeppelin.toml` from that directory as the org config layer, applied between built-in defaults and the repo-level `.zeppelin.toml`.

The merge hierarchy is: built-in defaults → org `.zeppelin.toml` → repo `.zeppelin.toml` → CLI flags.

Merge rules by config type:

- **Scalars** (`cache`, `scan_history`, `use_default_excludes`): later layer overrides earlier.
- **`plugins_enabled`**: later layer replaces entirely (not merged) — a repo-level `plugins_enabled` fully supersedes an org-level one.
- **`exclude_paths`**: layers accumulate — each layer's patterns are appended to the patterns from every earlier layer, with no deduplication. A repo-level `exclude_paths` cannot remove a pattern an org (or built-in) layer already contributed; both apply together. This is the same non-cancellable shape as the additive plugin-config list fields, though those *do* deduplicate (`pipeline-allow-cleanup`'s `cleanup-stale-requires-trustworthy-scan` documents why the non-cancellable property matters for `zeppelin clean`).
- **Nested sections** (`thresholds`, `context_adjustment`): field-level merge — later layer overrides individual fields, unset fields retain the previous layer's value.
- **Plugin configs** (`plugin_configs`): one-level merge per plugin — later layer's keys override earlier layer's keys at the top level of each plugin dict, except the additive list fields covered by `top-level-false-positive-hints` and equivalent per-plugin option schemas, which accumulate the same way `exclude_paths` does. Nested dicts within a plugin config are replaced entirely.

When `--org-config` is not provided, the system SHALL behave identically to today (defaults → repo → CLI).

When `--org-config` points to a directory that does not contain a `.zeppelin.toml`, the system SHALL skip the org config layer silently (no error).

When `--org-config` points to a directory whose `.zeppelin.toml` is syntactically invalid, the system SHALL raise a configuration error with the file path.

#### Scenario: org config overrides defaults, repo overrides org

- GIVEN an org `.zeppelin.toml` with `[thresholds] high = 0.9`
- AND a repo `.zeppelin.toml` with `[thresholds] low = 0.3`
- WHEN configuration is loaded with `--org-config`
- THEN the final config has `high=0.9, medium=0.6, low=0.3`

#### Scenario: repo replaces org's plugins_enabled

- GIVEN an org `.zeppelin.toml` with `plugins_enabled = ["regex_pii", "gitleaks", "infrastructure"]`
- AND a repo `.zeppelin.toml` with `plugins_enabled = ["regex_pii", "gitleaks"]`
- WHEN configuration is loaded with `--org-config`
- THEN plugins_enabled is `["regex_pii", "gitleaks"]`

#### Scenario: repo's exclude_paths accumulates with org's, it does not replace it

- GIVEN an org `.zeppelin.toml` with `exclude_paths = ["vendor/"]`
- AND a repo `.zeppelin.toml` with `exclude_paths = ["build/"]`
- WHEN configuration is loaded with `--org-config`
- THEN `exclude_paths` includes both `vendor/` and `build/`

#### Scenario: plugin config one-level merge

- GIVEN an org `.zeppelin.toml` with `[plugins.gitleaks] binary = "/opt/acme/bin/gitleaks"` and `min_confidence = 0.2`
- AND a repo `.zeppelin.toml` with `[plugins.gitleaks] binary = "gitleaks"`
- WHEN configuration is loaded with `--org-config`
- THEN gitleaks config is `{binary: "gitleaks", min_confidence: 0.2}`

#### Scenario: no org config directory is a no-op

- GIVEN no `--org-config` flag
- WHEN configuration is loaded
- THEN behavior is identical to the existing two-layer merge

#### Scenario: org config directory without .zeppelin.toml

- GIVEN `--org-config /some/dir` where the directory exists but contains no `.zeppelin.toml`
- WHEN configuration is loaded
- THEN the org layer is skipped and no error is raised

#### Scenario: org config with invalid TOML raises error

- GIVEN `--org-config /some/dir` where `.zeppelin.toml` contains invalid TOML
- WHEN configuration is loaded
- THEN a configuration error is raised with the file path

### Requirement: config-value-types

The system SHALL type-check each recognised key of every `.zeppelin.toml` layer (org and repo) as it is loaded, without coercion, and SHALL raise a configuration error naming the key and the file on a mismatch: a list of strings for `exclude_paths`, `false_positive_hints` and `[plugins] enabled`; a boolean for `scan_history`, `use_default_excludes` and `[context_adjustment]` `*_enabled`; a number for the other `[thresholds]` and `[context_adjustment]` keys; a table for each section.

#### Scenario: string where a list belongs is rejected

- GIVEN a `.zeppelin.toml` with `exclude_paths = "vendor/**"`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `exclude_paths`
- AND no exclude pattern is derived from the characters of the string

#### Scenario: string plugin list is rejected

- GIVEN a `.zeppelin.toml` with `[plugins] enabled = "secrets_regex"`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `enabled`

#### Scenario: string boolean is rejected

- GIVEN a `.zeppelin.toml` with `scan_history = "false"`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `scan_history`

#### Scenario: org layer is validated the same way

- GIVEN an org `.zeppelin.toml` with `[context_adjustment] test_context_enabled = "false"`
- WHEN configuration is loaded with `--org-config`
- THEN a configuration error is raised whose message contains the org file path and `test_context_enabled`

#### Scenario: unknown keys outside plugin and tui tables are ignored

- GIVEN a `.zeppelin.toml` with an unrecognised top-level key, or an unrecognised key under `[thresholds]` or `[context_adjustment]`
- WHEN configuration is loaded
- THEN no error is raised and the key has no effect

#### Scenario: integer accepted where a number is required

- GIVEN a `.zeppelin.toml` with `[context_adjustment] boost_cap = 1`
- WHEN configuration is loaded
- THEN `boost_cap` is `1.0`

### Requirement: config-number-ranges

The system SHALL reject a `nan` or infinite value for every numeric key, and a numeric `[context_adjustment]` key (boost, lowering factor, `boost_cap`) outside [0.0, 1.0], with a configuration error naming the key and the file.

#### Scenario: negative boost cap is rejected

- GIVEN a `.zeppelin.toml` with `[context_adjustment] boost_cap = -5`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `boost_cap`

#### Scenario: non-finite number is rejected

- GIVEN a `.zeppelin.toml` with `[thresholds] high = inf` or `[context_adjustment] boost_same_line = nan`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and the key

### Requirement: plugin-option-validation

The system SHALL validate each `[plugins.<name>]` table of every layer against the `config_schema()` of the registered plugin `<name>`, and SHALL raise a configuration error naming the key and the file for a value that is not of the declared type (`int` excludes floats and booleans, `float` accepts integers), a number outside `min` / `max`, or a value outside `choices`. A plugin that is not registered or declares no schema SHALL NOT be validated.

#### Scenario: string boolean plugin option is rejected

- GIVEN a `.zeppelin.toml` with `[plugins.infrastructure] flag_common_defaults = "false"`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `flag_common_defaults`

#### Scenario: out-of-range plugin option is rejected

- GIVEN an org `.zeppelin.toml` with `[plugins.presidio_pii] min_score = 1.5`
- WHEN configuration is loaded with `--org-config`
- THEN a configuration error is raised whose message contains the org file path and `min_score`

#### Scenario: unknown detector name is rejected

- GIVEN a `.zeppelin.toml` with `[plugins.regex_pii] enabled_detectors = ["bsn", "ssnn"]`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `ssnn`

#### Scenario: legacy gitleaks confidence key is accepted

- GIVEN a `.zeppelin.toml` with `[plugins.gitleaks] confidence = 0.5`
- WHEN configuration is loaded
- THEN no error is raised, and `confidence = "high"` raises a configuration error as `min_confidence = "high"` would

#### Scenario: options of an unregistered plugin are kept as written

- GIVEN a `.zeppelin.toml` with `[plugins.acme_plugin] key = "value"` and no plugin named `acme_plugin` registered
- WHEN configuration is loaded
- THEN no error is raised and the config for `acme_plugin` is `{"key": "value"}`

### Requirement: plugin-option-unknown-keys

A `[plugins.<name>]` key that the schema of the registered plugin `<name>` does not declare SHALL be a configuration error naming the key and the file in the repository layer. In the org layer the system SHALL instead log a warning naming the key and the file and ignore the key: one org file is shared by repositories pinned to different Zeppelin versions, and an option added for a newer version must not fail every older pipeline.

#### Scenario: unknown plugin option is rejected in the repository layer

- GIVEN a repository `.zeppelin.toml` with `[plugins.gitleaks] confidance = 0.5`
- WHEN configuration is loaded
- THEN a configuration error is raised whose message contains the file path and `confidance`

#### Scenario: unknown plugin option is ignored in the org layer

- GIVEN an org `.zeppelin.toml` with `[plugins.infrastructure] flag_future_option = true` and `flag_common_defaults = true`
- WHEN configuration is loaded with `--org-config`
- THEN a warning naming the org file and `flag_future_option` is logged
- AND the infrastructure config is `{"flag_common_defaults": true}`

#### Scenario: invalid known option in the org layer is still rejected

- GIVEN an org `.zeppelin.toml` with `[plugins.infrastructure] flag_common_defaults = "false"`
- WHEN configuration is loaded with `--org-config`
- THEN a configuration error is raised whose message contains the org file path and `flag_common_defaults`

### Requirement: tui-section-parsing

The system SHALL accept an optional `[tui]` section in `.zeppelin.toml` containing user-interface preferences for the interactive `zeppelin interactive` TUI.

The system SHALL accept the following keys under `[tui]`:

| Key | Type | Default | Description |
|---|---|---|---|
| `hide_allowed_after_action` | bool | `true` | When `true`, the scan-results screen hides allow-listed findings from the table. When `false`, they remain visible with their `[accepted]` marker. |

The system SHALL raise a configuration error with the file path and the offending key when `[tui]` contains a key that is not recognised, or when a recognised key has a value of the wrong type.

The system SHALL preserve the existing layered-merge behaviour for the `[tui]` section: field-level merge across built-in defaults, org `.zeppelin.toml`, repo `.zeppelin.toml`, with later layers overriding individual fields.

The settings exposed under `[tui]` SHALL have no effect on scanning, classification, allow-list resolution semantics, or any non-interactive output format. They are read only by the TUI.

#### Scenario: default value is true when section absent

- **GIVEN** a project directory with a `.zeppelin.toml` that does not contain a `[tui]` section
- **WHEN** configuration is loaded
- **THEN** `tui.hide_allowed_after_action` resolves to `true`

#### Scenario: explicit false overrides default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_allowed_after_action` resolves to `false`

#### Scenario: wrong type raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = "yes"`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the key name

#### Scenario: unknown key raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] no_such_option = true`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the unknown key name

#### Scenario: repo config overrides org config field-level

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_allowed_after_action = false`
- **AND** a repo `.zeppelin.toml` with no `[tui]` section
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_allowed_after_action` resolves to `false` (org value retained because repo did not set it)

#### Scenario: tui section does not affect non-interactive output

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_allowed_after_action = true`
- **WHEN** the user runs `zeppelin scan --non-interactive --show-allowed`
- **THEN** the non-interactive output continues to display allow-listed findings as today (the `[tui]` section is ignored outside the TUI)

### Requirement: tui-section-hide-low-trust-key

The `[tui]` section of `.zeppelin.toml` SHALL accept an additional key `hide_low_trust` of type `bool` with default `false`.

When `hide_low_trust` is `true`, the scan-results screen of the interactive TUI SHALL hide findings whose `trust_level` is `TrustLevel.LOW` from the rendered table on initial load. When `false`, LOW-trust findings SHALL render as today.

The system SHALL raise a configuration error with the file path and the offending key when `hide_low_trust` has a value of the wrong type.

The system SHALL preserve the existing layered-merge behaviour established for the `[tui]` section: field-level merge across built-in defaults, org `.zeppelin.toml`, repo `.zeppelin.toml`, with later layers overriding individual fields.

The `hide_low_trust` setting SHALL have no effect on scanning, classification, allow-list resolution semantics, the TLP score in `result.tlp_level`, or any non-interactive output format. It is read only by the TUI.

The `hide_low_trust` setting SHALL be independent of the `hide_allowed_after_action` setting. Both keys may be set together; both default to their own documented defaults when absent. The strict-key validator established for the `[tui]` section SHALL accept both keys without raising an unknown-key error.

The `hide_low_trust` setting SHALL be independent of the CLI `--show-suppressed` flag. `--show-suppressed` controls inclusion of `SUPPRESSED` findings (confidence below `thresholds.low`, or suppressed by a plugin's suppression list: `show-suppressed-flag` in `cli-interface`) in non-interactive output; the TUI setting controls visibility of `LOW`-trust findings (confidence above `thresholds.low` but below `thresholds.medium`) in the interactive scan-results screen. The two settings target different finding sets and never interact.

The `hide_low_trust` setting SHALL be independent of the CLI `--hide-low-trust` flag. Both target the same finding set — findings whose `trust_level` is `TrustLevel.LOW` — but they take effect on different surfaces. `[tui] hide_low_trust` affects only the interactive TUI's scan-results screen. `--hide-low-trust` affects only the non-interactive terminal (rich) and plain output of the `scan` command. Neither knob reads the other; a user who wants the LOW-trust filter active on both surfaces SHALL set both. This separation preserves the contract that the `[tui]` section is read only by the TUI and does not bleed into non-interactive output.

#### Scenario: default value is false when key absent

- **GIVEN** a project directory with a `.zeppelin.toml` whose `[tui]` section omits `hide_low_trust`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: default value is false when section absent

- **GIVEN** a project directory with a `.zeppelin.toml` that does not contain a `[tui]` section
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: explicit true overrides default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `true`

#### Scenario: explicit false matches default

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `false`

#### Scenario: wrong type raises configuration error

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = "yes"`
- **WHEN** configuration is loaded
- **THEN** a configuration error is raised whose message contains the file path and the key name `hide_low_trust`

#### Scenario: repo config overrides org config field-level

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_low_trust = true`
- **AND** a repo `.zeppelin.toml` with `[tui] hide_low_trust = false`
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_low_trust` resolves to `false` (repo overrides org)

#### Scenario: org config propagates when repo unset

- **GIVEN** an org `.zeppelin.toml` with `[tui] hide_low_trust = true`
- **AND** a repo `.zeppelin.toml` with no `hide_low_trust` key (the rest of `[tui]` may be present or absent)
- **WHEN** configuration is loaded with `--org-config <path>`
- **THEN** `tui.hide_low_trust` resolves to `true` (org value retained because repo did not set it)

#### Scenario: hide_low_trust and hide_allowed_after_action coexist

- **GIVEN** a `.zeppelin.toml` containing `[tui]` with both `hide_low_trust = true` and `hide_allowed_after_action = false`
- **WHEN** configuration is loaded
- **THEN** `tui.hide_low_trust` resolves to `true`
- **AND** `tui.hide_allowed_after_action` resolves to `false`
- **AND** no configuration error is raised

#### Scenario: tui section does not affect non-interactive output

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** the user runs `zeppelin scan --non-interactive`
- **THEN** the non-interactive output continues to display LOW-trust findings as today (the `[tui]` section is ignored outside the TUI)

#### Scenario: tui setting does not interact with CLI show-suppressed flag

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **WHEN** the user runs `zeppelin scan --show-suppressed`
- **THEN** the CLI output includes `SUPPRESSED` findings (those below `thresholds.low` and those suppressed by a suppression list) as today
- **AND** the `[tui]` setting has no bearing on which findings the CLI includes

#### Scenario: tui setting does not interact with CLI hide-low-trust flag

- **GIVEN** a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- **AND** a scan that produces at least one LOW-trust finding
- **WHEN** the user runs `zeppelin scan` (without `--hide-low-trust`)
- **THEN** the CLI output continues to display the LOW-trust finding (the `[tui]` setting does not propagate to CLI output)

#### Scenario: CLI hide-low-trust flag does not modify TUI config

- **GIVEN** a `.zeppelin.toml` whose `[tui]` section has `hide_low_trust = false` (or omits the key)
- **WHEN** the user runs `zeppelin scan --hide-low-trust`
- **THEN** the `.zeppelin.toml` file is not modified
- **AND** a subsequent `zeppelin interactive` session reads `tui.hide_low_trust` as `false`

### Requirement: multi-path-root-resolution

The system SHALL provide a scan-root resolution helper that, given two or more
scan target paths, returns the single directory that frames the whole scan —
the directory used for configuration loading, allow-list resolution, the cache
file location, and as the base for every reported finding path.

The helper SHALL resolve each target to an absolute path and derive an **anchor**
for it: the target itself when it is a directory, otherwise the target's parent
directory.

For each anchor, the helper SHALL determine the nearest Zeppelin project root by
walking up from the anchor — inclusive of the anchor itself — looking for
markers, yielding that directory or nothing when no marker exists in any
ancestor.

**The helper SHALL distinguish two kinds of marker.** `.zeppelin.toml` and
`.zeppelin-allow` are **declarative**: a user authors and commits them, and they
carry project identity (configuration, accepted findings).
`.zeppelin-cache.json` is a **derived artifact**: Zeppelin writes it itself, and
it records only where some earlier scan happened to be framed. A derived
artifact SHALL NOT change how a later scan is framed, and SHALL NOT manufacture
a project boundary. Otherwise the tool's own output feeds back into its input:
`zeppelin scan src/` plants `src/.zeppelin-cache.json`, and the next
`zeppelin scan src/a.py README.md` is refused as two projects inside one
repository — with the identical command succeeding again once the cache file is
deleted.

The helper SHALL therefore resolve in three ordered steps:

1. Walk every anchor up for the **declarative markers only**. The refusal rules
   below apply to this set alone.
2. When **no** anchor yields a declarative root, walk every anchor up for
   `.zeppelin-cache.json` alone. That directory SHALL be the scan root only when
   **every** anchor yields the **same** one. Cache roots that disagree — two
   distinct ones, or some anchors with one and some without — SHALL be ignored
   entirely and SHALL NOT raise.
3. Otherwise, the common ancestor of the anchors.

The git conflict check specified below applies to steps 2 and 3 alike — to
every root not resolved from a declaration.

Step 2 is not an exception to the rule that a derived artifact must not re-frame
a scan — it is what upholds it in the other direction. In a repository whose
only marker is a cache file at the root, dropping the cache file from resolution
outright would root `scan src/a.py src/b.py` at `src/` and plant a *second*
cache file there, which is the same frame instability. A cache root shared by
every anchor is by construction an ancestor-or-self of every anchor, so
honouring it can only widen the frame, never narrow it.

Single-target root detection (`project-root-detection`) SHALL keep the full
marker set, cache file included: the one-target frame is governed by that
requirement and narrowing it would relocate the cache file of every user who
scans a subdirectory.

**The helper SHALL NOT delegate to the single-target root detection of
`project-root-detection` per path, nor apply it to the common ancestor.** That
function returns a directory target unchanged without walking up, so only file
targets ever reach the marker search. Delegating to it would therefore produce
two defects:

- applied to the common ancestor, `logs/a.log` and `logs/b.log` would resolve to
  `logs/` — while a single-target scan of `logs/a.log` resolves to the project
  root, so adding a second path to a working invocation would silently re-frame
  its findings, its cache file, and which allow entries apply;
- applied per path, a directory target and a file target under the same project
  (`src/` and `notes.md`) would yield `src/` and the project root respectively,
  making a single-project invocation look like a cross-project conflict.

Anchoring first and walking up inclusive of the anchor removes the
file/directory asymmetry, giving the helper this property, which SHALL hold:

> For every target in the list, the resolved root is the same directory that
> single-target root detection returns for that target when it is a file, or for
> any file inside it when it is a directory.

Single-target root detection itself is unchanged, including its directory
short-circuit: a one-target invocation does not use this helper.

The helper SHALL then resolve the root as follows:

- When every anchor yields the same declarative project root directory, that
  directory is the scan root. It is an ancestor-or-self of every anchor by
  construction, so it contains every target.
- When no anchor yields a declarative project root but every anchor yields the
  same cache-file directory, that directory is the scan root (step 2 above).
- When neither holds, the scan root is the common ancestor directory of all
  anchors. Git SHALL NOT be used to select the root, matching
  `project-root-detection`, which roots a marker-less file scan at the file's
  parent rather than at the git working-tree root.

The helper SHALL raise a distinguishable error — which callers surface as a
usage error, never as a widened root — when the targets do not share one frame:

- two or more distinct declarative project roots; or
- a mix of anchors that yield a declarative project root and anchors that yield
  none, since the latter sit outside that project's tree; or
- no declarative project root anywhere, but git is available and reports more
  than one
  distinct result across the anchors — **counting "no working tree" as a
  result**. Two distinct working-tree roots split the frame, and so does one
  working-tree root mixed with an anchor outside it: that anchor is no more
  inside the repository than a second repository would be. Git being
  unavailable, or reporting no working tree for *every* anchor, is a single
  distinct result and therefore remains fail-soft.

  **This check SHALL guard every undeclared outcome — the shared cache root of
  step 2 as well as the common ancestor of step 3.** Only a declarative root
  skips it. Applying it to the common ancestor alone would make the refusal
  depend on whether an earlier scan happened to leave a cache file above the
  anchors: two git repositories under a parent directory holding one would be
  fused into a single frame, which is precisely what the refusal exists to
  prevent, and which the same layout is already refused for when no cache file
  sits there.

Widening the root to an ancestor of two projects is specifically prohibited: one
invocation yields one TLP verdict and one exit code, which say nothing useful
about a two-repository union; allow-list resolution walks the scan root, so each
project's accepted matches would start suppressing the other project's findings;
and the cache file would be written into a directory the user never named.

A single target SHALL continue to be resolved by `project-root-detection`
unchanged — this helper governs only invocations with two or more targets.

#### Scenario: files under one project root resolve to that root

- GIVEN a repository root containing `.zeppelin.toml`
- AND targets `src/a.py` and `tests/b.py` inside it
- WHEN the scan root is resolved
- THEN the repository root is returned

#### Scenario: directories under one project root resolve to that root

- GIVEN a repository root containing `.zeppelin-allow`
- AND targets `src/` and `tests/`
- WHEN the scan root is resolved
- THEN the repository root is returned, not `src/` or their common ancestor
  when that differs

#### Scenario: mixed directory and file targets under one project agree

- GIVEN a repository root containing `.zeppelin.toml`
- AND targets `src/` (a directory with no marker of its own) and `notes.md` at
  the repository root
- WHEN the scan root is resolved
- THEN the repository root is returned
- AND no cross-project error is raised, because both anchors walk up to the same
  marker directory

#### Scenario: files in a marker-less subdirectory resolve to the project root

- GIVEN a repository root containing `.zeppelin.toml` and a `logs/`
  subdirectory with no marker
- AND targets `logs/a.log` and `logs/b.log`
- WHEN the scan root is resolved
- THEN the repository root is returned, not `logs/`
- AND the result is the same directory a single-target scan of `logs/a.log`
  would resolve to

#### Scenario: anchor that already holds a marker resolves to itself

- GIVEN a directory containing `.zeppelin.toml`
- AND two file targets directly inside it
- WHEN the scan root is resolved
- THEN that directory is returned

#### Scenario: no markers anywhere falls back to the common ancestor

- GIVEN targets `/tmp/work/a.log` and `/tmp/work/sub/b.log` with no Zeppelin
  markers in any ancestor
- WHEN the scan root is resolved
- THEN `/tmp/work` is returned

#### Scenario: git is not used to widen a marker-less root

- GIVEN a git repository with no Zeppelin markers
- AND targets `sub/a.log` and `sub/b.log`
- WHEN the scan root is resolved
- THEN `sub` is returned, not the git working-tree root

#### Scenario: two project roots raise

- GIVEN targets inside two directories that each contain their own
  `.zeppelin.toml`
- WHEN the scan root is resolved
- THEN the helper raises with both project roots identified

#### Scenario: one target inside a project and one outside raises

- GIVEN one target inside a directory containing `.zeppelin.toml`
- AND one target with no Zeppelin marker in any ancestor
- WHEN the scan root is resolved
- THEN the helper raises rather than returning an ancestor of both

#### Scenario: two marker-less git working trees raise

- GIVEN targets inside two separate git working trees, neither containing a
  Zeppelin marker
- WHEN the scan root is resolved
- THEN the helper raises with both working-tree roots identified

#### Scenario: a marker-less git working tree mixed with a path outside it raises

- GIVEN one target inside a git working tree that contains no Zeppelin marker
- AND one target outside that working tree, with no Zeppelin marker and no
  working tree of its own
- WHEN the scan root is resolved
- THEN the helper raises with the working-tree root and the outside path
  identified
- AND it does not return the common ancestor of the two, which would place one
  TLP verdict, the cache file, and the reported finding paths in a frame that
  is neither the repository nor a working tree at all — leaving the
  `result-json` repository provenance empty

#### Scenario: distinct anchors inside one marker-less git working tree resolve

- GIVEN two targets in different subdirectories of the same git working tree,
  which contains no Zeppelin marker
- WHEN the scan root is resolved
- THEN their common ancestor is returned and no error is raised

#### Scenario: a cache file below the project root does not split the project

- GIVEN a repository root containing `.zeppelin.toml`
- AND a `src/.zeppelin-cache.json` left behind by an earlier `zeppelin scan src/`
- AND targets `src/a.py` and `README.md` at the repository root
- WHEN the scan root is resolved
- THEN the repository root is returned
- AND no cross-project error is raised, because the cache file is a derived
  artifact and only `.zeppelin.toml` declares the project

#### Scenario: a declarative root wins over a nearer cache file

- GIVEN a repository root containing `.zeppelin.toml`
- AND a `src/.zeppelin-cache.json`
- AND targets `src/a.py` and `src/b.py`
- WHEN the scan root is resolved
- THEN the repository root is returned, not `src/`, so a previous scan cannot
  narrow the frame, the cache-file location, or which allow entries apply

#### Scenario: a cache file under one anchor alone causes no refusal

- GIVEN a directory tree with no `.zeppelin.toml` and no `.zeppelin-allow`
- AND a `src/.zeppelin-cache.json` left behind by an earlier scan of `src/a.py`
- AND targets `src/a.py` and `README.md` at the top of that tree
- WHEN the scan root is resolved
- THEN the common ancestor is returned and no error is raised, because cache
  roots that only some anchors share are ignored rather than refused

#### Scenario: a cache root shared by every anchor frames a marker-less scan

- GIVEN a directory tree whose only Zeppelin marker is a `.zeppelin-cache.json`
  at its root
- AND targets `src/a.py` and `src/b.py`
- WHEN the scan root is resolved
- THEN that root directory is returned, not `src/` — ignoring the shared cache
  root would narrow the frame and plant a second cache file inside `src/`

#### Scenario: two git working trees under a shared cache root still refuse

- GIVEN a parent directory whose only Zeppelin marker is a
  `.zeppelin-cache.json` left by an earlier scan of that parent
- AND two targets, each inside a different git working tree below that parent
- WHEN the scan root is resolved
- THEN the helper raises with both working-tree roots identified, rather than
  returning the parent — the cache root is an undeclared outcome and the git
  conflict check guards it exactly as it guards the common ancestor

#### Scenario: anchors inside one working tree under a shared cache root resolve

- GIVEN a git working tree whose only Zeppelin marker is a
  `.zeppelin-cache.json` at its root
- AND two targets in the same subdirectory of that working tree
- WHEN the scan root is resolved
- THEN the working-tree root is returned and no error is raised — one distinct
  git result is not a conflict, so the shared cache root still frames the scan

#### Scenario: nested declarative projects still refuse

- GIVEN a repository root containing `.zeppelin.toml` and a `sub/` directory
  that contains its own `.zeppelin.toml`
- AND one target directly under the repository root and one under `sub/`
- WHEN the scan root is resolved
- THEN the helper raises with both project roots identified

### Requirement: trusted-layer-only-options

The scanned repository's `.zeppelin.toml` is untrusted: whoever can commit writes it. Plugin options that choose a program Zeppelin runs or its arguments SHALL be settable only by trusted layers: the org layer and the environment variable `ZEPPELIN_<PLUGIN>_<OPTION>`. They are `[plugins.gitleaks] binary` and `extra_args`. A repository file setting one SHALL raise a configuration error naming the key and the file.

#### Scenario: repository sets binary

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] binary`
- WHEN configuration is loaded
- THEN a configuration error names `binary`, the file path and `ZEPPELIN_GITLEAKS_BINARY`, and nothing is scanned

#### Scenario: repository sets extra_args

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] extra_args`
- WHEN configuration is loaded
- THEN a configuration error names `extra_args` and the file path

#### Scenario: org layer sets both

- GIVEN the org layer's `.zeppelin.toml` sets `binary` and `extra_args` and the repository's does not
- WHEN configuration is loaded
- THEN both apply

#### Scenario: other repository plugin options

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] min_confidence`
- WHEN configuration is loaded
- THEN it applies

### Requirement: repo-config-save

`zeppelin.config.save_repo_config` SHALL write the repository-layer values of an edited configuration to `<project root>/.zeppelin.toml` without importing the TUI framework. It SHALL serialise the whole document before touching the file and replace the file atomically. If reading, loading the org layer, serialising or writing fails, it SHALL raise and leave the file and its directory unchanged (a hard-linked file: see its scenario). The scenarios define which values it writes.

#### Rule: never through a symbolic link

`save_repo_config` SHALL NOT read or write the repository `.zeppelin.toml` through a symbolic link. When the path is a symlink it SHALL raise an error that names the path and tells the user to replace the link with a regular file, and SHALL leave the link, its target and the directory unchanged. The write itself SHALL be the writer of `own-file-no-follow` in `shared-fileutil`, so a link that appears between the save's read and its write is not written through either.

#### Scenario: save without Textual

- **GIVEN** a configuration loaded with `load_config`
- **WHEN** `save_repo_config` is called in a process that never imports `textual`
- **THEN** the file is written and `textual` is still not imported

#### Scenario: a save that fails part-way

- **GIVEN** an existing repository `.zeppelin.toml` with hand-written content
- **WHEN** a save fails while writing the temporary file, at `fsync`, at copying the mode, or at the final replace
- **THEN** the error is raised, the file holds its old bytes, and no temporary file is left in the directory

#### Scenario: a file that became a symbolic link

- **GIVEN** a configuration loaded from a regular repository `.zeppelin.toml` that has since been replaced by a symlink to a file outside the repository, or by a dangling symlink
- **WHEN** it is saved
- **THEN** a configuration error naming the path is raised, the link is kept, its target is unchanged or still missing, and no temporary file is left

#### Scenario: a hard-linked file whose in-place write fails

- **GIVEN** a repository `.zeppelin.toml` with a second hard link
- **WHEN** the in-place write fails part-way (for example the file-size limit is reached)
- **THEN** the error is raised and the old bytes SHALL be written back (best effort), so both names hold the old bytes

#### Scenario: a term appended to the effective list

- **GIVEN** a configuration loaded with `load_config` whose effective `technical_terms` list gained a term no layer provides
- **WHEN** it is saved
- **THEN** that term SHALL be written as a repository entry, and the repository file lists it

#### Scenario: a None option value

- **GIVEN** a plugin option whose value in the configuration is `None`
- **WHEN** it is saved
- **THEN** the value SHALL NOT be written: the key is left out of the repository file and the inherited value applies

### Requirement: repo-technical-terms-tracked

`load_config` SHALL record the repository file's own `presidio_pii.technical_terms` entries in `ZeppelinConfig.repo_list_entries`, separately from the merged list in `plugin_configs`, which stays the effective list (shipped, org and repository entries). A term both the org layer and the repository file list SHALL be recorded as a repository entry.

#### Scenario: repository term also listed by the org layer

- **GIVEN** the org layer sets `technical_terms = ["orgterm"]` and the repository file sets `technical_terms = ["orgterm", "repoterm"]`
- **WHEN** the configuration is loaded with both layers
- **THEN** `repo_list_entries` holds `["orgterm", "repoterm"]` for the field
- **AND** the effective list holds the shipped terms, `orgterm` and `repoterm`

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
