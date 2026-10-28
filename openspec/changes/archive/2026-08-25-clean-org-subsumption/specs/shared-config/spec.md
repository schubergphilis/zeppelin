## MODIFIED Requirements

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

- GIVEN an org `.zeppelin.toml` with `[plugins.gitleaks] extra_rules = "org.toml"` and `severity = "high"`
- AND a repo `.zeppelin.toml` with `[plugins.gitleaks] extra_rules = "repo.toml"`
- WHEN configuration is loaded with `--org-config`
- THEN gitleaks config is `{extra_rules: "repo.toml", severity: "high"}`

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
