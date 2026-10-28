## ADDED Requirements

### Requirement: org-config-merge

The system SHALL accept an optional org config directory via the `--org-config <path>` CLI flag. When provided, Zeppelin loads `.zeppelin.toml` from that directory as the org config layer, applied between built-in defaults and the repo-level `.zeppelin.toml`.

The merge hierarchy is: built-in defaults → org `.zeppelin.toml` → repo `.zeppelin.toml` → CLI flags.

Merge rules by config type:

- **Scalars** (`cache`, `scan_history`, `use_default_excludes`): later layer overrides earlier.
- **Lists** (`exclude_paths`, `plugins_enabled`): later layer replaces entirely (not merged).
- **Nested sections** (`thresholds`, `context_adjustment`): field-level merge — later layer overrides individual fields, unset fields retain the previous layer's value.
- **Plugin configs** (`plugin_configs`): one-level merge per plugin — later layer's keys override earlier layer's keys at the top level of each plugin dict. Nested dicts within a plugin config are replaced entirely.

When `--org-config` is not provided, the system SHALL behave identically to today (defaults → repo → CLI).

When `--org-config` points to a directory that does not contain a `.zeppelin.toml`, the system SHALL skip the org config layer silently (no error).

When `--org-config` points to a directory whose `.zeppelin.toml` is syntactically invalid, the system SHALL raise a configuration error with the file path.

#### Scenario: org config overrides defaults, repo overrides org

- GIVEN an org `.zeppelin.toml` with `[thresholds] high = 0.9`
- AND a repo `.zeppelin.toml` with `[thresholds] low = 0.3`
- WHEN configuration is loaded with `--org-config`
- THEN the final config has `high=0.9, medium=0.6, low=0.3`

#### Scenario: repo replaces org list

- GIVEN an org `.zeppelin.toml` with `plugins_enabled = ["regex_pii", "gitleaks", "infrastructure"]`
- AND a repo `.zeppelin.toml` with `plugins_enabled = ["regex_pii", "gitleaks"]`
- WHEN configuration is loaded with `--org-config`
- THEN plugins_enabled is `["regex_pii", "gitleaks"]`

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
