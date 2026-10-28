## ADDED Requirements

### Requirement: org-config-flag-scan

The scan command SHALL accept an `--org-config <path>` option that specifies a directory containing org-level configuration (`.zeppelin.toml` and `.zeppelin-allow`).

#### Scenario: scan with org config

- GIVEN a directory `/tmp/org-config` containing `.zeppelin.toml` and `.zeppelin-allow`
- WHEN the user runs `zeppelin scan --org-config /tmp/org-config`
- THEN the org config is merged with local config per the merge rules in `shared/config`

#### Scenario: scan without org config

- GIVEN no `--org-config` flag
- WHEN the user runs `zeppelin scan`
- THEN behavior is unchanged from current

### Requirement: org-config-flag-baseline

The baseline command SHALL accept an `--org-config <path>` option so that baseline generation respects org-level allow entries.

#### Scenario: baseline with org config

- GIVEN org-level allow entries that already cover some findings
- WHEN the user runs `zeppelin baseline --reason "test" --org-config /tmp/org-config`
- THEN findings already allowed by org entries are skipped

### Requirement: org-config-flag-tui

The `interactive` and `ui` commands SHALL accept an `--org-config <path>` option that specifies a directory containing org-level configuration. When supplied, the TUI SHALL load the same three-layer config as the scan command and SHALL display org-level allow entries as read-only in the allow-list management screen.

#### Scenario: TUI with org config shows org-level allow entries

- GIVEN `/tmp/org-config/.zeppelin-allow` contains an entry that matches a finding
- WHEN the user runs `zeppelin interactive . --org-config /tmp/org-config`
- THEN the finding appears under the "Org-level allow entries (read-only)" section of the allow-list management screen
- AND the finding cannot be removed from the TUI (it is owned by the org config repo)

#### Scenario: TUI without org config is unchanged

- GIVEN no `--org-config` flag
- WHEN the user runs `zeppelin interactive .`
- THEN behavior is identical to the pre-change TUI (repo-level allow list only)

## MODIFIED Requirements

### Requirement: output-formats

The scan command SHALL support a `--format` option accepting `terminal`, `json`, `sarif`, and `result-json`.

The default output format SHALL be `terminal`.

When `--non-interactive` is specified with terminal format, the system SHALL use plain text output without rich formatting.

The `result-json` format SHALL emit a repository-level summary payload intended for downstream aggregation (the central dashboard). It SHALL NOT include finding-level detail — no per-finding records, no matched text, no file paths, no line numbers.

#### Scenario: JSON output is valid JSON with required fields

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout contains valid JSON with keys `tlp_level`, `counts`, and `findings`

#### Scenario: JSON omits suppressed findings by default

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json` without `--show-low-confidence`
- THEN the JSON output does not contain a `suppressed` key

#### Scenario: JSON includes suppressed findings when requested

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --show-low-confidence`
- THEN the JSON output contains a `suppressed` key with those findings

#### Scenario: SARIF output conforms to 2.1.0 schema

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format sarif`
- THEN stdout contains valid JSON with SARIF 2.1.0 structure including `$schema`, `version`, `runs`, `tool`, and `results`

#### Scenario: SARIF maps severity to level correctly

- GIVEN findings with CRITICAL, HIGH, MEDIUM, and LOW severity
- WHEN the user runs `zeppelin scan --format sarif`
- THEN CRITICAL and HIGH map to SARIF level `error`, MEDIUM to `warning`, LOW to `note`

#### Scenario: SARIF includes allowed findings with suppressions

- GIVEN an allowed finding with a justification
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the SARIF result has level `none` and a `suppressions` entry with the justification

#### Scenario: SARIF deduplicates rules

- GIVEN multiple findings with the same rule_id
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the rule appears once in the `rules` array but each finding appears as a separate result

#### Scenario: SARIF uses forward slashes in URIs

- GIVEN a finding with backslashes in the file path
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the artifact URI uses forward slashes only

#### Scenario: non-interactive mode uses plain text

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output contains the TLP level in plain text (no ANSI escape codes from rich)

#### Scenario: JSON finding fields are complete

- GIVEN a finding with all fields populated
- WHEN the user runs `zeppelin scan --format json`
- THEN each finding in the JSON output includes: `id`, `rule_id`, `category`, `severity`, `confidence`, `trust_level`, `file_path`, `line_number`, `commit`, `match_redacted`, `description`, `plugin`, `allowed`, `allow_reason`, and `metadata`
- AND if the finding has an allow_source, the field `allow_source` is included
- AND if the finding has an original_confidence (from context adjustment), the field `original_confidence` is included

#### Scenario: result-json emits repository summary only

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`
- THEN stdout contains valid JSON with keys `schema_version`, `repo`, `classification`, and `summary`
- AND the JSON does NOT contain a `findings` key or any finding-level detail

#### Scenario: result-json contains no matched text or file paths

- GIVEN a RED scan with multiple findings
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`
- THEN no matched literal, no file path, and no line number appears anywhere in the output — only aggregate counts and classification
