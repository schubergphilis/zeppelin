## MODIFIED Requirements

### Requirement: output-formats

The scan command SHALL support a `--format` option accepting `terminal`, `json`, `sarif`, and `result-json`.

The default output format SHALL be `terminal`.

When `--non-interactive` is specified with terminal format, the system SHALL use plain text output without rich formatting.

When `--format json` is used, the output SHALL include top-level keys `tlp_level`, `counts`, `counts_by_category`, `counts_by_rule`, and `findings`. `counts_by_category` and `counts_by_rule` each SHALL contain `active`, `allowed`, and `suppressed` sub-keys. These aggregation blocks SHALL always include suppressed counts regardless of `--show-suppressed`.

The `result-json` format SHALL emit a repository-level summary payload intended for downstream aggregation (the central dashboard). It SHALL NOT include finding-level detail — no per-finding records, no matched text, no file paths, no line numbers.

Every finding-carrying output surface used in non-interactive / CI/CD mode SHALL surface the total match length alongside the redacted match, so a human triaging from logs alone can fingerprint a finding by exact length rather than by counting asterisks. The length SHALL equal the character count of the finding's raw match (`len(finding.match)`). This is additive: the redacted match SHALL still be shown, and no raw match material is ever printed. Specifically:

- JSON findings SHALL include an integer `match_length` field alongside `match_redacted`.
- Plain text finding lines SHALL append the length as a ` (len=N)` suffix after the redacted match.
- Rich terminal table rows SHALL surface the length in the Match cell using the same ` (len=N)` suffix.

The `result-json` format is exempt because it carries no finding-level detail, and the SARIF format is unchanged by this requirement.

#### Scenario: JSON output is valid JSON with required fields

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout contains valid JSON with keys `tlp_level`, `counts`, `counts_by_category`, `counts_by_rule`, and `findings`

#### Scenario: JSON omits suppressed findings by default

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json` without `--show-suppressed`
- THEN the JSON output does not contain a top-level `suppressed` key
- AND the flat `findings` array does not include suppressed findings
- AND `counts_by_category.suppressed` and `counts_by_rule.suppressed` are still present with the full suppressed counts

#### Scenario: JSON includes suppressed findings when requested

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --show-suppressed`
- THEN the JSON output contains a top-level `suppressed` key with those findings
- AND this applies to the flat default output only; when `--group-by` is also used, suppressed findings appear in `findings.suppressed` instead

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
- THEN each finding in the JSON output includes: `id`, `rule_id`, `category`, `severity`, `confidence`, `trust_level`, `file_path`, `line_number`, `commit`, `match_redacted`, `match_length`, `description`, `plugin`, `allowed`, `allow_reason`, and `metadata`
- AND `match_length` is an integer equal to the character count of the finding's raw match
- AND if the finding has an allow_source, the field `allow_source` is included
- AND if the finding has an original_confidence (from context adjustment), the field `original_confidence` is included

#### Scenario: plain output includes match length

- GIVEN a finding whose raw match is 47 characters long
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the finding's line shows the redacted match followed by ` (len=47)`
- AND the raw match text does not appear in the output

#### Scenario: rich table includes match length

- GIVEN a finding whose raw match is 47 characters long
- WHEN the user runs `zeppelin scan` in rich terminal mode
- THEN the finding's Match cell shows the redacted match followed by ` (len=47)`
- AND the raw match text does not appear in the output

#### Scenario: short fully-redacted match still reports its length

- GIVEN a finding whose raw match is 3 characters long (fully redacted to `***`)
- WHEN the user runs `zeppelin scan --non-interactive` or `zeppelin scan --format json`
- THEN the length is reported as 3 (plain/rich show ` (len=3)`, JSON sets `match_length` to 3)

#### Scenario: result-json emits repository summary only

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`
- THEN stdout contains valid JSON with keys `schema_version`, `repo`, `classification`, and `summary`
- AND the JSON does NOT contain a `findings` key or any finding-level detail

#### Scenario: result-json contains no matched text or file paths

- GIVEN a RED scan with multiple findings
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`
- THEN no matched literal, no file path, and no line number appears anywhere in the output — only aggregate counts and classification
