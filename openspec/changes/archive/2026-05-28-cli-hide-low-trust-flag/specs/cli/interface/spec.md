## ADDED Requirements

### Requirement: hide-low-trust-flag

The `--hide-low-trust` flag controls whether findings whose `trust_level` is `TrustLevel.LOW` appear in non-interactive terminal output.

The system SHALL accept a `--hide-low-trust` flag on the `scan` command.

The system SHALL render LOW-trust findings in terminal output by default. When `--hide-low-trust` is specified, the system SHALL exclude every finding whose `trust_level` equals `TrustLevel.LOW` from the rendered table in both rich (default) and plain (`--non-interactive`) output modes.

The `--hide-low-trust` flag SHALL be a pure render filter. It SHALL NOT change the TLP level in `result.tlp_level`, the process exit code derived from the TLP level, the contents of `result.active_findings` or `result.suppressed`, or the summary line counts (`active`, `accepted`, `suppressed`). The summary line SHALL continue to reflect the unfiltered finding set so the headline numbers are always accurate.

The `--hide-low-trust` flag SHALL have no effect on `--format json`, `--format sarif`, or `--format result-json` output. Machine-readable formats SHALL continue to serialise the unfiltered finding set. When `--hide-low-trust` is specified together with any of these formats, the system SHALL write a single note to stderr explaining that the flag is a terminal display filter and has no effect on the requested format.

The `--hide-low-trust` flag SHALL be independent of `--show-suppressed`. The two flags target disjoint finding sets: `--show-suppressed` controls inclusion of `SUPPRESSED` findings (confidence below `thresholds.low`); `--hide-low-trust` controls exclusion of `LOW`-trust findings (confidence at or above `thresholds.low` but below `thresholds.medium`). Both flags may be specified on the same invocation; neither short-circuits the other.

The `--hide-low-trust` flag SHALL be independent of `--show-allowed`. When both are specified, allow-listed findings are added to the displayed set per `--show-allowed`, and then LOW-trust findings (including LOW-trust allowed findings) are removed from that combined set per `--hide-low-trust`. Filter composition is logical AND.

The `--hide-low-trust` flag SHALL NOT consult or be influenced by `[tui] hide_low_trust` in `.zeppelin.toml`. The TUI configuration setting and the CLI flag are independent knobs that happen to share a semantic name and target finding set. Each takes effect only on its own surface.

#### Scenario: LOW-trust findings shown by default

- GIVEN a scan that produces at least one finding with `trust_level = TrustLevel.LOW`
- WHEN the user runs `zeppelin scan`
- THEN the LOW-trust finding appears in the rendered table

#### Scenario: LOW-trust findings hidden with flag (terminal)

- GIVEN a scan that produces at least one CONFIRMED finding, at least one REVIEW finding, and at least one LOW finding
- WHEN the user runs `zeppelin scan --hide-low-trust`
- THEN the CONFIRMED and REVIEW findings appear in the rendered table
- AND no LOW-trust finding appears in the rendered table

#### Scenario: LOW-trust findings hidden with flag (plain)

- GIVEN a scan that produces at least one CONFIRMED finding, at least one REVIEW finding, and at least one LOW finding
- WHEN the user runs `zeppelin scan --hide-low-trust --non-interactive`
- THEN the CONFIRMED and REVIEW findings appear in the plain output
- AND no LOW-trust finding appears in the plain output

#### Scenario: summary line unaffected by flag

- GIVEN a scan that produces N active findings of which K have `trust_level = TrustLevel.LOW` and (N - K) > 0
- WHEN the user runs `zeppelin scan --hide-low-trust`
- THEN the summary line reports N active findings (not N - K)

#### Scenario: TLP and exit code unaffected by flag

- GIVEN a scan whose unfiltered TLP level is AMBER and whose exit code without the flag is 1
- WHEN the user runs `zeppelin scan --hide-low-trust`
- THEN the printed TLP token continues to read AMBER
- AND the process exits with code 1

#### Scenario: JSON output ignores the flag and emits a stderr note

- GIVEN a scan that produces at least one finding with `trust_level = TrustLevel.LOW`
- WHEN the user runs `zeppelin scan --hide-low-trust --format json`
- THEN the JSON output contains the LOW-trust finding in `findings`
- AND a note is written to stderr explaining that `--hide-low-trust` has no effect on `--format json`

#### Scenario: SARIF output ignores the flag and emits a stderr note

- GIVEN a scan that produces at least one finding with `trust_level = TrustLevel.LOW`
- WHEN the user runs `zeppelin scan --hide-low-trust --format sarif`
- THEN the SARIF output contains the LOW-trust finding in `results`
- AND a note is written to stderr explaining that `--hide-low-trust` has no effect on `--format sarif`

#### Scenario: result-json output ignores the flag and emits a stderr note

- GIVEN a scan that produces at least one finding with `trust_level = TrustLevel.LOW`
- WHEN the user runs `zeppelin scan --hide-low-trust --format result-json`
- THEN the result-json output reflects the unfiltered scan
- AND a note is written to stderr explaining that `--hide-low-trust` has no effect on `--format result-json`

#### Scenario: terminal and plain modes do not emit the stderr note

- GIVEN a scan that produces at least one finding with `trust_level = TrustLevel.LOW`
- WHEN the user runs `zeppelin scan --hide-low-trust` (default rich terminal output)
- OR the user runs `zeppelin scan --hide-low-trust --non-interactive` (plain output)
- OR the user runs `zeppelin scan --hide-low-trust --format terminal` (explicit terminal format)
- THEN no `--hide-low-trust`-related note is written to stderr
- AND the rendered table excludes LOW-trust findings per the flag's intended effect

#### Scenario: independence from --show-suppressed

- GIVEN a scan that produces at least one CONFIRMED finding, at least one LOW finding, and at least one SUPPRESSED finding
- WHEN the user runs `zeppelin scan --hide-low-trust --show-suppressed`
- THEN the rendered table contains the CONFIRMED finding but not the LOW finding
- AND the suppressed-findings block printed below the table contains the SUPPRESSED finding

#### Scenario: independence from --show-allowed

- GIVEN a scan that produces one active CONFIRMED finding, one active LOW finding, one allowed CONFIRMED finding, and one allowed LOW finding
- WHEN the user runs `zeppelin scan --hide-low-trust --show-allowed`
- THEN the rendered table contains the active CONFIRMED finding and the allowed CONFIRMED finding
- AND the rendered table does not contain the active LOW finding or the allowed LOW finding

#### Scenario: CLI flag does not consult TUI config

- GIVEN a `.zeppelin.toml` containing `[tui] hide_low_trust = true`
- AND a scan that produces at least one LOW-trust finding
- WHEN the user runs `zeppelin scan` (without `--hide-low-trust`)
- THEN the LOW-trust finding appears in the rendered table
- AND the `[tui]` setting has no bearing on which findings the CLI renders

#### Scenario: CLI flag does not modify config files

- GIVEN any `.zeppelin.toml` on disk
- WHEN the user runs `zeppelin scan --hide-low-trust`
- THEN no `.zeppelin.toml` file is written or modified

### Requirement: show-suppressed-flag

The `--show-suppressed` flag controls whether suppressed findings (confidence below `thresholds.low`, mapped to `TrustLevel.SUPPRESSED`) appear in output.

The flag is named `--show-suppressed` to match the data-model term (`TrustLevel.SUPPRESSED`, JSON top-level `suppressed` key, `result.suppressed` collection). It replaces the previously-named `--show-low-confidence` flag, which is removed in the same change (see `## REMOVED Requirements` below). There is no hidden alias: passing `--show-low-confidence` SHALL result in the standard Click "no such option" error.

The system SHALL accept a `--show-suppressed` flag on the `scan` command.

The system SHALL hide suppressed findings from terminal output by default.

The system SHALL display suppressed findings in terminal output when `--show-suppressed` is specified.

The system SHALL include a top-level `suppressed` key in JSON output when `--show-suppressed` is specified. Without the flag, the top-level `suppressed` key is omitted.

When `--group-by` is also specified, `--show-suppressed` SHALL have no effect on the top-level JSON output — suppressed findings are always emitted inside `findings.suppressed` and the top-level `suppressed` key is never present. A note SHALL be written to stderr when both flags are passed together.

#### Scenario: suppressed findings hidden by default

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan`
- THEN suppressed findings are not shown in the output

#### Scenario: suppressed findings shown with flag

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --show-suppressed`
- THEN suppressed findings appear in the output with a `[suppressed]` prefix (plain) or dimmed styling (rich)

#### Scenario: JSON includes suppressed when flagged

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --show-suppressed`
- THEN the JSON output contains a top-level `suppressed` key with serialized findings

#### Scenario: show-suppressed with group-by emits note to stderr

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by rule --show-suppressed`
- THEN a note is written to stderr explaining that `--show-suppressed` has no additional effect when combined with `--group-by`
- AND the top-level `suppressed` key is not present in the JSON output
- AND the suppressed findings appear in `findings.suppressed`

#### Scenario: old --show-low-confidence name is removed

- GIVEN any scan invocation
- WHEN the user runs `zeppelin scan --show-low-confidence`
- THEN the CLI exits non-zero with Click's standard `"No such option '--show-low-confidence'."` error
- AND the system SHALL NOT silently accept the old name via any alias, env-var fallback, or warn-and-continue path
- AND the error MAY include a Click "Did you mean" suggestion; the exact suggestion content is determined by Click's edit-distance algorithm and is NOT asserted here (empirically, Click 8.4.1 suggests `--show-allowed` for this input — the renamed flag `--show-suppressed` is reachable through `zeppelin scan --help` rather than through the suggestion).

## REMOVED Requirements

### Requirement: show-low-confidence-flag

The `--show-low-confidence` CLI flag is removed and replaced by `--show-suppressed` (see the `show-suppressed-flag` requirement in `## ADDED Requirements` above). The rename aligns the flag name with the data model (`TrustLevel.SUPPRESSED`, JSON top-level `suppressed` key, `result.suppressed` collection) and eliminates the lexical collision with the new `--hide-low-trust` flag introduced by this same change.

The rename is a hard break: no hidden alias, no deprecation warning, no fallback. Stale callers receive Click's standard "no such option" error. The `show-suppressed-flag` requirement carries the scenario that locks this behaviour in.

## MODIFIED Requirements

### Requirement: output-formats

The scan command SHALL support a `--format` option accepting `terminal`, `json`, `sarif`, and `result-json`.

The default output format SHALL be `terminal`.

When `--non-interactive` is specified with terminal format, the system SHALL use plain text output without rich formatting.

When `--format json` is used, the output SHALL include top-level keys `tlp_level`, `counts`, `counts_by_category`, `counts_by_rule`, and `findings`. `counts_by_category` and `counts_by_rule` each SHALL contain `active`, `allowed`, and `suppressed` sub-keys. These aggregation blocks SHALL always include suppressed counts regardless of `--show-suppressed`.

The `result-json` format SHALL emit a repository-level summary payload intended for downstream aggregation (the central dashboard). It SHALL NOT include finding-level detail — no per-finding records, no matched text, no file paths, no line numbers.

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

### Requirement: json-group-by

The scan command SHALL accept a `--group-by` option with choices `rule` and `category`. The option SHALL only be effective when combined with `--format json`.

When `--group-by rule` is used with `--format json`, the `findings` value SHALL be an object with the keys `active`, `allowed`, and `suppressed`. Each bucket SHALL be a dict keyed by `rule_id`, with values that are arrays of finding objects. Findings SHALL NOT appear in more than one bucket.

When `--group-by category` is used with `--format json`, the `findings` value SHALL be an object with the keys `active`, `allowed`, and `suppressed`. Each bucket SHALL be a dict keyed by uppercase category name (`SECRET`, `PII`, `INFRASTRUCTURE`, `CUSTOM`) in canonical order, with only populated categories present per bucket. Findings SHALL NOT appear in more than one bucket.

Within each bucket, key order SHALL follow the corresponding `counts_by_rule` or `counts_by_category` sub-object (count descending, alphabetical tie-break for rule grouping; canonical order for category grouping). The `allowed` and `suppressed` buckets SHALL use their own sub-objects for ordering.

When `--group-by` is used, the top-level `suppressed` key SHALL NOT be emitted, regardless of whether `--show-suppressed` is also passed. Suppressed findings SHALL appear in `findings.suppressed` only. A note SHALL be written to stderr when both `--show-suppressed` and `--group-by` are passed together.

When `--group-by` is used with any format other than `json`, a warning SHALL be written to stderr and the flag SHALL be ignored; the scan SHALL proceed normally.

#### Scenario: group-by rule structures findings by rule_id

- GIVEN a scan with active, allowed, and suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by rule`
- THEN the `findings` value is an object with keys `active`, `allowed`, and `suppressed`
- AND each bucket is a dict keyed by `rule_id` with arrays of finding objects as values
- AND the key order within each bucket matches the corresponding `counts_by_rule` sub-object (count descending, alphabetical tie-break)

#### Scenario: group-by category structures findings by category name

- GIVEN a scan with active, allowed, and suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by category`
- THEN the `findings` value is an object with keys `active`, `allowed`, and `suppressed`
- AND each bucket is a dict keyed by uppercase category name in canonical order (SECRET → PII → INFRASTRUCTURE → CUSTOM)
- AND only populated categories appear within each bucket

#### Scenario: grouped buckets do not cross-contaminate

- GIVEN a scan with a mix of active, allowed, and suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by rule` or `--group-by category`
- THEN no finding appears in more than one of the `active`, `allowed`, `suppressed` buckets

#### Scenario: group-by drops top-level suppressed key

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by rule --show-suppressed`
- THEN the top-level `suppressed` key is not present in the JSON output
- AND the suppressed findings appear in `findings.suppressed`

#### Scenario: group-by includes suppressed findings without --show-suppressed

- GIVEN a scan with suppressed findings
- WHEN the user runs `zeppelin scan --format json --group-by rule` without `--show-suppressed`
- THEN the suppressed findings still appear in `findings.suppressed`

#### Scenario: group-by warns when format is not json

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format terminal --group-by rule` or `--format sarif --group-by category`
- THEN a warning is written to stderr
- AND the scan proceeds normally with the flag ignored
