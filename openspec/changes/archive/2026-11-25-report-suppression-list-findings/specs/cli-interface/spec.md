## MODIFIED Requirements

### Requirement: show-suppressed-flag

The flag is named `--show-suppressed` to match the data-model term (`TrustLevel.SUPPRESSED`, JSON top-level `suppressed` key, `result.suppressed` collection). It replaces the previously-named `--show-low-confidence` flag, which has been removed. There is no hidden alias: passing `--show-low-confidence` SHALL result in the standard Click "no such option" error.

The system SHALL accept a `--show-suppressed` flag on the `scan` command.

The system SHALL hide suppressed findings from terminal output by default.

The system SHALL display suppressed findings in terminal output when `--show-suppressed` is specified.

The system SHALL include a top-level `suppressed` key in JSON output when `--show-suppressed` is specified. Without the flag, the top-level `suppressed` key is omitted.

When `--group-by` is also specified, `--show-suppressed` SHALL have no effect on the top-level JSON output — suppressed findings are always emitted inside `findings.suppressed` and the top-level `suppressed` key is never present. A note SHALL be written to stderr when both flags are passed together.

The `--show-suppressed` flag controls whether suppressed findings appear in output. A finding is suppressed when its confidence is below `thresholds.low`, or when a suppression list of a plugin suppressed it (`confidence-determines-trust` in `pipeline-classification`); both have `TrustLevel.SUPPRESSED`.

The help text of the flag SHALL describe both kinds. A finding that a suppression list suppressed SHALL name its option wherever it is shown. In terminal output the words `suppressed by` and the option's TOML path follow the finding (`suppressed by plugins.gitleaks.suppress_placeholder_values`). In JSON output the finding object has a `suppressed_by` member holding that path, in the top-level `suppressed` array and in `findings.suppressed` with `--group-by`. A finding that is suppressed for its confidence has no `suppressed_by` member.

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

#### Scenario: a finding suppressed by a suppression list names its option (plain)

- GIVEN a scan with one finding below `thresholds.low` and one finding that `plugins.gitleaks.suppress_placeholder_values` suppressed
- WHEN the user runs `zeppelin scan --non-interactive --show-suppressed`
- THEN both are shown with the `[suppressed]` prefix
- AND only the second line ends with `suppressed by plugins.gitleaks.suppress_placeholder_values`

#### Scenario: a finding suppressed by a suppression list names its option (rich)

- GIVEN the same scan
- WHEN the user runs `zeppelin scan --show-suppressed`
- THEN the entry of the second finding holds `suppressed by plugins.gitleaks.suppress_placeholder_values`

#### Scenario: JSON names the option

- GIVEN the same scan
- WHEN the user runs `zeppelin scan --format json --show-suppressed`
- THEN the object of the second finding in `suppressed` has `suppressed_by` `plugins.gitleaks.suppress_placeholder_values` and `trust_level` `suppressed`
- AND the object of the first finding has no `suppressed_by` member
- AND `counts.suppressed` is 2

#### Scenario: hidden by default like every suppressed finding

- GIVEN a scan whose only finding was suppressed by a suppression list
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the finding is not shown and the summary reads `0 active, 0 accepted, 1 suppressed`

#### Scenario: help text names both kinds

- GIVEN the scan command
- WHEN the user runs `zeppelin scan --help`
- THEN the description of `--show-suppressed` names findings below `thresholds.low` and findings suppressed by a plugin's suppression list

### Requirement: hide-low-trust-flag

The system SHALL accept a `--hide-low-trust` flag on the `scan` command.

The system SHALL render LOW-trust findings in terminal output by default. When `--hide-low-trust` is specified, the system SHALL exclude every finding whose `trust_level` equals `TrustLevel.LOW` from the rendered table in both rich (default) and plain (`--non-interactive`) output modes.

The `--hide-low-trust` flag SHALL be a pure render filter. It SHALL NOT change the TLP level in `result.tlp_level`, the process exit code derived from the TLP level, the contents of `result.active_findings` or `result.suppressed`, or the summary line counts (`active`, `accepted`, `suppressed`). The summary line SHALL continue to reflect the unfiltered finding set so the headline numbers are always accurate.

The `--hide-low-trust` flag SHALL have no effect on `--format json`, `--format sarif`, or `--format result-json` output. Machine-readable formats SHALL continue to serialise the unfiltered finding set. When `--hide-low-trust` is specified together with any of these formats, the system SHALL write a single note to stderr explaining that the flag is a terminal display filter and has no effect on the requested format.

The `--hide-low-trust` flag SHALL be independent of `--show-suppressed`. The two flags target disjoint finding sets: `--show-suppressed` controls inclusion of `SUPPRESSED` findings (confidence below `thresholds.low`, or suppressed by a plugin's suppression list: `show-suppressed-flag`); `--hide-low-trust` controls exclusion of `LOW`-trust findings (confidence at or above `thresholds.low` but below `thresholds.medium`). Both flags may be specified on the same invocation; neither short-circuits the other.

The `--hide-low-trust` flag SHALL be independent of `--show-allowed`. When both are specified, allow-listed findings are added to the displayed set per `--show-allowed`, and then LOW-trust findings (including LOW-trust allowed findings) are removed from that combined set per `--hide-low-trust`. Filter composition is logical AND.

The `--hide-low-trust` flag SHALL NOT consult or be influenced by `[tui] hide_low_trust` in `.zeppelin.toml`. The TUI configuration setting and the CLI flag are independent knobs that happen to share a semantic name and target finding set. Each takes effect only on its own surface.

The `--hide-low-trust` flag controls whether findings whose `trust_level` is `TrustLevel.LOW` appear in non-interactive terminal output.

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
