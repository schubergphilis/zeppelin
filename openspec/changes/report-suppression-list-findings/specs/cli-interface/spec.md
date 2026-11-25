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
