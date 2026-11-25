## MODIFIED Requirements

### Requirement: placeholder-suppression

The system SHALL maintain a default blocklist of placeholder values: REDACTED, CHANGEME, PLACEHOLDER, REPLACE_ME, YOUR_PASSWORD_HERE, TODO, FIXME, EXAMPLE, DUMMY, FAKE, TEST, SAMPLE.

The system SHALL strip surrounding quote characters (single quotes, double quotes) and whitespace/tab characters from the matched value before comparison.

The system SHALL compare the stripped value against the blocklist case-insensitively.

The system SHALL mark findings whose stripped matched value appears in the blocklist as suppressed: the finding is returned with `suppress_placeholder_values` set to the boolean `true` in its metadata, and the pipeline reports it as suppressed (`confidence-determines-trust` in `pipeline-classification`). The finding SHALL NOT be discarded, so that it is counted and can be listed. Like every other finding it is returned only when its file is in scope (`excluded-path-filtering`), and it keeps the mark when it is mapped onto the files that share a lossy name (`lossy-name-candidates`) and when it comes from the history scan.

The system SHALL return findings whose matched value does not appear in the blocklist without that key.

The system SHALL allow a user-configured suppress_placeholder_values list that fully replaces the default blocklist.

The system SHALL disable suppression entirely when suppress_placeholder_values is set to an empty list.

The system SHALL apply case-insensitive matching to user-configured custom entries.

The system SHALL log the count of suppressed findings at INFO level and individual suppressions at DEBUG level. The DEBUG line SHALL show the rule id and file path with control characters (newlines, terminal escape sequences) escaped and each value capped at 80 characters after escaping (a truncated value ends in a marker giving its original length), so a crafted rule id or file name cannot forge or corrupt log lines, and SHALL show the matched value only in redacted form.

Suppresses findings whose matched value is a known placeholder. Comparison is case-insensitive after stripping surrounding quote characters and whitespace. The suppression list is configurable and replaces (not extends) the built-in defaults when set.

#### Scenario: REDACTED suppressed (double-quoted)

- GIVEN a finding with match value '"REDACTED"'
- WHEN placeholder suppression runs
- THEN the finding is marked as suppressed

#### Scenario: REDACTED suppressed (single-quoted)

- GIVEN a finding with match value "'REDACTED'"
- WHEN placeholder suppression runs
- THEN the finding is marked as suppressed

#### Scenario: REDACTED suppressed (unquoted)

- GIVEN a finding with match value "REDACTED"
- WHEN placeholder suppression runs
- THEN the finding is marked as suppressed

#### Scenario: case-insensitive match

- GIVEN a finding with match value "redacted" or "Changeme"
- WHEN placeholder suppression runs
- THEN the finding is marked as suppressed

#### Scenario: quoted with inner whitespace

- GIVEN a finding with match value '"  REDACTED  "'
- WHEN placeholder suppression runs
- THEN the finding is marked as suppressed (whitespace and quotes stripped)

#### Scenario: real secret not suppressed

- GIVEN a finding with match value '"xK9#mP2$vL5@nQ8"'
- WHEN placeholder suppression runs
- THEN the finding is returned without the key

#### Scenario: custom list replaces defaults

- GIVEN suppress_placeholder_values configured as ["CUSTOM_PLACEHOLDER"]
- WHEN a finding with match "CUSTOM_PLACEHOLDER" is checked
- THEN it is marked as suppressed
- AND a finding with match "REDACTED" is NOT marked (not in custom list)

#### Scenario: empty list disables suppression

- GIVEN suppress_placeholder_values configured as []
- WHEN a finding with match "REDACTED" is checked
- THEN it is returned without the key (suppression disabled)

#### Scenario: hostile file name in the suppression debug line

- GIVEN a placeholder finding in a file whose name contains a terminal escape sequence and a newline
- WHEN the finding is suppressed with DEBUG logging enabled
- THEN the DEBUG line names the rule and the file with the escape sequence and newline escaped, on a single line

#### Scenario: only placeholder findings dropped from mixed report

- GIVEN a report with two findings: '"REDACTED"' (placeholder) and "ghp_1234..." (real)
- WHEN placeholder suppression runs
- THEN both findings are returned and only the placeholder finding is marked as suppressed

#### Scenario: a placeholder finding in a scan result

- GIVEN a repository in which gitleaks reports one finding whose value is `CHANGEME` and no other plugin reports anything
- WHEN the repository is scanned with the default configuration
- THEN the result has 0 active findings and 1 suppressed finding, and the TLP level is GREEN

#### Scenario: a placeholder finding under a lossy file name

- GIVEN gitleaks reports a placeholder finding under a file name that is not valid UTF-8, and one scanned file has that name
- WHEN the repository is scanned
- THEN the finding reported for that file is marked as suppressed

#### Scenario: a placeholder finding in an excluded file

- GIVEN gitleaks reports a placeholder finding in a file that an exclude pattern leaves out of the scan
- WHEN the repository is scanned
- THEN the finding is in neither the active nor the suppressed findings

#### Known gap: no pattern-based suppression

The gitleaks plugin uses exact blocklist matching only. It does not detect structural placeholder patterns (repeating characters like "****", angle bracket wrappers like "<your-key>", or template syntax like "{{ api_key }}"). These patterns are handled by the secrets-regex plugin's three-layer placeholder system but are not applied here. A value like "<YOUR_API_KEY>" would not be suppressed unless the exact string (after stripping quotes) appears in the blocklist.
