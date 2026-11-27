# Plugins: Gitleaks

## Purpose

Wraps the Gitleaks CLI tool to detect secrets in a repository. Converts Gitleaks JSON output into Zeppelin Finding objects with per-finding confidence scores derived from rule specificity and entropy. Suppresses placeholder values (e.g., REDACTED, CHANGEME) to reduce false positives from template files. Gracefully skips when the gitleaks binary is not installed.

## Requirements

### Requirement: cli-invocation

The system SHALL locate the gitleaks binary as `binary-lookup` specifies, taking its name from the `ZEPPELIN_GITLEAKS_BINARY` environment variable when set and otherwise from the `binary` option (default: "gitleaks").

The system SHALL raise `PluginInitError` (plugin name "gitleaks") with installation guidance when the binary is not found — the detector cannot start. Under the fatal-plugin-error policy a configured, default-enabled detector that cannot run MUST fail the scan loudly rather than return an empty result that a clean verdict would hide. Operators who do not want secret scanning MUST disable the plugin explicitly (`--disable-plugin gitleaks` or configuration).

The system SHALL invoke `gitleaks detect` with `--source`, `--report-format json`, `--report-path` pointing to a temporary file, and the flags `repository-suppressions-ignored` specifies.

The system SHALL always run gitleaks over the working tree, with `--no-git`. When `context.scan_history` is True the system SHALL run gitleaks a second time, without `--no-git`, over the git history (see `history-scan`). The history run SHALL add to the working-tree run and never replace it, so files that are not committed are scanned in either case.

The system SHALL append the arguments of the `ZEPPELIN_GITLEAKS_EXTRA_ARGS` environment variable, split like a POSIX shell would, when it is set, and otherwise the configured `extra_args`, after its own flags, so that a `--config` there takes precedence over the built-in rules. An `ZEPPELIN_GITLEAKS_EXTRA_ARGS` value that cannot be split SHALL raise `PluginInitError`.

The system SHALL treat exit code 0 (no findings) and exit code 1 (findings found) as normal completion of each run. What a report must hold after each exit code is specified in `report-parsing`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the exit status is anything other than 0 or 1 — positive codes (gitleaks itself errored) and negative statuses (the process was killed by a signal, e.g. OOM-killed on a large repo) alike. In both cases the scan did not complete.

The error message SHALL name the exit code and which run failed (working tree or git history), and SHALL NOT contain any of gitleaks' stderr or stdout: at debug and trace log levels gitleaks writes matched values there (for example `finding=<value>` on a skipped low-entropy match). Instead the message SHALL name the `gitleaks detect --source <root>` command (with `--no-git` for the working-tree run) for the user to re-run by hand with the configured `extra_args`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess times out (the `timeout` option, 300 seconds by default, for each run). The message SHALL name the timeout and the option that raises it.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess raises an unexpected error (e.g., the binary is present but not executable).

The system SHALL query the gitleaks version via `gitleaks version` and log it before scanning. Failure to obtain the version string SHALL NOT be fatal (the version is informational only).

Invokes the gitleaks binary via subprocess. A detector that cannot start (binary absent) raises `PluginInitError`; one that started but could not complete (error exit, timeout, unexpected subprocess error) raises `PluginExecutionError`. Both are `FatalPluginError`, which the scanner re-raises and the CLI/TUI translate into a non-zero exit with a one-line message. Only exit 0 and exit 1 are completions.

#### Scenario: binary not installed raises

- GIVEN gitleaks is not found in any absolute PATH entry
- WHEN scan() is called
- THEN `PluginInitError` is raised with plugin name "gitleaks" and a message that includes installation guidance and the `--disable-plugin gitleaks` opt-out

#### Scenario: normal scan with findings (exit code 1)

- GIVEN gitleaks is installed and the repository contains secrets
- WHEN scan() is called
- THEN gitleaks detect is invoked and findings from the JSON report are returned

#### Scenario: clean scan (exit code 0)

- GIVEN gitleaks is installed and the repository contains no secrets
- WHEN scan() is called
- THEN an empty list is returned

#### Scenario: missing report after exit 0 returns empty

- GIVEN gitleaks exits 0 (no findings) and writes no report file
- WHEN scan() is called
- THEN an empty list is returned (a genuine clean result, not a failure)

#### Scenario: missing report after exit 1 raises

- GIVEN gitleaks exits 1 (findings present) but writes no report file
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"
- AND the scan is NOT reported as clean (the detected findings would otherwise be silently lost)

#### Scenario: error exit code raises

- GIVEN gitleaks exits with code 126 (permission error) or any exit status other than 0 or 1
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and the exit code in the message

#### Scenario: gitleaks stderr is not echoed

- GIVEN `extra_args` sets `--log-level trace` and `--exit-code 3`, and a scanned file holds a low-entropy password assignment and a detectable token
- WHEN scan() is called and gitleaks exits 3, its stderr naming the skipped password value
- THEN `PluginExecutionError` names exit code 3 and the command to re-run
- AND neither the password nor the token appears in the message

#### Scenario: signal-killed process raises

- GIVEN the gitleaks process is killed by a signal (e.g. SIGKILL from the OOM killer), yielding a negative exit status such as -9
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"
- AND the scan is NOT reported as clean

#### Scenario: timeout raises

- GIVEN gitleaks does not complete within the configured timeout (300 seconds by default)
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and a message naming the timeout and the plugin's `timeout` option

#### Scenario: unexpected subprocess error raises

- GIVEN the subprocess raises an OSError (e.g., binary not executable)
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"

#### Scenario: --no-git flag when history disabled

- GIVEN context.scan_history is False
- WHEN scan() is called
- THEN gitleaks detect is invoked once, with --no-git

#### Scenario: history run added when history enabled

- GIVEN context.scan_history is True
- WHEN scan() is called
- THEN gitleaks detect is invoked twice: first with --no-git over the working tree, then without --no-git over the git history

#### Scenario: extra_args passed to command

- GIVEN extra_args is configured as ["--config", "/etc/acme/gitleaks.toml"]
- WHEN gitleaks detect is invoked
- THEN the command ends with "--config" and "/etc/acme/gitleaks.toml", after the built-in rules' `--config`

#### Scenario: extra_args from the environment

- GIVEN the org layer sets extra_args and `ZEPPELIN_GITLEAKS_EXTRA_ARGS` is `--config '/etc/acme/gitleaks rules.toml'`
- WHEN gitleaks detect is invoked
- THEN the command ends with "--config" and "/etc/acme/gitleaks rules.toml", and the org layer's extra_args are not used

### Requirement: report-parsing

The system SHALL parse the JSON report file written by gitleaks.

After an exit 0, the system SHALL return an empty list when the report file does not exist (some gitleaks versions write no report when there are zero findings), is empty, contains "null" (gitleaks writes "null" for zero findings) or an empty JSON array. After an exit 1 (gitleaks found leaks) each of these SHALL raise `PluginExecutionError`: the detected secrets would be lost.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks"), whatever the exit code, when the report cannot be read or decoded as UTF-8, is not valid JSON (including a truncated report), or is valid JSON other than null or an array. The message SHALL name the kind of failure only (for example the exception type) and SHALL NOT contain any report content; the exception SHALL NOT be chained to the parser's exception, whose text could quote the report.

The system SHALL map the gitleaks RuleID field to Finding.rule_id.

The system SHALL set Finding.category to SECRET and Finding.severity to CRITICAL for all findings.

The system SHALL map the gitleaks File field to Finding.file_path.

The system SHALL convert absolute file paths to paths relative to the scan root.

The system SHALL preserve relative file paths unchanged.

The system SHALL map the gitleaks StartLine field to Finding.line_number.

The system SHALL prefer the gitleaks Secret field for Finding.match; fall back to the Match field when Secret is empty.

The system SHALL set Finding.commit to the gitleaks Commit field, or None when the Commit field is empty.

The system SHALL store gitleaks_rule, entropy, and fingerprint in Finding.metadata.

The system SHALL set Finding.plugin to "gitleaks".

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when a report item is malformed: an item gitleaks wrote is a finding, and skipping it could turn the scan GREEN. No item of the report is returned in that case and no fallback finding is made.

An item is malformed when it is not a JSON object or when a field the conversion reads has the wrong JSON type. RuleID and File SHALL be non-empty strings (absent or empty is malformed: a finding without a rule or a file cannot be placed in scope or shown); StartLine an integer or null; Entropy a number; Commit, Secret, Match, Description and Fingerprint strings or null. A boolean is not a number. Any other absent field takes its default (Entropy 0.0, the others empty); null is accepted only where listed and means the same as absent. Such an item SHALL be rejected at conversion, so no later step (placeholder check, logging, output) sees it.

The error message SHALL contain no value taken from the item. An item that fails conversion is malformed, so none of its fields can be trusted to hold what its name says: RuleID, File and StartLine may carry the secret or commit author data just like Secret, Match, Author, Email or Message. The message SHALL consist only of the item's position in the report, the exception type, and the JSON type name (or "absent") of each field in a fixed list of known gitleaks field names (RuleID, File, StartLine, Commit, Secret, Match, Description, Entropy, Fingerprint); for an item that is not a JSON object, only its type name; followed by fixed text. It SHALL NOT contain any field value, whole or truncated, escaped or not, any of the item's own keys, or the exception message, and the exception SHALL NOT be chained to the conversion exception.

Parses the JSON report written by gitleaks detect and converts each entry into a Zeppelin Finding object.

#### Scenario: valid report with one finding

- GIVEN a JSON report containing one finding with RuleID "aws-access-key-id"
- WHEN the report is parsed
- THEN one Finding is returned with rule_id "aws-access-key-id", category SECRET, severity CRITICAL

#### Scenario: Secret field preferred over Match

- GIVEN a finding with Secret "actual_secret_value" and Match "api_key = actual_secret_value"
- WHEN the finding is converted
- THEN Finding.match is "actual_secret_value"

#### Scenario: fallback to Match when Secret is empty

- GIVEN a finding with Secret "" and Match "fallback-match"
- WHEN the finding is converted
- THEN Finding.match is "fallback-match"

#### Scenario: absolute path made relative

- GIVEN a finding with File "/tmp/repo/src/app.py" and root "/tmp/repo"
- WHEN the finding is converted
- THEN Finding.file_path is "src/app.py"

#### Scenario: empty commit becomes None

- GIVEN a finding with Commit ""
- WHEN the finding is converted
- THEN Finding.commit is None

#### Scenario: non-empty commit preserved

- GIVEN a finding with Commit "abc123def456"
- WHEN the finding is converted
- THEN Finding.commit is "abc123def456"

#### Scenario: malformed item fails the scan

- GIVEN a report containing [null, {valid finding}]
- WHEN the report is parsed
- THEN `PluginExecutionError` is raised naming index 0, and no finding is returned

#### Scenario: item with a wrong-typed field fails the scan

- GIVEN a report with a valid item, then an item that is valid except that one field has the wrong JSON type (for example Secret ["x"], RuleID 7, StartLine "12", Entropy true, File null), then a valid item
- WHEN the report is parsed
- THEN `PluginExecutionError` is raised with the content-free message naming index 1, and the valid items are not returned either
- AND `zeppelin scan` exits 255

#### Scenario: item without a file or a rule fails the scan

- GIVEN gitleaks exits 1 with a report item whose File or RuleID is absent or empty
- WHEN scan() is called, for the working-tree run or the history run
- THEN `PluginExecutionError` is raised and `zeppelin scan` exits 255

#### Scenario: null in an optional field

- GIVEN an otherwise valid item whose StartLine, Commit, Secret, Match, Description or Fingerprint is null
- WHEN the item is converted
- THEN a Finding is returned with that field at its default (line None, commit None, empty text; a null Secret falls back to Match)

#### Scenario: conversion error contains no value from the item

- GIVEN a report whose item at index 3 has a distinct marker string in every field (RuleID, File, StartLine, Secret, Match, Author, Email, Message and all others, plus an unknown key whose name is itself a marker) and Entropy null
- WHEN the item fails conversion
- THEN the error names index 3, the exception type, and the type of each known field (for example RuleID=str, StartLine=str, Entropy=NoneType)
- AND no marker appears in the error, in the log, or in the output of `zeppelin scan`

#### Scenario: malformed identifying fields cannot carry content into the error

- GIVEN a report item that fails conversion whose RuleID, File or StartLine holds a marker as a string, as a number, inside a list, or as the key of an object
- WHEN the error is raised
- THEN the error shows only the field's type name (str, int, list, dict) and no marker appears in it

#### Scenario: item that is not an object

- GIVEN a report whose item is a string, a number, a list or null
- WHEN the item fails conversion
- THEN the error names its position and exception type and describes the item only as "item is <type>"

#### Scenario: null report

- GIVEN gitleaks exits 0 and the report file contains "null"
- WHEN the report is parsed
- THEN an empty list is returned

#### Scenario: empty report file

- GIVEN gitleaks exits 0 and the report file is empty or "[]"
- WHEN the report is parsed
- THEN an empty list is returned

#### Scenario: report without findings after exit 1

- GIVEN gitleaks exits 1 and the report file is missing, empty, "null" or "[]"
- WHEN the report is parsed
- THEN `PluginExecutionError` is raised: the detected secrets would be lost

#### Scenario: corrupt report fails the scan

- GIVEN gitleaks exits 0 or 1 and the report is truncated JSON, not JSON, a JSON object, not valid UTF-8, or cannot be read
- WHEN the report is parsed
- THEN `PluginExecutionError` is raised with no report content in its message
- AND `zeppelin scan` exits 255 instead of reporting a TLP level

### Requirement: confidence-computation

The system SHALL assign base confidence 0.90 for high-specificity rules: aws-access-key-id, aws-secret-access-key, github-pat, github-fine-grained-pat, github-oauth, gitlab-pat, gitlab-pipeline-trigger-token, gcp-service-account, gcp-api-key, private-key, rsa-private-key, stripe-secret-key, stripe-publishable-key, slack-bot-token, slack-webhook-url, twilio-api-key, sendgrid-api-key, npm-access-token, pypi-upload-token, azure-storage-key.

The system SHALL assign base confidence 0.70 for generic/low-specificity rules: generic-api-key, generic-password, credentials-in-url, password-in-url.

The system SHALL assign base confidence 0.80 for all other (unknown) rules.

The system SHALL add +0.05 to confidence when entropy >= 4.5.

The system SHALL subtract -0.15 from confidence when entropy < 3.5.

The system SHALL apply no entropy adjustment when entropy is in [3.5, 4.5).

The system SHALL clamp the final confidence to [min_confidence, 0.99] where min_confidence defaults to 0.1.

Computes per-finding confidence from two signals: gitleaks rule specificity (tier) and Shannon entropy of the matched value. Final confidence is clamped to [min_confidence, 0.99].

#### Scenario: high-specificity rule with high entropy

- GIVEN rule_id "aws-access-key-id" and entropy 4.8
- WHEN confidence is computed
- THEN confidence is 0.95 (0.90 + 0.05)

#### Scenario: high-specificity rule with low entropy

- GIVEN rule_id "aws-access-key-id" and entropy 2.5
- WHEN confidence is computed
- THEN confidence is 0.75 (0.90 - 0.15)

#### Scenario: generic rule with high entropy

- GIVEN rule_id "generic-api-key" and entropy 4.8
- WHEN confidence is computed
- THEN confidence is 0.75 (0.70 + 0.05)

#### Scenario: generic rule with low entropy

- GIVEN rule_id "generic-api-key" and entropy 2.5
- WHEN confidence is computed
- THEN confidence is 0.55 (0.70 - 0.15)

#### Scenario: unknown rule with medium entropy

- GIVEN rule_id "some-custom-rule" and entropy 3.8
- WHEN confidence is computed
- THEN confidence is 0.80 (no adjustment)

#### Scenario: confidence clamped to 0.99 ceiling

- GIVEN rule_id "aws-access-key-id" and entropy 10.0
- WHEN confidence is computed
- THEN confidence is 0.95, which is <= 0.99

#### Scenario: confidence clamped to min_confidence floor

- GIVEN rule_id "generic-api-key" and entropy 0.0 (computed: 0.70 - 0.15 = 0.55)
- WHEN confidence is computed with default min_confidence 0.1
- THEN confidence is 0.55 (above floor, no clamping needed)

#### Boundary: entropy thresholds

- Entropy 3.5: no penalty (>= 3.5), base confidence unchanged
- Entropy 3.49: penalty applies (-0.15)
- Entropy 4.5: bonus applies (+0.05)
- Entropy 4.49: no bonus (< 4.5), base confidence unchanged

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

### Requirement: excluded-path-filtering

The system SHALL filter the findings of the working-tree run to only include files present in context.files. Findings of the history run are filtered as specified in `history-scan`.

The system SHALL treat an empty context.files as "nothing is in scope" and return no findings — it SHALL NOT interpret an empty file set as "no restrictions, keep all findings."

The system SHALL compare Finding.file_path against the string representation of paths in context.files.

The system SHALL log the count of filtered findings at DEBUG level.

Findings for files not in the scan context's file list are dropped. Because gitleaks always runs `gitleaks detect --source <root>` over the entire working tree — ignoring excludes and context.files — this filter is the only mechanism that re-applies the scan scope. context.files is the authoritative in-scope set (relative paths, post-exclusion filtering); when it is empty there are genuinely no in-scope files. This matters for diff scans (`--changed-since`): a PR that only deletes a file yields 0 changed files, and treating that empty set as "keep all" would surface whole-tree findings (including fixture secrets under `.zeppelin-source/` in CI) as a false RED.

#### Scenario: finding in excluded path filtered

- GIVEN context.files contains ["src/app.py"] and gitleaks reports findings in both "src/app.py" and "vendor/lib.py"
- WHEN excluded-path filtering runs
- THEN only the "src/app.py" finding is returned

#### Scenario: empty files list yields no findings

- GIVEN context.files is empty (nothing is in scope)
- WHEN gitleaks reports findings in multiple files across the working tree
- THEN an empty list is returned (empty scope means keep nothing, not keep all)

#### Scenario: all findings in excluded paths

- GIVEN context.files contains ["unrelated.py"] and gitleaks reports a finding in "secret.py"
- WHEN excluded-path filtering runs
- THEN an empty list is returned

### Requirement: no-per-file-cache

The system SHALL set supports_cache to False.

The system SHALL always run a full repository scan regardless of cache state.

The plugin declares supports_cache=False because gitleaks scans the entire repository in a single invocation rather than individual files.

#### Scenario: cache attribute

- GIVEN a GitleaksPlugin instance
- WHEN supports_cache is checked
- THEN it is False

### Requirement: plugin-configuration

The system SHALL accept a "binary" option (str, default "gitleaks") for the gitleaks executable. It is a trusted-layer-only option (`shared-config` `trusted-layer-only-options`): the org layer may set it, the scanned repository's `.zeppelin.toml` may not, and `ZEPPELIN_GITLEAKS_BINARY` overrides it.

The system SHALL accept a "min_confidence" option (float, default 0.1, range 0.0-1.0) as the confidence floor.

The system SHALL accept the legacy "confidence" key as an alias for "min_confidence" (backward compatibility).

The system SHALL prefer "min_confidence" over "confidence" when both are present.

The system SHALL accept an "extra_args" option (list[str], default []) for additional CLI arguments. It is a trusted-layer-only option like "binary"; `ZEPPELIN_GITLEAKS_EXTRA_ARGS` overrides it.

The system SHALL accept a "timeout" option (int, default 300, from 1 to 604800): the seconds each gitleaks run may take. Any other value SHALL raise `PluginInitError` from configure().

The system SHALL accept a "suppress_placeholder_values" option (list[str]) that replaces the default blocklist when set.

The system SHALL log a warning and retain defaults when suppress_placeholder_values is not a list.

The system SHALL expose all configurable options via config_schema() as ConfigOption objects.

The plugin is configurable via `[plugins.gitleaks]` in `.zeppelin.toml`, except "binary" and "extra_args", which only the org layer's `.zeppelin.toml` may set. Configuration options are declared via config_schema() for dynamic TUI rendering.

#### Scenario: default configuration

- GIVEN an empty config dict
- WHEN configure() is called
- THEN binary is "gitleaks", min_confidence is 0.1, extra_args is [], and suppress list contains defaults

#### Scenario: custom binary path

- GIVEN config {"binary": "/opt/gitleaks/gitleaks"}
- WHEN configure() is called
- THEN binary is "/opt/gitleaks/gitleaks"

#### Scenario: custom min_confidence

- GIVEN config {"min_confidence": 0.5}
- WHEN configure() is called
- THEN min_confidence is 0.5

#### Scenario: legacy confidence key

- GIVEN config {"confidence": 0.6}
- WHEN configure() is called
- THEN min_confidence is 0.6

#### Scenario: extra_args

- GIVEN config {"extra_args": ["--config", "/etc/acme/gitleaks.toml"]}
- WHEN configure() is called
- THEN extra_args is ["--config", "/etc/acme/gitleaks.toml"]

#### Scenario: custom suppress list

- GIVEN config {"suppress_placeholder_values": ["MY_SENTINEL"]}
- WHEN configure() is called
- THEN suppress list contains only "MY_SENTINEL" (defaults replaced)

#### Scenario: empty suppress list

- GIVEN config {"suppress_placeholder_values": []}
- WHEN configure() is called
- THEN suppress list is empty (suppression disabled)

#### Scenario: non-list suppress value rejected

- GIVEN config {"suppress_placeholder_values": "not-a-list"}
- WHEN configure() is called
- THEN a warning is logged and the default suppress list is retained

### Requirement: lossy-report-names

gitleaks writes its report through Go's JSON encoder, which replaces every byte of a file name that is not valid UTF-8 with U+FFFD, one per byte, so such a reported name is in no file list and several files can share it. A reported name without U+FFFD SHALL be compared with context.files exactly, as in `excluded-path-filtering`. A reported name containing U+FFFD SHALL be attributed by the `lossy-name-*` requirements below.

#### Scenario: finding in a file whose name is not valid UTF-8 is kept

- GIVEN context.files contains the file named with the bytes `conf\xe9.env`
- AND gitleaks reports a finding in `conf\ufffd.env` (its lossy spelling)
- WHEN excluded-path filtering runs
- THEN the finding is returned with file_path set to the in-scope file's name

### Requirement: lossy-name-candidates

The candidates SHALL be the in-scope files whose report spelling (each surrogate escape replaced by U+FFFD) equals the reported name, including a file literally named with U+FFFD. With no candidate the item SHALL be dropped. A file outside the scan (excluded, or unchanged in a diff scan) SHALL never be read and SHALL never take an item from a candidate. A candidate that is not a regular file SHALL never be opened in a way that can block, and SHALL count as not holding the secret.

#### Scenario: no file with the reported name is in scope

- GIVEN `conf\xe9.env` is the only file whose report spelling is `conf�.env`, and it is excluded
- WHEN gitleaks reports a finding in `conf�.env` and excluded-path filtering runs
- THEN no finding is returned

#### Scenario: a FIFO candidate does not block the scan

- GIVEN `conf\xe9.env` holds the secret and `conf\xe8.env` is a FIFO
- WHEN excluded-path filtering runs
- THEN it completes and returns the finding for `conf\xe9.env`

### Requirement: lossy-name-single-candidate

A candidate whose reported name no other path under the scan root shares, in scope or not, SHALL take the finding without a content check: there is nothing to tell apart.

#### Scenario: the only file with its reported name

- GIVEN in-scope `conf\xe9.env` is the only file whose report spelling is `conf�.env`, and it holds the secret base64-encoded
- WHEN gitleaks reports the decoded secret in `conf�.env` and excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-confirmed-on-line

Otherwise, the system SHALL attribute the finding to the candidates whose raw bytes hold the secret starting on the reported line (raw bytes, so file size and binary content do not prevent the check).

#### Scenario: ambiguous lossy name is attributed by content

- GIVEN in-scope files named with the bytes `conf\xe9.env` (containing the secret) and `conf\xe8.env` (not containing it)
- AND gitleaks reports the secret in `conf�.env`
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: the reported line picks the twin

- GIVEN the same secret on line 1 of `conf\xe9.env` and on line 5 of `conf\xe8.env`
- AND gitleaks reports it twice under `conf�.env`, on lines 1 and 5
- WHEN excluded-path filtering runs
- THEN exactly two findings are returned: `conf\xe9.env` line 1 and `conf\xe8.env` line 5

#### Scenario: the in-scope twin of an excluded file holds the secret

- GIVEN in-scope `conf\xe9.env` holds the secret on line 1 and `conf\xe8.env` is excluded
- AND gitleaks reports the secret in `conf�.env` on line 1
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-confirmed-anywhere

Otherwise, the finding SHALL be attributed to the candidates whose raw bytes hold the secret anywhere.

#### Scenario: line numbers disagree

- GIVEN in-scope twins where only `conf\xe9.env` holds the secret, but not on the line gitleaks reports
- WHEN excluded-path filtering runs
- THEN the finding is returned for `conf\xe9.env` only

#### Scenario: the value sits on the line after the one gitleaks reports

- GIVEN in-scope `conf\xe9.env` holds only a key name and `=` on line 1 and the quoted value on line 2, and in-scope `conf\xe8.env` is clean
- AND gitleaks reports the value under `conf�.env` on line 1 (where its match starts)
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

### Requirement: lossy-name-ambiguous-flag

Otherwise (a secret gitleaks decoded from base64, or one held only by a file outside the scan), the finding SHALL be reported against every candidate, with `metadata["file_attribution"] = "ambiguous-file-name"`, `metadata["file_attribution_candidates"]` listing the candidates' printable spellings, and a note in `description` that the secret was not found in them. When a path outside the scan shares the reported name, the note SHALL say that such a file may hold the secret, without naming it.

#### Scenario: an unconfirmable secret is reported for each twin and flagged

- GIVEN in-scope twins `conf\xe9.env` and `conf\xe8.env` and a reported secret found in the raw bytes of neither
- WHEN excluded-path filtering runs
- THEN one finding per twin is returned, each with `metadata["file_attribution"] == "ambiguous-file-name"`, the candidates listed in `metadata["file_attribution_candidates"]`, a note in `description`, and its confidence unchanged

#### Scenario: only an excluded twin holds the secret

- GIVEN `conf\xe9.env` holds the secret and is excluded, and the clean `conf\xe8.env` is in scope
- AND gitleaks reports the secret in `conf�.env`
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe8.env`, flagged `ambiguous-file-name`, with only `conf\xe8.env` in its candidates
- AND its note says a file outside the scan shares the name and may hold the secret, and does not name `conf\xe9.env`

#### Scenario: diff scan in which only the unchanged twin holds the secret

- GIVEN `conf\xe9.env` holds the secret and is unchanged, and the clean `conf\xe8.env` is changed
- WHEN `zeppelin scan --changed-since` runs with gitleaks enabled
- THEN one finding is reported, for `conf\xe8.env`, flagged `ambiguous-file-name`, and the classification is RED

### Requirement: lossy-name-ambiguous-display

The confidence of a finding flagged `ambiguous-file-name` SHALL NOT be changed. Terminal and TUI output SHALL mark such a finding `[ambiguous-file]`.

#### Scenario: flagged finding in non-interactive output

- GIVEN two in-scope twins and a secret gitleaks decoded from base64 in one of them
- WHEN `zeppelin scan --non-interactive` runs
- THEN both findings are printed with `[ambiguous-file]` and keep gitleaks' confidence

### Requirement: lossy-name-linear-cost

The candidate index and directory listings SHALL be built once per scan, so the cost grows with findings plus files, not their product.

#### Scenario: many undecodable names in one directory

- GIVEN 300 in-scope files with undecodable names in one directory and one finding reported for each
- WHEN excluded-path filtering runs
- THEN the directory is listed once and each name's report spelling is computed a bounded number of times

### Requirement: lossy-name-never-dropped

Filtering of the working-tree run SHALL never drop a report item whose lossy name has at least one candidate: the item is confirmed in a candidate, or reported against every candidate, flagged. A finding SHALL be unflagged only when its file holds the secret or is the only path with that reported name, so a guess is always flagged. An absolute reported path SHALL also be made relative when the scan root's own name appears in its report spelling.

#### Scenario: every item reaches an in-scope candidate

- GIVEN any set of files sharing the report spelling `conf�.env`, at least one of them in scope, whatever each holds
- AND a report item of the working-tree run under `conf�.env`, on any line
- WHEN excluded-path filtering runs
- THEN at least one finding is returned, only for in-scope files
- AND each returned finding is flagged `ambiguous-file-name` unless its file holds the secret or no other file shares the name

#### Scenario: an excluded twin holding the secret does not hide an encoded in-scope copy

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 3 and excluded `conf\xe8.env` holds it literally on line 1
- AND gitleaks reports the secret under `conf�.env` on lines 1 and 3
- WHEN excluded-path filtering runs
- THEN both items are returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: an excluded twin that gitleaks itself skipped

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1
- AND excluded `conf\xe8.env` holds it literally on line 1 but gitleaks does not report that file (it is or lies behind a symbolic link, or a gitleaks configuration from the org layer mutes it), so gitleaks reports the secret once
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a value on the line after its key beside a muted excluded twin

- GIVEN in-scope `conf\xe9.env` holds a key name and `=` on line 1 and the quoted value on line 2, and excluded `conf\xe8.env` holds the same value on line 1
- AND an allow-list in a gitleaks configuration from the org layer makes gitleaks skip the excluded file's line, so gitleaks reports the value once under `conf�.env`, on line 1
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: a history finding whose secret is gone from the working tree

- GIVEN an item of the history run reported under `conf�.env`, an in-scope `conf\xe9.env` that no longer holds the secret, and an excluded `conf\xe8.env`
- WHEN the history findings are filtered
- THEN the item is returned under the reported name `conf�.env`, with its commit, and is not attributed to either file (see `history-scan`)

#### Scenario: scan root whose name is not valid UTF-8

- GIVEN a scan root named with the bytes `r\xe9po` and gitleaks reporting the absolute path `r�po/app.env` under its parent
- WHEN the report is parsed and filtered
- THEN the finding is returned for `app.env`

### Requirement: history-scan

gitleaks reports history paths relative to the repository top level. The system SHALL rebase them onto the scan root and drop findings outside it, then drop findings whose path matches `context.exclude_patterns`. It SHALL NOT drop a finding because its file is not in `context.files` or not on disk. A lossy name SHALL be kept as reported. Which repositories have no history is in `history-git-failures`.

#### Scenario: secret in a deleted file is reported

- GIVEN a repository where `old/.env` held a token in one commit and was deleted in the next, and an uncommitted `new.env` holds another token
- WHEN scan() is called with scan_history True
- THEN both tokens are reported, `old/.env` with the commit that added it

#### Scenario: exclude patterns apply to history by pattern

- GIVEN deleted files `fixtures/old.env` and `deploy/old.env` held tokens, and `fixtures/**` is excluded
- WHEN scan() is called with scan_history True
- THEN only the `deploy/old.env` history finding is returned

#### Scenario: scan root below the repository top level

- GIVEN the scan root is `service/` and deleted files `service/gone.env` and `other/gone.env` held tokens
- WHEN scan() is called with scan_history True
- THEN one history finding is returned, for `gone.env`

### Requirement: history-deduplication

A history finding SHALL be dropped when a working-tree finding has the same file (compared in report spelling), rule id and matched value: the secret is still there and is reported once, without a commit. A value that differs (a rotated secret), a different rule, or another file SHALL keep the history finding.

#### Scenario: secret still in the working tree is reported once

- GIVEN `config/app.env` holds a committed token that is still in the file
- WHEN scan() is called with scan_history True
- THEN one finding is returned for `config/app.env`, with no commit

#### Scenario: rotated secret

- GIVEN `app.env` held token A in one commit and token B in the next
- WHEN scan() is called with scan_history True
- THEN token B is reported from the working tree and token A from history

### Requirement: history-presentation

A history finding SHALL keep gitleaks' commit SHA in `Finding.commit`, and its description SHALL end with `[found in git history, commit <first 12 characters>; the file and line are as of that commit]`. The terminal table, the plain output and the TUI results table SHALL mark a finding with a commit `[history]`. JSON output carries `commit` as before.

#### Scenario: history finding in non-interactive output

- GIVEN `scan_history = true` and a token only in a deleted `old/.env`
- WHEN `zeppelin scan --non-interactive` runs
- THEN it exits 2 and the line for `old/.env:1` reads `github-pat [history]`, with the match redacted

### Requirement: binary-lookup

The system SHALL accept as the gitleaks binary an absolute path, or a bare command name that it looks up only in the absolute entries of `PATH`, in order. It SHALL NOT search the current directory or relative or empty `PATH` entries, since they resolve against the working directory, usually the scanned repository. A relative path with a directory part SHALL raise `PluginInitError`.

#### Scenario: relative PATH entry is not searched

- GIVEN the scanned repository commits an executable `tools/gitleaks`, `PATH` starts with `tools`, and Zeppelin runs in the repository
- WHEN scan() is called
- THEN the gitleaks found in an absolute `PATH` entry runs and `tools/gitleaks` does not

#### Scenario: relative binary path

- GIVEN `ZEPPELIN_GITLEAKS_BINARY` is `./tools/gitleaks`
- WHEN scan() is called
- THEN `PluginInitError` is raised and nothing is executed

### Requirement: git-lookup

The system SHALL find `git` as `binary-lookup` finds gitleaks, in the absolute `PATH` entries only, for every git command it runs (`gitutil`, so also diff mode, and the gitleaks plugin's preflight and history walk). It SHALL run gitleaks with a `PATH` holding only those entries, so the `git` gitleaks starts is not taken from the scanned repository either.

#### Scenario: planted git

- GIVEN the scanned repository commits an executable `tools/git`, `PATH` starts with `tools`, Zeppelin runs in the repository, and `scan_history` is set
- WHEN the repository is scanned
- THEN `tools/git` is run neither by Zeppelin nor by gitleaks

### Requirement: repository-suppressions-ignored

The system SHALL run gitleaks so that no suppression from the scanned repository applies, in the working-tree and the history run: `--ignore-gitleaks-allow`; `--gitleaks-ignore-path` naming an empty directory; `--config` with gitleaks' built-in rules unless `GITLEAKS_CONFIG` or `GITLEAKS_CONFIG_TOML` is set; and for the history run an empty `--source`, with `GIT_DIR` naming the scan root's git directory. Zeppelin's allow-list is the only way to accept a finding.

#### Scenario: inline gitleaks:allow comment

- GIVEN a line holding a token only gitleaks detects ends with `# gitleaks:allow`, in the working tree or in a commit
- WHEN the repository is scanned, with and without `scan_history`
- THEN the token is reported

#### Scenario: repository .gitleaksignore in the history run

- GIVEN `.gitleaksignore` lists the fingerprints of a token in the history, and the token is gone from the working tree
- WHEN the repository is scanned with `scan_history`
- THEN the token is reported

#### Scenario: repository .gitleaks.toml

- GIVEN `.gitleaks.toml` allow-lists the file holding a token
- WHEN the repository is scanned, with and without `scan_history`
- THEN the token is reported

#### Scenario: gitleaks configuration from a trusted layer

- GIVEN the org layer's `extra_args` is `--config` and the absolute path of a gitleaks configuration that allow-lists that file
- WHEN the repository is scanned
- THEN the token is not reported

#### Scenario: committed -diff attribute

- GIVEN a committed `.gitattributes` marks a since-deleted file holding a token `-diff`
- WHEN the repository is scanned with `scan_history`
- THEN the token is reported

### Requirement: working-tree-ignore-file-unreachable

gitleaks always applies `<source>/.gitleaksignore`. When the scan root has a `.gitleaksignore` of any file type, the working-tree run SHALL use as `--source` a randomly named link to the root in a private temporary directory, with a trailing separator, and SHALL rebase reported paths and fingerprints onto the root; a path outside the link SHALL fail the scan. Otherwise it SHALL scan the root directly and SHALL fail if the file appears before the run ends.

#### Scenario: entries naming the scan root

- GIVEN `.gitleaksignore` holds `<root>/app.py:github-pat:1`, `app.py:github-pat:1` and `./app.py:github-pat:1`, `app.py` holds a token on line 1, and the root's name contains a form feed
- WHEN scan() is called
- THEN the token is reported, as `app.py`, with a fingerprint naming the root

#### Scenario: no ignore file

- GIVEN the scan root has no `.gitleaksignore`
- WHEN scan() is called
- THEN gitleaks runs once, on the root, with no canary run

#### Scenario: ignore file appearing during the run

- GIVEN the scan root has no `.gitleaksignore` when the run starts and has one when it ends
- WHEN scan() is called
- THEN `PluginExecutionError` says the file appeared during the scan

#### Scenario: links inside the tree

- GIVEN the tree holds a symbolic link to a file and one to a directory, both outside the tree and holding a token
- WHEN scan() is called
- THEN nothing is reported, as without the link

### Requirement: working-tree-link-canary

Before using the link, the system SHALL run gitleaks once over a canary directory holding a random token, reached through a link the same way, and SHALL use the link only if gitleaks reports the token under it: a gitleaks that walked nothing through a link must not yield a clean scan.

#### Scenario: gitleaks that cannot walk the link

- GIVEN a gitleaks that scans nothing through a link, and `.gitleaksignore` naming the root
- WHEN scan() is called
- THEN a warning is logged and `working-tree-ignore-fallback` applies

### Requirement: working-tree-ignore-fallback

Where a link cannot be created or the canary fails, the system SHALL scan the root directly and SHALL raise `PluginInitError` before the run when the root's `.gitleaksignore` contains the scan root path (in either slash form) anywhere in its text. The message SHALL name the file and point to `.zeppelin-allow`.

#### Scenario: fallback without links

- GIVEN links cannot be created and `.gitleaksignore` contains the root path, whatever characters the root's name holds
- WHEN scan() is called
- THEN `PluginInitError` names `.gitleaksignore`, and gitleaks is not run

### Requirement: history-git-failures

Only a root with no `.git` in it or any parent (decided without running git), or a repository without commits, SHALL have no history: a warning or info line and the working-tree findings. Any git failure (git missing or refusing the repository, a broken gitdir) SHALL raise `PluginExecutionError` naming what failed. Before the history run the system SHALL run gitleaks' own walk (`git log -p -U0` with its log options) and raise if it fails. gitleaks' log SHALL NOT be read.

#### Scenario: scan root outside a git repository

- GIVEN scan_history True and no `.git` in the scan root or any parent
- WHEN scan() is called
- THEN the working-tree findings are returned and a warning says there is no history to scan

#### Scenario: git refuses a repository owned by another user

- GIVEN scan_history True and git reporting dubious ownership for the repository
- WHEN `zeppelin scan` runs
- THEN it exits 255 with a message that the history was not scanned and that names `safe.directory`

#### Scenario: git not installed, or the gitdir unreachable

- GIVEN scan_history True, a `.git` in the scan root, and no git on PATH or a `.git` file whose gitdir does not exist
- WHEN scan() is called
- THEN `PluginExecutionError` is raised

#### Scenario: damaged object store

- GIVEN a commit or blob object of the history is missing or corrupt, the packfile is missing or corrupt, or a partial clone's remote is gone, so gitleaks exits 0 with an empty report
- WHEN scan() is called, with or without `--log-level fatal` in `extra_args`
- THEN `PluginExecutionError` is raised, not an empty result

#### Scenario: history without text changes

- GIVEN a repository whose commits are empty, add only a binary file or an empty file, or touch only a path gitleaks' configuration allow-lists (gitleaks logs "0 commits scanned")
- WHEN scan() is called
- THEN it completes and returns the working-tree findings

#### Scenario: log options narrow the walk

- GIVEN `extra_args` sets `--log-opts`
- WHEN the walk is checked
- THEN it uses those options in place of the defaults, as gitleaks does

### Requirement: history-not-judged-by-working-tree

A history finding's line number is that of a past commit. An inline allow comment (same line or the line above) SHALL NOT accept a finding with a commit; `.zeppelin-allow` entries by path, match or rule still SHALL. Context adjustments that read the file (structured lowering, file-type handlers that read lines, CSV column assignment) SHALL skip it, and co-occurrence SHALL only pair findings of the same commit.

#### Scenario: inline allow in today's file

- GIVEN `inl.py:2` held a token in one commit and holds a dummy with `# zeppelin: allow(github-pat, ...)` today
- WHEN `zeppelin scan` runs with `scan_history = true`
- THEN the history finding for `inl.py:2` is active and the scan is RED

#### Scenario: allow file entry accepts a history finding

- GIVEN a `.zeppelin-allow` entry with rule_id `github-pat` and path `old/.env`
- WHEN a history finding for `old/.env` is checked
- THEN it is allowed

#### Scenario: today's key name does not boost a history finding

- GIVEN `.env` line 1 is `DB_PASSWORD=...` today and a history finding reports `.env:1`
- WHEN context adjustment runs
- THEN the history finding's confidence is unchanged

### Requirement: history-in-diff-scans

When `context.history_range` is set, the history run and the walk check SHALL cover only that range, passed as the last `--log-opts` so a `--log-opts` in `extra_args` cannot widen it. Its findings are filtered, de-duplicated and marked `[history]` as in a full scan, and are not limited to the diff's changed files.

#### Scenario: secret added and removed within a pull request

- GIVEN commits after `base` that add a token to `app.py` and remove it, and add and delete `gone.env` holding another
- WHEN `zeppelin scan --changed-since base` runs with `scan_history = true`
- THEN both tokens are reported, marked `[history]`, and a token committed before `base` is not

### Requirement: history-shallow-clone-warning

When the repository is a shallow clone (`git rev-parse --is-shallow-repository`), the history scan SHALL still run and SHALL log one warning that it covers only the commits the clone holds, recommending a full fetch (`fetch-depth: 0`). The scan SHALL NOT fail for it.

#### Scenario: depth-1 clone

- GIVEN a `--depth 1` clone of a repository whose older commit held a token
- WHEN scan() is called with scan_history True
- THEN no history finding is returned and exactly one warning names the shallow clone and `fetch-depth: 0`
