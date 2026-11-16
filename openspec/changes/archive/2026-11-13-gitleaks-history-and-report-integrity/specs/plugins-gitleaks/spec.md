## ADDED Requirements

### Requirement: history-scan

gitleaks reports history paths relative to the repository top level. The system SHALL rebase them onto the scan root and drop findings outside it, then drop findings whose path matches `context.exclude_patterns`. It SHALL NOT drop a finding because its file is not in `context.files` or not on disk. A lossy name SHALL be kept as reported. With no git work tree it SHALL log a warning and skip the history run.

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

#### Scenario: scan root outside a git repository

- GIVEN scan_history True and a scan root that is not in a git work tree
- WHEN scan() is called
- THEN the working-tree findings are returned and a warning says there is no history to scan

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

## MODIFIED Requirements

### Requirement: cli-invocation

The system SHALL locate the gitleaks binary via `shutil.which` using the configured binary path (default: "gitleaks").

The system SHALL raise `PluginInitError` (plugin name "gitleaks") with installation guidance when the binary is not found in PATH — the detector cannot start. Under the fatal-plugin-error policy a configured, default-enabled detector that cannot run MUST fail the scan loudly rather than return an empty result that a clean verdict would hide. Operators who do not want secret scanning MUST disable the plugin explicitly (`--disable-plugin gitleaks` or configuration).

The system SHALL invoke `gitleaks detect` with `--source`, `--report-format json`, and `--report-path` pointing to a temporary file.

The system SHALL always run gitleaks over the working tree, with `--no-git`. When `context.scan_history` is True the system SHALL run gitleaks a second time, without `--no-git`, over the git history (see `history-scan`). The history run SHALL add to the working-tree run and never replace it, so files that are not committed are scanned in either case.

The system SHALL append any user-configured `extra_args` to the command.

The system SHALL treat exit code 0 (no findings) and exit code 1 (findings found) as normal completion of each run. What a report must hold after each exit code is specified in `report-parsing`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the exit status is anything other than 0 or 1 — positive codes (gitleaks itself errored) and negative statuses (the process was killed by a signal, e.g. OOM-killed on a large repo) alike. In both cases the scan did not complete.

The error message SHALL name the exit code and which run failed (working tree or git history), and SHALL NOT contain any of gitleaks' stderr or stdout: at debug and trace log levels gitleaks writes matched values there (for example `finding=<value>` on a skipped low-entropy match). Instead the message SHALL name the `gitleaks detect --source <root>` command (with `--no-git` for the working-tree run) for the user to re-run by hand with the configured `extra_args`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess times out (300-second timeout).

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess raises an unexpected error (e.g., the binary is present but not executable).

The system SHALL query the gitleaks version via `gitleaks version` and log it before scanning. Failure to obtain the version string SHALL NOT be fatal (the version is informational only).

Invokes the gitleaks binary via subprocess. A detector that cannot start (binary absent) raises `PluginInitError`; one that started but could not complete (error exit, timeout, unexpected subprocess error) raises `PluginExecutionError`. Both are `FatalPluginError`, which the scanner re-raises and the CLI/TUI translate into a non-zero exit with a one-line message. Only exit 0 and exit 1 are completions.

#### Scenario: binary not installed raises

- GIVEN gitleaks is not found in PATH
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

- GIVEN gitleaks does not complete within 300 seconds
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and a timeout message

#### Scenario: unexpected subprocess error raises

- GIVEN the subprocess raises an OSError (e.g., binary not executable)
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"

#### Scenario: --no-git flag when history disabled

- GIVEN context.scan_history is False
- WHEN scan() is called
- THEN gitleaks detect is invoked once, with --no-git

#### Scenario: --no-git flag absent when history enabled

- GIVEN context.scan_history is True
- WHEN scan() is called
- THEN gitleaks detect is invoked twice: first with --no-git over the working tree, then without --no-git over the git history

#### Scenario: extra_args passed to command

- GIVEN extra_args is configured as ["--config", "custom.toml"]
- WHEN gitleaks detect is invoked
- THEN the command includes "--config" and "custom.toml"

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

An item is malformed when it is not a JSON object or when a field the conversion reads has the wrong JSON type. RuleID and File SHALL be strings; StartLine an integer or null; Entropy a number; Commit, Secret, Match, Description and Fingerprint strings or null. A boolean is not a number. An absent field takes its default (RuleID "unknown", File "", Entropy 0.0, the others empty); null is accepted only where listed and means the same as absent. Such an item SHALL be rejected at conversion, so no later step (placeholder check, logging, output) sees it.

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

#### Scenario: malformed item skipped

- GIVEN a report containing [null, {valid finding}]
- WHEN the report is parsed
- THEN the item is not skipped: `PluginExecutionError` is raised naming index 0, and no finding is returned

#### Scenario: item with a wrong-typed field skipped, others kept

- GIVEN a report with a valid item, then an item that is valid except that one field has the wrong JSON type (for example Secret ["x"], RuleID 7, StartLine "12", Entropy true, File null), then a valid item
- WHEN the report is parsed
- THEN the item is not skipped and the others are not kept: `PluginExecutionError` is raised with the content-free message naming index 1
- AND `zeppelin scan` exits 255

#### Scenario: null in an optional field

- GIVEN an otherwise valid item whose StartLine, Commit, Secret, Match, Description or Fingerprint is null
- WHEN the item is converted
- THEN a Finding is returned with that field at its default (line None, commit None, empty text; a null Secret falls back to Match)

#### Scenario: conversion warning contains no value from the item

- GIVEN a report whose item at index 3 has a distinct marker string in every field (RuleID, File, StartLine, Secret, Match, Author, Email, Message and all others, plus an unknown key whose name is itself a marker) and Entropy null
- WHEN the item fails conversion
- THEN the error names index 3, the exception type, and the type of each known field (for example RuleID=str, StartLine=str, Entropy=NoneType)
- AND no marker appears in the error, in the log, or in the output of `zeppelin scan`

#### Scenario: malformed identifying fields cannot carry content into the warning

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
- AND excluded `conf\xe8.env` holds it literally on line 1 but gitleaks does not report that file (its line carries `gitleaks:allow`, it is or lies behind a symbolic link, or the repository's `.gitleaks.toml` or `.gitleaksignore` mutes it), so gitleaks reports the secret once
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a value on the line after its key beside a muted excluded twin

- GIVEN in-scope `conf\xe9.env` holds a key name and `=` on line 1 and the quoted value on line 2, and excluded `conf\xe8.env` holds the same value on line 1
- AND an allow-list in the repository's `.gitleaks.toml` makes gitleaks skip the excluded file's line, so gitleaks reports the value once under `conf�.env`, on line 1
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
