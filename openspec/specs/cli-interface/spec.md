# CLI: Interface

## Purpose

Defines the command-line interface contract for Zeppelin's `scan`, `baseline`, and `clean` commands. This covers exit codes, output formats, plugin control flags, default path exclusions, allow-list visibility, cache control, and summary output. These are the behaviors a user or CI/CD pipeline relies on when invoking Zeppelin from the command line.

## Requirements

### Requirement: scan-exit-codes

The scan command SHALL exit with code 0 when the repository TLP level is
GREEN (no active findings).

The scan command SHALL exit with code 1 when the repository TLP level is
AMBER (active findings present, but none classify as RED).

The scan command SHALL exit with code 2 when the repository TLP level is
RED (secrets / credentials or payment & cardholder (PCI) data present).

The exit codes follow the standard `0 = ok, 1 = warning, 2 = error`
convention.

The scan, baseline, and clean commands SHALL exit with code 255 when a
`FatalPluginError` aborts the scan (a configured plugin could not start or
could not complete). 255 is deliberately outside the TLP range (0/1/2): a CI
gate configured to tolerate AMBER (exit 1) must not mistake "the scan aborted
and a detector never ran" for "findings present but reviewed". No TLP
classification is produced in this case.

The scan, baseline, clean, interactive, and ui commands SHALL exit with code
255, with a `Configuration error: ...` line on stderr naming the file, when
the org or repo `.zeppelin.toml` cannot be loaded (invalid TOML, or a value
rejected by configuration validation). Nothing is scanned in this case, so no
TLP exit code (0/1/2) is emitted.

The scan command SHALL exit with code 130, after an `Aborted!` line on stderr
and without writing a crash file, when it is interrupted (Ctrl-C, SIGINT)
before it exits. Click's default for an interrupt is 1, which reads as AMBER.

The scan command SHALL exit with code 255, with one line on stderr naming the
error and without a traceback or crash file, when any write or flush of its
output to stdout fails (for example a pipe closed by `head`, or a full disk),
while rendering or when stdout is flushed at exit, and when stdout is closed
(`>&-`). A closed stderr (`2>&-`) does not change the exit code. The scan output on stdout is
then incomplete, so no TLP exit code is given. Click's
`Abort`, `EOFError` and `ClickException` paths SHALL also exit 255
from scan. A usage error of `scan` SHALL exit 255 with the usage message on
stderr — a parameter-parse error (an unknown option, a `PATH` that does not
exist, an invalid option value) as much as one the command raises itself
(conflicting cache flags, `--changed-since` misuse, a target outside the
repository root, paths in two different projects) — so that exit codes 0, 1
and 2 only ever come from a finished scan. `baseline`, `clean`, `interactive`
and `ui` keep Click's default exit 2 for usage errors: those commands emit no
TLP classification, so exit 2 has no second meaning for them.

The exit code SHALL reflect the TLP level regardless of the output format selected.

#### Scenario: GREEN scan exits 0

- GIVEN a repository with no findings
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 0

#### Scenario: AMBER scan exits 1

- GIVEN a repository with a confirmed INFRASTRUCTURE finding and no SECRET / PCI findings
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 1

#### Scenario: RED scan exits 2

- GIVEN a repository with a confirmed SECRET finding
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 2

#### Scenario: fatal plugin error exits 255

- GIVEN a default-enabled plugin that raises `FatalPluginError` (e.g. the gitleaks binary is absent)
- WHEN the user runs `zeppelin scan`
- THEN the process exits with code 255 with a one-line stderr message
- AND no TLP exit code (0/1/2) is emitted

#### Scenario: configuration error exits 255

- GIVEN a repository whose `.zeppelin.toml` contains `[tui] hide_low_trust = "yes"`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the process exits with code 255 with a `Configuration error:` message on stderr naming the file
- AND no TLP exit code (0/1/2) is emitted

#### Scenario: org configuration error exits 255

- GIVEN an `--org-config` directory whose `.zeppelin.toml` contains `scan_history = "false"`
- WHEN the user runs `zeppelin scan`, `zeppelin baseline`, or `zeppelin clean` with `--org-config`
- THEN the process exits with code 255

#### Scenario: interrupted scan exits 130

- GIVEN a scan in progress
- WHEN the user presses Ctrl-C
- THEN the process prints `Aborted!` on stderr and exits with code 130
- AND no crash file is written

#### Scenario: output that cannot be written exits 255

- GIVEN a repository whose full scan exits 2 (RED)
- WHEN the user runs `zeppelin scan --non-interactive` with terminal, JSON or SARIF output and a write to stdout fails: stdout is closed (`>&-`), the disk is full, or the reader of a pipe (`| head -c 100`) exits before the output is written
- THEN the scan exits with code 255, not 1 or 2
- AND stderr holds one error line, no traceback, and no crash file is written

#### Scenario: a reader that exits after the output is written

- GIVEN a repository whose full scan exits 2 (RED) and whose whole output fits in the pipe buffer
- WHEN the user runs `set -o pipefail; zeppelin scan --non-interactive --format json | head -c 5`
- THEN every write succeeds and the scan exits with code 2

#### Scenario: exit code consistent across output formats

- GIVEN a RED scan result
- WHEN the user runs `zeppelin scan --format json` or `zeppelin scan --format sarif`
- THEN the process still exits with code 2

#### Scenario: usage error exits 255

- GIVEN an invalid invocation: a mistyped option, a `PATH` that does not exist, or conflicting flags
- WHEN the user runs `zeppelin scan` with it
- THEN the process exits with code 255 and the usage message on stderr
- AND no TLP exit code (0/1/2) is emitted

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

### Requirement: json-active-by-trust

When `--format json` is used, the top-level `counts` block SHALL include a nested object `active_by_trust` with integer sub-keys `confirmed`, `review`, and `low`, counting active (non-allowed, non-suppressed) findings by trust level. The `active` value SHALL remain the rollup total of all active findings, and the invariant `active == active_by_trust.confirmed + active_by_trust.review + active_by_trust.low` SHALL hold. `active_by_trust` SHALL be emitted immediately after `active` within the `counts` block. The three sub-keys SHALL always be present, even when their value is zero.

This breakdown is additive and applies only to the standard JSON `counts` block. The `counts_by_category` and `counts_by_rule` aggregation blocks SHALL retain their existing `active` / `allowed` / `suppressed` structure unchanged, and the `result-json` format SHALL be unaffected.

#### Scenario: counts includes active_by_trust that sums to active

- GIVEN a scan with 2 active CONFIRMED findings, 1 active REVIEW finding, and 1 active LOW finding
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts.active` is 4
- AND `counts.active_by_trust` is `{"confirmed": 2, "review": 1, "low": 1}`
- AND `counts.active` equals the sum of the `counts.active_by_trust` sub-key values

#### Scenario: active_by_trust sub-keys present and zero when no active findings

- GIVEN a scan with no active findings
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts.active_by_trust` is `{"confirmed": 0, "review": 0, "low": 0}`

#### Scenario: existing JSON keys are unchanged

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts` still contains the integer keys `total`, `active`, `allowed`, and `suppressed` with their existing meanings
- AND `counts_by_category` and `counts_by_rule` still contain only `active`, `allowed`, and `suppressed` sub-keys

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

### Requirement: plugin-control

The scan command SHALL accept `--enable-plugin` and `--disable-plugin` options, each repeatable.

The `ui` command SHALL also accept `--enable-plugin` and `--disable-plugin` options, each repeatable, with the same behavior as the `scan` command.

`--enable-plugin` SHALL add the named plugin to the active set (configuration or defaults).

`--disable-plugin` SHALL remove the named plugin from the active set.

When both are specified, enables are applied before disables.

#### Scenario: enable a non-default plugin

- GIVEN a plugin `test_plugin` that is disabled by default
- WHEN the user runs `zeppelin scan --enable-plugin test_plugin`
- THEN `test_plugin` is included in the active plugin set

#### Scenario: disable a default plugin

- GIVEN a plugin `regex_pii` that is enabled by default
- WHEN the user runs `zeppelin scan --disable-plugin regex_pii`
- THEN `regex_pii` is removed from the active plugin set

#### Scenario: disable all plugins produces GREEN

- GIVEN all default plugins are disabled via repeated `--disable-plugin`
- WHEN the scan runs
- THEN no findings are produced and the result is GREEN

#### Scenario: enable and disable together

- GIVEN `--enable-plugin test_plugin --disable-plugin regex_pii --disable-plugin gitleaks`
- WHEN the scan runs
- THEN the active set contains `test_plugin` but not `regex_pii` or `gitleaks`

#### Scenario: ui command accepts enable-plugin flag

- GIVEN a plugin `test_plugin` that is disabled by default
- WHEN the user runs `zeppelin ui --enable-plugin test_plugin`
- THEN `test_plugin` is included in the active plugin set for the TUI session

#### Scenario: ui command accepts disable-plugin flag

- GIVEN a plugin `regex_pii` that is enabled by default
- WHEN the user runs `zeppelin ui --disable-plugin regex_pii`
- THEN `regex_pii` is removed from the active plugin set for the TUI session

#### Scenario: ui command enable and disable together

- GIVEN `--enable-plugin test_plugin --disable-plugin regex_pii`
- WHEN the user runs `zeppelin ui` with these flags
- THEN the active plugin set contains `test_plugin` but not `regex_pii`

### Requirement: baseline-command

The CLI SHALL provide a `baseline` subcommand that adds all current findings to `.zeppelin-allow`.

The `--reason` option SHALL be mandatory. The command SHALL fail if `--reason` is not provided. It SHALL fail with a usage error, before scanning and without writing anything, if the reason is empty or only whitespace: the allow-list engine skips an entry with such a reason (see `entry-validity` in `pipeline-allow-list`), so the written entries would suppress nothing.

The `--dry-run` flag SHALL preview entries without modifying `.zeppelin-allow`.

The `--min-confidence` option SHALL filter findings to only baseline those at or above the specified confidence level.

The baseline command SHALL skip findings already covered by existing entries in `.zeppelin-allow`.

The baseline command SHALL produce valid TOML in `.zeppelin-allow`. Each written entry SHALL round-trip: `rule_id`, `match` and `reason` read back exactly as written for any value, including multi-line matches and values containing control characters (see `pipeline-allow-list` file-writing). Entries written by baseline carry no `path`, so they apply repository-wide.

#### Rule: a symlinked allow file is not written

A root `.zeppelin-allow` that is a symbolic link, whatever it points to, is not an allow file: the command SHALL refuse before scanning as it does for any file that is not one, with the same line and exit code and nothing written (`file-writing` in `pipeline-allow-list`).

#### Scenario: reason is required

- GIVEN the user runs `zeppelin baseline` without `--reason`
- THEN the command fails with a non-zero exit code

#### Scenario: blank reason is refused

- GIVEN the user runs `zeppelin baseline --reason "   "`
- THEN the command fails with a usage error
- AND `.zeppelin-allow` is not created or modified

#### Scenario: dry-run does not write file

- GIVEN findings exist
- WHEN the user runs `zeppelin baseline --reason "test" --dry-run`
- THEN `.zeppelin-allow` is not created or modified
- AND the output contains "DRY RUN"

#### Scenario: dry-run lists entries

- GIVEN findings exist
- WHEN the user runs `zeppelin baseline --reason "test" --dry-run`
- THEN the output lists the findings that would be baselined

#### Scenario: writes valid TOML allow file

- GIVEN findings exist
- WHEN the user runs `zeppelin baseline --reason "Initial baseline"`
- THEN `.zeppelin-allow` is created with valid TOML containing `[[allow]]` entries with `rule_id`, `match`, and `reason`

#### Scenario: skips already-allowed findings

- GIVEN a finding that is already allow-listed
- WHEN the baseline command runs
- THEN that finding is not written to `.zeppelin-allow` again

#### Scenario: idempotent on repeated runs

- GIVEN `.zeppelin-allow` already contains entries from a prior baseline
- WHEN the user runs baseline again with the same findings
- THEN no duplicate entries are added

#### Scenario: no findings exits cleanly

- GIVEN a scan produces no findings
- WHEN the user runs `zeppelin baseline --reason "test"`
- THEN the command exits 0 with "No new findings" message

#### Scenario: min-confidence filters low findings

- GIVEN findings at confidence 0.95 and 0.60
- WHEN the user runs `zeppelin baseline --reason "test" --min-confidence 0.9`
- THEN only the 0.95 confidence finding is baselined

#### Scenario: special characters in reason produce valid TOML

- GIVEN a reason containing quotes and backslashes
- WHEN the user runs `zeppelin baseline --reason <that reason>`
- THEN the resulting `.zeppelin-allow` file is valid TOML with the reason preserved exactly

#### Scenario: multi-line match round-trips

- GIVEN the repository contains a PEM private key, so the finding's match spans several lines (LF or CRLF)
- WHEN the user runs `zeppelin baseline --reason "onboarding"`
- THEN `.zeppelin-allow` is valid TOML whose entry `match` equals the finding's match exactly
- AND a subsequent scan reports the finding as allowed
- AND running baseline again adds no entries

#### Scenario: control characters in a file-name match round-trip

- GIVEN a keystore file whose name contains a control character, so the `binary-keystore` match is that file path
- WHEN the user runs `zeppelin baseline`
- THEN `.zeppelin-allow` is valid TOML and a subsequent scan reports the finding as allowed

#### Scenario: multiple findings all written

- GIVEN multiple findings from the scan
- WHEN the user runs `zeppelin baseline --reason "bulk baseline"`
- THEN all findings are written as separate `[[allow]]` entries

#### Scenario: already covered count is reported

- GIVEN some findings are already in `.zeppelin-allow`
- WHEN the user runs baseline and some are new
- THEN the output reports how many were already covered

### Requirement: clean-command

The CLI SHALL provide a `clean` subcommand that housekeeps `.zeppelin-allow` files under a path argument defaulting to the current directory.

By default the command SHALL remove duplicate, subsumed, invalid, and stale entries as defined by the allow-cleanup capability, and write the result to the affected `.zeppelin-allow` files.

The command SHALL accept:

- `--dry-run` — report what would be removed and write nothing. This covers the scan cache as well as the allow files: where a team has committed `.zeppelin-cache.json` (possible, though not recommended), a preview run that rewrote it would dirty a tracked file.
- `--no-cache` and `--refresh-cache` — cache control with the same meaning as on `scan`, and mutually exclusive with each other. Staleness is judged from scan results, so a user who suspects the cache is misleading needs an in-command remedy rather than a separate priming run that may not resolve the same root or config hash. `clean` SHALL NOT accept `--cache-readonly`: it needs no user-facing flag for that mode, because `--dry-run` already selects read-only internally so a preview reads the same cache as the run it previews without writing to it.
- `--org-config PATH` — directory containing org-level `.zeppelin.toml` and `.zeppelin-allow`, matching the option on `scan` and `baseline`. When given, org-level entries may act as subsumers of repo-level entries, per `pipeline-allow-cleanup`'s `cleanup-org-subsumption`. The directory is otherwise read-only: cleanup never writes to `.zeppelin-allow` or `.zeppelin.toml` inside it.
- `--verbose` / `-v` — enable verbose logging, matching the other subcommands.

The command SHALL NOT accept plugin-selection flags. Narrowing the plugin set for a run that deletes suppressions is the failure mode `cleanup-stale-requires-trustworthy-scan` exists to prevent — including the org-narrowed case `cleanup-stale-requires-trustworthy-scan` now also covers.

Without `--org-config`, cleanup considers repo-level entries only, per `cleanup-repo-scope-only`, exactly as before this option existed.

The command SHALL only ever remove entries. It has no flag that creates, widens, or relocates an allow entry.

The path argument SHALL be an existing directory. A path that does not exist, or that is a file, SHALL be a usage error. Cleanup operates on the allow files under a root, so a single file names nothing it can act on.

The command SHALL resolve a project root from the path argument and anchor both allow-file discovery and its scan to that root, and SHALL report the root it resolved. Resolution is:

- When the path is inside a git working tree: the nearest ancestor of the path containing a `.zeppelin.toml`, searching upward **no further than the git top level**; if none is found, the git top level itself.
- Otherwise: the path itself.

`.zeppelin.toml` takes precedence over the git top level because configuration is loaded from `<root>/.zeppelin.toml` only. In a monorepo where a subdirectory is its own Zeppelin project, resolving to the git root would load the wrong configuration and put finding paths in a different frame from that subdirectory's allow entries — deleting all of them as stale.

The upward search SHALL NOT cross the git top level, and SHALL NOT walk upward at all outside a git working tree. An unbounded walk would let a `.zeppelin.toml` in a parent directory — a home directory, say — become the root, at which point cleanup would scan that whole tree and rewrite the allow files of every unrelated repository beneath it.

Allow entry `path` values are relative to the scan root, so scanning a subdirectory would produce finding paths that no entry written against the repository root can match — every such entry would read as stale and be deleted. Anchoring to the repository root keeps entry paths and finding paths in the same frame of reference regardless of which directory the command is invoked from.

This resolution is specific to `clean` and SHALL NOT change the existing project-root detection used by `scan`, which returns a directory target unchanged. `.zeppelin-allow` SHALL NOT be treated as a root marker for this purpose, even though the existing detection counts it as one: a subdirectory holding an allow file is the ordinary case this rule exists to correct, not evidence that the subdirectory is a project.

The path argument locates the repository; it does not bound the operation. Cleanup considers and may rewrite every `.zeppelin-allow` file under the resolved root, including files outside the path argument. The report SHALL name the resolved root so this is visible before any write, and `--dry-run` shows the full set of affected files.

The command SHALL run a full scan to support stale detection, using the scan cache where valid. It SHALL resolve configuration exactly as the `scan` command does, so its view of the repository matches the team's normal scan.

The command SHALL exit 0 when it completes, including when it removes nothing, when `--dry-run` is given, and when stale removal is skipped. It SHALL exit 1 on a failed rewrite, 255 on a configuration error (as `scan-exit-codes` requires), 2 on a usage error — mutually exclusive cache flags, or a `PATH` that does not exist or is not a directory, all reported before any scanning starts — and 255 when a `FatalPluginError` aborts its scan, matching `scan` and `baseline` so a CI gate reading 255 as "a detector never ran" treats `clean` the same way. Cleanup reports maintenance state, not repository classification, so it SHALL NOT use the TLP-based exit codes of `scan`.

The command SHALL apply its removals **before** emitting the report, and the report SHALL describe what actually happened rather than what was planned. A file whose rewrite failed SHALL be named, its entries SHALL NOT be listed as removed, and the command SHALL exit non-zero. Emitting the report first would make the only audit trail of a destructive run claim removals that a read-only file or mount silently prevented.

Under `--dry-run` no write is attempted and the report describes what would be removed.

The command SHALL write its report to standard output as plain text. It SHALL NOT present an interactive interface.

#### Scenario: default run removes noise and writes files

- GIVEN `.zeppelin-allow` files containing a duplicate entry and a stale entry
- WHEN the user runs `zeppelin clean`
- THEN both entries are removed from the allow files
- AND the command exits 0

#### Scenario: dry-run writes nothing

- GIVEN `.zeppelin-allow` files containing removable entries
- WHEN the user runs `zeppelin clean --dry-run`
- THEN every `.zeppelin-allow` file is byte-for-byte unchanged
- AND the report lists the entries that would be removed
- AND the command exits 0

#### Scenario: dry-run does not write the cache

- GIVEN a repository with no scan cache file
- WHEN the user runs `zeppelin clean --dry-run`
- THEN no cache file is created

#### Scenario: dry-run leaves an existing cache untouched

- GIVEN a repository with an existing scan cache file
- WHEN the user runs `zeppelin clean --dry-run`
- THEN that file is byte-for-byte unchanged

#### Scenario: nothing to remove exits cleanly

- GIVEN allow files with no duplicate, subsumed, invalid, or stale entries
- WHEN the user runs `zeppelin clean`
- THEN the report states that nothing was removed
- AND the command exits 0

#### Scenario: no allow files present

- GIVEN no `.zeppelin-allow` file exists under the path
- WHEN the user runs `zeppelin clean`
- THEN the report states that no allow files were found
- AND the command exits 0

#### Scenario: exit code is not TLP-based

- GIVEN the repository contains active RED findings
- WHEN the user runs `zeppelin clean`
- THEN the command exits 0

#### Scenario: fatal plugin error exits 255

- GIVEN a configured plugin cannot start
- WHEN the user runs `zeppelin clean`
- THEN the command exits 255
- AND no allow file is modified

#### Scenario: cache flags are mutually exclusive

- WHEN the user runs `zeppelin clean --no-cache --refresh-cache`
- THEN the command exits 2 before any scanning starts
- AND no allow file is modified

#### Scenario: nonexistent path is a usage error

- WHEN the user runs `zeppelin clean /does/not/exist`
- THEN the command exits 2
- AND no scanning starts

#### Scenario: a file path is a usage error

- WHEN the user runs `zeppelin clean src/app.py`
- THEN the command exits 2
- AND no allow file is modified

#### Scenario: no entry is ever created

- GIVEN entries with the same `rule_id` and `match` scoped to three directories
- AND each entry covers a current finding in its own directory
- WHEN the user runs `zeppelin clean`
- THEN the three entries are retained
- AND no repository-wide entry is created

#### Scenario: invoked from a subdirectory anchors to the git root

- GIVEN a git repository whose root holds a `.zeppelin-allow` with an entry scoped to `services/api/tests/`
- WHEN the user runs `zeppelin clean services/api`
- THEN the resolved root is the git repository root, not `services/api`
- AND the entry is not removed as stale
- AND the report names the resolved root

#### Scenario: subdirectory holding its own allow file still resolves to the git root

- GIVEN a git repository containing `services/api/.zeppelin-allow`
- WHEN the user runs `zeppelin clean services/api`
- THEN the resolved root is the git repository root
- AND the presence of `.zeppelin-allow` in `services/api` does not make it the root

#### Scenario: outside a git working tree the path itself is the root

- GIVEN a directory tree that is not a git working tree, with `.zeppelin.toml` at its top
- WHEN the user runs `zeppelin clean` from a subdirectory
- THEN the resolved root is that subdirectory
- AND no directory above it is scanned or rewritten

#### Scenario: the upward search stops at the git top level

- GIVEN a `.zeppelin.toml` in a directory *above* a git repository, and none inside it
- WHEN the user runs `zeppelin clean` inside that repository
- THEN the resolved root is the git top level
- AND no allow file outside that repository is read or rewritten

#### Scenario: a subdirectory that is its own project resolves to itself

- GIVEN a git repository containing `services/api/.zeppelin.toml` and `services/api/.zeppelin-allow` with an entry scoped to `src/config.py`
- WHEN the user runs `zeppelin clean services/api`
- THEN the resolved root is `services/api`, not the git root
- AND the configuration loaded is `services/api/.zeppelin.toml`
- AND the entry is not removed as stale

#### Scenario: org-config flag is accepted

- GIVEN an org config directory containing `.zeppelin.toml` and `.zeppelin-allow`
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the command runs, considering org-level entries as candidate subsumers of repo-level entries
- AND the command exits 0

### Requirement: clean-report-output

The report SHALL group removed entries by reason — invalid, duplicate, subsumed, org-subsumed, stale, the classification order of `cleanup-scope-preservation` — and SHALL identify each removed entry by its `rule_id`, its redacted matched value, and the `.zeppelin-allow` file it came from.

Matched values SHALL be redacted using the same convention as other report surfaces. Cleanup output reaches terminals and CI logs, which are not an appropriate place to reprint secrets and PII in full.

For a subsumed removal, the report SHALL name the retained repo-level entry that covers it. For an org-subsumed removal, the report SHALL name the covering org entry's `rule_id`, redacted `match`, and `path`, SHALL state that it came from the org allow list, and SHALL state that the finding's suppression is now conditional on `--org-config` being supplied on future runs — a plain `zeppelin scan` or a `clean` run that omits the flag no longer has anything suppressing that finding.

The report SHALL state the number of entries retained.

When stale removal was skipped, the report SHALL name which of the refusal reasons applied and state what the user must do to make stale evaluation possible. For an anomalously absent plugin it SHALL name the plugins and why each was absent — including a plugin dropped only because `--org-config` narrowed `plugins.enabled` for this run, or one the org config set some other option for that the repository's own configuration does not independently set. For an org-contributed `exclude_paths` pattern it SHALL name the pattern(s) responsible. For an org-contributed `structured_pii.false_positive_hints` term it SHALL name the term(s) responsible. For an empty scan it SHALL distinguish no plugin having run, the scan having produced no findings, and findings not having been retained — an unqualified "skipped" leaves the user unable to tell a misconfiguration from an empty repository.

When stale entries were evaluated while some plugins were not enabled by the project's configuration, the report SHALL name those plugins, so the user can see the basis on which staleness was judged.

When a `.zeppelin-allow` file could not be parsed, the report SHALL name the file and the parse error, and state that the file was left unchanged. When `--org-config` is supplied and its `.zeppelin-allow` file could not be parsed, the report SHALL name that file and the parse error, and state that no org entry from it was used as a subsumer — unconditionally, including when the resolved root holds no repo-level `.zeppelin-allow` file at all: the org config's own failure is not contingent on whether the repository has anything else to report.

#### Scenario: removals are grouped by reason

- GIVEN allow files containing a duplicate, a subsumed entry, and a stale entry
- WHEN the user runs `zeppelin clean`
- THEN the report lists each removal under its reason heading

#### Scenario: matched values are redacted

- GIVEN a removed entry with `match` "123456782"
- WHEN the user runs `zeppelin clean`
- THEN the report shows a redacted form of the value, not "123456782"

#### Scenario: subsumed removal names its covering entry

- GIVEN a path-scoped entry subsumed by a root entry
- WHEN the user runs `zeppelin clean`
- THEN the report names the root `.zeppelin-allow` as the covering entry

#### Scenario: org-subsumed removal names its covering org entry

- GIVEN a repo-level entry subsumed by an org-level entry
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report names the org entry's `rule_id` and `path` as the covering entry
- AND states that it came from the org allow list
- AND states that suppression is now conditional on `--org-config` being supplied on future runs

#### Scenario: skipped stale removal is reported with the responsible plugins

- GIVEN a plugin raises an error during the scan
- WHEN the user runs `zeppelin clean`
- THEN the report states stale removal was skipped and names that plugin

#### Scenario: skipped stale removal names the org-added exclude pattern

- GIVEN an org config directory whose `.zeppelin.toml` sets `exclude_paths = ["vendor/"]`
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report states stale removal was skipped and names `vendor/` as the responsible pattern

#### Scenario: skipped stale removal names the org-added structured_pii hint term

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.structured_pii] false_positive_hints = ["acme"]`
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report states stale removal was skipped and names `structured_pii` and `acme`

#### Scenario: skipped stale removal names a plugin whose other option the org config set

- GIVEN an org config directory whose `.zeppelin.toml` sets `[plugins.regex_pii] enabled_detectors = ["bsn"]`
- AND the repository's own `.zeppelin.toml` does not set `enabled_detectors` for `regex_pii`
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report states stale removal was skipped and names `regex_pii`

#### Scenario: plugins not enabled by configuration are named

- GIVEN the project's configuration does not enable a plugin
- WHEN the user runs `zeppelin clean`
- THEN stale entries are evaluated
- AND the report names that plugin as not enabled

#### Scenario: an empty enabled plugin set is reported as no plugin having run

- GIVEN configuration that enables no plugin at all
- WHEN the user runs `zeppelin clean`
- THEN no entry is removed as stale
- AND every allow file still exists
- AND the report states that no plugin ran

#### Scenario: unparseable allow file is reported

- GIVEN a `.zeppelin-allow` file containing invalid TOML
- WHEN the user runs `zeppelin clean`
- THEN the report names the file and the parse error
- AND states the file was left unchanged

#### Scenario: unparseable org allow file is named in the report

- GIVEN an org config directory whose `.zeppelin-allow` contains invalid TOML
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report names that file and the parse error
- AND states that no org entry from it was used as a subsumer

#### Scenario: an unparseable org allow file is named even when the repository has no allow files of its own

- GIVEN a resolved root with no repo-level `.zeppelin-allow` file at all
- AND an org config directory whose `.zeppelin-allow` contains invalid TOML
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the report states that no allow files were found
- AND the report also names the org file and the parse error

#### Scenario: a failed rewrite is reported and not claimed as removed

- GIVEN a `.zeppelin-allow` file that cannot be written
- AND it contains an entry cleanup would remove
- WHEN the user runs `zeppelin clean`
- THEN the report names that file as failed
- AND does not list its entry among the removals
- AND the command exits non-zero

### Requirement: default-excludes

The system SHALL exclude `.git/`, `.venv/`, `venv/`, `node_modules/`, and `__pycache__/` from scanning by default.

The system SHALL also leave a `.zeppelin-allow` or `.zeppelin-cache.json` file out of the scan by default, but only when it is what its name says (`zeppelin-named-files` in `pipeline-scanning`); any other file with one of those names is scanned.

The `--no-default-excludes` flag SHALL disable all default path exclusions, causing the scanner to process every file.

#### Scenario: default excludes are active

- GIVEN a repository with `.git/`, `.venv/`, and `node_modules/` directories
- WHEN the user runs `zeppelin scan` without `--no-default-excludes`
- THEN files in those directories are not scanned

#### Scenario: --no-default-excludes disables exclusions

- GIVEN a repository with `.git/` and `.venv/` directories
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN the scanner configuration has `use_default_excludes` set to False

#### Scenario: a file named like an allow file that is not one turns the scan RED

- GIVEN a repository whose only content is `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the findings are listed under `sub/.zeppelin-allow` and the exit code is 2

#### Scenario: --no-default-excludes scans a real allow file

- GIVEN a repository whose `.zeppelin-allow` is an allow file with a match value a detector reports
- WHEN the user runs `zeppelin scan --no-default-excludes`
- THEN findings are reported in `.zeppelin-allow`

### Requirement: show-allowed

The `--show-allowed` flag SHALL include allow-listed findings in the scan output.

Without `--show-allowed`, allow-listed findings SHALL be hidden from the findings table but still counted in the summary.

Allow-listed findings SHALL be tagged with `[accepted]` when displayed.

Active (non-allowed) findings SHALL never carry the `[accepted]` tag.

#### Scenario: allowed findings hidden by default in plain output

- GIVEN an allow-listed finding
- WHEN the user runs `zeppelin scan --non-interactive` without `--show-allowed`
- THEN the finding is not shown in the output

#### Scenario: allowed findings shown with flag in plain output

- GIVEN an allow-listed finding
- WHEN the user runs `zeppelin scan --non-interactive --show-allowed`
- THEN the finding appears with `[accepted]` tag

#### Scenario: allowed findings hidden by default in rich output

- GIVEN an allow-listed finding
- WHEN the user runs `zeppelin scan` without `--show-allowed`
- THEN the finding is not shown in the table

#### Scenario: allowed findings shown with flag in rich output

- GIVEN an allow-listed finding
- WHEN the user runs `zeppelin scan --show-allowed`
- THEN the finding appears with `[accepted]` tag

#### Scenario: active findings always shown regardless of flag

- GIVEN an active (non-allowed) finding
- WHEN the user runs `zeppelin scan` with or without `--show-allowed`
- THEN the active finding is always present in the output

#### Scenario: accepted tag not on active findings

- GIVEN only active (non-allowed) findings
- WHEN the user runs `zeppelin scan --show-allowed`
- THEN no `[accepted]` tag appears in the output

#### Scenario: mixed active and allowed findings

- GIVEN both active and allowed findings
- WHEN the user runs `zeppelin scan --show-allowed`
- THEN active findings appear without tags and allowed findings appear with `[accepted]`

### Requirement: cache-control

The `--no-cache` flag SHALL disable the scan cache entirely, forcing a full scan.

The `--cache-readonly` flag SHALL allow reading from cache but prevent writing to it.

The `--refresh-cache` flag SHALL force a full rescan that overwrites the cache: the scanner runs with cache mode "refresh" (no lookups served, fresh results written back). This is the recovery path for poisoned or stale cache entries, which `--no-cache` cannot repair because mode "off" never writes.

The flags `--no-cache`, `--cache-readonly`, and `--refresh-cache` SHALL be mutually exclusive: specifying more than one SHALL fail with a usage error before any scanning
starts — exit code 255 for `scan`, whose exit codes 0/1/2 are TLP
classifications, and Click's default exit code 2 for `clean`, which emits no
TLP classification. (Previously `--no-cache --cache-readonly` was accepted with silent `--no-cache` precedence; that contradictory combination now fails loudly.)

These flags are defined for the `scan` command. The `clean` command accepts `--no-cache` and `--refresh-cache` with the same meaning and keeps Click's default exit-code-2 usage error, and does not accept `--cache-readonly`.

The default cache behavior SHALL follow the project configuration.

#### Scenario: --no-cache forces full scan

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --no-cache`
- THEN the scanner runs with cache mode "off"

#### Scenario: --cache-readonly reads but does not write

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --cache-readonly`
- THEN the scanner runs with cache mode "read-only"

#### Scenario: --refresh-cache rescans and rewrites

- GIVEN a previous cached scan exists
- WHEN the user runs `zeppelin scan --refresh-cache`
- THEN the scanner runs with cache mode "refresh"

#### Scenario: conflicting cache flags fail with usage error

- GIVEN the user runs `zeppelin scan --no-cache --refresh-cache`
- WHEN the command is invoked
- THEN it exits with code 255 and a usage error naming the conflicting flags
- AND no scan is performed

#### Scenario: default cache follows config

- GIVEN no cache flags are specified
- WHEN the user runs `zeppelin scan`
- THEN the scanner runs with the cache mode from project configuration

### Requirement: verbose-flag

The system SHALL accept a `--verbose` or `-v` flag on the `scan` command.

The system SHALL set the logging level to DEBUG when `--verbose` is specified. Without it, the logging level is WARNING.

The system SHALL add a "Plugin" column to the terminal findings table when `--verbose` is specified. This column displays the plugin name (e.g., "regex_pii", "infrastructure") that produced each finding.

The system SHALL append the plugin name in brackets to each finding line in non-interactive mode when `--verbose` is specified.

The system SHALL also accept `--verbose` / `-v` on the `baseline` and `clean` commands.

The `--verbose` / `-v` flag enables detailed diagnostic output for debugging scan behavior.

#### Scenario: verbose enables DEBUG logging

- GIVEN the user runs `zeppelin scan --verbose`
- WHEN the scan runs
- THEN the logging level is DEBUG and diagnostic messages are visible

#### Scenario: verbose adds Plugin column in rich output

- GIVEN findings from multiple plugins
- WHEN the user runs `zeppelin scan --verbose`
- THEN the findings table includes a "Plugin" column

#### Scenario: verbose adds plugin name in plain output

- GIVEN a finding from plugin "regex_pii"
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN the finding line ends with `[regex_pii]`

#### Scenario: default output has no Plugin column

- GIVEN findings from multiple plugins
- WHEN the user runs `zeppelin scan` without `--verbose`
- THEN the findings table does not include a "Plugin" column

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

### Requirement: summary-output

The scan command SHALL print a summary line at the end of output in all terminal modes.

The summary SHALL include the TLP level and counts for active, accepted, and suppressed findings.

The summary SHALL appear after the findings table, not before it.

The summary SHALL appear even when there are no findings.

#### Scenario: summary after findings in plain output

- GIVEN a scan with findings
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the TLP summary line appears after the findings listing

#### Scenario: summary after findings in rich output

- GIVEN a scan with findings
- WHEN the user runs `zeppelin scan`
- THEN the TLP summary line appears after the findings table

#### Scenario: summary present on clean scan (plain)

- GIVEN a scan with no findings
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the summary still shows "TLP: GREEN" and "0 active"

#### Scenario: summary present on clean scan (rich)

- GIVEN a scan with no findings
- WHEN the user runs `zeppelin scan`
- THEN the summary still shows "TLP:" and "GREEN"

#### Scenario: summary counts are accurate

- GIVEN a scan with 1 active finding, 1 allowed finding, and 1 suppressed finding
- WHEN the user views the summary
- THEN it reports "1 active, 1 accepted, 1 suppressed"

### Requirement: allowlist-parse-error-warnings

The CLI SHALL warn users when `.zeppelin-allow` files fail to parse, since broken allow-list files affect which findings are marked as allowed.

The system SHALL print a warning to stderr for each `.zeppelin-allow` file that fails to parse during scanning.

The system SHALL include the file path in the warning message.

#### Scenario: CLI warns on unparseable allow-list file

- **WHEN** a non-interactive scan encounters a `.zeppelin-allow` file with invalid TOML
- **THEN** a warning is printed to stderr that includes the file path

#### Scenario: no warning when all allow-list files are valid

- **WHEN** all `.zeppelin-allow` files under the scan root contain valid TOML
- **THEN** no allow-list parse warnings are printed

#### Scenario: valid entries still loaded despite one broken file

- **WHEN** one `.zeppelin-allow` file fails to parse and another is valid
- **THEN** a warning is printed for the broken file
- **AND** entries from the valid file are applied normally

### Requirement: unhandled-exception-exit
On any unhandled exception in a CLI command, the system SHALL exit with code 255 and print a user-friendly message to stderr. The raw Python traceback SHALL NOT be printed to stderr; it SHALL be written to a crash file instead.

255 is outside the TLP range (0/1/2), as in `scan-exit-codes`: a crashed scan produced no TLP classification, and exit 1 would read as AMBER to a CI gate that tolerates AMBER.

#### Scenario: Unhandled exception in CLI command prints friendly message
- **WHEN** a CLI command raises an unhandled exception
- **THEN** the process SHALL print a one-line error summary and crash file path to stderr
- **AND** the process SHALL exit with code 255
- **AND** no raw Python traceback SHALL appear on stderr

#### Scenario: Exception inside a scan exits 255
- **GIVEN** an exception that escapes the scanner during `zeppelin scan --non-interactive`
- **WHEN** the crash handler reports it
- **THEN** the process SHALL exit with code 255, not 1

#### Scenario: Unhandled exception in CLI command writes crash file
- **WHEN** a CLI command raises an unhandled exception
- **THEN** the system SHALL write a crash file as defined in the `crash-handler` capability
- **AND** the stderr message SHALL include the full path to that crash file

### Requirement: unhandled-exception-tui-exit
On any unhandled exception in the TUI, the system SHALL restore the terminal, print a user-friendly message to stderr, and exit with code 255.

When the `tui` extra is not installed, the `interactive` and `ui` commands SHALL print a line on stderr naming the extra and how to install it, and exit with code 255.

#### Scenario: TUI crash restores terminal before printing message
- **WHEN** an unhandled exception terminates the TUI
- **THEN** the terminal SHALL be in its normal (non-alternate-screen) state when the crash message is printed
- **AND** the message SHALL be legible to the user without any terminal reset required

#### Scenario: TUI crash exits with code 255
- **WHEN** an unhandled exception terminates the TUI
- **THEN** the process SHALL exit with code 255

#### Scenario: TUI extra not installed
- **GIVEN** an installation without the `tui` extra
- **WHEN** the user runs `zeppelin interactive` or `zeppelin ui`
- **THEN** the process SHALL print `pip install "zeppelin[tui]"` guidance on stderr
- **AND** the process SHALL exit with code 255

### Requirement: version-flag
`zeppelin --version` SHALL print `zeppelin, version <version>` to stdout and exit with code 0, without writing a crash file.

`<version>` SHALL be the package's resolved `zeppelin.__version__`. The version SHALL be looked up from distribution metadata exactly once, in `zeppelin/__init__.py`, under the distribution name published as `[project].name` in `pyproject.toml` (`zeppelin-scanner`), which differs from the import package and command name (`zeppelin`). The `--version` flag, SARIF `tool.driver.version`, result JSON `zeppelin_version` and the crash file SHALL all report that same value rather than performing their own lookups.

When the distribution metadata is absent (running from a source tree that was never installed), `__version__` SHALL be `0.0.0` and `--version` SHALL report it rather than fail.

#### Scenario: Installed package reports its version
- **GIVEN** Zeppelin installed from a wheel or as an editable install
- **WHEN** the user runs `zeppelin --version`
- **THEN** stdout is `zeppelin, version <installed version>`
- **AND** the process exits with code 0
- **AND** no crash file is written

#### Scenario: Source tree without distribution metadata
- **GIVEN** the `zeppelin` package is importable but no `zeppelin-scanner` distribution metadata is present
- **WHEN** the user runs the CLI entry point with `--version`
- **THEN** stdout is `zeppelin, version 0.0.0`
- **AND** the process exits with code 0

#### Scenario: Distribution renamed
- **GIVEN** `[project].name` in `pyproject.toml` is changed
- **WHEN** the test suite runs
- **THEN** a test fails until the single metadata lookup uses the new name

### Requirement: org-config-flag-scan

The scan command SHALL accept an `--org-config <path>` option that specifies a directory containing org-level configuration (`.zeppelin.toml` and `.zeppelin-allow`).

#### Scenario: scan with org config

- GIVEN a directory `/tmp/org-config` containing `.zeppelin.toml` and `.zeppelin-allow`
- WHEN the user runs `zeppelin scan --org-config /tmp/org-config`
- THEN the org config is merged with local config per the merge rules in `shared-config`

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

### Requirement: timing-output

The scan command SHALL accept an opt-in `--timing` flag. When `--timing` is absent, output across every format SHALL be byte-for-byte unchanged from current behavior. `--timing` surfaces the scan timing data the pipeline already produces (`ScanResult.timings`, `ScanResult.phase_timings`, and `ScanResult.total_seconds`) in two formats: `terminal` and `result-json`. `--format json` and `--format sarif` SHALL NOT include timing data under any circumstances — timing is run-level diagnostics, not finding data.

**Terminal + `--timing`:** after the normal scan output, the system SHALL print a timing summary listing each plugin that executed `scan()` this run, its wall-clock seconds and its percentage of `total_seconds`, sorted by seconds descending, followed by the total. Plugins that did not execute `scan()` (fully served from cache, or not loaded) SHALL be shown distinctly as `cached/not run` rather than omitted or shown as zero, so an absent timing is not read as "instant". The summary SHALL include a one-line hint that `--no-cache` produces timings for every plugin. The summary SHALL additionally present a scan-phase breakdown listing each executed pipeline phase (`discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, `classification`) with its wall-clock seconds and percentage of `total_seconds`, ordered by the canonical pipeline sequence (not by duration). A phase that did not execute (e.g. `discovery` in single-file mode) SHALL be shown distinctly (e.g. `n/a`) rather than as zero.

**`result-json` + `--timing`:** the payload SHALL gain a top-level `timing` object with `total_seconds` (number), `plugins` (object mapping plugin name to elapsed seconds for plugins that executed), and `phases` (object mapping executed pipeline phase name to elapsed seconds). This block SHALL be present only when `--timing` is passed and SHALL sit alongside the existing repository-summary metadata without removing or altering any existing field.

Timing output is diagnostic only and SHALL NOT change the exit code, the TLP classification, or any finding data.

#### Scenario: terminal timing table shown only with the flag

- GIVEN any scan
- WHEN the user runs `zeppelin scan --timing` (terminal format)
- THEN after the normal output a timing summary lists each executed plugin with its seconds and percentage of the total, sorted descending, plus the total elapsed
- AND running the same scan without `--timing` produces no timing summary

#### Scenario: cached plugins are shown as not timed, with a hint

- GIVEN a scan where some plugins are fully served from cache (their `scan()` did not run)
- WHEN the user runs `zeppelin scan --timing`
- THEN the cached plugins appear in the summary marked as `cached/not run` (not omitted, not shown as 0.000s)
- AND the summary includes a hint to re-run with `--no-cache` to time every plugin

#### Scenario: terminal summary shows the scan-phase breakdown

- GIVEN any multi-file scan
- WHEN the user runs `zeppelin scan --timing` (terminal format)
- THEN the summary includes a scan-phase breakdown listing the executed pipeline phases in pipeline order, each with its seconds and percentage of the total
- AND running the same scan without `--timing` produces no phase breakdown

#### Scenario: result-json gains a timing block only with the flag

- GIVEN any scan
- WHEN the user runs `zeppelin scan --format result-json --timing --non-interactive`
- THEN the JSON payload contains a top-level `timing` object with a numeric `total_seconds`, a `plugins` map of executed plugin names to seconds, and a `phases` map of executed phase names to seconds
- AND all pre-existing result-json keys remain present and unchanged
- AND running the same command without `--timing` produces a payload with no `timing` key

#### Scenario: json and sarif never include timing

- GIVEN a scan with populated timing data
- WHEN the user runs `zeppelin scan --format json --timing` or `zeppelin scan --format sarif --timing`
- THEN no timing-related key (`timing`, `timings`, `total_seconds`, `phases`, …) appears anywhere in the output at any nesting depth

#### Scenario: timing output does not affect classification or exit code

- GIVEN two otherwise identical scans, one with `--timing` and one without
- WHEN their TLP classification and process exit code are compared
- THEN they are identical — `--timing` only adds diagnostic output

### Requirement: skipped-plugins-warning

The scan command SHALL write a single warning line to stderr when `ScanResult.plugins_skipped` is non-empty, regardless of the selected `--format` (stderr keeps stdout machine-readable for JSON formats).

The line SHALL name every skipped plugin with a human-readable reason: `disabled by --disable-plugin` (reason code `cli_flag`), `disabled by configuration` (`config`), or `not found in the registry` (`unknown`). Example: `Warning: 1 plugin did not run: presidio_pii (disabled by --disable-plugin)`.

The `unknown` label covers two distinct causes under one reason code: a configured name with no matching plugin, and a plugin module that failed to import. The warning line does not distinguish between them — both read as "not found in the registry," because from the scan's perspective neither one produced a usable plugin.

The warning SHALL NOT be written when no plugins were skipped.

#### Scenario: warning on disabled plugin in terminal mode

- GIVEN a repository scanned with `zeppelin scan --disable-plugin presidio_pii`
- WHEN the scan completes
- THEN stderr contains a single warning line naming "presidio_pii" with reason "disabled by --disable-plugin"

#### Scenario: warning goes to stderr with JSON formats

- GIVEN a repository scanned with `zeppelin scan --disable-plugin gitleaks --format result-json --non-interactive`
- WHEN the scan completes
- THEN stdout contains only the valid JSON payload
- AND stderr contains the warning line naming "gitleaks"

#### Scenario: typo'd plugin name is surfaced

- GIVEN configuration with `plugins_enabled = ["presidio-pii"]` (typo)
- WHEN the user runs `zeppelin scan`
- THEN stderr contains a warning naming "presidio-pii" with reason "not found in the registry"

#### Scenario: a failed-import module is surfaced the same way

- GIVEN a plugin module that raises on import
- WHEN the user runs `zeppelin scan`
- THEN stderr contains a warning naming that module with reason "not found in the registry"

#### Scenario: no warning when nothing skipped

- GIVEN a default scan with all default-enabled plugins running
- WHEN the scan completes
- THEN no skipped-plugin warning appears on stderr

### Requirement: plugin-errors-warning

The scan command SHALL write a single warning line to stderr when `ScanResult.plugin_errors` is non-empty, regardless of the selected `--format` (stderr keeps stdout machine-readable for JSON formats), mirroring `skipped-plugins-warning`'s treatment of `plugins_skipped`.

The line SHALL name every plugin that raised. Example: `Warning: 1 plugin raised an error and contributed no findings: presidio_pii`.

This warning is independent of `skipped-plugins-warning`: a plugin in `plugin_errors` was invoked (it is also in `plugins_ran`), whereas a plugin in `plugins_skipped` never started. Both warnings SHALL be written when both conditions hold, as two separate lines.

The warning SHALL NOT be written when no plugin raised.

#### Scenario: warning on plugin error in terminal mode

- GIVEN a scan in which a plugin raises a non-fatal exception
- WHEN the scan completes
- THEN stderr contains a single warning line naming that plugin

#### Scenario: warning goes to stderr with JSON formats

- GIVEN a scan in which a plugin raises a non-fatal exception, run with `--format result-json --non-interactive`
- WHEN the scan completes
- THEN stdout contains only the valid JSON payload
- AND stderr contains the plugin-error warning line

#### Scenario: both warnings appear together when applicable

- GIVEN a scan in which one plugin was disabled via configuration and a different plugin raised a non-fatal exception
- WHEN the scan completes
- THEN stderr contains both the skipped-plugins warning and the plugin-errors warning, as separate lines

#### Scenario: no warning when nothing raised

- GIVEN a default scan where every plugin completes without raising
- WHEN the scan completes
- THEN no plugin-error warning appears on stderr

### Requirement: result-json-plugins-skipped

The `result-json` format SHALL include a top-level `plugins_skipped` array, always present, containing one `{"name": <str>, "reason": <code>}` object per skipped plugin (reason codes: `cli_flag`, `config`, `unknown`) and `[]` when nothing was skipped.

The existing `plugins_enabled` and `plugin_versions` fields SHALL be sourced from `ScanResult.plugins_ran` (the plugins that actually executed). This field addition is additive; `schema_version` remains 1, following the `timing` and `active_by_trust` precedent.

#### Scenario: skipped plugin appears in result-json

- GIVEN a scan run with `--disable-plugin presidio_pii --format result-json`
- WHEN the payload is inspected
- THEN `plugins_skipped` equals `[{"name": "presidio_pii", "reason": "cli_flag"}]`
- AND "presidio_pii" does not appear in `plugins_enabled` or `plugin_versions`

#### Scenario: empty array when nothing skipped

- GIVEN a default scan with `--format result-json`
- WHEN the payload is inspected
- THEN `plugins_skipped` is `[]`
- AND `schema_version` is 1

### Requirement: result-json-plugin-errors

The `result-json` format SHALL include a top-level `plugin_errors` array, always present, containing one `{"name": <str>}` object per entry in `ScanResult.plugin_errors`, and `[]` when no plugin raised. The object SHALL carry only the plugin's name — never the exception message. `result-json` is a repository-level summary forwarded to a central aggregator (see `output-formats`'s "no matched text, no file paths, no line numbers" guarantee), and an exception's rendered text is free-form: it can embed a file path, a config value, or other repository detail that guarantee exists to keep out.

This field is additive; `schema_version` remains 1, following the `plugins_skipped` and `scan_mode` precedent.

#### Scenario: plugin error appears in result-json

- GIVEN a scan run with `--format result-json` in which a plugin raised a non-fatal exception
- WHEN the payload is inspected
- THEN `plugin_errors` contains one object naming that plugin
- AND that object has no `message` key or other field derived from the exception text

#### Scenario: empty array when nothing raised

- GIVEN a default scan with `--format result-json`
- WHEN the payload is inspected
- THEN `plugin_errors` is `[]`
- AND `schema_version` is 1

### Requirement: changed-since-flag

The scan command SHALL accept a `--changed-since <ref>` option that constrains the
scan to the set of whole files changed relative to the given git base ref, as
computed by the `shared-gitutil` changed-files helper (merge-base, diff-filter
ACMRT). Changed files SHALL be scanned in full, not by hunk, so that
context-aware detectors see each match in its surrounding file context and
pre-existing findings in a touched file remain visible.

When `--changed-since` is specified, the scanner SHALL run with cache mode "off"
(no cache read, no cache write), regardless of project configuration.

The `--changed-since` flag SHALL be mutually exclusive with `--no-cache`,
`--cache-readonly`, and `--refresh-cache`: specifying `--changed-since` together
with any cache-control flag SHALL fail with a usage error (exit code 255) before
any scanning starts.

When the change set cannot be computed (not a git repository, unresolvable base
ref, git unavailable, or no merge-base from a too-shallow checkout), the command
SHALL fail loud — exit with code 255 and an actionable error message — rather
than scanning zero files and reporting GREEN. Code 255 is used (not 0/1/2)
because those codes are meaningful TLP levels per `scan-exit-codes`; a diff scope
that cannot be computed produces no TLP, so it reuses the non-TLP "scan could not
run" code that `FatalPluginError` already uses.

The `--changed-since` flag SHALL require the scan target to be the repository
root — not a single file, and not a subdirectory of the repository. The
changed-file set is computed relative to the repository root, so a subdirectory
scan root would mismatch every path and silently scan nothing. Specifying
`--changed-since` with a single-file scan path, or with a path that is a
subdirectory below the git working-tree root, SHALL fail with a usage error
(exit code 255) before any scanning starts.

The `--changed-since` flag SHALL accept at most one PATH argument. Specifying it
with two or more PATH arguments SHALL fail with a usage error (exit code 255)
before any scanning starts. The changed-file set already defines the scan scope;
combining it with an explicit target list would mean two independent scope
mechanisms in one invocation, with no defined intersection, and the repository-root
restriction above already excludes every path shape a target list could add.

Configured and default exclude patterns SHALL still apply to the changed-file
set: a changed file under an excluded path SHALL NOT be scanned. This is
distinct from an explicitly named PATH argument, which bypasses exclude patterns
per `multi-path-scan-arguments` — the changed-file set is derived from git, not
named by the user, so the user's configured scope still governs it.

#### Scenario: changed-since scans only changed files

- GIVEN a git repo where only `a.py` changed since `main`
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN only `a.py` is scanned
- AND the scanner runs with cache mode "off"

#### Scenario: changed-since conflicts with cache flags

- GIVEN the user runs `zeppelin scan --changed-since main --no-cache`
- WHEN the command is invoked
- THEN it exits with code 255 and a usage error naming the conflicting flags
- AND no scan is performed

#### Scenario: unresolvable base ref fails loud

- GIVEN a git repo with no ref named `does-not-exist`
- WHEN the user runs `zeppelin scan --changed-since does-not-exist`
- THEN the command exits with code 255 and an actionable error
- AND it does NOT report GREEN

#### Scenario: not a git repository fails loud

- GIVEN a scan target that is not inside a git working tree
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN the command exits with code 255 and an actionable error
- AND it does NOT report GREEN

#### Scenario: changed-since on a single-file path is rejected

- GIVEN a scan path that points at a single file
- WHEN the user runs `zeppelin scan path/to/file.py --changed-since main`
- THEN it exits with code 255 and a usage error
- AND no scan is performed

#### Scenario: changed-since on a repository subdirectory is rejected

- GIVEN a scan path that is a subdirectory below the git working-tree root
- WHEN the user runs `zeppelin scan path/to/subdir --changed-since main`
- THEN it exits with code 255 and a usage error
- AND no scan is performed

#### Scenario: changed-since with multiple paths is rejected

- GIVEN a git repository
- WHEN the user runs `zeppelin scan src/ tests/ --changed-since main`
- THEN it exits with code 255 and a usage error stating that `--changed-since`
  takes at most one path argument
- AND no scan is performed

#### Scenario: excluded changed file is not scanned

- GIVEN a git repo where `vendor/lib.py` changed since `main`
- AND configuration excludes `vendor/*`
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN `vendor/lib.py` is not scanned

### Requirement: result-json-scan-mode

The `result-json` format SHALL include a top-level `scan_mode` field, always
present.

**`"full"` SHALL mean, and SHALL only mean, that the payload is an authoritative
inventory of the repository named by its own `repo`, `ref`, and `sha` fields.**
Every scan that covered less than that repository SHALL report `"diff"` (when
the subset was derived from `--changed-since`) or `"partial"` (every other
subset).

| Value | Emitted when |
|---|---|
| `"diff"` | The scan was constrained by `--changed-since`. |
| `"partial"` | The scanned file set was supplied explicitly rather than discovered — two or more named PATH arguments, or a single-file scan — **or** the scan was a full walk whose scan root lies below the repository root. |
| `"full"` | The scan was a full walk and its scan root is the repository root, or no repository could be identified for the scan root. |

The final `"full"` case is not an exemption: when no git working tree is
identified, `repo`, `ref`, and `sha` are empty, so the payload makes no
repository claim that could be false.

In diff mode the payload SHALL also include the base ref the diff was computed
against. In `"partial"` mode the payload SHALL NOT include a base ref — there is
no ref involved — and SHALL carry the same repository provenance (`repo`, `ref`,
`sha`) a full scan would, because the resolved scan root is the project root per
`multi-path-scan-arguments`. The provenance is what makes the `"partial"` label
necessary: without it the payload would name a repository it did not inventory.

Adding the `"partial"` value is additive and SHALL NOT remove or alter any
existing field; `schema_version` SHALL remain 1, following the `timing`,
`plugins_skipped`, and `active_by_trust` precedent. A consumer that gates on
`scan_mode == "full"` before treating a payload as an authoritative repository
inventory therefore rejects a partial payload without any change — the
fail-closed direction, which is the point of the field.

This definition re-labels two invocation shapes that currently report `"full"`:
a single-file scan and a full walk of a directory below the repository root.
That is a deliberate correction, not a side effect — both currently assert a
whole-repository inventory on the evidence of a subset, which is the exact
misreading the field exists to prevent. Nothing else about those scans changes:
their findings, TLP level, exit code, scan root, file set, and cache behaviour
SHALL remain as specified elsewhere.

#### Scenario: full scan reports scan_mode full

- GIVEN a repository whose root is a git working-tree root
- WHEN the user runs `zeppelin scan . --format result-json --non-interactive`
  from that root
- THEN the payload contains `scan_mode` with value `"full"`

#### Scenario: diff scan reports scan_mode diff and base ref

- GIVEN a scan constrained by `--changed-since main`
- WHEN the user runs `zeppelin scan --changed-since main --format result-json --non-interactive`
- THEN the payload contains `scan_mode` with value `"diff"`
- AND the payload records the base ref `main`
- AND all pre-existing result-json keys remain present and unchanged

#### Scenario: multi-path scan reports scan_mode partial

- GIVEN a repository containing `src/` and `tests/`
- WHEN the user runs `zeppelin scan src/ tests/ --format result-json --non-interactive`
- THEN the payload contains `scan_mode` with value `"partial"`
- AND the payload contains no base ref
- AND `repo`, `ref`, and `sha` carry the same repository provenance a full scan
  of that repository would produce

#### Scenario: single-file scan reports scan_mode partial

- GIVEN a repository containing `app.py`
- WHEN the user runs `zeppelin scan app.py --format result-json --non-interactive`
- THEN the payload contains `scan_mode` with value `"partial"`
- AND `repo`, `ref`, and `sha` still identify the repository

#### Scenario: subdirectory scan reports scan_mode partial

- GIVEN a repository whose root is a git working-tree root
- WHEN the user runs `zeppelin scan src/ --format result-json --non-interactive`
  from that root
- THEN the payload contains `scan_mode` with value `"partial"`

#### Scenario: scan with no identifiable repository reports scan_mode full

- GIVEN a directory that is not inside any git working tree
- WHEN the user runs `zeppelin scan . --format result-json --non-interactive`
  from that directory
- THEN the payload contains `scan_mode` with value `"full"`
- AND `repo`, `ref`, and `sha` carry no repository identity

#### Scenario: schema version is unchanged by the third value

- GIVEN a multi-path scan
- WHEN the payload is produced
- THEN `schema_version` is 1
- AND every key a full scan emits is still present

### Requirement: diff-scan-terminal-banner

In terminal output (rich and plain), a diff-constrained scan SHALL display a
clearly visible notice stating that the scan covered only the changed files since
the base ref and is NOT a full-repo scan, so an interactive user is never misled
by a GREEN that examined only a subset of the repository. When the resolved
changed-file set is empty (e.g. a PR that only deletes files or whose changed
files are all excluded), the notice SHALL state that zero changed files were
scanned, so a GREEN result is not mistaken for a clean full scan.

#### Scenario: diff scan shows a partial-scan banner

- GIVEN a scan constrained by `--changed-since main`
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN the terminal output includes a notice that this was a diff scan over the
  changed files since `main` and not a full-repo scan

#### Scenario: diff scan with no changed files states zero

- GIVEN a scan constrained by `--changed-since main` where the resolved
  changed-file set is empty
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN the terminal output states that zero changed files were scanned since
  `main` and that this is NOT a full-repo scan

#### Scenario: full scan shows no diff banner

- GIVEN a normal whole-repo scan
- WHEN the user runs `zeppelin scan`
- THEN the terminal output does not include the diff-scan notice

### Requirement: summary-json-out

The scan command SHALL accept a `--summary-json-out PATH` option that writes the result-json repository-summary payload to `PATH`.

The option SHALL be independent of `--format`. Whichever format is selected continues to render to stdout unchanged, and `--summary-json-out` SHALL be accepted alongside any `--format` value — including the default `terminal`, and including `result-json` itself (in which case the payload is written to both stdout and the file). It SHALL NOT be mutually exclusive with any format.

The payload written to `PATH` SHALL be identical to what `--format result-json` writes to stdout for the same scan invoked with the same other options: the same fields in the same order, the same `timing` block presence under `--timing`, the same `org_config_loaded` / `org_config_ref` resolution from `--org-config`, and the same `scan_mode` / `base_ref` resolution from `--changed-since`. A downstream consumer SHALL NOT be able to tell which mechanism produced a given file.

The written payload SHALL carry no finding-level detail. The `output-formats` invariant for `result-json` — no per-finding records, no matched text, no file paths, no line numbers — applies to this file identically. A rendered stdout format that does carry finding detail (`terminal`, `json`, `sarif`) SHALL NOT cause any of that detail to appear in the file.

`--hide-low-trust` is a terminal display filter and SHALL NOT affect the written payload: the summary counts SHALL reflect the unfiltered scan even when LOW-trust rows are hidden from the rendered table. Because `--format` still names a terminal format in that combination, the stderr note required by `hide-low-trust-flag` SHALL NOT be emitted — the flag has its full intended effect on the rendered output, so a "has no effect" note would be false.

An existing file at `PATH` SHALL be overwritten, so that a re-run of a CI job produces the current result rather than failing or appending.

**Fail loud on an unusable path.** A missing summary file is indistinguishable from "this repository was never scanned" to the central collection workflow, so it SHALL never be accompanied by a success exit code:

- Before scanning begins, the system SHALL verify that `PATH` is a usable destination: its parent directory exists and is writable, `PATH` itself is not an existing directory, and an existing file at `PATH` is writable. When any of those does not hold — including when the filesystem rejects the path outright so it cannot be inspected at all — the command SHALL exit 255 with an actionable stderr message naming the path and which condition failed, without scanning. This mirrors `changed-since`'s fail-loud-before-scanning behaviour so that a CI run does not spend a full scan only to discard it. The target is checked and not just its parent because `--org-config` takes a directory, making a directory argument here a plausible mistake.
- The pre-scan check is advisory, not a guarantee: it reflects permission bits at a single moment and cannot see ACLs, a read-only mount, free space, or a destination that disappears while the scan runs. When writing the payload fails after the scan completes, the command SHALL exit 255 with an actionable stderr message naming the path and the underlying error, and SHALL NOT exit with the TLP exit code.

255 is used rather than a TLP code for the same reason as `scan-exit-codes`: it is outside the 0/1/2 range, so a CI gate tolerating AMBER cannot mistake "the summary was never written" for "findings present but reviewed".

#### Scenario: summary file written alongside the default terminal output

- GIVEN a repository with findings
- WHEN the user runs `zeppelin scan --non-interactive --summary-json-out out.json`
- THEN stdout contains the plain-text findings table with redacted matches
- AND `out.json` contains a valid result-json payload with keys `schema_version`, `repo`, `classification`, and `summary`
- AND the process exits with the TLP exit code for the scan

#### Scenario: written payload matches --format result-json byte for byte

- GIVEN a fixed repository and scan configuration
- WHEN the user runs `zeppelin scan --format result-json --non-interactive` capturing stdout, and separately `zeppelin scan --non-interactive --summary-json-out out.json`
- THEN the two payloads are equal apart from fields that legitimately vary between runs (such as `scanned_at`)

#### Scenario: option combines with a machine-readable format

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json --summary-json-out out.json`
- THEN stdout contains the standard JSON output including its `findings` array
- AND `out.json` contains the repository summary with no `findings` key and no finding-level detail

#### Scenario: option combines with --format result-json

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format result-json --non-interactive --summary-json-out out.json`
- THEN the result-json payload is written to both stdout and `out.json`
- AND the invocation is not rejected as a conflicting-option usage error

#### Scenario: written summary is unaffected by --hide-low-trust

- GIVEN a scan with both CONFIRMED and LOW-trust active findings
- WHEN the user runs `zeppelin scan --non-interactive --hide-low-trust --summary-json-out out.json`
- THEN the rendered table omits the LOW-trust rows
- AND `out.json` reports the same counts as a run without `--hide-low-trust`
- AND no stderr note claiming `--hide-low-trust` has no effect is written

#### Scenario: timing block honours --timing

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --timing --summary-json-out out.json`
- THEN `out.json` contains a top-level `timing` object, exactly as `--format result-json --timing` would emit
- AND without `--timing` the file contains no `timing` key

#### Scenario: unwritable parent directory fails before scanning

- GIVEN a path whose parent directory does not exist, such as `no/such/dir/out.json`
- WHEN the user runs `zeppelin scan --summary-json-out no/such/dir/out.json`
- THEN the command exits 255 with an actionable stderr message naming the path
- AND no scan is performed

#### Scenario: an existing directory at the target fails before scanning

- GIVEN a path that is already a directory, such as `results/`
- WHEN the user runs `zeppelin scan --summary-json-out results/`
- THEN the command exits 255 with an actionable stderr message naming the path and stating that it is a directory
- AND no scan is performed

#### Scenario: an unwritable existing file at the target fails before scanning

- GIVEN a read-only file already present at the requested path
- WHEN the user runs `zeppelin scan --summary-json-out <that path>`
- THEN the command exits 255 with an actionable stderr message naming the path and stating that it is not writable
- AND no scan is performed

#### Scenario: a path the filesystem rejects fails before scanning

- GIVEN a path the filesystem cannot inspect at all, such as one whose filename exceeds the maximum component length
- WHEN the user runs `zeppelin scan --summary-json-out <that path>`
- THEN the command exits 255 with an actionable stderr message naming the path and the underlying error
- AND no scan is performed, and no unhandled traceback is shown

#### Scenario: write failure after the scan does not report a TLP exit code

- GIVEN a GREEN repository and a `--summary-json-out` destination that passed the pre-scan check but is gone by the time the payload is emitted
- WHEN the scan completes
- THEN the command exits 255, not 0, with an actionable stderr message naming the path and the underlying error

#### Scenario: existing file is overwritten

- GIVEN a file already present at the requested path containing an earlier result
- WHEN the user runs `zeppelin scan --summary-json-out <that path>`
- THEN the file contains only the current scan's payload

### Requirement: multi-path-scan-arguments

The scan command SHALL accept one or more PATH arguments. Each argument MAY be
a regular file or a directory. When no PATH argument is given, the command
SHALL scan the current directory, exactly as it does today.

A PATH argument that does not exist SHALL be rejected with a usage error
(exit code 255) before any scanning starts.

**Argument normalisation.** Before any scoping decision, the system SHALL
resolve every PATH argument to an absolute path and drop exact duplicates,
keeping the first occurrence. The number of arguments remaining after
normalisation is what determines the scan mode.

**Single-argument scanning behaviour is unchanged.** When normalisation leaves
exactly one argument, the command SHALL scan identically to the current
single-argument implementation in every observable respect: a directory
argument produces a full recursive walk with exclude patterns applied,
missing-file cache eviction, the discovery progress message, the `discovery`
phase timing entry, and eligibility for `--changed-since`; a file argument
produces the existing single-file scan, rooted by `project-root-detection`. The
scan root, the file set, exclude application, and the cache file location and
eviction SHALL NOT change for any single-argument invocation.

None of the multi-path scoping behaviour specified above or below SHALL apply to
a single-argument invocation. The two scope *annotations* are the exception and
are governed by repository coverage, not by argument count: `partial-scan-banner`
and `result-json-scan-mode` apply to any scan that is not an authoritative
inventory of its repository, which includes a single-file scan and a
single-directory scan below the repository root.

**Scan root for two or more arguments.** The system SHALL resolve a single scan
root for the whole invocation using the multi-path root resolution rule
specified in `shared-config/multi-path-root-resolution`: the nearest common
Zeppelin project root of all arguments, or their common ancestor directory when
no argument sits inside a Zeppelin project. Configuration loading, allow-list
resolution, the scan cache file location, `ScanContext.root`, and the frame that
every reported finding path is relative to SHALL all use that one resolved root.
The set of files scanned SHALL remain exactly the named targets — widening the
root SHALL NOT widen the scan.

**Cross-project arguments are refused.** When the arguments do not share a
single Zeppelin project frame — two different project roots, a project root
mixed with a path outside any project, or two different git working trees —
the command SHALL fail with a usage error (exit code 255) naming the conflicting
roots, before any scanning starts. It SHALL NOT widen the root to an ancestor
of both. A single invocation produces a single TLP verdict, a single exit code,
one allow-list frame, and one cache file; none of those is meaningful across two
repositories, and an ancestor root would additionally load each project's
accepted matches against the other's findings and write a cache file into a
directory the user never named.

**Named files bypass exclude patterns.** A PATH argument that is a regular file
SHALL be scanned regardless of configured `exclude_paths`, `--exclude` patterns,
and default exclude patterns. A file reached by walking a PATH argument that is
a directory SHALL be subject to all exclude patterns as usual. Silently
dropping a file the user named would produce a scan of zero files reporting
GREEN, which is a worse outcome than reporting findings in a path the user chose
to name.

**Deterministic, order-independent scan set.** The set of scanned files SHALL be
the union of the named regular files and the files discovered by walking the
named directories, deduplicated and ordered identically to a full scan.
Argument order SHALL NOT affect the scan set, the findings, the TLP level, or
the exit code. A named file that also falls under a named directory SHALL be
scanned exactly once.

**Scope.** This requirement applies to the `scan` command only. The `baseline`,
`clean`, and `interactive` commands SHALL continue to accept a single path
argument. `baseline` writes one allow file and is defined as suppressing every
current finding, and `clean` judges an allow entry stale when the scan produced
no matching finding — under a subset scan it would delete valid entries and
silently un-suppress reviewed findings.

#### Scenario: shell glob expanding to several files is accepted

- GIVEN a directory containing `plan-a.log` and `plan-b.log`
- WHEN the user runs `zeppelin scan *.log`
- THEN both files are scanned in a single invocation
- AND no "unexpected extra argument" error is produced
- AND one TLP verdict and one exit code are produced for the combined result

#### Scenario: mixed files and directories

- GIVEN a repository containing `src/`, `tests/`, and `notes.md`
- WHEN the user runs `zeppelin scan src/ tests/ notes.md`
- THEN the files under `src/` and `tests/` are discovered by walking those
  directories with exclude patterns applied
- AND `notes.md` is scanned
- AND no file outside those three targets is scanned

#### Scenario: no arguments still scans the current directory

- GIVEN a repository
- WHEN the user runs `zeppelin scan`
- THEN the current directory is scanned in full, identically to
  `zeppelin scan .`

#### Scenario: single directory argument keeps full-scan behaviour

- GIVEN a repository with a cache entry for a file that has since been deleted
- WHEN the user runs `zeppelin scan .`
- THEN the whole directory is walked with exclude patterns applied
- AND the cache entry for the deleted file is evicted
- AND no partial-scan banner is shown

#### Scenario: duplicate arguments collapse to a single-argument scan

- GIVEN a repository
- WHEN the user runs `zeppelin scan . .`
- THEN the invocation behaves exactly as `zeppelin scan .`, including cache
  eviction and the absence of a partial-scan banner

#### Scenario: scan root widens to the project root, scope does not

- GIVEN a repository root containing `.zeppelin.toml` and `.zeppelin-allow`
- AND the files `src/a.py` and `src/b.py`
- WHEN the user runs `zeppelin scan src/a.py src/b.py` from the repository root
- THEN the resolved scan root is the repository root
- AND the repository-root `.zeppelin-allow` entries are applied to the findings
- AND reported finding paths are `src/a.py` and `src/b.py`
- AND the cache file used is the repository-root `.zeppelin-cache.json`
- AND no file other than `src/a.py` and `src/b.py` is scanned

#### Scenario: paths in two different projects are refused

- GIVEN two separate repositories, each with its own `.zeppelin.toml`
- WHEN the user runs `zeppelin scan repo-a/x.py repo-b/y.py`
- THEN the command exits with code 255 and a usage error naming both project roots
- AND no scan is performed
- AND no cache file is written anywhere

#### Scenario: explicitly named file is scanned despite an exclude pattern

- GIVEN configuration excluding `vendor/*`
- WHEN the user runs `zeppelin scan vendor/lib.py app.py`
- THEN `vendor/lib.py` is scanned and its findings are reported
- AND the scan does not report zero scanned files

#### Scenario: excludes still apply inside a named directory

- GIVEN configuration excluding `vendor/*`
- AND a repository containing `vendor/lib.py` and `app.py`
- WHEN the user runs `zeppelin scan vendor/ app.py`
- THEN `vendor/lib.py` is not scanned
- AND `app.py` is scanned

#### Scenario: overlapping directory and file arguments scan each file once

- GIVEN a repository containing `src/a.py`
- WHEN the user runs `zeppelin scan src/ src/a.py`
- THEN `src/a.py` is scanned exactly once
- AND no finding is duplicated as a result of the overlapping arguments

#### Scenario: argument order does not change the result

- GIVEN a repository containing directories `a/` and `b/` with detectable content
- WHEN the user runs `zeppelin scan a/ b/` and then `zeppelin scan b/ a/`
- THEN both runs scan the same file set, report the same findings in the same
  order, and exit with the same code

#### Scenario: baseline still takes a single path

- WHEN the user runs `zeppelin baseline a.py b.py --reason "onboarding"`
- THEN the command fails with a usage error and no allow file is written

#### Scenario: clean still takes a single path

- WHEN the user runs `zeppelin clean src/ tests/`
- THEN the command fails with a usage error and no allow file is modified

### Requirement: partial-scan-banner

In terminal output (rich and plain), a scan that is not an authoritative
inventory of its repository SHALL display a clearly visible notice before the
findings table stating how many files were scanned, how many paths were named,
and that this is NOT a full-repo scan. An interactive user SHALL never be shown
a bare GREEN for a scan that examined a subset of the repository.

The notice SHALL be shown for exactly the set of scans that
`result-json-scan-mode` labels `"partial"` — a multi-path scan, a single-file
scan, and a full walk of a directory below the repository root — and SHALL NOT
be shown for a scan that `result-json-scan-mode` labels `"full"`. The predicate
SHALL NOT be restated independently: a human reading terminal output and a
consumer reading a `result-json` payload for the same invocation SHALL receive
the same scope statement, so a reviewer cannot see a clean-looking full scan in
a CI log while the artifact says otherwise.

When the resolved scan set is empty (for example every named directory is empty
or wholly excluded), the notice SHALL state that zero files were scanned, so a
GREEN result is not mistaken for a clean full scan.

The notice wording SHALL come from a single shared helper used by both the rich
and plain renderers, so the two cannot drift. A `--changed-since` scan SHALL NOT
show this notice — it shows the diff banner required by
`diff-scan-terminal-banner` instead, and the two are mutually exclusive because
`--changed-since` requires a single repository-root path argument.

#### Scenario: multi-path scan shows a partial-scan banner

- GIVEN a repository containing `a.log` and `b.log`
- WHEN the user runs `zeppelin scan a.log b.log`
- THEN the terminal output includes a notice naming the number of files scanned
  and the number of paths given, and stating that this is NOT a full-repo scan

#### Scenario: partial scan with zero files states zero

- GIVEN two named directories that are empty
- WHEN the user runs `zeppelin scan empty-one/ empty-two/`
- THEN the terminal output states that zero files were scanned and that this is
  NOT a full-repo scan
- AND the TLP verdict is still reported

#### Scenario: banner appears in both terminal renderers

- GIVEN a multi-path scan
- WHEN the user runs it with and without `--non-interactive`
- THEN both renderings include the notice with the same wording

#### Scenario: full scan of a repository root shows no partial banner

- GIVEN a repository
- WHEN the user runs `zeppelin scan .` from the repository root
- THEN the terminal output does not include the partial-scan notice

#### Scenario: single-file scan shows the partial banner

- GIVEN a repository containing `app.py`
- WHEN the user runs `zeppelin scan app.py`
- THEN the terminal output includes the partial-scan notice
- AND the findings, TLP level, and exit code are unchanged from the current
  single-file behaviour

#### Scenario: subdirectory scan shows the partial banner

- GIVEN a repository whose root is a git working-tree root
- WHEN the user runs `zeppelin scan src/` from that root
- THEN the terminal output includes the partial-scan notice
- AND the scan root, file set, and cache file location are unchanged from the
  current single-directory behaviour

#### Scenario: banner and scan_mode agree for the same invocation

- GIVEN any scan invocation
- WHEN it is run once with a terminal format and once with `--format result-json`
- THEN the partial-scan notice is present in the terminal run if and only if the
  payload reports `scan_mode` `"partial"`

### Requirement: plugin-control-per-invocation

`--enable-plugin` and `--disable-plugin` SHALL apply to the invocation they were given for only. For `ui` and `interactive` they apply to every scan of that TUI session and SHALL NOT be written to the repository `.zeppelin.toml` when the settings screen saves (see the cli-tui-shell requirement settings-command-line-overrides-not-saved).

#### Scenario: ui disable-plugin flag is not saved

- **GIVEN** a plugin `regex_pii` that is enabled by default
- **WHEN** the user runs `zeppelin ui --disable-plugin regex_pii` and saves in the settings screen
- **THEN** `regex_pii` is removed from the active plugin set for the TUI session
- **AND** the repository `.zeppelin.toml` does not record the flag

### Requirement: no-unmasked-finding-data-in-output

No output of the `scan` command SHALL carry a finding's own raw match, or plugin-supplied finding data that has not passed the report projection (`shared-data-models` / `finding-report-projection`). This holds for every format and every flag combination, for stdout, for stderr, and for the file written by `--summary-json-out`.

#### Rule: what each output prints

- `--format json` SHALL emit each finding's `description` and `metadata` as their report projection. A metadata entry the producing plugin has not declared public SHALL be emitted as `"[redacted-key-N]": "[redacted]"` — one entry per withheld key, carrying neither its value nor its name.
- `--format sarif` SHALL emit the description projection in `results[].message.text` and `tool.driver.rules[].shortDescription.text`.
- The terminal table and the plain text output print neither `description` nor `metadata`; they SHALL continue to print only the redacted match.
- `--format result-json` and `--summary-json-out` carry no finding-level detail (see `output-formats`).
- Log messages at every level, including the DEBUG messages enabled by `--verbose`, SHALL NOT contain the text a plugin matched or considered: a candidate that is logged (accepted, rejected or suppressed) SHALL be logged as asterisks only, one per character: a log line is written before the pipeline knows whether the candidate is a piece of a credential. A record received from an external tool that cannot be converted is covered by the plugin's own requirement (`plugins-gitleaks` / `report-parsing`: the warning contains no value taken from the record).

#### Rule: a credential finding carries no host

This requirement is about a finding's *own* match, and one value is the match of two findings: the host of a credentialed connection is reported as an INFRASTRUCTURE finding of its own. For that case the rule is: **a credential finding carries no host; the host is reported by its INFRASTRUCTURE sibling.** No `Category.SECRET` finding SHALL carry a host, or a value derived from one, in its metadata, in any output. Nor SHALL an INFRASTRUCTURE finding carry anything positional in its metadata — no copy of the host, no port, no source. A host name therefore appears in output only as the `match_redacted` of the INFRASTRUCTURE finding whose match it is.

#### Rule: TUI finding inspector

The interactive finding inspector of the TUI SHALL use the same projection for the description and the metadata. It shows the full match by design (it is the review surface, on the operator's own terminal); it SHALL NOT show a second copy of it, or another finding's credential, through metadata.

#### Boundary: out of scope

Out of scope for this requirement, each with its own contract: the scan cache file, which stores raw matches so that they can be replayed (`pipeline-cache`); `.zeppelin-allow` entries, which identify a finding by its match (`pipeline-allow-list`); and the text of an exception raised by a plugin, which is free-form and reaches the log and the crash report unredacted (`crash-handler`).

#### Scenario: credentialed URL does not reach JSON output

- GIVEN a file containing "DATABASE_URL=postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app"
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in stdout or stderr
- AND the `connection-string` finding's metadata still contains `scheme`

#### Scenario: credential finding carries no host

- GIVEN a file containing "DATABASE_URL=postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app"
- WHEN the user runs `zeppelin scan --format json`
- THEN the `connection-string` finding's metadata contains no `hostname`, `host`, `host_class`, `registry` or source key, and "db-01.corp.exampleco.internal" does not occur in anything printed for that finding
- AND the `connection-string-host` finding, whose match is that host, shows it only as twenty-nine asterisks in `match_redacted` (it is on the line of the credential, see `pipeline-classification` / `secret-line-masking`), and its metadata is the scheme and the host class

#### Scenario: characters of a password split across lines are not printed as a port

- GIVEN a credentialed URL literal split across two lines inside its password, after an "@", where the first line ends in a host-shaped fragment followed by ":" and digits
- WHEN the user runs `zeppelin scan` with any format
- THEN the fragment is reported as an INFRASTRUCTURE finding whose match is masked
- AND no run of five consecutive characters of the password, and no "port" made of its digits, occurs anywhere in stdout, stderr or the summary file

#### Scenario: match fields are unaffected by what metadata a finding carries

- GIVEN any scan
- WHEN the user runs `zeppelin scan --format json`
- THEN every finding's `match_redacted` is its raw match masked as `shared-data-models` / `redacted-match-display` prescribes (asterisks only for a credential, a card number and anything reported where one is; otherwise a prefix of at most four characters and at most a quarter of the match) and its `match_length` is the length of the raw match

#### Scenario: no format prints a prefix of a credential

- GIVEN a `.pgpass` file whose password is "Xk9q7", and a file holding "postgres://svc:Hj4wT@db-01.corp.exampleco.internal:5432/app"
- WHEN the user runs `zeppelin scan` with each output format, with and without `--verbose`
- THEN the password finding is shown as "*****" with length 5, never as "Xk9q*"
- AND neither "Xk9", "Hj4" nor "db-0" occurs in stdout, in stderr or in the summary file

#### Scenario: no format prints the credential

- GIVEN a repository with credentialed connection URLs (passwords containing `@`, `:`, `/`, `#`, `?`, brackets, percent-encoding, and `@` followed by a quote, a backtick, `<`, `>` or a space; a password in the query string; an IPv6 host without brackets; URLs inside JSON and YAML values), ODBC connection strings, a `.pgpass` file and a Docker `config.json` whose registry keys carry credentials
- WHEN the user runs `zeppelin scan` with each of `--format json` (flat, `--group-by rule`, `--group-by category`, `--show-suppressed`), `--format sarif`, `--format result-json`, the plain output and the rich output, each with `--summary-json-out`
- THEN none of the passwords, nor any fragment of one on either side of a reserved character, occurs in stdout, in stderr, or in the summary file

#### Scenario: plugin that copies the match into metadata

- GIVEN a plugin that stores the raw match under an undeclared metadata key, under a declared key, and in the description
- WHEN the user runs `zeppelin scan --format json`
- THEN the undeclared entry is emitted as "[redacted-key-1]": "[redacted]"
- AND the declared key's value and the description show the redacted match
- AND the raw match does not occur anywhere in the output

#### Scenario: plugin whose metadata key name is itself secret-like

- GIVEN a plugin that stores a value under an undeclared key whose name is "Zq8SyntheticPw3x"
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in the output, not even masked

#### Scenario: plugin that writes under a key name the pipeline owns

- GIVEN a plugin that stores "plugin wrote Zq8SyntheticPw3x" under `boost_reason` and "key=Zq8SyntheticPw3x" under `file_type_context`
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in the output
- AND `boost_reason` and `file_type_context`, if present on the finding, hold what the pipeline wrote

#### Scenario: plugin that stores a different secret than its match

- GIVEN a plugin whose finding has the host as its match and stores the full credentialed URL in metadata
- WHEN the user runs `zeppelin scan --format json` or `--format sarif`
- THEN the URL's password does not occur anywhere in the output

#### Scenario: verbose logging does not print matched text

- GIVEN a file in which a person name is detected and reported as "Kla**********"
- WHEN the user runs `zeppelin scan --verbose`
- THEN the DEBUG lines on stderr name the candidate as thirteen asterisks
- AND the full name does not occur anywhere on stderr

#### Scenario: verbose logging of a name-shaped piece of a password

- GIVEN a file containing `admin_password = "Klaus Mueller Zq8R7x"`
- WHEN the user runs `zeppelin scan --verbose`
- THEN the DEBUG line for the person-name candidate names it as thirteen asterisks
- AND neither "Kla" nor "Zq8" occurs anywhere on stderr

#### Scenario: cache written by an older plugin version is not replayed

- GIVEN a scan cache whose `secrets_regex` and `credential_files` entries were written by an earlier version (0.1.7 / 0.1.0, or 0.1.8 / 0.1.1), with the matched URL under `source_url`, the Docker registry key as written (`deploy:<password>@<host>`) under `registry`, and a host under `hostname` / `host` on the credential findings
- WHEN the user runs `zeppelin scan --format json` with the cache enabled
- THEN those files are rescanned by the current plugin versions
- AND none of the cached credentials or hosts occurs anywhere in the output, no credential finding carries a host key, and the cache is rewritten without them

#### Scenario: a replayed finding with a key that is no longer declared

- GIVEN a `connection-string-host` finding replayed from a cache whose metadata still holds a `source_url` (the matched URL, or `scheme://host:port`)
- WHEN the finding is rendered with `--format json`
- THEN the entry is printed as "[redacted-key-1]": "[redacted]" and nothing of its value occurs in the output

### Requirement: terminal-safe-output

Text that comes from the scanned repository, its configuration, the command line or an external tool SHALL be written in the terminal-safe spelling (`shared-data-models` / `terminal-safe-spelling`) on every text surface a person reads: stdout and stderr of `scan` in the terminal format (rich and `--non-interactive`), of `baseline` and of `clean`, and every log record. A finding line, banner, warning, error and log record SHALL each occupy exactly one line, whatever the text they quote.

#### Rule: what is covered

File paths, rule ids, redacted matches, plugin names, the text of plugin and configuration errors, configuration values, allow entries (rule id, match, scope, source file), unparseable allow files, the `--changed-since` ref and git's answer to it, and the PATH arguments named in a warning or usage error.

#### Rule: machine-readable formats keep the exact text

`--format json`, `--format sarif`, `--format result-json` and `--summary-json-out` SHALL NOT use the terminal-safe spelling. Their encoder escapes every control and non-ASCII character, so the document holds no raw control character and a consumer reads back the exact file name and rule id.

#### Rule: rich output is not markup

In the rich terminal format a file path, rule id, redacted match or plugin name SHALL be shown as written and SHALL NOT be read as console markup: brackets in it neither style the report nor stop it.

#### Rule: log records

One formatter, installed by `scan`, `baseline` and `clean`, SHALL apply to the records of every logger, those of libraries included: the message is one line, and a traceback keeps one line per header, stack-frame line and exception message (`crash-handler`).

#### Scenario: file name with an escape sequence and a newline

- GIVEN a file named `conf`, ESC, `[2J`, newline, `TLP: GREEN (forged).env` that contains a detectable value
- WHEN the user runs `zeppelin scan . --non-interactive`
- THEN stdout contains no ESC byte
- AND the finding is one line that names the file as `conf\x1b[2J\nTLP: GREEN (forged).env:1`
- AND exactly one line of stdout starts with `TLP:`, the summary

#### Scenario: one output line per finding over a hostile tree

- GIVEN a repository with one detectable file per control, separator and bidirectional character a file name can hold
- WHEN it is scanned in the terminal format, with and without `--non-interactive`, and with `--verbose`
- THEN no line of stdout or stderr contains one of those characters
- AND stdout has one line per finding and one summary line

#### Scenario: rule id with control characters and markup

- GIVEN a finding whose rule id is `rule`, ESC, `[2J`, newline, `[bold red]x[/]`
- WHEN it is shown in the rich terminal format
- THEN the Rule cell reads `rule\x1b[2J\n[bold red]x[/]` and no part of it is styled

#### Scenario: path that reads as a closing markup tag

- GIVEN a finding in the file `]tag.env` inside the directory `closing[`
- WHEN the user runs `zeppelin scan` in the rich terminal format
- THEN the finding is reported for `closing[/]tag.env` and the exit code is the one of its TLP level

#### Scenario: verbose log record quoting a file name

- GIVEN a symbolic link whose name contains ESC and a newline
- WHEN the user runs `zeppelin scan --verbose`
- THEN the `Skipping symbolic link` record is one line of stderr with both characters escaped

#### Scenario: warning and error text

- GIVEN an unparseable `.zeppelin-allow` in a directory whose name contains ESC and a newline, a configuration that enables a plugin name containing them, or a `--changed-since` ref containing them
- WHEN the warning or error is printed
- THEN it is one line of stderr with both characters escaped

#### Scenario: JSON and SARIF keep the exact name

- GIVEN a finding in a file whose name contains ESC, a newline and U+202E
- WHEN the user runs `zeppelin scan --format json` or `--format sarif`
- THEN the output contains none of those characters raw
- AND `file_path` (JSON) and `artifactLocation.uri` (SARIF) decode to the exact file name

### Requirement: symlink-path-arguments

The scan command SHALL NOT scan a PATH argument that is a symlink to a file, or that is a symlink sitting inside a project, or whose path passes through such a link; a warning naming it SHALL be printed to stderr. A PATH reached only through symlinks outside every project is used exactly as if its real path had been given. When no PATH remains, the command SHALL exit with code 255 rather than scan nothing.

#### Rule: why named files are not followed

Path lists are often derived from the repository itself (for example `git diff --name-only` piped into the command), so a link named that way is as untrusted as one found by discovery. Exiting when nothing remains avoids a GREEN result for zero files. The exit code is 255 — no classification was produced — never 2, which means RED; a usage error of `scan` exits 255 as well (see `scan-exit-codes`).

#### Rule: symlinks inside a project

A symlink sits inside a project when its directory holds, or lies below a directory that holds, `.git`, `.zeppelin.toml` or `.zeppelin-allow`: files a project owner places deliberately. `.zeppelin-cache.json` does not count, because Zeppelin writes it itself and a scan must not change how the next one is judged. Such a link is repository content, whether it points to a file or a directory. The path is followed component by component and link by link, so `..` and chains of links are judged where they lead. A symlink outside every project (for example `~/checkout` pointing at a repository, or a symlinked home directory) is the operator's own and is followed, also when it is the current directory of `zeppelin scan .`. A named file that is itself a symlink is refused wherever the link sits.

#### Known tradeoff: trees without markers

In a tree with no `.git` and no Zeppelin file at or above a link (an exported or unpacked copy), a link on the way to a named path is not recognised as repository content. Discovery and diff mode are not affected.

#### Rule: other commands

The `baseline`, `clean`, `interactive` and `ui` commands SHALL apply the same rules to their PATH argument, with the same warning and exit code 255, before scanning, cleaning or starting the terminal UI.

#### Scenario: symlinked scan root directory

- GIVEN a symlink outside any project that points to a repository directory
- WHEN `zeppelin scan <link>` runs
- THEN the repository is scanned as if its real path had been given

#### Scenario: directory link committed to a repository

- GIVEN a repository with `g2`, a committed symlink to `.git`
- WHEN `zeppelin scan $(git diff --name-only main)` runs and the list is `g2`
- THEN stderr warns that `g2` is not scanned
- AND the command exits with code 255 without reading `.git`

#### Scenario: only PATH is a symlink to a file

- GIVEN `notes.txt`, a symlink to a file
- WHEN `zeppelin scan notes.txt` runs
- THEN stderr warns that `notes.txt` is not scanned because it is a symbolic link
- AND the command exits with code 255 without scanning

#### Scenario: named file behind a symlinked directory in a project

- GIVEN a repository holding `.zeppelin.toml` and `linked`, a symlink to a directory outside the repository
- WHEN `zeppelin scan linked/more.txt`, `zeppelin scan linked` or `zeppelin interactive linked/more.txt` runs
- THEN stderr warns that the named path is not scanned
- AND the command exits with code 255 without reading anything behind `linked`

#### Scenario: a cache file does not create a project

- GIVEN a plain directory holding `checkout`, a symlink to a repository, and `note.txt`
- WHEN `zeppelin scan note.txt` writes `.zeppelin-cache.json` there and `zeppelin scan checkout/src/app.py` runs afterwards
- THEN `src/app.py` is scanned as it was before the cache file existed

#### Scenario: operator's link to a checkout

- GIVEN `checkout`, a symlink outside any project that points to a repository
- WHEN `zeppelin scan checkout/src/app.py` runs
- THEN `src/app.py` is scanned

#### Scenario: symlink among several PATHs

- GIVEN `notes.txt`, a symlink to a file, and a regular file `plain.txt`
- WHEN `zeppelin scan notes.txt plain.txt` runs
- THEN stderr warns that `notes.txt` is not scanned
- AND `plain.txt` is scanned and determines the exit code

### Requirement: files-not-read-report

When the scan result lists files that were not read (`scan-result-files-not-read` in `shared-data-models`), the scan command SHALL report them: one line in terminal output, the list of files with `--verbose`, and a `scan_coverage` object in every machine output. It is information, not a warning: nothing is written to stderr for it and the exit code does not change. When every file was read, terminal output SHALL be the same as without this requirement.

#### Rule: terminal line

In plain and rich terminal output the line is printed directly above the TLP summary line, which stays the last line of the report. It gives the number of files and the number per reason, in the order binary, over the size limit, unreadable, leaving out a reason with no file:

`3 files not read: 2 binary, 1 over the size limit (--verbose lists them)`

One file reads `1 file not read: 1 binary (--verbose lists them)`.

#### Rule: list with --verbose

With `--verbose` the hint in brackets is left out and one line per file follows the line, ordered by path: two spaces, the reason, a colon and the path (`  binary: assets/logo.png`). A path is printed in its terminal-safe spelling (`terminal-safe-output`).

#### Rule: machine outputs

`--format json` SHALL have a top-level `scan_coverage` object with the member `files_not_read` (and the member of `scan-narrowing-report`):

- `total`: the number of files;
- `by_reason`: an object with the integer members `binary`, `too_large` and `unreadable`, all three always present;
- `files`: an array, ordered by path, of objects with `path` (spelled like a finding's `file_path`), `reason` and `plugins` (the names of the plugins that did not read the file).

`--format result-json` and `--summary-json-out` SHALL have the same `scan_coverage.files_not_read` object with `total` and `by_reason` only: this payload holds no file path. `schema_version` stays 1.

`--format sarif` SHALL have `scanCoverage.filesNotRead` in the run's `properties`, with `total`, `byReason` and `files`, where a file is an object with `uri` (spelled like a result's artifact URI), `reason` and `plugins`.

The `files_not_read` object is present in every machine output of every scan, with zero counts and an empty array when every file was read. No existing field of any output changes.

#### Scenario: line in plain output

- GIVEN a repository with one text file, two PNG images and one file over a plugin's size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `3 files not read: 2 binary, 1 over the size limit (--verbose lists them)` directly above the TLP summary line
- AND stderr has no line about it

#### Scenario: line in rich output

- GIVEN the same repository
- WHEN the user runs `zeppelin scan`
- THEN the output has the same sentence above the TLP summary line

#### Scenario: nothing printed when every file was read

- GIVEN a repository of text files within every size limit
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `not read`

#### Scenario: list with --verbose

- GIVEN a repository with `assets/logo.png` and a text file
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN stdout has `1 file not read: 1 binary` followed by the line `  binary: assets/logo.png`, above the TLP summary line

#### Scenario: control characters in a listed path

- GIVEN a binary file whose name holds an escape character and a line break
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN the file is listed on one line with the characters shown as `\x1b` and `\n`

#### Scenario: exit code is unchanged

- GIVEN a repository whose only file is a PNG image
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has `1 file not read: 1 binary (--verbose lists them)` and `TLP: GREEN`, and the exit code is 0

#### Scenario: JSON output

- GIVEN a repository with `assets/logo.png` and a text file with one finding
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read.total` is 1, `by_reason` is `{"binary": 1, "too_large": 0, "unreadable": 0}` and `files` holds one object with `path` `assets/logo.png`, `reason` `binary` and a non-empty `plugins` array
- AND the finding keeps every field it had, `match_redacted` and `match_length` included

#### Scenario: JSON output when every file was read

- GIVEN a repository of text files
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.files_not_read` is `{"total": 0, "by_reason": {"binary": 0, "too_large": 0, "unreadable": 0}, "files": []}`

#### Scenario: result-json has counts and no paths

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`, or any format with `--summary-json-out`
- THEN the payload's `scan_coverage.files_not_read` has `total` 1 and `by_reason.binary` 1, no `files` member, and the text `logo.png` appears nowhere in the payload
- AND `schema_version` is 1

#### Scenario: SARIF output

- GIVEN a repository with `assets/logo.png`
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the run's `properties.scanCoverage.filesNotRead` has `total` 1 and one file with `uri` `assets/logo.png` and `reason` `binary`
- AND `properties.tlpLevel` is unchanged

#### Scenario: machine formats print nothing else

- GIVEN a repository with a binary file
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout is one valid JSON document and stderr has no line about files that were not read

### Requirement: scan-narrowing-report

When a scan was narrowed by the repository's configuration (`scan-result-narrowing` in `shared-data-models`), the scan command SHALL report it: one line in terminal output, the list of options with `--verbose`, and a `narrowed_by_repo_config` member of `scan_coverage` in every machine output. It is information, not a warning: nothing is written to stderr for it and the exit code does not change. When nothing was narrowed, terminal output SHALL be the same as without this requirement.

#### Rule: terminal line

In plain and rich terminal output the line is printed directly above the files-not-read line (`files-not-read-report`) when there is one, else directly above the TLP summary line, which stays the last line of the report. It gives the number of narrowing options and, after a colon, the parts below that are not zero, in this order:

- `N files excluded` (`1 file excluded`);
- `N plugins off` (`1 plugin off`);
- `N detectors off` (`1 detector off`), the detectors of all plugins together;
- `N findings suppressed` (`1 finding suppressed`).

`Scan narrowed by 4 settings of .zeppelin.toml: 12 files excluded, 1 plugin off, 2 detectors off, 3 findings suppressed (--verbose lists them)`

One option reads `1 setting`. When every part is zero the colon and the parts are left out: `Scan narrowed by 2 settings of .zeppelin.toml (--verbose lists them)`.

#### Rule: list with --verbose

With `--verbose` the hint in brackets is left out and one line per option follows the line, in the order of the record: `exclude_paths`, `plugins.enabled`, the other top-level options, `[thresholds]`, `[context_adjustment]`, then the plugin options by plugin name. A line is two spaces, the option's TOML path, a colon and what it did:

- `exclude_paths`: the number of files (`  exclude_paths: 12 files excluded`), or `patterns added` when no file counts;
- `plugins.enabled`: the plugins, by name (`  plugins.enabled: gitleaks, presidio_pii off`);
- an `enabled_detectors` option: the detectors, in the order of the record (`  plugins.regex_pii.enabled_detectors: bsn, iban off`);
- any other option: its change in words — `raised`, `lowered`, `entries added`, `entries removed`, `switched on`, `switched off` or `changed` (`  thresholds.medium: raised`).

Every line is printed in its terminal-safe spelling (`terminal-safe-output`).

#### Rule: machine outputs

`--format json`, `--format result-json` and `--summary-json-out` SHALL have the same object `scan_coverage.narrowed_by_repo_config`, next to `files_not_read`:

- `narrowed`: `true` when `options` is not empty;
- `files_excluded`: integer;
- `plugins_disabled`: array of plugin names, ordered by name;
- `detectors_disabled`: object from plugin name to an array of detector names, both in the order of the record (plugins by name, detectors as the plugin's schema lists them);
- `findings_suppressed`: integer;
- `options`: array of objects with `option` (the TOML path) and `change` (the change code), in the order of the record.

`--format sarif` SHALL have `scanCoverage.narrowedByRepoConfig` in the run's `properties`, with `narrowed`, `filesExcluded`, `pluginsDisabled`, `detectorsDisabled`, `findingsSuppressed` and `options`.

The object is present in every machine output of every scan; when nothing was narrowed it is `{"narrowed": false, "files_excluded": 0, "plugins_disabled": [], "detectors_disabled": {}, "findings_suppressed": 0, "options": []}`. `schema_version` stays 1. No existing field of any output changes.

#### Rule: names and counts only

The report holds numbers, plugin names, detector names, option paths and change codes. It SHALL NOT hold a value the repository's configuration supplies — an exclude pattern, a hint, a placeholder value, a number — nor a file path or a match. The result-json payload therefore still carries nothing of the repository's content.

#### Rule: the repository layer only

The report covers the repository's own configuration. What the org layer or a command-line option narrowed (`--exclude`, `--disable-plugin`) is not in it. The skipped-plugins warning (`skipped-plugins-warning`) is unchanged and still names every plugin that did not run, whatever switched it off.

#### Scenario: line in plain output

- GIVEN a repository with `app.py`, `vendor/a.py` and `vendor/b.py`, whose `.zeppelin.toml` sets `exclude_paths = ["vendor/**"]`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 1 setting of .zeppelin.toml: 2 files excluded (--verbose lists them)` directly above the TLP summary line
- AND stderr has no line about it

#### Scenario: line in rich output

- GIVEN the same repository
- WHEN the user runs `zeppelin scan`
- THEN the output has the same sentence above the TLP summary line

#### Scenario: nothing printed without repository configuration

- GIVEN a repository without a `.zeppelin.toml`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `Scan narrowed`

#### Scenario: nothing printed when the configuration narrows nothing

- GIVEN a repository whose `.zeppelin.toml` sets `cache = "off"`, lowers `[thresholds] low` and sets `exclude_paths = ["build/**"]` with no `build` directory
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has no line containing `Scan narrowed`

#### Scenario: only settings without a count

- GIVEN a repository whose `.zeppelin.toml` raises `[thresholds] medium` and lowers `[plugins.regex_pii] max_file_size`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 2 settings of .zeppelin.toml (--verbose lists them)`

#### Scenario: every part

- GIVEN a repository whose `.zeppelin.toml` excludes two files, sets `[plugins] enabled = ["regex_pii", "structured_pii"]`, leaves two detectors out of `[plugins.regex_pii] enabled_detectors` and adds a `[plugins.structured_pii] false_positive_hints` entry that matches one value
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stdout has the line `Scan narrowed by 4 settings of .zeppelin.toml: 2 files excluded, 5 plugins off, 2 detectors off, 1 finding suppressed (--verbose lists them)`

#### Scenario: list with --verbose

- GIVEN a repository whose `.zeppelin.toml` excludes two files with `vendor/**`, sets `[plugins.regex_pii] enabled_detectors = ["email", "iban", "bsn", "ssn", "cpr", "phone", "steuer_id"]` and raises `[thresholds] medium`
- WHEN the user runs `zeppelin scan --non-interactive --verbose`
- THEN stdout has `Scan narrowed by 3 settings of .zeppelin.toml: 2 files excluded, 2 detectors off` followed by the lines `  exclude_paths: 2 files excluded`, `  thresholds.medium: raised` and `  plugins.regex_pii.enabled_detectors: personnummer, foedselsnummer off`, above the TLP summary line

#### Scenario: above the files-not-read line

- GIVEN a repository with a PNG image whose `.zeppelin.toml` excludes one other file
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the last three lines of stdout are the scan-narrowing line, the files-not-read line and the TLP summary line, in that order

#### Scenario: exit code is unchanged

- GIVEN a repository whose only file with a secret is excluded by its own `exclude_paths`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN the output has `Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded (--verbose lists them)` and `TLP: GREEN`, and the exit code is 0

#### Scenario: plugin switched off keeps its warning

- GIVEN a repository whose `.zeppelin.toml` sets `[plugins] enabled = ["regex_pii"]`
- WHEN the user runs `zeppelin scan --non-interactive`
- THEN stderr has the skipped-plugins warning naming the six other default-enabled plugins
- AND stdout has `Scan narrowed by 1 setting of .zeppelin.toml: 6 plugins off (--verbose lists them)`

#### Scenario: JSON output

- GIVEN a repository whose `.zeppelin.toml` excludes two files with `vendor/**`, sets `[plugins] enabled = ["regex_pii", "infrastructure"]` and `[plugins.regex_pii] enabled_detectors = ["email"]`, and raises `[thresholds] medium`
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.narrowed_by_repo_config` has `narrowed` `true`, `files_excluded` 2, `plugins_disabled` with the five other default-enabled plugins, `detectors_disabled.regex_pii` with the eight other detectors, `findings_suppressed` 0 and `options` with `exclude_paths` (`added`), `plugins.enabled` (`removed`), `thresholds.medium` (`raised`) and `plugins.regex_pii.enabled_detectors` (`removed`)
- AND `scan_coverage.files_not_read` and every finding keep every field they had

#### Scenario: JSON output when nothing was narrowed

- GIVEN a repository without a `.zeppelin.toml`
- WHEN the user runs `zeppelin scan --format json`
- THEN `scan_coverage.narrowed_by_repo_config` is `{"narrowed": false, "files_excluded": 0, "plugins_disabled": [], "detectors_disabled": {}, "findings_suppressed": 0, "options": []}`

#### Scenario: result-json has names and counts, no values

- GIVEN a repository whose `.zeppelin.toml` sets `exclude_paths = ["vendor/**"]` (two files), top-level `false_positive_hints = ["exampleco"]` and `[thresholds] medium = 0.75`
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`, or any format with `--summary-json-out`
- THEN the payload's `scan_coverage.narrowed_by_repo_config` has `files_excluded` 2 and the options `exclude_paths`, `thresholds.medium` and the `false_positive_hints` option of each PII plugin that ran
- AND the texts `vendor`, `exampleco` and `0.75` appear nowhere in the payload
- AND `schema_version` is 1

#### Scenario: SARIF output

- GIVEN a repository whose `.zeppelin.toml` excludes two files
- WHEN the user runs `zeppelin scan --format sarif`
- THEN the run's `properties.scanCoverage.narrowedByRepoConfig` has `narrowed` `true`, `filesExcluded` 2 and one option, `exclude_paths` with `added`
- AND `properties.scanCoverage.filesNotRead` and `properties.tlpLevel` are unchanged

#### Scenario: machine formats print nothing else

- GIVEN a repository whose `.zeppelin.toml` excludes two files
- WHEN the user runs `zeppelin scan --format json`
- THEN stdout is one valid JSON document and stderr has no line about the narrowing

#### Scenario: org layer and command line are not reported

- GIVEN a repository without a `.zeppelin.toml`, an org layer that excludes `dist/**` and raises a threshold, and a file under `dist`
- WHEN the user runs `zeppelin scan --non-interactive --org-config <dir> --exclude 'docs/**' --disable-plugin gitleaks`
- THEN the output has no line containing `Scan narrowed`
- AND with `--format json`, `scan_coverage.narrowed_by_repo_config.narrowed` is `false`
