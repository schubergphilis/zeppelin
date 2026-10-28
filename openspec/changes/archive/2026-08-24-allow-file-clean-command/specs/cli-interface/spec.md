## ADDED Requirements

### Requirement: clean-command

The CLI SHALL provide a `clean` subcommand that housekeeps `.zeppelin-allow` files under a path argument defaulting to the current directory.

By default the command SHALL remove duplicate, subsumed, invalid, and stale entries as defined by the allow-cleanup capability, and write the result to the affected `.zeppelin-allow` files.

The command SHALL accept:

- `--dry-run` — report what would be removed and write nothing. This covers the scan cache as well as the allow files: teams commit `.zeppelin-cache.json`, so a preview run that rewrote it would dirty a tracked file.
- `--no-cache` and `--refresh-cache` — cache control with the same meaning as on `scan`, and mutually exclusive with each other. Staleness is judged from scan results, so a user who suspects the cache is misleading needs an in-command remedy rather than a separate priming run that may not resolve the same root or config hash. `clean` SHALL NOT accept `--cache-readonly`: it needs no user-facing flag for that mode, because `--dry-run` already selects read-only internally so a preview reads the same cache as the run it previews without writing to it.
- `--verbose` / `-v` — enable verbose logging, matching the other subcommands.

The command SHALL NOT accept plugin-selection flags. Narrowing the plugin set for a run that deletes suppressions is the failure mode `cleanup-stale-requires-trustworthy-scan` exists to prevent.

The command SHALL NOT accept an `--org-config` option. Cleanup considers repo-level entries only, per `cleanup-repo-scope-only`, so an org config directory would have nothing to contribute.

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

The command SHALL exit 0 when it completes, including when it removes nothing, when `--dry-run` is given, and when stale removal is skipped. It SHALL exit 1 on a configuration error or a failed rewrite, 2 on a usage error — mutually exclusive cache flags, or a `PATH` that does not exist or is not a directory, all reported before any scanning starts — and 255 when a `FatalPluginError` aborts its scan, matching `scan` and `baseline` so a CI gate reading 255 as "a detector never ran" treats `clean` the same way. Cleanup reports maintenance state, not repository classification, so it SHALL NOT use the TLP-based exit codes of `scan`.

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

### Requirement: clean-report-output

The report SHALL group removed entries by reason — invalid, duplicate, subsumed, stale, the classification order of `cleanup-scope-preservation` — and SHALL identify each removed entry by its `rule_id`, its redacted matched value, and the `.zeppelin-allow` file it came from.

Matched values SHALL be redacted using the same convention as other report surfaces. Cleanup output reaches terminals and CI logs, which are not an appropriate place to reprint secrets and PII in full.

For a subsumed removal, the report SHALL name the retained entry that covers it.

The report SHALL state the number of entries retained.

When stale removal was skipped, the report SHALL name which of the refusal reasons applied and state what the user must do to make stale evaluation possible. For an anomalously absent plugin it SHALL name the plugins and why each was absent. For an empty scan it SHALL distinguish no plugin having run, the scan having produced no findings, and findings not having been retained — an unqualified "skipped" leaves the user unable to tell a misconfiguration from an empty repository.

When stale entries were evaluated while some plugins were not enabled by the project's configuration, the report SHALL name those plugins, so the user can see the basis on which staleness was judged.

When a `.zeppelin-allow` file could not be parsed, the report SHALL name the file and the parse error, and state that the file was left unchanged.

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

#### Scenario: skipped stale removal is reported with the responsible plugins

- GIVEN a plugin raises an error during the scan
- WHEN the user runs `zeppelin clean`
- THEN the report states stale removal was skipped and names that plugin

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

#### Scenario: a failed rewrite is reported and not claimed as removed

- GIVEN a `.zeppelin-allow` file that cannot be written
- AND it contains an entry cleanup would remove
- WHEN the user runs `zeppelin clean`
- THEN the report names that file as failed
- AND does not list its entry among the removals
- AND the command exits non-zero

### Requirement: clean-ignores-org-config

The `clean` command SHALL NOT accept an `--org-config` option, unlike `scan`, `baseline`, and the TUI commands. Cleanup decides removals from repo-level entries only, so an org config directory has nothing to contribute, and accepting the flag would imply org entries influence the outcome.

The command SHALL NOT read or modify any file in an org config directory.

#### Scenario: org-config flag is rejected

- WHEN the user runs `zeppelin clean --org-config /tmp/org-config`
- THEN the command fails with a usage error
- AND no allow file is modified

#### Scenario: an org-covered repo entry is retained

- GIVEN an org `.zeppelin-allow` entry that covers a repo entry
- WHEN the user runs `zeppelin clean`
- THEN the repo entry is retained

## MODIFIED Requirements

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

#### Scenario: exit code consistent across output formats

- GIVEN a RED scan result
- WHEN the user runs `zeppelin scan --format json` or `zeppelin scan --format sarif`
- THEN the process still exits with code 2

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

### Requirement: cache-control

The `--no-cache` flag SHALL disable the scan cache entirely, forcing a full scan.

The `--cache-readonly` flag SHALL allow reading from cache but prevent writing to it.

The `--refresh-cache` flag SHALL force a full rescan that overwrites the cache: the scanner runs with cache mode "refresh" (no lookups served, fresh results written back). This is the recovery path for poisoned or stale cache entries, which `--no-cache` cannot repair because mode "off" never writes.

The flags `--no-cache`, `--cache-readonly`, and `--refresh-cache` SHALL be mutually exclusive: specifying more than one SHALL fail with a usage error (exit code 2) before any scanning starts. (Previously `--no-cache --cache-readonly` was accepted with silent `--no-cache` precedence; that contradictory combination now fails loudly.)

These flags are defined for the `scan` command. The `clean` command accepts `--no-cache` and `--refresh-cache` with the same meaning and the same exit-code-2 usage error, and does not accept `--cache-readonly`.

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
- THEN it exits with code 2 and a usage error naming the conflicting flags
- AND no scan is performed

#### Scenario: default cache follows config

- GIVEN no cache flags are specified
- WHEN the user runs `zeppelin scan`
- THEN the scanner runs with the cache mode from project configuration
