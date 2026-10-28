## MODIFIED Requirements

### Requirement: clean-command

The CLI SHALL provide a `clean` subcommand that housekeeps `.zeppelin-allow` files under a path argument defaulting to the current directory.

By default the command SHALL remove duplicate, subsumed, invalid, and stale entries as defined by the allow-cleanup capability, and write the result to the affected `.zeppelin-allow` files.

The command SHALL accept:

- `--dry-run` — report what would be removed and write nothing. This covers the scan cache as well as the allow files: teams commit `.zeppelin-cache.json`, so a preview run that rewrote it would dirty a tracked file.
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

## REMOVED Requirements

### Requirement: clean-ignores-org-config

**Reason**: Superseded by `clean-command`'s `--org-config` support and `pipeline-allow-cleanup`'s `cleanup-org-subsumption` (this change). `clean` no longer unconditionally ignores org configuration — when `--org-config` is supplied, org-level entries may act as read-only subsumers of repo-level entries.

**Migration**: None required. Any invocation that did not pass `--org-config` is unaffected. A caller that relied on `--org-config` being rejected as a usage error on `clean` should simply stop passing the flag; passing it now succeeds and may remove additional repo-level entries that an org entry covers.
