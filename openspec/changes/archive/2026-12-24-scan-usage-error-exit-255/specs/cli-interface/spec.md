# Spec Delta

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
