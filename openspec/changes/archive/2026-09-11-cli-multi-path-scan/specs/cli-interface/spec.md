## ADDED Requirements

### Requirement: multi-path-scan-arguments

The scan command SHALL accept one or more PATH arguments. Each argument MAY be
a regular file or a directory. When no PATH argument is given, the command
SHALL scan the current directory, exactly as it does today.

A PATH argument that does not exist SHALL be rejected with a usage error
(exit code 2) before any scanning starts.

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
the command SHALL fail with a usage error (exit code 2) naming the conflicting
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
- THEN the command exits with code 2 and a usage error naming both project roots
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

## MODIFIED Requirements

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
with any cache-control flag SHALL fail with a usage error (exit code 2) before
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
(exit code 2) before any scanning starts.

The `--changed-since` flag SHALL accept at most one PATH argument. Specifying it
with two or more PATH arguments SHALL fail with a usage error (exit code 2)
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
- THEN it exits with code 2 and a usage error naming the conflicting flags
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
- THEN it exits with code 2 and a usage error
- AND no scan is performed

#### Scenario: changed-since on a repository subdirectory is rejected

- GIVEN a scan path that is a subdirectory below the git working-tree root
- WHEN the user runs `zeppelin scan path/to/subdir --changed-since main`
- THEN it exits with code 2 and a usage error
- AND no scan is performed

#### Scenario: changed-since with multiple paths is rejected

- GIVEN a git repository
- WHEN the user runs `zeppelin scan src/ tests/ --changed-since main`
- THEN it exits with code 2 and a usage error stating that `--changed-since`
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
