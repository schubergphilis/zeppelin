## ADDED Requirements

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

The `--changed-since` flag SHALL require the scan target to be a repository (not
a single file). Specifying `--changed-since` with a single-file scan path SHALL
fail with a usage error (exit code 2) before any scanning starts.

Configured and default exclude patterns SHALL still apply to the changed-file
set: a changed file under an excluded path SHALL NOT be scanned.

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

#### Scenario: excluded changed file is not scanned

- GIVEN a git repo where `vendor/lib.py` changed since `main`
- AND configuration excludes `vendor/*`
- WHEN the user runs `zeppelin scan --changed-since main`
- THEN `vendor/lib.py` is not scanned

### Requirement: result-json-scan-mode

The `result-json` format SHALL include a top-level `scan_mode` field, always
present, with value `"full"` for a normal whole-repo scan and `"diff"` when the
scan was constrained by `--changed-since`. In diff mode the payload SHALL also
include the base ref the diff was computed against. This addition is additive and
SHALL NOT remove or alter any existing field; `schema_version` SHALL remain 1,
following the `timing`, `plugins_skipped`, and `active_by_trust` precedent.

#### Scenario: full scan reports scan_mode full

- GIVEN a normal whole-repo scan
- WHEN the user runs `zeppelin scan --format result-json --non-interactive`
- THEN the payload contains `scan_mode` with value `"full"`

#### Scenario: diff scan reports scan_mode diff and base ref

- GIVEN a scan constrained by `--changed-since main`
- WHEN the user runs `zeppelin scan --changed-since main --format result-json --non-interactive`
- THEN the payload contains `scan_mode` with value `"diff"`
- AND the payload records the base ref `main`
- AND all pre-existing result-json keys remain present and unchanged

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
