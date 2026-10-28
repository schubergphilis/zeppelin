## Why

Full-repo scans re-validate the entire codebase on every PR even though a PR
typically touches a handful of files, which makes Zeppelin too slow to sit
comfortably in PR CI on larger repos, a cost dominated by presidio.
A PR-scoped diff scan keeps new sensitive data from landing without re-scanning
unchanged files on every push, while the existing full scan remains the
authoritative inventory.

## What Changes

- Add a `--changed-since <ref>` flag to `zeppelin scan` that constrains the scan
  to files changed relative to a git base ref (whole changed files, not hunks).
- Compute the changed-file set natively in Zeppelin via a new git helper
  (merge-base + `git diff --name-only --diff-filter=ACMRT`), so callers never
  pass a file list (avoids ARG_MAX limits and filename-escaping pitfalls).
- `--changed-since` forces the cache off (no read, no write) and is mutually
  exclusive with the cache-control flags.
- **Fail loud** when the base ref cannot be resolved (not a git repo, unknown
  ref, shallow checkout missing the base): exit **255** (the non-TLP "scan could
  not run" code, as `FatalPluginError` uses) with a clear error rather than
  silently scanning zero files and reporting a false GREEN.
- Scan **whole changed files**, surfacing pre-existing findings in touched files
  so reviewers get full context. Deletions are skipped; renames scan the new path.
- Add a `scan_mode` field (`full` | `diff`, plus the base ref in diff mode) to
  the `result-json` payload and a visible "diff scan, not full repo" banner to
  terminal output, so downstream consumers never treat a partial diff result as
  authoritative.
- Reusable workflow (`scan.yml`): `pull_request` events scan in diff mode by
  passing the PR base commit SHA (`github.event.pull_request.base.sha`) as
  `--changed-since` (the helper computes the merge-base from it) and checking out
  with `fetch-depth: 0` so the base is reachable; push-to-main, schedule, and
  dispatch keep the full scan unchanged (authoritative report to the central
  dashboard).

Detection-quality note: diff mode is blind to unchanged files by construction.
Findings that newly appear in unchanged files (from a detector/config change)
surface on the next full or scheduled scan and are reflected on the dashboard —
this is accepted by design, not mitigated in diff mode. Zeppelin is a
classification signal for the dashboard, not a release gate, so a post-merge
full-scan AMBER/RED is the intended outcome rather than a blocker.

## Capabilities

### New Capabilities
- `shared-gitutil`: git metadata and diff helpers used by scan-time code —
  specifically the changed-files helper that resolves a base ref to the set of
  files changed since it, with fail-loud semantics on unresolvable refs.

### Modified Capabilities
- `cli-interface`: new `--changed-since` flag (cache-off, mutually exclusive with
  cache flags, fail-loud on bad ref); `result-json` gains an additive `scan_mode`
  field; terminal output gains a diff-scan banner.
- `pipeline-scanning`: file discovery can be restricted to an explicit
  caller-supplied changed-file set, with exclude patterns still applied.
- `ci-reusable-workflow`: `pull_request` runs default to diff mode (with the base
  ref fetched); push/schedule/dispatch remain full scans.

## Impact

- Code: `src/zeppelin/gitutil.py` (new `changed_files` helper), `src/zeppelin/cli.py`
  (`--changed-since` flag, mode wiring), `src/zeppelin/scanner.py` (explicit file
  set), `src/zeppelin/result_json.py` (`scan_mode` field), terminal output.
- CI: `.github/workflows/scan.yml` (PR diff branch + base-ref fetch).
- Docs: USERMANUAL, ARCHITECTURE, `scan.yml` header — when each mode runs and
  what diff mode cannot see.
- No new runtime dependencies (uses the existing `git` CLI wrappers).
- Plugins: none changed; detection logic and confidence are untouched.
