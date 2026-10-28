## Context

Zeppelin's full-repo scan re-validates every file on every invocation. On large
repos this is too slow for PR CI, and the cost is dominated by a few plugins
(presidio in particular). A PR typically touches a small file set, so scanning only the
changed files keeps the developer loop fast while the existing full scan remains
the authoritative inventory.

Current state:
- `gitutil.py` already wraps the `git` CLI with fail-soft helpers (`run_git`,
  `is_git_repo`, `git_head_sha`, `git_repo_slug`, `inspect_git`). All degrade to
  `None` when git is absent.
- `scanner.scan(root)` discovers files internally via `_discover_files(root)`,
  builds a `ScanContext(files=...)`, and applies exclude patterns. Single-file
  mode already bypasses discovery with an explicit one-element file list.
- `cli.py` resolves a `cache_mode` from `--no-cache` / `--cache-readonly` /
  `--refresh-cache` (mutually exclusive) and `config.cache`.
- `result_json.build_result_json()` already calls `inspect_git()` and emits
  `repo` / `ref` / `sha`; `schema_version` is 1, and recent additions
  (`timing`, `plugins_skipped`, `active_by_trust`) were all additive without a
  bump.
- `scan.yml` already branches on `github.event_name == 'pull_request'` (it skips
  the result artifact upload for PRs).

Constraint from project philosophy (owner, 2026-06-19): Zeppelin classifies
AI-readiness for the central dashboard; it is **not** a release/deploy gate. A
post-merge full-scan AMBER/RED reflected on the dashboard is the intended
outcome, not a blocker.

## Goals / Non-Goals

**Goals:**
- A 1-file PR scans in time proportional to that file, not the whole repo.
- Constrain the scan to whole changed files via a git base ref, computed natively
  inside Zeppelin (no caller-supplied file list).
- Make the scan mode explicit in machine-readable and terminal output so
  consumers never treat a partial diff result as authoritative.
- Fail loud on an unresolvable base ref — never report a false GREEN from
  scanning zero files.
- Wire `scan.yml` so PRs scan diff, and push/schedule/dispatch stay full.

**Non-Goals:**
- Hunk-only scanning (whole changed files only; hunk-level is future work).
- A `--files-from` / external file-list input.
- Diff scanning on push-to-main (push stays full by decision).
- Auto-forcing full mode when a PR changes the ruleset/config (rejected — noisy
  during heavy Zeppelin development).
- Treating any scan result as a release gate.
- "New since main" finding attribution / per-line blame (diff against base to
  report only newly-introduced findings). Whole-file scan is intentional.
- Git history scanning and presidio perf work (tracked separately).

## Decisions

### D1: Native git diff, not a caller-supplied file list

`--changed-since <ref>` computes the changed-file set inside Zeppelin using the
existing `git` CLI wrappers. A new `gitutil.changed_files(root, base_ref)` helper
runs the diff and returns repo-relative paths.

*Why over `--files-from <list>`:* passing a file list as CLI args can exceed
`ARG_MAX` on large PRs; passing it through a shell/workflow is where filenames
with whitespace, newlines, or special characters break. Reading the list in-process
from git output sidesteps both. We already own the git plumbing, so the helper
lives next to the existing wrappers. A file-list escape hatch only earns its keep
in non-git contexts, of which we have no current use case.

### D2: Merge-base (three-dot) diff semantics, `--diff-filter=ACMRT`

The helper resolves `git merge-base <base_ref> HEAD`, then runs
`git diff --name-only --diff-filter=ACMRT <merge-base> HEAD`.

- **Three-dot / merge-base** matches what a PR "changed files" view shows:
  changes introduced on the branch since it diverged from the base, not changes
  the base made afterward. Implemented as an explicit merge-base resolution
  rather than relying on `git diff A...B` so the failure modes (unknown ref, no
  common ancestor) are inspectable and can fail loud per D4.
- **`--diff-filter=ACMRT`** keeps Added, Copied, Modified, Renamed (new path),
  and Type-changed files, and drops Deleted (D) — a deleted file has nothing to
  scan. Renames report the new path, which is what we want to scan.

*Alternative considered:* two-dot `git diff <base> HEAD` (symmetric diff including
base-side changes) — rejected because it would scan files the PR didn't touch
whenever the base branch moved ahead.

*Working-tree vs HEAD:* the diff is computed against `HEAD`. In CI everything is
committed, so this is exact. For local use, uncommitted working-tree edits are
out of scope for v1 (a developer can commit, or run a normal full scan).

### D3: Whole changed files, not hunks

The scanner receives the full changed-file set and scans each file end-to-end.
Many detectors are context-aware (variable assignments, surrounding comments,
file type); scanning only hunks would change confidence for a match seen out of
context, and would hide pre-existing findings in a touched file that reviewers
should see. Hunk-only stays a future optimization.

*Consequence (accepted):* a diff scan surfaces pre-existing findings in touched
files. This is desirable — reviewers get full context for files they are already
changing.

### D4: Fail loud on unresolvable base ref (exit 255)

If the path is not a git repo, the ref is unknown, or the checkout is too shallow
to contain the merge-base, `changed_files` signals failure (raises a typed error)
and the CLI exits **255** with an actionable message (e.g. "fetch the base ref"
/ "checkout with fetch-depth: 0"). A diff scan that silently finds zero files
would report GREEN — a false all-clear, the exact failure mode CLAUDE.md warns
against. This is distinct from the existing fail-soft `inspect_git()` contract:
metadata best-effort returns `None`, but a requested diff scope that cannot be
computed is a hard error.

**Exit code 255, not a bare non-zero.** The scan exit codes 0/1/2 are all
meaningful TLP levels (GREEN/AMBER/RED per `cli-interface:scan-exit-codes`), so a
GitDiffError that exited 1 or 2 would be read by a CI gate as AMBER/RED — the
exact ambiguity the `FatalPluginError` design avoids by using 255 ("a CI gate
configured to tolerate AMBER must not mistake 'the scan aborted' for 'findings
present'"). A diff scope that cannot be computed produces no TLP, so it reuses
the same non-TLP code, 255. (The separate cache-flag conflict in D5 is a Click
`UsageError` → exit 2, which is correct: it is a pre-scan usage error matching
the existing cache-flag-conflict convention, not a scan outcome.)

### D5: `--changed-since` forces cache off; mutually exclusive with cache flags

Diff mode sets `cache_mode = "off"` (no read, no write). The win comes from
scanning few files, not from caching, and cache-off keeps semantics simple and
the result reproducible. `--changed-since` combined with any of `--no-cache` /
`--cache-readonly` / `--refresh-cache` is a `UsageError` (cache is already off;
the combination is contradictory or redundant). The existing cache-flag
mutual-exclusion check is extended to include this.

### D6: Scanner accepts an explicit changed-file set

`scanner.scan()` gains an optional parameter (e.g. `changed_files: list[Path] |
None`) carrying repo-relative paths. When provided, discovery is skipped and the
file set is the intersection of the provided paths with the exclude rules (so
org/repo excludes still apply and a changed file under an excluded path is not
scanned). This reuses the single-file-mode seam: discovery is bypassed and a
`ScanContext` is built from the explicit list. Cache eviction of missing files is
skipped in this mode (the file list is not the full repo), mirroring single-file
mode — moot anyway since the cache is off in diff mode, but kept correct if the
API is reused.

The explicit set is also filtered the same way `_discover_files` filters a walk:
each supplied path must be an existing regular file. `--diff-filter=ACMRT`
already drops deletions, but a changed symlink, FIFO, or other special file could
otherwise reach the readers and block on `open("rb")` — the same `.is_file()`
(`S_ISREG`) guard that discovery applies is applied here.

*Scan-root vs git-root:* `changed_files` returns paths relative to the git
top-level, while `ScanContext.files` are relative to the scan root. v1 assumes
the two coincide (CI always scans the repo root). Scanning a subdirectory of a
repo with `--changed-since` is out of scope for v1 (see D5/CLI: the path must be
the repository root); the CLI rejects a single-file path combined with
`--changed-since`.

### D7: `scan_mode` in result-json (additive, schema_version stays 1)

`build_result_json()` gains a `scan_mode` field: `"full"` for a normal scan,
`"diff"` when `--changed-since` was used. In diff mode an additional `base_ref`
(the ref passed) is emitted. The addition is additive alongside `repo`/`ref`/`sha`,
following the `timing` / `plugins_skipped` / `active_by_trust` precedent, so
`schema_version` stays 1. The CLI passes the mode/ref into `build_result_json()`.

*Why emit `scan_mode` even though the dashboard never sees a diff run:* the
reusable workflow skips the result-artifact upload on `pull_request` (D8), so a
diff result never reaches the central dashboard — on the dashboard `scan_mode` is
always `"full"`. The field exists as defense-in-depth for any consumer that does
produce `result-json` from a `--changed-since` run (manual use, a future
non-dashboard pipeline): it makes the partial nature machine-detectable so a diff
result can never be silently mistaken for an authoritative inventory. The
dashboard side only needs to tolerate the additive field, which it already does
(`ci-dashboard` handles missing/older `schema_version` fields gracefully).

Terminal output gains a visible banner in diff mode: "Diff scan — N changed
file(s) since <ref>; this is NOT a full-repo scan." When the resolved set is
empty (a PR that only deletes files, or whose every changed file is excluded),
the banner states "0 changed files to scan since <ref>" so a GREEN result is
never mistaken for a clean full scan. So an interactive user is never misled by a
GREEN that only looked at a subset.

### D8: scan.yml — PR diff, everything else full

On `pull_request`, the workflow passes `--changed-since ${{
github.event.pull_request.base.sha }}` through `scan-args`. The caller passes a
base **commit SHA**, and the `changed_files` helper computes the merge-base from
it (D2) — the workflow does not pre-resolve a merge-base. `base.sha` is chosen
over a branch name (`origin/<base>`) deliberately: a default `pull_request`
checkout does not create an `origin/<base>` remote-tracking ref, so a branch name
would not resolve, whereas `base.sha` is always a real commit object.

The "repo under scan" checkout must set `fetch-depth: 0` so the base commit and
the merge-base are reachable — `actions/checkout` is shallow (`fetch-depth: 1`)
by default, which would make the merge-base unresolvable and trip D4's fail-loud.

*HEAD on a PR run* is the default `actions/checkout` merge ref
(`refs/pull/N/merge` — the PR head merged into the base tip), not the raw PR
head. `merge-base(base.sha, HEAD)` resolves to the base tip, and the
merge-base..HEAD diff is exactly the PR's net change set, which is what we want
to scan. The workflow keeps the default checkout ref rather than checking out
`head.sha`.

On push, schedule, and workflow_dispatch the workflow runs the full scan
unchanged, including the result-artifact upload to the dashboard. No
auto-force-full path-filter (a non-goal).

## Risks / Trade-offs

- **Diff mode is blind to unchanged files.** A secret already in an untouched
  file is invisible to the PR scan. → Mitigated by the scheduled/push full scan,
  which is authoritative and feeds the dashboard. Documented explicitly.
- **Detector/config drift makes unchanged files newly RED post-merge.** A
  Zeppelin upgrade or allow-list/threshold change can flag previously-clean files;
  the diff scan won't catch it, so it appears on the next full/scheduled scan
  after merge. → Accepted by design: Zeppelin is not a release gate; the dashboard
  reflecting AMBER/RED is the intended outcome, and re-baselining on upgrade is an
  operational practice, not a code mitigation.
- **Shallow CI checkout missing the base.** → D4 fails loud with an actionable
  message; scan.yml fetches the base (D8) so the common path just works.
- **Force-push / first-push edge cases on push events.** → Out of scope: push
  events stay full scans, so there is no `before..after` range to resolve.
- **Renames/type-changes.** → `--diff-filter=ACMRT` covers new path for renames
  and type-changed files; deletions are correctly skipped.
- **A diff result mistaken for authoritative by a consumer.** → `scan_mode` field
  (D7) and terminal banner make the partial nature explicit and machine-detectable.
