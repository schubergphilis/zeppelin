## 1. Git helper (shared-gitutil) — `engine`

- [x] 1.1 Add `changed_files(root, base_ref)` to `src/zeppelin/gitutil.py`: resolve `git merge-base <base_ref> HEAD`, then `git diff --name-only --diff-filter=ACMRT <merge-base> HEAD`; return repo-relative `list[Path]`
- [x] 1.2 Define a typed error (e.g. `GitDiffError`) and raise it on fail-loud conditions: not a git repo, unresolvable ref, git unavailable, no merge-base (too-shallow checkout) — distinct from the fail-soft `inspect_git` `None` contract. The CLI maps this to exit 255 (see 3.3)
- [x] 1.3 Unit tests in `tests/` (real temp git repos): added/modified/renamed (new path)/deleted/type-changed; unresolvable ref raises; non-git dir raises; shallow-checkout-no-merge-base raises — `quality`

## 2. Scanner explicit file set (pipeline-scanning) — `engine`

- [x] 2.1 Add an optional `changed_files: list[Path] | None` parameter to `Scanner.scan()`; when provided, bypass `_discover_files` and build `ScanContext` from the supplied set (reuse the single-file-mode seam)
- [x] 2.2 Apply configured + default exclude patterns to the supplied set (reuse `_build_exclude_patterns` / `_is_excluded`); drop excluded paths
- [x] 2.3 Filter the supplied set to existing regular files (`.is_file()` / `S_ISREG`), mirroring `_discover_files`, so a changed symlink/FIFO/special file never reaches the readers
- [x] 2.4 Skip missing-file cache eviction in this mode (as single-file mode does)
- [x] 2.5 Tests: only supplied files scanned; excludes still applied; non-regular-file path dropped; empty set → GREEN, scans nothing — `quality`

## 3. CLI `--changed-since` (cli-interface) — `engine`

- [x] 3.1 Add `--changed-since <ref>` option to `scan` in `src/zeppelin/cli.py`
- [x] 3.2 Force `cache_mode = "off"` when set; extend the existing cache-flag mutual-exclusion check so `--changed-since` + any of `--no-cache`/`--cache-readonly`/`--refresh-cache` raises `UsageError` (exit 2) before scanning
- [x] 3.3 Call `gitutil.changed_files`; on `GitDiffError` print an actionable message (fetch base ref / checkout with fetch-depth: 0) and exit **255** (the non-TLP "scan could not run" code, matching `FatalPluginError`; never 0/1/2, which collide with GREEN/AMBER/RED) — never report GREEN
- [x] 3.4 Reject `--changed-since` when the scan path is a single file (it requires a repository root); raise `UsageError` (exit 2)
- [x] 3.5 Pass the changed-file set into `Scanner.scan(changed_files=...)`
- [x] 3.6 Tests: only changed files scanned + cache off; conflicting cache flags exit 2; single-file path + `--changed-since` exit 2; unresolvable ref / non-git dir exit 255 (not GREEN); excluded changed file skipped — `quality`

## 4. Result output: scan_mode (cli-interface) — `engine`

- [x] 4.1 Add `scan_mode` (`full`|`diff`) + base ref (diff only) to `build_result_json()` in `src/zeppelin/result_json.py`; additive, `schema_version` stays 1; thread the mode/ref from the CLI
- [x] 4.2 Add the diff-scan banner to rich and plain terminal output ("diff scan over N changed file(s) since <ref> — NOT a full-repo scan"); when the resolved set is empty, state "0 changed files to scan since <ref>"
- [x] 4.3 Tests: full → `scan_mode: full`; diff → `scan_mode: diff` + base ref, all pre-existing keys unchanged; terminal banner present in diff mode (including the empty-set wording), absent in full mode — `quality`

## 5. Reusable workflow (ci-reusable-workflow) — `engine`

- [x] 5.1 In `.github/workflows/scan.yml`, on `pull_request`: set `fetch-depth: 0` on the "repo under scan" checkout so the base commit is reachable, and append `--changed-since ${{ github.event.pull_request.base.sha }}` to `scan-args` (pass the base commit SHA; the helper computes the merge-base — do not pre-resolve it, and do not pass a branch name, which a default PR checkout does not create as a tracking ref)
- [x] 5.2 Leave push/schedule/workflow_dispatch as full scans (unchanged, including result-artifact upload); no auto-force-full path-filter
- [x] 5.3 Update the `scan.yml` header comment to document PR=diff / push=full and what diff mode cannot see

## 6. Documentation — `quality`

- [x] 6.1 USERMANUAL: `--changed-since` usage, cache-off + fail-loud behavior, when each CI mode runs
- [x] 6.2 ARCHITECTURE: diff vs full scan model, `scan_mode` field, and the explicit "diff mode cannot see unchanged files; the full/scheduled scan is the safety net; Zeppelin is not a release gate" note
- [x] 6.3 Confirm downstream dashboard consumers tolerate the additive `scan_mode`/`base_ref` fields (cross-check ci-result-collection / ci-dashboard docs). Note: PR diff runs do not upload a result artifact (D8), so the dashboard only ever receives `scan_mode: full`; the field's value is for any consumer that produces `result-json` from a `--changed-since` run, not for the dashboard

## 7. Verify & quality gate

- [x] 7.1 `ruff check` and `ruff format` clean
- [x] 7.2 Run targeted test suites for gitutil, scanner, cli, result_json locally (avoid full pytest — container OOM)
- [x] 7.3 Sample-data validation: `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` (full) matches `../sample-datasets/docs/synthetic-sensitive-data.md` — confirm no regression from the scanner file-set change (full path unchanged; RED with 684 active findings. NOTE: gitleaks binary absent in this container, so the gitleaks secret findings were not produced — verified with `--disable-plugin gitleaks`; the full-discovery path is structurally untouched by this change)
- [x] 7.4 Sample-data diff check: in a git checkout of the sample dataset, modify one file, run `zeppelin scan --changed-since <base>` and confirm only that file is scanned, cache is off, and `scan_mode: diff` is emitted (verified: 1 changed file scanned, banner shown, whole-file scan caught the pre-existing SECRET → RED, `scan_mode: diff` + `base_ref` in result-json)
- [x] 7.5 `openspec validate diff-scan-mode --strict` passes
