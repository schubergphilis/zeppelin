## Why

A repo's onboarding PR — the one that first adds the caller workflow — runs a diff scan (`--changed-since <base.sha>`), and the only thing in that diff is the workflow file itself. The scan therefore reports GREEN on a repo nobody has ever scanned. The first push to main after merge runs the authoritative full scan and surfaces every pre-existing finding at once, as a failing check on the default branch with no PR context.

In one onboarded repository (`example-org/batch-scheduler`, for example) the onboarding PR passed clean and the first post-merge run classified the repo AMBER on 16 PII and 2 infrastructure findings, none of them introduced by that PR. The team that just installed a scanner got an unreviewed red default branch instead of a chance to triage.

This is a **coverage false negative, not a detection one**: every detector behaved correctly on the one file it was given. The repo-level GREEN was wrong because the scan scope was wrong, and scope is exactly what a diff scan cannot widen on its own. Zeppelin's contract is that GREEN means a repo is AI-ready, so a GREEN that only ever looked at a workflow file is the most expensive kind of wrong answer this tool can give.

## What Changes

- On `pull_request` events the reusable workflow (`.github/workflows/scan.yml`) detects whether the caller's own workflow file existed at the PR base commit. If it did not, this PR is onboarding Zeppelin, so the workflow runs a **full** scan instead of a diff scan.
- Detection is a two-step `git cat-file -e` probe against already-fetched history: base commit reachable, then workflow path present at that commit. No Actions API call and no additional `GITHUB_TOKEN` permission — the job keeps `contents: read`.
- When the base commit is unreachable, `--changed-since` stays in place so the CLI fails loud (exit 255) exactly as it does today. A broken checkout must not silently become a full scan.
- A `::notice::` annotation reports the detection, naming the resolved workflow path and stating that the findings are pre-existing.
- The three stale `pr-trigger-behavior` claims that PR runs pass no `--org-config` and never use `CONFIG_PAT` are corrected. Commit `a79a238` made PR runs fetch org config; the spec and `docs/USERMANUAL.md` were never updated to match.

Not a breaking change. For every already-onboarded repo the probe finds the workflow file at the base and the invocation is byte-identical to today's.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ci-reusable-workflow`: `pr-trigger-behavior` gains the onboarding-detection behaviour, and its three claims about PR-run org config are corrected to match shipped behaviour.

## Impact

No change to any detector, plugin, confidence value, threshold, or scanner component. Nothing under `src/zeppelin/` is touched, so the plugin `version` fields and the scan cache are unaffected. False-positive rates are unchanged; the false-negative reduced is the repo-level one described above.

Affected: `.github/workflows/scan.yml`, `openspec/specs/ci-reusable-workflow/spec.md`, `docs/USERMANUAL.md`, and the onboarding docs that describe when a PR scans diff versus full.

Consumers pinned to `scan.yml@main` pick this up on their next run with no edits. Because the logic is workflow YAML, it is independent of the `source-ref` input and needs no Zeppelin release. Consumers pinned to a tag get it when they re-pin.

Two accepted side effects: a repo that renames or moves its caller workflow gets one full scan on that PR and none after, and a forced-full PR scan runs with the cache in its normal mode rather than forced off (`--changed-since` is what forces it off). Both are documented rather than solved.
