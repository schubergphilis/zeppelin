## Context

See proposal.md — Why. The requirements are in `specs/ci-reusable-workflow/spec.md`.

What matters for the approach:

- `.github/workflows/scan.yml` resolves the scan invocation in one shell step (`Resolve scan invocation`) that emits `scan-args` and `result-json-path` as step outputs. Appending `--changed-since ${{ github.event.pull_request.base.sha }}` on `pull_request` happens there and nowhere else.
- The job runs with `permissions: contents: read`. A called reusable workflow's permissions may only be equal to or more restrictive than the caller's, and callers do not declare a `permissions:` block, so the workflow inherits whatever the caller's organization sets as the default. Under a restricted default that is contents and packages read only.
- The repo under scan is checked out with `fetch-depth: 0` on `pull_request`, so the base commit and full history are already local by the time the resolve step runs. The resolve step runs before the Zeppelin source checkout, so the working tree is the repo under scan.
- Diff mode is enforced entirely by the presence of `--changed-since`. Omitting it yields exactly the invocation a push event produces.

## Goals / Non-Goals

Goals beyond the proposal's scope statement:

- Detection must be inert for every already-onboarded repo — the resulting `scan-args` byte-identical to today's.
- Detection must not weaken `changed-since-flag`'s fail-loud contract.
- A misfire must be visible in the run's own output, not inferred from scan duration.

Non-goals at the design level:

- No new workflow input, and no caller-side edit of any kind.
- No attempt to distinguish "first scan ever" in general. The signal is specifically "this PR introduces the caller workflow", which is narrower and answerable from git alone.

## Decisions

### D1: Probe git for the workflow file at the PR base, not the Actions API for prior runs

The question "has this repo been scanned before?" has an obvious answer in the Actions API — list prior successful runs, or look for a previous `zeppelin-result` artifact — and a less obvious one in git: was the caller's workflow file present at the PR base commit?

The API answer is unavailable in practice. Listing runs or artifacts needs `actions: read`, the workflow cannot grant itself a scope the caller's token lacks, and callers declare no `permissions:` block. Any consumer whose organization sets read-only default token permissions would get a hard failure at run start, and fixing that means editing the caller workflow — which forfeits the whole point of automatic detection. Artifact-based detection additionally expires: `retention-days: 90` means a repo dormant for a quarter reads as never scanned.

The git answer needs no permission beyond the `contents: read` the job already has, no network call, and no retention window. It is also a sharper question. "No prior run" is true of a repo whose first run failed to install; "the workflow file did not exist at the base" is true only of the commit that introduces Zeppelin.

### D2: Resolve the caller's workflow path by stripping the exact ref suffix

`github.workflow_ref` is `{owner}/{repo}/{path}@{ref}` and, in a called reusable workflow, refers to the run's entry-point workflow — the caller's file, which is what we need. `job_workflow_ref` is the context that names the reusable workflow file; confusing the two is the one mistake that would break this mechanism everywhere at once, since testing for `schubergphilis/zeppelin/.github/workflows/scan.yml` inside a consumer's repo never finds it and would read as onboarding on every pull request.

This repo has already established which is which the hard way. `1d86ef7` removed a `${WORKFLOW_REF##*@}` extraction that used `github.workflow_ref` to find the Zeppelin ref, because on a PR trigger it resolved to the caller's `refs/pull/N/merge` and the source checkout failed against `schubergphilis/zeppelin`. That failure is only possible if the value describes the caller, which is what makes it usable here.

The same evidence fixes the strip: the ref portion equals `github.ref` on the events this workflow handles, which is why removing that exact suffix is reliable.

The ref is stripped by removing the exact `@${{ github.ref }}` suffix, then the leading `owner/repo/`. The tempting `${REF%@*}` is wrong: with a branch named `feat@odd` the ref part is `refs/heads/feat@odd`, the non-greedy strip removes only `@odd`, and the resolved path keeps `@refs/heads/feat` attached. `${REF%%@*}` fixes that case but breaks on a workflow filename containing `@`. Stripping the known ref is exact in both.

If resolution yields an empty path, detection SHALL NOT fire and diff mode is kept. This is the deliberate direction to fail. A resolution bug that produces a non-existent path makes the probe fail, which reads as onboarding, which would full-scan every PR in every consumer repo indefinitely — a far larger harm than missing the one-time onboarding nicety. Keeping diff mode on a resolution failure preserves the status quo, and D5's annotation makes a wrong-but-non-empty path visible.

### D3: Two steps — base reachability first, then the path

`git cat-file -e` exits 128 both when the path is absent at a valid commit and when the commit itself is unresolvable. Verified in-repo:

```
$ git cat-file -e <real-sha>:.github/workflows/nope.yml   → 128
$ git cat-file -e <bogus-sha>:.github/workflows/scan.yml  → 128
```

Conflating them is not a cosmetic bug. `changed-since-flag` requires exit 255 when the change set cannot be computed — specifically so a too-shallow checkout cannot report GREEN on zero files. A single-probe implementation would read an unreachable base as onboarding, drop `--changed-since`, and turn that mandated hard failure into a passing full scan whose scope nobody chose. So `<base>^{commit}` is resolved first, and only a reachable base makes the path probe meaningful. An unreachable base keeps `--changed-since` and lets the CLI fail as specified.

`git cat-file -e` is preferred over `git show`/`git ls-tree` output parsing because it is an existence test by contract, with no stdout to interpret.

Both probes MUST sit inside an `if`/`else` guard. A `run:` step gets `bash --noprofile --norc -eo pipefail {0}`, so under `-e` a bare probe returning 128 aborts the whole resolve step rather than yielding a testable status:

```
$ bash -eo pipefail -c 'git cat-file -e <bad-sha>^{commit} 2>/dev/null; RC=$?; echo after'
(no output; script exits 128)

$ bash -eo pipefail -c 'if git cat-file -e <bad-sha>^{commit} 2>/dev/null; then ...; else ...; fi'
(runs to completion)
```

The failure lands on exactly the two cases this feature exists for — onboarding, and the unreachable base — because those are the runs where a probe is expected to return non-zero. A `; RC=$?` idiom that works when pasted into a terminal is therefore wrong here, which is why the harness must run under the same flags.

### D4: Express the decision by omitting `--changed-since`

Diff mode is a function of one argument. Onboarding therefore means "do not append it", not a new flag, a second invocation, or a mode variable threaded through the composite action. The resulting `scan-args` is exactly what a push event produces, so the full-scan path in the CLI, the composite action, and the cache all stay on code paths already exercised on every push.

The consequence worth naming: a forced-full PR scan runs with the cache in its normal mode, because it is `--changed-since` that forces the cache off. On a repo Zeppelin has never scanned the cache is cold, so this is immaterial in the case the feature exists for, and identical to a push scan in every other case.

### D5: A `notice` annotation, not a plain log line

`::notice::` matches the existing `::warning::` used for the org-config fallback, and unlike `echo` it surfaces on the run summary page and in the PR checks UI instead of inside a collapsed step. That placement is the point: the annotation is the only thing distinguishing "your PR check is red because of pre-existing findings" from "your PR introduced findings", and the onboarding team reads it at exactly the moment they need it.

The annotation names the resolved workflow path because that is what makes both accepted misfires diagnosable — a renamed workflow, and a resolution bug producing a wrong path.

### D6: PRs still emit no result artifact

`result-json-path` stays empty on `pull_request` and the upload step keeps its `github.event_name != 'pull_request'` guard. A pre-merge full scan describes a branch, not the default branch, and the dashboard's collection workflow provenance-verifies push-run artifacts. Publishing a PR-branch summary under the same artifact name would put unmerged state on the dashboard.

### D7: No `force-full-scan` input

An explicit input was considered and cut. It solves a different problem — deliberate re-baselining — and as an onboarding fix it depends on the team reading the docs first, which is the same weakness that makes a docs-only fix inadequate. It remains available as a later change; nothing here forecloses it.

### D8: Correct the stale `pr-trigger-behavior` claims in the same change

The requirement being modified asserts that PR runs pass no `--org-config`, never use `CONFIG_PAT`, and check out the Zeppelin source at `github.workflow_sha`. All three describe behaviour that changed in `a79a238` and `1d86ef7`. A MODIFIED delta must carry the whole requirement, so the alternative to fixing them is copying them forward — republishing three known-false `SHALL`s and leaving the `github.workflow_sha` claim contradicting `reusable-workflow-interface`, which already documents the `source-ref` input.

The `result-json-path` half of the org-config bullet is still accurate and is preserved.

## Risks / Trade-offs

- **Path resolution silently wrong → every PR full-scans.** The largest failure mode, because it degrades quietly and org-wide. → D2 keeps diff mode when resolution yields nothing, and D5's annotation prints the resolved path on every firing, so a wrong path is visible in the first affected run rather than inferred from slow PRs.
- **A repo that renames or moves its caller workflow gets one unexpected full scan.** The new path is absent at the base. → Accepted, one-shot, and the annotation names the path so the cause is obvious. Not worth detecting renames for.
- **A consumer that wraps `scan.yml` in its own reusable workflow resolves the outermost entry-point file, not the wrapper.** → Harmless for onboarding: on the PR that introduces Zeppelin the entry-point file is also new, so detection still fires. Documented.
- **An onboarding PR on a large repo is slower than the diff scan it replaces.** → Once per repo, and it is the run whose whole purpose is to be complete.
- **`github.workflow_ref`'s format is a GitHub contract this change depends on.** → A format change makes resolution produce a wrong or empty path, which lands in the two mitigations above rather than in a wrong scan scope.
- **Fork PRs.** The base commit is reachable under `fetch-depth: 0`, so the probe behaves identically. The org config checkout fails for want of a secret and falls back to local config, which is pre-existing behaviour now stated in the spec rather than contradicted by it.

## Migration Plan

No migration. The change is one workflow file; consumers pinned to `scan.yml@main` pick it up on their next run and consumers pinned to a tag on their next re-pin. Because the logic is workflow YAML, no Zeppelin release is involved and the `source-ref` input is irrelevant to it.

Rollback is reverting the workflow file on `main`, which takes effect for `@main` consumers on their next run.

## Open Questions

- How to verify onboarding detection end-to-end. The repo has no test surface for workflow YAML, and the positive path cannot be dogfooded here: Zeppelin's own caller workflow exists at every PR base, so detection correctly never fires. Deferred deliberately — the repo owner asked to discuss verification after the change is complete, and the answer changes neither the specs, the approach, nor the task breakdown.
