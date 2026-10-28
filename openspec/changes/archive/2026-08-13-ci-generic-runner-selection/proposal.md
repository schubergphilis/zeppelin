# Proposal: ci-generic-runner-selection

## Why

Every job in this repo's CI hardcodes `runs-on: ubuntu-24.04` — five jobs across `code-ci.yml` (linting, testing), `pr-title.yml`, `release-drafter.yml`, and the reusable `scan.yml`. We want our own CI on a larger GitHub-hosted runner pool, which the naive fix achieves by swapping the label in all five places.

That naive fix breaks other consumers. `scan.yml` is a `workflow_call` reusable workflow consumed outside this repo (`example-org/zeppelin-configs` today, and teams that clone or fork Zeppelin). A hardcoded pool label in a shared workflow is a label those callers cannot reach: a job dispatched to a runner label with no matching runner does not fail fast, it queues indefinitely. The scan silently never reports. For a tool whose job is to classify AI-readiness, a scan that never runs is worse than a scan that fails — nobody gets a signal.

The tempting alternative — reading a `vars.*` configuration variable inside `scan.yml` — is unsafe for a different reason. GitHub does not document whether the `vars` context inside a *called* reusable workflow resolves against the caller's repository or the repository hosting the workflow file (neither the variables page nor the reusable-workflow page addresses the case). Building a cross-org interface on undocumented context resolution means a future GitHub behavior change silently reroutes other orgs' jobs to a pool they do not own.

Design principle 1 (*Generic: works for any organization — not tied to a specific team, customer, or policy*) applies to our CI surface, not just to detection rules.

## What Changes

- **`scan.yml` gains an optional `runs-on` input** (string, default `ubuntu-24.04`). Runner selection becomes an explicit, documented part of the reusable workflow's interface. Callers that pass nothing keep today's behavior exactly — no consumer repo needs to set a variable, create a runner group, or edit its caller workflow. An explicitly-empty value falls back to the default rather than emitting an invalid `runs-on: ''`.
- **`scan.yml` SHALL NOT read `vars.*` for runner selection.** The undocumented resolution context makes it unsuitable for a cross-org interface; the input keeps resolution in the caller's hands where it is unambiguous.
- **This repo's own workflows read a `ZEPPELIN_CI_RUNNER` Actions variable with an inline fallback** — `runs-on: ${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}`. These are not reusable workflows, so `vars` resolution is unambiguous. Set the variable to route our CI to our pool; leave it unset (a fork, a clone in another org) and the jobs run on the GitHub-hosted default with no edits. Forks do not inherit a parent repo's variables, so this is automatic.
- **The dogfood caller (`zeppelin-scan.yml`) passes the variable into `scan.yml`**, resolving it in the caller's context.
- **Docs**: USERMANUAL gains the reusable workflow's input table (it was never documented — only the composite action's inputs were) plus a "Choosing a runner" section stating that the variable must live on the *calling* repo. The central-config caller example gains a commented `runs-on`.

Non-goals: no change to the composite scan action (composite actions do not select runners — they inherit the calling job's); no new runner infrastructure or self-hosted support work; no change to scan behavior, detector coverage, or the result JSON; no multi-label (`runs-on: [a, b]`) support — the input is a single label string, and callers needing a label array can invoke the composite action directly from their own job.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `ci-reusable-workflow`: the `reusable-workflow-interface` requirement adds the `runs-on` input, records that runner selection is caller-supplied and must not be resolved from a `vars.*` lookup, and pins the default to a standard GitHub-hosted label so callers without a runner pool keep working. The same requirement's input list is also brought back in sync with the shipped workflow by documenting the pre-existing `source-ref` input, which was added in the diff-scan-mode change but never recorded here.

## Impact

- **CI**: `.github/workflows/scan.yml` (new input + `runs-on` expression), `.github/workflows/zeppelin-scan.yml` (passes the variable), `.github/workflows/code-ci.yml` (both jobs), `.github/workflows/pr-title.yml`, `.github/workflows/release-drafter.yml`.
- **Specs**: delta to `ci-reusable-workflow`. The repo's own non-reusable workflows are internal infrastructure with no capability spec, so they carry no delta.
- **Docs**: `docs/USERMANUAL.md`, `docs/examples/central-config/caller-workflow.yml`.
- **Code**: none. No Python source changes, so no plugin `version` bump and no scan-cache impact.
- **Compatibility**: fully backward compatible. Existing callers of `scan.yml` are unaffected — the input default reproduces the previous hardcoded label. The change is inert in this repo until the `ZEPPELIN_CI_RUNNER` variable is set, so it can merge before any runner configuration exists.
- **Operational note**: set `ZEPPELIN_CI_RUNNER` at the **repository** level rather than the organization level unless every repo in the org can reach the pool. An org-level variable applies to all repos in the org, including forks of this repo that may lack access to the runner group — and an unreachable label queues rather than failing.
