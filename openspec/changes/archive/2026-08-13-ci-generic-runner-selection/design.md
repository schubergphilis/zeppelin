# Design: ci-generic-runner-selection

## Context

Two categories of workflow live in `.github/workflows/`, and they have different constraints:

1. **Repo-internal workflows** — `code-ci.yml` (jobs `linting-formatting`, `testing`), `pr-title.yml`, `release-drafter.yml`. These run only in this repository (or in a fork of it). Nothing outside consumes them.
2. **The shared reusable workflow** — `scan.yml`, a `workflow_call` workflow. Callers today include `zeppelin-scan.yml` in this repo (dogfooding, via a local `./` reference) and `example-org/zeppelin-configs`; the documented onboarding path in USERMANUAL §17 invites any repo to call it, and other teams clone or fork Zeppelin outright.

The requirement is to route category 1 (and our own category-2 run) to a larger GitHub-hosted pool (labelled e.g. `large-linux`), without making that label a precondition for anyone else.

The composite action at `.github/actions/scan/action.yml` needs no changes: composite actions do not declare `runs-on`, they inherit the calling job's runner. Its `linux_x64` gitleaks download and `tar xz -C /usr/local/bin` extraction remain valid because the target pool is GitHub-hosted (ephemeral, root-writable, Linux x64). A self-hosted pool would put both assumptions in question; that is explicitly out of scope.

## Goals / Non-Goals

**Goals:**
- One place to change the runner for this repo's CI, not five
- Zero required action for any existing or future consumer of `scan.yml`
- A clone or fork in an org with no runner pool runs green with no file edits
- Runner selection is a documented part of the reusable workflow's interface, not an implicit dependency on ambient context

**Non-Goals:**
- Self-hosted runner support (fork-PR isolation, PATH/tool-cache and `/usr/local/bin` hardening in the composite action)
- Multi-label `runs-on` arrays or runner *groups* as an input type
- Per-job runner granularity within `code-ci.yml` (one variable covers both jobs)
- Any change to scan behavior, detectors, or output

## Decisions

### Decision: explicit `runs-on` input for `scan.yml`, not a `vars` lookup

The reusable workflow takes `runs-on` as a `workflow_call` input defaulting to `ubuntu-24.04`.

The rejected alternative — `runs-on: ${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}` inside `scan.yml` — is attractive because it needs no caller changes at all, including for our own dogfood caller. It was rejected on two grounds:

1. **Undocumented resolution context.** GitHub's variables documentation confirms `vars` is usable in `jobs.<id>.runs-on`, but neither it nor the reusable-workflow documentation states whether `vars` inside a *called* workflow resolves against the caller repository or the workflow's host repository. The observed behavior is caller-context (so a variable on `schubergphilis/zeppelin` would *not* be read by an external caller — the fallback would apply and external callers would be fine), but a cross-org interface should not rest on undocumented behavior that a future platform change could invert. If resolution ever became host-context, every external caller's scan job would silently target a label they cannot reach.
2. **Interface honesty.** A shared workflow whose runner depends on invisible ambient state is harder to reason about than one with a declared input. The input is self-documenting, appears in the USERMANUAL table, and is greppable.

The failure mode being defended against is specifically nasty: GitHub does not fail a job whose `runs-on` label matches no available runner — it queues, indefinitely. A misrouted scan produces no result, no red X, and no notification. For a tool that gates AI-readiness, silence is the worst outcome.

The input is guarded with `${{ inputs.runs-on || 'ubuntu-24.04' }}` rather than relying on the declared default alone, so a caller passing an empty expression result (e.g. an unset variable with no fallback of its own) still gets a valid label instead of `runs-on: ''`.

Hyphenated dot-access (`inputs.runs-on`) is valid in Actions expressions and already used throughout this file (`inputs.org-config-repo`, `inputs.source-ref`), so the input name mirrors the YAML key it feeds.

### Decision: `vars.ZEPPELIN_CI_RUNNER` with an inline fallback for repo-internal workflows

Category-1 workflows read the variable directly:

```yaml
runs-on: ${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}
```

`vars` resolution is unambiguous here — these workflows are never called from elsewhere. An unset variable yields the empty string, which is falsy, so the `||` supplies the GitHub-hosted default. Forks do not inherit the parent repository's Actions variables, so a fork gets the default automatically with no edit.

The alternative of a repo-level `env:` block was rejected: `env` is not available in the `runs-on` context, and it would still require a file edit to change pools.

### Decision: repository-level variable, not organization-level

Recommended in the docs and the proposal's operational note. An org-level variable is visible to every repository in the org, which would route unrelated repos — including forks of Zeppelin that lack access to the runner group — to a label they may not be able to reach, and unreachable labels queue rather than fail. Repository scope keeps the blast radius at one repo. Org scope remains the right choice later *if* the goal becomes routing many `example-org` repos to one pool, since each caller must opt in by writing the expression anyway.

### Decision: the dogfood caller passes the variable through

`zeppelin-scan.yml` resolves `vars.ZEPPELIN_CI_RUNNER` in its own (caller) context and passes the result as `runs-on`. This keeps the single-source-of-truth variable working for our own scan runs while leaving `scan.yml` free of ambient state.

## Risks / Trade-offs

- **The variable is a second source of truth for a runner label.** Someone reading `code-ci.yml` alone cannot tell which runner CI actually used. Mitigated by a comment block in `code-ci.yml` explaining the mechanism and the repo-vs-org scoping guidance, referenced from the other workflow files.
- **A typo in the variable value queues jobs forever instead of failing.** This is inherent to GitHub's runner dispatch, not introduced here, but the variable makes it a one-character mistake in a settings UI rather than a reviewed diff. Accepted: the value is set once and rarely changed, and the symptom (a job stuck in "Queued") is visible on the first run.
- **Consumers gain an input they will mostly ignore.** Interface surface grows by one optional input. Accepted — the alternative is a shared workflow that cannot be used outside one org.
- **Only verifiable in a real run.** YAML validity and expression syntax can be checked locally; actual dispatch to the pool cannot. The change is inert until the variable is set, so the first post-merge run is the verification point.
