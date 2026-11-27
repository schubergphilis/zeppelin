# CI: Reusable Scan Workflow

## Purpose

Defines the reusable GitHub Actions workflow (`scan.yml`) in the Zeppelin repo that onboarded repos call to run Zeppelin. The workflow handles both PR checks and push-to-main scans; both merge org config via PAT when a config repo is configured, and push additionally uploads the result artifact. PR checks scan in diff mode, except on the PR that onboards the repo, which scans in full. Installation and scan execution are delegated to the composite scan action (`ci-scan-action`) so version pinning and detector coverage are controlled in one place.
## Requirements
### Requirement: reusable-workflow-interface

The workflow SHALL be a reusable workflow (`workflow_call`) in the Zeppelin repo at `.github/workflows/scan.yml`.

The workflow SHALL accept these inputs:
- `org-config-repo` (string, optional): the org config repo in `owner/repo` format (e.g., `example-org/zeppelin-configs`)
- `org-config-path` (string, optional, default: `zeppelin`): path within the config repo containing `.zeppelin.toml` and `.zeppelin-allow`
- `python-version` (string, optional, default: `3.13`): Python version to use
- `source-repo` (string, optional, default: empty): repository to check out the Zeppelin source from, in `owner/repo` form; empty means the repository hosting the workflow file, which is what every caller wants
- `source-ref` (string, optional, default: `main`): ref to check out for the Zeppelin source, which callers set to match their `uses:` pin
- `runs-on` (string, optional, default: `ubuntu-24.04`): runner label for the scan job

The workflow SHALL accept an optional secret `CONFIG_PAT` for cross-repo access. It is consumed by the org config checkout and, when supplied, by the Zeppelin source checkout; no other step SHALL reference it.

The workflow SHALL delegate install and scan to the composite action at `.github/actions/scan`, per `ci-scan-action`. It SHALL NOT install Zeppelin, presidio, or gitleaks independently; the composite action is the single source of truth for detector coverage and version pinning.

Runner selection SHALL be caller-supplied via the `runs-on` input and SHALL default to a standard GitHub-hosted runner label, so that a caller in an organization with no self-hosted or larger runner pool runs successfully without providing any runner configuration. An empty `runs-on` input SHALL resolve to the default label rather than producing an invalid empty `runs-on`.

The workflow SHALL NOT resolve its runner from a `vars.*` configuration variable. GitHub does not specify whether the `vars` context inside a called reusable workflow resolves against the caller's repository or the repository hosting the workflow, and a workflow consumed across organizations SHALL NOT depend on runner infrastructure the caller may not have: a job dispatched to a label with no matching runner queues indefinitely rather than failing, producing no scan result and no failure signal.

#### Scenario: minimal caller workflow

- GIVEN an onboarded repo with no local `.zeppelin.toml`
- WHEN the repo's workflow calls the reusable workflow with `org-config-repo` set
- THEN the scan runs with org config merged with defaults

#### Scenario: caller without org config

- GIVEN a repo that calls the reusable workflow without `org-config-repo`
- THEN the scan runs with local config only

#### Scenario: reusable workflow does not bypass the composite action

- GIVEN the reusable workflow file
- WHEN inspected
- THEN no step runs `pip install` directly for Zeppelin, presidio, or gitleaks
- AND exactly one step `uses:` the composite action at `.github/actions/scan`

#### Scenario: caller without a custom runner pool

- GIVEN a caller in an organization that has no self-hosted or larger runner pool
- WHEN the caller invokes the reusable workflow without passing `runs-on`
- THEN the scan job runs on the default GitHub-hosted runner label
- AND no configuration variable, runner group, or caller-side edit is required for the run to succeed

#### Scenario: caller selects a custom runner

- GIVEN a caller that passes `runs-on` with a runner label its repository can reach
- WHEN the workflow runs
- THEN the scan job is dispatched to that label

#### Scenario: runner is not resolved from ambient configuration

- GIVEN the reusable workflow file
- WHEN inspected
- THEN its `runs-on` expression references only the `runs-on` input and a literal default label
- AND no `vars.*` reference appears in its `runs-on` expression

### Requirement: zeppelin-source-checkout

The workflow SHALL check out the Zeppelin source at the ref named by the `source-ref` input, with full history (`fetch-depth: 0`) and `persist-credentials: false`, from the repository named by the `source-repo` input or, when that input is empty, from the repository hosting the workflow file. The hosting repository SHALL be derived from `job.workflow_ref` (`owner/repo/.github/workflows/scan.yml@ref`), which names the job's own reusable workflow; `github.repository` and `github.workflow_ref` describe the caller and SHALL NOT be used for this purpose. The workflow SHALL NOT hard-code a source repository: a private fork of the Zeppelin repository then installs its own source with no edits, and the published workflow installs from the published repository. When neither the input nor the derivation yields an `owner/repo` value, the workflow SHALL fail the job with an `error` annotation that tells the caller to pass `source-repo`, rather than guess.

The source checkout SHALL authenticate with `CONFIG_PAT` when the caller supplies it and with the caller's default `GITHUB_TOKEN` otherwise. The fallback is what lets a caller of the public repository that sets no `org-config-repo` run the workflow without providing any secret; the PAT path is what lets a caller of a private fork keep working with the same secret it already supplies for org config.

Immediately after the source checkout, and before any install step, the workflow SHALL verify that the checkout is installable: it SHALL contain `pyproject.toml` at its root, and at least one tag SHALL be reachable from the checked-out commit, because hatch-vcs derives the package version from the nearest `vX.Y.Z` tag. When either check fails the workflow SHALL fail the job with a GitHub `error` annotation that names the `source-repo` and `source-ref` values, tells the caller to check those two inputs, and states that the source checkout needs a reachable `vX.Y.Z` tag. Without this check a tagless checkout falls through the composite action's install-mode resolution to a remote install whose failure surfaces as a pip error naming neither the checkout nor the missing tag.

#### Scenario: source repository is the one hosting the workflow

- GIVEN a caller that invokes `owner/zeppelin/.github/workflows/scan.yml@ref` without `source-repo`
- WHEN the workflow runs
- THEN the Zeppelin source is checked out from `owner/zeppelin` at `source-ref`
- AND the resolve step logs the derived repository and the `job.workflow_ref` it came from

#### Scenario: private fork keeps working with its PAT

- GIVEN a private fork of the Zeppelin repository whose callers pass `CONFIG_PAT` with read access to that fork
- WHEN the workflow runs
- THEN the Zeppelin source checkout authenticates with `CONFIG_PAT` and succeeds

#### Scenario: caller without org config needs no secret

- GIVEN a caller of the public Zeppelin repository that sets no `org-config-repo` and passes no secrets
- WHEN the workflow runs
- THEN the Zeppelin source checkout succeeds with the caller's default token

#### Scenario: explicit source-repo overrides the derived one

- GIVEN a caller that passes `source-repo: example-org/zeppelin`
- WHEN the workflow runs
- THEN the Zeppelin source is checked out from `example-org/zeppelin` regardless of which repository hosts the workflow

#### Scenario: source checkout without a reachable tag fails before install

- GIVEN `source-repo` and `source-ref` that resolve to a commit with no tag reachable in its history
- WHEN the workflow runs
- THEN the job fails at the source verification step, before the composite action runs
- AND an `error` annotation names the `source-repo` and `source-ref` values, says to check those inputs, and states that a reachable `vX.Y.Z` tag is required

#### Scenario: source checkout that is not a Zeppelin repository fails before install

- GIVEN a `source-repo` whose checkout has no `pyproject.toml` at its root
- WHEN the workflow runs
- THEN the job fails at the source verification step, before the composite action runs
- AND an `error` annotation names the `source-repo` and `source-ref` values and says to check those inputs

### Requirement: pr-trigger-behavior

On `pull_request` events, the workflow SHALL:
- Invoke the composite action per `ci-scan-action` with no `result-json-path` input, and with `--org-config <path>` in `scan-args` when the org config checkout succeeded
- Scan in diff mode, except on an onboarding run as defined below: it SHALL pass `--changed-since <base-sha>` to the scan, where `<base-sha>` is the PR base commit SHA (`github.event.pull_request.base.sha`). The changed-files helper computes the merge-base from this SHA; the workflow SHALL pass the base commit SHA itself, not a pre-computed merge-base and not a branch name (a default PR checkout does not create an `origin/<base>` tracking ref)
- Ensure the base commit is reachable before scanning — because `actions/checkout` is shallow (`fetch-depth: 1`) by default, the workflow SHALL check out the repo under scan with `fetch-depth: 0`, so the merge-base can be computed and the scan does not fail loud on a missing base commit
- Report the scan result as a PR status check via the composite's natural exit code

The workflow SHALL fetch org config and apply `--org-config` on PR-triggered runs on the same terms as any other event: the org config checkout is conditioned only on `org-config-repo` being set, not on the event name. PR runs therefore consume the `CONFIG_PAT` secret when one is available. A fork PR has no access to the secret, so its org config checkout fails; that failure SHALL remain non-fatal and the scan SHALL proceed with local config only. A PR check must not classify a repo against a different rule set than the push scan that follows it, which is what an event-conditioned org config would produce.

The workflow SHALL check out the Zeppelin source at the ref given by the `source-ref` input into a subdirectory (`.zeppelin-source`) so the composite action can be referenced by a local `uses: ./...` path; the subdirectory indirection is purely a GitHub Actions mechanical workaround, because an expression cannot be evaluated inside a step `uses:` ref, only in `with:` values. The `scan-args` passed to the composite SHALL include `--exclude` patterns for both `.zeppelin-source/**` and `.zeppelin-org-config/**` so the workflow's own injected subdirectories never count as scan targets.

**Onboarding detection.** A PR that introduces Zeppelin into a repository contains no history for the scanner to diff against: the only file in the diff is the caller workflow itself, so a diff scan reports GREEN for a repository that has never been scanned, and the first push-triggered full scan after merge then surfaces every pre-existing finding as a failing check on the default branch with no PR context. On `pull_request` events the workflow SHALL therefore determine whether the caller's own workflow file existed at the PR base commit, and when it did not, SHALL omit `--changed-since` so that the scan covers the whole repository.

The workflow SHALL resolve the caller's workflow file path from the workflow reference of the run's entry-point workflow, which identifies the calling repository's workflow rather than this reusable workflow. Resolution SHALL be exact for any ref name, including a ref containing the `@` character.

The determination SHALL be made without calling the GitHub API and SHALL require no `GITHUB_TOKEN` permission beyond `contents: read`, so that a caller whose organization restricts default token permissions is not required to grant additional scopes or edit its caller workflow to receive this behaviour.

When the caller's workflow path cannot be resolved to a non-empty value, the workflow SHALL NOT treat the run as onboarding and SHALL leave `--changed-since` in place. Failing toward the established diff-mode behaviour is deliberate and is the opposite direction from the unreachable-base case below: an unresolvable path is not specific to one repository or one commit, so treating it as onboarding would replace the diff scan with a full scan on every pull request in every consuming repository for as long as the condition lasted.

The workflow SHALL distinguish "the workflow file was absent at the base commit" from "the base commit is not reachable". When the base commit cannot be resolved, the workflow SHALL leave `--changed-since` in place so the scan fails loud with exit 255 per `cli-interface/changed-since-flag`, and SHALL NOT treat the unresolvable base as onboarding. A broken or shallow checkout silently widening into a full scan would convert a hard failure into a passing run whose scope nobody selected.

The workflow SHALL log the resolved workflow path on every `pull_request` run, whether or not onboarding is detected, so that a real run can be checked against the expectation that the path names the calling repository's workflow. Without it a run that resolved the wrong path is indistinguishable from a correct one, because the annotation below is emitted only when detection fires.

When onboarding is detected the workflow SHALL emit a GitHub `notice` annotation, so the reason surfaces on the run summary and in the PR checks UI rather than only inside a step log. The annotation SHALL name the resolved workflow path and SHALL state that a full scan is running in place of a diff scan and that the findings it reports are pre-existing.

Onboarding detection SHALL NOT alter any other aspect of the run. In particular the workflow SHALL still pass no `result-json-path` on `pull_request` events and SHALL still upload no `zeppelin-result` artifact, so a pre-merge full scan never reaches the dashboard.

#### Scenario: PR scan uses local config only

- GIVEN a PR trigger on a repo that passes no `org-config-repo` input
- WHEN the workflow runs
- THEN no org-config cross-repo checkout occurs (the Zeppelin source checkout uses the caller's default token and is not an org-config fetch)
- AND the composite action receives `scan-args` containing `--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**'` but no `--org-config` flag
- AND the composite action receives an empty `result-json-path`

#### Scenario: PR scan applies org config when the secret is available

- GIVEN a PR trigger on a branch of the repo under scan, with `org-config-repo` set and `CONFIG_PAT` available
- WHEN the workflow runs
- THEN the org config repo is checked out
- AND the composite action receives `scan-args` containing `--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**' --org-config .zeppelin-org-config/<path>`
- AND the composite action receives an empty `result-json-path`

#### Scenario: fork PR falls back to local config

- GIVEN a PR trigger from a fork, with `org-config-repo` set
- WHEN the workflow runs
- THEN the org config checkout fails because the secret is not available to the fork
- AND the failure is non-fatal and a warning is emitted
- AND the scan proceeds with no `--org-config` argument

#### Scenario: PR scan runs in diff mode against the base commit

- GIVEN a PR trigger against target branch `main`
- AND the caller's workflow file exists at the PR base commit
- WHEN the workflow runs
- THEN the repo under scan is checked out with `fetch-depth: 0` so the base commit is reachable
- AND the composite action receives `scan-args` containing `--changed-since` referencing the PR base commit SHA
- AND only files changed in the PR are scanned
- AND no onboarding annotation is emitted

#### Scenario: onboarding PR runs a full scan

- GIVEN a PR that adds the caller workflow file, so that file does not exist at the PR base commit
- WHEN the workflow runs
- THEN the composite action receives `scan-args` containing no `--changed-since` argument
- AND the whole repository is scanned, so pre-existing findings appear on the PR check
- AND a `notice` annotation is emitted naming the resolved workflow path and stating that a full scan replaced the diff scan because the findings are pre-existing

#### Scenario: onboarding detection does not emit a result artifact

- GIVEN an onboarding PR that triggers a full scan
- WHEN the workflow runs
- THEN the composite action still receives an empty `result-json-path`
- AND no `zeppelin-result` artifact is uploaded

#### Scenario: unresolvable workflow path keeps diff mode

- GIVEN a PR trigger where the caller's workflow path cannot be resolved to a non-empty value
- WHEN the workflow runs
- THEN the run is not treated as onboarding
- AND `--changed-since` is still passed, so the scan runs in diff mode as it does for an onboarded repo
- AND no onboarding annotation is emitted

#### Scenario: unreachable base commit still fails loud

- GIVEN a PR trigger where the PR base commit cannot be resolved in the checked-out repository
- WHEN the workflow runs
- THEN the run is not treated as onboarding
- AND `--changed-since` is still passed, so the scan exits 255 with an actionable message rather than silently scanning the whole repository

#### Scenario: a later PR on an onboarded repo returns to diff mode

- GIVEN a repo whose caller workflow was merged to the default branch by an earlier onboarding PR
- WHEN any subsequent PR runs the workflow
- THEN the caller's workflow file is found at the PR base commit
- AND the scan runs in diff mode with `--changed-since`, identically to a repo onboarded before onboarding detection existed

### Requirement: push-trigger-behavior

On `push` to the default branch, the workflow SHALL:
- Checkout the org config repo using `CONFIG_PAT` when `org-config-repo` is set, using `persist-credentials: false` and `continue-on-error: true`
- Invoke the composite action per `ci-scan-action` with `scan-args` containing `--org-config <path>` (when org-config checkout succeeded) and `result-json-path` set to `zeppelin-result.json`
- Upload the emitted `zeppelin-result.json` as a workflow artifact named `zeppelin-result`

When org config checkout fails (PAT expired, repo unreachable), the workflow SHALL emit a warning and proceed with local config only. The result JSON SHALL record `"org_config_loaded": false`.

The workflow artifact upload SHALL run even when the scan step exits non-zero, so RED and AMBER results are still captured for the dashboard.

#### Scenario: push scan fetches org config and uploads artifact

- GIVEN a push to main with `org-config-repo` configured
- WHEN the workflow runs
- THEN the org config repo is checked out with the PAT
- AND the composite action receives `scan-args` containing `--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**' --org-config .zeppelin-org-config/<path>` and `result-json-path: "zeppelin-result.json"`
- AND a `zeppelin-result` artifact is uploaded

#### Scenario: org config fetch failure is non-fatal

- GIVEN a push to main where the org config repo checkout fails
- WHEN the workflow runs
- THEN the scan proceeds with local config (empty `--org-config` argument)
- AND the workflow output contains a warning about org config being unavailable
- AND the artifact is still uploaded

#### Scenario: RED or AMBER scan still uploads artifact

- GIVEN a push to main that produces a RED or AMBER classification
- WHEN the workflow runs
- THEN the composite's scan step exits non-zero (2 for RED, 1 for AMBER)
- AND the artifact upload step runs anyway (conditioned on `if: always() && github.event_name != 'pull_request'`)
- AND the job overall reports failure via the propagated exit code

### Requirement: github-actions-security

All actions used in the workflow SHALL be GitHub-owned (`actions/*`) or belong to the Zeppelin repository itself, and SHALL be pinned to full commit SHAs with version comments.

No third-party actions SHALL be used.

Tool versions (Zeppelin, gitleaks, spaCy model) SHALL be pinned by the composite action per `ci-scan-action/version-pinning`.

#### Scenario: all actions are SHA-pinned

- GIVEN the reusable workflow file
- WHEN reviewed
- THEN every `uses:` entry references a full commit SHA with a version comment, or references an action in the Zeppelin repo itself

### Requirement: checkout-credentials

Every `actions/checkout` step in the workflow SHALL set `persist-credentials: false`, including the checkout of the repository under scan, so that the job token is not readable from `.git/config` by Zeppelin, gitleaks or their installed dependencies, which all run over that tree.

No step after the checkout SHALL depend on stored git credentials. The diff-scan base, the merge-base and the onboarding probe SHALL be resolved from objects the checkout already fetched, without contacting the remote, on every trigger and for private calling repositories alike.

#### Scenario: no checkout persists the job token

- GIVEN the reusable workflow file
- WHEN reviewed
- THEN every `actions/checkout` step sets `persist-credentials: false`

#### Scenario: PR diff scan of a private repository needs no stored credentials

- GIVEN a `pull_request` run in a private calling repository
- WHEN the repository under scan has been checked out without persisted credentials
- THEN the base commit and merge-base resolve from the fetched history
- AND the scan runs in diff mode without any step fetching from the remote

### Requirement: result-json-output

The workflow SHALL produce a result JSON artifact matching the schema defined in `design.md` (Decision 7): `schema_version`, `repo`, `ref`, `sha`, `scanned_at`, `scan_mode`, `classification`, `zeppelin_version`, `org_config_loaded`, `org_config_ref`, `plugins_enabled`, `plugin_versions`, `plugins_skipped`, `plugin_errors`, `summary`, `by_category`, `scan_coverage` (with `files_not_read` and `narrowed_by_repo_config`, as `cli-interface` specifies them). `base_ref` is added for a diff scan and `timing` when timing output is asked for.

Emission of the result JSON SHALL be delegated to the composite action per `ci-scan-action/optional-result-json-emission`. The reusable workflow's responsibility is limited to selecting when result-json is emitted (push only) and uploading the produced file as the named artifact.

#### Scenario: result JSON contains all required fields

- GIVEN a successful scan on push to main
- WHEN the result artifact is downloaded
- THEN it contains all fields from the schema with correct types

