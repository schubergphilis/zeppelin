## ADDED Requirements

### Requirement: reusable-workflow-interface

The workflow SHALL be a reusable workflow (`workflow_call`) in the Zeppelin repo at `.github/workflows/scan.yml`.

The workflow SHALL accept these inputs:
- `org-config-repo` (string, optional): the org config repo in `owner/repo` format (e.g., `example-org/zeppelin-configs`)
- `org-config-path` (string, optional, default: `zeppelin`): path within the config repo containing `.zeppelin.toml` and `.zeppelin-allow`
- `python-version` (string, optional, default: `3.13`): Python version to use

The workflow SHALL accept a secret `CONFIG_PAT` for cross-repo access.

The workflow SHALL delegate install and scan to the composite action at `.github/actions/scan`, per `ci/scan-action`. It SHALL NOT install Zeppelin, presidio, or gitleaks independently; the composite action is the single source of truth for detector coverage and version pinning.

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

### Requirement: pr-trigger-behavior

On `pull_request` events, the workflow SHALL:
- Invoke the composite action per `ci/scan-action` with no `--org-config` argument and no `result-json-path` input
- Report the scan result as a PR status check via the composite's natural exit code

The workflow SHALL NOT use the `CONFIG_PAT` secret on PR-triggered runs.

The workflow SHALL check out the Zeppelin source (at `github.workflow_sha`) into a subdirectory (`.zeppelin-source`) so the composite action can be referenced by a local `uses: ./...` path; this is purely a GitHub Actions mechanical workaround (`github.workflow_sha` cannot be evaluated inside a step `uses:` ref, only in `with:` values). The `scan-args` passed to the composite SHALL include `--exclude` patterns for both `.zeppelin-source/**` and `.zeppelin-org-config/**` so the workflow's own injected subdirectories never count as scan targets.

#### Scenario: PR scan uses local config only

- GIVEN a PR trigger
- WHEN the workflow runs
- THEN no org-config cross-repo checkout occurs (the Zeppelin source checkout, being to the workflow's own repo, is not an org-config fetch)
- AND the composite action receives `scan-args` containing `--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**'` but no `--org-config` flag
- AND the composite action receives an empty `result-json-path`

### Requirement: push-trigger-behavior

On `push` to the default branch, the workflow SHALL:
- Checkout the org config repo using `CONFIG_PAT` when `org-config-repo` is set, using `persist-credentials: false` and `continue-on-error: true`
- Invoke the composite action per `ci/scan-action` with `scan-args` containing `--org-config <path>` (when org-config checkout succeeded) and `result-json-path` set to `zeppelin-result.json`
- Upload the emitted `zeppelin-result.json` as a workflow artifact named `zeppelin-result`

When org config checkout fails (PAT expired, repo unreachable), the workflow SHALL emit a warning and proceed with local config only. The result JSON SHALL record `"org_config_loaded": false`.

The workflow artifact upload SHALL run even when the scan step exits non-zero, so RED and ORANGE results are still captured for the dashboard.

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

#### Scenario: RED or ORANGE scan still uploads artifact

- GIVEN a push to main that produces a RED classification
- WHEN the workflow runs
- THEN the composite's scan step exits non-zero
- AND the artifact upload step runs anyway (conditioned on `if: always() && github.event_name != 'pull_request'`)
- AND the job overall reports failure via the propagated exit code

### Requirement: github-actions-security

All actions used in the workflow SHALL be GitHub-owned (`actions/*`) or belong to the Zeppelin repository itself, and SHALL be pinned to full commit SHAs with version comments.

No third-party actions SHALL be used.

Tool versions (Zeppelin, gitleaks, spaCy model) SHALL be pinned by the composite action per `ci/scan-action/version-pinning`.

#### Scenario: all actions are SHA-pinned

- GIVEN the reusable workflow file
- WHEN reviewed
- THEN every `uses:` entry references a full commit SHA with a version comment, or references an action in the Zeppelin repo itself

### Requirement: result-json-output

The workflow SHALL produce a result JSON artifact matching the schema defined in `design.md` (Decision 7): `schema_version`, `repo`, `ref`, `sha`, `scanned_at`, `classification`, `zeppelin_version`, `org_config_loaded`, `org_config_ref`, `plugins_enabled`, `plugin_versions`, `summary`, `by_category`.

Emission of the result JSON SHALL be delegated to the composite action per `ci/scan-action/optional-result-json-emission`. The reusable workflow's responsibility is limited to selecting when result-json is emitted (push only) and uploading the produced file as the named artifact.

#### Scenario: result JSON contains all required fields

- GIVEN a successful scan on push to main
- WHEN the result artifact is downloaded
- THEN it contains all fields from the schema with correct types
