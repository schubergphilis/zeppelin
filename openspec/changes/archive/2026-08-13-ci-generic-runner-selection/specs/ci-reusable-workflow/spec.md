# Delta: ci-reusable-workflow

## MODIFIED Requirements

### Requirement: reusable-workflow-interface

The workflow SHALL be a reusable workflow (`workflow_call`) in the Zeppelin repo at `.github/workflows/scan.yml`.

The workflow SHALL accept these inputs:
- `org-config-repo` (string, optional): the org config repo in `owner/repo` format (e.g., `example-org/zeppelin-configs`)
- `org-config-path` (string, optional, default: `zeppelin`): path within the config repo containing `.zeppelin.toml` and `.zeppelin-allow`
- `python-version` (string, optional, default: `3.13`): Python version to use
- `source-ref` (string, optional, default: `main`): ref to check out for the Zeppelin source, which callers set to match their `uses:` pin
- `runs-on` (string, optional, default: `ubuntu-24.04`): runner label for the scan job

The workflow SHALL accept a secret `CONFIG_PAT` for cross-repo access.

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
