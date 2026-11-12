# CI: Result Collection

## Purpose

Defines the collection workflow that runs on a schedule to fetch Zeppelin scan result artifacts from each onboarded repo, verify their provenance, and store them in the central config repo as `results/<repo>.json` for downstream dashboard generation. Repos with no artifact are recorded with `classification: null` so the dashboard always shows a complete picture of the onboarded fleet.

## Requirements

### Requirement: scheduled-collection

The collection workflow SHALL run daily (configurable cron) and support manual `workflow_dispatch` triggers.

The workflow SHALL read `repos.toml` to determine the list of onboarded repos.

For each repo, the workflow SHALL fetch the latest `zeppelin-result` artifact via the GitHub API using the fine-grained PAT.

#### Scenario: daily collection fetches all onboarded repos

- GIVEN three repos in `repos.toml`
- WHEN the scheduled workflow runs
- THEN it attempts to fetch the latest artifact from each repo

#### Scenario: manual trigger works

- GIVEN the workflow supports `workflow_dispatch`
- WHEN triggered manually
- THEN collection runs immediately

### Requirement: provenance-verification

Before accepting a result artifact, the collection workflow SHALL verify via the GitHub API that the artifact was produced by a workflow run that used the expected reusable workflow ref (e.g., `schubergphilis/zeppelin/.github/workflows/scan.yml`).

Results from arbitrary workflows SHALL be rejected and logged as a warning.

#### Scenario: artifact from expected workflow is accepted

- GIVEN an artifact produced by a run of the reusable scan workflow
- WHEN provenance is checked
- THEN the artifact is accepted and stored

#### Scenario: artifact from unexpected workflow is rejected

- GIVEN an artifact produced by a custom workflow (not the reusable scan workflow)
- WHEN provenance is checked
- THEN the artifact is rejected and a warning is logged

### Requirement: result-storage

Accepted results SHALL be written to `results/<repo-name>.json` in the central config repo, where `<repo-name>` is the repo name with `/` replaced by `--` (e.g., `example-org--repo-a.json`).

The collection workflow SHALL commit updated result files and push to the default branch.

Repos in `repos.toml` with no artifact (expired or never scanned) SHALL be recorded as `results/<repo-name>.json` with `"classification": null` and `"scanned_at": null`.

#### Scenario: result file is created for onboarded repo

- GIVEN a successful artifact fetch for `example-org/repo-a`
- WHEN results are stored
- THEN `results/example-org--repo-a.json` contains the scan result

#### Scenario: missing artifact produces null result

- GIVEN a repo in `repos.toml` with no available artifact
- WHEN results are stored
- THEN `results/<repo>.json` has `classification: null`

### Requirement: collection-github-actions-security

The collection workflow SHALL follow the same action-pinning rules as `ci-reusable-workflow`: GitHub-owned actions only, pinned to full commit SHAs with version comments, no third-party actions, and pinned tool versions.

#### Scenario: all collection-workflow actions are SHA-pinned

- GIVEN the collection workflow file
- WHEN reviewed
- THEN every `uses:` entry references a full commit SHA with a version comment

### Requirement: collection-checkout-credentials

The collection workflow SHALL check out the central config repo with `persist-credentials: false`, because the job installs Zeppelin and its dependencies while holding a `contents: write` token. The push of updated results SHALL pass the token to that one `git push` command rather than rely on credentials stored in `.git/config`.

#### Scenario: collection checkout does not persist the token

- GIVEN the collection workflow file
- WHEN reviewed
- THEN its `actions/checkout` step sets `persist-credentials: false`
- AND the step that pushes updated results supplies the token to the push command itself
