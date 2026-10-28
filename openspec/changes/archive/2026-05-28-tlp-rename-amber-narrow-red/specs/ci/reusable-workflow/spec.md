## MODIFIED Requirements

### Requirement: push-trigger-behavior

On `push` to the default branch, the workflow SHALL:
- Checkout the org config repo using `CONFIG_PAT` when `org-config-repo` is set, using `persist-credentials: false` and `continue-on-error: true`
- Invoke the composite action per `ci/scan-action` with `scan-args` containing `--org-config <path>` (when org-config checkout succeeded) and `result-json-path` set to `zeppelin-result.json`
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
