## 1. Reusable workflow (`scan.yml`)

- [x] 1.1 Add optional `runs-on` input (string, default `ubuntu-24.04`) to the `workflow_call` inputs
- [x] 1.2 Change the `scan` job to `runs-on: ${{ inputs.runs-on || 'ubuntu-24.04' }}`
- [x] 1.3 Comment the job explaining why this is an input and not a `vars.*` lookup (undocumented resolution context in called workflows; cross-org callers must not need a pool)

## 2. Repo-internal workflows

- [x] 2.1 `code-ci.yml`: both `linting-formatting` and `testing` read `${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}`
- [x] 2.2 `code-ci.yml`: add the explanatory comment block (mechanism + repository-vs-organization scoping guidance) that the other workflows reference
- [x] 2.3 `pr-title.yml`: `validate` job reads the variable with fallback
- [x] 2.4 `release-drafter.yml`: `draft-release` job reads the variable with fallback
- [x] 2.5 `zeppelin-scan.yml`: pass `runs-on: ${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}` into `scan.yml`, resolved in the caller's context

## 3. Documentation

- [x] 3.1 USERMANUAL: add the reusable workflow's input table (previously undocumented — only the composite action's inputs were listed)
- [x] 3.2 USERMANUAL: add a "Choosing a runner" section stating the variable must live on the calling repo, and why the runner is an input
- [x] 3.3 USERMANUAL: document the repository-vs-organization scoping trade-off (unreachable labels queue rather than fail)
- [x] 3.4 `docs/examples/central-config/caller-workflow.yml`: add a commented `runs-on` input with the caller-side variable note

## 4. Specs

- [x] 4.1 Delta on `ci-reusable-workflow/reusable-workflow-interface`: add the `runs-on` input, the caller-supplied-runner requirement, and the no-`vars` prohibition
- [x] 4.2 Same delta: record the pre-existing `source-ref` input, which shipped in diff-scan-mode but was never added to the spec's input list
- [x] 4.3 Add scenarios for the no-pool caller, the custom-runner caller, and the no-ambient-resolution file check

## 5. Verification

- [x] 5.1 Parse every workflow file and assert each job's resolved `runs-on` expression and the `workflow_call` input list
- [x] 5.2 `openspec validate ci-generic-runner-selection --strict` passes
- [x] 5.3 `openspec validate ci-reusable-workflow --strict` passes after the delta is applied
- [ ] 5.4 Confirm dispatch to the real pool on the PR run (requires `ZEPPELIN_CI_RUNNER` to be set in repo settings — cannot be verified locally; the change is inert until then)
