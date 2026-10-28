## MODIFIED Requirements

### Requirement: pr-trigger-behavior

On `pull_request` events, the workflow SHALL:
- Invoke the composite action per `ci-scan-action` with no `--org-config` argument and no `result-json-path` input
- Scan in diff mode: it SHALL pass `--changed-since <base-sha>` to the scan, where `<base-sha>` is the PR base commit SHA (`github.event.pull_request.base.sha`). The changed-files helper computes the merge-base from this SHA; the workflow SHALL pass the base commit SHA itself, not a pre-computed merge-base and not a branch name (a default PR checkout does not create an `origin/<base>` tracking ref)
- Ensure the base commit is reachable before scanning — because `actions/checkout` is shallow (`fetch-depth: 1`) by default, the workflow SHALL check out the repo under scan with `fetch-depth: 0`, so the merge-base can be computed and the scan does not fail loud on a missing base commit
- Report the scan result as a PR status check via the composite's natural exit code

The workflow SHALL NOT use the `CONFIG_PAT` secret on PR-triggered runs.

The workflow SHALL check out the Zeppelin source (at `github.workflow_sha`) into a subdirectory (`.zeppelin-source`) so the composite action can be referenced by a local `uses: ./...` path; this is purely a GitHub Actions mechanical workaround (`github.workflow_sha` cannot be evaluated inside a step `uses:` ref, only in `with:` values). The `scan-args` passed to the composite SHALL include `--exclude` patterns for both `.zeppelin-source/**` and `.zeppelin-org-config/**` so the workflow's own injected subdirectories never count as scan targets.

#### Scenario: PR scan uses local config only

- GIVEN a PR trigger
- WHEN the workflow runs
- THEN no org-config cross-repo checkout occurs (the Zeppelin source checkout, being to the workflow's own repo, is not an org-config fetch)
- AND the composite action receives `scan-args` containing `--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**'` but no `--org-config` flag
- AND the composite action receives an empty `result-json-path`

#### Scenario: PR scan runs in diff mode against the base commit

- GIVEN a PR trigger against target branch `main`
- WHEN the workflow runs
- THEN the repo under scan is checked out with `fetch-depth: 0` so the base commit is reachable
- AND the composite action receives `scan-args` containing `--changed-since` referencing the PR base commit SHA
- AND only files changed in the PR are scanned
