## MODIFIED Requirements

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

When onboarding is detected the workflow SHALL emit a GitHub `notice` annotation, so the reason surfaces on the run summary and in the PR checks UI rather than only inside a step log. The annotation SHALL name the resolved workflow path and SHALL state that a full scan is running in place of a diff scan and that the findings it reports are pre-existing.

Onboarding detection SHALL NOT alter any other aspect of the run. In particular the workflow SHALL still pass no `result-json-path` on `pull_request` events and SHALL still upload no `zeppelin-result` artifact, so a pre-merge full scan never reaches the dashboard.

#### Scenario: PR scan uses local config only

- GIVEN a PR trigger on a repo that passes no `org-config-repo` input
- WHEN the workflow runs
- THEN no org-config cross-repo checkout occurs (the Zeppelin source checkout, being to the workflow's own repo, is not an org-config fetch)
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
