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

### Requirement: artifact-size-limits

The collection workflow SHALL treat artifact bytes as untrusted and SHALL bound the memory it spends on each artifact, so that one repository's artifact cannot exhaust the collector and abort collection for every other repository.

- The downloaded artifact archive SHALL be rejected when it is larger than 4 MiB. A declared `Content-Length` above the limit SHALL be rejected before the body is read; without one, the collector SHALL stop reading one byte past the limit.
- An archive with more than 16 entries SHALL be rejected. A legitimate artifact contains the single file `zeppelin-result.json`.
- A result entry compressed with any method other than stored (0) or deflate (8) SHALL be rejected without being decompressed. `upload-artifact` writes deflate, and the standard library does not bound decompression for the other methods (bzip2, LZMA, zstd) on every supported Python patch release.
- The decompressed `zeppelin-result.json` entry SHALL be rejected when it is larger than 1 MiB. The limit SHALL be enforced on the bytes actually decompressed, read in a bounded way, and not only on the uncompressed size declared in the zip headers, because whoever builds the archive controls those headers.
- An entry whose decompressed length differs from its declared size, or whose CRC-32 does not match, SHALL be rejected.

A rejected artifact SHALL be recorded like any other collection failure: a null-classification result whose `error` names the limit that was exceeded, after which collection SHALL continue with the next repository.

A real result file is about 1 KB, so these limits leave roughly a thousandfold headroom.

#### Scenario: decompression bomb with a truthful header is rejected

- GIVEN an artifact whose result entry declares and contains 512 MiB of data
- WHEN the collector extracts it
- THEN the artifact is rejected without decompressing the entry
- AND the repository's result has `classification: null` and an `error` naming the size limit

#### Scenario: decompression bomb with a falsified size header is rejected

- GIVEN an artifact whose result entry declares an uncompressed size of 100 bytes, with a CRC that matches a valid result in the first 100 bytes, but whose compressed stream inflates to 512 MiB
- WHEN the collector extracts it
- THEN at most 1 MiB plus one byte is decompressed
- AND the artifact is rejected rather than accepted as the truncated 100-byte result

#### Scenario: entry compressed with another method is rejected

- GIVEN an artifact whose result entry is compressed with bzip2 or LZMA, whether it holds a small valid result or a bomb with a falsified size header
- WHEN the collector extracts it
- THEN the artifact is rejected before the entry is decompressed
- AND the repository's result has `classification: null` and an `error` naming the compression method

#### Scenario: oversized download is rejected

- GIVEN an artifact download larger than 4 MiB, with or without a `Content-Length` header
- WHEN the collector downloads it
- THEN no more than the limit plus one byte is read
- AND the repository's result has `classification: null`

#### Scenario: collection continues after a rejected artifact

- GIVEN two repos in `repos.toml`, the first with an oversized artifact and the second with a normal one
- WHEN the collection runs
- THEN the first repo is recorded with `classification: null`
- AND the second repo's result is stored normally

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
