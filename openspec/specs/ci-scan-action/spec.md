# CI: Scan Action

## Purpose

Defines the Zeppelin composite GitHub Action (`.github/actions/scan`) that installs Zeppelin with the full detector set (presidio for NER-based PII detection, gitleaks for secret detection) and runs a scan. It is the single source of truth for tool versions and installation steps across both the single-repo and multi-repo deployment shapes; the reusable workflow (`ci-reusable-workflow`) delegates to it rather than installing tools independently.

## Requirements

### Requirement: detector-set

Zeppelin's GitHub Actions integration SHALL install Zeppelin together with presidio (NER-based person-name detection) and gitleaks (secret detection) by default, so that detector coverage is identical across deployment shapes (single-repo composite action and multi-repo reusable workflow).

Each heavy detector SHALL be installable independently via boolean inputs, for use cases that explicitly opt out (e.g., an action run in an environment where the spaCy model host is unreachable and the caller accepts degraded coverage).

When a detector is not installed (`presidio: false` or `gitleaks: false`), the action SHALL pass the corresponding `--disable-plugin` flag (`--disable-plugin presidio_pii` / `--disable-plugin gitleaks`) to the scan. Both plugins fail loud under the strict-init policy when their dependency (spaCy model / gitleaks binary) is absent, so without the explicit disable the scan would abort; passing it also guarantees the opt-out is an intentional, recorded reduction in coverage rather than a silent skip.

The `presidio` and `gitleaks` inputs SHALL accept exactly the lowercase strings `true` and `false`. Before any other step runs, the action SHALL reject every other value (for example `True`, `TRUE`, `1`, `yes`, or empty) and fail with an error naming the input and the accepted values. GitHub expression comparisons are case-insensitive while shell comparisons are not, so an unvalidated `True` would install a detector in one step and disable it in another. The values SHALL reach shell scripts through environment variables rather than expression interpolation, so a value is never executed.

#### Scenario: default install enables both detectors

- GIVEN the scan action is invoked with no `presidio` or `gitleaks` input override
- WHEN it runs
- THEN Zeppelin is installed with presidio (a hard runtime dependency), the spaCy English model is installed, and the gitleaks binary is fetched

#### Scenario: presidio disabled passes the disable flag

- GIVEN the scan action is invoked with `presidio: false`
- WHEN it runs
- THEN the spaCy model is NOT installed, the scan is invoked with `--disable-plugin presidio_pii`, and it proceeds with the remaining plugins without aborting

#### Scenario: gitleaks disabled passes the disable flag

- GIVEN the scan action is invoked with `gitleaks: false`
- WHEN it runs
- THEN the gitleaks binary is NOT installed, the scan is invoked with `--disable-plugin gitleaks`, and it proceeds with the remaining plugins without aborting

#### Scenario: a boolean input in another spelling is rejected

- GIVEN the scan action is invoked with `presidio: "True"` (or `gitleaks: "1"`, or any value other than `true` / `false`)
- WHEN it runs
- THEN the first step fails with an error naming the input and stating that only `true` and `false` are accepted, and no dependency is installed and no scan runs

#### Scenario: gitleaks not installed without disable would abort

- GIVEN gitleaks is enabled (the default) but the gitleaks binary is absent at scan time
- WHEN the scan runs
- THEN it fails loud (non-zero exit) rather than silently omitting secret detection

### Requirement: version-pinning

Every installed tool version (Zeppelin, spaCy model, gitleaks) SHALL be controlled by a pinned input with a default matching the Zeppelin release being deployed. Consumers that rely on defaults SHALL NOT experience version drift across runs.

#### Scenario: inputs pin every external version

- GIVEN the scan action definition
- WHEN inspected
- THEN inputs `python-version`, `gitleaks-version`, and `spacy-model-version` each declare an explicit default that names a specific version

### Requirement: download-verification

Every tool the action downloads from a release (the gitleaks tarball, the spaCy model wheel) SHALL be checked against a pinned SHA-256 before it is extracted or installed, and a mismatch SHALL fail the job. The digests are inputs (`gitleaks-sha256`, `spacy-model-sha256`) defaulting to the digests of the default versions. A checksum file from the same release SHALL NOT be used instead: whoever can replace the asset can replace it too.

#### Scenario: a replaced release asset is rejected

- GIVEN the default inputs, and a gitleaks tarball or model wheel whose content differs from the pinned digest
- WHEN the action downloads it
- THEN the step fails, and the tarball is not extracted or the wheel is not installed

#### Scenario: a version override without its digest fails loud

- GIVEN `gitleaks-version` (or `spacy-model-version`) set to another version and the matching `-sha256` input left at its default
- WHEN the action runs with that tool enabled
- THEN it fails at its first step, before any download, with an error naming the version and the file whose digest to set

#### Scenario: a malformed digest fails loud

- GIVEN an enabled tool whose `-sha256` input is not 64 lowercase hex characters
- WHEN the action runs
- THEN it fails at its first step with an error naming the input

#### Scenario: a disabled tool needs no digest

- GIVEN `gitleaks: "false"` (or `presidio: "false"`) and the matching version input changed
- WHEN the action runs
- THEN digest validation does not fail for that tool

### Requirement: dependency-caching

Heavy dependencies (presidio + spaCy model, ~500 MB) SHALL be cached as a virtual environment keyed on the Zeppelin source hash, the exact resolved Python patch version (e.g. `3.13.14`, as reported by the Python setup step — not the requested minor `python-version` input such as `3.13`), and every action input that changes what the venv-build steps install — today `presidio`, `spacy-model-version` and `spacy-model-sha256`. A cache miss SHALL occur when Zeppelin or its dependency declaration (`pyproject.toml`) changes, when the runner's Python patch version changes, OR when any of those inputs changes. The restore and save steps SHALL use the identical key.

The venv-build steps are skipped on a cache hit, so whatever the restored venv contains is what the scan runs with. An input missing from the key lets a venv built for one configuration be replayed for another: a venv saved by a `presidio: false` run lacks the spaCy model, and replaying it for a `presidio: true` run leaves the scan without the model: a scan never downloads one, so it stops with a fatal plugin-init error (`plugins-presidio-pii` / `installed-models-only`); a changed `spacy-model-version` would never be installed while the entry lives.

The cache SHALL be saved even when the scan fails (RED/AMBER) so subsequent runs are not penalised by first-run classification, but SHALL NOT be saved unless the dependency installation completed successfully. A venv left half-built by a failed install (for example a transient error fetching the model wheel) would otherwise be saved under the correct key and replayed on every later run.

When `presidio` is enabled, the action SHALL verify before scanning, on both cache hits and misses, that the venv's own interpreter reports the installed `en_core_web_lg` version as exactly `spacy-model-version`. A missing model, a different version, or an interpreter that cannot run SHALL fail the job with an error naming the expected version, rather than let the scan proceed with a different model than the one pinned.

The Python patch version is part of the key because the cached venv's interpreter is a symlink into the runner's Python tool-cache (`/opt/hostedtoolcache/Python/<patch>/...`). When a runner image bumps the patch release, the old patch directory disappears and the cached venv's `bin/python` symlink dangles; replaying it makes `pip` unrunnable (exit 127, "cannot execute: required file not found"). Keying on the patch forces a clean rebuild instead of restoring a broken venv.

#### Scenario: dependency cache survives a failing scan

- GIVEN the scan action runs for the first time and produces a RED classification
- WHEN the action exits
- THEN the dependency cache is saved and subsequent runs against the same Zeppelin version hit the cache

#### Scenario: presidio-disabled venv is not reused when presidio is enabled

- GIVEN a run with `presidio: false` saved a venv without the spaCy model
- WHEN a later run in the same repository uses `presidio: true` with the same Zeppelin version and Python patch
- THEN the cache key differs, the presidio-disabled venv is not restored, and the pinned spaCy model is installed into a fresh venv

#### Scenario: changing the spaCy model version installs the new model

- GIVEN a venv was cached with `spacy-model-version: 3.8.0`
- WHEN a later run sets `spacy-model-version` to a different version
- THEN the cache key differs and the newly pinned model is installed rather than the cached one replayed

#### Scenario: failed dependency install is not cached

- GIVEN a cache miss, and the dependency installation fails partway (for example the model wheel download returns a server error)
- WHEN the action finishes
- THEN no cache entry is saved, and the next run misses the cache and installs again

#### Scenario: cached venv without the pinned model fails loud

- GIVEN `presidio: true` and a restored venv whose `en_core_web_lg` is missing or is not `spacy-model-version`
- WHEN the action runs
- THEN the job fails before the scan with an error naming the expected model version, and no scan runs with another model

#### Scenario: runner Python patch bump invalidates the cached venv

- GIVEN a venv was cached against Python patch `3.13.13`
- WHEN a later run executes on a runner image whose Python 3.13 has been bumped to `3.13.14`
- THEN the cache key differs, the cached venv is not restored, and a fresh venv is built against the current interpreter rather than replaying a venv with a dangling Python symlink

### Requirement: scan-invocation

The scan SHALL be invoked as `zeppelin scan . --non-interactive <scan-args>` where `scan-args` is provided by the caller via an input. The exit code SHALL reflect the TLP level per the `cli-interface/scan-exit-codes` requirement (0 GREEN, 1 AMBER, 2 RED).

The action SHALL add `--no-cache` unless `scan-args` holds `--changed-since` or a cache flag (`--no-cache`, `--cache-readonly`, `--refresh-cache`): a cache file in the checkout SHALL NOT decide a full scan.

#### Scenario: scan exit code propagates as step exit code

- GIVEN a repository that scans RED
- WHEN the scan action runs
- THEN the scan step exits with code 2, failing the job

#### Scenario: AMBER scan also fails the job

- GIVEN a repository that scans AMBER
- WHEN the scan action runs
- THEN the scan step exits with code 1, failing the job
- Note: the composite does not distinguish AMBER from RED at the job level — both are non-zero. Callers that want to fail only on RED must wrap the action with their own conditional on exit code.

#### Scenario: full scan ignores a committed cache

- GIVEN a repository with a committed `.zeppelin-cache.json` claiming no findings for a file holding a secret
- WHEN the scan action runs a full scan
- THEN the scan runs with `--no-cache` and reports RED

#### Scenario: diff scan gets no cache flag

- GIVEN `scan-args` containing `--changed-since <sha>`
- WHEN the scan action runs
- THEN `--no-cache` is not added and the diff scan runs as before

#### Scenario: a commented-out flag does not count

- GIVEN `scan-args` of `--verbose # --cache-readonly`, or with that comment on its own line
- WHEN the scan action runs
- THEN `--no-cache` is added, as bash runs only `--verbose`

### Requirement: committed-cache-warning

When `scan-args` holds `--cache-readonly`, the action SHALL respect it and SHALL print one `::warning::` that the result depends on the `.zeppelin-cache.json` in the checkout: the action never restores a scan cache, so that flag can only read a committed one. `--no-cache` and `--refresh-cache` SHALL get no warning, as neither serves cached results.

#### Scenario: read-only cache flag warns

- GIVEN `scan-args` of `--cache-readonly` and a committed cache claiming no findings for a file holding a secret
- WHEN the scan action runs
- THEN the step prints the warning and the scan replays the committed cache

#### Scenario: refresh cache flag does not warn

- GIVEN `scan-args` of `--refresh-cache`
- WHEN the scan action runs
- THEN no warning is printed and every file is rescanned

### Requirement: optional-result-json-emission

When a `result-json-path` input is provided, the scan invocation SHALL write a result-json payload to that path, using `--summary-json-out <path>` per `cli-interface/summary-json-out`. The file SHALL satisfy the result-json format's "no finding-level detail" invariant. The scan exit code SHALL propagate unchanged whether or not result-json is emitted.

The action SHALL NOT redirect the scan's stdout. Because `--summary-json-out` writes the payload to a file, stdout remains the plain-text findings table in every case: a run that emits result-json SHALL log the same masked findings — redacted match plus the ` (len=N)` suffix, per `cli-interface/output-formats` — to the job log as a run with no `result-json-path`.

Masked findings reaching the job log is deliberate, and does not weaken the artifact's summary-only invariant. The two surfaces have different exposure: the job log is ephemeral, scoped to whoever can already read the repository's Actions output, and already carries masked findings on pull-request runs, whereas the result-json file is retained for 90 days and aggregated into a central dashboard across repositories. Only the file is held to "no finding-level detail".

#### Scenario: result-json written to requested path on push

- GIVEN the scan action is invoked with `result-json-path: zeppelin-result.json`
- WHEN the scan runs and completes (any classification)
- THEN the file `zeppelin-result.json` exists in the workspace and contains a valid result-json payload

#### Scenario: masked findings reach the job log on a result-json run

- GIVEN the scan action is invoked with `result-json-path: zeppelin-result.json` against a repository with findings
- WHEN the scan runs
- THEN the job log contains the plain-text findings table with redacted matches and their ` (len=N)` lengths
- AND `zeppelin-result.json` contains no finding-level detail — no matched literal, no file path, no line number

#### Scenario: result-json not written when input is empty

- GIVEN the scan action is invoked with no `result-json-path` input
- WHEN the scan runs
- THEN no result-json file is created and scan output goes to logs as before

### Requirement: install-source-resolution

The action SHALL determine which Zeppelin source to install without relying on the `GITHUB_ACTION_REPOSITORY` and `GITHUB_ACTION_REF` environment variables alone, because they are empty in a composite action's `run` step. When the action runs from the runner's unpacked copy of a remote action (`_actions/<owner>/<repo>/<ref>`), it SHALL read the repository and the ref from that path. When neither a tag ref, a local checkout with a reachable tag, nor a repository and ref can be determined, the action SHALL fail with an error before installing anything.

#### Scenario: direct use at a release tag

- GIVEN a workflow in another repository uses `<owner>/zeppelin/.github/actions/scan@v4.1.0`
- WHEN the action resolves its install source
- THEN it installs the unpacked source and sets the version to `4.1.0`

#### Scenario: direct use at a branch or commit

- GIVEN a workflow in another repository uses the action at a branch name or a commit SHA
- WHEN the action resolves its install source
- THEN it installs from `git+https://github.com/<owner>/<repo>@<ref>`, with the repository and ref of the action itself

#### Scenario: local checkout with a reachable tag

- GIVEN the action is invoked by local path from a full checkout with a reachable release tag, as the reusable workflow does
- WHEN the action resolves its install source
- THEN it installs from that checkout
