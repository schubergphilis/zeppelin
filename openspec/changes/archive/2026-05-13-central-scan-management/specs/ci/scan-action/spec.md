## ADDED Requirements

### Requirement: detector-set

Zeppelin's GitHub Actions integration SHALL install Zeppelin together with presidio (NER-based person-name detection) and gitleaks (secret detection) by default, so that detector coverage is identical across deployment shapes (single-repo composite action and multi-repo reusable workflow).

Each heavy detector SHALL be installable independently via boolean inputs, for use cases that explicitly opt out (e.g., an action run in an environment where the spaCy model host is unreachable and the caller accepts degraded coverage).

#### Scenario: default install enables both detectors

- GIVEN the scan action is invoked with no `presidio` or `gitleaks` input override
- WHEN it runs
- THEN Zeppelin is installed with the `[presidio]` extra, the spaCy English model is installed, and the gitleaks binary is fetched

#### Scenario: detectors can be disabled individually

- GIVEN the scan action is invoked with `presidio: false`
- WHEN it runs
- THEN the presidio extra and spaCy model are NOT installed, and the scan proceeds with the remaining plugins

### Requirement: version-pinning

Every installed tool version (Zeppelin, spaCy model, gitleaks) SHALL be controlled by a pinned input with a default matching the Zeppelin release being deployed. Consumers that rely on defaults SHALL NOT experience version drift across runs.

#### Scenario: inputs pin every external version

- GIVEN the scan action definition
- WHEN inspected
- THEN inputs `python-version`, `gitleaks-version`, and `spacy-model-version` each declare an explicit default that names a specific version

### Requirement: dependency-caching

Heavy dependencies (presidio + spaCy model, ~500 MB) SHALL be cached keyed on the Zeppelin source hash. A cache miss SHALL occur only when Zeppelin itself or its dependency declaration (`pyproject.toml`) changes. The cache SHALL be saved even when the scan fails (RED/ORANGE) so subsequent runs are not penalised by first-run classification.

#### Scenario: dependency cache survives a failing scan

- GIVEN the scan action runs for the first time and produces a RED classification
- WHEN the action exits
- THEN the dependency cache is saved and subsequent runs against the same Zeppelin version hit the cache

### Requirement: scan-invocation

The scan SHALL be invoked as `zeppelin scan . --non-interactive <scan-args>` where `scan-args` is provided by the caller via an input. The exit code SHALL reflect the TLP level per the `cli/interface/scan-exit-codes` requirement (0 GREEN, 1 RED, 2 ORANGE).

#### Scenario: scan exit code propagates as step exit code

- GIVEN a repository that scans RED
- WHEN the scan action runs
- THEN the scan step exits with code 1, failing the job

### Requirement: optional-result-json-emission

When a `result-json-path` input is provided, the scan invocation SHALL write a result-json payload to that path, using `--format result-json` per `cli/interface/output-formats`. The file SHALL satisfy the result-json format's "no finding-level detail" invariant. The scan exit code SHALL propagate unchanged whether or not result-json is emitted.

#### Scenario: result-json written to requested path on push

- GIVEN the scan action is invoked with `result-json-path: zeppelin-result.json`
- WHEN the scan runs and completes (any classification)
- THEN the file `zeppelin-result.json` exists in the workspace and contains a valid result-json payload

#### Scenario: result-json not written when input is empty

- GIVEN the scan action is invoked with no `result-json-path` input
- WHEN the scan runs
- THEN no result-json file is created and scan output goes to logs as before
