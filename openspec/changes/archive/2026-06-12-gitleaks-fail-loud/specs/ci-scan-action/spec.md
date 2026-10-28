# Delta: ci-scan-action

## MODIFIED Requirements

### Requirement: detector-set

Zeppelin's GitHub Actions integration SHALL install Zeppelin together with presidio (NER-based person-name detection) and gitleaks (secret detection) by default, so that detector coverage is identical across deployment shapes (single-repo composite action and multi-repo reusable workflow).

Each heavy detector SHALL be installable independently via boolean inputs, for use cases that explicitly opt out (e.g., an action run in an environment where the spaCy model host is unreachable and the caller accepts degraded coverage).

When a detector is not installed (`presidio: false` or `gitleaks: false`), the action SHALL pass the corresponding `--disable-plugin` flag (`--disable-plugin presidio_pii` / `--disable-plugin gitleaks`) to the scan. Both plugins fail loud under the strict-init policy when their dependency (spaCy model / gitleaks binary) is absent, so without the explicit disable the scan would abort; passing it also guarantees the opt-out is an intentional, recorded reduction in coverage rather than a silent skip.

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

#### Scenario: gitleaks not installed without disable would abort

- GIVEN gitleaks is enabled (the default) but the gitleaks binary is absent at scan time
- WHEN the scan runs
- THEN it fails loud (non-zero exit) rather than silently omitting secret detection
