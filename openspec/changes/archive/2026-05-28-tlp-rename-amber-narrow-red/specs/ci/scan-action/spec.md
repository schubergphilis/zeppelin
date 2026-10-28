## MODIFIED Requirements

### Requirement: scan-invocation

The scan SHALL be invoked as `zeppelin scan . --non-interactive <scan-args>` where `scan-args` is provided by the caller via an input. The exit code SHALL reflect the TLP level per the `cli/interface/scan-exit-codes` requirement (0 GREEN, 1 AMBER, 2 RED).

#### Scenario: scan exit code propagates as step exit code

- GIVEN a repository that scans RED
- WHEN the scan action runs
- THEN the scan step exits with code 2, failing the job

#### Scenario: AMBER scan also fails the job

- GIVEN a repository that scans AMBER
- WHEN the scan action runs
- THEN the scan step exits with code 1, failing the job
- Note: the composite does not distinguish AMBER from RED at the job level — both are non-zero. Callers that want to fail only on RED must wrap the action with their own conditional on exit code.
