## MODIFIED Requirements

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
