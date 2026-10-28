## MODIFIED Requirements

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
