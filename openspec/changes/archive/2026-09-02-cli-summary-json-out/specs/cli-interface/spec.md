## ADDED Requirements

### Requirement: summary-json-out

The scan command SHALL accept a `--summary-json-out PATH` option that writes the result-json repository-summary payload to `PATH`.

The option SHALL be independent of `--format`. Whichever format is selected continues to render to stdout unchanged, and `--summary-json-out` SHALL be accepted alongside any `--format` value — including the default `terminal`, and including `result-json` itself (in which case the payload is written to both stdout and the file). It SHALL NOT be mutually exclusive with any format.

The payload written to `PATH` SHALL be identical to what `--format result-json` writes to stdout for the same scan invoked with the same other options: the same fields in the same order, the same `timing` block presence under `--timing`, the same `org_config_loaded` / `org_config_ref` resolution from `--org-config`, and the same `scan_mode` / `base_ref` resolution from `--changed-since`. A downstream consumer SHALL NOT be able to tell which mechanism produced a given file.

The written payload SHALL carry no finding-level detail. The `output-formats` invariant for `result-json` — no per-finding records, no matched text, no file paths, no line numbers — applies to this file identically. A rendered stdout format that does carry finding detail (`terminal`, `json`, `sarif`) SHALL NOT cause any of that detail to appear in the file.

`--hide-low-trust` is a terminal display filter and SHALL NOT affect the written payload: the summary counts SHALL reflect the unfiltered scan even when LOW-trust rows are hidden from the rendered table. Because `--format` still names a terminal format in that combination, the stderr note required by `hide-low-trust-flag` SHALL NOT be emitted — the flag has its full intended effect on the rendered output, so a "has no effect" note would be false.

An existing file at `PATH` SHALL be overwritten, so that a re-run of a CI job produces the current result rather than failing or appending.

**Fail loud on an unusable path.** A missing summary file is indistinguishable from "this repository was never scanned" to the central collection workflow, so it SHALL never be accompanied by a success exit code:

- Before scanning begins, the system SHALL verify that `PATH`'s parent directory exists and is a writable directory. When it does not, the command SHALL exit 255 with an actionable stderr message naming the path, without scanning — mirroring `changed-since`'s fail-loud-before-scanning behaviour so that a CI run does not spend a full scan only to discard it.
- When writing the payload fails after the scan completes (permission denied, no space left on device, `PATH` is a directory), the command SHALL exit 255 with an actionable stderr message naming the path and the underlying error, and SHALL NOT exit with the TLP exit code.

255 is used rather than a TLP code for the same reason as `scan-exit-codes`: it is outside the 0/1/2 range, so a CI gate tolerating AMBER cannot mistake "the summary was never written" for "findings present but reviewed".

#### Scenario: summary file written alongside the default terminal output

- GIVEN a repository with findings
- WHEN the user runs `zeppelin scan --non-interactive --summary-json-out out.json`
- THEN stdout contains the plain-text findings table with redacted matches
- AND `out.json` contains a valid result-json payload with keys `schema_version`, `repo`, `classification`, and `summary`
- AND the process exits with the TLP exit code for the scan

#### Scenario: written payload matches --format result-json byte for byte

- GIVEN a fixed repository and scan configuration
- WHEN the user runs `zeppelin scan --format result-json --non-interactive` capturing stdout, and separately `zeppelin scan --non-interactive --summary-json-out out.json`
- THEN the two payloads are equal apart from fields that legitimately vary between runs (such as `scanned_at`)

#### Scenario: option combines with a machine-readable format

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json --summary-json-out out.json`
- THEN stdout contains the standard JSON output including its `findings` array
- AND `out.json` contains the repository summary with no `findings` key and no finding-level detail

#### Scenario: option combines with --format result-json

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format result-json --non-interactive --summary-json-out out.json`
- THEN the result-json payload is written to both stdout and `out.json`
- AND the invocation is not rejected as a conflicting-option usage error

#### Scenario: written summary is unaffected by --hide-low-trust

- GIVEN a scan with both CONFIRMED and LOW-trust active findings
- WHEN the user runs `zeppelin scan --non-interactive --hide-low-trust --summary-json-out out.json`
- THEN the rendered table omits the LOW-trust rows
- AND `out.json` reports the same counts as a run without `--hide-low-trust`
- AND no stderr note claiming `--hide-low-trust` has no effect is written

#### Scenario: timing block honours --timing

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --timing --summary-json-out out.json`
- THEN `out.json` contains a top-level `timing` object, exactly as `--format result-json --timing` would emit
- AND without `--timing` the file contains no `timing` key

#### Scenario: unwritable parent directory fails before scanning

- GIVEN a path whose parent directory does not exist, such as `no/such/dir/out.json`
- WHEN the user runs `zeppelin scan --summary-json-out no/such/dir/out.json`
- THEN the command exits 255 with an actionable stderr message naming the path
- AND no scan is performed

#### Scenario: write failure after the scan does not report a TLP exit code

- GIVEN a GREEN repository and a `--summary-json-out` path that cannot be written when the payload is emitted
- WHEN the scan completes
- THEN the command exits 255, not 0, with an actionable stderr message naming the path and the underlying error

#### Scenario: existing file is overwritten

- GIVEN a file already present at the requested path containing an earlier result
- WHEN the user runs `zeppelin scan --summary-json-out <that path>`
- THEN the file contains only the current scan's payload
