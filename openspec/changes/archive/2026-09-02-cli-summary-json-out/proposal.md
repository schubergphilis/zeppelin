## Why

A full CI scan (push / schedule) logs **no per-finding detail at all**. `--format` is a single mutually-exclusive stdout mode, so a run that must produce the `zeppelin-result.json` artifact spends its stdout on the summary payload and the composite action redirects that stdout into the file — nothing reaches the job log. A PR diff scan passes no `--format`, so it already prints the masked plain-text table straight to the log. Full scans are therefore strictly *less* transparent in CI than PR scans, even though the full scan is the authoritative safety net: it is the only run that sees unchanged files. Today a reviewer looking at a failing `main` scan can only download a summary-only artifact or clone the repo and re-scan locally to find out what was actually found.

## What Changes

- **New `--summary-json-out PATH` option on `zeppelin scan`**, orthogonal to `--format`: it writes the result-json summary payload to `PATH` while the selected `--format` continues to render to stdout as normal. One invocation now yields both the masked findings table (→ CI job log) and the summary artifact.
- The payload written is the one `build_result_json()` already produces — same schema, same `--timing` / `--org-config` / `--changed-since` handling — so an artifact is equivalent whichever mechanism produced it.
- A path that cannot be written is a **fatal, loud** error: a silently-missing artifact reads as "repo not scanned" on the dashboard, which is worse than a failed job.
- The composite scan action's `result-json-path` branch switches from `--format result-json > "$path"` to `--summary-json-out "$path"`, so its stdout is free to carry the masked table.
- `--format result-json` is **unchanged** and stays available for existing callers.

Not changing: the result-json payload schema (still summary-only, no finding-level detail), match redaction, and PR diff-scan behaviour.

## Capabilities

### New Capabilities

None — this extends two existing capabilities.

### Modified Capabilities

- `cli-interface`: ADDS a requirement for the `--summary-json-out PATH` option — payload equivalence with `--format result-json`, independence from `--format`, unfiltered summary under `--hide-low-trust`, and fail-loud write errors.
- `ci-scan-action`: MODIFIES `optional-result-json-emission`, which currently mandates `--format result-json` as the emission mechanism. The new mechanism is `--summary-json-out`, and the requirement gains the behaviour that a result-json-emitting scan also renders its masked findings to the job log.

`ci-reusable-workflow` needs no delta: its `result-json-output` requirement already delegates the mechanism to `ci-scan-action/optional-result-json-emission` and owns only *when* result-json is emitted (push only) plus the artifact upload. Both are unchanged, as is the `result-json-path` input name.

## Impact

**Affected components**

- `src/zeppelin/cli.py` — the `scan` command: one new option, and a summary-write step that runs independently of the `--format` dispatch.
- `src/zeppelin/result_json.py` — reused as-is. `write_result_json(payload, stream)` already takes any stream; the new path opens a file instead of passing `sys.stdout`.
- `.github/actions/scan/action.yml` — the "Run Zeppelin scan" step's `result-json-path` branch.
- Docs: `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`, `docs/QUICKSTART.md`.

**No detection impact.** No plugin, rule, confidence value, or classification logic is touched, so there is no false-positive/false-negative tradeoff to weigh and no plugin `version` to bump — the scan cache is unaffected because detection behaviour is byte-identical. What changes is only *where* an already-computed, already-redacted rendering is written.

**Downstream consumers.** Every org repo consumes `schubergphilis/zeppelin/.github/workflows/scan.yml@main` unpinned, so the composite-action change reaches all of them on their next scan run. The artifact they upload keeps its current name, path, and schema, so the collection workflow's provenance verification (`central-scan-management` design Decision 8) and the dashboard continue to work untouched. The visible difference for consumers is additive: their full-scan job log now contains the masked findings table.
