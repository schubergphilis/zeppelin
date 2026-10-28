## Context

See proposal.md — Why. The relevant current state:

- `scan` in `src/zeppelin/cli.py` dispatches on `output_format` through a single `if/elif` chain (`cli.py:364-399`), then exits on the TLP code. The `result-json` branch builds a payload and writes it to `sys.stdout`; every other branch renders finding detail.
- `build_result_json(result, scan_root, org_config_dir, include_timing, scan_mode, base_ref)` and `write_result_json(payload, stream)` already exist in `src/zeppelin/result_json.py`. `write_result_json` takes any stream, so no new serialisation code is needed.
- `hide_low_trust` is applied inside `_output_plain` / `_output_rich` (`cli.py:456`, `cli.py:542`) and never mutates `ScanResult`, so anything built from `result` is inherently unfiltered.
- `.github/actions/scan/action.yml`'s "Run Zeppelin scan" step branches on the `result-json-path` input and, when set, appends `--format result-json` and redirects stdout into the file with `>`.
- `scan` has an existing fail-loud-before-scanning precedent: `--changed-since` resolves its ref before the scanner runs and exits 255 on failure (`cli.py:312-317`).

## Goals / Non-Goals

**Goals:**

- One `zeppelin scan` invocation produces both a finding-carrying stdout rendering and the summary file, with no way for the two to drift.
- An unusable `--summary-json-out` path is loud and, where possible, loud *before* a full scan is spent.
- The composite action stops redirecting stdout, so the job log carries the masked table.

**Non-Goals:**

- Atomic file replacement for the summary file (see Risks).
- Any new CLI surface for controlling *what* the file contains. `--summary-json-out` is a destination, not a format; the payload is whatever `--format result-json` would emit.
- A `--summary-json-out` equivalent for `--format json` or `sarif` payloads. If someone later wants "SARIF to a file while the table renders", that is a separate, differently-shaped option and is not implied here.

## Decisions

### Decision 1: build the payload once, serialise it to one or two destinations

Move the `build_result_json(...)` call out of the `result-json` dispatch branch and run it once, before the dispatch, when either surface needs it (`output_format == "result-json" or summary_json_out is not None`). Both destinations then serialise the *same dict object*.

Why not call `build_result_json` separately per destination: the payload contains `scanned_at`, stamped at build time. Two calls in one process would produce two different timestamps, so `--format result-json --summary-json-out out.json` would emit two payloads that differ — a nonsense result for a single scan, and one that would eventually be reported as a bug. Sharing the object also makes the spec's "a consumer cannot tell which mechanism produced a file" guarantee structural rather than something tests have to police.

### Decision 2: exit 255, not a Click usage error, on an unusable path

`scan`'s exit code 2 means RED. A `click.UsageError` (or a `click.Path(writable=True)` type failure) exits 2, so a CI gate would read "the output directory does not exist" as "this repository contains credentials". Every pre-scan failure in `scan` therefore uses 255, matching `--changed-since` and `scan-exit-codes`' rationale: 255 is outside the TLP range and means "no trustworthy classification was produced".

Alternative considered — `type=click.Path(dir_okay=False, writable=True)`. Rejected on two counts: it exits 2 as above, and Click skips its writability check entirely when the target does not exist, which is the normal case here (the artifact is created fresh on every CI run). It would validate nothing in the case that matters.

### Decision 3: two-layer path validation — advisory preflight, authoritative write

Preflight before scanning: the parent directory exists, is a directory, and passes `os.access(..., os.W_OK)`. This catches the realistic mistake (a typo'd or not-yet-created output directory) before a full scan is spent, which on a large repo is minutes.

The preflight is deliberately advisory, not a guarantee. `os.access` answers a question about the calling user's permission bits and can disagree with reality — read-only mounts, ACLs, container filesystems, a directory removed mid-scan, `ENOSPC`. So the actual write keeps its own error path with the same 255 exit and an actionable message. Skipping either layer trades away something real: preflight-only would let a wasted scan report success with no artifact; write-only would burn a full scan on a typo.

### Decision 4: render stdout first, then write the file, then exit

If the write fails, the operator has already seen the findings table in the job log by the time the 255 error appears — the most useful ordering for diagnosing a failed CI run. The reverse order would exit before printing anything and leave the log with only an error.

### Decision 5: direct write, not write-to-temp-and-rename

A crash or `ENOSPC` mid-write leaves a truncated file, which the central collection workflow would try to parse. `os.replace` from a sibling temp file would make the file appear atomically.

Not doing it here: the current `zeppelin scan ... > zeppelin-result.json` redirection has exactly this exposure already, so a direct write is not a regression, and the 255 exit means the job fails loudly in the same run. Making the artifact write atomic is a real hardening step, but it is a separate change with its own tests (and it should probably cover any file Zeppelin writes for downstream consumption, not just this one). Recorded under Risks rather than silently absorbed.

### Decision 6: the composite action collapses to one invocation shape

The step's two branches become one command plus a conditional argument: `--summary-json-out "$path"` is appended when `result-json-path` is set, and the `>` redirection is deleted.

Consequence worth naming: under the redirect, the shell created the file the instant the command started, so even a scan that aborted at 255 (fatal plugin error) left an empty `zeppelin-result.json` for `actions/upload-artifact` to upload. Now nothing creates the file until a payload exists, so an aborted scan produces no file and the upload step fails on `if-no-files-found: error`. That is the better outcome and it is left as-is: the job already failed, an empty file is invalid JSON that the collection workflow would choke on, and "no artifact" renders honestly as *not scanned* on the dashboard. `if-no-files-found: error` is not being relaxed to paper over it.

### Decision 7: the job log and the artifact are different exposure surfaces

The artifact keeps the "no finding-level detail" invariant from `central-scan-management` design Decision 7 — it is retained 90 days and aggregated across repositories into a dashboard, and Decision 8's provenance verification depends on its shape. Nothing in this change touches `build_result_json`, so that invariant holds by construction.

The job log is a different surface: ephemeral, readable by exactly the people who can already read the repository's code and Actions output, and it already carries masked findings on every pull-request run. Adding the same masked table to full-scan logs introduces no new exposure class. What the log carries is the redacted match plus the ` (len=N)` length — never raw match material — and that redaction is the existing plain renderer's, unchanged by this change.

## Risks / Trade-offs

- **A truncated summary file on a mid-write failure** (crash, `ENOSPC`) would present invalid JSON to the collection workflow → the write fails loudly with exit 255 in the same run, and this exposure is identical to today's shell redirection. Atomic replacement deferred per Decision 5.
- **A fatal-plugin-error run now uploads no artifact instead of an empty one** → intended per Decision 6; the upload step fails visibly rather than shipping unparseable JSON, and the dashboard's "not scanned" state is accurate.
- **`os.access` can pass where the write later fails** → the write's own 255 path is authoritative; the preflight is a fast-fail convenience, not a contract (Decision 3).
- **Every org consumer tracks `@main` unpinned**, so the composite change reaches all of them on their next run with no opt-in → the artifact's name, path, and schema are unchanged, so nothing downstream needs to adapt; the only visible difference is additive output in their own job log.
