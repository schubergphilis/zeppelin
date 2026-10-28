## Context

`perf-read-alloc-timing` populates `ScanResult.timings` (per-plugin `scan()` seconds) and `ScanResult.total_seconds` (whole-scan wall clock). Today they are reachable only via `-v` DEBUG logs (per-plugin lines, no total/breakdown) or the library. This change surfaces them through the CLI for the "debug a slow scan" use case, in `terminal` and `result-json` only.

Current dispatch (`src/zeppelin/cli.py:226-246`): format branch → `_output_json` / `_output_sarif` / `build_result_json`+`write_result_json` / `_output_plain` / `_output_rich`. `build_result_json` (`src/zeppelin/result_json.py`) returns an explicit allow-list dict — nothing is serialized wholesale, so timing can only appear where we add it.

## Goals / Non-Goals

**Goals:**
- Opt-in `--timing` flag on `scan`; default output across all formats unchanged when absent.
- Terminal: a readable per-plugin table (seconds, % of total, total), cached/not-timed plugins shown explicitly, plus a `--no-cache` hint.
- `result-json`: an optional `timing` block, present only under `--timing`.

**Non-Goals:**
- Timing in `--format json` or `--format sarif` (run-level diagnostics, not findings — kept out by design).
- TUI surfacing (out of scope; logs/`--timing` cover it).
- Changing how timing is *measured* (that's done) or any pipeline/detection/cache behavior.
- A machine-stable timing schema contract beyond "additive, opt-in" — values are wall-clock and vary run to run.

## Decisions

### 1. `--timing` is an opt-in boolean on `scan`

A single `is_flag` option (`--timing`, default `False`), threaded into the output path. Rationale: matches the existing flag style (`--show-suppressed`, `--show-allowed`), keeps default output untouched (so the no-leak guarantee holds by default), and a boolean is sufficient — the format already selects terminal vs result-json. Not folded into `-v`: `-v` is DEBUG logging to stderr; `--timing` is structured output to stdout, a different concern.

### 2. Terminal table via a shared helper, plain + rich

Add `_output_timing(result, plugin_names, *, plain)` called at the end of `_output_plain` / `_output_rich` when `--timing` is set (both already receive enough context; thread `timing: bool` and the resolved `plugin_names`). Plain prints aligned text; rich prints a `rich.table.Table`. Rows: each plugin in `plugin_names` sorted by elapsed desc; executed plugins show `{secs:.3f}s` and `{pct:.0%}`; plugins absent from `result.timings` show `cached/not run` instead of a time. Footer: `total {total_seconds:.3f}s` and a hint line: `Tip: re-run with --no-cache to time every plugin.`

- *Why show not-timed plugins explicitly:* an absent timing is three-way ambiguous (cached / not loaded / `scan()` raised — see perf-read-alloc-timing design Decision 2). Omitting them or printing `0.000s` would mislead. The neutral label `cached/not run` + the hint communicates the most common cause (cache) without over-claiming.
- *Percentage guard:* `pct = secs / total_seconds if total_seconds else 0.0` — `total_seconds` is normally > 0 (it spans the whole scan body incl. cache I/O), but guard the trivial-scan case.

### 3. `plugin_names` (which plugins were in play) resolved once

To render cached plugins, the table needs the set of loaded plugins, not just those with timings. The result-json branch already computes `plugins_enabled = list(config.plugins_enabled) if not None else registry.default_names` (`cli.py:231-235`). Lift that resolution above the format branch and reuse it for both the terminal table and `build_result_json`, so both surfaces agree on the plugin set.

### 4. `result-json` timing block behind a flag param

`build_result_json(..., include_timing: bool = False)`. When `True`, add one key:
```json
"timing": { "total_seconds": <float>, "plugins": { "<name>": <float>, ... } }
```
`plugins` contains only executed plugins (mirrors `result.timings`); `total_seconds` is `result.total_seconds`. Placed alongside the existing run metadata (next to `plugin_versions`), removing/altering nothing. Default `False` keeps every existing result-json consumer byte-identical.

- *Why a bool param, not always-on:* the result-json schema is consumed by the central dashboard; silently adding a field would change the contract for everyone. Behind `--timing` it is an explicit opt-in. (`json`/`sarif` get no equivalent — timing is run metadata, and those formats are findings-shaped.)

### 5. Update the no-leak test to "conditional, not never"

`tests/test_timing_not_in_output.py` currently asserts timing never appears in json/sarif/result-json. New contract: **json/sarif never** (unchanged, even with `--timing`); **result-json absent by default, present only under `--timing`**. Update the result-json class to assert both states; keep json/sarif asserting clean even when `--timing` is passed.

## Risks / Trade-offs

- **`cached/not run` label is imprecise** (could be a disabled or crashed plugin, not cache) → mitigated by neutral wording + the `--no-cache` hint; the precise three-way meaning is documented in the perf change and the new USERMANUAL section.
- **result-json schema growth** → additive, optional, opt-in; absent by default so no existing consumer breaks. Documented in the `timing-output` requirement.
- **Timing values are non-deterministic** → acceptable; this is a diagnostic surface, not a stable contract. Tests assert structure/presence and float types, not magnitudes.
- **`--timing` with a non-timing format** (e.g. `--format json --timing`) → silently produces no timing (json stays clean). Considered warning like `--group-by`, but timing-in-terminal-via-`-v` muscle memory makes a hard warning noisy; the USERMANUAL documents which formats honor it. (Open question below.)

## Migration Plan

Additive and opt-in: no migration, no cache/format/dependency change. `ScanResult` already carries the data. Rollback is a straight revert. Ships in the same PR alongside `perf-read-alloc-timing`.

## Open Questions

- Should `--timing --format json|sarif` emit a stderr note that timing is ignored for that format (à la `--group-by`)? Leaning no (keep it quiet, document in USERMANUAL), but easy to add if reviewers prefer the explicit nudge.
