## Context

`Scanner.scan()` (`src/zeppelin/scanner.py:50`) already brackets its work with `scan_start = time.perf_counter()` and returns `total_seconds`. Per-plugin durations are measured inside `_run_plugins` and returned as `timings: dict[str, float]`. The `performance` capability (`per-plugin-timing`, `total-scan-timing`) and `shared-data-models` (`scan-result-timings`) define those two fields; `cli-interface` (`timing-output`) renders them under `--timing` in `terminal` and `result-json`.

The pipeline already labels its stages for the progress callback (`scanner.py:81–118`): "Discovering files", "Loading plugins", "Deduplicating", "Adjusting confidence", "Checking allow-list", "Classifying". These are a ready-made phase taxonomy. What is missing is recording each stage's duration and surfacing it.

## Goals / Non-Goals

**Goals:**

- Make each non-plugin pipeline phase individually measurable and visible under `--timing`.
- Keep `total_seconds` the authoritative grand total; phases explain where it went.
- Zero behavior change: identical findings, order, classification, exit code; byte-identical output without `--timing`.

**Non-Goals:**

- Not redefining or replacing `total_seconds` or per-plugin `timings`.
- Not timing every micro-step — phases align to the existing progress taxonomy, not to individual private helpers.
- No new dependency, no cache-format change, no async/parallel work.

## Decisions

### D1: Phase taxonomy mirrors the progress-callback stages

Six phases, snake_case to match `total_seconds`:

| phase | spans |
|---|---|
| `discovery` | `_discover_files` (absent in single-file mode) |
| `plugins` | the `_run_plugins` call (per-plugin `timings` nest inside) |
| `deduplication` | `_deduplicate` + `_assign_csv_columns` + `_deduplicate_cross_plugin` |
| `confidence_adjustment` | `_adjust_confidence` |
| `allow_list` | `_apply_allow_list` |
| `classification` | `_filter_by_confidence` + `_classify` |

Plugin loading and cache I/O are intentionally **not** phases; they remain in the residual `total_seconds - sum(phase_timings)`. This keeps the taxonomy aligned to what the user already sees in progress output and avoids over-fragmenting. The spec states only that each phase value is non-negative and the sum does not exceed `total_seconds` — it does **not** require the phases to sum *to* the total.

*Alternative — one phase per private method:* rejected as noise; the progress stages are the meaningful unit. *Alternative — make phases sum exactly to total:* would force timing plugin-load/cache/orchestration as phases, coupling the taxonomy to incidental orchestration; rejected.

### D2: A small context manager records durations

```python
@contextmanager
def _phase(name: str) -> Iterator[None]:
    start = time.perf_counter()
    try:
        yield
    finally:
        phase_timings[name] = time.perf_counter() - start
```

Used as `with _phase("discovery"): files = self._discover_files(root)`. `finally` ensures a phase that raises still records (consistent with the existing per-plugin "a raising step doesn't corrupt accumulation" stance). `discovery` is only entered on the non-single-file branch, so single-file scans simply have no `discovery` key — matching the established "absence is meaningful, not zero" convention.

### D3: Output — additive only

- **`ScanResult`**: new `phase_timings: dict[str, float] = field(default_factory=dict)`, sibling to `timings`. Default-empty keeps construction backward-compatible.
- **Terminal `--timing`** (`cli.py:_output_timing`): after the existing plugin table, add a "Scan phases" table (phase, seconds, % of total), ordered by the canonical pipeline sequence (not by duration) so the breakdown reads as a pipeline. `discovery` absent in single-file mode is shown as `n/a`, consistent with plugin `cached/not run`.
- **`result-json` `--timing`** (`result_json.py`): the `timing` object gains a `phases` map alongside the existing `total_seconds` and `plugins`. No existing key changes.
- **`--format json` / `sarif`**: untouched — still carry no timing data.

## Risks / Trade-offs

- **[Phases don't sum to total, confusing users]** → Documented and specified as expected (residual = load + cache + orchestration); the table is labeled a breakdown, not a partition. The total row remains authoritative.
- **[Output drift when `--timing` absent]** → All additions are inside the `if timing:` branches; covered by a byte-identical no-flag test.
- **[Per-finding overhead]** → Six `perf_counter` pairs per scan — negligible, and outside any per-file/per-finding loop.

## Migration Plan

Purely additive: new optional field + opt-in output rows. No migration, no rollback concern beyond reverting. Validate with the timing test suite and a `--timing` scan on the sample corpus showing the new `discovery` line.

## Open Questions

None.
