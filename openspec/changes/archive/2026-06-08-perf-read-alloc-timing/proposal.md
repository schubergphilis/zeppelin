## Why

We cannot confirm where scan wall-clock time goes — there is no per-plugin timing, so the parallelism work in the broader performance epic is unprioritized guesswork (Amdahl's law: cross-plugin parallelism is pointless if one plugin owns the clock). At the same time, two concrete per-file inefficiencies waste memory bandwidth on every scan: `read_text` fully loads binaries into memory only to reject them on their first 512 bytes, and five plugin call sites recompute line numbers by allocating an O(file_size) prefix copy of the file *per finding*. These are read-volume and allocation fixes with no change to what Zeppelin scans or detects — they are safe to land together and the timing instrumentation must land first to reprioritize the rest of the epic.

## What Changes

- **Per-plugin timing instrumentation.** Measure each `plugin.scan()` call in `Scanner._run_plugins` with `time.perf_counter()` (both the cache-disabled and missed-files paths). Emit per-plugin elapsed time via `logger.info` alongside the existing finding-count log, and accumulate `{plugin.name: seconds}` into a new optional `ScanResult.timings` field for downstream surfacing. Measurement only — no change to control flow, plugin ordering, or findings.
- **Bounded binary read in `read_text`.** Read only the first sniff chunk (512 bytes), null-check it, and bail before reading the remainder when the file is binary. Text files decode byte-identically to today; the existing `stat()` size guard and the 512-byte null-sniff semantics are unchanged. Only difference: a binary file within the size limit is no longer fully loaded before rejection.
- **Shared newline-offset helper.** Add `line_index(text)` / `line_number(offsets, pos)` to `fileutil`, computing newline offsets once per file and resolving each line number via `bisect` (O(log n)) instead of slicing the whole prefix and counting newlines per match. Migrate all five call sites (`infrastructure.py`, `regex_pii.py` ×2, `presidio_pii.py`, `secrets_regex.py`). Line numbers are byte-identical to `text[:pos].count("\n") + 1` on every input.

These changes do not affect detection: confidence, category, `rule_id`, and TLP classification are untouched. No new dependencies, no change to the `.zeppelin-cache.json` format.

## Capabilities

### New Capabilities

- `performance`: Non-functional performance guarantees of the scan pipeline — per-plugin wall-clock timing is measured and surfaced (logs + `ScanResult.timings`); binary files within the size limit are rejected without being fully read into memory; per-finding line-number resolution uses a precomputed offset index (O(log n) lookup, one allocation per file) rather than an O(file_size) prefix copy per match. These requirements constrain *how* the pipeline performs, not *what* it detects.

### Modified Capabilities

- `shared/data-models`: Add an optional `timings: dict[str, float]` field (default empty) to `ScanResult`, mapping plugin name to elapsed seconds. Additive and backward-compatible — existing fields and `active_findings` behavior are unchanged.

## Impact

- **Affected code:**
  - `src/zeppelin/scanner.py` — `_run_plugins` wraps each `plugin.scan()` in a `perf_counter` pair, logs elapsed time, threads a `timings` dict out to `ScanResult`.
  - `src/zeppelin/models.py` — new `ScanResult.timings` field.
  - `src/zeppelin/fileutil.py` — chunked `read_text`; new `line_index` / `line_number` helpers.
  - `src/zeppelin/plugins/infrastructure.py`, `regex_pii.py`, `presidio_pii.py`, `secrets_regex.py` — migrate the five line-number call sites to the shared helper.
- **Constraint — leave `structured_pii` untouched:** `structured_pii._scan_csv` runs its own stricter 8192-byte null check on the *decoded* text returned by `read_text`. The `read_text` change must not collapse or alter this; `read_text` still returns full decoded text for non-binary files, so the secondary check runs exactly as before. No change to which CSV files are scanned.
- **No change** to detection/confidence/TLP, plugin versions' detection logic, external dependencies, or the scan cache format.
- **Plugin versions:** the five migrated plugins change only line-number *computation* (byte-identical output), not what they detect — assess during design whether a version bump is required given the cache keys on `plugin.version` and output is unchanged.
