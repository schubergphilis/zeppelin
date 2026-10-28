## 1. Per-plugin timing — land first

- [x] 1.1 Add `timings: dict[str, float] = field(default_factory=dict)` and `total_seconds: float = 0.0` to `ScanResult` in `src/zeppelin/models.py`; update the class docstring to note both are diagnostic-only and do not affect classification.
- [x] 1.2 Change `Scanner._run_plugins` (`src/zeppelin/scanner.py`) to return `tuple[list[Finding], dict[str, float]]`; build a `timings` dict inside the plugin loop.
- [x] 1.3 Wrap the cache-disabled `plugin.scan()` (`scanner.py:205`) and the missed-files `plugin.scan()` (`scanner.py:240`) each in a `time.perf_counter()` pair. Start the timer **inside** the existing per-plugin `try` (before `scan()`) and record `timings[plugin.name] = elapsed` only on success, so the `except Exception` at `scanner.py:270` cannot corrupt or abort accumulation — a raising plugin gets no entry. Do NOT time cache lookup/store or config-hash work. Fully-cached plugins (no `scan()` call) also get no entry.
- [x] 1.4 Emit `logger.info("Plugin %r scan took %.3fs", plugin.name, elapsed)` next to the existing finding-count log on both paths.
- [x] 1.5 In `Scanner.scan()`, wrap the **whole scan body** in one `time.perf_counter()` pair: start right after `root = root.resolve()` / before the `single_file_mode` branch (`scanner.py:64–71`), stop just before the non-GREEN `ScanResult(...)` constructor (`scanner.py:118`), and pass the elapsed as `total_seconds=...`. This must include discovery (`:78`) and `_run_plugins` (`:92`) — do NOT wrap only `:106–116`, which would exclude all `scan()` time and break `total_seconds >= sum(timings.values())`. The no-plugins early return (`:86`) exits before the stop, leaving `total_seconds=0.0` (intended).
- [x] 1.6 Update the sole caller (`scanner.py:92`) to unpack `findings, timings = self._run_plugins(...)` and pass `timings=timings` to the `ScanResult(...)` constructor; the GREEN early-return keeps the default empty dict / `0.0`.
- [x] 1.7 Add `import time` if not already present; run `ruff check`/`ruff format` on changed files.

## 2. Bounded binary read

- [x] 2.1 In `src/zeppelin/fileutil.py`, add `_BINARY_SNIFF_BYTES = 512` and rewrite `read_text` to keep the `stat()` size guard, then open in binary mode, read the sniff window, null-check it, bail before reading the rest if binary, else read the remainder and decode `(head + rest)`.
- [x] 2.2 Confirm the size guard still runs before any open (oversized → `None`, no handle) and `OSError` on stat/open still returns `None`; keep the existing `logger.debug` oversized message.
- [x] 2.3 Run `ruff check`/`ruff format` on `fileutil.py`.

## 3. Shared newline-offset helper

- [x] 3.1 Add `import bisect` and the `line_index(text: str) -> list[int]` and `line_number(newline_offsets: list[int], pos: int) -> int` helpers to `src/zeppelin/fileutil.py`, with docstrings stating the `text[:pos].count("\n") + 1` equivalence. Helpers are pure; lazy-build decisions live at the call sites.
- [x] 3.2 Migrate `src/zeppelin/plugins/infrastructure.py:621` — build the index **lazily on first match** (`if idx is None: idx = line_index(text)` inside the loop, `idx` reset to `None` per file); replace with `line_number(idx, m.start())`. Do NOT hoist eagerly (zero-match files must scan no newlines).
- [x] 3.3 Migrate `src/zeppelin/plugins/regex_pii.py:491` (`m.start()`) and `:515` (phonenumbers, `match.start`) — lazy-on-first-match index per `text`, reset per file.
- [x] 3.4 Migrate `src/zeppelin/plugins/presidio_pii.py` — **signature change**: build `idx = line_index(text)` once in `_analyze_text` (`:679`) before the result loop (only when there are results), and thread it into `_make_finding` (`:709`) as a new `newline_offsets` parameter. Inside `_make_finding`, replace the `text[:start].count(...)` at `:788` with a call using the **resolved local `start`** (`:729`), NOT `global_start` (which defaults to `None` and would break byte-identity / feed `None` to `bisect`). Avoid the name clash with the existing local `line_number` (`:788`/`:816`) by importing the helper aliased (`from zeppelin.fileutil import line_number as compute_line_number`) or renaming the local. Do NOT build the index inside `_make_finding` (it runs per result → O(file_size) per finding).
- [x] 3.5 Migrate `src/zeppelin/plugins/secrets_regex.py:1182` — lazy-on-first-match index, `line_number(idx, content_start)` (`content_start` = `m.start(1)` when group 1 present, else `m.start()`).
- [x] 3.6 Confirm `structured_pii.py` is untouched (its 8192-byte decoded-text null check stays separate).
- [x] 3.7 Do NOT bump the five plugins' `version` (output is byte-identical); run `ruff check`/`ruff format` on all changed plugin files.

## 4. Tests

- [x] 4.1 `ScanResult.timings` defaults to empty dict and `total_seconds` to `0.0`; populated values have no effect on `tlp_level`, `active_findings`, or `allowed_findings`.
- [x] 4.2 Scanner records one `timings` entry per executed plugin keyed by name (non-negative floats); emits the INFO timing log; sets `total_seconds` to a non-negative float `>= sum(timings.values())`; findings count/content/order identical to a run without timing. Cover a fully-cached plugin producing no `timings` entry, and a plugin whose `scan()` raises (caught at `scanner.py:270`) — it gets no entry while a sibling plugin's timing is still recorded and the scan completes.
- [x] 4.3 `read_text` bails on a large binary (null byte in first 512, body ≫ 512) without a full read — spy on the **file handle's `.read`** (the rewrite no longer calls `read_bytes`): assert it is called once with the 512-byte sniff size and that the subsequent unbounded `fh.read()` is never reached for a binary.
- [x] 4.4 `read_text` regressions: text file decoded byte-identically to the old whole-file implementation; oversized file → `None` (no open); `OSError` → `None`; null byte exactly at position 511 still detected.
- [x] 4.5 `line_number(line_index(text), pos) == text[:pos].count("\n") + 1` across positions: 0, at a newline, EOF, empty string, no trailing newline, CRLF content.
- [x] 4.6 Each migrated plugin emits identical `line_number`s on its existing fixtures (no detection-output change) — extend/confirm existing plugin tests.
- [x] 4.7 Lazy build: a file that produces zero findings triggers no `line_index` call (spy/assert), preserving the old zero-match cost profile; Presidio builds the index once per file (not once per result) — assert `line_index` is called at most once for a multi-finding file. Include a newline-free (single-line) multi-match file to confirm the `is None` sentinel still builds at most once (guards against the `idx or …` rebuild trap).
- [x] 4.8 Machine-readable output unchanged: assert the JSON (`cli.py:465`) and SARIF payloads contain no new top-level keys — `timings`/`total_seconds` must NOT leak into any non-interactive output format (they are built field-by-field today; this locks it so a future edit can't silently change the consumer-facing schema).

## 5. Validation & docs

- [x] 5.1 Run the full test suite (`pytest`) — all green. (2865 passed, 0 failed, run in 3 memory-bounded batches; all-at-once OOMs (exit 137) in this sandbox — environmental, reproduces on baseline, not a regression.)
- [x] 5.2 `ruff check` and `ruff format --check` clean across the repo. (`src/` + `tests/`, 72 files, ruff 0.15.8.)
- [x] 5.3 Ran `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache --format json` on the branch AND on main (via stash). **Output is byte-for-byte identical (462216 bytes, 685 findings, TLP red)** — findings, line numbers (681 line-numbered, up to line 653), ordering, and counts all equal. All expected finding types present (bsn 26, iban 8, email 136, phone 76, aws, secrets, ips, person-name 38, inferred-column PII); only suppressions are 16 low-confidence key-inferred-name, identical to main (no unexpected suppression). Confirmed JSON top-level keys carry no `timings`/`total_seconds`.
- [x] 5.4 Update `docs/design/ARCHITECTURE.md`: note `ScanResult.timings`/`total_seconds` in the data-model section, and add a one-liner to the plugin-authoring section stating that scan timing is measured at the orchestration boundary and requires no plugin participation (no `scan_timings` interface today — see design Decision 8). No QUICKSTART/USERMANUAL change since there is no new CLI flag.
