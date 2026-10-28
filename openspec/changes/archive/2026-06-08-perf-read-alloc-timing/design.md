## Context

Three localized performance fixes from the perf epic, grouped because they share a shape: none change *what* Zeppelin scans or detects, each is a few lines, and they are cheapest to review and land together. The proposal and `specs/performance/spec.md` define the requirements; this document records the implementation decisions.

Current state (verified against source):

- `fileutil.read_text` (`src/zeppelin/fileutil.py:15`) guards on `stat().st_size`, then `path.read_bytes()` reads the **whole** file, then null-checks `raw[:512]`. A binary within the size limit is fully loaded only to be discarded.
- Five plugin call sites resolve a line number with `text[: pos].count("\n") + 1` — a fresh O(file_size) prefix copy **per match**, inside per-match loops over one `text`.
- `Scanner._run_plugins` (`src/zeppelin/scanner.py:174`) loops plugins sequentially and returns `all_findings` (`scanner.py:272`). Its sole caller is `scanner.py:92`, which feeds the result into `ScanResult(...)` at `scanner.py:118`. There are two `plugin.scan()` invocation sites: the cache-disabled path (`scanner.py:205`) and the missed-files path (`scanner.py:240`). `ScanResult` (`src/zeppelin/models.py:158`) has fields `tlp_level`, `findings`, `suppressed`, `allow_errors` — no timing data.

## Goals / Non-Goals

**Goals:**

- Measure per-plugin `scan()` wall time plus a single grand-total wall clock, log them, and expose them on `ScanResult.timings` / `ScanResult.total_seconds` — without changing findings, order, or control flow.
- Stop `read_text` from fully loading binaries that are within the size limit before rejecting them.
- Resolve per-finding line numbers from a per-file precomputed offset index (O(log n)/match), byte-identical to the current expression, across all five call sites.

**Non-Goals:**

- Any detection/confidence/TLP/`rule_id` change. These are read-volume and allocation fixes only.
- Cross-plugin parallelism (a separate epic item; this change exists to *measure* so that work can be prioritized).
- New dependencies; changes to the `.zeppelin-cache.json` format.
- A polished CLI timing report. Logs + the `ScanResult.timings`/`total_seconds` fields are the deliverable; rendering it in the CLI (verbose/`--timing`) is left to a follow-up and is explicitly out of scope here.
- An optional per-plugin sub-timing interface (sub-stage breakdowns reported by plugins). Deliberately deferred — see Decision 8.
- Touching `structured_pii._scan_csv`'s separate 8192-byte decoded-text null check — it stays intact.

## Decisions

### 1. Thread timings out via the `_run_plugins` return type

Change `_run_plugins` to return `tuple[list[Finding], dict[str, float]]`. The caller at `scanner.py:92` unpacks `findings, timings = self._run_plugins(...)` and passes `timings=timings` into the `ScanResult(...)` constructor at `scanner.py:118`. The early-return GREEN path (`scanner.py:86`) leaves `timings` at its default empty dict.

- *Why over alternatives:* a mutable out-param dict or stashing on `self` both add hidden state to a method that is otherwise a pure transform. An explicit tuple return keeps the data flow visible and matches how `_apply_allow_list` already returns a tuple (`findings, allow_errors`). One caller, so the blast radius is one unpack site.

### 2. Time only the `plugin.scan()` call, with `time.perf_counter`

Wrap each of the two `plugin.scan()` invocations in a `perf_counter()` pair and record `timings[plugin.name] = elapsed`. Cache lookup/store and config-hash work are **not** included — the requirement is to measure the plugin's own scan cost (the thing the parallelism decision hinges on), not cache plumbing. Emit `logger.info("Plugin %r scan took %.3fs", plugin.name, elapsed)` next to the existing finding-count log on both paths.

- *Exception-safe accumulation:* the plugin loop already wraps each plugin in `try/except Exception` (`scanner.py:270`), which swallows a raising `scan()` and continues to the next plugin. The `perf_counter` start must therefore be taken **before** `scan()` inside that protected region, and the elapsed recorded in a way that a raising `scan()` cannot corrupt the accumulator or abort the loop — start the timer, then record only on success (a crashed plugin simply gets no entry). The accumulator dict is owned by `_run_plugins`, never by the plugin, so one plugin raising cannot lose another's timing.
- *An absent entry is three-way ambiguous — by design.* A plugin missing from `timings` means one of: it was disabled/not loaded; it was fully served from cache so `scan()` was never invoked (missed-files path, `missed_files` empty); **or** its `scan()` raised and was caught. All three are legitimate "no scan time to report" outcomes, not dropped measurements. This is documented here and in the `per-plugin-timing` spec so it is not mistaken for a bug. (Distinguishing the three is a non-goal — see Decision 8.)
- *Why `perf_counter`:* monotonic, highest available resolution, unaffected by wall-clock adjustments — the correct clock for measuring elapsed durations.

### 3. Diagnostic timing fields on `ScanResult` (additive, default-empty)

Add two fields to `ScanResult`:

- `timings: dict[str, float] = field(default_factory=dict)` — per-plugin `scan()` seconds (Decision 2).
- `total_seconds: float = 0.0` — the grand-total wall clock for the whole scan (Decision 7).

Both default such that every existing construction site and test stays valid. They are diagnostic only and are read by nothing in the classification/exit-code path.

### 4. Chunked binary sniff in `read_text`

Keep the `stat()` size guard first (unchanged — oversized files never open a handle). Then open in binary mode, read the leading `_BINARY_SNIFF_BYTES = 512`, null-check that window, and bail with `None` before reading the rest if it is binary; otherwise read the remainder into a `bytearray` seeded with `head` and decode that:

```python
_BINARY_SNIFF_BYTES = 512

with path.open("rb") as fh:
    head = fh.read(_BINARY_SNIFF_BYTES)
    if b"\x00" in head:
        return None
    buf = bytearray(head)
    buf += fh.read()
return buf.decode("utf-8", errors="replace")
```

- *Byte-identical for text:* the null-sniff window is the same first 512 bytes (`head` == old `raw[:512]`), and `buf` ends as the same byte sequence as the old `raw`, decoded with the same `utf-8`/`errors="replace"`. Oversized → `None` via stat guard; `OSError` (stat or open) → `None`. Behavior is unchanged for every input class; only a within-limit binary now stops after 512 bytes.
- *Why `bytearray` and not `head + rest`:* `head + rest` would create a third full-size `bytes` object while both operands are still alive (transient peak ≈ 2× the file). Extending a `bytearray` grows one buffer in place, so the peak for text is no worse than the old single `read_bytes`. Either way the spend only happens for **text** files (binaries bail before it) and is hard-capped by `max_size` (1 MB) — the wasteful case this change targets, large binaries, is fully fixed by the early `head`-only bail.

### 5. Shared `line_index` / `line_number` helper in `fileutil`, resolved by `bisect`

`fileutil` already owns per-file text concerns and every call site imports from it, so it is the natural home (no new module).

```python
def line_index(text: str) -> list[int]:
    offsets: list[int] = []
    start = 0
    while (i := text.find("\n", start)) != -1:
        offsets.append(i)
        start = i + 1
    return offsets

def line_number(newline_offsets: list[int], pos: int) -> int:
    return bisect.bisect_right(newline_offsets, pos - 1) + 1
```

- *Equivalence proof:* `text[:pos].count("\n")` is the number of newline characters at indices `< pos`. `line_index` yields those newline indices in ascending order, so the count equals the number of offsets `<= pos - 1`, which is exactly `bisect_right(offsets, pos - 1)`. Therefore `line_number == text[:pos].count("\n") + 1` for all `pos >= 0`. Edge cases fall out: `pos = 0` → `bisect_right(offsets, -1) = 0` → line 1; empty text → empty offsets → line 1; CRLF is handled because only the `\n` is counted in both the old and new code (the `\r` is an ordinary preceding character).
- *Build the index lazily, on first match — not eagerly.* `line_index` is an O(lines) **Python** loop, whereas the old `text[:pos].count("\n")` was a single C call that only ran when there was a match. The dominant case is a file with **zero findings** in the cheap regex plugins that run on every file; eager hoisting would add a full newline scan that the old code never paid. So each call site keeps a per-file `idx = None` and builds it on first use — `if idx is None: idx = line_index(text)` inside the loop — then reuses it for every subsequent match. A zero-match file builds nothing. Use the `is None` sentinel specifically, **not** `idx = idx or line_index(text)`: a file with no newlines yields `line_index(text) == []`, which is falsy, so the `or` form would rebuild the (empty) index on every match — correct line numbers, but it quietly defeats the optimization on exactly the single-line files (minified JS/JSON) where match density is highest.
- *Per-site offset and shape:* the four `finditer`-style sites build the index lazily inside their existing match loop. Offsets: `infrastructure.py:621` → `m.start()`; `regex_pii.py:491` → `m.start()`; `regex_pii.py:515` → `match.start`; `secrets_regex.py:1182` → `content_start` (`m.start(1)` when group 1 present, else `m.start()`).
- *Presidio is structurally different and needs a signature change.* The per-result line number lives in `_make_finding` (`presidio_pii.py:788`), which is called once **per result** from the chunk loop in `_analyze_text` (`presidio_pii.py:701`). Building the index inside `_make_finding` would run it once per finding — O(file_size) per finding, the exact cost the shared newline-offset helper removes, on the plugin most likely to dominate the clock. Instead, build `idx` once in `_analyze_text` (lazily — only if there are results to process) **before** the result loop and thread it into `_make_finding` as a new parameter (e.g. `newline_offsets`). Two presidio-specific gotchas: **(a)** call `line_number(newline_offsets, start)` using the **resolved** local `start` (`:729` = `global_start if global_start is not None else result.start`), *not* `global_start` — `start` is what the existing `text[:start].count("\n")+1` uses, so it stays byte-identical and avoids feeding `None` to `bisect` on the fallback path; **(b)** `_make_finding` already binds a local named `line_number` (`:788`, used at `:816`), so import the helper under an alias (`from zeppelin.fileutil import line_number as compute_line_number`) or rename the local to avoid shadowing the function after its single call. The other four sites use a local `line_num`, so they are unaffected.
- *Why a list + `bisect` over a dict or `str.count`:* one pass builds the index, `bisect` is O(log n) per lookup with stdlib-only code; a per-offset dict would cost O(file_size) memory up front for no lookup-speed gain on sparse findings.

### 6. Do not bump the five plugins' `version`

The migrated plugins change only *how* a line number is computed; the emitted `line_number` (and every other finding field) is byte-identical. Detection output is unchanged, so the cache-invalidation contract (cache keys on `plugin.version`) is not at risk — even a stale cached finding would be identical to a fresh one. Bumping would needlessly invalidate every user's cache. The test plan asserts byte-identical line numbers on existing fixtures, which is the gate for this decision.

### 7. Grand-total wall clock as a separate `total_seconds` field

Per-plugin `scan()` seconds have no denominator — they cannot answer "is this plugin 9% or 90% of the scan?" — and discovery (`scanner.py:78`), plugin execution (`_run_plugins`, `scanner.py:92`), and the dedup/confidence-adjust/allow-list/classify passes (`scanner.py:106–116`) are otherwise untimed. Capture one `perf_counter()` pair spanning the whole scan body and surface it as `ScanResult.total_seconds`.

- *Span:* start the timer at the top of the scan body, right after `root = root.resolve()` and before the `single_file_mode` branch (`scanner.py:64–71`), and stop it just before the non-GREEN `ScanResult(...)` constructor at `scanner.py:118`. This deliberately includes discovery **and** plugin execution — wrapping only the post-scan passes (the `106–116` range) would exclude all `scan()` time and break the invariant below. Plugin load and cache load fall inside the span too; that is fine — the total is a superset of plugin time by design.
- *Invariant:* `sum(timings.values()) <= total_seconds`. This holds because the plugin loop is **sequential** (`scanner.py:198`), so per-plugin intervals are nested, non-overlapping sub-intervals of the total. The future cross-plugin parallelism epic will have to revisit this invariant (overlapping intervals can make the sum exceed wall time) — out of scope here, but flagged so the assertion in the test isn't mistaken for a permanent law.
- *No-plugins early return:* the `scanner.py:86` early return (`ScanResult(tlp_level=GREEN)`) exits before the timer stop, so `total_seconds` keeps its `0.0` default. Intentional and acceptable — there was no pipeline to time — and symmetric with `timings` being empty there.
- *Separate field, not a reserved key in `timings`:* a magic key (e.g. `timings["__total__"]`) would collide with the "one entry per plugin" contract, force every consumer to special-case it, and risk a real plugin named the same. A dedicated `total_seconds: float` is self-documenting and type-clean.

### 8. Do **not** build an optional per-plugin sub-timing interface in this change

We considered letting complex plugins optionally report sub-stage breakdowns (e.g. Presidio: NER vs. validation vs. chunking) while simple plugins just get the scanner-measured total. We deliberately defer it.

- *Measure first.* The per-plugin timing instrumentation exists to establish the baseline before optimizing. Designing a sub-timing contract before we have a single real number is exactly the speculation that instrumentation is meant to eliminate.
- *Reconciliation needs a real case.* Self-reported sub-timings that don't add up to the scanner's authoritative total are confusing; the reconciliation rule should be designed against a concrete need (Presidio), not guessed.
- *Deferral is free.* `ScanResult.timings`/`total_seconds` are additive and default-empty, so a future optional interface — a separate `timing_detail` field plus a `getattr(plugin, "scan_timings", None)` read after `scan()`, with the scanner's `perf_counter` total staying authoritative — is purely additive. Nothing needs pre-building now.
- *When built, it becomes a documented plugin-authoring step* in CLAUDE.md/AGENTS.md. No tracking is needed beyond recording this choice here and as an Open Question.

## Risks / Trade-offs

- **Return-type change to `_run_plugins` breaks its caller if missed** → only one caller exists (`scanner.py:92`); the unpack is updated in the same change and `ruff`/tests cover it.
- **An absent `timings` entry misread as a lost measurement** → it is three-way ambiguous (disabled / fully-cached / crashed) by design; called out in Decision 2 and the `per-plugin-timing` spec. Distinguishing the cases is a non-goal (Decision 8).
- **A raising `scan()` could corrupt timing accumulation** → the timer starts inside the existing per-plugin `try` and the elapsed is recorded only on success; the accumulator is owned by `_run_plugins`, so one plugin raising cannot lose another's entry (Decision 2).
- **Eager `line_index` would tax zero-finding files** → mitigated by lazy build on first match (Decision 5); a file with no matches scans no newlines, preserving the old cost profile for the common case.
- **Peak memory in `read_text` for text files** → bounded by `max_size` (1 MB) and kept no-worse-than-old by extending a `bytearray` in place rather than `head + rest` concatenation (Decision 4); large binaries — the real waste — bail after 512 bytes.
- **Off-by-one in the `bisect` mapping** → mitigated by the explicit `pos - 1` proof above and a property test asserting equality with `text[:pos].count("\n") + 1` across boundary positions (0, at a newline, EOF, empty, no-trailing-newline, CRLF), plus per-plugin fixture regression.
- **Accidentally collapsing `read_text`'s 512 sniff into `structured_pii`'s 8192 check** → the two stay independent; `read_text` still returns full decoded text for non-binary files, so `_scan_csv`'s secondary check runs exactly as before. Guarded by leaving `structured_pii` untouched and by its existing tests.

## Migration Plan

No data migration, no config or cache-format change, no API removal. `ScanResult.timings` and `total_seconds` are purely additive with defaults, so older callers and serialized expectations are unaffected. Rollback is a straight revert of the change — nothing persists state. Land the timing instrumentation and the two fixes together as specified; the cache format is untouched so no cache reset is required on deploy.

## Open Questions

- None blocking. Follow-ups (out of scope for this change):
  - Whether/how the CLI surfaces `timings`/`total_seconds` (e.g. a `--timing` summary line) — to be decided once timing data from real scans shows where the wall clock actually goes.
  - Whether to add an optional per-plugin sub-timing interface (Decision 8) — revisit only if the per-plugin totals point at a single plugin (likely Presidio) whose internal breakdown would actually guide optimization.
