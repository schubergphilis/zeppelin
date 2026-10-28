## ADDED Requirements

### Requirement: per-plugin-timing

The scanner SHALL measure the wall-clock duration of each plugin's `scan()` invocation using a monotonic clock (`time.perf_counter`) and surface those durations without altering scan behavior.

Timing is measured at the orchestration boundary — the scanner wraps the `scan()` call it already makes — and requires **no plugin participation**: a plugin does not implement, declare, or opt into anything to be timed.

For every plugin whose `scan()` method is invoked and completes during a scan, the scanner SHALL:

- record the elapsed seconds for that invocation,
- emit the elapsed time at `INFO` log level alongside the existing per-plugin finding-count log, and
- accumulate the value into a `name -> seconds` mapping that is attached to the produced `ScanResult` (see the `shared/data-models` `scan-result-timings` requirement).

Timing instrumentation is measurement only: it MUST NOT change plugin execution order, control flow, which files are scanned, or the findings produced (count, content, or order). The mapping SHALL contain one entry per plugin that actually executed `scan()`, keyed by the plugin's `name`.

The **absence** of an entry for a plugin is therefore not an error and is intentionally three-way ambiguous — it means the plugin was disabled/not loaded, was fully served from cache (so `scan()` was never invoked), **or** its `scan()` raised and was caught by the scanner's per-plugin error handling. Timing measurement MUST be structured so that a raising `scan()` does not corrupt or abort accumulation of the other plugins' timings.

#### Scenario: elapsed time recorded for each executed plugin

- **WHEN** a scan runs with two plugins enabled and both plugins' `scan()` methods are invoked
- **THEN** the resulting `ScanResult.timings` contains exactly one entry per executed plugin, keyed by plugin name, each a non-negative float of elapsed seconds

#### Scenario: elapsed time emitted to logs

- **WHEN** a plugin's `scan()` completes during a scan
- **THEN** the scanner emits an `INFO`-level log line reporting that plugin's name and its elapsed wall-clock time

#### Scenario: timing does not alter findings or their order

- **WHEN** the same repository is scanned with timing instrumentation active
- **THEN** the findings — their count, content, and order — are identical to a scan performed without measuring time, and plugin execution order is unchanged

#### Scenario: a raising plugin does not break accumulation

- **WHEN** one plugin's `scan()` raises an exception that the scanner catches, and another plugin scans successfully
- **THEN** the successful plugin still has its timing recorded, and the scan completes — the raising plugin simply has no `timings` entry

### Requirement: total-scan-timing

The scanner SHALL measure a single grand-total wall-clock duration for the scan using `time.perf_counter`, so that per-plugin timings are interpretable as a fraction of the whole. The total SHALL span the pipeline work — file discovery, plugin execution, deduplication, confidence adjustment, allow-list application, and classification — not merely the sum of `scan()` calls, since several of those passes are otherwise untimed.

The total SHALL be surfaced as a dedicated `total_seconds: float` field on `ScanResult` (see the `shared/data-models` `scan-result-timings` requirement) — a separate field rather than a reserved magic key inside the per-plugin `timings` map. Like per-plugin timing, it is diagnostic only and MUST NOT influence classification or exit code.

#### Scenario: total elapsed recorded for a scan

- **WHEN** a scan completes
- **THEN** `ScanResult.total_seconds` is a non-negative float and is greater than or equal to the sum of the per-plugin `timings` values (the total also covers discovery, dedup, adjustment, allow-list, and classification)

### Requirement: bounded-binary-read

`read_text` SHALL reject a binary file without reading it fully into memory. When the first binary-sniff window (the leading 512 bytes) contains a null byte, `read_text` SHALL return `None` after reading at most that window, and MUST NOT read the remainder of the file.

This requirement constrains read volume only. The observable result of `read_text` for every input MUST remain identical to the prior implementation:

- a text file (no null byte in the first 512 bytes) is decoded with `utf-8` and `errors="replace"`, returning byte-identical text;
- a file exceeding the size limit returns `None` via the `stat()` size guard, without being opened for reading;
- an unreadable file (raising `OSError`) returns `None`;
- the 512-byte null-sniff threshold and its boundary behavior are unchanged.

#### Scenario: large binary rejected without full read

- **WHEN** `read_text` is called on a file within the size limit whose first 512 bytes contain a null byte and whose total size far exceeds 512 bytes
- **THEN** it returns `None` and reads at most the leading sniff window — it does not read the entire file into memory

#### Scenario: text file decoded byte-identically

- **WHEN** `read_text` is called on a non-binary UTF-8 file within the size limit
- **THEN** it returns the same decoded string the prior whole-file-read implementation produced

#### Scenario: oversized file rejected by size guard

- **WHEN** `read_text` is called on a file whose size exceeds the maximum
- **THEN** it returns `None` without opening the file for reading

#### Scenario: unreadable file returns None

- **WHEN** `read_text` is called on a path that raises `OSError` on stat or open
- **THEN** it returns `None`

### Requirement: line-offset-index

`fileutil` SHALL provide a reusable newline-offset helper so that per-finding line-number resolution costs one allocation per file and an O(log n) lookup per finding, rather than an O(file_size) prefix copy per finding.

The helper consists of two functions:

- `line_index(text)` returns the offsets of the newlines in `text`, computed once per file;
- `line_number(offsets, pos)` returns the 1-based line number of offset `pos`.

For every input `text` and every offset `pos`, `line_number(line_index(text), pos)` MUST equal `text[:pos].count("\n") + 1`. All plugin call sites that previously computed a line number by slicing the file prefix and counting newlines SHALL use this helper, computing the index once before their per-match loop, and SHALL emit byte-identical line numbers.

#### Scenario: helper matches prefix-count across positions

- **WHEN** `line_number(line_index(text), pos)` is evaluated for a range of positions across a multi-line `text`, including `pos` at 0, at a newline, at end-of-file, in an empty string, in text with no trailing newline, and in CRLF-terminated content
- **THEN** each result equals `text[:pos].count("\n") + 1`

#### Scenario: index computed once per file

- **WHEN** a plugin resolves line numbers for multiple matches within a single file
- **THEN** it computes the newline index once for that file and reuses it for every match, rather than re-scanning the file prefix per match

#### Scenario: migrated call sites emit unchanged line numbers

- **WHEN** a migrated plugin scans its existing test fixtures using the shared helper
- **THEN** the line numbers reported for every finding are identical to those reported before the migration
