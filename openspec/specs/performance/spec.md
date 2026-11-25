# performance Specification

## Purpose
Non-functional performance guarantees of the scan pipeline: per-plugin and total wall-clock timing are measured and surfaced (logs + diagnostic `ScanResult` fields) without altering findings; binary files within the size limit are rejected without being fully read into memory; and per-finding line numbers are resolved from a precomputed offset index (O(log n) lookup, one allocation per file) rather than an O(file_size) prefix copy per match.

## Requirements

### Requirement: per-plugin-timing

The scanner SHALL measure the wall-clock duration of each plugin's `scan()` invocation using a monotonic clock (`time.perf_counter`) and surface those durations without altering scan behavior.

Timing is measured at the orchestration boundary — the scanner wraps the `scan()` call it already makes — and requires **no plugin participation**: a plugin does not implement, declare, or opt into anything to be timed.

For every plugin whose `scan()` method is invoked and completes during a scan, the scanner SHALL:

- record the elapsed seconds for that invocation,
- emit the elapsed time at `INFO` log level alongside the existing per-plugin finding-count log, and
- accumulate the value into a `name -> seconds` mapping that is attached to the produced `ScanResult` (see the `shared-data-models` `scan-result-timings` requirement).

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

The total SHALL be surfaced as a dedicated `total_seconds: float` field on `ScanResult` (see the `shared-data-models` `scan-result-timings` requirement) — a separate field rather than a reserved magic key inside the per-plugin `timings` map. Like per-plugin timing, it is diagnostic only and MUST NOT influence classification or exit code.

#### Scenario: total elapsed recorded for a scan

- **WHEN** a scan completes
- **THEN** `ScanResult.total_seconds` is a non-negative float and is greater than or equal to the sum of the per-plugin `timings` values (the total also covers discovery, dedup, adjustment, allow-list, and classification)

### Requirement: bounded-binary-read

`read_text` SHALL reject a binary file without reading it fully into memory. The text-or-binary decision (`binary-detection` in `shared-fileutil`) uses the sniff window, the leading 8192 bytes: for a binary file `read_text` SHALL return `None` after reading at most that window, and MUST NOT read the remainder of the file.

This requirement constrains read volume only:

- a file exceeding the size limit returns `None` via the `stat()` size guard, without being opened for reading;
- an unreadable file (raising `OSError`) returns `None`;
- a text file is read once, in full, and decoded as `utf8-text-reading` in `shared-fileutil` says.

#### Scenario: large binary rejected without full read

- **WHEN** `read_text` is called on a binary file within the size limit whose total size far exceeds the sniff window
- **THEN** it returns `None` and reads at most the leading sniff window — it does not read the entire file into memory

#### Scenario: text file decoded byte-identically

- **WHEN** `read_text` is called on a UTF-8 file within the size limit that holds no NUL byte and no byte order mark
- **THEN** it returns the UTF-8 decoding of the whole file, with invalid bytes replaced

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

### Requirement: pruned-file-discovery

File discovery SHALL prune wholly-excluded directory subtrees **during** the walk — never descending into them, with the one exception below — while producing a discovered file set and ordering that are byte-identical to a full-walk-then-filter implementation for the same tree and configuration.

`Scanner._discover_files` SHALL walk the repository top-down and, at each directory, remove from further descent every immediate subdirectory that is **provably wholly excluded**, so that no object beneath such a subdirectory is enumerated or stat-ed. Files SHALL continue to be filtered individually against the combined exclude patterns (`exclude_paths` plus `DEFAULT_EXCLUDES` when `use_default_excludes` is set) using the existing matching logic, with unchanged pattern semantics.

**Exception: subtrees excluded only by the repository's own patterns.** A subdirectory that is wholly excluded by an own exclude pattern of the repository and by no other pattern in effect SHALL be walked, so that the regular files beneath it can be counted (`scan-result-narrowing` in `shared-data-models`). Those files are enumerated, never returned, and not opened, except a file named `.zeppelin-allow` or `.zeppelin-cache.json`, which is read to tell whether it is the Zeppelin file its name says. Inside such a subtree a directory that another pattern wholly excludes is still pruned. A configuration without own patterns of the repository — no repository `exclude_paths`, or patterns given only by the org layer, `--exclude` or code — walks exactly as before.

A directory is **provably wholly excluded** — and therefore prunable — only when its own relative POSIX path matches an exclude pattern whose final segment is `**` (a subtree-terminated pattern such as `.git/**` or `**/node_modules/**`). Matching such a pattern guarantees every descendant of that directory also matches it, so pruning cannot drop a file the per-file filter would have kept. A directory MUST NOT be pruned merely because its own path matches a pattern that is not subtree-terminated — specifically:

- a segment-only pattern (e.g. `build/*`), which excludes a directory's direct files but not its nested subtrees;
- a middle-`**` pattern with a concrete suffix (e.g. `a/**/c`), which matches `a/c` but not `a/c/d`;
- a literal file pattern (e.g. `.zeppelin-cache.json`), which matches a same-named path but not paths beneath it.

This optimization MUST NOT change which files plugins ultimately see (`ScanContext.files`), the exclude-pattern semantics, `DEFAULT_EXCLUDES`, `use_default_excludes`, or the deterministic sorted output order. The walk SHALL NOT follow directory symlinks. Discovery SHALL include **regular files only**, determined without following symlinks (`lstat`, `S_ISREG`): non-regular entries (symlinks of any kind, FIFOs, sockets, device files) MUST be excluded. This is a safety requirement: a FIFO admitted into the file set would later block the scan indefinitely when a plugin opens it for reading, and a symlink can lead out of the tree or into an excluded file (see `symlinks-not-followed` in `pipeline-scanning`). A symlink that resolves to a regular file is NOT kept; this reverses the earlier rule that kept it. Single-file scan mode does not invoke discovery and is unaffected.

#### Scenario: excluded subtree is never descended

- **WHEN** discovery runs on a tree containing `.git/`, `node_modules/` (with a deeply nested package path), and `src/__pycache__/`
- **THEN** none of those directories are descended — no object beneath them is enumerated or stat-ed — and none of their contents appear in the discovered file set

#### Scenario: discovered file set is byte-identical to full-walk-then-filter

- **WHEN** discovery runs on a given tree and configuration
- **THEN** the returned list of relative paths equals — same elements in the same order — the result of walking every path and filtering each with the exclude patterns afterward

#### Scenario: custom and default excludes both prune at directory level

- **WHEN** a custom `exclude_paths` subtree pattern (e.g. `vendor/**`) that is not an own pattern of the repository is configured alongside the defaults
- **THEN** both the custom and the default subtree directories are pruned during the walk and absent from the result

#### Scenario: subtree excluded by the repository's own pattern is counted, not read

- **WHEN** the repository's own `exclude_paths` holds `vendor/**` and the tree contains `vendor/a.py`, `vendor/node_modules/x.js` and `.git/config`
- **THEN** `vendor` is walked and `vendor/a.py` is counted as excluded, without being opened and without appearing in the discovered file set
- **AND** `vendor/node_modules` and `.git` are not descended

#### Scenario: segment-only pattern does not over-prune nested subtrees

- **WHEN** a `build/*` exclude is configured and the tree contains both `build/a.txt` and `build/sub/a.txt`
- **THEN** `build/a.txt` is excluded but `build/sub/a.txt` is retained — the `build/` directory is not pruned, because the pattern is not subtree-terminated

#### Scenario: middle-glob pattern does not over-prune

- **WHEN** an `a/**/c` exclude is configured and the tree contains both `a/c` (a file) and `a/c/d` (a file beneath a directory named `c`)
- **THEN** `a/c` is excluded but `a/c/d` is retained — the directory `a/c` is not pruned

#### Scenario: directory named like a literal file exclude is not over-pruned

- **WHEN** the tree contains a directory whose name equals a literal file exclude pattern (e.g. a directory named `.zeppelin-allow`) containing a file
- **THEN** the directory is not pruned and any non-excluded file beneath it is retained, identical to the per-file filter result

#### Scenario: non-regular files are excluded

- **WHEN** the tree contains a regular file, a symlink to a regular file, a dangling symlink, and a FIFO
- **THEN** only the regular file is retained; the symlink to a regular file, the dangling symlink and the FIFO are excluded, avoiding a read through the link and a later read that would block on the FIFO

#### Scenario: output order is deterministic and stable

- **WHEN** discovery runs repeatedly on the same tree and configuration
- **THEN** the returned list is sorted and identical across runs

#### Scenario: empty and fully-excluded trees

- **WHEN** discovery runs on an empty repository, or on a repository whose root contains only excluded subtrees
- **THEN** it returns an empty list without error

### Requirement: phase-timing

The scanner SHALL measure the wall-clock duration of each non-plugin pipeline phase using a monotonic clock (`time.perf_counter`) and accumulate the values into a `name -> seconds` mapping attached to the produced `ScanResult` as `phase_timings` (see the `shared-data-models` `scan-result-timings` requirement).

The measured phases mirror the pipeline's existing progress taxonomy: `discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, and `classification`. The `plugins` phase spans the whole plugin-execution step, so the per-plugin `timings` are nested within it. Plugin loading and cache I/O are intentionally not measured as phases; they remain part of the residual between `total_seconds` and the sum of `phase_timings`.

Phase timing is measurement only: it MUST NOT change pipeline control flow, which files are scanned, or the findings produced (count, content, or order). Each recorded value SHALL be a non-negative float, and the sum of `phase_timings` SHALL NOT exceed `total_seconds` — the phases are a breakdown of, not a partition of, the total. Measurement MUST be structured (e.g. via a `finally`) so that a phase which raises still records its elapsed time without corrupting the other phases' accumulation.

In single-file scan mode, file discovery does not run, so `phase_timings` SHALL contain no `discovery` entry — consistent with the convention that an absent timing entry is meaningful rather than zero.

#### Scenario: phase durations recorded for a multi-file scan

- **WHEN** a multi-file scan completes
- **THEN** `ScanResult.phase_timings` contains an entry for each executed phase keyed by phase name, each a non-negative float of elapsed seconds, and their sum is less than or equal to `total_seconds`

#### Scenario: per-plugin timings nest within the plugins phase

- **WHEN** a scan executes one or more plugins
- **THEN** the `plugins` entry in `phase_timings` is greater than or equal to the sum of the per-plugin `timings` values

#### Scenario: single-file mode omits the discovery phase

- **WHEN** a single file is scanned (discovery does not run)
- **THEN** `phase_timings` contains no `discovery` key, while the other executed phases are still recorded

#### Scenario: phase timing does not alter findings or their order

- **WHEN** the same repository is scanned with phase-timing instrumentation active
- **THEN** the findings — their count, content, and order — are identical to a scan performed without measuring phase time
