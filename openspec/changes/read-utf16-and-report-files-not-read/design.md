# Design

## Context

See `proposal.md` for the problem. What shapes the approach:

- `fileutil.read_text` is the one reader of the six built-in content plugins (`secrets_regex`, `regex_pii`, `infrastructure`, `structured_pii`, `presidio_pii`, `credential_files`). It returns `None` for a file over `max_size`, for a file with a NUL among its first 512 bytes, and for a file it cannot open; the caller cannot tell which. It decodes as UTF-8 with replacement.
- Each plugin reads the files itself, with its own `max_file_size` (16 MB for five plugins, 1 MB for `credential_files`, which only asks for files with credential names). `structured_pii` asks only for CSV, JSON and YAML files.
- Plugin results are cached per (file, plugin). On a cache hit the plugin is not called, so nothing is read.
- Two more components re-read a file by a finding's line number and decode the raw bytes as UTF-8 themselves: the inline-allow comment check (`allowlist._check_inline_comment`) and the TUI source view (`tui/dialogs._read_source_context`). CSV column assignment and context adjustment use `read_text` with its 1 MB default.
- gitleaks reads files itself. Measured with gitleaks 8.30.0 on the files of the proposal: it reports its secrets in the file with a leading NUL and nothing in any UTF-16 or UTF-32 file.
- The maintainer's decision in the issue fixes the order of the rules (byte order mark, UTF-16 shape, a few stray NULs, binary), the visible trace (count in the summary and the JSON outputs, list with `--verbose`, information and not a warning), and that the fix is on by default.

## Goals / Non-Goals

**Goals:**

- Text that holds NUL bytes by nature (UTF-16, UTF-32) or by accident is read by the built-in plugins.
- No file that is read today stops being read.
- No real binary format becomes text: scanning megabytes of noise costs time and produces nothing.
- A file that a plugin did not read is visible in every output, with the same numbers from a warm cache.

**Non-Goals:**

- Changing a size limit, or the 1 MB limit of the two pipeline steps (CSV column assignment, context adjustment). A file between 1 MB and 16 MB is read by the plugins and its findings are reported; only those two adjustments do not apply to it. That is not "not read" and stays out of the report.
- Reading the text inside real binaries.
- Making gitleaks read UTF-16. A secret that only a gitleaks rule knows is still missed in a UTF-16 file; the built-in `secrets_regex` rules now apply there. Feeding gitleaks transcoded content would mean re-implementing its file walk.
- Recognising every encoding. Legacy 8-bit encodings are read as UTF-8 with replacement characters, as before.

## Decisions

### 1. The text-or-binary rule and its numbers

Implemented as one function in `fileutil` that takes the head of the file and returns the codec name, or `None` for binary. The rules, in order:

1. Starts with a UTF-32 or UTF-16 byte order mark → `utf-32` / `utf-16` (Python's codecs read the mark and take the byte order from it). UTF-32 is tested first because the UTF-32 LE mark `FF FE 00 00` starts with the UTF-16 LE mark; `json.detect_encoding` in the standard library uses the same order.
2. No NUL among the first 512 bytes → UTF-8.
3. The first 8192 bytes have the UTF-16 shape → `utf-16-le` / `utf-16-be`.
4. At most 8 NUL bytes in the first 8192 bytes → UTF-8.
5. Binary.

A UTF-8 byte order mark selects `utf-8-sig` instead of `utf-8` in rules 2 and 4, which leaves the mark out of the text; it does not make a file text on its own, because the mark says nothing about NUL bytes in a byte-oriented encoding. Today the mark stays in the text as U+FEFF, in front of the first key of a `.env` file or the first CSV header.

After decoding (always with `errors="replace"`), U+0000 is removed from the text.

**Why rule 2 stays (512 bytes).** It is today's rule, kept as the first gate so that the set of files that are read can only grow. The alternative, one window of 8192 bytes for everything, would turn files that are text today into binary: most PDF files have no NUL in their first 512 bytes and several within 8 KB, and today their uncompressed parts (metadata with names and e-mail addresses) are scanned. Whether a PDF should be read as text belongs to the binary-content issue; this change must not drop findings.

**Why 8192 bytes for rules 3 and 4.** 512 bytes cannot tell a compressed stream from text with a stray NUL: random bytes hold a NUL once in 256, so 512 bytes of gzip, bzip2 or zstd data hold about 2 NULs, 8192 bytes about 32 (measured: gzip 32, xz 36, bzip2 121, PNG 91). git uses the first 8000 bytes for the same test. Reading 8 KB instead of 512 bytes of a binary file is the whole extra cost.

**Why 8 for "a few".** One NUL per KB of the window. With 32 expected NULs in a compressed stream, the chance of 8 or fewer is below one in a million. Measured on about 8,350 files of this machine that are binary today (`/usr`, `/opt`, `/etc`, the Python environment, the private corpus): 77 become text under rule 4, all smaller than 1.7 KB (tiny gzip files, loose git objects, two 258-byte `.npy` files), together 43 KB. Reading those costs nothing and they hold no text to match; a lower limit (1 or 2) only moves that number to 26 or 43 while refusing text with a handful of NUL-terminated strings. A ratio instead of a count was considered and dropped: the issue's own example is a 143-byte file with one NUL (0.7%), more NUL-dense than a compressed stream (0.4%).

**The UTF-16 shape.** "A NUL in every second byte" holds exactly only for ASCII text. The rule tolerates other scripts by asking for evidence instead of purity. Let `high` be the number of 16-bit units with a NUL high byte in the byte order where that number is larger, `low` the number with a NUL low byte, `units` the number of units in the window:

- `high > 8`: otherwise the NULs are "a few" and rule 4 decides. For a short Latin text both rules give the same text, since dropping the NULs of ASCII UTF-16 leaves the ASCII.
- `high * 10 >= units`: at least one character in ten is below U+0100. Measured on sample prose: Russian 24%, Greek 23%, Arabic 26%, Hindi 25%, Korean 36%, Thai 12%; Chinese and Japanese 4%. Structured files (CSV, SQL, `.reg`, JSON) are far above the threshold in any script, because their delimiters, digits and keywords are ASCII.
- `low * 3 <= high`: NULs sit on one side. Text has a few characters with a NUL low byte (U+2500 in directory listings, U+3000, U+4E00); NUL-separated ASCII strings have as many on either side and fail here.
- The window decodes strictly as UTF-16 in that byte order (incremental decoder, so a surrogate pair cut by the window end is not an error), and the decoded text has no control character other than tab, LF, FF, CR. This is what rejects 16-bit binary data: compiled terminfo files (arrays of 16-bit numbers) passed a NUL-count-only rule in the measurement (206 files) and none pass with this check.

Chinese or Japanese prose without a byte order mark fails the one-in-ten test and becomes binary. That is deliberate: in such text the NUL low bytes of U+3000 and U+4E00 outnumber the NUL high bytes of the line ends, so a count cannot even tell the byte order (measured: the rule without the threshold picked the wrong order and decoded noise). Binary is the honest outcome, because the file is then listed as not read. With a byte order mark the same text is read.

**UTF-32 without a byte order mark** is not recognised and is binary (three NULs in four bytes). No common tool writes it; it is listed as not read.

**A byte order mark in front of binary data** is decoded as text. Nothing was found that starts with `FF FE` or `FE FF` and is not UTF-16; the cost would be one file of decoded noise.

Alternatives not chosen: libmagic (ruled out in the issue); a share of non-text bytes instead of NULs (the issue chose the NUL test); charset-normalizer or chardet (a dependency for a guess that the mark and the shape answer exactly).

### 2. Positions in a decoded file

Plugins compute line numbers and matches on the returned `str`, so they already refer to the decoded text: a line is a text line and `len(match)` counts characters. Nothing changes in the plugins. A UTF-16 file with CR LF line ends gives the line numbers an editor shows.

To keep later re-reads on the same line, `fileutil` gets `decode(data: bytes) -> str`, which applies the same rule to the whole content and falls back to UTF-8 where the rule says binary (a gitleaks finding can sit in a binary file). The inline-allow check and the TUI source view call it instead of decoding as UTF-8 themselves. CSV column assignment and context adjustment already go through `read_text`.

gitleaks counts lines in raw bytes. For UTF-16 it reports nothing, so no line number of its own can disagree.

### 3. Recording the files that were not read

**Definition.** A file is "not read" when at least one plugin that ran called `read_text` for it and got `None`. One reason per file; when plugins differ, the first of `binary`, `too_large`, `unreadable` (binary is a property of the content, so it holds for every plugin that gets as far as looking). The record also holds the plugin names.

Why "at least one plugin" and not "no plugin could read it": a repository that sets `max_file_size = 1` for three plugins loses those plugins' findings while the others still read the file. Counting only files nobody read would report nothing there. The plugin names in the JSON list say how much of the scan missed the file.

`unreadable` is a third reason next to the two the issue names. A file the scanning user may not read is skipped today exactly as silently, and "make every remaining skip visible" covers it.

**Where it is recorded.** At the reader, not in each plugin: `fileutil.record_unread()` is a context manager that sets a `ContextVar` to a dict; while it is set, `read_text` notes `path -> reason` whenever it returns `None`. `Scanner._run_plugins` wraps each `plugin.scan()` in it and maps the noted paths back to the files of the scan. No plugin changes, a plugin cannot forget to report, and a third-party plugin that uses `read_text` is covered. Outside a scan the variable is unset and `read_text` does what it did. A `ContextVar` rather than a module global because the TUI runs scans in a worker thread.

Alternative not chosen: `ScanContext.read_text()` that plugins must call. It is explicit, but it changes every plugin and silently misses a plugin that keeps calling `fileutil.read_text`.

Alternative not chosen: the scanner classifying every file itself, independent of the plugins. It cannot know which plugin asks for which file (`credential_files` and its 1 MB limit would mark every large file) and it reads every file head a second time.

**Cache.** A cache hit skips the plugin, so the reason has to be in the entry: `CacheEntry.not_read` (`None`, `"binary"`, `"too_large"`), stored and validated like the other fields. It is as valid as the cached findings: the same file hash means the same content and size, the same config hash the same `max_file_size`, the same plugin version the same rule. `unreadable` is never stored (the scanner skips the store), because it is a state of the moment; in practice an unreadable file has no hash and is never cached at all.

`_ENTRY_KEYS` is an exact set, so the new key needs a new file format version: 2 → 3. A version 2 file is discarded whole on load, which is the existing mechanism. This also guarantees that no result from before this change is replayed. The plugin versions are bumped as well (decision 6): the project rule ties a plugin's version to its results, and `result-json` publishes `plugin_versions`.

A forged cache entry can hide the note, as it can hide findings; `untrusted-cache` already says so.

**Modes.** The list covers the files of the scan at hand in every mode. `--changed-since` runs with the cache off and lists only changed files; a multi-path or single-file scan lists only the named set. `zeppelin scan logo.png` reports GREEN and "1 file not read: 1 binary".

**A plugin that raised** contributes no findings and no notes; both are dropped together.

### 4. Data model

```python
@dataclass(frozen=True, slots=True)
class FileNotRead:
    path: str                 # relative path, operating-system spelling
    reason: str               # "binary" | "too_large" | "unreadable"
    plugins: tuple[str, ...]  # plugins that did not read it, in execution order
```

`ScanResult.files_not_read: list[FileNotRead]`, default empty, ordered by path. The reason codes are constants in `fileutil`; `models` holds the labels and `format_files_not_read()`, next to `format_skipped_plugins()`, so the CLI and the TUI print the same sentence.

### 5. Output

**Terminal.** One line directly above the TLP line: `3 files not read: 2 binary, 1 over the size limit (--verbose lists them)`. Above, not below, so the TLP line stays the last line (`summary-output` says the summary is at the end, and a `--verbose` list of a few hundred images must not push the verdict off the screen). A line of its own, not a part of the TLP line: almost every repository has an image, so the TLP line would change for almost every user and for anything that matches it.

With `--verbose` the list follows the line, `  <reason>: <path>`. `--verbose` already changes the report (the plugin column), so the list goes to stdout with the report, not to the log. Plain output prints each line with `_print_line`; rich output uses `Text(terminal_safe(...))`.

Nothing goes to stderr and nothing is printed for the machine formats: they carry the data.

**Machine outputs.** One object, `scan_coverage`, with one member, `files_not_read`:

```json
"scan_coverage": {
  "files_not_read": {
    "total": 3,
    "by_reason": {"binary": 2, "too_large": 1, "unreadable": 0},
    "files": [{"path": "assets/logo.png", "reason": "binary", "plugins": ["secrets_regex", "regex_pii"]}]
  }
}
```

- `--format json`: as above; `path` uses the spelling of a finding's `file_path` (`escape_undecodable`).
- `result-json` and `--summary-json-out`: `total` and `by_reason` only. The payload promises to hold no file path. Always present; `schema_version` stays 1, as for `plugins_skipped`.
- SARIF: `runs[0].properties.scanCoverage.filesNotRead` with `total`, `byReason`, `files` (`uri`, `reason`, `plugins`), next to `tlpLevel` and in its camelCase. SARIF's own `toolExecutionNotifications` was considered; it needs an `invocations` object with `executionSuccessful`, which nothing else in the output has.

Why a parent object: the report on what narrowed a scan (excluded paths, switched-off plugins and detectors, lowered limits) is planned as the next change and is about the same question, what the scan covered. It can add members next to `files_not_read` without a rename.

**TUI.** A `Static` line under the status bar of the results screen, next to the two warning lines but without warning style, with the sentence of `format_files_not_read()`.

### 6. Plugin versions

Patch bumps for the six plugins that read through `read_text`: `secrets_regex` 0.1.10, `regex_pii` 0.2.1, `infrastructure` 0.2.4, `structured_pii` 0.2.2, `presidio_pii` 0.3.3, `credential_files` 0.1.3. No rule and no confidence changes; the plugins see more files, and text without a byte order mark and without NUL characters. `gitleaks` is not bumped: nothing about it changes.

`structured_pii._scan_csv` has its own check for a NUL in the first 8192 characters of the text. The text no longer holds NUL characters, so the check is dead and is removed.

### 7. Tests and corpus

- `tests/test_fileutil.py`: the rule, with real encodings and real binary formats built in the test (PNG via `zlib`, ZIP via `zipfile`, SQLite via `sqlite3`, `.pyc` via `py_compile`, gzip, the running Python executable as ELF or Mach-O), the boundaries (8 and 9 NULs, positions 511 and 512, the window end), every script named in the spec, a 16 MB binary read with a counting file object to prove the bound.
- Scanner, cache, CLI, result-json, SARIF and TUI tests for the record and its outputs, including a warm cache and a version 2 cache written by hand.
- The existing "binary file" tests of five plugins use three bytes `00 01 02` in front of text, which is now text: they get a real binary, and each plugin gets a test that reads the three-byte case and a UTF-16 file.
- The in-repo corpus `tests/corpus/synthetic-sensitive-data` gets one small UTF-16 file (a Windows-style export with synthetic values), so the corpus regression test pins the end-to-end result; the expectation is regenerated and committed on its own.

## Risks / Trade-offs

- [More findings for existing users in UTF-16 files] → That is the fix; called out in the pull request for the release notes.
- [Every cache is rebuilt once] → One slower scan per repository; `auto` mode writes the new file.
- [A UTF-16 file without a mark in Chinese or Japanese prose is binary] → Listed as not read. A threshold low enough to accept it cannot tell its byte order.
- [NUL-separated text (`/proc/*/environ` dumps, `find -print0` output) with more than 8 NULs is binary] → Listed as not read; reading it belongs to the binary-content issue.
- [Fixed-length even-sized records ending in NUL can pass the UTF-16 shape and decode to noise] → Not seen in the measurement; cost is one file scanned without result.
- [The line appears in almost every scan, because almost every repository has an image] → Decided in the issue: one informational line.
- [Tools that parse the terminal output] → The TLP line is unchanged and stays last; one line is added above it.
- [A plugin that does not read through `read_text`] → Its skips are not recorded. All six built-in content plugins do; the architecture document tells plugin authors to.

## Migration Plan

None for users. The first scan after the upgrade rebuilds the cache.
