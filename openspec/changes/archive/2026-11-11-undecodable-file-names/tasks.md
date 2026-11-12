## 1. Reproduce

- [x] 1.1 (quality) Reproduce the crash through the real CLI on a temporary repository holding a keystore named with the bytes `schl\xfcssel.jks`: `zeppelin scan` and `zeppelin baseline` exit through the crash handler with `UnicodeEncodeError ... surrogates not allowed` in `Finding.id`. Keep the crash report written under a scratch `XDG_DATA_HOME`.
- [x] 1.2 (quality) Reproduce the gitleaks false negative with the real binary: with only gitleaks enabled, a GitHub token in `conf\xe9.env` gives GREEN while the same token in a validly named file is reported; confirm the report spells the name `conf\ufffd.env`.
- [x] 1.3 (quality) Reproduce the crash for a lone `\ud83d` escape inside a JSON and a YAML value with `structured_pii`.

## 2. Representation (`shared-data-models`)

- [x] 2.1 (engine) Add `escape_undecodable` and `printable_path` to `zeppelin.pathutil`; return valid (and, in constant time, ASCII) text unchanged. Verify with unit tests for surrogate escapes, other lone surrogates, an overlong name, NFC/NFD names, a literal backslash and a literal U+FFFD.
- [x] 2.2 (engine) Hash `Finding.id` with `surrogatepass`; add `Finding.display_path`; redact the printable spelling of the match. Verify golden ids computed with the previous implementation are unchanged, and that an undecodable name and its printable spelling get different ids.

## 3. Pipeline (`pipeline-scanning`, `pipeline-cache`, `pipeline-allow-list`, `crash-handler`)

- [x] 3.1 (engine) Match `exclude_paths` against the raw path and, only when it differs, the printable one. Verify an exclude pattern copied from a report excludes the file.
- [x] 3.2 (engine) Write the cache with each surrogate as the JSON escape `\udcNN`. Verify a save/load round trip of an undecodable key, strict UTF-8 decoding of the file, and that an ordinary cache file is byte-identical.
- [x] 3.3 (engine) Compare allow entries' `path` and `match` with the printable spelling, computed once per finding during resolution. Verify file, directory and match entries for an undecodable name; time a 10,000-entry allow file against the previous code.
- [x] 3.4 (engine) Write crash reports with `backslashreplace`. Verify with an exception message holding a surrogate escape.

## 4. Outputs and TUI

- [x] 4.1 (engine) Use `display_path` / `printable_path` in terminal, non-interactive, JSON and SARIF output, `baseline` output and entries, `clean` output, warnings and error messages (`cli.py`, `scanner.py`, `gitutil.py`).
- [x] 4.2 (engine) Install the printable spelling as the encoding error handler of stdout and stderr in the CLI entry point.
- [x] 4.3 (engine) Use the printable spelling in TUI labels, scope options, written allow entries and scope filtering; add the `[ambiguous-file]` tag to terminal and TUI output.

## 5. gitleaks (`plugins-gitleaks`)

- [x] 5.1 (plugins) Map report names containing U+FFFD back to the in-scope files with that report spelling through a per-scan resolver with an in-scope spelling index and cached directory listings; bump the plugin version to 0.2.2.
- [x] 5.2 (plugins) Confirm candidates on raw bytes (mmap), first on the reported line, then anywhere; otherwise report the item against every in-scope candidate, flagged `ambiguous-file-name` with in-scope candidates only. Skip the check only for a file that is the only one under the root with its reported name.
- [x] 5.3 (plugins) Never open a candidate that is not a regular file in a way that can block (stat, `O_NONBLOCK`, fstat).
- [x] 5.4 (plugins) Address the code-review findings on false-negative and false-positive risk: a first version let an out-of-scope twin absorb (drop) an item it held, which lost real in-scope findings in each review round. The trust level of ambiguous copies (a confidence decision for the pii-expert and the maintainer) is left as an open question in `design.md`.
- [x] 5.5 (plugins) Remove out-of-scope absorption after review, with the symbolic-link check, the `gitleaks:allow` check, the decoded-tag bookkeeping, the commit exception and the per-item accounting that existed only for it: an item with an in-scope candidate is never dropped, and a file outside the scan is never read. `design.md` records why it was tried and removed.
- [x] 5.6 (plugins) When a path outside the scan shares the reported name, say in the flagged finding's note that such a file may hold the secret, without naming it.
- [x] 5.7 (plugins) Declare `file_attribution` and `file_attribution_candidates` in the plugin's `public_metadata_keys` and in the per-key table of `shared-plugin-system`, so the report projection prints them. Verify with the declaration pin and the both-directions drift test in the redaction suites, and through the CLI in JSON, SARIF, plain and terminal output and in the TUI inspector that no `[redacted` marker replaces the flag.

## 6. Tests

- [x] 6.1 (quality) `tests/test_undecodable_paths.py`, through the real CLI in a subprocess so stdout is a real byte stream: scan in every output format, `baseline` → rescan GREEN, an allow `path` copied from the JSON report, the cache read back with a hit, `exclude_paths`, NFC/NFD names, a 255-byte undecodable name, and every path-printing command (`scan`, `baseline`, `clean`) on a tree with an undecodable directory and file name with strict UTF-8 checks on stdout and stderr.
- [x] 6.2 (quality) gitleaks mapping unit tests (lossy name, reported line, raw bytes for large / NUL / invalid-UTF-8 files, undecodable directories, excluded twins of every kind, history items, in-scope-only candidates, files outside the scan never read, a FIFO twin under a thread timeout, a call-count test against quadratic cost, and a seeded property test: any item with an in-scope candidate yields a finding, unflagged only when confirmed) and real-binary CLI tests marked `real_gitleaks` (base64 fallback; only the excluded twin holds the secret; diff mode with only the unchanged twin holding it; an encoded in-scope copy beside an excluded literal twin, a twin with `gitleaks:allow`, a symbolic-link twin and directory, a `.gitleaks.toml` allow-list, a value on the line after its key beside a muted twin; history mode): every one RED on the in-scope file.
- [x] 6.3 (quality) Lone surrogate inside a JSON/YAML value: scan in each format, the cache, and baseline.
- [x] 6.4 (quality) Verify the new tests fail before each fix and pass after: 39 of 46 failed on the base code, and each review round's tests failed on the code before that round's fix. After absorption was removed, 13 of the rewritten tests fail on the last code that had it (including the property test and the two-line case that code reported GREEN), and mutants that drop instead of flagging, skip the check for a single in-scope candidate with a twin outside the scan, or leave out the note are all killed.

## 7. Docs

- [x] 7.1 (quality) `docs/USERMANUAL.md`: how such names appear in reports, how to write them in `path`, `match` and `exclude_paths` (TOML basic vs literal strings), and the gitleaks `[ambiguous-file]` flag.
- [x] 7.2 (quality) `docs/design/ARCHITECTURE.md`: the two spellings, the id encoding, the cache encoding and the gitleaks mapping.

## 8. Verification

- [x] 8.1 (quality) `ruff check` / `ruff format --check` (CI-pinned version) and the test files covering the changed modules (`test_undecodable_paths`, `test_models`, `test_pathutil`, `test_cache`, `test_scanner_cache`, `test_allowlist*`, `test_gitleaks_*`, `test_crash_handler`, `test_allow_cleanup`, `test_allow_apply`, `test_gitutil`, `test_cli`, `test_scanner`, `test_tui*`); CI runs the full suite.
- [x] 8.2 (quality) Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache --format json --show-suppressed` with the base code and with this change and compare the multiset of (file, line, rule, category, trust level, confidence, plugin, id): identical (721 findings). Repeat on a copy of the test tree: identical (1,110 findings).
- [x] 8.3 (quality) Re-run the reviewer's gitleaks scenarios with the real binary (twins, literal U+FFFD names, base64, large and binary files, undecodable directories, excluded and diff-mode twins, history mode, FIFOs and other special files, 14 hostile names) and the timing scenarios (allow-list cost; 3,000 lossy names; 200 lossy names in a 30,000-file tree).
- [x] 8.4 (quality) The repository's own diff scan against the PR base is GREEN.
