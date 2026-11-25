# Tasks

## 1. Reproduce and measure

- [x] 1.1 (quality) Reproduce on the unmodified code with the real CLI: one file with a synthetic AWS key, GitHub token, e-mail address and BSN as plain text, with a leading NUL, as UTF-16 LE/BE with and without a byte order mark, as UTF-32, with and without gitleaks. Verify: the results match the table in `proposal.md`.
- [x] 1.2 (quality) Record the baseline: time and JSON findings of a `--no-cache` scan of a checkout of this repository and of the private sample corpus on the unmodified code. Verify: the two JSON files and timings are kept for the comparison in 7.3.

## 2. Reader (`shared-fileutil`, `performance`)

- [x] 2.1 (engine) In `fileutil`: the function that maps a file head to a codec or binary (design decision 1), `decode(data)`, and `read_text` using them with an 8192-byte sniff window, `errors="replace"`, and a space in place of U+0000. Verify: new tests in `tests/test_fileutil.py` cover every scenario of `utf8-text-reading` and `binary-detection` (real encodings, real binary formats built in the test, the 8/9-NUL and 511/512 boundaries, each script, 16-bit data, NUL-separated strings) and fail on the unmodified code.
- [x] 2.2 (engine) Keep the read bound: a binary file is read for at most the sniff window. Verify: a test reads a 16 MB binary through a counting file object and asserts at most 8192 bytes were read; the existing bounded-read tests are adapted to the new window.
- [x] 2.3 (engine) Use `fileutil.decode` in the inline-allow comment check and the TUI source view. Verify: tests in `tests/test_text_encodings.py` for an inline `zeppelin: allow(...)` comment in a UTF-16 file and for the source view of a UTF-16 file.
- [x] 2.4 (pii-expert) Review the rule against false "text" and false "binary": run the measurement script over the binary files of this machine and the sample prose per script with the final function. Verify: the numbers in `design.md` decision 1 are the measured ones; correct them if they differ.

## 3. Plugins

- [x] 3.1 (plugins) Bump the version of `secrets_regex`, `regex_pii`, `infrastructure`, `structured_pii`, `presidio_pii` and `credential_files` (design decision 6); remove the dead NUL check in `structured_pii._scan_csv`. Verify: the version assertions in the plugin test files pass.
- [x] 3.2 (quality) Per plugin: replace the three-byte "binary" test content with a real binary, and add tests (`tests/test_text_encodings.py`, and `tests/test_presidio_pii.py` for `presidio_pii`) that a file with a stray NUL byte and the same file as UTF-16 or UTF-32 (a CSV for `structured_pii`, a `.pgpass` for `credential_files`) give the findings of the plain text, with the same line numbers and match lengths. Verify: the tests fail on the unmodified code and pass now.

## 4. Record of files not read (`shared-data-models`, `pipeline-cache`)

- [x] 4.1 (engine) `fileutil.record_unread()` and the reason constants; `read_text` notes the reason while a record is active. Verify: unit tests for the three reasons, for no record outside the context manager, and for nesting/reset.
- [x] 4.2 (engine) `FileNotRead`, `ScanResult.files_not_read` and `format_files_not_read()` in `models`. Verify: `tests/test_files_not_read.py` covers the default, immutability, singular/plural and the omitted zero reasons.
- [x] 4.3 (engine) `Scanner._run_plugins` records per plugin, merges per file with the reason precedence, drops the notes of a plugin that raised, and fills the result in every scan mode. Verify: `tests/test_files_not_read.py` covers the scan scenarios of `scan-result-files-not-read`.
- [x] 4.4 (engine) Cache: `CacheEntry.not_read`, stored and replayed, validated on load, not stored for `unreadable`; a new file format version. Verify: `tests/test_files_not_read.py` and `tests/test_text_encodings.py` cover the added scenarios of `json-persistence`, including a cache of the previous format written by hand; the existing cache tests pass with version 3.

## 5. Outputs (`cli-interface`, `tui`)

- [x] 5.1 (engine) Terminal: the line above the TLP line in plain and rich output, the `--verbose` list, paths through `_print_line` / `Text(terminal_safe(...))`. Verify: `tests/test_files_not_read.py` covers the terminal scenarios of `files-not-read-report`, including a file name with an escape character and a line break.
- [x] 5.2 (engine) `scan_coverage` in `--format json`, in the result-json payload (`result_json.py`, so `--summary-json-out` has it too) and `scanCoverage` in SARIF. Verify: tests for each output, for the zero case, and that the result-json payload holds no path; existing output tests pass unchanged.
- [x] 5.3 (engine) TUI: the line on the results screen through `zeppelin.tui.base.literal`. Verify: pilot tests in `tests/test_tui.py` for the three scenarios of `scan-results-files-not-read-line`.

## 6. Documentation

- [x] 6.1 (quality) `docs/USERMANUAL.md`: which files are read (encodings, the binary rule in words, what is still not read), the files-not-read line and `--verbose` list, the new fields of each machine output, the cache format note, gitleaks and UTF-16. `docs/design/ARCHITECTURE.md`: the reader, the record, the result-json schema table, plugin authors read through `read_text`. `README.md` and `docs/QUICKSTART.md` only where a sentence about binary files or the summary would otherwise be wrong. Verify: every command and output shown in the changed text was run and matches.

## 7. Verification

- [x] 7.1 (quality) Add one small UTF-16 file with synthetic values to `tests/corpus/synthetic-sensitive-data`, run `pytest tests/test_corpus_regression.py`, regenerate `tests/corpus/expected-findings.tsv` with `--update-corpus-expectation`, review the diff (only the new file's findings are added) and commit it on its own. Verify: the corpus regression test passes.
- [x] 7.2 (quality) Warm cache from the unmodified code: write a cache with the base code for a repository with a UTF-16 file holding a secret, then scan with this change in `auto` mode. Verify: the secret is reported and the cache file has the new format version.
- [x] 7.3 (quality) Scan the checkout and the private sample corpus again with `--no-cache` and compare with 1.2. Verify: no finding of the baseline is missing, the added findings are in files that were not read before, and the scan time is reported next to the baseline.
- [x] 7.4 (quality) gitleaks: run a scan with only gitleaks enabled on the UTF-16 and leading-NUL files. Verify: the remaining difference is the one stated in `design.md` non-goals.
- [x] 7.5 (quality) `ruff check` and `ruff format --check` on `src`, `tests`, `scripts`; `openspec validate --specs`; the dogfood scan of the branch shows 0 active findings after the allow entries for the new fixtures are added in a separate commit.
