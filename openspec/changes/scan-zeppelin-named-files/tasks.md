# Tasks

## 1. Reproduce (quality)

- [ ] 1.1 Reproduce on the unmodified code with the real CLI and keep the output for the pull request: `sub/.zeppelin-allow` with two quoted credential lines scans GREEN while the same bytes as `sub/creds.toml` scan RED; a malformed `sub/.zeppelin-allow` scans GREEN with a parse warning; `sub/.zeppelin-cache.json` holding a JSON object with credentials scans GREEN while `sub/settings.json` scans RED; `sub/.zeppelin.toml` with credentials scans RED. Verify: the five commands and their TLP lines are recorded.

## 2. Allow-file definition and loaders (engine) — `allow-file-recognition`, `directory-scoped-files`

- [ ] 2.1 Add `parse_allow_file`, `is_allow_file` and `read_allow_file` to `zeppelin.allowlist` as in design decision 1. Verify: unit tests for every row of the decision table (empty, comments only, `allow = []`, inline array, invalid entries, other top-level keys in several spellings, `[allow]`, invalid TOML, nesting 200000 deep, not UTF-8, directory), and for the reason texts (keys escaped, at most three named, no value).
- [ ] 2.2 Route `_load_allow_files`, `load_org_allow_file`, `load_allow_entries_with_errors` and `read_existing_keys` through `read_allow_file`; reword their log line. Verify: tests for the spec scenarios "a top-level key other than allow stops the whole file from applying", "org allow file with another top-level key is not used", "an org file that is not an allow file subsumes nothing", "clean leaves a file that is not an allow file unchanged", "an invalid entry does not make the file something else", "content nested too deep to parse is not an allow file" (through `Scanner.scan`); the existing allow-list, allow-entry, cleanup and baseline test files pass.
- [ ] 2.3 Reword the CLI warning, the two TUI banners and the `clean` report heading. Verify: CLI tests for "warning for valid TOML that is not an allow file" (one `Warning: ` line, key named, value absent, JSON on stdout parseable, exit code from findings) and "an invalid entry in an allow file adds no file warning"; the TUI banner tests pass with the new text.
- [ ] 2.4 Add `allow_entries.append_refusal` and use it in `baseline` (before the scan, also with `--dry-run`) and at the two TUI call sites that append an entry. Verify: tests for "baseline refuses to add to a file that is not an allow file" (stray key and invalid TOML; exit code, message, file bytes unchanged, no scan run) and "the TUI refuses to add to a file that is not an allow file" (notification, file bytes unchanged, finding still active); baseline into a missing file and into a real allow file still works.
- [ ] 2.5 Update `docs/USERMANUAL.md` (what an allow file may hold, the warning, the `clean` report, the `baseline` and TUI refusal) and `docs/design/ARCHITECTURE.md` (allow-list section: the shared definition). Verify: the quoted warning text in the docs equals the text the CLI test asserts.

## 3. Cache-file definition and loader (engine) — `cache-file-excluded`

- [ ] 3.1 Add `parse_cache_file` and `is_cache_file` to `zeppelin.cache` as in design decision 3 (exact top-level keys, integer version, repeated keys refused) and build `ScanCache.load` from `parse_cache_file`. Verify: unit tests for not JSON, `[` repeated 200000 times, JSON that is not a cache, old version, `version` as `true` or `2.0`, third top-level key, repeated `entries` key, entry with an extra field, finding with a string confidence, a cache written by `ScanCache.save` (valid), and a well-formed cache with a credential as `match` (valid: the documented limit); the existing cache test files pass.
- [ ] 3.2 Test that the scan and the loader agree: for each sample of 3.1, `is_cache_file` is true only if `ScanCache.load` loads every entry of the file, and a file with a third top-level key loads as an empty cache. Verify: the test fails if `is_cache_file` is replaced by "parses as JSON with version 2".
- [ ] 3.3 Update `docs/USERMANUAL.md` (the cache file section: when it is skipped, what to do when it shows up in findings, what a well-formed cache can still hold) and `docs/design/ARCHITECTURE.md` (cache section). Verify: both state the old-format, leftover nested cache and forged-entry cases.

## 4. Scanner (engine) — `zeppelin-named-files`, `file-discovery`, `default-excludes`

- [ ] 4.1 Remove the four name globs from `DEFAULT_EXCLUDES`; add the `own file` check to discovery and to the diff-mode filter, only when `use_default_excludes` is true; log the warning for a cache file that is scanned. Verify: tests that fail on the unmodified code for the scenarios "valid TOML that is not an allow file is scanned" (with the `creds.toml` parity assertion), "malformed allow file is scanned", "file named like a cache that is not one is scanned" (root and nested, with the warning), "deeply nested file named like a cache does not crash discovery", "cache in an old format is scanned until it is rewritten", "diff scan applies the rule"; and tests that pass before and after for "allow file is not scanned", "valid nested cache is not scanned", "named file is scanned whatever it holds", "default excludes off scans every such file", "zeppelin.toml is scanned in any directory", a user `exclude_paths` pattern naming the file, a symlink and a directory with each name.
- [ ] 4.2 Test "file that stops being an allow file is scanned on the next run" and the same flip for a cache-named file, with the cache in `auto` mode. Verify: no finding from the earlier content is replayed.
- [ ] 4.3 Add `gitutil.file_at_commit` and the history filter in the scanner. Verify: `gitutil` tests for the two `file-content-at-commit` scenarios in a real temporary git repository; scanner tests with a plugin that returns findings carrying a commit, for "history finding judged by the content in its commit", "history finding kept when the content cannot be read", and `use_default_excludes` false (kept).
- [ ] 4.4 Check the gitleaks plugin against the real binary: a credential in `sub/.zeppelin-allow` that is not an allow file is reported by gitleaks in a working-tree scan and, after the file is deleted and committed, by a `scan_history` scan; a real allow file's match values are reported by neither. Verify: test in the gitleaks test file, skipped when the binary is absent, and the manual CLI run recorded for the pull request.
- [ ] 4.5 Measure a cached scan of this repository before and after (three runs each) and the time `is_cache_file` takes on its cache file. Verify: numbers recorded here; apply the hand-over described in design decision 6 only if the added time is more than a few percent.
- [ ] 4.6 Update `docs/USERMANUAL.md` (default path exclusions, the sharp-edge note on naming these files, the history bullet) and `docs/design/ARCHITECTURE.md` (file discovery, `ScanContext.exclude_patterns`). Verify: no document still says these two files are excluded by name.

## 5. Verify (quality, pii-expert)

- [ ] 5.1 Run `pytest tests/test_corpus_regression.py`; the expectation file must not change, since no detection changes. Verify: test passes with `tests/corpus/expected-findings.tsv` unmodified.
- [ ] 5.2 Scan the private sample corpus with `--no-cache` on the base and on the branch and compare the JSON findings. Verify: identical finding sets; difference reported in the pull request.
- [ ] 5.3 Scan this repository on the base and on the branch (`--no-cache`, then twice with the cache). Verify: no new finding, no new warning, and the root `.zeppelin-allow` and `.zeppelin-cache.json` are not in the findings.
- [ ] 5.4 pii-expert review of false-negative risk: the allow-file decision table, the list of what a valid cache can still hold, and the history rule. Verify: each point either has a test or is listed under Risks in `design.md`.
- [ ] 5.5 `ruff check` and `ruff format --check` on `src`, `tests`, `scripts`; `openspec validate scan-zeppelin-named-files --type change --strict`. Verify: all clean.

## Workflow follow-up

- Add allow entries for new synthetic fixtures at the end of the root `.zeppelin-allow`, in a separate commit; the dogfood scan with `--changed-since` the base branch shows 0 active findings.
- Archive the change and sync the delta specs; compare the synced specs with the deltas requirement by requirement.
- Open the follow-up issue for the Claude Code hook examples.
