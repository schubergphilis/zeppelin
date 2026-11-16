## 1. Reproduce

- [x] 1.1 Symlinked cache: a committed `.zeppelin-cache.json -> ../victim.txt` is read and then overwritten by `zeppelin scan`.
- [x] 1.2 Forged clean cache: entries emptied in a committed cache give `TLP: GREEN` for a repository holding a GitHub token (gitleaks disabled).
- [x] 1.3 Forged dedup downgrade: with gitleaks enabled, a forged `regex_pii` PII finding at the token's location with confidence 1.0 turns RED into AMBER (rules `email` and `github-pat`).
- [x] 1.4 Malformed cache (string confidence, string line number, non-dict metadata) crashes the scan.
- [x] 1.5 Cache file mode 0644 holding raw `match`, `context` and `metadata`.

## 2. Cache (`pipeline-cache`)

- [x] 2.1 Read and write relative to an `O_NOFOLLOW` directory descriptor; skip a cache path that is not a regular file; atomic `0600` write via temp file and rename.
- [x] 2.2 Validate entries on load; reject an entry whole on any failed check.
- [x] 2.3 Store the description and metadata projections, drop `context`; bump the format to version 2.

## 3. Deduplication (`pipeline-deduplication`)

- [x] 3.1 `Scanner._keep_best` for both passes: never hide a higher natural TLP level.
- [x] 3.2 Run the corpus regression test and the private sample corpus before and after: identical findings.

## 4. CI (`ci-scan-action`)

- [x] 4.1 Add `--no-cache` to full scans in the composite action; leave diff scans and caller cache flags alone. Run the step as a shell script against a repository with a forged committed cache.

## 5. Tests

- [x] 5.1 `tests/test_cache_hardening.py`: symlink, hard link, symlinked directory, mode, temp files, every validation rule, old format, CLI no-crash, forged dedup (fake uncached plugin and real gitleaks), the documented forgery limit, stored content, cached-vs-fresh JSON output, TUI unmask on a cached run. Confirm the fix tests fail on the unfixed tree.
- [x] 5.2 Dedup unit tests in `tests/test_scanner.py`; update existing cache tests to format 2.

## 6. Docs

- [x] 6.1 `USERMANUAL.md`: the cache file section (not recommended to commit, why, unmasked content, links), CI examples with `--no-cache`, slow-scan remedies, action steps.
- [x] 6.2 `ARCHITECTURE.md`, `QUICKSTART.md`, README, `.gitignore`.
