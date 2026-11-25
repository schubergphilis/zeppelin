# Proposal

## Why

The built-in plugins call a file binary as soon as one of its first 512 bytes is NUL, and then do not read it. Nothing in any output says so. Two kinds of real text are lost that way (the issue "Files containing a NUL byte are skipped by every built-in plugin" in the project's tracker, whose comments hold the maintainer's decision this change implements):

- **UTF-16 and UTF-32 text.** Windows PowerShell `>`, `reg export`, SQL Server scripts and many Windows tools write UTF-16 by default. Every second byte of such a file is NUL, so it is skipped by all six built-in plugins. gitleaks reads the file but its rules do not match text with a NUL between the letters.
- **Text with a stray NUL byte.** Prepending one NUL byte to a file hides it from the built-in plugins. gitleaks still reports its own secrets there; all PII, all infrastructure details and the secrets only the built-in rules know are gone.

Reproduced on the unmodified code with one file holding a synthetic AWS key, a GitHub token, an e-mail address and a BSN: plain text is RED with 5 findings; with one NUL byte in front, RED with 2 findings (gitleaks only) and GREEN without gitleaks; saved as UTF-16 (either byte order, with or without a byte order mark) or as UTF-32, GREEN with and without gitleaks.

A file over a plugin's `max_file_size` is skipped the same silent way: a debug log line and nothing else.

A GREEN result for a repository whose content was partly not read is not what GREEN promises (`CLAUDE.md`, *What's at Stake*).

This change fits the project's principles: it is a fix of the default path, so it is on by default and not behind an option; the added output is one short informational line; and the cache stays untrusted input.

## What Changes

- **Text or binary is decided in four steps, in this order**: a byte order mark (UTF-8, UTF-16, UTF-32) → decode with that encoding; no mark but the UTF-16 shape (a NUL in every second byte) → decode as UTF-16 in that byte order; at most a few stray NUL bytes → text, as UTF-8; more NUL bytes → binary, not read. In text that is read, a NUL character is dropped and a space takes its place, so the words on either side stay apart. A file that was read before this change is still read.
- **Line numbers, `match` and `match_length` refer to the decoded text**: a line is a line of text and a length is counted in characters, for UTF-16 exactly as for UTF-8. The inline-allow comment check and the TUI source view decode a file the same way, so they point at the same line.
- **Files that a plugin did not read are reported.** A file counts when at least one plugin that ran asked for its content and did not get it. The reasons are: binary, over the plugin's size limit, unreadable. The terminal prints one short line with the count per reason, only when the count is not zero; `--verbose` adds the list. `--format json` and SARIF carry the counts and the list; `result-json` and `--summary-json-out` carry the counts only (they hold no file paths). The TUI results screen shows the same line. It is information, not a warning: the TLP level and the exit code do not change.
- **The count is the same from a warm cache.** A cache entry records that its plugin could not read the file and why. The cache file format gets a new version (4 on the tree this change is merged into), so a cache written by an older version is discarded once and rebuilt.
- **Plugin versions are bumped** for the six plugins whose results change: `secrets_regex`, `regex_pii`, `infrastructure`, `structured_pii`, `presidio_pii`, `credential_files`.

Detection quality. False negatives removed: every finding in UTF-16 and UTF-32 text and in text with a few stray NUL bytes. False positives added: none by design; real binary formats (PNG, ZIP, SQLite, ELF, `.pyc`, compressed streams) stay binary, measured on about 8,000 binary files. Existing users see extra findings in files that are read for the first time; that is the fix. The set of files that are read only grows, and the text of a file that was read before changes in two places only: a NUL character is a space, and a UTF-8 byte order mark is left out.

Not part of this change, each tracked as its own issue: the size limits themselves, and reading the text inside real binaries. gitleaks reads files itself and is not changed: it still finds nothing in UTF-16 text, so a secret that only a gitleaks rule knows is still missed there.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-fileutil`: how a file is decoded, and when it is binary.
- `performance`: the bound on what is read of a binary file follows the new sniff window.
- `shared-data-models`: the scan result records the files that were not read.
- `pipeline-cache`: a cache entry records a file its plugin could not read; a new file format version.
- `cli-interface`: the files-not-read line, the `--verbose` list and the fields in the machine outputs.
- `tui`: the files-not-read line on the results screen.
- `plugins-infrastructure`, `plugins-structured-pii`, `plugins-presidio-pii`: the statements about binary files point at the shared rule instead of "a file containing null bytes".

## Impact

- Code: `src/zeppelin/fileutil.py` (reader), `scanner.py` (bookkeeping), `cache.py` (entry field, version), `models.py` (result field, wording), `cli.py` (terminal, JSON, SARIF), `result_json.py`, `allowlist.py` and `tui/dialogs.py` (same decoding), `tui/screens.py`, the six plugin modules (version, and one dead NUL check in `structured_pii`).
- Outputs: one added object, `scan_coverage`, in `--format json`, `result-json` and `--summary-json-out`, and `scanCoverage` in the SARIF run properties. No existing field changes; `match_redacted` and `match_length` keep their meaning; `result-json` `schema_version` stays 1.
- Cache: every existing `.zeppelin-cache.json` is rebuilt on the next scan that may write it.
- Docs: `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md` where they describe binary files, size limits, the outputs or the cache.
- Scan time: a binary file costs a read of at most 8 KB instead of 512 bytes; a UTF-16 file is now decoded and scanned.
