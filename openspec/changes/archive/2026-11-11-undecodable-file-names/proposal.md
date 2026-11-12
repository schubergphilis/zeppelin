## Why

On POSIX a file name is a byte string. A name whose bytes are not valid UTF-8 (common in archives extracted from older Windows systems, for example a keystore named with the Latin-1 byte for "ü", `schl\xfcssel.jks`) reaches Python as a `str` with surrogate escapes: the byte `0xfc` becomes U+DCFC. That string opens the file, but it cannot be encoded as UTF-8.

`Finding.id` encoded the finding's identity string strictly, so one finding in such a file crashed the whole scan:

```
UnicodeEncodeError: 'utf-8' codec can't encode character '\udcfc' in position 4: surrogates not allowed
```

Reproduced on the unmodified code: a repository holding `schl\xfcssel.jks` next to an ordinary file makes `zeppelin scan` and `zeppelin baseline` exit through the crash handler with no classification at all. The same crash happens for a lone `\udXXX` escape inside a JSON or YAML value, which decodes to a surrogate inside a finding's match.

Tracing the name through the pipeline found more than the crash:

- **A silent false negative in gitleaks.** gitleaks (Go) writes each undecodable byte as U+FFFD in its JSON report, so the reported name `conf\ufffd.env` is in no file list and the in-scope filter dropped the finding. With only gitleaks enabled, a GitHub token in `conf\xe9.env` produced GREEN while the same token in a validly named file was reported.
- **The scan cache was never saved** for such a repository: the write raised inside its own error handler, which logged a warning and wrote nothing.
- `baseline` and the TUI would have written invalid UTF-8 into `.zeppelin-allow`; `clean` wrote the raw byte to stdout; warnings printed a second spelling (`\udcfc`); the crash handler itself could fail on such a traceback.

## What Changes

- **Two spellings of a file name.** `Finding.file_path` keeps the operating-system name (surrogate escapes), so the file can be reopened, cached and deduplicated losslessly. A new printable spelling (`zeppelin.pathutil.escape_undecodable`, `Finding.display_path`) writes each undecodable byte as `\xNN` and leaves every valid name unchanged. Every report, written allow entry, allow-list comparison and `exclude_paths` match uses the printable spelling.
- **Finding ids** hash the identity string with `surrogatepass`: lossless, never raising, and byte-identical to the old encoding for every valid string, so no existing id changes.
- **Cache file** writes each surrogate as the JSON escape `\udcNN`; the file stays valid UTF-8 and reloads to the exact name. Unchanged for ordinary repositories.
- **gitleaks lossy-name mapping**: a report name containing U+FFFD is mapped back to the file(s) it can denote, confirmed on raw bytes and the reported line; a file outside the scan never takes a finding away from an in-scope file; a secret that cannot be confirmed in any in-scope candidate is reported against every one of them and flagged, so no report item with an in-scope candidate is dropped (`metadata["file_attribution"] = "ambiguous-file-name"`, `[ambiguous-file]` in terminal output). The plugin version moves from 0.2.1 to 0.2.2.
- **CLI output streams** install the printable spelling as their encoding error handler, so log lines and exception text use the same spelling and stdout/stderr are always valid UTF-8.
- **Crash reports** are written with `backslashreplace` so a traceback quoting such a name cannot make the handler fail.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-data-models`: id encoding, redaction of the printable match, the two spellings, where the printable spelling is used, the stream error handler, the documented collision.
- `pipeline-scanning`: undecodable names are discovered and scanned; exclude patterns match either spelling.
- `pipeline-cache`: lossless, valid-UTF-8 persistence of undecodable names.
- `pipeline-allow-list`: `path` and `match` are compared with the printable spelling.
- `plugins-gitleaks`: attribution of findings reported under lossy names.
- `crash-handler`: crash file encoding.
- `shared-plugin-system`: the `gitleaks` rows of the built-in public metadata keys gain `file_attribution` and `file_attribution_candidates`, so reports print the ambiguity flag instead of withholding it.

## Impact

- **Plugins**: `gitleaks` (attribution of lossy report names; version 0.2.2). No other plugin changes; `secrets_regex` reports a keystore's file name as its match, which is now printed and allow-listed in the printable spelling by the core.
- **Pipeline**: discovery and exclude matching (`scanner.py`), finding ids and redaction (`models.py`), the cache (`cache.py`), allow-list matching (`allowlist.py`).
- **Outputs**: terminal, non-interactive, JSON, SARIF, `baseline`, `clean`, warnings and errors (`cli.py`, `gitutil.py`); `result-json` and `--summary-json-out` carry no paths and only needed the crash removed.
- **TUI**: labels, scope options, written allow entries and scope filtering use the printable spelling; `[ambiguous-file]` tag.
- **Detection quality**: no change for validly named files. The sample corpus (721 findings) and a copy of the test tree (1,110 findings) give identical (file, line, rule, category, trust, confidence, plugin, id) multisets before and after.
- **False negatives removed**: findings in files with undecodable names are no longer lost to a crash, and gitleaks findings in such files are no longer filtered out.
- **False-positive trade-off**: when several files share a gitleaks report name and raw bytes cannot tell which one holds a secret (gitleaks decoded it from base64, say, or only an excluded or unchanged twin holds it), the finding is reported against every in-scope candidate, flagged, rather than dropped. A clean twin may therefore carry a flagged copy; the flag and its note say so. Confidence is not lowered (see the open question in `design.md`).
- **User-visible behaviour**: such files appear in reports as `schl\xfcssel.jks`; that spelling is what `baseline` writes and what an allow entry or exclude pattern must use. Nothing changes for any other file name, id, report byte or cache byte.
