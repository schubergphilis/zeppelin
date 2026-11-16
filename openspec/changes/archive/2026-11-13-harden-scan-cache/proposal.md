## Why

`.zeppelin-cache.json` lives in the scanned tree and the documentation recommended committing it. Anyone who can commit can therefore plant it, and the scanner trusted it completely. Reproduced on the unmodified code with the real CLI on temporary git repositories:

- **Overwrite through a symlink.** A committed `.zeppelin-cache.json` that is a symlink to `../victim.txt` makes `zeppelin scan` read through it and then overwrite `victim.txt` with the cache JSON, raw secrets included.
- **Forged clean result.** A committed cache whose entries claim "no findings" for a file holding a GitHub token gives `TLP: GREEN` (exit 0) when the cached plugins are the only ones that would find it.
- **Forged downgrade through deduplication.** With gitleaks (never cached) enabled, a forged `regex_pii` entry reporting the same token at the same line as PII with confidence 1.0 wins both deduplication passes: the result drops from RED to AMBER, with `rule_id` `email` (cross-plugin pass) or `github-pat` (exact-id pass).
- **Crash on a malformed cache.** A string confidence, a string line number or non-dict metadata crash the scan through the crash handler.
- **Raw secrets at rest.** Every finding's raw `match`, `context` and `metadata` is stored unmasked, mode 0644.
- **CI trusts it.** The composite action runs `zeppelin scan .` without `--no-cache`, so a committed cache decides a CI full scan.

## What Changes

- **File safety.** The cache is read and written only relative to a descriptor of the scan root opened with `O_NOFOLLOW`. A cache path that is not a regular file is neither read nor written. Writes are atomic (new `0600` temp file in the same directory, `O_EXCL | O_NOFOLLOW`, then rename), so a link is replaced, never written through.
- **Validation on load.** An entry the scanner could not have written is rejected whole and its file rescanned: wrong types, missing or extra fields, unknown enums, confidence outside 0–1 or not finite, line number below 1, a finding whose `file_path` or `plugin` differs from the entry's key, a description or metadata that is not exactly what a report prints.
- **Deduplication never hides a RED finding.** Both passes still keep the highest-confidence finding of a group, but a finding of a higher natural TLP level is kept beside it when it is outranked.
- **Less raw data in the cache.** `context` is no longer stored; description and metadata are stored as every report prints them. The raw `match` stays (ids, allow matching, TUI unmasking). Format version 2; version 1 files are discarded and rebuilt.
- **CI full scans pass `--no-cache`** in the composite action (diff scans unchanged; a caller's own cache flag is respected).
- **Docs**: committing the cache is possible but not recommended; the file is untrusted input and holds unmasked findings.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pipeline-cache`: file safety, entry validation, stored content, trust statement, format version 2.
- `pipeline-deduplication`: a higher-TLP finding is never hidden by a higher-confidence one.
- `ci-scan-action`: full scans run without the cache.

## Impact

`src/zeppelin/cache.py`, `src/zeppelin/scanner.py` (deduplication), `.github/actions/scan/action.yml`, docs (`USERMANUAL.md`, `QUICKSTART.md`, `ARCHITECTURE.md`, README), `.gitignore`. No plugin changes, so no plugin version bumps. Existing cache files are discarded once and rebuilt.
