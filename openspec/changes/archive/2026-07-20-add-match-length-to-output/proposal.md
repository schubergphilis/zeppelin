## Why

In non-interactive (CI/CD) runs the only view of a finding's match is the redacted string from `Finding.redacted_match()` (e.g. `abc1***********`). A team deciding whether to allow-list a finding from CI logs alone must count trailing asterisks to gauge length, and the JSON output carries no explicit length field at all. `first 4 chars + "it is 47 characters long"` is a far more reliable fingerprint for matching a log line to the specific finding to allow-list than `first 4 chars + a wall of asterisks`.

## What Changes

- **JSON output** (`_finding_to_dict()`): add an integer `match_length` field alongside the existing `match_redacted` field, equal to `len(finding.match)`.
- **Plain text output** (`_output_plain()`): append the length to the redacted match, e.g. `abc1*********** (len=47)`.
- **Rich table output** (`_output_rich()`): surface the length in the Match cell the same way, e.g. `abc1*********** (len=47)`.
- Additive only: `Finding.redacted_match()` is unchanged, no secret material is ever printed, and no existing JSON keys, plain-text tokens, or table columns are removed or renamed.

## Capabilities

### New Capabilities
<!-- None — this modifies existing CLI output behavior only. -->

### Modified Capabilities
- `cli-interface`: the `output-formats` requirement gains match-length surfacing — a `match_length` field in JSON findings and a `(len=N)` suffix in plain and rich terminal output.

## Impact

- Code: `src/zeppelin/cli.py` — `_finding_to_dict()`, `_output_plain()`, `_output_rich()`.
- Consumers: JSON-parsing CI integrations gain a new key (additive, non-breaking); human readers of plain/rich logs gain an explicit length.
- Out of scope: `result-json` (carries no finding detail, unchanged), `sarif` (separate serializer, not requested for this change), the TUI (already reveals the full match via `m`/`M`), and `Finding.redacted_match()` itself.
- No detection logic, plugin, or cache-affecting behavior changes — no plugin version bumps required.
