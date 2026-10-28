## Context

In CI/CD runs the redacted match is the only view of a finding's matched text. `Finding.redacted_match(visible_chars=4)` (`src/zeppelin/models.py:137`) returns the first 4 characters plus one asterisk per remaining character. The three non-interactive output surfaces all consume it:

- `_output_plain()` — `src/zeppelin/cli.py:545` (`{trust} ({confidence}) {redacted_match()}`)
- `_output_rich()` — `src/zeppelin/cli.py:475` (Match table column cell)
- `_finding_to_dict()` — `src/zeppelin/cli.py:1066` (`"match_redacted"` JSON field)

The asterisk count implicitly encodes length, but it is easy to miscount in a log, and JSON has no numeric field at all. The full match is only ever revealed interactively in the TUI (`m`/`M`). This change is a small, additive output enhancement — no detection, plugin, or cache behavior is touched.

## Goals / Non-Goals

**Goals:**
- Surface the exact match length (`len(finding.match)`) in the three non-interactive finding surfaces (JSON, plain, rich).
- Keep the change strictly additive — existing keys, tokens, and columns unchanged; no new secret material printed.
- Make a redacted CI log line unambiguously fingerprintable by `(prefix, length)`.

**Non-Goals:**
- Changing `Finding.redacted_match()` behavior or signature.
- Adding length to `result-json` (carries no finding detail) or `sarif` (separate serializer, not requested for this change — deferred).
- TUI changes (already reveals the full match interactively).
- Revealing any additional characters of the match.

## Decisions

**Decision 1 — Compute length inline as `len(finding.match)`, no new model method.**
The length is a trivial derivation of an existing field. Adding a `Finding.match_length` property or a `redacted_match_with_length()` helper would be over-abstraction for `len(...)`. Each output surface computes it locally.
- *Alternative considered:* a `match_length` property on `Finding`. Rejected — no reuse benefit, and it would invite a spec change in `shared-data-models` for zero behavioral gain.

**Decision 2 — Plain and rich use the same ` (len=N)` suffix appended to the redacted match; no dedicated table column.**
Consistency across the two human-facing surfaces makes logs and tables read identically, and a suffix avoids widening the rich table (which already has 6–7 columns). the original request explicitly allowed "same treatment, or a dedicated column"; the suffix is the lower-footprint choice.
- *Alternative considered:* a dedicated right-justified "Len" column in the rich table. Rejected — adds width for a value that reads fine inline, and diverges from the plain-text format.

**Decision 3 — JSON field named `match_length`, an integer, placed adjacent to `match_redacted`.**
Matches the naming suggested in the original request and the sibling `match_redacted` key, so consumers find them together. Integer (not string) so it is directly comparable/sortable.
- *Alternative considered:* nesting under a `match` object. Rejected — breaks the existing flat `match_redacted` key and would be a non-additive restructuring.

**Decision 4 — Length reflects the raw match, including for fully-redacted short matches.**
When the match is ≤ 4 chars, `redacted_match()` shows only asterisks with no visible prefix; the length is then the *only* fingerprint available, so it is especially valuable. `match_length` and `(len=N)` always report `len(finding.match)` regardless of how many characters are visible.

## Risks / Trade-offs

- **[Length is a weak information leak]** → The count of characters is far less sensitive than the characters themselves, is already implicitly derivable from the asterisk run in existing output, and is exactly the fingerprint the issue asks for. `result-json` (the summary-only surface designed to leak nothing) remains exempt, so the privacy-strict path is unaffected.
- **[JSON consumers with strict schemas]** → New key is additive; well-behaved parsers ignore unknown keys. The `output-formats` spec's field-completeness scenario is updated so the contract stays accurate.
- **[Plain-text parsers keying off the exact line format]** → The suffix is appended after the existing redacted-match token (and before the optional ` [plugin]` verbose token), so the existing prefix of the line is unchanged. Verbose ordering is preserved: `... {redacted} (len=N) [plugin]`.

## Migration Plan

Additive, no migration. Ships in one change; no config flag or opt-in — the length is always shown. Rollback is a straight revert of the `cli.py` edits and the spec delta.

## Open Questions

None. SARIF length surfacing is intentionally deferred (out of scope for this change); if a consumer later needs it, it is a separate additive change to the SARIF serializer.
