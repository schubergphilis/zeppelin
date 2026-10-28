## 1. JSON output

- [x] 1.1 In `_finding_to_dict()` (`src/zeppelin/cli.py`), add a `"match_length": len(finding.match)` integer entry immediately after the existing `"match_redacted"` key.

## 2. Plain text output

- [x] 2.1 In `_output_plain()` (`src/zeppelin/cli.py`), append ` (len={len(finding.match)})` after `finding.redacted_match()` in the finding line, before the optional ` [{plugin}]` verbose suffix.

## 3. Rich table output

- [x] 3.1 In `_output_rich()` (`src/zeppelin/cli.py`), change the Match cell from `finding.redacted_match()` to `f"{finding.redacted_match()} (len={len(finding.match)})"`, keeping the existing "Match" column (no new column).

## 4. Tests

- [x] 4.1 Add a test asserting JSON findings include an integer `match_length` equal to `len(match)` for a populated finding (extend the existing JSON-finding-fields test in the cli test module).
- [x] 4.2 Add a test asserting plain output shows `(len=N)` with the correct N after the redacted match, and that the raw match text does not appear.
- [x] 4.3 Add a test asserting rich table output shows `(len=N)` in the Match cell, and that the raw match text does not appear.
- [x] 4.4 Add a short-match edge case (match ≤ 4 chars, fully redacted): JSON `match_length` and plain/rich `(len=N)` still report the true length.
- [x] 4.5 Add a regression check that `result-json` output is unaffected (no `match_length`, no finding detail).

## 5. Documentation

- [x] 5.1 Update user-facing docs (USERMANUAL.md and/or the JSON-output/CI-CD sections) to document the new `match_length` JSON field and the `(len=N)` suffix in plain/rich output.

## 6. Validation

- [x] 6.1 Run `ruff check` and `ruff format` on changed files.
- [x] 6.2 Run the affected cli output tests and confirm they pass.
- [x] 6.3 Run `openspec validate add-match-length-to-output --strict` and confirm the change is valid.
