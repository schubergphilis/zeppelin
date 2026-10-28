## 1. Implement enriched JSON output (engine)

- [x] 1.1 Add `--group-by {rule,category}` CLI option to the `scan` command in `src/zeppelin/cli.py`
- [x] 1.2 Update `_output_json()` to compute and emit `counts_by_category` (active + suppressed sub-keys, all four category keys always present) and `counts_by_rule` (active + suppressed sub-keys, fired rules only, sorted by count descending with alphabetical tie-break)
- [x] 1.3 Implement `--group-by rule` behaviour: `findings` emitted as a dict keyed by `rule_id`, values are arrays of finding dicts, ordered by `counts_by_rule.active` (count descending, alphabetical tie-break); includes active + allowed findings
- [x] 1.4 Implement `--group-by category` behaviour: `findings` emitted as a dict keyed by uppercase category name, values are arrays of finding dicts, in canonical order (SECRET → PII → INFRASTRUCTURE → CUSTOM), populated categories only; includes active + allowed findings
- [x] 1.5 Emit a stderr warning when `--group-by` is used with any format other than `json`; proceed normally

## 2. Amendment: add `allowed` bucket throughout (engine)

- [x] 2.1 Add `allowed` sub-key to `counts_by_category` (counts from `result.allowed_findings`, all four category keys always present)
- [x] 2.2 Add `allowed` sub-key to `counts_by_rule` (counts from `result.allowed_findings`, fired rules only, sorted by count descending with alphabetical tie-break)
- [x] 2.3 Update `--group-by rule`: `findings` becomes `{"active": {...}, "allowed": {...}, "suppressed": {...}}` — each bucket grouped by rule ID; active and allowed no longer mixed
- [x] 2.4 Update `--group-by category`: same three-bucket structure, each bucket grouped by category name

## 3. Tests (quality)

- [x] 3.1 Test `counts_by_category` structure: all four keys present in both `active` and `suppressed` sub-objects; counts match active and suppressed finding lists
- [x] 3.2 Test `counts_by_rule`: only fired rules present; counts correct for active and suppressed separately; ordering is count-descending with alphabetical tie-break
- [x] 3.3 Test `counts_by_rule` and `counts_by_category` exclude allowed findings
- [x] 3.4 Test `--group-by rule`: `findings` is a dict, each key is a valid `rule_id`, all active + allowed findings appear exactly once, order matches `counts_by_rule.active`
- [x] 3.5 Test `--group-by category`: `findings` is a dict, keys are uppercase category names in canonical order, only populated categories present, all active + allowed findings appear exactly once
- [x] 3.6 Test default (no `--group-by`): `findings` remains a flat array; `counts_by_category` and `counts_by_rule` are still present
- [x] 3.7 Test `--group-by` with `--format terminal` and `--format result-json`: warning emitted to stderr, scan result unaffected
- [x] 3.8 Test zero-finding scan: `counts_by_category` all zeros, `counts_by_rule` empty dicts, `findings` empty array

## 4. Amendment tests (quality)

- [x] 4.1 Test `counts_by_category.allowed`: all four keys present; counts match `result.allowed_findings`
- [x] 4.2 Test `counts_by_rule.allowed`: only fired rules present; counts correct; ordering is count-descending
- [x] 4.3 Test `--group-by rule`: `findings` has `active`, `allowed`, `suppressed` top-level keys; each bucket grouped by rule; no finding appears in more than one bucket
- [x] 4.4 Test `--group-by category`: same three-bucket structure; no finding appears in more than one bucket
- [x] 4.5 Update existing tests from 3.3, 3.4, 3.5 that assumed allowed findings were mixed into active

## 5. Documentation (quality)

- [x] 5.1 Update `docs/design/ARCHITECTURE.md`: add `--format json` schema section documenting `counts_by_category`, `counts_by_rule`, and `--group-by` behaviour
- [x] 5.2 Update `docs/USERMANUAL.md`: document `counts_by_category`, `counts_by_rule`, and `--group-by`
- [x] 5.3 Update both docs to reflect `allowed` sub-key in aggregations and three-bucket grouped structure

## 6. Verify

- [x] 6.1 Run `zeppelin scan sample_data/ --no-cache --format json` and confirm `counts_by_category` and `counts_by_rule` are present and match the active/suppressed finding counts
- [x] 6.2 Run `zeppelin scan sample_data/ --no-cache --format json --group-by rule` and confirm `findings` is a dict keyed by rule ID with all findings present
- [x] 6.3 Run `zeppelin scan sample_data/ --no-cache --format json --group-by category` and confirm `findings` is a dict keyed by category name with all findings present
- [x] 6.4 Run `ruff check` and `ruff format` on all changed files
- [x] 6.5 Re-run all verify steps after amendment implementation
