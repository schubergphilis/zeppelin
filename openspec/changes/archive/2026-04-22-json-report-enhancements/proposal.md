## Why

When running `zeppelin scan . --format json`, the output contains a flat `findings` array and top-level `counts` (total/active/allowed/suppressed). For large scans this is hard to review: all findings are mixed together regardless of which rule or category triggered them. To understand the scan at a glance — "how many password findings, how many PII detections, which rules fired most?" — the reader has to manually aggregate a potentially large array.

The `result-json` format has a `by_category` block, but it deliberately omits individual findings (it is a repo-level summary for dashboards, not for human review). No existing format gives both per-rule/per-category aggregations and individual finding detail.

## What Changes

### 1. Add `counts_by_rule` and `counts_by_category` aggregations to `--format json`

The JSON output gains two summary blocks alongside the existing `counts`:

- `counts_by_category`: finding counts per category (`SECRET`, `PII`, `INFRASTRUCTURE`, `CUSTOM`), split into `active` and `suppressed` sub-objects. All four keys always present, even when zero.
- `counts_by_rule`: finding counts per `rule_id`, split into `active` and `suppressed` sub-objects, ordered by count descending. Only rules with at least one finding in the respective sub-object are included.

Allowed findings are excluded from both blocks — they are acknowledged and accounted for in `counts.allowed`.

This is a purely additive, backwards-compatible change. Existing consumers reading `findings` and `counts` are unaffected.

### 2. Add `--group-by {rule,category}` flag to `--format json`

When `--group-by rule` or `--group-by category` is passed alongside `--format json`, the `findings` value changes from a flat array to a dict where keys are rule IDs (or category names) and values are arrays of findings. The structure of each individual finding is unchanged.

Default behavior (no `--group-by`) remains a flat array. The flag has no effect on `terminal`, `sarif`, or `result-json` formats — a warning is emitted to stderr if used with those formats.

## Capabilities

### New Capabilities

- `cli/json-report`: `counts_by_rule` and `counts_by_category` aggregations in `--format json` output
- `cli/json-report`: `--group-by {rule,category}` flag for grouped finding output

### Modified Capabilities

- `cli/json-report` (extended): schema gains `counts_by_rule` and `counts_by_category` top-level keys

## Impact

### Zeppelin core (Python)

- `src/zeppelin/cli.py` — enrich `_output_json()`, add `--group-by` CLI option
- No new files, no changes to models, scanner, or other formats

### Documentation

- `docs/USERMANUAL.md` — document `by_rule`, `by_category`, and `--group-by`
- `docs/design/ARCHITECTURE.md` — update JSON output schema section
