## Why

In the standard `--format json` output, the `counts.active` figure lumps CONFIRMED, REVIEW, and LOW findings into a single number. A consumer (dashboard, CI gate, or human reading the JSON) cannot tell how many active findings actually drove the TLP verdict (CONFIRMED + REVIEW) versus how many are LOW informational findings that, per `docs/design/ARCHITECTURE.md` and `scanner._classify`, are reported but do **not** affect classification. The trust breakdown already exists in the frozen `result-json` contract (`confirmed` / `review` / `low`); the standard JSON format should expose the same information without forcing consumers to iterate every finding's `trust_level`.

## What Changes

- Add a keyed object `active_by_trust` to the `counts` block of the standard `--format json` output, with integer sub-keys `confirmed`, `review`, and `low` — reusing the exact vocabulary of the `result-json` summary.
- `active` keeps its current meaning (the rollup total of all non-allowed, non-suppressed findings). The invariant `active == active_by_trust.confirmed + active_by_trust.review + active_by_trust.low` always holds.
- `active_by_trust` is emitted immediately after `active` so the parent→child relationship is visually obvious (output uses insertion order, not sorted keys).
- The `ScanResult.counts` computed property gains the nested `active_by_trust` key as the single source of truth for the JSON serializer.
- **Not breaking**: the change is purely additive. Existing keys (`total`, `active`, `allowed`, `suppressed`) keep their names and meanings, so current consumers are unaffected.
- **Out of scope (deliberately left unchanged)**: `result-json` output (frozen contract — already has the breakdown), `counts_by_category` / `counts_by_rule` (stay `active`/`allowed`/`suppressed`), and the `findings` body (stays a single array; consumers filter on per-finding `trust_level`).

## Capabilities

### New Capabilities

_None._

### Modified Capabilities

- `shared-data-models`: the `scan-result-counts` requirement — the `counts` property gains a nested `active_by_trust` object alongside the existing integer keys.
- `cli-interface`: the JSON output requirement — the `counts` block in `--format json` SHALL include `active_by_trust` with `confirmed` / `review` / `low` sub-keys.

## Impact

- **Code**: `ScanResult.counts` in `src/zeppelin/models.py`; the JSON serializer `_output_json` in `src/zeppelin/cli.py` (serializes `result.counts` directly — no separate change needed once the property is updated).
- **Type**: `counts` return type widens from `dict[str, int]` to `dict[str, int | dict[str, int]]`.
- **Consumers**: TUI status bar reads only `counts["active"|"allowed"|"suppressed"]`, so the added key is inert there. No change to `result_json.py`.
- **Tests**: `tests/test_cli.py` (JSON output shape) and `tests/test_models.py` (counts property).
- **Docs**: USERMANUAL / ARCHITECTURE JSON-output reference, wherever the `counts` block is documented.
- **Detection quality**: none — this is a reporting-format change only. No detection logic, confidence, or TLP classification is touched, so there is no false-positive/false-negative impact.
