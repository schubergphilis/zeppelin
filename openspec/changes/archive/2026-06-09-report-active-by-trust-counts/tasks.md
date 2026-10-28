## 1. Model: active_by_trust on ScanResult.counts

- [x] 1.1 In `src/zeppelin/models.py`, update the `ScanResult.counts` property to include a nested `active_by_trust` object with integer sub-keys `confirmed`, `review`, `low`, counting `active_findings` by `trust_level`. Place it immediately after `active`. Sub-keys always present (default 0).
- [x] 1.2 Widen the `counts` return type annotation to `dict[str, int | dict[str, int]]`.
- [x] 1.3 Ensure the property does not count SUPPRESSED or allowed findings in `active_by_trust`, preserving the invariant `active == confirmed + review + low`.

## 2. Tests

- [x] 2.1 In `tests/test_models.py`, cover the `scan-result-counts` scenarios: mixed counts, empty result, only-suppressed, and the per-trust-level breakdown (2 CONFIRMED / 1 REVIEW / 1 LOW). Assert exact dict shape including `active_by_trust`.
- [x] 2.2 Add a test asserting the invariant `active == sum(active_by_trust.values())` holds across a mixed finding set.
- [x] 2.3 In `tests/test_cli.py`, assert `--format json` output `counts` contains `active_by_trust` with `confirmed`/`review`/`low`, that it sums to `active`, and that sub-keys are present and zero when there are no active findings.
- [x] 2.4 In `tests/test_cli.py`, assert existing keys (`total`/`active`/`allowed`/`suppressed`) are unchanged and that `counts_by_category` / `counts_by_rule` still expose only `active`/`allowed`/`suppressed`.
- [x] 2.5 Add/confirm a test that `result-json` output is unchanged by this work (no `active_by_trust` leaks into the result-json summary).

## 3. Docs

- [x] 3.1 Update the JSON-output reference (USERMANUAL and/or `docs/design/ARCHITECTURE.md`) where the `counts` block is documented: add `active_by_trust`, state the invariant, and note that `active` is a rollup while the verdict lives in `tlp_level`.

## 4. Validation

- [x] 4.1 Run `ruff check` and `ruff format`.
- [x] 4.2 Run the test suite (`pytest`) and confirm green.
- [x] 4.3 Run `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache --format json` and visually confirm the `counts.active_by_trust` block appears, sums to `active`, and that the TLP classification is unchanged from before.
- [x] 4.4 Run `openspec validate report-active-by-trust-counts --strict` and confirm it passes.
