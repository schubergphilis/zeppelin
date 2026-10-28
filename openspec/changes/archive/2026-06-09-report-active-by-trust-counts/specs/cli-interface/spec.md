## ADDED Requirements

### Requirement: json-active-by-trust

When `--format json` is used, the top-level `counts` block SHALL include a nested object `active_by_trust` with integer sub-keys `confirmed`, `review`, and `low`, counting active (non-allowed, non-suppressed) findings by trust level. The `active` value SHALL remain the rollup total of all active findings, and the invariant `active == active_by_trust.confirmed + active_by_trust.review + active_by_trust.low` SHALL hold. `active_by_trust` SHALL be emitted immediately after `active` within the `counts` block. The three sub-keys SHALL always be present, even when their value is zero.

This breakdown is additive and applies only to the standard JSON `counts` block. The `counts_by_category` and `counts_by_rule` aggregation blocks SHALL retain their existing `active` / `allowed` / `suppressed` structure unchanged, and the `result-json` format SHALL be unaffected.

#### Scenario: counts includes active_by_trust that sums to active

- GIVEN a scan with 2 active CONFIRMED findings, 1 active REVIEW finding, and 1 active LOW finding
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts.active` is 4
- AND `counts.active_by_trust` is `{"confirmed": 2, "review": 1, "low": 1}`
- AND `counts.active` equals the sum of the `counts.active_by_trust` sub-key values

#### Scenario: active_by_trust sub-keys present and zero when no active findings

- GIVEN a scan with no active findings
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts.active_by_trust` is `{"confirmed": 0, "review": 0, "low": 0}`

#### Scenario: existing JSON keys are unchanged

- GIVEN any scan result
- WHEN the user runs `zeppelin scan --format json`
- THEN `counts` still contains the integer keys `total`, `active`, `allowed`, and `suppressed` with their existing meanings
- AND `counts_by_category` and `counts_by_rule` still contain only `active`, `allowed`, and `suppressed` sub-keys
