## MODIFIED Requirements

### Requirement: pre-dedup-finding-retention

The scan SHALL accept an opt-in request to retain the plugin-produced findings before cross-plugin deduplication, populating `ScanResult.pre_dedup_findings` when requested and leaving it empty otherwise.

Retention is opt-in rather than always-on because the retained list is a second copy of the entire finding set. Only allow-file cleanup needs it, and the TUI holds a `ScanResult` for a whole session.

The retained set SHALL be the findings as the plugins produced them — after the same-plugin deduplication that precedes the cross-plugin pass, and before cross-plugin deduplication, confidence adjustment, allow-list resolution, and confidence filtering.

One kind of plugin-produced finding SHALL NOT be retained: a finding that a suppression list suppressed (`confidence-determines-trust` in `pipeline-classification`). For allow-file cleanup a value such a list matches produces no finding, exactly as when the plugin discarded it, so an allow entry that covers only that value is stale as before.

#### Scenario: retention requested populates the field

- GIVEN two plugins report the same matched value at the same file and line with different rule identifiers
- WHEN a scan runs with pre-deduplication retention requested
- THEN `pre_dedup_findings` contains both findings
- AND `findings` contains only the higher-confidence one

#### Scenario: retention not requested leaves the field empty

- WHEN a scan runs without pre-deduplication retention requested
- THEN `pre_dedup_findings` is empty

#### Scenario: retention does not change the reported findings

- GIVEN any repository
- WHEN a scan runs with and without retention requested
- THEN `findings`, `suppressed`, and the TLP level are identical in both

#### Scenario: a finding suppressed by a suppression list is not retained

- GIVEN a plugin returns one finding marked as suppressed by a suppression list and one unmarked finding
- WHEN a scan runs with pre-deduplication retention requested
- THEN `pre_dedup_findings` contains the unmarked finding only
- AND the marked finding is in `suppressed`
