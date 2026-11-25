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

### Requirement: pipeline-overview

The system SHALL execute the pipeline in this order:

1. **File discovery** -- walk the scan root, apply exclude patterns (this spec: file-discovery)
2. **Plugin execution** -- load enabled plugins, execute sequentially, collect raw findings (this spec: plugin-loading, sequential-execution; cache: `pipeline-cache/spec.md`)
3. **Suppression-list separation** -- set aside the findings a plugin marked as suppressed by one of its suppression lists; they take part in no later stage and are added to the suppressed findings (`pipeline-classification/spec.md`: confidence-determines-trust)
4. **Exact-ID deduplication** -- collapse identical findings, keep highest confidence (`pipeline-deduplication/spec.md`)
5. **CSV column assignment** -- assign csv_column_index to findings in CSV files (`pipeline-deduplication/spec.md`)
6. **Cross-plugin deduplication** -- collapse same-location same-match findings across plugins (`pipeline-deduplication/spec.md`)
7. **Context confidence adjustment** -- structured lowering, file-type adjustment, co-occurrence boosting, test flagging (`pipeline-context-adjustment/spec.md`)
8. **Allow-list resolution** -- apply .zeppelin-allow entries and inline comments (`pipeline-allow-list/spec.md`)
9. **Confidence filtering** -- assign trust levels, split active vs suppressed (`pipeline-classification/spec.md`)
10. **TLP classification** -- compute repository TLP level from participating findings (`pipeline-classification/spec.md`)

The scanning pipeline executes a fixed sequence of stages. Each stage has a dedicated spec; this requirement documents the end-to-end order and links to those specs.

#### Scenario: full pipeline produces classified result

- GIVEN a scan root with files, plugins, and configuration
- WHEN the scan completes
- THEN the result contains a TLP level, active findings (with trust levels assigned), and suppressed findings

#### Scenario: a marked finding skips the later stages

- GIVEN a plugin returns a finding marked as suppressed by one of its suppression lists
- WHEN the scan completes
- THEN the finding is among the suppressed findings and was not deduplicated against, adjusted, allow-listed or classified
