## MODIFIED Requirements

### Requirement: scan-result-counts

The system SHALL provide a computed property returning a dictionary with keys "total", "active", "active_by_trust", "allowed", and "suppressed", where:
- "total" is the count of all findings (both active and allowed)
- "active" is the count of non-allowed findings
- "active_by_trust" is a nested object with integer sub-keys "confirmed", "review", and "low" — the count of active findings at each trust level. SUPPRESSED findings are not active and SHALL NOT be counted here. The sub-keys SHALL always be present, even when zero.
- "allowed" is the count of allowed findings
- "suppressed" is the count of suppressed findings (separate list)

The invariant `active == active_by_trust["confirmed"] + active_by_trust["review"] + active_by_trust["low"]` SHALL always hold. "active_by_trust" SHALL be ordered immediately after "active" so the parent→child relationship is evident in serialized (insertion-ordered) output.

#### Scenario: mixed counts

- GIVEN a ScanResult with 1 active CONFIRMED finding, 1 allowed finding, and 1 suppressed finding
- WHEN counts is accessed
- THEN the result is {"total": 2, "active": 1, "active_by_trust": {"confirmed": 1, "review": 0, "low": 0}, "allowed": 1, "suppressed": 1}

#### Scenario: empty result

- GIVEN a ScanResult with no findings and no suppressed
- WHEN counts is accessed
- THEN the result is {"total": 0, "active": 0, "active_by_trust": {"confirmed": 0, "review": 0, "low": 0}, "allowed": 0, "suppressed": 0}

#### Scenario: only suppressed findings

- GIVEN a ScanResult with no findings but 3 suppressed findings
- WHEN counts is accessed
- THEN the result is {"total": 0, "active": 0, "active_by_trust": {"confirmed": 0, "review": 0, "low": 0}, "allowed": 0, "suppressed": 3}

#### Scenario: active findings broken down by trust level

- GIVEN a ScanResult with 2 active CONFIRMED findings, 1 active REVIEW finding, and 1 active LOW finding
- WHEN counts is accessed
- THEN "active" is 4
- AND "active_by_trust" is {"confirmed": 2, "review": 1, "low": 1}
- AND "active" equals the sum of the "active_by_trust" sub-key values
