## MODIFIED Requirements

### Requirement: exact-id-dedup

The system SHALL remove findings with duplicate IDs, keeping the finding with the highest confidence for each ID.

When duplicates differ in natural TLP level, the system SHALL keep the highest-confidence finding of the highest level, and that of a lower level only if its confidence is higher than every kept finding's. A non-secret with a higher confidence (from another plugin or a forged cache entry) thus never turns RED into AMBER.

#### Scenario: duplicate ID keeps highest confidence

- GIVEN two findings with the same rule_id, file_path, line_number, and match
- AND finding A has confidence 0.95 and finding B has confidence 0.85
- WHEN exact-ID deduplication runs
- THEN only finding A (confidence 0.95) is retained

#### Scenario: higher-confidence non-secret does not hide a secret

- GIVEN a SECRET finding with confidence 0.9 and a PII finding with confidence 1.0 sharing one ID
- WHEN exact-ID deduplication runs
- THEN both findings are retained
- AND with the PII finding at confidence 0.8 instead, only the SECRET finding is retained

#### Scenario: different files are not duplicates

- GIVEN two findings with the same rule_id, line_number, and match
- BUT different file_path values
- WHEN exact-ID deduplication runs
- THEN both findings are retained

#### Scenario: single finding passes through

- GIVEN a single finding with no duplicates
- WHEN exact-ID deduplication runs
- THEN the finding is retained unchanged

#### Scenario: empty input produces empty output

- GIVEN zero findings
- WHEN exact-ID deduplication runs
- THEN zero findings are returned

### Requirement: cross-plugin-dedup

The system SHALL group findings by (file_path, line_number, match, csv_column_index) and keep only the highest-confidence finding per group, except that a finding of a higher natural TLP level is never hidden, exactly as in `exact-id-dedup`.

The system SHALL NOT group findings with line_number=None — they are always treated as unique.

When different plugins detect the same match value at the same location (file, line, match text, CSV column), only the highest-confidence finding survives. This prevents duplicate reporting when multiple plugins overlap (e.g., regex_pii and presidio both detect the same email).

#### Scenario: same email from two plugins keeps best

- GIVEN finding A from plugin regex_pii with confidence 0.85 at app.py:10 matching "a@b.com"
- AND finding B from plugin presidio with confidence 0.95 at app.py:10 matching "a@b.com"
- WHEN cross-plugin dedup runs
- THEN only finding B (confidence 0.95) is retained

#### Scenario: different match values on same line both kept

- GIVEN a BSN finding, an IBAN finding, an email finding, and a phone finding all on dump.sql:29
- AND each has a different match value
- WHEN cross-plugin dedup runs
- THEN all four findings are retained

#### Scenario: different categories same match deduplicates

- GIVEN finding A with category PII and confidence 0.85 matching "a@b.com" at app.py:10
- AND finding B with category SECRET and confidence 0.95 matching "a@b.com" at app.py:10
- WHEN cross-plugin dedup runs
- THEN only finding B (confidence 0.95) is retained because the grouping key is (file, line, match, csv_column) not category

#### Scenario: higher-confidence PII keeps the secret beside it

- GIVEN a SECRET finding from gitleaks with confidence 0.7 at app.py:10 matching "a@b.com"
- AND PII findings from regex_pii (0.95) and presidio (0.9) with the same location and match
- WHEN cross-plugin dedup runs
- THEN the gitleaks and regex_pii findings are retained and the presidio finding is dropped

#### Scenario: same line different files not grouped

- GIVEN finding A in a.py:5 matching "a@b.com"
- AND finding B in b.py:5 matching "a@b.com"
- WHEN cross-plugin dedup runs
- THEN both findings are retained

#### Scenario: None line numbers never grouped

- GIVEN finding A with line_number=None matching "a@b.com" in app.py
- AND finding B with line_number=None matching "a@b.com" in app.py
- WHEN cross-plugin dedup runs
- THEN both findings are retained (never grouped)

#### Scenario: single finding passes through

- GIVEN a single finding with no overlapping findings
- WHEN cross-plugin dedup runs
- THEN the finding is retained unchanged
