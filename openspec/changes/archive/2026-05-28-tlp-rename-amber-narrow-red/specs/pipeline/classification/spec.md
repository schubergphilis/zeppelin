## MODIFIED Requirements

### Requirement: category-determines-tlp

Category and rule_id together map deterministically to a TLP level.
Confidence never changes a finding's TLP level.

The system SHALL assign TLP RED to findings with category SECRET
(credentials, tokens, private keys, connection strings, etc.).

The system SHALL assign TLP RED to PII findings whose rule_id identifies
cardholder PAN data (PCI). The PCI rule_id set is `credit_card`,
`creditcard`, `cc_number`, `cc_num`. These are matched by suffix so
structured-PII variants such as `column-inferred-credit_card` or
`key-inferred-cc_num` are also recognised.

The system SHALL assign TLP AMBER to all other findings — non-PCI PII
(names, emails, BSN, SSN, phone, IBAN, bank-account, etc.),
INFRASTRUCTURE, and CUSTOM.

#### Scenario: SECRET finding maps to RED

- GIVEN a finding with category SECRET and confidence 0.85
- WHEN classification runs
- THEN the finding's natural TLP level is RED

#### Scenario: PII finding with PCI rule_id maps to RED

- GIVEN a finding with category PII, rule_id `credit_card`, and confidence 0.65
- WHEN classification runs
- THEN the finding's natural TLP level is RED

#### Scenario: PII finding with PCI-suffixed rule_id maps to RED

- GIVEN a finding with category PII, rule_id `column-inferred-credit_card`, and confidence 0.85
- WHEN classification runs
- THEN the finding's natural TLP level is RED

#### Scenario: PII finding without PCI rule_id maps to AMBER

- GIVEN a finding with category PII, rule_id `bsn`, and confidence 0.95
- WHEN classification runs
- THEN the finding's natural TLP level is AMBER

#### Scenario: IBAN finding maps to AMBER

- GIVEN a finding with category PII, rule_id `iban`, and confidence 0.95
- WHEN classification runs
- THEN the finding's natural TLP level is AMBER
- Note: IBAN / bank-account identifiers are sensitive but are outside PCI scope (which covers cardholder PAN data only).

#### Scenario: INFRASTRUCTURE finding maps to AMBER

- GIVEN a finding with category INFRASTRUCTURE and confidence 0.90
- WHEN classification runs
- THEN the finding's natural TLP level is AMBER

#### Scenario: CUSTOM finding maps to AMBER

- GIVEN a finding with category CUSTOM and confidence 0.80
- WHEN classification runs
- THEN the finding's natural TLP level is AMBER

#### Scenario: REVIEW-confidence SECRET is still RED

- GIVEN a finding with category SECRET and confidence 0.75 (REVIEW trust)
- WHEN classification runs
- THEN the finding's natural TLP level is RED, not AMBER
- Note: covered by trust-level-display requirement tests

### Requirement: worst-level-wins

The repository TLP level is the most restrictive level across all participating findings.

The system SHALL compute repository TLP as the worst level among all participating findings, where RED > AMBER > GREEN.

#### Scenario: RED and AMBER findings together

- GIVEN a CONFIRMED INFRASTRUCTURE finding (natural TLP AMBER)
- AND a CONFIRMED SECRET finding (natural TLP RED)
- WHEN classification runs
- THEN the repository TLP is RED

#### Scenario: all AMBER combinations

- GIVEN the _worst_tlp function applied to AMBER and AMBER
- THEN the result is AMBER

### Requirement: low-findings-excluded

Findings with trust level LOW or SUPPRESSED do not participate in TLP classification.

The system SHALL exclude LOW trust level findings from TLP classification. The `_classify()` method explicitly skips findings with `TrustLevel.LOW` by checking their trust level.

The system SHALL exclude SUPPRESSED findings from TLP classification. SUPPRESSED findings are hidden by default and only shown with explicit opt-in. SUPPRESSED findings are normally removed by `_filter_by_confidence()` before `_classify()` runs (they are placed in a separate `suppressed` list and not passed in). As a defensive guard, `_classify()` also explicitly skips findings with `TrustLevel.SUPPRESSED`, so the classifier remains correct regardless of caller.

#### Scenario: LOW SECRET does not trigger RED

- GIVEN a finding with category SECRET, confidence 0.50, and default thresholds
- WHEN classification runs
- THEN the finding's trust level is LOW
- AND the repository TLP is GREEN (the finding does not participate)

#### Scenario: SUPPRESSED PII does not trigger RED

- GIVEN a finding with category PII and confidence 0.30
- WHEN classification runs
- THEN the finding's trust level is SUPPRESSED
- AND the repository TLP is GREEN

#### Scenario: LOW finding alongside CONFIRMED finding

- GIVEN a LOW trust level SECRET finding (confidence 0.50)
- AND a CONFIRMED INFRASTRUCTURE finding (confidence 0.85)
- WHEN classification runs
- THEN the repository TLP is AMBER (only the INFRASTRUCTURE finding participates)

### Requirement: trust-level-display

REVIEW findings participate in classification but are flagged for human verification. This is informational — it does not create a separate TLP tier.

The system SHALL apply the natural TLP level for REVIEW findings (they participate in classification).

The system SHALL flag REVIEW findings for human verification in reports. "Flagged for review" means the Trust column displays the label "REVIEW" -- there is no separate boolean flag or `[needs review]` tag. The trust level value itself communicates the review requirement.

#### Scenario: REVIEW SECRET triggers RED

- GIVEN a finding with category SECRET and confidence 0.70 (REVIEW at default thresholds)
- WHEN classification runs
- THEN the repository TLP is RED
- AND the finding is flagged for human review

#### Scenario: REVIEW INFRASTRUCTURE triggers AMBER

- GIVEN a finding with category INFRASTRUCTURE and confidence 0.65 (REVIEW at default thresholds)
- WHEN classification runs
- THEN the repository TLP is AMBER
- AND the finding is flagged for human review

#### Known tradeoff: REVIEW findings may be false positives

REVIEW findings affect TLP classification even though they need human verification. This means a false positive at REVIEW confidence can cause an overly restrictive TLP level. This is by design: when in doubt, flag it. A false positive that a human can dismiss is better than a false negative that nobody sees.
