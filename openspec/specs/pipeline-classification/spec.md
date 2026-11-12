# Pipeline: Classification

## Purpose

Determines the repository's Traffic Light Protocol (TLP) level based on scan findings. This is the core safety invariant of the system: the TLP level gates whether a repository is considered safe for AI tooling.

## Requirements

### Requirement: category-determines-tlp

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

Category and rule_id together map deterministically to a TLP level.
Confidence never changes a finding's TLP level.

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
### Requirement: confidence-determines-trust

The system SHALL assign trust level CONFIRMED when confidence >= high threshold.

The system SHALL assign trust level REVIEW when confidence >= medium threshold and < high threshold.

The system SHALL assign trust level LOW when confidence >= low threshold and < medium threshold.

The system SHALL assign trust level SUPPRESSED when confidence < low threshold.

Confidence is mapped to a trust level using configurable thresholds. Default thresholds: high = 0.8, medium = 0.6, low = 0.4.

#### Scenario: confidence at high threshold is CONFIRMED

- GIVEN a finding with confidence 0.80 and default thresholds
- WHEN trust level is assigned
- THEN the finding's trust level is CONFIRMED

#### Scenario: confidence between medium and high is REVIEW

- GIVEN a finding with confidence 0.70 and default thresholds
- WHEN trust level is assigned
- THEN the finding's trust level is REVIEW

#### Scenario: confidence at medium boundary is REVIEW

- GIVEN a finding with confidence 0.60 and default thresholds
- WHEN trust level is assigned
- THEN the finding's trust level is REVIEW

#### Scenario: confidence between low and medium is LOW

- GIVEN a finding with confidence 0.50 and default thresholds
- WHEN trust level is assigned
- THEN the finding's trust level is LOW

#### Scenario: confidence below low threshold is SUPPRESSED

- GIVEN a finding with confidence 0.30 and default thresholds
- WHEN trust level is assigned
- THEN the finding's trust level is SUPPRESSED

#### Scenario: custom thresholds override defaults

- GIVEN thresholds configured as high = 0.95, medium = 0.90, low = 0.40
- AND a finding with category SECRET and confidence 0.85
- WHEN trust level is assigned
- THEN the finding's trust level is LOW (below custom medium threshold)
- AND the finding does not affect TLP classification
### Requirement: worst-level-wins

The system SHALL compute repository TLP as the worst level among all participating findings, where RED > AMBER > GREEN.

The repository TLP level is the most restrictive level across all participating findings.

#### Scenario: RED and AMBER findings together

- GIVEN a CONFIRMED INFRASTRUCTURE finding (natural TLP AMBER)
- AND a CONFIRMED SECRET finding (natural TLP RED)
- WHEN classification runs
- THEN the repository TLP is RED

#### Scenario: all AMBER combinations

- GIVEN the _worst_tlp function applied to AMBER and AMBER
- THEN the result is AMBER
### Requirement: low-findings-excluded

The system SHALL exclude LOW trust level findings from TLP classification. The `_classify()` method explicitly skips findings with `TrustLevel.LOW` by checking their trust level.

The system SHALL exclude SUPPRESSED findings from TLP classification. SUPPRESSED findings are hidden by default and only shown with explicit opt-in. SUPPRESSED findings are normally removed by `_filter_by_confidence()` before `_classify()` runs (they are placed in a separate `suppressed` list and not passed in). As a defensive guard, `_classify()` also explicitly skips findings with `TrustLevel.SUPPRESSED`, so the classifier remains correct regardless of caller.

Findings with trust level LOW or SUPPRESSED do not participate in TLP classification.

The system SHALL raise an error when `_classify()` receives a finding with no trust level assigned (`trust_level=None`). Trust levels are assigned by `_filter_by_confidence()`; a finding reaching classification without one means its confidence was never evaluated, and silently classifying it by category alone could flip the TLP verdict without any audit trail. Failing loudly surfaces the broken caller instead of producing a wrong classification.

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

#### Scenario: finding without a trust level raises

- GIVEN a finding with `trust_level=None` (never passed through `_filter_by_confidence()`)
- WHEN `_classify()` is invoked on it directly
- THEN an error is raised identifying the finding, instead of the finding silently participating in classification
### Requirement: allowed-findings-excluded

The system SHALL exclude allow-listed findings from TLP classification.

Findings that have been allow-listed do not participate in TLP classification, regardless of their category or confidence.

#### Scenario: allowed SECRET does not trigger RED

- GIVEN a CONFIRMED SECRET finding that is allow-listed with justification
- WHEN classification runs
- THEN the repository TLP is GREEN

#### Scenario: allowed findings are filtered before classification

- GIVEN a CONFIRMED SECRET finding that is allow-listed with justification
- WHEN classification runs
- THEN the repository TLP is GREEN
- Note: mixed allowed + active scenarios are covered by the classification helper which filters allowed findings before calling _classify
### Requirement: green-when-clean

The system SHALL classify a repository as GREEN when no findings exist.

The system SHALL classify a repository as GREEN when all findings are allow-listed.

The system SHALL classify a repository as GREEN when all findings have trust level LOW or SUPPRESSED.

A repository is GREEN when no findings affect classification.

#### Scenario: no findings

- GIVEN a scan that produces zero findings
- WHEN classification runs
- THEN the repository TLP is GREEN

#### Scenario: all findings allowed or below threshold

- GIVEN all findings are either allow-listed or have trust level LOW/SUPPRESSED
- WHEN classification runs
- THEN the repository TLP is GREEN
- Note: covered by allowed-findings-excluded and low-findings-excluded requirement tests
### Requirement: trust-level-display

The system SHALL apply the natural TLP level for REVIEW findings (they participate in classification).

The system SHALL flag REVIEW findings for human verification in reports. "Flagged for review" means the Trust column displays the label "REVIEW" -- there is no separate boolean flag or `[needs review]` tag. The trust level value itself communicates the review requirement.

REVIEW findings participate in classification but are flagged for human verification. This is informational — it does not create a separate TLP tier.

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
