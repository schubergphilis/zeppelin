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

#### Rule: a finding suppressed by a suppression list

The four rules above apply to the findings that reach confidence filtering. One kind of finding does not reach it.

A finding that a plugin marks as suppressed by one of its suppression lists (`plugin-public-metadata-keys` in `shared-plugin-system`) SHALL end in the scan result's suppressed list with trust level SUPPRESSED, whatever its confidence. It SHALL NOT be among the active or the allowed findings and MUST NOT affect the TLP level. Its option is named by the TOML path `plugins.<plugin>.<option>`.

A finding is marked when its metadata holds the boolean `true` under the key of a suppression list of the plugin that produced it: `suppress_placeholder_values` for `gitleaks`, `false_positive_hints` for `structured_pii`. Any other value under that key, and the key on a finding of another plugin, marks nothing: the finding stays an ordinary finding. A finding replayed from the scan cache is treated the same as a fresh one.

#### Rule: where a marked finding leaves the pipeline

A marked finding is taken out directly after plugin execution, before exact-ID deduplication (`pipeline-overview` in `pipeline-scanning`). It therefore takes part in no later stage: neither deduplication pass (it cannot displace another plugin's finding of the same value at the same place, whether or not the two share a rule id), context confidence adjustment, allow-list resolution or confidence filtering.

Marked findings with the same id are reduced to one, as exact-ID deduplication does for other findings. A marked finding whose id equals that of an unmarked finding — two plugins report the same rule for the same value at the same place, and only one of them has the value on a suppression list — is dropped: the unmarked finding reports that value, and an id stays unique across the findings and the suppressed list.

#### Rule: what counts a marked finding and what does not

- Every count of suppressed findings includes it: `counts`, the summary line and the machine outputs.
- It is not part of the retained pre-deduplication set (`pre-dedup-finding-retention` in `pipeline-scanning`) and is not looked at when an allow entry is judged stale, by `zeppelin clean` or by the allow-list management screen (`allow-list-mgmt-stale-definition` in `tui`). For those, a value a suppression list matches produces no finding, exactly as when the plugin discarded it; `cleanup-stale-requires-trustworthy-scan` in `pipeline-allow-cleanup` keeps its refusal for a hint the org layer contributes.
- The note of `zeppelin baseline` about findings below the confidence threshold counts only those, not marked findings: `--min-confidence` cannot include a marked finding.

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

#### Scenario: marked finding is suppressed whatever its confidence

- GIVEN a plugin that returns a marked finding of category SECRET with confidence 0.95 and no other finding
- WHEN the scan completes
- THEN the finding is in the suppressed list with trust level SUPPRESSED, the active findings are empty and the TLP level is GREEN

#### Scenario: another plugin's finding of the same value stays active

- GIVEN `gitleaks` returns a marked finding with rule `generic-api-key` and `secrets_regex` returns an unmarked finding with rule `hardcoded-secret` and a lower confidence for the same file, line and match
- WHEN the scan completes
- THEN the `secrets_regex` finding is active and the `gitleaks` finding is in the suppressed list

#### Scenario: another plugin's finding with the same rule id stays active

- GIVEN `gitleaks` returns a marked finding with rule `jwt` and confidence 0.85, and `secrets_regex` returns an unmarked finding with rule `jwt` and confidence 0.80 for the same file, line and match, so both have the same id
- WHEN the scan completes
- THEN the `secrets_regex` finding is active and the TLP level is RED
- AND the suppressed list holds no finding with that id

#### Scenario: two marked findings with the same id

- GIVEN a plugin returns the same marked finding twice
- WHEN the scan completes
- THEN the suppressed list holds it once

#### Scenario: a value other than true marks nothing

- GIVEN a `gitleaks` finding whose metadata holds the text `"yes"` under `suppress_placeholder_values`
- WHEN the scan completes
- THEN the finding is active

#### Scenario: the key of another plugin marks nothing

- GIVEN a `regex_pii` finding whose metadata holds `true` under `suppress_placeholder_values`
- WHEN the scan completes
- THEN the finding is active

#### Scenario: an allow entry does not move a marked finding

- GIVEN a marked finding and a `.zeppelin-allow` entry that matches it
- WHEN the scan completes
- THEN the finding is in the suppressed list and the allowed count is 0

#### Scenario: an allow entry that covers only a marked finding is stale

- GIVEN a scan result whose only finding for a value is a marked finding in the suppressed list, and an allow entry for that value
- WHEN the allow-list management screen marks stale entries
- THEN the entry is marked stale

#### Scenario: marked finding replayed from the cache

- GIVEN a repository scanned once so that a marked `structured_pii` finding is written to the cache
- WHEN it is scanned again and the plugin is served from the cache
- THEN the finding is in the suppressed list again and the active findings are the same

#### Scenario: baseline note leaves marked findings out

- GIVEN a repository whose scan has one finding below the low threshold and one marked finding
- WHEN the user runs `zeppelin baseline --reason "initial baseline"`
- THEN the note says 1 low-confidence finding was not baselined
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

### Requirement: secret-line-masking

The system SHALL flag every finding that may be a piece of a RED finding, so that reports mask it completely (`shared-data-models` / `redacted-match-display`). Within one file and commit a finding SHALL be flagged when it is reported where a RED finding is (rule "same line") or shares its text (rule "same text"). The flag SHALL change masking only: the finding is still reported, with its own category, confidence, trust level and TLP level.

#### Rule: same line

A finding SHALL be flagged when a RED finding of its file and commit has the same line number, or when either of the two has no line number.

A detector that reads a credential on its own terms reports a piece of it under another category: a host-shaped or address-shaped run of characters inside a password. Masked as what it claims to be, that finding would print a prefix of the password. A finding carries no column, so the line is the finest position on which two findings can be compared; a finding without a line number can be anywhere in its file. This rule does not depend on what a detector took for the match, which matters because a piece is reported separately exactly when a detector cut the credential in the wrong place.

#### Rule: same text

A finding SHALL also be flagged when its match is contained in the match of a RED finding of its file and commit, or contains it, whatever the line numbers. An empty match shares no text.

Plugins do not number lines alike: a lone carriage return (or form feed, U+0085, U+2028) starts a line for the plugins that split the text into lines and not for those that count line feeds, and a CSV record that spans lines is one row. A piece of a credential can therefore carry another line number than the credential. The price is that a very short credential (a one-character password) flags every finding of its file whose match holds that character.

#### Rule: when the flag is set

The flag SHALL be computed on every scan from everything the plugins returned, fresh or replayed from the cache, before any finding is dropped. A RED finding therefore counts whether it ends up active, allow-listed or suppressed. The flag SHALL NOT be stored in the scan cache and SHALL NOT appear in any output; its only effect is the masked match. Each finding is compared with the RED findings of its own file only.

#### Boundary: what this does not cover

- A credential that no detector reports as RED. A piece of it reported under another category keeps the prefix of its own category (at most four characters, at most a quarter). A scheme-less `user:password@host` is the known case: the password and host are reported as an e-mail address. So is a commented-out line of a `.netrc` file (`# old`, a lone carriage return, then `machine ... password X@host`): the file's parser skips it as a comment, no RED finding is reported on that line, and the `email` finding on `X@host` keeps its prefix.
- A copy of only the password part of a larger RED match, on another line. The same-text rule compares whole match texts. Where the RED match is the bare password (`.pgpass`, `.netrc` / `.authinfo`, a Docker `config.json`), a finding that holds the password holds the match. Where it is more than the password (the whole URL for `connection-string`, `key = "value"` for `hardcoded-secret`), a finding on another line that holds just the password neither is inside that match nor holds it, and keeps its prefix: with `postgres://svc:6jQJy@db-77.corp.exampleco.internal/app` on line 1 and `reuse 6jQJy@kxqz.corp.exampleco.internal` on line 2, the `email` finding on line 2 is shown as "6jQJ" and asterisks.
- A piece that neither rule reaches for another reason: reported under another line number than the RED finding *and* not inside its match, nor holding it. That takes a detector that cut the credential short, in a file where the plugins number lines differently, or a credential that continues on a following line (a private key block, a value continued over several lines).
- The same value in another file, or in another commit of the same file.

Text that a plugin logs before it is a finding is not a gap of this requirement: it is logged as asterisks only (`shared-data-models` / `redacted-match-display`).

#### Scenario: host-shaped piece of a password

- GIVEN a line holding "amqp://svc:Zq8rT@corp.midsynth.internal>Kx7Lm2@mq-01.corp.exampleco.internal:5672/vhost", reported as a `connection-string` SECRET, with "corp.midsynth.internal" reported on the same line as an `internal-hostname` INFRASTRUCTURE finding
- WHEN the scan result is printed in any format
- THEN the `internal-hostname` finding is reported as INFRASTRUCTURE with `match_redacted` of twenty-two asterisks and `match_length` 22
- AND so is the real host of that URL, with twenty-nine asterisks

#### Scenario: finding on another line

- GIVEN a SECRET finding on line 1 of a file and an e-mail address reported on line 4 of the same file
- WHEN the scan result is printed
- THEN the e-mail address keeps its visible prefix

#### Scenario: credential without a line number

- GIVEN a SECRET finding without a line number (a password decoded from a Docker `config.json`) and a finding on line 6 of the same file
- WHEN the scan result is printed
- THEN the finding on line 6 shows no character of its match

#### Scenario: allow-listed or suppressed credential still counts

- GIVEN a SECRET finding that is allow-listed, or below the low confidence threshold, and another finding on its line
- WHEN the scan result is printed
- THEN the other finding shows no character of its match

#### Scenario: piece reported under another line number

- GIVEN a `.pgpass` file whose second line ends in a lone carriage return followed by a comment, and whose next line holds the password "Wq8vKzQj@vault.corp.exampleco.internal", so that the password is reported on line 3 and "vault.corp.exampleco.internal" and the password itself, as an e-mail address, on line 2
- WHEN the scan result is printed in any format
- THEN the `internal-hostname` and `email` findings on line 2 show no character of their match
- AND the real host of that line, reported on line 2 as well, keeps its visible prefix

#### Scenario: structured finding with the text of a credential

- GIVEN a CSV file in which a record spans two lines and a later `address` cell holds a credentialed URL, reported as a `connection-string` on its line and as a `column-inferred-address` on its row number
- WHEN the scan result is printed
- THEN the `column-inferred-address` finding shows no character of its match

#### Scenario: cached run

- GIVEN a repository scanned once without the cache and once writing it
- WHEN it is scanned again from the cache
- THEN every finding has the same `match_redacted` in all three runs
