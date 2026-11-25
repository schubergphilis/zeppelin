## MODIFIED Requirements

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
