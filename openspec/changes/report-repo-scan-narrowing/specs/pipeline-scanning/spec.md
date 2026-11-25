## ADDED Requirements

### Requirement: option-suppressed-findings

A finding that a plugin marks as suppressed by one of its suppression lists (`plugin-public-metadata-keys` in `shared-plugin-system`) SHALL end in the scan result's suppressed list with trust level SUPPRESSED, whatever its confidence. It SHALL NOT be among the active or the allowed findings and MUST NOT affect the TLP level. Its option is named by the TOML path `plugins.<plugin>.<option>`.

#### Rule: where it leaves the pipeline

Such a finding is taken out after exact-ID deduplication and CSV column assignment and before cross-plugin deduplication. It therefore does not take part in cross-plugin deduplication (it cannot displace another plugin's finding of the same value at the same place), context confidence adjustment, allow-list resolution or confidence filtering. `confidence-determines-trust` in `pipeline-classification` applies to the findings that reach confidence filtering.

#### Rule: how it is recognised

A finding is marked when its metadata holds the boolean `true` under the key of a suppression list of the plugin that produced it: `suppress_placeholder_values` for `gitleaks`, `false_positive_hints` for `structured_pii`. Any other value under that key, and the key on a finding of another plugin, marks nothing: the finding stays an ordinary finding.

#### Rule: retained set and cache

The retained pre-deduplication set (`pre-dedup-finding-retention`) includes these findings, as it includes findings below the confidence thresholds. A finding replayed from the scan cache is treated the same as a fresh one.

#### Scenario: suppressed whatever its confidence

- GIVEN a plugin that returns a marked finding of category SECRET with confidence 0.95 and no other finding
- WHEN the scan completes
- THEN the finding is in the suppressed list with trust level SUPPRESSED, the active findings are empty and the TLP level is GREEN

#### Scenario: another plugin's finding of the same value stays active

- GIVEN `gitleaks` returns a marked finding and `secrets_regex` returns an unmarked finding with a lower confidence for the same file, line and match
- WHEN the scan completes
- THEN the `secrets_regex` finding is active and the `gitleaks` finding is in the suppressed list

#### Scenario: a value other than true marks nothing

- GIVEN a `gitleaks` finding whose metadata holds the text `"yes"` under `suppress_placeholder_values`
- WHEN the scan completes
- THEN the finding is active

#### Scenario: the key of another plugin marks nothing

- GIVEN a `regex_pii` finding whose metadata holds `true` under `suppress_placeholder_values`
- WHEN the scan completes
- THEN the finding is active

#### Scenario: an allow entry does not move it

- GIVEN a marked finding and a `.zeppelin-allow` entry that matches it
- WHEN the scan completes
- THEN the finding is in the suppressed list and the allowed count is 0

#### Scenario: retained before deduplication

- GIVEN a scanner asked to retain the pre-deduplication set, and a plugin that returns a marked finding
- WHEN the scan completes
- THEN the retained set holds the finding

#### Scenario: replayed from the cache

- GIVEN a repository scanned once so that a marked `structured_pii` finding is written to the cache
- WHEN it is scanned again and the plugin is served from the cache
- THEN the finding is in the suppressed list again and the active findings are the same
