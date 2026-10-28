# Delta: tui

## ADDED Requirements

### Requirement: scan-results-skipped-plugins-banner

The scan results screen SHALL display a single-line warning banner when `ScanResult.plugins_skipped` is non-empty, rendered above the findings table.

The banner SHALL name every skipped plugin with the same human-readable reasons as the CLI warning line (e.g. `⚠ 1 plugin did not run: presidio_pii (disabled by configuration)`).

The banner SHALL NOT be displayed when no plugins were skipped. The banner is informational only — it SHALL NOT change the displayed TLP level, finding counts, or any interaction.

#### Scenario: banner shown for disabled plugin

- GIVEN an interactive scan where configuration disables default-enabled plugin "presidio_pii"
- WHEN the results screen is displayed
- THEN a warning banner names "presidio_pii" with reason "disabled by configuration"
- AND the banner appears above the findings table

#### Scenario: no banner on a full scan

- GIVEN an interactive scan where all default-enabled plugins ran
- WHEN the results screen is displayed
- THEN no skipped-plugins banner is rendered

#### Scenario: banner does not alter results

- GIVEN a scan with skipped plugins and three active findings
- WHEN the results screen is displayed
- THEN the TLP level and finding counts are identical to what the same findings would show without skipped plugins
