## ADDED Requirements

### Requirement: scan-results-narrowing-line

The scan results screen SHALL show one line above the findings table when the scan was narrowed by the repository's configuration (`scan-result-narrowing` in `shared-data-models`), with the wording of the CLI line without its `--verbose` hint. The line SHALL NOT be shown when nothing was narrowed. It is informational: it is not styled as a warning and SHALL NOT change the displayed TLP level, the finding counts, or any interaction.

#### Scenario: line shown

- GIVEN a scan result whose narrowing has two options, 12 files excluded and one plugin switched off
- WHEN the results screen is displayed
- THEN a line reads `Scan narrowed by 2 settings of .zeppelin.toml: 12 files excluded, 1 plugin off`, without the `--verbose` hint

#### Scenario: no line when nothing was narrowed

- GIVEN a scan result with an empty narrowing
- WHEN the results screen is displayed
- THEN no such line is rendered

#### Scenario: line shown without findings

- GIVEN a scan result with no findings whose narrowing has one option and one file excluded
- WHEN the results screen is displayed
- THEN the line reads `Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded` and the TLP level shown is GREEN

#### Scenario: line next to the other notes

- GIVEN a scan result with skipped plugins, files that were not read and a non-empty narrowing
- WHEN the results screen is displayed
- THEN the skipped-plugins banner, the scan-narrowing line and the files-not-read line are all shown above the findings table
