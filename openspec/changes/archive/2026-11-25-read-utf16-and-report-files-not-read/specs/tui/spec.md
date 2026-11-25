## ADDED Requirements

### Requirement: scan-results-files-not-read-line

The scan results screen SHALL show one line above the findings table when the scan result lists files that were not read, with the wording of the CLI line without its `--verbose` hint (for example `3 files not read: 2 binary, 1 over the size limit`). The line SHALL NOT be shown when every file was read. It is informational: it is not styled as a warning and SHALL NOT change the displayed TLP level, the finding counts, or any interaction.

#### Scenario: line shown

- GIVEN a scan result that lists two binary files and one file over a size limit
- WHEN the results screen is displayed
- THEN a line reads `3 files not read: 2 binary, 1 over the size limit`

#### Scenario: no line when every file was read

- GIVEN a scan result with an empty list of files that were not read
- WHEN the results screen is displayed
- THEN no such line is rendered

#### Scenario: line shown without findings

- GIVEN a scan result with no findings that lists one binary file
- WHEN the results screen is displayed
- THEN the line reads `1 file not read: 1 binary` and the TLP level shown is GREEN
