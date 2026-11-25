## MODIFIED Requirements

### Requirement: plugin-configuration

The system SHALL accept configuration via the configure() method.

The system SHALL use default values when no configuration is provided.

The system SHALL expose config_schema() returning ConfigOption for: pii_dataset_threshold, name_confidence, name_ambiguous_confidence, address_confidence, address_ambiguous_confidence, dob_confidence, max_file_size, sibling_boost_per_key, sibling_boost_cap, false_positive_hints.

The system SHALL skip files larger than max_file_size (default 16 MB).

The system SHALL skip binary files (see `binary-detection` in `shared-fileutil`).

All confidence values, the pii_dataset threshold, max_file_size, and sibling boost parameters are configurable via .zeppelin.toml. The plugin exposes a config_schema() for TUI rendering.

#### Scenario: custom confidence values applied

- GIVEN configuration name_confidence=0.80
- AND a CSV with header "first_name" and value "Alice"
- WHEN the plugin scans
- THEN findings have confidence 0.80

#### Scenario: oversized file skipped

- GIVEN max_file_size configured to 20 bytes
- AND a CSV file larger than 20 bytes
- WHEN the plugin scans
- THEN no findings are produced

#### Scenario: binary file skipped

- GIVEN a binary file named "data.csv"
- WHEN the plugin scans
- THEN no findings are produced

#### Scenario: UTF-16 CSV is scanned

- GIVEN a CSV saved as UTF-16 with header "first_name,last_name" and one data row
- WHEN the plugin scans
- THEN findings are produced for both columns, on line 2
