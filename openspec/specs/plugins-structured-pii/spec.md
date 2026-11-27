# Plugins: Structured PII

## Purpose

Detects PII in structured data files (CSV, JSON, YAML) by classifying keys or column headers using a shared keyword registry. Generates findings for PII subtypes that regex-based scanning cannot catch: names, addresses, and dates of birth. Skips subtypes already handled by regex_pii (email, phone, national_id, financial).

## Requirements

### Requirement: csv-column-inferred-detection

The system SHALL classify CSV column headers using the keyword registry's exact_match_detail.

The system SHALL produce a column-inferred-name finding for each plausible value in a column classified as name or name_ambiguous subtype.

The system SHALL produce a column-inferred-address finding for each plausible value in a column classified as address, address_ambiguous, or address_postal subtype.

The system SHALL produce a column-inferred-dob finding for each plausible value in a column classified as dob subtype.

The system SHALL NOT produce findings for columns classified as email, phone, national_id, or financial subtypes.

The system SHALL NOT produce findings for columns classified as general subtype (insufficient signal).

The system SHALL set category=PII, severity=HIGH for name findings and severity=MEDIUM for address and dob findings.

The system SHALL set csv_column_index on each CSV finding to the 0-based column index.

The system SHALL set line_number to the 1-based data row number (header is line 1, first data row is line 2).

Column headers in CSV files are classified via the keyword registry. Each data row cell in a classified column produces a finding. Rule IDs: column-inferred-name, column-inferred-address, column-inferred-dob. Subtypes handled by regex_pii (email, phone, national_id, financial) and insufficient-signal subtypes (general) are skipped.

#### Scenario: name columns detected

- GIVEN a CSV file with headers "firstName,lastName,email"
- AND a data row "Jan,de Vries,jan@test.nl"
- WHEN the plugin scans
- THEN column-inferred-name findings are produced for columns 0 and 1
- AND no finding is produced for column 2 (email handled by regex_pii)

#### Scenario: address columns detected

- GIVEN a CSV file with headers "streetAddress,city,zipCode"
- AND a data row "Keizersgracht 123,Amsterdam,1017 AB"
- WHEN the plugin scans
- THEN column-inferred-address findings are produced for all three columns

#### Scenario: dob column detected

- GIVEN a CSV file with headers "firstName,date_of_birth"
- AND a data row "Jan,1990-05-15"
- WHEN the plugin scans
- THEN a column-inferred-dob finding is produced for the date_of_birth column

#### Scenario: multiple data rows

- GIVEN a CSV file with header "first_name,id" and 3 data rows
- WHEN the plugin scans
- THEN 3 column-inferred-name findings are produced (one per row)

#### Scenario: camelCase headers normalized

- GIVEN a CSV file with header "firstName"
- WHEN the plugin scans
- THEN the header is recognized as name subtype (normalized to first_name)
### Requirement: json-key-inferred-detection

The system SHALL recursively walk all mappings in parsed JSON.

The system SHALL classify each string key using the keyword registry.

The system SHALL produce key-inferred-name findings for name and name_ambiguous subtypes.

The system SHALL produce key-inferred-address findings for address, address_ambiguous, and address_postal subtypes.

The system SHALL produce key-inferred-dob findings for dob subtypes.

The system SHALL NOT produce findings for email, phone, national_id, financial, or general subtypes.

The system SHALL set co_occurrence_applied=True in metadata for all JSON findings.

The system SHALL recover line numbers from raw text by searching for the key pattern.

The system SHALL handle minified JSON (all on one line).

The system SHALL return no findings and not crash on malformed JSON.

JSON files are parsed and all mappings (dicts) at any depth are examined. Keys are classified using the keyword registry. Rule IDs: key-inferred-name, key-inferred-address, key-inferred-dob.

#### Scenario: tabular JSON with PII keys

- GIVEN a JSON array `[{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl"}]`
- WHEN the plugin scans
- THEN key-inferred-name findings are produced for "Jan" and "de Vries"
- AND no finding is produced for the email value

#### Scenario: deeply nested mapping

- GIVEN JSON `{"level1": {"level2": {"level3": {"first_name": "Jan"}}}}`
- WHEN the plugin scans
- THEN a key-inferred-name finding is produced for "Jan"

#### Scenario: Dutch AFAS-style keys

- GIVEN JSON with keys "Voornaam", "Achternaam", "Geboortedatum", "Woonplaats"
- WHEN the plugin scans
- THEN key-inferred-name, key-inferred-name, key-inferred-dob, key-inferred-address findings are produced respectively
### Requirement: yaml-key-inferred-detection

The system SHALL parse YAML files using yaml.safe_load_all for multi-document support.

The system SHALL apply the same key classification and finding generation as JSON.

The system SHALL skip YAML files gracefully if pyyaml is not installed.

The system SHALL return no findings and not crash on malformed YAML.

YAML files are parsed identically to JSON. Multi-document YAML (--- separators) is supported via safe_load_all. Gracefully skips if pyyaml is not installed.

#### Scenario: simple YAML with PII keys

- GIVEN a YAML file with "first_name: Jan" and "last_name: de Vries"
- WHEN the plugin scans
- THEN key-inferred-name findings are produced

#### Scenario: nested YAML team directory

- GIVEN a YAML file with a members list containing first_name, last_name, email, phone, city, date_of_birth
- WHEN the plugin scans
- THEN key-inferred-name, key-inferred-address, and key-inferred-dob findings are produced
- AND email and phone values are not flagged
### Requirement: confidence-by-specificity

The system SHALL assign confidence 0.70 to name subtype (first_name, last_name, etc.).

The system SHALL assign confidence 0.35 to name_ambiguous subtype (just "name").

The system SHALL assign confidence 0.60 to address subtype (street, city, street_address, etc.).

The system SHALL assign confidence 0.20 to address_ambiguous subtype (just "address", "zip", "plz", "addr").

The system SHALL assign confidence 0.60 to address_postal subtype (zip_code, postal_code, postcode, zipcode).

The system SHALL assign confidence 0.65 to dob subtype (date_of_birth, birthday, etc.).

Base confidence varies by PII subtype specificity. More specific headers get higher confidence; ambiguous headers get lower confidence to reflect uncertainty.

#### Scenario: specific name header confidence

- GIVEN a CSV with header "first_name" and value "Alice"
- WHEN the plugin scans
- THEN confidence is 0.70

#### Scenario: ambiguous name header confidence

- GIVEN a JSON mapping `{"name": "Jan"}` with no siblings
- WHEN the plugin scans
- THEN confidence is 0.35

#### Scenario: address header confidence

- GIVEN a CSV with header "city" and value "Amsterdam"
- WHEN the plugin scans
- THEN confidence is 0.60

#### Scenario: ambiguous address header confidence

- GIVEN a CSV with header "address" and value "Keizersgracht 123"
- WHEN the plugin scans
- THEN confidence is 0.20

#### Scenario: address_postal header confidence

- GIVEN a CSV with header "postal_code" and value "1017 AB"
- WHEN the plugin scans
- THEN confidence is 0.60

#### Scenario: dob header confidence

- GIVEN a CSV with header "date_of_birth" and value "1985-11-22"
- WHEN the plugin scans
- THEN confidence is 0.65

#### Known tradeoff: address_ambiguous at 0.20

"address" could mean MAC address, IP address, or memory address in non-PII contexts. At 0.20, standalone "address" columns are below the default low-confidence threshold (0.40) and will be suppressed unless sibling boost raises them. This is intentional: an address key surrounded by name and email keys is likely a physical address; an isolated address key in a config file probably is not.
### Requirement: sibling-co-occurrence-boost

The system SHALL count all PII keys in a mapping (including subtypes handled by regex_pii) toward pii_sibling_count.

The system SHALL compute sibling_boost as min((pii_sibling_count - 1) * 0.05, 0.30).

The system SHALL cap final confidence at 0.95.

The system SHALL set co_occurrence_applied=True in metadata.

The system SHALL NOT apply sibling boost to CSV findings (CSV findings rely on pipeline-level co-occurrence).

For JSON/YAML mappings, the number of PII keys in the same mapping increases confidence for each finding. The formula: `sibling_boost = min((pii_sibling_count - 1) * sibling_boost_per_key, sibling_boost_cap)`. Final confidence is `min(base_confidence + sibling_boost, 0.95)`. Default sibling_boost_per_key=0.05, default sibling_boost_cap=0.30.

#### Scenario: 1 PII key, no boost

- GIVEN JSON `{"name": "Jan"}`
- WHEN the plugin scans
- THEN confidence = 0.35 (base only, no boost)

#### Scenario: 2 PII keys, boost 0.05

- GIVEN JSON `{"name": "Jan", "email": "jan@test.nl"}`
- WHEN the plugin scans
- THEN name confidence = 0.35 + 0.05 = 0.40

#### Scenario: 4 PII keys, boost 0.15

- GIVEN JSON `{"first_name": "Jan", "email": "...", "phone": "...", "date_of_birth": "..."}`
- WHEN the plugin scans
- THEN first_name confidence = 0.70 + 0.15 = 0.85

#### Scenario: 7 PII keys, boost capped at 0.30

- GIVEN JSON with 7 PII keys including first_name
- WHEN the plugin scans
- THEN first_name confidence = min(0.70 + 0.30, 0.95) = 0.95

#### Scenario: exact cap boundary - 7 PII keys

- GIVEN JSON with 7 PII keys: raw boost = (7-1) * 0.05 = 0.30 = exactly the cap
- WHEN the plugin scans
- THEN boost is 0.30 (at cap, not over)

#### Scenario: one over cap boundary - 8 PII keys

- GIVEN JSON with 8 PII keys: raw boost = (8-1) * 0.05 = 0.35 > cap
- WHEN the plugin scans
- THEN boost is 0.30 (capped)

#### Scenario: confidence cap at 0.95

- GIVEN a high base confidence (0.70) + maximum boost (0.30) = 1.00
- WHEN the plugin scans
- THEN final confidence = 0.95 (capped)
### Requirement: pii-dataset-flag

The system SHALL count all PII columns toward the threshold, including subtypes handled by regex_pii.

The system SHALL set metadata["pii_dataset"]=True when pii_col_count >= pii_dataset_threshold.

The system SHALL NOT set pii_dataset when pii_col_count < pii_dataset_threshold.

The system SHALL default pii_dataset_threshold to 3.

When the number of PII columns/keys in a CSV file or JSON/YAML mapping meets or exceeds the configurable threshold (default 3), all findings from that file/mapping include metadata["pii_dataset"]=True.

#### Scenario: 5 PII columns triggers flag

- GIVEN a CSV with 5 PII columns (first_name, last_name, email, phone, city)
- WHEN the plugin scans
- THEN all findings have metadata["pii_dataset"]=True

#### Scenario: 2 PII columns does not trigger flag

- GIVEN a CSV with 2 PII columns (first_name, email)
- WHEN the plugin scans
- THEN no findings have pii_dataset in metadata

#### Scenario: custom threshold respected

- GIVEN pii_dataset_threshold configured to 2
- AND a CSV with 2 PII columns
- WHEN the plugin scans
- THEN findings have metadata["pii_dataset"]=True
### Requirement: placeholder-suppression

The system SHALL suppress empty and whitespace-only values for all subtypes.

The system SHALL suppress known placeholder values (N/A, NULL, TEST, SYSTEM, etc.) for name and address subtypes.

The system SHALL suppress purely numeric values for name subtypes (names must contain letters).

The system SHALL suppress purely numeric values for address subtypes (addresses must contain letters).

The system SHALL accept alphanumeric and purely numeric values for address_postal subtypes (postal codes like "10001" or "1017 AB" are valid).

The system SHALL suppress values without digits for dob subtypes (dates always contain digits).

Value heuristics suppress empty, placeholder, and implausible values to reduce noise. Each PII subtype has its own heuristic.

#### Scenario: empty name cell suppressed

- GIVEN a CSV with header "first_name" and value ""
- WHEN the plugin scans
- THEN no finding is produced

#### Scenario: placeholder name suppressed

- GIVEN a CSV with header "first_name" and value "N/A"
- WHEN the plugin scans
- THEN no finding is produced

#### Scenario: numeric name suppressed

- GIVEN a CSV with header "first_name" and value "12345"
- WHEN the plugin scans
- THEN no finding is produced

#### Scenario: plausible name accepted

- GIVEN a CSV with header "last_name" and value "de Vries"
- WHEN the plugin scans
- THEN a finding is produced

#### Scenario: plausible address accepted

- GIVEN a CSV with header "city" and value "Amsterdam"
- WHEN the plugin scans
- THEN a finding is produced

#### Scenario: purely numeric address suppressed

- GIVEN a CSV with header "city" and value "12345"
- WHEN the plugin scans
- THEN no finding is produced

#### Scenario: numeric postal code accepted

- GIVEN a CSV with header "postal_code" and value "10001"
- WHEN the plugin scans
- THEN a finding is produced (postal codes can be purely numeric)

#### Scenario: alphanumeric postal code accepted

- GIVEN a CSV with header "postal_code" and value "1017 AB"
- WHEN the plugin scans
- THEN a finding is produced

#### Scenario: placeholder postal code suppressed

- GIVEN a CSV with header "postal_code" and value "N/A"
- WHEN the plugin scans
- THEN no finding is produced

#### Scenario: dob with digits accepted

- GIVEN a CSV with header "date_of_birth" and value "1990-05-15"
- WHEN the plugin scans
- THEN a finding is produced

#### Scenario: empty dob suppressed

- GIVEN a CSV with header "date_of_birth" and value ""
- WHEN the plugin scans
- THEN no finding is produced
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
### Requirement: false-positive-hints-suppression

The plugin SHALL suppress a finding when any word from `false_positive_hints` appears (case-insensitive, word-level) in the value. Suppression applies in CSV, JSON, and YAML paths. Multi-word hint entries require ALL words to be present (AND semantics).

#### Rule: a suppressed finding is returned, marked

A suppressed finding SHALL NOT be discarded. The plugin SHALL return it as it would without the hint — same rule, location, match and confidence — with `false_positive_hints` set to the boolean `true` in its metadata, so that the pipeline reports it as suppressed (`confidence-determines-trust` in `pipeline-classification`) and it is counted and can be listed. A value that produces no finding without the hint (a placeholder, a value that fails the heuristic) still produces none. The key SHALL NOT be set on a finding no hint matched.

Because the value is processed as without the hint, the findings that follow it in a JSON or YAML file get the line numbers they have without the hint.

#### Scenario: single-word hint suppresses matching value

- GIVEN false_positive_hints configured to ["acme"]
- AND a JSON file with key "name" and value "Acme Corp"
- WHEN the plugin scans
- THEN the finding for that value is returned with metadata `false_positive_hints` = `true`
- AND a scan of the file reports it as suppressed, with no active finding for that value

#### Scenario: multi-word hint requires all words present

- GIVEN false_positive_hints configured to ["acme corp"]
- AND a JSON file with key "name" and value "Acme"
- WHEN the plugin scans
- THEN a finding IS produced without the `false_positive_hints` key (partial match does not suppress)
- AND given the same config and value "Acme Corp"
- THEN the finding is returned with metadata `false_positive_hints` = `true`

#### Scenario: CSV value matched by a hint

- GIVEN false_positive_hints configured to ["exampleco"]
- AND a CSV file with a `full_name` column holding "Exampleco Treasury" and "Jan de Vries"
- WHEN the plugin scans
- THEN the finding for "Exampleco Treasury" has metadata `false_positive_hints` = `true`
- AND the finding for "Jan de Vries" does not have the key

#### Scenario: a hint does not create a finding

- GIVEN false_positive_hints configured to ["system"]
- AND a JSON file with key "name" and value "System", which the plugin's placeholder rules reject without the hint
- WHEN the plugin scans
- THEN no finding is produced for that value

#### Scenario: a hint does not move later findings

- GIVEN false_positive_hints configured to ["acme"]
- AND a JSON file with a list of two objects on separate lines, the first with `"full_name": "Acme Treasury Desk"` on line 2 and the second with `"full_name": "Jan de Vries"` on line 3
- WHEN the plugin scans
- THEN the finding for "Jan de Vries" is on line 3, as it is without the hint
- AND the finding for "Acme Treasury Desk" is on line 2 with metadata `false_positive_hints` = `true`
