## MODIFIED Requirements

### Requirement: person-name-detection

The system SHALL detect multi-word PERSON entities returned by the Presidio NER model that pass post-NER validation.

The system SHALL reject single-word PERSON entities before confidence mapping. Presidio's flat score provides zero signal to differentiate "Lars" (name) from "Heb" (Dutch verb) from "Okta" (brand).

The system SHALL assign rule_id "person-name", category PII, severity MEDIUM to all PERSON findings.

The system SHALL record entity_type, presidio_score, and recognizer in finding metadata.

The system SHALL compute line numbers as 1-indexed based on newline count before the match start.

Detects multi-word person names via NER-based PERSON entity recognition followed by post-NER structural validation. Single-word PERSON detections are rejected entirely because Presidio returns a flat 0.85 score for real names, Dutch verbs, and brand names alike -- with no signal to differentiate, single words are noise.

#### Scenario: multi-word Dutch name detected

- GIVEN text containing "Patient record for Jan de Vries, admitted 2024-01-15"
- WHEN the Presidio scanner runs with default config
- THEN a finding with rule_id "person-name" containing "Jan de Vries" is produced

#### Scenario: single-word name rejected

- GIVEN text containing "# Fixed by Jan\nreturn result"
- WHEN the Presidio scanner runs
- THEN no person-name finding is produced

#### Scenario: German name detected

- GIVEN text containing "Employee: Klaus Mueller, department head"
- WHEN the Presidio scanner runs
- THEN a finding with rule_id "person-name" containing "Klaus Mueller" is produced

#### Scenario: English name detected

- GIVEN text containing "Reviewed by John Smith on Tuesday"
- WHEN the Presidio scanner runs
- THEN a finding with rule_id "person-name" containing "John Smith" is produced

#### Scenario: multiple names in one file

- GIVEN text containing "Approved by John Smith\nReviewed by Klaus Mueller\n"
- WHEN the Presidio scanner runs
- THEN at least 2 distinct person-name findings are produced

#### Boundary: NER is probabilistic

NER detection is model-dependent. The spaCy en_core_web_lg model trained on English text may miss names embedded in fully Dutch or German prose where surrounding context provides no English signal. Tests for NER detection must accept "at least one finding" rather than asserting exact match counts.

- True positive: "The request was submitted by Jan de Vries on March 15." (English context helps NER)
- True positive: "Neem contact op met Pieter van den Broek voor meer informatie." (may or may not be detected depending on NER model)
- True negative: "# Fixed by Jan" (single word, rejected by single-word filter)
- True negative: binary files (`read_text` returns None for them; see `binary-detection` in `shared-fileutil`)
- True positive: a name in a UTF-16 file, or in a text file with a stray NUL byte in front
- True negative: files exceeding max_file_size

#### Known tradeoff: lowercase names invisible

Names written in all lowercase ("jan de vries") will not be detected. The NER model itself relies on capitalization to identify named entities, so lowercase names rarely reach the validator. This is a shared limitation of all NER-based detection. Future improvement: context-aware detection in structured formats (CSV columns, log fields) where casing is unreliable.
