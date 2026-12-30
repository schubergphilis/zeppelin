# Spec Delta

## ADDED Requirements

### Requirement: name-recovery

When a multi-word PERSON entity fails `name-validation`, the system SHALL report each name run inside that entity that has two or more words and passes `name-validation` on its own, as a `person-name` finding whose text is the run. The entity as a whole stays rejected. A PERSON entity that passes `name-validation` SHALL be reported as before, with its text unchanged: recovery does not run for it.

#### Rule: what a name run is

- A **word** is an unbroken sequence of letters. An apostrophe or a hyphen between two letters is part of the word (`O'Brien`, `Bakker-de`). The connector `'t` is a word. Letters directly next to a digit or an underscore are not a word (`Zq8R7x`, `SEEN_PRS`).
- A word is **name-like** when its first letter is upper case, or when it is one of the connectors of `name-validation` (compared case-insensitively).
- A **name run** is a longest possible sequence of name-like words on one line with only spaces or tabs between them. A word that is not name-like, any other character between two words, and the end of the line each end the run.
- **Initials**: one upper-case letter followed by a period, and then by whitespace or the end of the line, is a word that includes the period, and the period does not end the run (`Klaus H. Mueller`).
- Lower-case connectors at the end of a run are dropped (`Jan de Vries van` gives `Jan de Vries`). Connectors at the start are kept (`van der Berg`).
- The run's text is taken from the file as written, from the first character of its first word to the last character of its last word.

#### Rule: the finding for a name run

- The line number is the line the run is on, which differs from the entity's first line when the entity spans lines.
- Confidence follows `confidence-tiers`, `technical-term-penalty`, `presidio-score-floor` and `minimum-confidence-floor`, applied to the run's text and to the line the run is on, with the NER score of the entity.
- Rule id, category, severity and metadata are those of any other PERSON finding (`person-name-detection`).
- An entity that holds several name runs gives one finding per run.

#### Boundary: what recovery does not do

- It does not find a name the model did not tag: with no PERSON entity there is nothing to recover from.
- A run of one word is not reported, as for any single-word PERSON match.
- A name in lower case, and a name whose parts are separated by punctuation inside the entity (`Mueller, Klaus`), give no run of two words.
- A capitalised word next to the name is part of the run and of the reported text (`TODO Klaus Mueller`).
- An entity that passes `name-validation` is not narrowed: `REM Klaus Mueller` stays the reported text when the model tagged it that way.
- LOCATION entities are not recovered.

#### Scenario: name behind a comment marker

- GIVEN a file whose only line is `# Klaus von Braun`, for which the model returns the PERSON entity `# Klaus von Braun`
- WHEN the Presidio scanner runs with default config
- THEN one person-name finding is produced with text `Klaus von Braun`, line 1 and confidence 0.70

#### Scenario: marker on both sides

- GIVEN the PERSON entity `/* Klaus von Braun */`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun`

#### Scenario: name followed by the start of an e-mail address

- GIVEN the line `Klaus Mueller <klaus@example.com>` and the PERSON entity `Klaus Mueller <klaus`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: entity that runs into the next line

- GIVEN the text `Klaus Mueller\nreturn result` and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 1

#### Scenario: name on the second line of an entity

- GIVEN the text `see below\nKlaus Mueller` and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 2

#### Scenario: two names in one entity

- GIVEN the PERSON entity `Klaus Mueller, Jan Jansen and`
- WHEN the entity is processed
- THEN two findings are produced, with texts `Klaus Mueller` and `Jan Jansen`

#### Scenario: initial inside a name

- GIVEN the PERSON entity `Klaus H. Mueller <`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus H. Mueller`

#### Scenario: token with digits next to a name

- GIVEN the PERSON entity `Klaus Mueller Zq8R7x`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: name inside call syntax

- GIVEN the line `author = get("Jan de Vries")` and the PERSON entity `get("Jan de Vries")`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: lower-case connector after the name

- GIVEN the PERSON entity `Jan de Vries van afdeling`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: label on the line gives Tier 1

- GIVEN the line `# Author: Klaus von Braun` and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun` and confidence 0.85

#### Scenario: technical terms are penalised

- GIVEN the PERSON entity `# Setup Terraform` with default `technical_terms`
- WHEN the entity is processed
- THEN the finding for `Setup Terraform` has confidence 0.35

#### Scenario: low NER score caps a recovered name

- GIVEN the PERSON entity `# Klaus von Braun` with NER score 0.4
- WHEN the entity is processed
- THEN the finding for `Klaus von Braun` has confidence 0.55

#### Scenario: only one name word is left

- GIVEN the PERSON entity `# Jan`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: sentence fragment stays rejected

- GIVEN the PERSON entity `Bedankt voor uw medewerking`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: entity that passes validation is untouched

- GIVEN the PERSON entity `REM Klaus Mueller`
- WHEN the entity is processed
- THEN one finding is produced with text `REM Klaus Mueller`
