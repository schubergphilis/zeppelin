# Spec Delta

## ADDED Requirements

### Requirement: name-recovery

When a multi-word PERSON entity fails `name-validation`, the system SHALL report each name run inside that entity that has two or more words and passes `name-validation` on its own, as a `person-name` finding whose text is the run. The entity as a whole stays rejected. A PERSON entity that passes `name-validation` SHALL be reported by this plugin as before, with its text unchanged: recovery does not run for it.

#### Rule: what a word is

- A **word** is an unbroken sequence of letters. A combining mark after a letter belongs to that letter, so a name stored in decomposed form (`ä` as `a` followed by U+0308) is one word. An apostrophe (`'` or `’`) or a hyphen between two letters is part of the word (`O'Brien`, `Bakker-de`). The connector `'t` is a word.
- When everything before an apostrophe in a word is lower case and the letter after it is upper case, the apostrophe is not part of a word: it separates the two. A prefixed string literal such as `u'Klaus Mueller'` or `rb'Klaus Mueller'` therefore holds the words `Klaus` and `Mueller`, not `u'Klaus`. A surname with a capitalised first part stays one word (`Dell'Orto`, `O'Brien`).
- Letters joined to a digit or an underscore, directly or through a hyphen, are not a word (`Zq8R7x`, `SEEN_PRS`, the `RFC` of `RFC-2231`).
- **Emphasis underscores**: one or two underscores at the outer edge of a word, with no letter, digit or underscore on their other side, are Markdown emphasis. They separate like punctuation (`_Klaus Mueller_` and `__Klaus Mueller__` hold the words `Klaus` and `Mueller`).
- **Initials**: upper-case letters that are each followed by a period, optionally joined by a hyphen, are one word that includes the periods (`H.`, `J.P.`, `K.-H.`), whatever follows them (`Klaus M., Jan J.` holds `Klaus M.` and `Jan J.`).
- **Possessive**: a word that ends in `'s` or `’s` is taken without that ending, and ends the run it is in (`Jan de Vries's code` gives `Jan de Vries`).
- **Written-out escapes**: a backslash followed by `n`, `r` or `t` is a separator, not a letter. It ends a run (`"line\nJan de Vries"` in a string literal gives `Jan de Vries`).

#### Rule: what a name run is

- A word is **name-like** when its first letter is upper case or it is one of the connectors of `name-validation` (compared case-insensitively), and it is not longer than the word length `name-validation` allows.
- A **name run** is a longest possible sequence of name-like words on one line with only whitespace between them (space, tab, no-break space). Initials written directly against the next word stay joined to it (`J.de Vries`, `Klaus M.Bakker`). A word that is not name-like, any other character between two words, and the end of the line each end the run.
- Lower-case connectors at the end of a run are dropped (`Jan de Vries van` gives `Jan de Vries`). Connectors at the start are kept (`van der Berg`).
- The run's text is taken from the file as written, from the first character of its first word to the last character of its last word.

#### Rule: the finding for a name run

- The line number is the line the run is on, which differs from the entity's first line when the entity spans lines.
- Confidence follows `confidence-tiers`, `technical-term-penalty`, `presidio-score-floor` and `minimum-confidence-floor`, applied to the run's text and to the line the run is on, with the NER score of the entity.
- Rule id, category, severity and metadata are those of any other PERSON finding (`person-name-detection`).
- An entity that holds several name runs gives one finding per run.

#### Boundary: what recovery does not do

- It does not find a name the model did not tag: with no PERSON entity there is nothing to recover from.
- It does not look outside the entity. When the model ends the entity inside a name (`Pieter van '` of `Pieter van 't Hof`), only the part inside the entity is considered.
- A run of one word is not reported, as for any single-word PERSON match. Initials written against a single surname (`J.Bakker`) are not reported either: that text has no whitespace, so it is a single-word match, as it is when the model tags exactly that text.
- A name in lower case gives no run.
- A name written as `Surname, Given` is split at the comma. Each side is reported only if it is a run of two words on its own: `Mueller, Klaus` gives nothing, `de Vries, Jan` gives `de Vries`, `Mueller, Klaus Peter` gives `Klaus Peter`.
- A particle that is not a connector of `name-validation` ends the run (`Jan aan de Stegge` gives `de Stegge`), and so does a word over the length limit, including a long hyphenated surname. `’t` written with a typographic apostrophe is not a connector, as in `name-validation`: `Pieter van ’t Hof` gives no run.
- A name with a written-out Unicode escape, as JSON and source code write a non-ASCII letter, is cut at the escape: `Lars J\u00f8rgensen` gives `Lars J`, where `\u00f8` stands for a backslash, the letter u and four hex digits.
- An upper-case string prefix stays glued to the name (`# N'Klaus Mueller'` gives `N'Klaus Mueller`).
- A capitalised word next to the name is part of the run and of the reported text (`TODO Klaus Mueller`).
- An entity that passes `name-validation` is not narrowed: `REM Klaus Mueller` stays the reported text when the model tagged it that way.
- LOCATION entities are not recovered.

#### Boundary: recovered names in the rest of the pipeline

A recovered name is an ordinary `person-name` finding for every later step. Three consequences:

- `cross-plugin-dedup` applies. When another plugin reports the same text at the same place (for example `structured_pii` for a name cell in a CSV file), one of the two findings survives, and it can be the recovered one. The place is still reported; its rule id can change from the other plugin's to `person-name`.
- Context adjustment applies, so the final confidence can be higher than the tier value stated here.
- The recovered name counts for `co-occurrence-boosting` of `pipeline-context-adjustment`. Findings of other plugins near it can gain confidence, and with that a higher trust level, as next to any other `person-name` finding. A finding can also lose confidence: when a recovered name replaces another plugin's finding (first consequence), a `person-name` finding near that place no longer has a neighbour with a different rule id, so it loses that boost and can drop a trust level.

With several configured languages, two models can tag the same name with different boundaries. A run recovered from one model's entity and a different text reported from the other model's entity are then both reported.

#### Scenario: name behind a comment marker

- GIVEN a file whose only line is `# Klaus von Braun`, for which the model returns the PERSON entity `# Klaus von Braun`
- WHEN the Presidio scanner runs with default config
- THEN one person-name finding is produced with text `Klaus von Braun`, line 1 and confidence 0.70

#### Scenario: comment and list markers in front of a name

- GIVEN each of the PERSON entities `-- Klaus Mueller`, `// Klaus Mueller`, `* Klaus Mueller`, `- Klaus Mueller`, `--Klaus Mueller`, `#Klaus Mueller` and `@Klaus Mueller`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: marker on both sides

- GIVEN the PERSON entity `/* Klaus von Braun */`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun`

#### Scenario: name followed by the start of an e-mail address

- GIVEN the line `Klaus Mueller <klaus@example.com>` and the PERSON entity `Klaus Mueller <klaus`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: entity that runs into the next line

- GIVEN the text `Klaus Mueller\nreturn result` (two lines) and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 1

#### Scenario: name on the second line of an entity

- GIVEN the text `see below\nKlaus Mueller` (two lines) and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 2

#### Scenario: two names in one entity

- GIVEN the PERSON entity `Klaus Mueller, Jan Jansen and`
- WHEN the entity is processed
- THEN two findings are produced, with texts `Klaus Mueller` and `Jan Jansen`

#### Scenario: initials

- GIVEN each of the PERSON entities `Klaus H. Mueller <`, `-- J.P. de Vries` and `# K.-H. Mueller`
- WHEN the entity is processed
- THEN one finding is produced, with text `Klaus H. Mueller`, `J.P. de Vries` and `K.-H. Mueller` respectively

#### Scenario: initials written against the name or before punctuation

- GIVEN each of the PERSON entities `# J.de Vries` and `# Klaus M., Jan J.`
- WHEN the entity is processed
- THEN the first gives one finding with text `J.de Vries`
- AND the second gives two findings, with text `Klaus M.` and `Jan J.`

#### Scenario: name in Markdown emphasis

- GIVEN each of the PERSON entities `_Klaus Mueller_ (owner)` and `__Klaus Mueller__ (owner)`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: token with digits next to a name

- GIVEN the PERSON entity `Klaus Mueller Zq8R7x`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: capitalised stub of a numbered identifier

- GIVEN the PERSON entity `An RFC-2231-formatted`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: name inside call syntax

- GIVEN the line `author = get("Jan de Vries")` and the PERSON entity `get("Jan de Vries")`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries` and confidence 0.85

#### Scenario: written-out newline in a string literal

- GIVEN a line holding the string literal `"line\nJan de Vries"`, where `\n` is a backslash and the letter n, and a PERSON entity covering the literal's content
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: possessive

- GIVEN the PERSON entity `# Jan de Vries's code`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: over-long word next to a name

- GIVEN the PERSON entity `Klaus Mueller Softwareentwicklungsabteilung`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: string literal with a prefix

- GIVEN the line `author=u'Klaus Mueller',` and the PERSON entity `u'Klaus Mueller'`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: apostrophe inside a surname

- GIVEN each of the PERSON entities `# Sean O'Brien wrote` and `-- Rosa Dell'Orto`
- WHEN the entity is processed
- THEN one finding is produced, with text `Sean O'Brien` and `Rosa Dell'Orto` respectively

#### Scenario: no-break space between name parts

- GIVEN the PERSON entity `# Klaus Mueller` in which the character between `Klaus` and `Mueller` is U+00A0
- WHEN the entity is processed
- THEN one finding is produced whose text is `Klaus`, U+00A0, `Mueller`

#### Scenario: name stored in decomposed form

- GIVEN the PERSON entity `-- Klaus Müller` in which `ü` is stored as `u` followed by U+0308
- WHEN the entity is processed
- THEN one finding is produced whose text is the full name as stored, not `Klaus Mu`

#### Scenario: lower-case connector after the name

- GIVEN the PERSON entity `Jan de Vries van afdeling`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: surname before given name

- GIVEN the PERSON entity `# de Vries, Jan`
- WHEN the entity is processed
- THEN one finding is produced with text `de Vries` and confidence 0.52

#### Scenario: label on the line gives Tier 1

- GIVEN the line `# Author: Klaus von Braun` and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun` and confidence 0.85

#### Scenario: a technical term is penalised

- GIVEN the PERSON entity `# Jan Lambda` with default `technical_terms`
- WHEN the entity is processed
- THEN the finding for `Jan Lambda` has confidence 0.45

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
