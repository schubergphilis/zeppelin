# Design

## Context

See proposal.md for the motivation and the measurements.

`presidio_pii` turns each NER result into at most one finding. For a PERSON entity, `_make_finding` in `src/zeppelin/plugins/presidio_pii.py` takes the entity's text, rejects it when it is a single word, and then runs `_validate_person_name`. That validator splits on whitespace and requires every significant word to start with an upper-case letter and to hold no digit. One swept-in token (`#`, `--`, `*`, `<klaus`, `return`) therefore rejects the entity, and nothing is reported for the name inside it.

Constraints:

- Allow-list entries match on the exact reported text (`pipeline-allow-list`). Changing the text of a finding that exists today silently un-allows it in every repository that allowed it.
- The model's entity boundaries differ per line and per model version, so a rule cannot assume where the stray text sits.
- No model is available on a developer machine by default; the rule must be testable without one.

## Goals / Non-Goals

**Goals:**

- Report the name inside a PERSON entity that validation rejects, whatever the stray text is and on whichever side.
- Leave every finding this plugin reports today unchanged in text, line and confidence.
- A rule that is a pure function of the file text and the entity's offsets, so tests do not depend on the model.

**Non-Goals:**

- Names the model does not tag (no entity, nothing to recover from).
- Cleaning stray characters from entities that pass validation today.
- Changing `_validate_person_name`, `_person_confidence` or `_CONNECTORS`. Particles missing from the connector list (`aan`, `op`, `zum`, `v.d.`, and `’t` with a typographic apostrophe) and the 20-character limit on a hyphenated double surname lose names with or without this change; they change which entities pass validation and how the tier counts words, and need their own measurement. Every recovered span goes through the unchanged `_make_finding`, so recovery can never report a text that validation or the tier logic would treat differently from a cleanly tagged entity of the same text.
- Looking outside the entity, for an entity the model ended inside a name.
- Merging overlapping findings from two language models.
- New configuration, new metadata keys, changes to LOCATION handling, changes to pipeline deduplication or context adjustment.

## Decisions

### 1. Recover name runs from the rejected entity, instead of stripping known markers

The reported fix is to strip leading comment and list markers before validation. That covers `# Name` and `-- Name` and misses trailing text (`Name *`), an e-mail fragment (`Name <klaus`), call syntax (`get("Name")`) and text from the next line, which together are most of what the measurements found. A marker list also needs upkeep per language and comment style.

Recovery instead asks which parts of the entity have the shape the validator already demands: capitalised words and connectors, next to each other. It needs no list of markers and reuses the validator as the final check, so a recovered name can never be something the validator would have rejected had the model tagged exactly that text.

Alternative considered: loosen `_validate_person_name` to ignore non-letter tokens. Rejected because the finding would keep the stray text (`# Klaus von Braun`), and because a later decision to clean reported names would then change those texts again.

### 2. Recovery runs only where validation fails

Recovery is the `else` branch of name validation for multi-word PERSON entities. An entity that passes is built into a finding exactly as today, so no text this plugin reports changes. This also bounds the cost: on this repository 160 of roughly 4,100 PERSON entities reach recovery.

One effect downstream is not avoided. A recovered name is an ordinary finding, so `cross-plugin-dedup` groups it with another plugin's finding of the same text at the same place and keeps one. On the sample corpus this happens once: `csv/idp_users_export.csv` line 4, where the recovered `Bakker-de Groot` replaces the `column-inferred-name` finding of `structured_pii` for the same cell. The cell stays reported, at the same final confidence, under `person-name`; an allow entry written for the `column-inferred-name` finding no longer covers it. This is what already happens for every name the model tags cleanly in such a cell, so it is stated, not special-cased.

Narrowing entities that pass (`REM Klaus Mueller` to `Klaus Mueller`) is deliberately left out; it is the allow-list migration question tracked on its own.

### 3. Words are letter runs; any other character between two words ends the run

The rule in the spec delta (`name-recovery`, "what a word is" and "what a name run is") finds words with one regular expression over each line of the entity and groups neighbours that have only whitespace between them.

Alternative considered: split on whitespace and strip punctuation from the edges of each token, mirroring the validator. Replayed on the recorded scans it lost the first name wherever a name touches code: `name="Jan de Vries"` gave `de Vries` (LOW, does not affect TLP) instead of `Jan de Vries` (REVIEW), because the token `name="Jan` is not a name word as a whole. The letter-run rule finds `Jan` after the quote.

Details that follow from replaying the rule on recorded entities:

- Letters joined to a digit or underscore, directly or through a hyphen, are not words, so `Klaus Mueller Zq8R7x` gives `Klaus Mueller` and not `Klaus Mueller Zq`, `SEEN_PRS` gives nothing, and `An RFC-2231-formatted` gives nothing instead of `An RFC`.
- Initials are one word with their periods, also chained (`J.P.`, `K.-H.`), whatever follows them, and stay joined to a word written directly against them (`J.de Vries`). One or two underscores at the outer edge of a word are Markdown emphasis and separate, so `_Klaus Mueller_` is found like `**Klaus Mueller**`. Without this, `Klaus H. Mueller` was cut to `Klaus H` and `J.P. de Vries` to `P. de Vries`; a text that is cut today and complete after a later fix would break the allow entries written in between.
- A possessive ending is not part of the name and ends the run, so `Jan de Vries's code` and `Jan de Vries` give the same text.
- A written-out `\n`, `\r` or `\t` is masked before words are searched. In test code, JSON and logs the letter of the escape is otherwise glued to the first name (`nJan`), which loses it: `de Vries` at LOW instead of `Jan de Vries` at REVIEW. The mask is a non-letter, so the escape ends a run like any other punctuation and does not join the names on either side of it.
- A word over the validator's length limit ends the run instead of voiding it: `Klaus Mueller Softwareentwicklungsabteilung` gives `Klaus Mueller`.
- An apostrophe separates when everything before it in the word is lower case and the letter after it is upper case. Without this, the prefix of a string literal is glued to the first name: for `author=u'Klaus Mueller',` the English model returns the entity `u'Klaus Mueller'`, `u'Klaus` is one lower-case word, and nothing is recovered. The condition is on the whole part before the apostrophe, not on the one letter next to it, so that surnames with an elided particle stay whole: `Dell'Orto`, `Dall'Oglio`, `Sant'Angelo`, `O'Brien`. A name written with a lower-case particle (`d'Artagnan`, `dell'Orto`) is split; the validator rejects that spelling for its lower-case first letter with or without the split.
- A combining mark after a letter is part of the word. Text written by macOS tools can store `ä` as `a` plus a combining diaeresis; without this the word ends at the accent and `Klaus Müller` is reported as `Klaus Mu`.
- Whitespace between words is any whitespace except a line break, so a no-break space from an HTML or office export joins the parts of a name as a space does.
- Lower-case connectors at the end are dropped (a name does not end in `van`), leading ones are kept (`van der Berg`, `de Vries` are how surnames are written on their own). No run in the recorded data started with a stray lower-case connector, so trimming the start would only cost real surnames.
- "Letter" means a Unicode letter, so `Müller`, `Jørgensen` and `Kovač` form words. Scripts without letter case give no name-like word, consistent with the validator's Title Case rule.

### 4. A run stays on one line

The entity is split at line ends before words are grouped. A person's name does not continue on the next line in the files Zeppelin scans, while entities that swallow the next line's first word are common. The finding's line number and the line used for the label check are those of the run, not of the entity's first character.

### 5. Confidence: the existing tiers, no discount, no new metadata

A recovered name has the same two pieces of evidence as a name reported today: the model tagged a PERSON entity over this text, and the text passes structural validation. The tier (label on the line, structure) and the two existing reductions (NER score below 0.5, hint penalty) are computed from the run's text and line by the existing `_person_confidence`.

A discount for "the model's boundary was off" was considered and rejected. Boundary errors are driven by the characters around the name (markers, addresses, line ends), not by doubt about the name. With the English model, 51 of the 59 recovered runs on the third-party sample are real author names and 8 are organisations or a classifier label; on this repository 15 of 22 are synthetic person names. The runs that are not names are capitalised phrases of the kind Tier 2 already reports at 0.70 when the model tags them cleanly. A discount of any useful size would move a real name from REVIEW (0.70) to LOW, where it no longer affects the TLP — the false GREEN this change exists to remove.

Two signals were checked for a narrower discount and neither holds up. The share of the entity that the run covers does not separate names from non-names. Entities that span lines look weak on the third-party sample (8 of the 9 runs from such entities are not persons), but 7 of those 8 come from one data file, and the runs from multi-line entities in the other recorded scans are all real names. Multi-line entities are recorded here as the known weak spot.

No metadata key marks a finding as recovered. The reported text and line are self-explanatory, and a new public key would widen the output contract for no consumer. `--verbose` logs the recovery with the text masked, like the existing rejection log.

### 6. Code shape

- A module-level pure function, `_recover_name_spans(text, start, end) -> list[tuple[int, int]]`, returns the offsets of the runs inside `text[start:end]`. It applies the two-word minimum and `_validate_person_name` itself, so every span it returns is reportable.
- `_make_finding` keeps its contract: one span in, one finding or `None` out. Existing tests call it directly.
- A thin method above it (called from `_analyze_text` in place of `_make_finding`) returns a list: for a multi-word PERSON entity that fails validation it calls `_make_finding` once per recovered span; for everything else it calls `_make_finding` once. The decision to recover is made from the validation result, not from `_make_finding` returning `None`, because `None` also means "single word" or "below the 0.05 floor", and recovery must not run for those.
- The lazily built line index is threaded through unchanged.
- The method logs at DEBUG, for every entity it sends to recovery, the rejection (text masked) and the number of names recovered. An entity with no run never reaches `_make_finding`, so without this the `-v` line that names a rejected candidate, which is how this defect was diagnosed, would disappear for exactly those entities.

### 7. No option to switch recovery off

Recovery has no configuration key. The remedies for an unwanted recovered finding are the ones for any `person-name` finding: `false_positive_hints` or `technical_terms` for a recurring phrase, an allow entry for a single place, and disabling the plugin. A switch would restore exactly the false GREEN this change removes, and would be one more setting to explain for a behaviour that adds 5 to 10 percent findings with the default model. The larger additions with `nl` come from how much code that model tags as PERSON; the same remedies apply, and the user manual says so where it explains adding a language.

### 8. Version

`version` goes from `0.4.0` to `0.5.0`: new detection behaviour, no change to existing findings. The scan cache keys on it, so cached results from before the change are not replayed.

## Risks / Trade-offs

- **More findings after an upgrade** (measured 5 to 10 percent more `person-name` findings, see proposal.md) → they are names or name-shaped phrases the model itself tagged; the hint lists and allow list work on them as on any other; the release note says so.
- **A capitalised non-name word next to the name becomes part of the text** (`TODO Klaus Mueller`) → same property as entities that pass today; kept out of scope so that one later decision covers both.
- **A recovered run that is not a name at REVIEW** (for example two capitalised words in a heading the model tagged together with a marker) → the hint penalty lowers the known technical vocabulary; the rest is the existing precision of Tier 2. Context adjustment runs afterwards and can raise it like any `person-name` finding: on the corpus, `Nehru Nagar`, recovered from an address cell of a CSV file, ends at 0.95. The file is AMBER through its other findings either way.
- **Lower precision with an added language model.** The Dutch model tags far more code as PERSON (5,378 rejected entities on this repository against 160 for English), so recovery has more to work on: 45 added findings on this repository with `nl`, about half of them not names (product names, `Title Case` phrases). `nl` is opt-in; the user manual says what to expect and points at `false_positive_hints`.
- **Two configured languages can tag the same name with different boundaries** → when the recovered text equals the other model's text, the findings are identical and the existing exact-id deduplication keeps one. When the texts differ, both are reported, as already happens today when two models tag different boundaries cleanly.
- **A recovered name can replace another plugin's finding of the same text** (decision 2) → the place stays reported; the release note names the rule-id change so that a team with an allow entry on the replaced finding knows why it reappears.
- **Model-backed tests depend on where the pinned model puts entity boundaries** → the rule and the finding construction are tested with constructed entities; the few model-backed tests assert "a finding containing the name", as the spec's NER boundary note prescribes.

## Migration Plan

No migration step. Findings that `presidio_pii` reports today keep their text, line and confidence, so allow entries and baselines for them keep matching. New findings appear on the first scan after the upgrade because the version bump invalidates cached `presidio_pii` results. The one case that needs attention is decision 2: where a recovered name replaces another plugin's finding of the same text, an allow entry for the replaced finding must be re-created for `person-name`. Rolling back the release restores the previous behaviour.
