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
- Leave every finding that exists today unchanged in text, line and confidence.
- A rule that is a pure function of the file text and the entity's offsets, so tests do not depend on the model.

**Non-Goals:**

- Names the model does not tag (no entity, nothing to recover from).
- Cleaning stray characters from entities that pass validation today.
- New configuration, new metadata keys, changes to LOCATION handling.

## Decisions

### 1. Recover name runs from the rejected entity, instead of stripping known markers

The reported fix is to strip leading comment and list markers before validation. That covers `# Name` and `-- Name` and misses trailing text (`Name *`), an e-mail fragment (`Name <klaus`), call syntax (`get("Name")`) and text from the next line, which together are most of what the measurements found. A marker list also needs upkeep per language and comment style.

Recovery instead asks which parts of the entity have the shape the validator already demands: capitalised words and connectors, next to each other. It needs no list of markers and reuses the validator as the final check, so a recovered name can never be something the validator would have rejected had the model tagged exactly that text.

Alternative considered: loosen `_validate_person_name` to ignore non-letter tokens. Rejected because the finding would keep the stray text (`# Klaus von Braun`), and because a later decision to clean reported names would then change those texts again.

### 2. Recovery runs only where validation fails

Recovery is the `else` branch of name validation for multi-word PERSON entities. An entity that passes is built into a finding exactly as today, so no reported text changes and no allow entry stops matching. This also bounds the cost: on this repository 160 of roughly 4,100 PERSON entities reach recovery.

Narrowing entities that pass (`REM Klaus Mueller` to `Klaus Mueller`) is deliberately left out; it is the allow-list migration question tracked on its own.

### 3. Words are letter runs; any other character between two words ends the run

The rule in the spec delta (`name-recovery`, "what a name run is") finds words with one regular expression over each line of the entity and groups neighbours that have only spaces or tabs between them.

Alternative considered: split on whitespace and strip punctuation from the edges of each token, mirroring the validator. Replayed on the recorded scans it lost the first name wherever a name touches code: `name="Jan de Vries"` gave `de Vries` (LOW, does not affect TLP) instead of `Jan de Vries` (REVIEW), because the token `name="Jan` is not a name word as a whole. The letter-run rule finds `Jan` after the quote.

Details that follow from replaying the rule on recorded entities:

- Letters next to a digit or underscore are not words, so `Klaus Mueller Zq8R7x` gives `Klaus Mueller` and not `Klaus Mueller Zq`, and `SEEN_PRS` gives nothing.
- A single upper-case letter with a period is an initial. Without this, `Klaus H. Mueller` was cut to `Klaus H`.
- Lower-case connectors at the end are dropped (a name does not end in `van`), leading ones are kept (`van der Berg`, `de Vries` are how surnames are written on their own). No run in the recorded data started with a stray lower-case connector, so trimming the start would only cost real surnames.
- "Letter" means a Unicode letter, so `Müller`, `Jørgensen` and `Kovač` form words. Scripts without letter case give no name-like word, consistent with the validator's Title Case rule.

### 4. A run stays on one line

The entity is split at line ends before words are grouped. A person's name does not continue on the next line in the files Zeppelin scans, while entities that swallow the next line's first word are common. The finding's line number and the line used for the label check are those of the run, not of the entity's first character.

### 5. Confidence: the existing tiers, no discount, no new metadata

A recovered name has the same two pieces of evidence as a name reported today: the model tagged a PERSON entity over this text, and the text passes structural validation. The tier (label on the line, structure) and the two existing reductions (NER score below 0.5, hint penalty) are computed from the run's text and line by the existing `_person_confidence`.

A discount for "the model's boundary was off" was considered and rejected. Boundary errors are driven by the characters around the name (markers, addresses, line ends), not by doubt about the name: on the third-party sample nearly all 59 recovered runs were real author names, and on this repository 14 of 21. The 7 that are not names are capitalised phrases of the kind Tier 2 already reports at 0.70 when the model tags them cleanly. A discount of any useful size would move a real name from REVIEW (0.70) to LOW, where it no longer affects the TLP — the false GREEN this change exists to remove.

No metadata key marks a finding as recovered. The reported text and line are self-explanatory, and a new public key would widen the output contract for no consumer. `--verbose` logs the recovery with the text masked, like the existing rejection log.

### 6. Code shape

- A module-level pure function, `_recover_name_spans(text, start, end) -> list[tuple[int, int]]`, returns the offsets of the runs inside `text[start:end]`. It applies the two-word minimum and `_validate_person_name` itself, so every span it returns is reportable.
- `_make_finding` keeps its contract: one span in, one finding or `None` out. Existing tests call it directly.
- A thin method above it (called from `_analyze_text` in place of `_make_finding`) returns a list: for a multi-word PERSON entity that fails validation it calls `_make_finding` once per recovered span; for everything else it calls `_make_finding` once. The decision to recover is made from the validation result, not from `_make_finding` returning `None`, because `None` also means "single word" or "below the 0.05 floor", and recovery must not run for those.
- The lazily built line index is threaded through unchanged.

### 7. Version

`version` goes from `0.4.0` to `0.5.0`: new detection behaviour, no change to existing findings. The scan cache keys on it, so cached results from before the change are not replayed.

## Risks / Trade-offs

- **More findings after an upgrade** (measured 5 to 10 percent more `person-name` findings, see proposal.md) → they are names or name-shaped phrases the model itself tagged; the hint lists and allow list work on them as on any other; the release note says so.
- **A capitalised non-name word next to the name becomes part of the text** (`TODO Klaus Mueller`) → same property as entities that pass today; kept out of scope so that one later decision covers both.
- **A recovered run that is not a name at REVIEW** (for example two capitalised words in a heading the model tagged together with a marker) → the hint penalty lowers the known technical vocabulary; the rest is the existing precision of Tier 2 and is visible to the reviewer as REVIEW, not CONFIRMED.
- **Two configured languages can return the same name once as a passing entity and once through recovery** → the two findings are identical (rule, file, line, text) and the existing exact-id deduplication keeps one, as it does today when two models tag the same name.
- **Model-backed tests depend on where the pinned model puts entity boundaries** → the rule and the finding construction are tested with constructed entities; the few model-backed tests assert "a finding containing the name", as the spec's NER boundary note prescribes.

## Migration Plan

No migration. Existing findings, allow entries and baselines are unaffected; new findings appear on the first scan after the upgrade because the version bump invalidates cached `presidio_pii` results. Rolling back the release restores the previous behaviour.
