## Context

`structured_pii` classifies CSV column headers and JSON/YAML keys using the shared keyword registry, then emits findings for any value that passes the per-subtype heuristic (`_is_plausible_name`, `_is_plausible_address`, `_is_plausible_dob`). Those heuristics filter out empty cells, numeric-only values, and common placeholders (`NULL`, `N/A`, etc.), but they have no concept of org-specific non-name terms.

The heuristic's design is correct for its purpose: a `first_name` column almost certainly contains names, so anything that looks like a word is worth flagging. The problem is that some values under name-like keys are structurally indistinguishable from person names:

- Company names: "Exampleco Treasury", "Fictitious Holdings"
- Project codenames: "Reconciliation Service", "Platform Migration"
- System account names: "Support Bot", "Deployment Pipeline"

All of these pass `_is_plausible_name` (non-empty, alphabetic characters, not in `_PLACEHOLDER_VALUES`).

The `presidio_pii` plugin already solved an equivalent problem: NER sometimes detects technical terms and org-specific words as PERSON entities. The solution there was a `false_positive_hints` config option that applies a confidence penalty when hint words appear in the matched text. `structured_pii` needs the same concept, but simpler: since key-inferred findings are less certain to begin with (confidence is based entirely on the key, not the value), a hint match should suppress entirely rather than penalise.

## Goals / Non-Goals

**Goals:**

- Let operators declare org-specific terms that should not be treated as person names when they appear in values under PII-classified keys.
- Apply consistently across all three format paths: CSV cells, JSON values, YAML values.
- Use identical normalisation and matching semantics as `presidio_pii.false_positive_hints` for consistency.
- Support additive merge across config layers so org and repo configs compose.

**Non-Goals:**

- A companion `false_positive_hints_exclude` field. Unlike `presidio_pii`, `structured_pii` ships no default hints, so there is nothing to opt out of. If the need arises later, it can be added separately.
- Hint-based penalty (lower confidence instead of suppress). Key-inferred findings are already the tool's lowest-certainty detection mode. A partial-confidence approach adds complexity without meaningful benefit — the operator is declaring "this value is not a person name", which is binary.
- Context-aware suppression (e.g. suppress only for `name` subtype, not `dob`). The hints apply to all subtypes. A company name appearing under a `date_of_birth` column is already very unlikely to pass `_is_plausible_dob`, so subtype scoping is unnecessary.

## Decisions

### Decision 1: Suppress entirely rather than penalise

`presidio_pii` applies a graduated confidence penalty (−0.25 single hit, −0.35 multi-hit) so that borderline cases remain visible at LOW trust. `structured_pii` suppresses entirely.

Rationale: `presidio_pii` deals with NER model output where a "hit" might be partial evidence — "Setup Alice" contains one technical term but is still possibly a real name. For `structured_pii`, the key is already the primary evidence; the value is just a plausibility filter. If an operator adds "exampleco" to their hints list, they are asserting that values containing that word are definitively not PII under name-like keys in their codebase. A graduated penalty would require them to add every variation at enough density to push the result below the suppression threshold — that is not a usable UX.

**Alternative considered**: graduated penalty matching presidio_pii. Rejected — the confidence model for key-inferred findings is different; the key IS the evidence, not the value, so a hint match is a definitive signal, not a partial one.

### Decision 2: Word-level matching, not substring

A hint `"sa"` would match "Elisa" as a substring. Word-level matching prevents this: the value is split on whitespace, and only whole words are compared. Identical to `presidio_pii`'s matching semantics.

**Alternative considered**: substring matching. Rejected — too many incidental matches, especially for two-character hints like abbreviations or acronyms.

### Decision 3: AND semantics for multi-word hints

A hint entry `"fictitious holdings"` normalises to `("fictitious", "holdings")`. Both words must appear in the value for suppression to trigger. This allows `"Fictitious"` (single-word match) to remain unsuppressed if the operator only wants to suppress the full company name — they can add `"fictitious"` as a separate single-word entry if desired.

**Alternative considered**: OR semantics (any word in the entry matches). Rejected — would make multi-word entries behave like multiple single-word entries, making the multi-word form meaningless and surprising.

### Decision 4: Reuse `_normalise_hint_entries` as a module-level helper

Rather than importing from `presidio_pii`, the function is duplicated as a module-level helper in `structured_pii.py`. It is 10 lines and has no dependencies beyond built-in Python.

**Alternative considered**: move to a shared utility module. Rejected per CLAUDE.md: "Three similar lines is better than a premature abstraction." Two plugins sharing a small helper is not a sufficient driver for a new utility module.

### Decision 5: Additive merge, no exclude list

`("structured_pii", "false_positive_hints")` is added to `_ADDITIVE_LIST_FIELDS` in `config.py` so org and repo layers append to each other rather than the repo layer overwriting the org layer.

No `false_positive_hints_exclude` field is added. Unlike `presidio_pii`, `structured_pii` ships no default hints, so there is nothing to opt out of. The exclude mechanism exists in `presidio_pii` specifically to allow repos to remove entries from the shipped `technical_terms` defaults. That problem does not exist here.

**Alternative considered**: replace semantics (repo overwrites org). Rejected — the same reasoning that drove additive merge for `presidio_pii` applies here. An org config adding company-wide suppressions should not be silently overridden by a repo that adds its own entries.

## Risks / Trade-offs

**Suppression is silent**: when a hint matches, no finding is emitted and nothing in the output indicates it was suppressed. An operator who adds "jan" to their hints list will silently miss all real names containing "jan" (e.g. "Jan de Vries"). Mitigated by: (a) the hints list is empty by default and opt-in, (b) operators are expected to use org/project-specific terms, not common names. Documented in USERMANUAL.

**Punctuation attached to tokens**: value `"Exampleco, Treasury"` tokenises to `{"exampleco,", "treasury"}` on whitespace split. The hint `"exampleco"` (without comma) would not match `"exampleco,"`. This is consistent with `presidio_pii`'s behaviour and with general expectations for word-level matching in free text. Operators can work around it by adding the punctuated form as a separate hint, or the value can be stripped of punctuation before matching if this proves a real problem in a follow-up.
