# Proposal

## Why

A person name that the NER model tags together with neighbouring text is dropped, and the file can scan GREEN while it names a person. `# Klaus von Braun` in a Python file is the shortest case: the model returns `# Klaus von Braun` as one PERSON entity, name validation treats `#` as a word of the name, and the whole entity is rejected because that word is not capitalised. The same name on a line of its own is reported at 0.70 (REVIEW, AMBER).

The tracked report is https://github.com/schubergphilis/zeppelin/issues/185. It describes a leading comment marker. Measuring current `main` shows the same loss for text on any side of the name:

- 29 comment, list and heading styles with 8 synthetic names (232 one-line files): 23 names lost to validation, on `-- Name`, `# Name`, `/* Name */`, `** Name **`, `@Name`, `#Name` and `--Name`.
- Author lines such as `Name <mailbox@host>`, where the model sweeps the start of the address into the entity.
- Entities that run on into the next line (`Klaus Mueller\nreturn result`).

Where the model puts the entity boundary is not predictable per marker, so a list of markers to strip would fix the reported line and leave the others.

This fits the project's quality bar in `CLAUDE.md`: "A missed finding is not a bug — it is a data breach waiting to happen", "When in doubt, flag it", and "Confidence is earned, not assigned" (the recovered name gets the confidence its own structure and line earn, see design.md).

## What Changes

- **Name recovery in `presidio_pii`.** When a multi-word PERSON entity fails name validation, the plugin looks inside the entity for name-shaped runs of words — capitalised words and name connectors, on one line, separated only by spaces — and reports each run of two or more words that passes name validation on its own. The finding's text is the run (`Klaus von Braun`), not the entity (`# Klaus von Braun`).
- **Nothing changes for entities that pass validation today.** Their text, line and confidence stay byte for byte the same, so existing allow-list entries and baselines keep matching.
- **Confidence** of a recovered name follows the existing tiers (0.85 with a name label on its line, 0.70 for a strong structure, 0.52 for connector plus one word), computed from the recovered text and its own line, with the existing NER-score cap and hint penalties.
- **Plugin version** `0.4.0` → `0.5.0`, so the scan cache does not replay results from before the change.
- **Docs**: the user manual's NER section and the architecture document describe recovery and what it still misses.

### Detection quality

- **False negatives closed**: names behind or in front of markers, names followed by the start of an e-mail address, names in an entity that runs past the line end, names inside quotes and call parentheses that the model tagged with the punctuation.
- **False negatives that remain**: lines where the model tags nothing at all (23 of the 232 measured one-line files, and month-like first names such as "Jan" in some sentences); single-word names; lower-case names; a name whose parts are separated by punctuation inside the entity (`Mueller, Klaus`). The first group is tracked separately and is out of scope here.
- **False positives added**: a rejected entity sometimes holds a capitalised phrase that is not a name. Measured with the default English model on recorded scans (the recovery rule replayed over every rejected entity):

  | Data set | Findings today | Added | Of which REVIEW or CONFIRMED |
  |---|---|---|---|
  | Sample corpus (38 files) | 46 | 3 | 3 |
  | This repository (531 files) | 249 | 21 | 15 |
  | Third-party Python sources and package metadata (398 files) | 1116 | 59 | 59 |

  On this repository 14 of the 21 are synthetic person names in tests and docs, 7 are not names (4 of those at LOW). On the third-party sample nearly all are real author lines. The hint penalty (`technical_terms`, `false_positive_hints`) applies to recovered names as it does to any other.
- **Reported text**: a recovered run can still start with a capitalised non-name word that sat next to the name (`TODO Klaus Mueller`). Entities that pass validation today already have this property; cleaning reported names is a separate decision because it changes the text existing allow entries match on.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plugins-presidio-pii`: adds the requirement `name-recovery`. An entity that fails `name-validation` is still rejected as a whole; the new requirement states which parts of it are reported instead, with what text, line and confidence. No existing requirement text changes.

## Impact

- Code: `src/zeppelin/plugins/presidio_pii.py` only — the PERSON branch between name validation and finding construction, the module docstring, and `version`. No pipeline, cache, config or output-format code; no new configuration option; no new metadata key.
- Specs: `openspec/specs/plugins-presidio-pii/spec.md` (delta in this change).
- Tests: `tests/test_presidio_pii.py` (recovery rule, finding construction from a rejected entity, model-backed cases for the reported lines), model-backed tests over real-world file shapes, and `tests/corpus/expected-findings.tsv` regenerated (3 added findings expected) with `tests/corpus/README.md` updated where it documents those lines.
- Docs: `docs/USERMANUAL.md` (NER section), `docs/design/ARCHITECTURE.md` (presidio paragraph), `docs/design/PRESIDIO_CONFIDENCE_TUNING.md` (confidence rationale for recovered names).
- Repository housekeeping: path-scoped entries in the root `.zeppelin-allow` for names in new tests and docs, so the pull request's own scan stays classified as before.
- Users: a scan after the upgrade can report person names it did not report before, in the measured order of 5 to 10 percent more `person-name` findings. A repository that was GREEN only because every name in it sat behind a marker turns AMBER; that is the corrected result.
