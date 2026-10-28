## 1. Config system (engine)

- [x] 1.1 Add `list_field_provenance: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)` to the `ZeppelinConfig` dataclass in `src/zeppelin/config.py` (engine)
- [x] 1.2 Add module-level constant `_ADDITIVE_LIST_FIELDS: frozenset[tuple[str, str]]` in `src/zeppelin/config.py` containing the four `(presidio_pii, <field>)` tuples (`technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`) (engine)
- [x] 1.3 Add `_apply_shipped_defaults(config)` helper in `src/zeppelin/config.py` that looks up `ConfigOption.default` for `presidio_pii.technical_terms` via the plugin registry, seeds `plugin_configs["presidio_pii"]["technical_terms"]` with it, and stamps each term's provenance as `"shipped"` in `list_field_provenance` (engine)
- [x] 1.4 Add `layer: Literal["shipped", "org", "repo"]` keyword parameter to the internal `_apply_toml` helper in `src/zeppelin/config.py` and update every call site to pass the correct layer string (engine)
- [x] 1.5 Extend `_merge_plugin_configs` in `src/zeppelin/config.py`: when `(plugin_name, value_key) in _ADDITIVE_LIST_FIELDS` and the incoming value is a list, extend+dedup (preserving insertion order via `dict.fromkeys`) instead of replacing, and stamp each new term's provenance with the current layer (first layer wins for duplicates). All other list fields retain `merged.update(value)` replace semantics (engine)
- [x] 1.6 Invoke `_apply_shipped_defaults(config)` at the top of `load_config` before the org-file and repo-file passes (engine)
- [x] 1.7 Add tests covering: org adds to shipped defaults, repo adds on top of org+shipped, `technical_terms_exclude` removes merged entries at runtime (plugin-side), replace semantics preserved for `enabled_entities` and `languages`, provenance map correctly attributed per layer, missing org dir path, invalid TOML in org or repo (quality)

## 2. Plugin changes (plugins)

- [x] 2.1 Remove the hardcoded `_TECHNICAL_TERMS` frozenset (lines ~265-350) from `src/zeppelin/plugins/presidio_pii.py` (plugins)
- [x] 2.2 Add module-level constant `_DEFAULT_TECHNICAL_TERMS: list[str]` in `src/zeppelin/plugins/presidio_pii.py` with ~70 lowercase entries covering the existing frozenset plus the new additions (`cloud`, `run`, `linting`, `setup`) (plugins)
- [x] 2.3 Append six new `ConfigOption` entries to `PresidioPiiPlugin.config_schema()`: `technical_terms` (list[str], default=`_DEFAULT_TECHNICAL_TERMS`), `technical_terms_exclude` (list[str], default=[]), `false_positive_hints` (list[str], default=[]), `false_positive_hints_exclude` (list[str], default=[]), `hint_penalty_single` (float, default=0.25, min=0.0, max=1.0), `hint_penalty_multiple` (float, default=0.35, min=0.0, max=1.0) with the descriptions from design.md Decision 2 (plugins)
- [x] 2.4 Update `configure()` in `src/zeppelin/plugins/presidio_pii.py` to read the six new fields, compute `self._effective_hints: set[tuple[str, ...]]` as `(technical_terms ∪ false_positive_hints) − (technical_terms_exclude ∪ false_positive_hints_exclude)` with normalisation (trim, lowercase, whitespace-split, drop empties, store as tuple), and store `self._hint_penalty_single` / `self._hint_penalty_multiple` (plugins)
- [x] 2.5 Refactor `_person_confidence()` in `src/zeppelin/plugins/presidio_pii.py` to return `tuple[float, int]` (confidence, tier) instead of just float; update the tier-assignment logic so the returned int is 1/2/3 matching the existing tier rules (plugins)
- [x] 2.6 Replace the existing `_TECHNICAL_TERMS` penalty block (lines ~716-729) in `_person_confidence()` with the graduated hit-count penalty described in design.md Decision 1: build `match_words_lower` from the matched text, count hits as entries whose tuple words are all present in the set, apply `_hint_penalty_multiple` for hits >= 2 else `_hint_penalty_single` for hits == 1. Penalty goes after the Presidio-floor cap and before the final clamp (plugins)
- [x] 2.7 Update `_make_finding()` in `src/zeppelin/plugins/presidio_pii.py` to accept the tier from `_person_confidence`, and set `metadata["co_occurrence_applied"] = True` if and only if `tier == 1` (plugins)
- [x] 2.8 Bump `PresidioPiiPlugin.version` to `"0.3.0"` in `src/zeppelin/plugins/presidio_pii.py` (plugins)
- [x] 2.9 Add tests covering: penalty algorithm at 0 hits / 1 hit / 2 hits / 3+ hits, multi-word entry AND semantics (`("fictitious", "holdings")` requires both), case-insensitive matching, substring non-match (`("cloud",)` does not match `"CloudFormation"`), duplicate words in match count once (`"Cloud Cloud Foundation"` → 1 hit), exclude list removes entries from the effective set, penalty floats read from config, `co_occurrence_applied` set on tier 1 only, LOCATION findings never set the flag (quality)

## 3. Context adjustment double-counting fix (engine)

- [x] 3.1 Update the docstring at the `_handle_csv_file` consumer site in `src/zeppelin/context_adjustment.py` (line ~453) to document that `co_occurrence_applied` means "context keyword already applied as primary evidence" — applies to both structured_pii and presidio_pii Tier 1 (engine)
- [x] 3.2 Update the docstring at the `_handle_json_yaml_file` consumer site in `src/zeppelin/context_adjustment.py` (line ~507) with the same generalised meaning (engine)
- [x] 3.3 Update the docstring at `_apply_cooccurrence_boosting` in `src/zeppelin/context_adjustment.py` (line ~626) with the same generalised meaning — finding is skipped for its own boost but still acts as a neighbour (engine)
- [x] 3.4 Update the docstring at the `co_occurrence_applied` setter site in `src/zeppelin/plugins/structured_pii.py` (line ~745) to note the flag is also set by presidio_pii on Tier 1 findings (engine)
- [x] 3.5 Confirm no logic changes are needed in `context_adjustment.py` — the existing skip behaviour on all three consumer sites already produces the correct outcome for presidio_pii Tier 1 findings (engine)
- [x] 3.6 Add tests covering: Tier 1 presidio finding on a YAML `name:` line does NOT receive the file-type boost; Tier 2 or Tier 3 presidio finding on a YAML `name:` line DOES still receive the file-type boost; Tier 1 presidio finding does NOT receive a co-occurrence boost but is still used as a neighbour when boosting other findings; CSV handler also skips Tier 1 presidio findings (quality)

## 4. TUI (plugins)

- [x] 4.1 Add `ProvenanceListEditorModal` as a subclass of `ListEditorModal` in `src/zeppelin/tui/settings.py`: constructor accepts shipped / org / repo lists plus title; renders three visually-separated collapsible sections ("Shipped defaults (N)", "Org additions (N)", "Your additions (N)"); only "Your additions" responds to add/edit/delete keybindings; on confirm dismisses with the edited repo list only (plugins)
- [x] 4.2 Omit the "Org additions" section entirely when the org list is empty (plugins)
- [x] 4.3 Update `SettingsScreen._edit_plugin_option` in `src/zeppelin/tui/settings.py` (~line 1054) to detect `(plugin_name, option_key) == ("presidio_pii", "technical_terms")`, split the current list via `ZeppelinConfig.list_field_provenance[("presidio_pii", "technical_terms")]` into shipped/org/repo buckets, and open `ProvenanceListEditorModal`. All other list options (including the three other additive fields) continue to use the standard `ListEditorModal` (plugins)
- [x] 4.4 Update `SettingsScreen._on_plugin_list_edited` in `src/zeppelin/tui/settings.py` (~line 1410) so that when the edited option is `("presidio_pii", "technical_terms")` it writes ONLY the repo-layer list back to `plugin_configs["presidio_pii"]["technical_terms"]` (not the merged list), and updates `list_field_provenance[("presidio_pii", "technical_terms")]` by stamping new repo entries as `"repo"` and removing stamps for deleted repo entries. Shipped and org stamps are untouched (plugins)
- [x] 4.5 Update the `presidio_pii` plugin settings panel summary line for `technical_terms` to show `"N terms (M default + K yours)"` where M = shipped count, K = repo count; the panel also shows a "False Positive Suppression" group containing the four new list fields (plugins)
- [x] 4.6 Add tests covering: `ProvenanceListEditorModal` renders shipped read-only, org read-only, repo editable; confirming the modal returns only repo additions; `list_field_provenance` is updated correctly after an edit (add + delete); the standard `ListEditorModal` is used for `technical_terms_exclude`, `false_positive_hints`, and `false_positive_hints_exclude`; org section is hidden when empty (quality)

## 5. Documentation (quality)

- [x] 5.1 Update `docs/design/ARCHITECTURE.md`: document the four additive list fields under the config layering section, the `list_field_provenance` parallel structure, and the generalised meaning of `metadata["co_occurrence_applied"]` (now set by both structured_pii and presidio_pii Tier 1)
- [x] 5.2 Update `docs/USERMANUAL.md`: add a "False Positive Suppression" subsection under presidio_pii covering `technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`, `hint_penalty_single`, `hint_penalty_multiple`. Include TOML examples, explain the graduated penalty (single vs multiple hits), explain case-insensitive whole-word matching with AND semantics for multi-word entries, and explain the three-layer additive merge (shipped ∪ org ∪ repo) minus exclude lists
- [x] 5.3 No QUICKSTART.md changes needed — the feature works out of the box via shipped defaults; additional configuration is opt-in

## 6. pii-expert review

- [x] 6.1 Review the penalty thresholds (`hint_penalty_single = 0.25`, `hint_penalty_multiple = 0.35`) against the confidence tier system: confirm these values push the target false positive cases (e.g., "Run Linting", "Setup Cloud") to suppressed or LOW trust while leaving real names (e.g., "Jan Lambda" with one hit) at review-visible trust (pii-expert)
- [x] 6.2 Review the `_DEFAULT_TECHNICAL_TERMS` list for false-negative risk: flag any entries that could suppress real Dutch, German, or Nordic names (e.g., surnames or given names colliding with shipped terms). Propose removals or opt-out guidance (pii-expert)
- [x] 6.3 Review the double-counting fix: confirm that blocking the file-type boost and co-occurrence boost on Tier 1 presidio findings does not risk suppressing genuine detections — specifically check the CSV handler path and the Tier 1 + co-occurrence interaction (pii-expert)

## 7. Verify

- [x] 7.1 Run `zeppelin scan sample_data/ --no-cache` and confirm the output matches `docs/SAMPLE_DATA.md` (expected findings still present, no unexpected suppressions)
- [x] 7.2 Confirm that a `"Run *"` step-name finding in a GitHub Actions workflow YAML (from sample data or a dedicated fixture) no longer reaches `confirmed` trust level
- [x] 7.3 Confirm that names in `tests/assets/remedy_raw.csv` are still detected at their previously recorded trust levels
- [x] 7.4 Run `ruff check` and `ruff format` on all changed files
