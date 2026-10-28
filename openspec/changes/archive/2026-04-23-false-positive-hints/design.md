## Context

The `presidio_pii` plugin detects person names via spaCy NER. NER on code repositories produces a steady stream of false positives on technical terms ("Run", "Cloud", "Linting", "Setup") and organisation-specific vocabulary (customer names, project codenames, internal service names). Today, a hardcoded `_TECHNICAL_TERMS` frozenset of 47 entries applies a flat -0.25 confidence penalty. That list is invisible to users, cannot be extended for an org's own vocabulary, and cannot be tuned if a legitimate name collides with one of its entries.

A second problem compounds the first: YAML/JSON findings receive two independent confidence boosts from the same `name:` key on the same line — once inside `presidio_pii` (Tier 1 context keyword) and once in `context_adjustment._handle_json_yaml_file`. This pushes CI-config findings to 0.85+ before any real co-occurrence evidence accumulates.

This design covers (a) promoting the hardcoded list to two user-configurable lists with a graduated penalty, (b) additively merging those lists across config layers with per-term provenance for the TUI, and (c) fixing the double-counting by reusing the existing `co_occurrence_applied` flag.

## Goals / Non-Goals

**Goals:**
- Remove the hidden `_TECHNICAL_TERMS` frozenset. All suppression vocabulary is declared in plugin config, visible and overridable.
- Ship ~70 sensible defaults for `technical_terms` so zero-config users still benefit. Empty defaults for `false_positive_hints`.
- Let org and repo config layers *add* terms without overwriting shipped defaults, with per-layer opt-out via `_exclude` companion lists.
- Two-hit penalty stronger than one-hit penalty: a match with two technical terms is stronger evidence of a false positive than a match with one.
- Preserve replace-semantics for every other list-valued plugin option. The additive rule is scoped to four named fields only.
- Fix YAML/JSON double-counting without introducing new metadata keys.
- TUI can render shipped/org/repo sections for `technical_terms` so a repo user does not see org terms as their own.

**Non-Goals:**
- Changing `structured_pii` or any other plugin's use of `co_occurrence_applied`.
- Per-plugin additive merging in general. The additive rule is an exception for suppression vocabulary, not a new default.
- Rewriting the TUI list editor. We extend it for the one case that needs sections; every other list remains the standard editor.
- Any change to the `ConfigOption` dataclass schema or the `config_schema()` protocol.
- Supporting regex entries or wildcard matches inside these lists. Entries are plain strings matched as whole words.

## Decisions

### Decision 1: Penalty computation algorithm

The penalty is applied inside `_person_confidence()` after the existing tier/Presidio-floor logic, replacing the current `_TECHNICAL_TERMS` block at lines ~716-729 of `presidio_pii.py`.

**Effective set construction** happens once per scan, in `configure()`:

```
effective_terms = (technical_terms ∪ false_positive_hints) \ (technical_terms_exclude ∪ false_positive_hints_exclude)
```

Stored on the plugin instance as `self._effective_hints: set[tuple[str, ...]]` — a set of word-tuples, each entry pre-normalised. See below for normalisation.

**Normalisation** (applied to every entry at `configure()` time):

1. Trim outer whitespace.
2. Lowercase via `str.lower()`.
3. Split on any run of whitespace (`str.split()` with no arguments).
4. Drop if the split yields zero tokens.
5. Store as `tuple[str, ...]` — so `"Fictitious Holdings"` becomes `("fictitious", "holdings")`, and `"Cloud"` becomes `("cloud",)`.

A `set[tuple[str, ...]]` collapses duplicates automatically and makes hit counting O(len(terms)) in the hot path.

**Per-finding matching** inside `_person_confidence()`:

```python
# After the Presidio-floor check, before the final clamp.
match_words_lower = {w.lower() for w in matched_text.split()}
if self._effective_hints and match_words_lower:
    hits = sum(
        1 for entry in self._effective_hints
        if all(word in match_words_lower for word in entry)
    )
    if hits >= 2:
        confidence -= self._hint_penalty_multiple
    elif hits == 1:
        confidence -= self._hint_penalty_single
    # Log which entries fired for debugging
```

Walkthrough:

- `matched_text = "Run Linting"` → `match_words_lower = {"run", "linting"}`.
  - Entry `("run",)` → `"run" in match_words_lower` → **hits +1**.
  - Entry `("linting",)` → `"linting" in match_words_lower` → **hits +1**.
  - `hits == 2` → multiple penalty (-0.35 by default).
- `matched_text = "Setup Alice"` → `match_words_lower = {"setup", "alice"}`.
  - Entry `("setup",)` fires, `("alice",)` does not exist → **hits == 1** → single penalty (-0.25).
- `matched_text = "Fictitious Holdings"` → `match_words_lower = {"fictitious", "holdings"}`.
  - Entry `("fictitious", "holdings")` → both present → **hits +1** (one unique entry fires regardless of its length).
  - Entries `("fictitious",)` or `("holdings",)` can also fire independently if present. If only the multi-word entry is configured, `hits == 1`.
- `matched_text = "Cloud Cloud Foundation"` (unlikely but defined) → `match_words_lower = {"cloud", "foundation"}` — the set collapses duplicate words. `("cloud",)` fires once. `hits == 1`. This is intentional: duplicate words in the match do not inflate the hit count.

**Substring non-match** is guaranteed by using `in` against the set of split words, never against the raw string. `("cloud",)` does not match `"CloudFormation"` because splitting `"CloudFormation"` yields `{"cloudformation"}` after lowercasing, and `"cloud" in {"cloudformation"}` is False.

**Placement in the flow** (inside `_person_confidence()`):

1. Compute tier + `base_confidence + tier_adjustments[tier]` as today.
2. Apply Presidio score floor cap (`if presidio_score < 0.5: confidence = min(confidence, 0.55)`).
3. **New**: apply graduated hint penalty (single/multiple/none).
4. Final clamp to `[0.0, 0.99]`.

Rationale for order: the floor cap expresses "NER itself was weak evidence"; the hint penalty expresses "the matched text looks like tech vocabulary". Both should stack. Applying the hint penalty after the floor cap means a Tier 1 Presidio-weak finding that also hits two technical terms goes from `0.55 → 0.20`, which is the correct outcome — all three signals point at a false positive.

**No penalty when `co_occurrence_applied` was set by this plugin on Tier 1**: the penalty still applies. The `co_occurrence_applied` flag blocks *downstream* double-counting in `context_adjustment`, not the hint penalty itself. The two mechanisms are independent and must remain so — a Tier 1 finding that also matches technical terms should still be penalised for the tech-term evidence.

### Decision 2: Config schema — new fields

Six new entries appended to `PresidioPiiPlugin.config_schema()`:

```python
ConfigOption(
    key="technical_terms",
    type="list[str]",
    default=_DEFAULT_TECHNICAL_TERMS,  # ~70 lowercase entries, see Decision 4
    description=(
        "Words treated as evidence that a detected PERSON is a false positive. "
        "Ships with tech/infra defaults; additional entries from org/repo config "
        "are merged in additively. Case-insensitive, word-level match."
    ),
),
ConfigOption(
    key="technical_terms_exclude",
    type="list[str]",
    default=[],
    description=(
        "Entries to remove from the merged technical_terms list "
        "(e.g., if a colleague's surname collides with a default term). "
        "Merged additively across config layers."
    ),
),
ConfigOption(
    key="false_positive_hints",
    type="list[str]",
    default=[],
    description=(
        "Repo- or org-specific words known not to be person names "
        "(company names, project codenames). Same penalty semantics as "
        "technical_terms. Merged additively across config layers."
    ),
),
ConfigOption(
    key="false_positive_hints_exclude",
    type="list[str]",
    default=[],
    description=(
        "Entries to remove from the merged false_positive_hints list. "
        "Merged additively across config layers."
    ),
),
ConfigOption(
    key="hint_penalty_single",
    type="float",
    default=0.25,
    description=(
        "Confidence penalty when a PERSON match contains exactly one "
        "entry from the merged hints lists."
    ),
    min=0.0,
    max=1.0,
),
ConfigOption(
    key="hint_penalty_multiple",
    type="float",
    default=0.35,
    description=(
        "Confidence penalty when a PERSON match contains two or more "
        "distinct entries from the merged hints lists."
    ),
    min=0.0,
    max=1.0,
),
```

**Penalty defaults are stored as positive floats** (`0.25`, `0.35`) and subtracted in code. This matches how users naturally think about "how much to lower" in a TUI range `[0.0, 1.0]` and matches the existing `single_name_penalty` and `ner_confidence_factor` patterns.

**`min=0.0, max=1.0` on the penalty fields** is a deliberate soft-validation bound. A penalty of 1.0 effectively always-suppresses any matched finding, which is valid behaviour for a user who wants hard suppression. A penalty of 0.0 disables the mechanism. Both ends are meaningful.

**No constraint is expressed between `hint_penalty_single` and `hint_penalty_multiple`.** The `ConfigOption` schema has no cross-field validator. If a user sets `multiple=0.1, single=0.5` we accept it — odd, but within the declared range. Documenting the invariant in the description would be misleading (it isn't enforced).

### Decision 3: Config merge — additive fields with provenance

The four additive fields: `technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`. All four live under `[plugins.presidio_pii]` in TOML. **No other list-valued key in any plugin changes semantics**; `enabled_entities`, `languages`, `internal_domains`, `extra_args`, `suppress_placeholder_values` etc. remain replace-on-merge as today.

**Data shape at the config layer.** The `ZeppelinConfig.plugin_configs` dict continues to hold the *flat merged plugin config* that the plugin's `configure()` receives. Provenance is tracked in a **parallel structure** on `ZeppelinConfig`, not inlined into the plugin config dict:

```python
@dataclass(slots=True)
class ZeppelinConfig:
    ...
    # NEW: per-term layer attribution for additive list fields.
    # Keyed by (plugin_name, field_name) -> {term: layer}
    # where layer ∈ {"shipped", "org", "repo"}.
    list_field_provenance: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
```

Why a parallel structure rather than embedding provenance inside `plugin_configs`:

- The plugin `configure()` signature is `config: dict[str, Any]` — changing the value type for four special keys to something like `list[tuple[str, str]]` breaks the plugin contract and leaks merge internals into every plugin. Only `presidio_pii` is affected today; adding a stateless parallel map keeps the blast radius tiny.
- The TUI already receives the full `ZeppelinConfig`, so it can look up provenance directly without a plugin round-trip.
- TOML writing is unchanged: `_config_to_toml_dict` already iterates `plugin_configs` and writes lists as-is. Provenance is never written to disk — it is recomputed on every `load_config` call.
- Cache invalidation is unaffected: the scan cache keys off `plugin.version`, not provenance.

**Merge algorithm** (replaces the relevant portion of `_merge_plugin_configs` and `_apply_toml`):

1. `load_config` gains a private helper `_apply_toml(config, raw, *, layer: Literal["shipped", "org", "repo"])`. The caller passes the layer string for each `_apply_toml` invocation.
2. Before the existing org-file and repo-file passes, `load_config` calls `_apply_shipped_defaults(config)` which seeds `plugin_configs["presidio_pii"]["technical_terms"] = list(_DEFAULT_TECHNICAL_TERMS)` and stamps each default term's provenance as `"shipped"`. No other schema defaults are seeded — plugins apply their own defaults inside `configure()`, same as today.
3. Inside `_merge_plugin_configs`, for each plugin-key and value-key:
   - If `(plugin_name, value_key)` is one of the four additive fields and the incoming value is a list, **extend** the existing list instead of replacing it, deduping while preserving insertion order (`dict.fromkeys` trick). Every incoming term's provenance is stamped with the current `layer`. If the same term already appears from an earlier layer, the earlier provenance wins.
   - Otherwise, use the existing `merged.update(value)` replace semantics.
4. After all layers are applied, `configure()` receives a single flat merged dict. It computes the effective set:

```
effective = (tt ∪ fph) − (tte ∪ fphe)
```

The exclude lists are applied *to the plugin's effective set at runtime*, not mutated back into the merged config. This matters because the TUI needs to render the pre-exclude lists to let the user see which shipped entries they have opted out of.

**The four field names are hardcoded in config.py** as a module-level constant:

```python
# config.py
_ADDITIVE_LIST_FIELDS: frozenset[tuple[str, str]] = frozenset({
    ("presidio_pii", "technical_terms"),
    ("presidio_pii", "technical_terms_exclude"),
    ("presidio_pii", "false_positive_hints"),
    ("presidio_pii", "false_positive_hints_exclude"),
})
```

Living here and not in the plugin is the right call: merge semantics belong to the config layer. If another plugin ever needs the same treatment, we add to this frozenset. We deliberately do not invent a generic "additive" flag on `ConfigOption` — four fields in one plugin is not enough signal to generalise.

### Decision 4: Shipped defaults location

**Choice: Option B — as the `default` value in `ConfigOption` for `technical_terms`, combined with a module-level constant in `presidio_pii.py`.**

```python
# presidio_pii.py
_DEFAULT_TECHNICAL_TERMS: list[str] = [
    "api", "token", "key", "admin", "user", "system", "config",
    # ... full list, ~70 entries, all lowercase ...
]
```

`ConfigOption(key="technical_terms", ..., default=_DEFAULT_TECHNICAL_TERMS)`.

The merge layer (`load_config`) reads this constant via `registry.get_schema("presidio_pii")` and seeds the shipped layer from it. This is a one-time lookup at config load.

**Why not Option A (shipped `.zeppelin.toml` template):**

- Zeppelin currently has no shipped TOML file. The "defaults" live in Python dataclasses (`ZeppelinConfig`, `ThresholdConfig`, `ContextAdjustmentConfig`) and in each plugin's `ConfigOption.default` values. Introducing a shipped TOML just for one plugin's list field creates a fourth defaults location with no clear home for the others. It is the largest change for the smallest benefit.
- Packaging a data file requires `importlib.resources` or similar and a matching `pyproject.toml` entry. More moving parts than the problem justifies.

**Why not Option C (hardcoded in `configure()` as a plain fallback):**

- The TUI settings screen reads defaults from `ConfigOption.default`, not from a plugin's private `configure()` behaviour. Putting the list inside `configure()` would leave the TUI unable to render the full shipped-defaults section — it would see an empty default and be forced to re-derive the list from the plugin at render time.
- The `_is_default_value` check in `_config_to_toml_dict` compares against `opt.default` to decide whether to omit a key. If the default were hidden in `configure()`, a repo that kept the full shipped list as its `technical_terms` value would round-trip the entire list into its own `.zeppelin.toml` — defeating the "only non-default values written" rule.

**Provenance interaction.** Option B makes provenance trivial to compute: every entry whose string is present in `ConfigOption.default` *and* was not re-declared at the org/repo layer is `"shipped"`. Every entry declared at org is `"org"`. Every entry declared at repo is `"repo"`. The merge code stamps these as it runs.

**Consequence: `ConfigOption.default` for `technical_terms` is a non-empty list shared across plugin instances.** The existing code in `settings.py` (`_is_default_value`, `_format_value`, TOML writing) already handles list defaults — `gitleaks.suppress_placeholder_values` is the precedent, with 12 entries.

### Decision 5: co_occurrence_applied reuse for double-counting fix

**Semantic check.** In `structured_pii`, `co_occurrence_applied=True` means "the plugin already used the structural key/column name as primary evidence; external boosting on the same key is double-counting." The flag is consumed in three places in `context_adjustment.py`:

- Line 453 (`_handle_csv_file` — PII boost from column headers): skip if already applied.
- Line 507 (`_handle_json_yaml_file` — PII/SECRET boost from line-level keys): skip if already applied.
- Line 626 (`_apply_cooccurrence_boosting`): *do not boost this finding, but still let it act as a neighbour for others*.

All three consumers do exactly what we want for Tier 1 `presidio_pii` findings: the plugin has already rewarded the context keyword internally, so external boosts would double-count. We reuse the flag verbatim. No new metadata key, no new consumer logic.

**Exact condition for setting the flag in `presidio_pii`.**

Set `metadata["co_occurrence_applied"] = True` inside `_make_finding()` **if and only if** the computed person confidence was assigned via Tier 1 (context-confirmed: `has_context=True and len(words) >= 2`).

Implementation: `_person_confidence` returns the tier alongside confidence (via a small refactor to return `tuple[float, int]` where int is the tier: 1/2/3). `_make_finding` sets the flag when tier == 1:

```python
confidence, tier = self._person_confidence(result.score, matched_text, line)
...
metadata = {
    "entity_type": entity_type,
    "presidio_score": result.score,
    "recognizer": recognizer,
}
if tier == 1:
    metadata["co_occurrence_applied"] = True
return Finding(..., metadata=metadata)
```

**Why tier 1 only:** Tiers 2 and 3 derive from structural evidence (number of words, connectors), not from a keyword on the same line. A JSON/YAML file-type boost on a Tier 2 finding is not a double-count — the boost is evidence the structural name also sits under a `name:` key, which is independent supporting evidence. Only Tier 1 *already* incorporates the on-line keyword signal.

**LOCATION entities never set the flag.** LOCATION uses the legacy discount model; the Tier system is PERSON-specific. The existing `context_adjustment` boosts on LOCATION findings carry on working as before.

**Side-effect check.** Setting `co_occurrence_applied` on a Tier 1 presidio finding affects:

- **Pass 1 CSV handler (line 450-454):** skips the PII boost. Desired — the Tier 1 promotion already captured the label. Without the flag we would double-count if a CSV had both a `name` column header *and* the matched row line contained "Name:" in a cell (rare but real).
- **Pass 1.5 JSON/YAML handler (line 500-508):** skips the key-name boost. Desired — this is the primary bug we are fixing.
- **Pass 2 co-occurrence boosting (line 619-633):** the Tier 1 finding does not receive a co-occurrence boost but still acts as a neighbour for other findings. Desired — a Tier 1 context-confirmed person is already near the confidence cap; further boosting on adjacent findings from different detectors is the double-count we are eliminating.

The third case is worth calling out: it means a Tier 1 presidio finding sitting next to, say, a regex-detected email will no longer jump from 0.85 to 0.93 via co-occurrence. It will stay at 0.85. This is a minor behavioural change in the right direction — the Tier 1 promotion already acknowledged the surrounding context.

### Decision 6: TUI — three-section editor

The standard `ListEditorModal` (`tui/settings.py` lines 172-317) cannot render three sections with per-section editability rules. Rather than fork it, add a subclass `ProvenanceListEditorModal` that:

- Accepts three lists: `shipped`, `org`, `repo`, plus a title.
- Renders three visually-separated `ListView` groups in one modal:
  - "Shipped defaults (N)" — read-only, collapsed by default.
  - "Org additions (N)" — read-only, collapsed by default. Omitted entirely if empty.
  - "Your additions (N)" — editable; the existing add/delete/edit keybindings act on this section only.
- On confirm, dismisses with `list[str]` = the edited `repo` list only. Shipped and org entries are returned unchanged in the parallel map (see below).

**Data passed to the TUI.** `SettingsScreen._edit_plugin_option` gains a branch: when the option key is `("presidio_pii", "technical_terms")`, it reads from `ZeppelinConfig.list_field_provenance[(plugin_name, field_name)]` to split the current merged list into shipped / org / repo buckets, then opens `ProvenanceListEditorModal`. The other three additive fields (`technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`) use the standard `ListEditorModal` unchanged — they ship empty, so there is no shipped-vs-user distinction worth drawing.

Rationale: only `technical_terms` has non-empty shipped defaults today. Building a general "three-section editor" for every additive list would be over-engineering. We build it for the one case that needs it; if exclude-lists ever grow shipped defaults in the future, we switch them over to the same widget with one call-site change.

**What gets written to `.zeppelin.toml`.** On save, `_config_to_toml_dict` continues to diff the merged value against `ConfigOption.default`. For `technical_terms`:

- The `ConfigOption.default` is the shipped list.
- `plugin_configs["presidio_pii"]["technical_terms"]` holds **only the repo-layer additions** after `SettingsScreen` writes back from the modal — not the shipped ∪ org ∪ repo merged value.
- Diffing repo-only against shipped-default yields: if repo-only is empty, omit the key (no TOML entry); if repo-only is non-empty, write it as the repo's list.

This requires one change in the settings screen flow: when the modal confirms, `_on_plugin_list_edited` writes `pconf["technical_terms"] = <repo_only_list>`. It does NOT write the merged list. The shipped and org layers are always recomputed at `load_config` time.

**Provenance after an edit.** After the modal saves and before re-rendering the plugin panel, `SettingsScreen` updates `list_field_provenance[("presidio_pii", "technical_terms")]` to reflect the new repo entries (add missing ones stamped as `"repo"`; remove any repo entries the user deleted). Shipped and org stamps are untouched. This keeps the in-memory model consistent without needing a full config reload.

**Exclude-list UX.** `technical_terms_exclude` needs no special widget: the user types the exact term they want to opt out of, and the plugin's effective-set computation removes it. The TUI description field guides this: `"Entries to remove from the merged technical_terms list (e.g., if a colleague's surname collides with a default term)."` A future enhancement could prefill an autocomplete from the shipped+org list, but that is out of scope here.

### Decision 7: Plugin version bump

`version = "0.3.0"` (up from `"0.2.0"`). Minor-version bump: the public detection behaviour changes in a user-visible way (a finding's confidence may shift up or down based on new config fields), but no detector is added or removed and no finding schema field changes. Cached findings from 0.2.0 must be invalidated because confidence values will differ — the cache keys off `plugin.version`, which handles this automatically.

## Architecture

Data flow, from TOML on disk to finding output:

```
  ┌──────────────────────┐     ┌──────────────────────┐     ┌──────────────────────┐
  │ ConfigOption.default │     │ org .zeppelin.toml   │     │ repo .zeppelin.toml  │
  │ (shipped terms)      │     │ [plugins.presidio_pii]│    │ [plugins.presidio_pii]│
  │                      │     │ technical_terms=[..] │     │ technical_terms=[..] │
  └─────────┬────────────┘     └──────────┬───────────┘     └──────────┬───────────┘
            │                             │                             │
            │     _apply_shipped_defaults │     _apply_toml(layer="org")│   _apply_toml(layer="repo")
            ▼                             ▼                             ▼
  ┌─────────────────────────────────────────────────────────────────────────────┐
  │ load_config()                                                                │
  │                                                                              │
  │   ZeppelinConfig                                                             │
  │     plugin_configs["presidio_pii"] = { technical_terms: [...merged...], }    │
  │     list_field_provenance[("presidio_pii","technical_terms")] = {           │
  │         "api": "shipped", "token": "shipped", ...                            │
  │         "customercodename": "org", ...                                       │
  │         "myterm": "repo", ...                                                │
  │     }                                                                        │
  └──────────────────────────────────┬──────────────────────────────────────────┘
                                     │
                ┌────────────────────┴───────────────────┐
                │                                        │
                ▼                                        ▼
  ┌─────────────────────────────┐          ┌─────────────────────────────┐
  │ PresidioPiiPlugin.configure │          │ TUI SettingsScreen           │
  │   _effective_hints = {       │          │   renders shipped / org /    │
  │     ("api",), ...            │          │   repo sections for          │
  │     exclusions removed       │          │   technical_terms            │
  │   }                          │          └─────────────────────────────┘
  │   _hint_penalty_single       │
  │   _hint_penalty_multiple     │
  └──────────────┬──────────────┘
                 │  .scan(context)
                 ▼
  ┌─────────────────────────────────────────────────────────┐
  │ _person_confidence(presidio_score, matched_text, line)   │
  │                                                          │
  │   1. tier + base_confidence via existing logic           │
  │   2. Presidio floor cap if score < 0.5                   │
  │   3. NEW: match_words_lower = set(split+lower)           │
  │      hits = count of effective_hints that fit in words   │
  │      penalty = multiple if hits>=2 else single if hits==1│
  │   4. clamp [0.0, 0.99]                                   │
  │   return (confidence, tier)                              │
  └──────────────┬──────────────────────────────────────────┘
                 │
                 ▼
  ┌─────────────────────────────────────────────────────────┐
  │ _make_finding                                             │
  │   Finding.metadata["co_occurrence_applied"] = True        │
  │     iff tier == 1                                         │
  └──────────────┬──────────────────────────────────────────┘
                 │
                 ▼
  ┌─────────────────────────────────────────────────────────┐
  │ context_adjustment pipeline (unchanged code)              │
  │   Pass 1.5 _handle_json_yaml_file: skips if              │
  │     co_occurrence_applied — fixes double-counting.        │
  │   Pass 2 co-occurrence boost: same skip rule.             │
  └──────────────┬──────────────────────────────────────────┘
                 │
                 ▼
               Finding output (JSON / SARIF / TUI / stdout)
```

Key property: provenance never touches the finding pipeline. It exists purely to serve the TUI's render-time need to split a merged list into layers. The plugin works only with `_effective_hints: set[tuple[str, ...]]` — a flat, post-merge set.

## Risks / Trade-offs

**Graduated penalty suppressing a real name at 2-hit.** A Dutch name like "Van Lambda" is contrived but possible: "Van" is a connector, "Lambda" is a shipped tech term. The single-hit case in that example: 0.72 (Tier 3) − 0.25 = 0.47 → still LOW trust, visible. Two legitimate surname words both matching shipped tech terms would require something like "Docker Terraform" as a name, which is implausible. The single-word case covers the realistic collision surface; the two-hit threshold adds protection against "Run Linting"-style phrases without punishing real names. **Mitigation already designed in**: `technical_terms_exclude` lets any team opt out a specific term they have a name collision with. The edit is one line of TOML.

**Provenance map adds a second data structure tracking config state.** `ZeppelinConfig` now has two shapes that must stay in sync: `plugin_configs[plugin][field]` (a list) and `list_field_provenance[(plugin, field)]` (a term→layer dict). Drift is the risk — a code path that mutates one without the other. Mitigation: the provenance map is only ever mutated by two call sites — `_apply_toml` at load, and `SettingsScreen._on_plugin_list_edited` at save. Both are narrow and testable. The provenance map is never serialised, so stale on-disk state cannot arise. If mutation logic diverges, the TUI renders wrong sections but detection is unaffected (the plugin only consumes the flat merged list).

**Reusing `co_occurrence_applied` changes the semantics of the flag subtly.** Today the flag means "structural plugin already used the key as primary evidence." After this change, it also means "presidio_pii already promoted to Tier 1 via on-line context keyword." Both cases satisfy the same invariant: *the evidence being used for the context boost was already counted once, and boosting again is double-counting*. The three consumers in `context_adjustment.py` all express exactly that — skip the boost. So reuse is semantically clean. The risk is future maintainers reading the flag as "structured_pii finding" rather than "context already applied". Mitigation: update the docstring at each of the three consumer sites *and* at the structured_pii setter site to describe the generalised meaning, so the flag's purpose is clear from any entry point.

**Replace-vs-additive inconsistency as cognitive load.** A user reading `.zeppelin.toml` in two adjacent sections sees `languages = ["en", "nl"]` (replaces) and `technical_terms = ["foo"]` (adds). This is a rough edge. Mitigation: the four additive fields are documented inline in the shipped `ConfigOption.description` strings ("Merged additively across config layers"). Other list fields have no such phrase. The TUI surfaces the distinction by showing shipped+org sections for `technical_terms` and a flat list for `languages`. We accept the inconsistency because the alternative — making all list fields additive — would silently change semantics of every plugin's config and break the existing `enabled_entities` override pattern.

**No validation that hint entries are single tokens.** A user could configure `technical_terms = ["don't touch this"]`. We normalise by whitespace-split, so that becomes the 3-word tuple `("don't", "touch", "this")` — a valid multi-word entry with AND semantics. Unintentional multi-word entries from stray whitespace are therefore silently more restrictive than the user meant. This is the same failure mode as typos (a user who writes `"Clod"` instead of `"Cloud"` gets no match). Acceptable — catching it would require either a warning heuristic (false positives of its own) or a strict single-token rule that breaks the "Fictitious Holdings" use case.
