## Why

Real-world scans show `structured_pii` producing false positives on organisation-specific values stored under name-like keys. The plugin classifies keys (`name:`, `owner_name:`, `contact:`) using the shared keyword registry and then emits a finding for any plausible-looking value — without ever inspecting the value itself. This means "Exampleco Treasury" under a `name:` key is treated identically to "Jan de Vries". With the sibling co-occurrence boost, a record like:

```yaml
owner:
  name: Exampleco Treasury
  email: test@test.nl
  created_at: 2024-01-15
```

produces a `key-inferred-name` finding at confidence 0.80 (base 0.70 + two PII siblings × 0.05). That is a CONFIRMED finding on a company name, not a person name.

The pattern is systematic: any organisation whose internal tooling uses `name:` fields for projects, accounts, teams, or system components will see this noise. There is no way to suppress it today beyond allow-listing individual values — which is the wrong tool for a class of values.

`presidio_pii` already solved the equivalent problem for NER-based detection with a `false_positive_hints` config option that suppresses findings when a hint word appears in the matched text. `structured_pii` needs the same escape valve.

## What Changes

Add a `false_positive_hints` config option to `[plugins.structured_pii]`. When any hint entry's words all appear in a cell or key value, the finding is suppressed entirely.

**Matching semantics** (identical to `presidio_pii`):

- Each hint entry is normalised to a tuple of lowercase words: `"Exampleco Treasury"` → `("exampleco", "treasury")`
- Matching is word-level and case-insensitive: the value is split on whitespace and compared as a set
- A multi-word hint requires ALL its words to appear in the value (AND semantics)
- If ANY hint entry matches, the finding is not emitted

**Scope**: the check applies in all three format paths — CSV cells, JSON values, YAML values.

**Example config:**

```toml
[plugins.structured_pii]
false_positive_hints = [
  "exampleco",
  "treasury",
  "acme",
  "fictitious",
  "support",
]
```

With this config, `name: "Exampleco Treasury"` → suppressed. `name: "Jan de Vries"` → finding emitted as before.

**Additive merge**: `false_positive_hints` uses additive merge semantics across config layers (org → repo), matching `presidio_pii`'s behaviour. An org config can add company-wide suppression terms; a repo config adds repo-specific ones. Neither list overwrites the other.

## Capabilities

### New Capabilities

- `plugins/structured_pii`: `false_positive_hints` config option — word-level, case-insensitive suppression for values under PII-classified keys. Applies to CSV cell values, JSON key values, and YAML key values. Empty by default.

### Modified Capabilities

- `shared/config`: `_ADDITIVE_LIST_FIELDS` extended to include `("structured_pii", "false_positive_hints")` so the field merges additively across config layers instead of replacing.

## Impact

- **`src/zeppelin/plugins/structured_pii.py`**: new `_normalise_hint_entries()` helper; `_false_positive_hints` field; `configure()` and `config_schema()` wired; suppression check in `_scan_rows` and `_scan_mappings`; version bumped `0.2.0` → `0.2.1`
- **`src/zeppelin/config.py`**: `_ADDITIVE_LIST_FIELDS` gains `("structured_pii", "false_positive_hints")`
- **`tests/test_structured_pii.py`**: new `TestFalsePositiveHints` class (7 tests)
- **`docs/USERMANUAL.md`**: false-positive suppression paragraph in the structured data detection section; commented example in the config block
- **`docs/design/ARCHITECTURE.md`**: additive merge section updated to include the new field

**Detection quality impact**: false positive rate decreases for org-specific names appearing under name-like keys. True positive rate is unaffected — the hints list is empty by default and only suppresses the exact words an operator chooses.
