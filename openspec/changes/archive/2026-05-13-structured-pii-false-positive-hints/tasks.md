## 1. Plugin implementation (plugins)

- [x] 1.1 Add `_normalise_hint_entries(raw: list[str]) -> set[tuple[str, ...]]` as a module-level helper in `structured_pii.py` — lowercase, whitespace-split, dedupe, drop empty/non-string entries.
- [x] 1.2 Add `self._false_positive_hints: set[tuple[str, ...]] = set()` to `StructuredPiiPlugin.__init__`.
- [x] 1.3 Wire `false_positive_hints` in `configure()`: read from config, normalise, store on `self._false_positive_hints`.
- [x] 1.4 Add `ConfigOption(key="false_positive_hints", type="list", default=[], ...)` to `config_schema()`.
- [x] 1.5 Add suppression check in `_scan_rows` (CSV path): after `_passes_heuristic`, before `findings.append` — split cell on whitespace, check all words of any hint entry are present.
- [x] 1.6 Add suppression check in `_scan_mappings` (JSON/YAML path): same check applied to `value_str`.
- [x] 1.7 Bump plugin version `0.2.0` → `0.2.1`.
- [x] 1.8 Update module docstring Configuration block to show `false_positive_hints` example.

## 2. Config layer (engine)

- [x] 2.1 Add `("structured_pii", "false_positive_hints")` to `_ADDITIVE_LIST_FIELDS` in `src/zeppelin/config.py`.

## 3. Tests (quality)

- [x] 3.1 Add `TestFalsePositiveHints` class to `tests/test_structured_pii.py`.
- [x] 3.2 Test: JSON value containing hint word is suppressed (`name: "Exampleco Treasury"`, hint `["exampleco"]` → no finding).
- [x] 3.3 Test: JSON value NOT containing hint produces finding (`name: "Jan de Vries"`, hint `["exampleco"]` → finding present).
- [x] 3.4 Test: multi-word hint AND semantics — partial match does NOT suppress, full match does.
- [x] 3.5 Test: CSV cell value matching hint is suppressed.
- [x] 3.6 Test: YAML value matching hint is suppressed.
- [x] 3.7 Test: hint matching is case-insensitive.
- [x] 3.8 Test: empty hints config suppresses nothing (baseline).
- [x] 3.9 Update `test_name_and_version` to assert version `0.2.1`.

## 4. Documentation (quality)

- [x] 4.1 Add false-positive suppression paragraph to the "Structured data detection" section in `docs/USERMANUAL.md`.
- [x] 4.2 Add commented `false_positive_hints` example to the `[plugins.structured_pii]` config block in `docs/USERMANUAL.md`.
- [x] 4.3 Update additive merge semantics section in `docs/design/ARCHITECTURE.md` to include `structured_pii.false_positive_hints`.
