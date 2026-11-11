# Phase 3.5.4 Design: Structured Data PII Detection

## Problem Statement

Current plugins miss PII that is obvious from structural context. In a CSV with columns `firstName,lastName,email,phone`, the email and phone are detected by `regex_pii`, but "Jan" in `firstName` and "de Vries" in `lastName` are invisible because:

1. `regex_pii` does not understand column context -- it matches patterns in raw text.
2. `presidio_pii` (NER) rejects single-word tokens -- it needs "Jan de Vries" as a phrase.

The column headers alone are sufficient evidence. A `firstName` column in a CSV alongside 13 other PII-related columns is overwhelmingly likely to contain real names. Telling the user this repo is GREEN would be a lie.

This phase delivers three things:
1. A shared keyword registry (`keywords.py`) to eliminate drift between detection and adjustment.
2. A new `structured_pii` plugin that detects PII based on structural context (column headers, key names).
3. A `pii_dataset` flag for files that are clearly PII datasets.

---

## 1. Shared Keyword Registry -- `src/zeppelin/keywords.py`

### Data Model

```python
from enum import StrEnum
from dataclasses import dataclass
from zeppelin.models import Category


class MatchMode(StrEnum):
    """How a keyword should be matched against a field/column name."""
    SEGMENT = "segment"   # Split on "_", match contiguous segment slice (for .env, JSON, YAML keys)
    EXACT = "exact"       # Whole-string match after normalization (for CSV headers)
    BOTH = "both"         # Usable in either context


@dataclass(frozen=True, slots=True)
class Keyword:
    """A single keyword entry in the registry."""
    term: str                # The keyword string, e.g. "FIRST_NAME", "firstname"
    category: Category       # SECRET, PII, INFRASTRUCTURE
    match_mode: MatchMode    # Where this keyword is applicable
    pii_subtype: str = ""    # For PII keywords: "name", "email", "phone", "national_id",
                             # "address", "financial", "dob", "general"
                             # Empty string for non-PII keywords.
```

### Why `pii_subtype`?

The `structured_pii` plugin needs to know WHAT KIND of PII a column contains, not just that it is PII. A `firstName` column needs different handling (generate `column-inferred-name` findings) than a `phone` column (which `regex_pii` already covers). The subtype drives the plugin's decision about what rule_id to emit and whether to generate a finding at all.

Subtypes:
- `"name"` -- first name, last name, full name, maiden name. These are the primary target of the new plugin because regex/NER cannot detect them.
- `"email"` -- already detected by `regex_pii`. The plugin skips these.
- `"phone"` -- already detected by `regex_pii` (with country code). The plugin MAY detect local-format phones in a future iteration.
- `"national_id"` -- BSN, SSN, etc. Already detected by `regex_pii`. Skip.
- `"financial"` -- IBAN, credit card. Already detected by `regex_pii`. Skip.
- `"address"` -- street, city, zip. Not currently detected by any plugin. The plugin generates `column-inferred-address` findings.
- `"dob"` -- date of birth. Not currently detected. The plugin generates `column-inferred-dob` findings.
- `"general"` -- catch-all for PII columns that don't fit a specific subtype.

### Registry API

```python
class KeywordRegistry:
    """Central registry of all field/column/key classification keywords.

    Replaces the separate keyword lists in format_parsers.py. Provides
    query methods for both segment-based matching (used by .env/JSON/YAML
    key classification) and exact matching (used by CSV header classification).
    """

    def __init__(self, keywords: list[Keyword]) -> None: ...

    def segment_match(self, key: str) -> set[Category]:
        """Classify a key name using segment-based matching.

        Splits key on "_", checks if any SEGMENT/BOTH keyword's segments
        appear as a contiguous slice. Returns matching categories.

        Replaces format_parsers._segment_match().
        """

    def exact_match(self, header: str) -> Category | None:
        """Classify a normalized CSV header using exact matching.

        Returns the category if the header matches an EXACT/BOTH keyword,
        None otherwise. If multiple keywords match the same header with
        different categories, PII takes precedence (this should not happen
        in practice -- it would be a registry error).

        Replaces the format_parsers._CSV_PII_HEADERS / _CSV_BUSINESS_HEADERS lookup.
        """

    def exact_match_detail(self, header: str) -> Keyword | None:
        """Like exact_match but returns the full Keyword including pii_subtype.

        Used by the structured_pii plugin to determine what kind of finding
        to generate for a given column.
        """

    def is_pii_header(self, header: str) -> bool:
        """Convenience: True if exact_match returns PII."""

    def is_business_header(self, header: str) -> bool:
        """Convenience: True if exact_match returns a business-category match.

        Note: business headers do NOT have a Category in the enum. They are
        tracked as a separate concept (same as today's _CSV_BUSINESS_HEADERS).
        """

    def pii_header_count(self, headers: list[str]) -> int:
        """Count how many headers classify as PII. Used for pii_dataset threshold."""
```

### Business headers

Business headers (`order_id`, `amount`, `status`, etc.) are not SECRET/PII/INFRASTRUCTURE -- they don't map to any `Category`. They exist purely to drive CSV confidence lowering (business column + numeric pattern = lower confidence).

Options:
- (A) Add `Category.BUSINESS` -- overcomplicates the model for a single use case.
- (B) Keep business headers as a separate set in the registry, queried via `is_business_header()`.

**Decision: (B).** Business headers remain a separate concern. The `Keyword` dataclass is only for keywords that map to a `Category`. The registry holds a separate `_business_headers: set[str]` for the CSV lowering use case.

```python
class KeywordRegistry:
    def __init__(self, keywords: list[Keyword], business_headers: set[str]) -> None: ...
```

### Default registry construction

A module-level function builds the default registry:

```python
def default_registry() -> KeywordRegistry:
    """Build the default keyword registry with all built-in keywords."""
    ...
```

A module-level singleton provides the registry:

```python
REGISTRY: KeywordRegistry = default_registry()
```

### Keyword population

All keywords from the current `format_parsers.py` are migrated into the registry. In addition, CSV-only headers that are currently in `_CSV_PII_HEADERS` but NOT in `_PII_KEYWORDS` (like `city`, `street`, `zipcode`, `date_of_birth`, etc.) get `MatchMode.EXACT` entries.

Keywords currently in `_PII_KEYWORDS` that work for both segment and exact matching (like `EMAIL`, `PHONE`, `SSN`, `BSN`, `NAME`, `FIRST_NAME`, `LAST_NAME`, `ADDRESS`) get `MatchMode.BOTH`.

Example entries:

| term | category | match_mode | pii_subtype |
|------|----------|------------|-------------|
| `PASSWORD` | SECRET | SEGMENT | |
| `DATABASE_URL` | SECRET | SEGMENT | |
| `HOST` | INFRASTRUCTURE | SEGMENT | |
| `EMAIL` | PII | BOTH | `email` |
| `PHONE` | PII | BOTH | `phone` |
| `FIRST_NAME` | PII | BOTH | `name` |
| `NAME` | PII | BOTH | `name` |
| `BSN` | PII | BOTH | `national_id` |
| `firstname` | PII | EXACT | `name` |
| `lname` | PII | EXACT | `name` |
| `maiden_name` | PII | EXACT | `name` |
| `city` | PII | EXACT | `address` |
| `zipcode` | PII | EXACT | `address` |
| `date_of_birth` | PII | EXACT | `dob` |
| `naam` | PII | EXACT | `name` |
| `achternaam` | PII | EXACT | `name` |

### camelCase header handling (Question 8)

The sample CSV uses `firstName`, `lastName`, `mobilePhone`, `streetAddress`, `zipCode`, `countryCode`.

Current normalization: `firstName` -> `firstname` (lowercase only). This matches the `firstname` entry in `_CSV_PII_HEADERS`. But `streetAddress` -> `streetaddress`, which is NOT in the set.

**Decision**: Add a camelCase splitting step to the normalization pipeline. Before the existing `lower().replace(" ", "_")`, split on camelCase boundaries: `streetAddress` -> `street_address`, `mobilePhone` -> `mobile_phone`, `zipCode` -> `zip_code`, `countryCode` -> `country_code`.

Implementation: a small utility function that inserts `_` before uppercase letters that follow lowercase letters: `re.sub(r'([a-z])([A-Z])', r'\1_\2', header)`. Applied before lowercasing.

This means:
- `firstName` -> `first_name` -> matches `FIRST_NAME` keyword
- `lastName` -> `last_name` -> matches `LAST_NAME` keyword
- `mobilePhone` -> `mobile_phone` -> matches `PHONE` keyword (segment match on `MOBILE_PHONE` which contains `PHONE`)
- `streetAddress` -> `street_address` -> needs `street_address` in the registry (EXACT, PII, address)
- `zipCode` -> `zip_code` -> matches existing `zip_code` entry
- `countryCode` -> `country_code` -> this is ambiguous (could be business). Add as EXACT PII `address` subtype since it's part of address data.
- `middleName` -> `middle_name` -> add as EXACT PII `name` subtype

The camelCase splitting is applied in the normalization step inside `parse_csv_context()`. This is a change to `format_parsers.py`.

**Risk**: camelCase splitting could produce unexpected matches. Example: `cName` -> `c_name` -> matches `NAME`. This is acceptable because `NAME` is already a broad keyword that accepts false positives in the boosting context, and for the `structured_pii` plugin, we only act on `name` subtype keywords with an additional value heuristic (Title Case check).

### Where does normalization live?

Currently `parse_csv_context()` does `h.strip().lower().replace(" ", "_")`. The new camelCase step needs to happen before lowercasing. Since the `structured_pii` plugin also needs to normalize headers before querying the registry, the normalization function should be part of `keywords.py`:

```python
def normalize_header(raw: str) -> str:
    """Normalize a CSV/JSON/YAML header for keyword matching.

    Steps: strip whitespace, split camelCase, replace spaces with underscores, lowercase.
    """
```

---

## 2. Migration Path (Question 2)

### Strategy: Thin wrapper, then swap internals

1. Create `src/zeppelin/keywords.py` with `KeywordRegistry`, `Keyword`, `MatchMode`, `normalize_header()`, and `REGISTRY` singleton.

2. Populate `REGISTRY` with all keywords currently in `format_parsers.py` plus the new CSV-only entries.

3. In `format_parsers.py`:
   - Remove `_SECRET_KEYWORDS`, `_INFRASTRUCTURE_KEYWORDS`, `_PII_KEYWORDS`, `_KEYWORD_MAP`, `_build_keyword_map()`.
   - Remove `_CSV_PII_HEADERS`, `_CSV_BUSINESS_HEADERS`.
   - Replace `_segment_match(key)` with a thin wrapper that calls `REGISTRY.segment_match(key)`.
   - Replace the CSV header classification in `parse_csv_context()` with calls to `REGISTRY.exact_match()` and `REGISTRY.is_business_header()`.
   - Add camelCase splitting to header normalization (use `normalize_header()` from `keywords.py`).

4. The `parse_csv_context()` function and `CsvContext` dataclass stay in `format_parsers.py`. Their signatures do not change. `context_adjustment.py` continues to import from `format_parsers` and is unaffected.

5. `CsvContext.header_categories` currently uses strings `"pii"`, `"business"`, `None`. This stays the same -- changing it would ripple into `context_adjustment.py` for no benefit.

### What changes in `format_parsers.py`

- **Removed**: `_SECRET_KEYWORDS`, `_INFRASTRUCTURE_KEYWORDS`, `_PII_KEYWORDS`, `_KEYWORD_MAP`, `_build_keyword_map()`, `_segment_match()`, `_CSV_PII_HEADERS`, `_CSV_BUSINESS_HEADERS`.
- **Added**: `from zeppelin.keywords import REGISTRY, normalize_header` import.
- **Modified**: `parse_csv_context()` uses `normalize_header()` for header normalization and `REGISTRY` for classification. `extract_line_key_categories()` and `parse_env_keys()` use `REGISTRY.segment_match()`.
- **Unchanged**: All function signatures, `CsvContext` shape, all other public APIs. `context_adjustment.py` is unaffected.

### What changes in `context_adjustment.py`

Nothing. It continues to import from `format_parsers` and use the same APIs. The keyword migration is invisible to it.

---

## 3. `structured_pii` Plugin Design (Question 3)

### File: `src/zeppelin/plugins/structured_pii.py`

### Scope -- Phase 1 (this implementation)

CSV files only. JSON/YAML is Phase 2 (separate task after CSV is proven).

### What it detects

The plugin detects PII values that existing plugins MISS. It does NOT duplicate what `regex_pii` or `presidio_pii` already catch.

| Column subtype | Already detected by | Plugin action |
|---|---|---|
| `name` | Nothing (NER fails on single words) | Generate finding |
| `address` (street, city) | Nothing | Generate finding |
| `dob` | Nothing | Generate finding |
| `email` | `regex_pii` at 0.85-0.95 | Skip |
| `phone` (with country code) | `regex_pii` at 0.95 | Skip |
| `national_id` (BSN, SSN, etc.) | `regex_pii` at 0.85-0.95 | Skip |
| `financial` (IBAN, CC) | `regex_pii` at 0.95 | Skip |
| `phone` (local format, no country code) | Nothing | Deferred to future work (see Question 7) |
| `general` | Depends on value | Skip (insufficient signal) |

### Rule IDs

| rule_id | Description | Category | Severity |
|---|---|---|---|
| `column-inferred-name` | Name value in a name-classified CSV column | PII | HIGH |
| `column-inferred-address` | Address/city/zip value in an address-classified CSV column | PII | MEDIUM |
| `column-inferred-dob` | Date-of-birth value in a dob-classified CSV column | PII | MEDIUM |

### Confidence values and rationale (Question 6)

Name keywords are split into two tiers based on ambiguity:

**Specific name keywords** (`first_name`, `last_name`, `full_name`, `maiden_name`, `fname`, `lname`, `middlename`, `mname`, `naam`, `achternaam`, `vorname`, `nachname`, + concatenated forms like `firstname`, `lastname`):

**Base confidence: 0.70 (REVIEW)**

The evidence chain: (1) the file is CSV, (2) the column header is unambiguously a name field, (3) the cell value is non-empty and passes a plausibility heuristic. These headers have no reasonable non-PII interpretation.

With co-occurrence boosting from email/phone on the same CSV row, confidence rises to ~0.78-0.84, approaching CONFIRMED.

**Ambiguous name keyword** (`name`):

**Base confidence: 0.20 (SUPPRESSED)**

The header `name` is genuinely ambiguous — it could be a person name column OR a config/resource name column (e.g., `name,value,description` in a Kubernetes ConfigMap export). At 0.20, the finding is suppressed by default and invisible to the user.

When the file IS a real PII dataset, co-occurrence boosting from other PII findings on the same line lifts the confidence naturally:
- Config CSV (`name,value,description`): 0.20, no co-occurrence → SUPPRESSED. Invisible.
- PII dataset (`name,email,phone,ssn`): 0.20 + co-occurrence from email (+0.08) + phone (+0.08) + ssn (+0.08) = 0.44 (LOW). Visible, flagged for review.
- Rich PII dataset (many PII columns): 0.20 + multiple boosts → 0.52-0.60 (REVIEW territory).

The ambiguous keyword earns its way into visibility only when surrounding evidence supports it. No new formula or mechanism — existing co-occurrence boosting handles the scaling.

**`column-inferred-address` at 0.60 (REVIEW, low end)**

Weaker signal than names. "Amsterdam" in a `city` column is PII (it's part of someone's address), but without the name it reveals less about an individual. Street addresses are stronger. Confidence reflects this uncertainty.

**`column-inferred-dob` at 0.65 (REVIEW)**

A date in a `date_of_birth` column is almost certainly a real date of birth. Slightly weaker than names because date formats are ambiguous and the value itself doesn't visually scream "PII" to a reviewer.

### Value heuristics

The plugin does NOT blindly flag every non-empty cell. It applies lightweight value checks:

**Name columns (`column-inferred-name`)**:
- Skip empty cells and cells that are just whitespace.
- Skip cells that match common placeholder patterns: `N/A`, `NULL`, `UNKNOWN`, `NONE`, `-`, `TEST`, `TBD`.
- Skip cells that are purely numeric.
- Accept cells that contain at least one Unicode letter.
- Do NOT require Title Case -- names like "de Vries" have lowercase prefixes, and some systems store names in ALL CAPS or all lowercase. Title Case is a signal for confidence adjustment, not a gate.

**Address columns (`column-inferred-address`)**:
- Same placeholder/empty/numeric skip rules.
- Accept cells that contain at least one Unicode letter.
- City/state values are short strings; street addresses are longer. Both qualify.

**DOB columns (`column-inferred-dob`)**:
- Skip empty cells.
- Accept cells that contain a date-like pattern (digits with separators: `/`, `-`, `.`). A simple regex `\d` presence check is sufficient -- we're not validating the date, we're saying "this cell in a DOB column contains something that looks like a date."

### How it parses CSV

The plugin reuses `format_parsers.parse_csv_context()` to get headers and dialect, then reads each data row using `csv.reader` with the detected dialect.

```python
def scan(self, context: ScanContext) -> list[Finding]:
    findings = []
    for file_path in context.files:
        if not str(file_path).endswith(".csv"):
            continue
        findings.extend(self._scan_csv(context.root, file_path))
    return findings

def _scan_csv(self, root: Path, rel_path: Path) -> list[Finding]:
    content = read_text(root / rel_path)
    if content is None:
        return []
    lines = content.splitlines()
    csv_ctx = parse_csv_context(lines)
    if csv_ctx is None:
        return []

    # Classify headers using the keyword registry
    column_actions: list[_ColumnAction | None] = []
    for header in csv_ctx.headers:
        kw = REGISTRY.exact_match_detail(header)
        if kw is not None and kw.category == Category.PII:
            column_actions.append(_action_for_subtype(kw.pii_subtype))
        else:
            column_actions.append(None)

    # Determine pii_dataset flag
    pii_col_count = sum(1 for a in column_actions if a is not None)
    is_pii_dataset = pii_col_count >= 3

    # Parse data rows
    reader = csv.reader(io.StringIO(content), csv_ctx.dialect)
    next(reader)  # skip header row
    for row_idx, row in enumerate(reader, start=2):  # line 2 = first data row
        for col_idx, cell in enumerate(row):
            if col_idx >= len(column_actions):
                continue
            action = column_actions[col_idx]
            if action is None:
                continue
            finding = action.evaluate(cell, rel_path, row_idx, col_idx, csv_ctx.headers[col_idx])
            if finding is not None:
                if is_pii_dataset:
                    finding.metadata["pii_dataset"] = True
                findings.append(finding)
    return findings
```

### Interaction with existing plugins (avoiding duplication)

The plugin ONLY generates findings for subtypes that existing plugins miss: `name`, `address`, `dob`. It does NOT generate findings for `email`, `phone`, `national_id`, `financial` -- those are handled by `regex_pii`.

Cross-plugin dedup key is `(file_path, line_number, category, csv_column_index)`. Since `structured_pii` and `regex_pii` generate findings with different `rule_id`s but potentially the same `(file, line, PII, column)`, the cross-plugin dedup would collapse them and keep the highest confidence.

But this is actually the DESIRED behavior: if `regex_pii` detects an email at 0.95 confidence in column 6, and `structured_pii` would generate a `column-inferred-email` at 0.70, the 0.95 wins. Since we skip email/phone/etc. in the plugin entirely, there's no collision to worry about. The only collision scenario would be if `presidio_pii` detects a name in a name column -- in that case, the higher confidence wins, which is correct.

### Cross-plugin dedup safety (Question 5)

Findings in DIFFERENT columns on the same line have DIFFERENT `csv_column_index` values, so they are separate dedup keys. A `column-inferred-name` in column 3 (`firstName`) and an `email` finding in column 6 are independent findings that both survive dedup. This is already correctly handled by the existing pipeline.

Findings in the SAME column from different plugins (e.g., `presidio_pii` PERSON finding and `structured_pii` `column-inferred-name`, both on column 3) WILL be deduped -- highest confidence wins. This is correct behavior.

### Plugin metadata

```python
name = "structured_pii"
version = "0.1.0"
categories = [Category.PII]
```

Default-enabled: **yes**. It fills a real detection gap with no external dependencies.

### Configuration

```toml
[plugins.structured_pii]
# Minimum PII columns for pii_dataset flag (default: 3)
pii_dataset_threshold = 3
# Base confidence for column-inferred-name findings (default: 0.70)
name_confidence = 0.70
# Base confidence for column-inferred-address findings (default: 0.60)
address_confidence = 0.60
# Base confidence for column-inferred-dob findings (default: 0.65)
dob_confidence = 0.65
```

---

## 4. PII Dataset Flag (Question 4)

### Who sets it

The **plugin** sets it. The flag is determined by counting PII-classified columns in the header row, which the plugin already does during its scan. This keeps "plugins detect, pipeline adjusts" clean.

### When is it set

During plugin execution (before dedup). The flag is set on findings produced by `structured_pii` AND propagated to findings from other plugins in the same file by a post-scan step.

Wait -- the plugin only sees its own findings. It cannot annotate findings from `regex_pii`. Two options:

**(A) Plugin sets on own findings only; pipeline propagates to all findings in the file.**

This requires a new pipeline step after plugins run but before dedup: "for each file where any finding has `pii_dataset=True`, set it on ALL findings in that file."

**(B) Plugin sets on own findings; context_adjustment propagates.**

Pass 1.5 already reads CSV headers. It can count PII columns and set the flag on all findings in PII-dataset files.

**Decision: (B).** Context adjustment already has per-file dispatch for CSV files. Adding `pii_dataset` flagging there is natural and keeps the pipeline clean. The plugin sets `pii_dataset=True` on its own findings (it already knows the column count). Context adjustment's `_handle_csv_file` also checks the PII column count and sets the flag on ALL findings in that file (from any plugin).

This means findings from `regex_pii` (email, phone in CSV) also get the flag. The flag is idempotent -- setting it twice is harmless.

### How it appears in output

`[pii-dataset]` badge in terminal output, adjacent to the existing `[test]` badge. In JSON output, it's `metadata.pii_dataset: true`. In SARIF output, it's a property.

The flag does NOT change confidence or TLP. It is purely informational -- "this file is a PII dataset, treat all findings in it with elevated attention."

### Threshold

Default: 3 PII-classified columns. Configurable via `[plugins.structured_pii]` and also available to context adjustment via the keyword registry (count PII headers directly).

The okta_users_export.csv has headers: firstName(PII), lastName(PII), middleName(PII), email(PII), mobilePhone(PII), streetAddress(PII), city(PII), state(PII/address), zipCode(PII), countryCode(PII) -- 10 PII columns. Clearly above threshold.

orders_export.csv has: customer_name(PII), email(PII), phone(PII), shipping_address(PII), billing_address(PII) -- 5 PII columns. Also above threshold.

---

## 5. Non-name PII Columns (Question 7)

**Phone without country code** -- Example: `0612345678` in a `phone` column. The `phonenumbers` library needs a default region to parse this. The structured_pii plugin COULD use the CSV context (a `countryCode` column saying `NL`) to infer the region and pass it to `phonenumbers`.

**Decision: Defer.** This is a valuable enhancement but adds complexity (cross-column inference) that belongs in a separate iteration. For Phase 1, the plugin focuses on the highest-value gap: names, addresses, and DOB. Phone detection without country code is tracked in GitHub Issues.

**Address values** -- `Keizersgracht 123` in a `streetAddress` column. No existing plugin detects this. The structured_pii plugin DOES detect it as `column-inferred-address` at 0.60.

**DOB values** -- `1990-05-15` in a `date_of_birth` column. No existing plugin detects this. The structured_pii plugin DOES detect it as `column-inferred-dob` at 0.65.

---

## 6. Changes Summary

### New files

| File | Description |
|------|-------------|
| `src/zeppelin/keywords.py` | Shared keyword registry |
| `src/zeppelin/plugins/structured_pii.py` | New plugin |
| `tests/test_keywords.py` | Registry unit tests |
| `tests/plugins/test_structured_pii.py` | Plugin unit tests |

### Modified files

| File | Change |
|------|--------|
| `src/zeppelin/format_parsers.py` | Remove keyword lists, import from `keywords.py`, add camelCase splitting to `normalize_header()` |
| `src/zeppelin/context_adjustment.py` | Add `pii_dataset` flag propagation in `_handle_csv_file` |
| `docs/design/ARCHITECTURE.md` | Document the keyword registry, structured_pii plugin, pii_dataset flag |
| Sample corpus documentation and expectation (`tests/corpus/README.md`, `tests/corpus/expected-findings.tsv`) | Update expected findings for CSV files |

### Unchanged files

| File | Reason |
|------|--------|
| `src/zeppelin/models.py` | No model changes needed |
| `src/zeppelin/scanner.py` | No pipeline changes needed |
| `src/zeppelin/plugins/base.py` | No interface changes |
| `src/zeppelin/plugins/regex_pii.py` | Unaffected |
| `src/zeppelin/config.py` | Plugin config handled via existing `configure()` mechanism |

---

## 7. Test Plan

### `tests/test_keywords.py`

1. **Segment matching** -- all current `_segment_match` tests ported: `DATABASE_URL` matches SECRET, `GHOST_CONFIG` does NOT match HOST, `PASSPORT_NUMBER` does NOT match PASS.
2. **Exact matching** -- `firstname` matches PII/name, `order_id` matches business, `foobar` matches nothing.
3. **Both-mode keywords** -- `EMAIL` matches in both segment (`USER_EMAIL`) and exact (`email`) contexts.
4. **camelCase normalization** -- `firstName` -> `first_name`, `streetAddress` -> `street_address`, `mobilePhone` -> `mobile_phone`, `ID` -> `id` (no split), `HTMLParser` -> `html_parser` (consecutive caps).
5. **pii_subtype** -- `first_name` returns subtype `name`, `email` returns subtype `email`, `date_of_birth` returns subtype `dob`.
6. **Business headers** -- `order_id` is business, `customer_name` is NOT business (it's PII).
7. **pii_header_count** -- count for okta_users_export headers returns >= 10.
8. **Edge cases** -- empty string, single character, all-numeric header, header with special characters.

### `tests/plugins/test_structured_pii.py`

1. **Name detection in CSV** -- `firstName` column with "Jan" -> finding at 0.70.
2. **Name with Dutch prefix** -- `lastName` column with "de Vries" -> finding at 0.70.
3. **Empty cell** -- `firstName` column with empty string -> no finding.
4. **Placeholder** -- `firstName` column with "N/A" or "TEST" -> no finding.
5. **Numeric value in name column** -- `firstName` column with "12345" -> no finding.
6. **Address detection** -- `streetAddress` column with "Keizersgracht 123" -> finding at 0.60.
7. **City detection** -- `city` column with "Amsterdam" -> finding at 0.60.
8. **DOB detection** -- `date_of_birth` column with "1990-05-15" -> finding at 0.65.
9. **Email column skipped** -- `email` column with "jan@devries.nl" -> no finding from this plugin.
10. **Phone column skipped** -- `mobilePhone` column with "+31612345678" -> no finding from this plugin.
11. **pii_dataset flag** -- CSV with 5 PII columns: all findings have `pii_dataset=True`.
12. **pii_dataset below threshold** -- CSV with 2 PII columns: no `pii_dataset` flag.
13. **Full okta_users_export.csv** -- integration test: expected findings for Jan, de Vries, Pieter, van der Berg, etc. in name columns; no duplicate findings for email/phone.
14. **Full orders_export.csv** -- integration test: `customer_name` column detects names.
15. **Header row not flagged** -- findings on line 1 (header row) should NOT be generated.
16. **camelCase headers** -- `firstName` is recognized as a name column, `streetAddress` as address.
17. **Non-CSV files ignored** -- JSON, YAML, .py files produce no findings.
18. **CSV with no PII columns** -- business-only CSV produces no findings.
19. **CSV with all-numeric first row** -- `parse_csv_context` returns None, no findings.
20. **Malformed CSV** -- plugin does not crash, returns empty findings.

### Integration tests

1. **Pipeline end-to-end with okta_users_export.csv** -- `structured_pii` finds names, `regex_pii` finds emails/phones, cross-plugin dedup preserves both, co-occurrence boosting raises name confidence.
2. **pii_dataset propagation** -- after context adjustment, ALL findings in okta_users_export.csv (from any plugin) have `pii_dataset=True`.
3. **orders_export.csv** -- BSN false positive in order_id column is lowered by business-column context (existing behavior), customer_name column generates name findings.

---

## 8. Risks and Tradeoffs

### Risk: False positives on generic column names

A column named `name` in a configuration CSV (e.g., `name,value,description`) would flag every value. Mitigation: the value heuristic (non-empty, non-placeholder, contains letters) filters out many false positives. The confidence is REVIEW (0.70), not CONFIRMED -- the human makes the final call.

### Risk: camelCase splitting produces unexpected matches

`cName` -> `c_name` -> matches `NAME`. Acceptable: the finding is at 0.70 (REVIEW), and the column context is genuinely suspicious.

### Risk: Performance on large CSV files

A 100K-row CSV with 15 columns = 1.5M cells to check. The value heuristics are simple string operations, not regex. Performance should be acceptable, but we should add a configurable max-rows limit as a safety valve (default: 10000 rows? or no limit?).

**Decision**: No row limit in Phase 1. CSV files in code repositories are rarely huge -- they're exports, fixtures, seed data. If performance becomes an issue, add a configurable limit later. The plugin already skips files larger than `_DEFAULT_MAX_FILE_SIZE` (1MB) if it adopts the same pattern as `regex_pii`.

### Risk: keyword registry becomes a bottleneck

If a keyword is missing from the registry, BOTH the plugin and the adjustment pass miss it. This is the flip side of "single source of truth" -- it's a single point of failure for completeness.

Mitigation: comprehensive tests that validate the registry against the old hardcoded lists. No keyword should be lost in migration.

### Tradeoff: Plugin vs. pipeline extension

The plugin approach means findings go through the full pipeline (dedup, adjustment, allow-list). This is correct: a `column-inferred-name` finding in a test file should be allow-listable. If we did this in the pipeline, we'd need special handling.

### Tradeoff: Only CSV in Phase 1

JSON/YAML structured PII detection is deferred. The gap is real (e.g., `afas_employees.json` has name values under PII keys), but CSV is the highest-value target: tabular data with clear column semantics. JSON/YAML key-value detection is more complex (nested keys, arrays) and the current line-level key matching in `context_adjustment.py` already boosts confidence for JSON/YAML. Phase 2 will extend the plugin to walk parsed JSON/YAML structures.

---

## 9. Implementation Order

### Step 1: `keywords.py` (engine agent)

Create the keyword registry module. Port all keywords from `format_parsers.py`. Add camelCase normalization. Add `pii_subtype` to all PII keywords. Build the default registry singleton.

This is foundational -- everything else depends on it.

### Step 2: Tests for `keywords.py` (quality agent, parallel with Step 1)

Write `test_keywords.py` covering segment matching, exact matching, normalization, subtypes, business headers, edge cases. The test file can be written against the API spec before the implementation exists.

### Step 3: Migrate `format_parsers.py` (engine agent, after Step 1)

Replace hardcoded keyword lists with imports from `keywords.py`. Add camelCase splitting to header normalization. Verify all existing tests still pass.

### Step 4: `structured_pii` plugin (plugins agent, after Step 1)

Implement the plugin. It depends on `keywords.py` but NOT on the `format_parsers.py` migration (it imports from `keywords.py` directly).

### Step 5: Tests for `structured_pii` (quality agent, parallel with Step 4)

Write the plugin test suite against the spec above.

### Step 6: `pii_dataset` flag in context adjustment (engine agent, after Step 3)

Add PII-column counting and flag propagation to `_handle_csv_file` in `context_adjustment.py`.

### Step 7: Documentation (quality agent, parallel with Steps 4-6)

Update ARCHITECTURE.md and the sample corpus documentation (`tests/corpus/README.md`).

### Step 8: Integration testing and sample data validation

Run `pytest tests/test_corpus_regression.py --update-corpus-expectation` and validate the resulting diff of `tests/corpus/expected-findings.tsv` against the updated corpus documentation in `tests/corpus/README.md`. Confirm:
- Name findings appear for okta_users_export.csv and orders_export.csv
- Email/phone findings are NOT duplicated
- pii_dataset flag appears on all findings in PII-heavy CSV files
- Existing findings from other file types are unchanged
- camelCase headers are correctly classified

### Parallelization

```
Step 1 (keywords.py) ----+----> Step 3 (format_parsers migration) --> Step 6 (pii_dataset in ctx adj)
                         |
Step 2 (keyword tests)   +----> Step 4 (structured_pii plugin) --+
                                                                  +--> Step 8 (integration)
                         +----> Step 5 (plugin tests)             |
                                                                  |
                         +----> Step 7 (docs) --------------------+
```

Steps 1 and 2 can be parallelized (test spec vs. implementation).
Steps 3, 4, 5, 7 can all start once Step 1 is complete.
Step 6 depends on Step 3.
Step 8 depends on all previous steps.

---

## 10. Resolved Questions

1. **`column-inferred-address`**: Yes, include it. Low effort, fills a real gap.

2. **File size limit**: 16 MB (not 1 MB). Real-world repos can contain accidental data exports that exceed 1 MB. Apply the same 16 MB default to `regex_pii` and all other plugins that have file size limits, for consistency.

3. **`middleName`**: Yes, `name` subtype. A middle name is a name.

4. **`manager` column**: Do NOT classify as PII. Risk of false positives on compound words like `servermanager`. When a CSV has a `manager` column with real emails, `regex_pii` already detects them, and co-occurrence from other PII columns provides context.

5. **`countryCode`**: Do NOT classify as PII. A two-letter country code alone is not personally identifying.
