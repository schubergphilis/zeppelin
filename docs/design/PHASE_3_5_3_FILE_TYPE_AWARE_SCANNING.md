# Phase 3.5.3 Design: File-Type-Aware Scanning

## Status

APPROVED -- reviewed and agreed with user. Implementation in progress.

## Goal

Parse structured files (.env, CSV, JSON, YAML) to extract field names, key names, and column headers. Use this structural context to adjust confidence on findings, reducing false positives (business data columns that contain numbers matching PII patterns) and surfacing true positives (values stored under sensitive key names).

## Scope

**In scope (this phase):**
- .env file parsing with key-name-based confidence boosting
- Credential file boosting: `credentials`/`.credentials`, `.htpasswd`, `.netrc`/`_netrc`, `.pgpass`
- CSV header parsing with column-name-based confidence adjustment
- JSON/YAML line-level key matching (simple regex on the source line, not full structural parsing)
- Test context pattern additions (trivial, included for completeness)

**Deferred to future ideas:**
- Full JSON/YAML structural parsing (walking the parsed key hierarchy with line-number mapping)

Rationale: .env and CSV are the highest-impact formats. Credential files (`credentials`, `.htpasswd`, `.netrc`, `.pgpass`) have unambiguous filenames where the name alone justifies a confidence boost. JSON/YAML line-level key matching covers the common case (human-readable config with key-value pairs on single lines) with minimal complexity. Full structural parsing (handling minified JSON, multi-line YAML values, nested key hierarchies) is deferred until evidence shows the simple approach is insufficient.

---

## 1. Architecture Decision: Post-Processing, Not Pre-Processing

### Decision

File-type context adjustments will be implemented as a **new pass in `context_adjustment.py`**, running after plugins produce findings. This is a post-processing approach: plugins run unchanged, then a new pass reads the structured file context and adjusts confidence on applicable findings.

### Why not pre-processing?

The original plan suggested a pre-processing step that parses files before plugin execution and passes `FileContext` via `ScanContext` so each plugin can use it. After reading the code, post-processing is the better choice for these reasons:

**1. Plugins do not need to change.** Every internal plugin follows the same pattern: iterate `context.files`, read text with `read_text()`, run regex/NER, emit findings. Adding a `FileContext` field to `ScanContext` means every plugin gains access to structural metadata it must then decide whether and how to use. Today, zero plugins have any concept of "what kind of file am I in" -- they scan text. Pushing file-type awareness into each plugin means N implementations of the same boost/lower logic, or a shared helper that plugins must remember to call. Post-processing implements it once, centrally, consistently.

**2. The precedent is context_adjustment.py.** Structured lowering (ARN pattern) and co-occurrence boosting already work this way: plugins emit raw findings, the context adjustment pass reads the file to inspect the surrounding line, and adjusts confidence. File-type-aware adjustment is the same pattern -- read the file, inspect structure, adjust confidence. Putting it in the same module keeps the pipeline flow simple.

**3. No ScanContext change, no protocol change, no cache key change.** Adding `FileContext` to `ScanContext` changes the data model that every plugin receives. It also raises questions about whether `FileContext` should be part of the cache key (it should not, because it is derived deterministically from file content). Post-processing avoids all of this.

**4. The adjustment math is the same regardless of where it runs.** Whether a plugin boosts its own confidence by +0.08 for a CSV PII column, or the context adjustment pass does it, the finding's final confidence is the same. The difference is only where the logic lives. Centralizing it is simpler.

### One exception worth noting

For .env files, the ideal behavior is not just "boost confidence" but potentially "change what we detect." A key named `DATABASE_URL` with value `postgres://user:pass@host/db` should be detected as a connection string by `secrets_regex` regardless of the entropy of the password -- because the key name tells us it IS a connection string. Today, `secrets_regex` already parses connection strings by URI scheme, so this case is already handled. The .env key name provides corroborating evidence (confidence boost), not a fundamentally different detection path.

If we later discover a case where file-type context needs to drive detection (not just adjust confidence), we can add a targeted pre-processing path for that specific case. We do not need to build the general infrastructure now.

### Pipeline position

The new pass slots into `context_adjustment.py` as **Pass 1.5** -- after structured lowering (pass 1) and before co-occurrence boosting (pass 2):

```
Pass 1:   Structured context lowering (ARN patterns)
Pass 1.5: File-type context adjustment (NEW)
Pass 2:   Co-occurrence boosting
Pass 3:   Test context flagging
```

Rationale: File-type adjustments should run before co-occurrence boosting, because boosting should operate on already-adjusted confidence values. A finding whose confidence was boosted by a .env key name should participate in co-occurrence boosting at its new (higher) confidence. Conversely, a finding whose confidence was lowered by a business-data CSV column should not get an undeserved boost from a nearby finding.

File-type adjustments run after ARN lowering because ARN lowering is a narrow, specific correction for a known false positive pattern. File-type adjustments are a broader mechanism. Neither depends on the other, but running the narrow correction first is consistent with the existing "specific before general" ordering.

---

## 2. Data Model

No new data model class is needed. The file-type context does not need to be stored or passed between components -- the context adjustment pass reads the file, determines the file type, extracts the relevant structural metadata, and uses it to adjust findings on that file. This is the same pattern as the existing ARN lowering, which reads the file line to check for an ARN pattern.

### Information extracted per file type

| File type | What we extract | How it is used |
|-----------|----------------|----------------|
| `.env` | Key name for each `KEY=value` line | Map key name to category, boost findings on that line |
| Credential files | File type from filename | Blanket category-appropriate boost for all findings |
| CSV | Column headers (row 0) | Map column index to header name, boost/lower findings in that column |
| JSON/YAML | Key name on the same line as finding | Map key to category, boost findings on that line |

This information is computed on the fly during the adjustment pass, not stored in any persistent structure.

### Finding metadata

When a file-type adjustment fires, the finding's metadata records the reason:

```python
finding.metadata["file_type_adjustment"] = True
finding.metadata["file_type"] = "env"  # or "csv"
finding.metadata["file_type_context"] = "key=DATABASE_URL"  # or "column=email"
```

This follows the existing pattern (`confidence_lowered`, `lowering_reason`, `confidence_boost`, `boost_reason`).

---

## 3. .env File Handling

### Parsing

A file is treated as .env format when its filename is exactly `.env` or matches `.env.*` (e.g., `.env.local`, `.env.production`). We do NOT parse files that merely contain `KEY=value` lines but have other names (e.g., `Makefile`, shell scripts) -- the false positive risk is too high. If someone names their env file `env.conf` or `environment`, they miss out on this optimization. That is acceptable.

Parsing rules:
- Lines matching `^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$` are key-value pairs
- Lines starting with `#` (after optional whitespace) are comments, skipped
- Empty lines are skipped
- Quoted values (`"..."` or `'...'`) have quotes stripped for the value
- `export KEY=value` prefix is stripped (common in .env files used as shell source)
- Parser errors on any line: skip that line, continue parsing. Never crash.

### Key classification

Keys are classified into categories based on keyword matching. This is a curated list, not a regex free-for-all.

**SECRET keys** (findings on these lines get a confidence boost):
```
PASSWORD, PASSWD, PASS, SECRET, SECRET_KEY, API_KEY, APIKEY,
ACCESS_KEY, ACCESS_TOKEN, AUTH_TOKEN, PRIVATE_KEY, SIGNING_KEY,
ENCRYPTION_KEY, CLIENT_SECRET, APP_SECRET, MASTER_KEY,
DATABASE_URL, DB_URL, DB_PASSWORD, DB_PASS,
REDIS_URL, REDIS_PASSWORD, MONGO_URL, MONGO_URI,
SMTP_PASSWORD, MAIL_PASSWORD,
AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN,
GITHUB_TOKEN, GITLAB_TOKEN, NPM_TOKEN, PYPI_TOKEN,
STRIPE_SECRET_KEY, SENDGRID_API_KEY, TWILIO_AUTH_TOKEN,
JWT_SECRET, SESSION_SECRET, COOKIE_SECRET
```

Match logic: the key name is split into underscore-separated segments, and we check whether any keyword appears as a **contiguous subsequence of segments** within the key. Case-insensitive.

Specifically: split both the key and the keyword on `_`. The keyword matches if its segment sequence appears as a contiguous slice of the key's segment sequence. Examples:
- `MY_APP_DATABASE_URL` splits into `[MY, APP, DATABASE, URL]`. Keyword `DATABASE_URL` splits into `[DATABASE, URL]`, which is a contiguous slice. **Match.**
- `DB_PASSWORD` splits into `[DB, PASSWORD]`. Keyword `PASSWORD` splits into `[PASSWORD]`, which is a contiguous slice. **Match.**
- `PASSPORT_NUMBER` splits into `[PASSPORT, NUMBER]`. Keyword `PASS` splits into `[PASS]`. No segment equals `PASS` -- `PASSPORT` is a different segment. **No match.**
- `GHOST_CONFIG` splits into `[GHOST, CONFIG]`. Keyword `HOST` splits into `[HOST]`. No segment equals `HOST`. **No match.**
- `SECRET_KEY_ID` splits into `[SECRET, KEY, ID]`. Keyword `SECRET_KEY` splits into `[SECRET, KEY]`, which is a contiguous slice. **Match.**

This approach prevents false matches on compound words (`PASSPORT`, `GHOST`, `HOSTNAME`) while still matching when the keyword appears as a standalone segment or segment group anywhere in the key name.

**INFRASTRUCTURE keys** (boost infrastructure confidence):
```
HOST, HOSTNAME, SERVER, ENDPOINT, BASE_URL, DOMAIN,
DB_HOST, REDIS_HOST, CACHE_HOST, RABBITMQ_HOST, KAFKA_HOST,
SSH_HOST, BASTION_HOST, PROXY_HOST,
AWS_ACCOUNT_ID, AWS_REGION
```

Match logic: same segment-based matching. `MY_DB_HOST` matches (ends with segment `HOST`). `GHOST_CONFIG` does NOT match (`GHOST` is not the segment `HOST`).

**PII keys** (boost PII confidence):
```
EMAIL, PHONE, SSN, BSN, NAME, FIRST_NAME, LAST_NAME, ADDRESS,
USER_EMAIL, ADMIN_EMAIL, CONTACT_EMAIL
```

Match logic: same segment-based matching. `USER_EMAIL` matches. `FILENAME` does NOT match (`FILENAME` is a single segment, not equal to `EMAIL` or `NAME`). `HOSTNAME` does NOT match (`HOSTNAME` is a single segment).

**Not classified:** Keys that do not match any category are ignored. No adjustment is applied.

### Confidence adjustment

When a finding's `line_number` maps to a line with a classified .env key:

| Finding category | Key category | Adjustment |
|-----------------|--------------|------------|
| SECRET | SECRET key | Boost +0.10 (capped at 0.95) |
| INFRASTRUCTURE | INFRASTRUCTURE key | Boost +0.08 |
| PII | PII key | Boost +0.08 |
| Any | Mismatched key | No adjustment |

The boost values are slightly higher than co-occurrence boosting (+0.08/+0.06/+0.04) because an .env key name is stronger evidence than spatial proximity. `DATABASE_URL=postgres://...` is near-certain context; two findings 2 lines apart is suggestive.

**Why not a minimum confidence?** The original plan asked whether we should set a minimum confidence rather than a flat boost. A minimum would mean "if you found anything at all on this line, treat it as at least X confidence." This is tempting for .env files where the key name is highly informative. However, minimum confidence fights against the detector's own assessment. If a detector returns 0.3 confidence because the value looks like a placeholder (`${DB_PASSWORD}`), overriding that to 0.8 because the key is `SECRET_KEY` would be wrong -- the detector already determined this is likely a variable reference. A flat boost respects the detector's judgment while providing additional context signal.

Exception: if we later see real false negatives where .env values are suppressed despite being real, we can revisit.

### Multi-category keys

Some keys are inherently multi-category. `DATABASE_URL` is classified as SECRET (it contains credentials), but it also reveals infrastructure (the host). Rather than maintaining a separate multi-category mapping, we handle this by allowing a key to match multiple categories.

Implementation: when checking whether a key is relevant to a finding, walk the SECRET, INFRASTRUCTURE, and PII keyword lists independently. A key can match in more than one list. `DATABASE_URL` matches SECRET (via `DATABASE_URL` keyword). If we also added `DATABASE_URL` to the INFRASTRUCTURE list, it would match there too. However, this is unnecessary -- the `secrets_regex` plugin already produces dual findings (SECRET for the password, INFRASTRUCTURE for the host) on connection strings. Both findings are on the same line. The SECRET finding gets boosted because the key matches SECRET. The INFRASTRUCTURE finding gets boosted by co-occurrence (pass 2, which runs after file-type adjustment). The INFRASTRUCTURE finding does not need a direct .env boost because co-occurrence already handles it.

For keys that are genuinely ambiguous (e.g., `ADMIN_EMAIL` is both PII and a potential credential), the key matches in multiple categories and each matching finding gets its respective boost.

### Which findings get boosted?

All findings on the same line as the .env key-value pair, when the finding's category matches at least one of the key's matched categories. This means:
- A connection string finding (SECRET) on a `DATABASE_URL` line gets boosted (+0.10).
- A private IP finding (INFRASTRUCTURE) on the same line gets no direct .env boost (the key does not match INFRASTRUCTURE keywords), but will likely get a co-occurrence boost from pass 2.
- A finding whose category matches none of the key's matched categories gets no boost.

---

## 4. CSV File Handling

### The problem

A CSV file with columns `customer_id,name,email,phone,order_date,amount` contains numeric values in `customer_id` and `amount`. Some of those values will be 9-digit numbers that match the BSN detector pattern. Some 11-digit values might match the Steuer-ID pattern. Without knowing the column context, every numeric match is treated as a potential national ID.

This is the single highest-impact false positive class in Zeppelin today: numeric business data triggering PII detectors.

### Parsing

A file is treated as CSV when its extension is `.csv` (case-insensitive).

Parsing rules:
- Use `csv.Sniffer().sniff()` on the first 8192 bytes to auto-detect the delimiter
- If Sniffer fails, fall back to comma as delimiter
- Read the first row as column headers
- If the first row contains only numeric values or is empty, assume no headers -- skip CSV processing for this file
- Parser errors: fall back silently, no adjustment applied. Never crash.

### Header classification

Column headers are classified using keyword matching, similar to .env keys.

**PII columns** (boost PII confidence for findings in this column):
```
name, first_name, last_name, full_name, naam, achternaam, vorname, nachname,
email, email_address, e_mail, mail,
phone, telephone, tel, telefoon, telefon, mobiel, handy,
ssn, social_security, bsn, burgerservicenummer, steuer_id, personnummer,
iban, bank_account, rekening,
address, street, city, zip, postal_code, postcode, plz,
date_of_birth, dob, geboortedatum, geburtsdatum,
national_id, id_number
```

Case-insensitive. Matched as whole header names (after stripping whitespace and normalizing to lowercase). Partial matching is NOT used for CSV -- a column named `name` matches, but `filename` does not.

**Business/non-PII columns** (lower confidence for findings in this column):
```
order_id, transaction_id, invoice_id, reference_id, tracking_id,
amount, price, total, subtotal, quantity, count,
timestamp, created_at, updated_at, date, datetime,
status, state, type, category, code,
product_id, item_id, sku, barcode,
version, revision, sequence, batch, lot
```

Same matching rules. Case-insensitive, whole-header match.

### The column mapping problem

This is the hardest part of CSV support. Zeppelin's plugins scan text line by line. A plugin scanning line 5 of a CSV file produces a finding at `line_number=5` with `match="123456782"`. But the plugin has no idea which column that value is in. The value appears somewhere in the line text, which might be:

```
1001,Jan de Vries,jan@devries.nl,+31612345678,2024-01-15,123456782
```

The match `123456782` could be in any column. We need to figure out which one.

**Approach: re-parse the line to locate the column.**

During the adjustment pass, for each finding in a CSV file:
1. Parse the finding's line using the same CSV dialect we detected for the file
2. Determine which column(s) the `finding.match` appears in
3. Look up the header for that column
4. Apply the adjustment based on the header classification

This means we parse the CSV file's first row (headers) and the dialect once per file, then for each finding, we parse just that finding's line to locate the column.

**Ambiguity:** If the same value appears in multiple columns of the same row, we take the most conservative interpretation (highest-impact column wins). In practice this is rare.

**Multi-line CSV fields:** Values quoted with newlines will cause line_number to be off. We do not handle this case -- findings in multi-line CSV fields will not get column-based adjustment. This is acceptable because multi-line CSV fields are uncommon in the files Zeppelin scans (data exports, config files), and the cost of solving it (mapping character offsets to cell positions) is disproportionate.

### Confidence adjustment

| Finding in column type | Adjustment | Rationale |
|-----------------------|------------|-----------|
| PII column | Boost +0.08 | Column name corroborates the detection |
| Business/non-PII column | Lower x0.6 | Counter-evidence: numeric value in a business context |
| Unclassified column | No adjustment | Ambiguous -- leave the detector's confidence as-is |

**Why x0.6 lowering?** A 9-digit number in an `order_id` column has dramatically less PII likelihood. The factor x0.6 was chosen so that even the weakest validated match (CPR date-only at 0.75) stays above the suppression threshold (0.75 x 0.6 = 0.45, which is LOW). A BSN checksum-pass (0.95) drops to 0.57, which is LOW trust level -- reported but does not affect TLP. This is the right behavior: "we saw something that matches a PII pattern, but the column context suggests it's probably business data -- here it is for review, but we're not blocking your pipeline over it."

The factor x0.5 was rejected because it pushes weaker detections (CPR date-only 0.75 → 0.375) below the suppression threshold, hiding them entirely. The factor x0.75 was rejected because it leaves checksum-validated matches at REVIEW (0.95 → 0.71), which still affects TLP -- defeating the primary purpose of CSV column awareness.

**Which rule_ids are affected?** The lowering only applies to detectors that are susceptible to numeric false positives in CSV context:

```
bsn, steuer_id, personnummer, foedselsnummer, cpr, ssn, phone, aws-account-id
```

Detectors that use structural validation beyond numeric patterns (IBAN, email) are not affected -- an IBAN in any column is still an IBAN. Similarly, infrastructure and secret detectors are not affected by CSV column context.

**PII boosting applies to all PII rule_ids** in PII-classified columns, because the column name is positive evidence for any PII type.

### Headerless CSV files

If the first row is all numeric or the file has no detectable header row, no column-based adjustment is applied. The findings stand on their own confidence. This is the safe default -- we do not guess at column semantics.

---

## 5. Credential File Handling

Files where the filename alone is unambiguous evidence of credential content. These are treated similarly to .env files: every finding in the file gets a category-appropriate boost.

### Files included

| Pattern | Match type | Content | Boost |
|---|---|---|---|
| `credentials`, `.credentials` | Exact filename | AWS creds, generic credential stores (INI-style `key = value`) | +0.10 SECRET |
| `.htpasswd` | Exact filename | Apache password file (`user:hash` per line) | +0.08 PII, +0.10 SECRET |
| `.netrc`, `_netrc` | Exact filename | FTP/HTTP login credentials (`machine/login/password` keywords) | +0.10 SECRET |
| `.pgpass` | Exact filename | PostgreSQL password file (colon-delimited, 5 fields) | +0.10 SECRET, +0.08 INFRA |

### Adjustment logic

Unlike .env files (which use key-name classification per line), credential files apply a blanket boost based on the file type. The filename itself is the context signal -- everything in a file named `credentials` is likely a credential.

For each finding in a credential file:
- If the finding's category matches any of the file type's boost categories → apply the boost
- Cap at 0.95 (same as .env boosting)
- Record metadata: `file_type_context = "credential_file=credentials"`

### Why not parse the file structure?

These files have simple formats (INI, colon-delimited, keyword-value), but parsing them adds complexity for marginal benefit. The filename alone is strong enough evidence. The existing detectors (`secrets_regex`, `infrastructure`, `regex_pii`) already detect the sensitive values within these files -- the file-type boost just increases confidence to reflect the unambiguous context.

---

## 6. JSON and YAML — Line-Level Key Matching

### Approach

For each finding in a `.json`, `.yaml`, or `.yml` file, read the source line and check if it contains a recognizable key name. This is the same pattern as ARN lowering -- read the line, check for context -- not full structural parsing.

**JSON line pattern**: `"key_name"\s*:` — a quoted key followed by a colon.

**YAML line pattern**: `key_name\s*:` — an unquoted or quoted key followed by a colon. Must be at the start of meaningful content (after optional whitespace/indentation).

### Key classification

Same keyword lists as .env, applied to the key name extracted from the line. A line containing `"password": "mySecret123"` triggers on `password` (SECRET keyword). A line containing `host: 10.0.0.1` triggers on `host` (INFRASTRUCTURE keyword).

### Adjustment values

Same as .env: +0.10 for secrets in SECRET-classified keys, +0.08 for others. Lowering is not applied in JSON/YAML because numeric false positives are less common in key-value formats than in tabular CSV data.

### What this does NOT handle

- **Minified JSON**: Everything on one line — line-level key detection breaks. But minified JSON is machine-generated, not hand-written config with secrets. No adjustment = safe default.
- **Nested keys where the parent is significant**: e.g., `{"database": {"host": "10.0.0.1"}}` split across lines where the value line only shows `"host"`. But `host` is already in the INFRASTRUCTURE keyword list, so this works anyway.
- **YAML block scalars / multi-line values**: The value spans multiple lines, the key is on a different line. No adjustment = safe default.
- **Full key path traversal**: A key path like `config.database.password` where only `config` appears on the finding's line. Deferred to full structural parsing (future idea).

### Robustness

No JSON/YAML parsing libraries are called. The line-level matching uses regex on raw text. There is zero crash risk from malformed files. Files that don't match the patterns simply get no adjustment.

---

## 6. Test Context Pattern Additions

These are straightforward additions to `_TEST_FILE_PATTERNS` and `_TEST_DIR_PATTERNS` in `context_adjustment.py`. No architectural change.

### New file patterns to add:

```python
_TEST_FILE_PATTERNS = (
    # Existing
    "test_*.py",
    "*_test.py",
    "*_test.go",
    "*.test.js",
    "*.test.ts",
    "*.test.tsx",
    "*.spec.js",
    "*.spec.ts",
    "*.spec.tsx",
    # New additions
    "*Test.java",       # JUnit convention
    "*Tests.java",      # JUnit convention (plural)
    "test_*.rb",        # Ruby/RSpec convention
    "*_test.dart",      # Dart/Flutter convention
    "conftest.py",      # pytest infrastructure (fixtures, hooks)
)
```

`conftest.py` is added as a file pattern, not a directory pattern, so it matches regardless of directory. A `conftest.py` at repo root or inside `src/` is still test infrastructure.

No new directory patterns are needed -- the existing set covers the standard conventions.

---

## 7. Configuration

### New config fields in `ContextAdjustmentConfig`:

```python
@dataclass(slots=True)
class ContextAdjustmentConfig:
    # ... existing fields ...

    # File-type context adjustment
    file_type_adjustment_enabled: bool = True
    env_boost_secret: float = 0.10
    env_boost_other: float = 0.08
    csv_boost_pii: float = 0.08
    csv_lowering_factor: float = 0.6
    json_yaml_boost_secret: float = 0.10
    json_yaml_boost_other: float = 0.08
    credential_file_boost_secret: float = 0.10
    credential_file_boost_other: float = 0.08
```

### TOML example:

```toml
[context_adjustment]
file_type_adjustment_enabled = true
env_boost_secret = 0.10
csv_lowering_factor = 0.6
```

### Why configurable?

The boost and lowering values are empirical. Different organizations may have different false positive profiles. Making them configurable follows the existing pattern (boost amounts and lowering factor are already configurable) and costs almost nothing.

The `file_type_adjustment_enabled` flag allows disabling the entire feature without removing it, following the pattern of `structured_lowering_enabled` and `test_context_enabled`.

---

## 8. Cache Compatibility

**No cache changes are needed.**

The scan cache stores raw plugin findings keyed on `(file_content_hash, plugin_version)`. File-type context adjustment runs AFTER the cache lookup, in the context adjustment pass. This means:
- Cached findings get the same file-type adjustment as fresh findings
- Changing the adjustment configuration does not invalidate the cache
- Adding new file-type parsers does not invalidate the cache

This is identical to how co-occurrence boosting and ARN lowering already work with the cache -- they operate on findings after they are loaded from cache.

---

## 9. Implementation Plan

### Step 1: Test context patterns + config

Add the new file patterns to `_TEST_FILE_PATTERNS` in `context_adjustment.py`. Add config fields to `ContextAdjustmentConfig` and TOML parsing. This is trivial and can be done immediately.

### Step 2: format_parsers.py

Create `src/zeppelin/format_parsers.py` with:
- `parse_env_keys(path) -> dict[int, list[Category]]` — .env key-value parsing with segment-based keyword matching
- `classify_credential_file(filename) -> dict[Category, float] | None` — credential file type detection
- `parse_csv_context(path) -> CsvContext | None` — CSV header parsing with Sniffer
- `extract_line_key_categories(line, filename) -> list[Category]` — JSON/YAML line-level key extraction

### Step 3: context_adjustment.py — file-type adjustment pass

Add `_apply_file_type_adjustment()` as Pass 1.5 between structured lowering and co-occurrence boosting. Dispatches to .env, credential file, CSV, and JSON/YAML handlers based on file type.

### Step 4: Tests

Tests for format_parsers.py (unit tests for each parser) and integration tests in test_context_adjustment.py for the full file-type adjustment pass.

### Step 5: Documentation

Update ARCHITECTURE.md and USERMANUAL.md.

---

## 10. File Structure

```
src/zeppelin/
  format_parsers.py          # NEW: env, CSV, JSON/YAML, credential file parsing
  context_adjustment.py      # MODIFIED: new pass 1.5 for file-type adjustment
  config.py                  # MODIFIED: new fields in ContextAdjustmentConfig
  models.py                  # UNCHANGED
  scanner.py                 # UNCHANGED
  plugins/                   # UNCHANGED (no plugin modifications)

tests/
  test_format_parsers.py     # NEW: unit tests for parsers
  test_context_adjustment.py # MODIFIED: tests for file-type adjustment pass
```

---

## 11. Resolved Questions

**Q1: Should .env key classification be user-configurable?**
Not in this phase. The containment matching already handles many prefix variations. Future enhancement if needed.

**Q2: Should CSV lowering apply to findings from gitleaks?**
Yes. The context adjustment pass operates on all findings regardless of source plugin.

**Q3: What about TSV and other delimited formats?**
`csv.Sniffer` handles tab-separated and other delimiters automatically. The `.csv` extension check is the gate. Expand based on real user need.

**Q4: Should we parse .env files that are NOT named `.env`?**
No. Strict filename matching (`.env`, `.env.*`) is the safe choice.

**Q5: CSV lowering factor?**
x0.6. Chosen so that even the weakest validated match (CPR date-only at 0.75) stays above the suppression threshold after lowering. See Section 4 for the full rationale.

**Q6: JSON/YAML — full parsing or line-level?**
Line-level key matching for now. Full structural parsing deferred to future ideas. The simple approach covers the common case (human-readable config files) with zero crash risk.
