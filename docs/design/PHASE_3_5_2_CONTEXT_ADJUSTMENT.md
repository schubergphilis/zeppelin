# Phase 3.5.2 Design: Context-Aware Confidence Adjustment

Status: APPROVED -- ready for implementation.

## 1. New Module

**Location:** `src/zeppelin/context_adjustment.py`

**Rationale:** This is a pipeline stage, not a plugin. It operates on the aggregate finding set after all plugins have run and after deduplication. It belongs in the core `src/zeppelin/` package alongside `scanner.py`, `allowlist.py`, and `cache.py`. It should not live inside `plugins/` because it does not implement `ScannerPlugin` and it crosses plugin boundaries by design (boosting works across findings from different plugins).

**Public API:**

```python
def adjust_confidence(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
) -> list[Finding]:
    """Apply context-aware confidence adjustments to deduplicated findings.

    Modifies findings in-place (sets original_confidence, adjusts confidence,
    sets test_context metadata). Returns the same list for pipeline chaining.

    Args:
        findings: Deduplicated findings from all plugins.
        config: Adjustment configuration (boost amounts, lowering factor, etc.).
        root: Repository root path, needed to read file lines for structured
              context lowering.

    Three passes, applied in this order:
    1. Structured context lowering (reduces confidence for false positives)
    2. Co-occurrence boosting (increases confidence for corroborating findings)
    3. Test context flagging (sets metadata flag, no confidence change)

    Order rationale: lowering runs first so that a finding whose confidence
    was reduced by structured context does not participate in boosting at its
    original (inflated) confidence. Boosting runs second so it operates on
    corrected confidence values. Test context flagging is orthogonal to
    confidence and runs last for clarity.
    """
```

The function takes a config dataclass (described in Section 7) so that all magic numbers are configurable with documented defaults. It also takes the repo root path because structured context lowering needs to read the source line from disk (see Section 6.3.1). It returns the same list to keep the pipeline composable.

## 2. Finding Model Changes

### 2.1 New field: `original_confidence`

Add to `Finding` in `src/zeppelin/models.py`:

```python
original_confidence: float | None = None
```

**Position in field order:** After `trust_level`, in the "populated by core engine" section. It is `None` when no adjustment has been applied (the common case for most findings). When an adjustment fires, the field records the plugin-assigned confidence before modification.

**Rationale for `None` default rather than copying confidence:** Most findings will not be adjusted. Storing `None` makes it trivially clear in reports and JSON output whether any adjustment occurred. Code that checks for adjustment can test `if f.original_confidence is not None`.

**Slots compatibility:** `Finding` uses `@dataclass(slots=True)`. Adding a new field with a default value at the end of the field list is safe and does not break existing code.

### 2.2 Cache serialization

`original_confidence` must NOT be cached. Like `allowed`, `allow_reason`, and `trust_level`, it is computed by the core engine on every run. The `_finding_to_dict` and `_finding_from_dict` functions in `cache.py` should not serialize or deserialize it. The spec says this pass is "not cached (depends on full finding set)" -- cached findings will have `original_confidence=None` when replayed, and the context adjustment pass will set it if needed.

**No cache version bump needed.** The field has a default value of `None`, so deserialized findings from existing caches will have the correct default. No existing serialization format changes.

### 2.3 Metadata: `test_context`

Test context flagging does NOT require a new field on Finding. It uses the existing `metadata` dict:

```python
finding.metadata["test_context"] = True
```

**Rationale:** `test_context` is informational metadata, not a core classification property. It does not affect TLP, trust level, or allow-listing. Using `metadata` is consistent with how plugins store supplementary information (e.g., `gitleaks_rule`, `entity_type`, `alg`). Adding a dedicated field to Finding for a boolean flag that only affects report display would be over-engineering.

**Cache interaction:** `metadata` IS cached (it is a plugin-set field). However, `test_context` is set by the core engine after cache replay, so it will be set fresh on every run. If a cached finding already has `test_context` in its metadata from a previous run, the fresh pass will overwrite it -- which is correct because the file's path has not changed.

**Decision:** Even though `metadata` is cached, there is no correctness issue here. The `test_context` flag is derived purely from `file_path`, which is immutable for a cached finding. The flag will be re-applied identically on every run. If a file moves from `tests/` to `src/`, the cache entry will be invalidated (different file path = different cache key), so stale `test_context=True` values cannot persist.

## 3. Pipeline Integration

### 3.1 Current pipeline (scanner.py lines 67-77)

```
findings = self._deduplicate(findings)
findings = self._deduplicate_cross_plugin(findings)
findings = self._apply_allow_list(findings, root)
active, suppressed = self._filter_by_confidence(findings)
tlp_level = self._classify(active)
```

### 3.2 New pipeline

```
findings = self._deduplicate(findings)
findings = self._deduplicate_cross_plugin(findings)
findings = self._adjust_confidence(findings, root)   # <-- NEW
findings = self._apply_allow_list(findings, root)
active, suppressed = self._filter_by_confidence(findings)
tlp_level = self._classify(active)
```

**Position rationale:**

- **After dedup:** The boosting algorithm needs to see deduplicated findings. If two plugins both find the same email on line 5, that should be one finding for boosting purposes, not two corroborating findings.
- **Before allow-list:** Allow-listed findings should still receive confidence adjustments for transparency. If an allowed finding was boosted, the report should show that. This also means the allow-list operates on the adjusted confidence, which is the right behavior -- if structured context lowering pushes a finding below the suppression threshold, the allow-list never needs to see it.
- **Not cached:** The spec explicitly states this. The pass depends on the full finding set (cross-file, cross-plugin), which changes on every scan. Individual per-file cached findings do not have enough context to compute boosts.

### 3.3 Scanner method

Add a thin wrapper method to `Scanner`:

```python
def _adjust_confidence(self, findings: list[Finding], root: Path) -> list[Finding]:
    """Apply context-aware confidence adjustments."""
    from zeppelin.context_adjustment import adjust_confidence
    return adjust_confidence(findings, self._config.context_adjustment, root)
```

The import is inline to avoid circular imports and to keep the module optional during early development. Once stable, it can be a top-level import.

## 4. Boosting Algorithm

### 4.1 Design principles

- Non-recursive: compute all clusters once, apply all boosts once. No iterative convergence.
- Only boost when findings have different `category` or `rule_id` values. Two BSN findings on the same line are dedup, not corroboration. A BSN and an email on the same line ARE corroboration.
- Symmetric: both neighbors get boosted. Co-occurrence of email + IP is genuinely more sensitive than either alone.
- Cap at 0.95 after boosting. No finding should reach 1.0.
- Additive: boosts from multiple neighbors stack, subject to the cap.

### 4.2 Data structure and grouping

**Step 1: Index findings by (file_path, line_number).**

```python
from collections import defaultdict

line_index: dict[tuple[str, int], list[Finding]] = defaultdict(list)
for finding in findings:
    if finding.line_number is not None:
        line_index[(finding.file_path, finding.line_number)].append(finding)
```

Findings with `line_number=None` are excluded from boosting entirely. They have no spatial relationship to other findings.

**Step 2: For each finding, check for neighbors at distance 0, 1, and 2.**

For a finding at `(file, line)`, the candidate neighbors are:
- Distance 0 (same line): `line_index[(file, line)]` minus self
- Distance 1 (adjacent): `line_index[(file, line-1)]` + `line_index[(file, line+1)]`
- Distance 2 (nearby): `line_index[(file, line-2)]` + `line_index[(file, line+2)]`

**Step 3: Compute boost per finding.**

For each neighbor, check whether it has a different `(category, rule_id)` pair than the current finding. If so, apply the boost for the distance tier. Each unique `(category, rule_id)` pair contributes at most ONE boost at its closest distance. This prevents a finding from getting +0.08 three times from three emails on the same line.

```
boost = 0.0
seen_neighbors: set[tuple[Category, str]] = set()

for neighbor in same_line_neighbors:
    key = (neighbor.category, neighbor.rule_id)
    if key != (finding.category, finding.rule_id) and key not in seen_neighbors:
        boost += 0.08
        seen_neighbors.add(key)

for neighbor in adjacent_neighbors:
    key = (neighbor.category, neighbor.rule_id)
    if key != (finding.category, finding.rule_id) and key not in seen_neighbors:
        boost += 0.06
        seen_neighbors.add(key)

for neighbor in nearby_neighbors:
    key = (neighbor.category, neighbor.rule_id)
    if key != (finding.category, finding.rule_id) and key not in seen_neighbors:
        boost += 0.04
        seen_neighbors.add(key)

if boost > 0:
    finding.original_confidence = finding.confidence
    finding.confidence = min(finding.confidence + boost, 0.95)
```

**Step 4: Record the boost in metadata for transparency.**

```python
finding.metadata["confidence_boost"] = round(boost, 2)
finding.metadata["boost_reason"] = "co-occurring findings within 2 lines"
```

### 4.3 Performance

The algorithm is O(F * N) where F is the number of findings and N is the average number of neighbors. In practice N is tiny (most lines have 0-2 findings). The `line_index` dict makes neighbor lookup O(1). For a repo with 10,000 findings, this completes in milliseconds. No optimization needed.

### 4.4 Edge case: multiple adjustments to the same finding

A finding could be lowered by structured context AND then boosted by co-occurrence. The order matters:

1. Structured context lowering runs first, sets `original_confidence` and lowers `confidence`.
2. Boosting runs second. If the finding was already lowered, `original_confidence` is already set. The boost applies to the lowered confidence, not the original. We do NOT reset `original_confidence` -- it should always reflect the plugin-assigned value.

This means: if a finding starts at 0.65, is lowered to 0.325, then has a neighbor that would boost it by +0.08, it ends at 0.405 -- not 0.73. The lowering "wins" because it runs first and the boost is additive from the lowered value. This is correct: if the structured context tells us the finding is likely a false positive, a nearby legitimate finding should not restore it to full confidence.

## 5. Test Context Flagging

### 5.1 Path patterns

A finding is in test context when its `file_path` matches any of these patterns:

```python
_TEST_PATH_PATTERNS = [
    # Directory patterns (match as path segment prefixes)
    "test/",
    "tests/",
    "testing/",
    "fixtures/",
    "mock/",
    "mocks/",
    "mocking/",
    "testdata/",
    "__tests__/",
    # File-level patterns (match against filename)
    "test_*.py",     # Python test files at any level
    "*_test.py",     # Python test files (Go-style naming)
    "*_test.go",     # Go test files
    "*.test.js",     # JavaScript test files
    "*.test.ts",     # TypeScript test files
    "*.spec.js",     # JavaScript spec files
    "*.spec.ts",     # TypeScript spec files
]
```

A path matches if any directory pattern appears as a path segment prefix (e.g., `test/` matches `test/foo.py` and `src/test/bar.py`) or if the filename matches a file pattern. The check uses forward-slash-normalized paths.

**Rationale for including file-level patterns:** A file like `src/utils/test_helpers.py` is clearly test code even though it is not inside a `tests/` directory. Catching these prevents surprising omissions.

**Rationale for NOT including `spec/`:** Too common as a non-test directory (e.g., `spec/` for OpenAPI specifications). The `*.spec.js`/`*.spec.ts` patterns cover JavaScript test specs without false-positiving on `spec/openapi.yaml`.

**File paths do NOT influence confidence.** The test context flag is purely informational metadata for report display. Real PII in test files is still a problem -- the allow-list is the mechanism for handling it, not automatic suppression.

### 5.2 Implementation

```python
def _flag_test_context(findings: list[Finding]) -> None:
    """Set test_context=True in metadata for findings in test files."""
    for finding in findings:
        if _is_test_path(finding.file_path):
            finding.metadata["test_context"] = True
```

This is a simple linear scan. No confidence change. No TLP impact. The flag is purely informational for report consumers.

### 5.3 Report integration

The terminal report should display `[test]` next to findings that have `test_context=True`. The JSON and SARIF outputs include it naturally via the metadata dict. No special formatting needed for structured outputs.

## 6. Structured Context Lowering

### 6.1 Problem statement

The `hardcoded-secret` detector flags keyword-value patterns like `secret = "abc123"`. When the keyword `secret` appears as a colon-delimited field inside a structured identifier like an AWS ARN (`arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/*`), the detector correctly finds it (the word "secret" is a HIGH keyword and what follows has non-trivial entropy). But this is a false positive -- the colon is an ARN field separator, not a key-value operator.

### 6.2 Scope: which rule_ids are affected

Only `hardcoded-secret` findings from the `secrets_regex` plugin. Other detectors use structural validation (checksums, URI parsing, PEM markers) that makes them immune to this class of false positive.

### 6.3 Structured pattern: AWS ARN context

This is the sole structured lowering pattern. Only the ARN case has demonstrated, real-world false positives that justify a heuristic. URI/URL colon-delimited paths and generic colon-count heuristics were considered and rejected: no concrete evidence of false positives from those patterns, and shipping speculative heuristics risks suppressing findings we have not thought of. If future false positive patterns emerge, they can be added with evidence.

**Detection:** Check if the full source line containing a `hardcoded-secret` finding matches an ARN pattern. If the finding's matched text overlaps with the ARN span, lower confidence.

```python
_ARN_LINE_PATTERN = re.compile(r"arn:aws(?:-[a-z-]+)?:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:\S+")
```

#### 6.3.1 Obtaining the source line

The `hardcoded-secret` detector uses `validate_with_context` which receives line text at detection time, but this line text is not stored on the Finding. The `finding.match` field contains only the captured `keyword:value` fragment (e.g., `secret:o365/*`), not the full ARN or the full line. The `finding.context` field is empty (the plugin does not populate it for `validate_with_context`-style detectors).

To check for ARN context, the structured lowering pass must read the source line from disk. The approach:

1. Group all candidate findings (rule_id == `hardcoded-secret`) by `file_path`.
2. For each file, read the file once using `fileutil.read_text()`.
3. Extract the line at `finding.line_number` and check for the ARN pattern.

This is acceptable because:
- Only `hardcoded-secret` findings trigger the file read, not all findings. In practice this is a small number of files.
- The file is very likely still in OS page cache from the plugin scan that just completed.
- The `fileutil.read_text()` function already handles binary files and size limits gracefully.
- If the file cannot be read (deleted between plugin run and this pass, or I/O error), the lowering is skipped for that finding -- conservative, no data loss.

This is why the `adjust_confidence` function signature includes the `root: Path` parameter.

**Alternative considered:** Storing the line text in `finding.metadata` during the hardcoded-secret detector. Rejected because it would couple the plugin to a downstream pipeline stage and bloat the cache with full line text for every hardcoded-secret finding.

### 6.4 Confidence adjustment

When ARN context is detected:

- **Set `original_confidence`** to the current confidence value.
- **Multiply confidence by 0.5** (i.e., reduce to 50% of original, never more than halved).

Worked examples with default thresholds (low = 0.40):

| Original | Adjusted | Trust Level | Behavior |
|----------|----------|-------------|----------|
| 0.65     | 0.325    | SUPPRESSED  | The common ARN false positive case. Hidden by default, visible with `--show-suppressed`. |
| 0.80     | 0.40     | LOW         | Still visible in reports, but does NOT affect TLP classification. A human can review and dismiss or allow-list. |
| 0.60     | 0.30     | SUPPRESSED  | Weakest hardcoded-secret signal inside ARN. Suppressed. |

**Rationale for 0.5 (not 0.4):** The 0.5 factor is conservative. A finding at 0.80 (the highest confidence a hardcoded-secret can reach) lands at exactly 0.40 -- the LOW threshold boundary. Because `_filter_by_confidence` in `scanner.py` uses `>=` for the LOW check (`elif f.confidence >= thresholds.low`), this finding lands at `TrustLevel.LOW`: reported but no classification impact. This follows the project principle that a false positive a human can dismiss is always better than a false negative nobody sees. If the 0.80 finding inside an ARN turns out to be real (however unlikely), the user will see it.

**Verified:** `scanner.py` line 283 uses `>=` for the LOW threshold comparison. The default LOW threshold is 0.40 (`config.py` line 29). A finding at exactly 0.40 confidence is classified as LOW (active), not SUPPRESSED. No code change needed.

### 6.5 Recording the reason

```python
finding.metadata["confidence_lowered"] = True
finding.metadata["lowering_reason"] = "keyword appears in AWS ARN structure"
```

### 6.6 What about the infrastructure plugin's ARN findings?

The `infrastructure` plugin may also detect the same ARN (as an `aws-arn` finding with INFRASTRUCTURE category at 0.95 confidence). This is correct and expected. The structured context lowering does NOT affect the infrastructure finding -- it only affects the `hardcoded-secret` finding from `secrets_regex`. Cross-plugin dedup preserves both because they have different categories (SECRET vs INFRASTRUCTURE).

This means the ARN is still flagged as infrastructure exposure (correct) but the false "hardcoded secret" finding is lowered or suppressed (also correct).

## 7. Configuration

### 7.1 New config dataclass

```python
@dataclass(slots=True)
class ContextAdjustmentConfig:
    """Configuration for context-aware confidence adjustment."""

    # Boosting
    boost_same_line: float = 0.08
    boost_adjacent: float = 0.06
    boost_nearby: float = 0.04
    boost_cap: float = 0.95

    # Structured context lowering
    structured_lowering_factor: float = 0.5
    structured_lowering_enabled: bool = True

    # Test context flagging
    test_context_enabled: bool = True
```

### 7.2 TOML configuration

```toml
[context_adjustment]
boost_same_line = 0.08
boost_adjacent = 0.06
boost_nearby = 0.04
boost_cap = 0.95
structured_lowering_factor = 0.5
structured_lowering_enabled = true
test_context_enabled = true
```

All settings are optional. The defaults match the spec. Most users will never touch these.

### 7.3 What is NOT configurable

- **The ARN structured pattern.** This is detection logic, not policy. If future structured formats need lowering, they are added with evidence and a code change, not a config knob.
- **The test path patterns.** Same rationale. The set covers all major language conventions. If we missed one, it is a bug to fix, not a knob to expose.
- **Whether boosting applies to a specific category or rule_id.** Boosting is universal by design. If co-occurrence means something different for one category, that is a detector-level concern, not a pipeline-level concern.

### 7.4 Integration with ZeppelinConfig

Add `context_adjustment: ContextAdjustmentConfig` field to `ZeppelinConfig` with a default instance. Parse the `[context_adjustment]` TOML table in `_apply_toml()`.

## 8. Edge Cases and Risks

### 8.1 Finding with `line_number=None`

Findings without line numbers (e.g., file-level detections like binary keystores) cannot participate in boosting. They are skipped in the indexing step. They CAN receive test context flagging (path-based). Structured context lowering will not fire for them because it requires reading a specific line from the file. This is correct behavior.

### 8.2 Very large finding sets

A file with 5,000 findings (e.g., a large CSV with PII in every row) will create a large line index. The algorithm is still O(F) with constant-factor neighbor lookups. No performance concern. However, boosting may be noisy in this case -- every PII finding will be boosted by its neighbors. This is arguably correct: a CSV full of names and emails IS higher confidence than a single email in isolation. But the cap at 0.95 prevents runaway inflation.

### 8.3 Boosting across categories that trigger different TLP levels

An email (PII, AMBER) on the same line as a private IP (INFRASTRUCTURE, AMBER) will boost both. Each finding's confidence goes up (making an AMBER classification more certain). This is correct: co-occurrence is evidence for both findings. The email and IP each independently produce an AMBER finding; boosting them does not change the overall classification.

### 8.4 ARN lowering scope limitation

The structured lowering only handles the ARN pattern. Other structured formats where colons act as field separators (Docker image references, Maven coordinates, etc.) are not handled. If evidence emerges that the `hardcoded-secret` detector produces false positives on those formats, patterns can be added at that time. The single-pattern scope means the risk of accidentally suppressing real findings is minimal -- the ARN pattern is highly specific and unlikely to match anything other than an actual ARN.

### 8.5 `original_confidence` set twice

If structured lowering sets `original_confidence` and then boosting also fires on the same finding, we must NOT overwrite `original_confidence`. The field should always reflect the plugin-assigned value. Implementation guard:

```python
if finding.original_confidence is None:
    finding.original_confidence = finding.confidence
```

### 8.6 Interaction with allow-list

Allow-list resolution runs AFTER context adjustment. This means:
- A finding that was boosted but is allow-listed: still shows the boost in reports (transparent).
- A finding that was lowered below the suppression threshold: it lands in `suppressed` and never reaches the allow-list check. This is fine -- if structured context tells us it is not a real finding, there is nothing to allow-list.

### 8.7 Interaction with cache

Cached findings have plugin-assigned confidence values. The context adjustment pass runs on every scan (both cached and fresh findings). This means:
- A cached finding from a previous run will get the same boosts/lowerings as a fresh finding (assuming the same neighbors exist).
- If a neighboring finding disappears (file deleted, allow-listed differently), the boost may change between runs even though the finding itself is cached. This is correct behavior -- the context HAS changed.

### 8.8 JSON/SARIF output

The `original_confidence` field should appear in JSON and SARIF output when non-None. The serialization in `cli.py` (or wherever output formatting lives) should include it. The `metadata` dict (containing `test_context`, `confidence_boost`, `lowering_reason`) is already serialized.

### 8.9 File read failure during structured lowering

If a file cannot be read during the structured lowering pass (deleted between plugin scan and this pass, permission error, or any other I/O failure), the lowering is skipped for findings in that file. The finding keeps its original plugin-assigned confidence. This is the conservative choice -- we do not suppress findings when we cannot verify the context.

## 9. Files Changed (Summary)

| File | Change |
|------|--------|
| `src/zeppelin/context_adjustment.py` | **NEW** -- all three adjustment passes |
| `src/zeppelin/models.py` | Add `original_confidence: float \| None = None` to `Finding` |
| `src/zeppelin/scanner.py` | Insert `_adjust_confidence()` call in pipeline, pass `root` |
| `src/zeppelin/config.py` | Add `ContextAdjustmentConfig` dataclass, parse `[context_adjustment]` TOML |
| `src/zeppelin/cache.py` | No changes needed (field has default, not serialized) |
| `src/zeppelin/cli.py` | Display `[test]` flag, show `original_confidence` when present |
| `docs/design/ARCHITECTURE.md` | Update pipeline flow diagram, document context adjustment stage |

## 10. Test Strategy (guidance for quality agent)

Tests should cover:

**Boosting:**
- Two findings with different rule_ids on the same line: both get +0.08
- Two findings with same rule_id on the same line: no boost (dedup, not corroboration)
- Finding with neighbor at distance 1: +0.06
- Finding with neighbor at distance 2: +0.04
- Finding with neighbors at distance 0 AND 1: same (category, rule_id) counted once at closest distance
- Boost capped at 0.95: finding at 0.90 with two same-line neighbors does not exceed 0.95
- Finding with `line_number=None`: not boosted, does not boost others
- Cross-plugin boost: regex_pii email + presidio_pii PERSON on same line

**Test context:**
- File in `tests/`: flagged
- File in `test/fixtures/`: flagged
- File in `__tests__/`: flagged
- File in `testing/data.csv`: flagged
- File in `mocking/services.py`: flagged
- File named `test_utils.py` outside test dir: flagged
- File in `src/`: not flagged
- File named `testing_framework.py`: not flagged (does not match directory or file patterns)
- `test_context` does not change confidence or TLP

**Structured lowering:**
- `hardcoded-secret` finding on line containing AWS ARN: confidence halved (0.65 -> 0.325)
- `hardcoded-secret` finding on line containing ARN with `secret:` resource: confidence halved
- `hardcoded-secret` finding in normal `password = "abc123"`: NOT lowered
- `hardcoded-secret` finding on line with non-ARN colon-separated text: NOT lowered (only ARN triggers lowering)
- Non-hardcoded-secret finding in ARN context (e.g., `aws-arn` from infrastructure plugin): NOT lowered
- `original_confidence` correctly preserved when both lowering and boosting apply
- File read failure during lowering: finding keeps original confidence (no crash, no lowering)

**Integration:**
- Full pipeline test: findings go through dedup -> context adjustment -> allow-list -> threshold -> classification
- `original_confidence` appears in JSON output
- `test_context` appears in JSON output
- A finding lowered to exactly 0.40 lands at LOW (not SUPPRESSED) -- validates `>=` threshold behavior
