"""Context-aware confidence adjustment for Zeppelin.

Pipeline stage that operates on the aggregate finding set after all plugins
have run and after deduplication. Four passes, applied in order:

1.   Structured context lowering — reduces confidence for known false positive
     patterns (e.g., keyword inside an AWS ARN).
1.5  File-type context adjustment — boosts or lowers confidence based on
     structured file context (.env key names, CSV column headers, JSON/YAML
     keys, INI/properties keys, credential filenames).
2.   Co-occurrence boosting — increases confidence when findings from different
     detectors cluster on nearby lines.
3.   Test context flagging — marks findings in test files (metadata only, no
     confidence change).

This module does NOT implement ScannerPlugin and is not a plugin. It crosses
plugin boundaries by design (boosting works across findings from different
plugins).
"""

import logging
import re
from collections import defaultdict
from fnmatch import fnmatch
from pathlib import Path

from zeppelin.config import ContextAdjustmentConfig
from zeppelin.fileutil import read_text
from zeppelin.format_parsers import (
    classify_credential_file,
    detect_file_type,
    extract_line_key_categories,
    find_all_csv_columns_for_match,
    parse_csv_context,
    parse_env_keys,
    parse_ini_keys,
)
from zeppelin.keywords import REGISTRY
from zeppelin.models import Category, Finding

logger = logging.getLogger(__name__)

# --- Structured context lowering ---

# Matches AWS ARNs including template variables like ${region_name}, ${account_id}.
# Fields: arn:partition:service:region:account:resource
# Service is always literal; region and account may be template expressions.
_ARN_LINE_PATTERN = re.compile(r"arn:aws(?:-[a-z-]+)?:[a-z0-9-]+:[^:\s]*:[^:\s]*:\S+")

# --- Test context flagging ---

# Directory patterns: match as path segments (normalized to forward slashes)
_TEST_DIR_PATTERNS = (
    "test/",
    "tests/",
    "testing/",
    "fixtures/",
    "mock/",
    "mocks/",
    "mocking/",
    "testdata/",
    "__tests__/",
)

# File-level patterns: matched against filename only
_TEST_FILE_PATTERNS = (
    "test_*.py",
    "*_test.py",
    "*_test.go",
    "*.test.js",
    "*.test.ts",
    "*.test.tsx",
    "*.spec.js",
    "*.spec.ts",
    "*.spec.tsx",
    "*Test.java",  # JUnit convention
    "*Tests.java",  # JUnit convention (plural)
    "test_*.rb",  # Ruby/RSpec convention
    "*_test.dart",  # Dart/Flutter convention
    "conftest.py",  # pytest infrastructure (fixtures, hooks)
)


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

    Four passes, applied in this order:
    1.   Structured context lowering (reduces confidence for false positives)
    1.5  File-type context adjustment (boost/lower based on file structure)
    2.   Co-occurrence boosting (increases confidence for corroborating findings)
    3.   Test context flagging (sets metadata flag, no confidence change)

    Order rationale: lowering runs first so that a finding whose confidence
    was reduced by structured context does not participate in boosting at its
    original (inflated) confidence. File-type adjustment runs before
    co-occurrence boosting so that boosting operates on already-adjusted
    confidence values. Test context flagging is orthogonal to confidence and
    runs last for clarity.
    """
    if config.structured_lowering_enabled:
        _apply_structured_lowering(findings, config, root)
    if config.file_type_adjustment_enabled:
        _apply_file_type_adjustment(findings, config, root)
    _apply_cooccurrence_boosting(findings, config)
    if config.test_context_enabled:
        _flag_test_context(findings)
    return findings


# ---- Pass 1: Structured context lowering ----


def _apply_structured_lowering(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
) -> None:
    """Lower confidence for hardcoded-secret findings inside ARN structures.

    Groups candidates by file, reads each file once, checks the source line
    for an ARN pattern. On match, multiplies confidence by the lowering factor.
    """
    # Collect hardcoded-secret findings that have line numbers
    candidates: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if (
            finding.rule_id == "hardcoded-secret"
            and finding.line_number is not None
            and finding.commit is None
        ):
            candidates[finding.file_path].append(finding)

    if not candidates:
        return

    for file_path, file_findings in candidates.items():
        lines = _read_file_lines(root / file_path)
        if lines is None:
            continue

        for finding in file_findings:
            assert finding.line_number is not None  # guaranteed by filter above
            line_idx = finding.line_number - 1  # 0-based
            if line_idx < 0 or line_idx >= len(lines):
                continue

            line_text = lines[line_idx]
            arn_match = _ARN_LINE_PATTERN.search(line_text)
            if arn_match and finding.match in arn_match.group(0):
                _set_original_confidence(finding)
                old = finding.confidence
                finding.confidence = round(old * config.structured_lowering_factor, 4)
                finding.metadata["confidence_lowered"] = True
                finding.metadata["lowering_reason"] = "keyword appears in AWS ARN structure"
                logger.info(
                    "  \u2193 %s %s:%s confidence %.0f%% \u2192 %.0f%% (ARN context)",
                    finding.rule_id,
                    finding.file_path,
                    finding.line_number,
                    old * 100,
                    finding.confidence * 100,
                )


def _read_file_lines(path: Path) -> list[str] | None:
    """Read a file and return its lines. Returns None on failure."""
    content = read_text(path)
    if content is None:
        return None
    return content.splitlines()


# ---- Pass 1.5: File-type context adjustment ----

# Rule IDs susceptible to numeric false positives in CSV business columns.
# These get lowered when appearing in a business-classified CSV column.
# Detectors with structural validation (IBAN, email) are NOT affected.
_CSV_LOWERABLE_RULE_IDS: frozenset[str] = frozenset(
    {
        "bsn",
        "steuer_id",
        "personnummer",
        "foedselsnummer",
        "cpr",
        "ssn",
        "phone",
        "aws-account-id",
    }
)


def _apply_file_type_adjustment(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
) -> None:
    """Adjust confidence based on structured file context.

    Groups findings by file, detects the file type, and dispatches to
    the appropriate handler (.env, credential, CSV, JSON/YAML).
    """
    # Group findings by file_path
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_file[finding.file_path].append(finding)

    for file_path, file_findings in by_file.items():
        # Handlers that read the file see only working-tree findings: a
        # finding from git history is about the file as it was.
        current = [finding for finding in file_findings if finding.commit is None]
        try:
            file_type = detect_file_type(file_path)
            if file_type is None:
                continue

            if file_type == "env":
                _handle_env_file(current, config, root, file_path)
            elif file_type == "credential":
                _handle_credential_file(file_findings, config, file_path)
            elif file_type == "ini":
                _handle_ini_file(current, config, root, file_path)
            elif file_type == "csv":
                _handle_csv_file(current, config, root, file_path)
            elif file_type in ("json", "yaml"):
                _handle_json_yaml_file(current, config, root, file_path, file_type)
        except Exception:
            # Never crash the pipeline on a file-type adjustment error
            logger.debug("File-type adjustment failed for %s, skipping", file_path)


def _handle_env_file(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
    file_path: str,
) -> None:
    """Boost findings in .env files based on key-name classification."""
    lines = _read_file_lines(root / file_path)
    if lines is None:
        return

    key_categories = parse_env_keys(lines)
    if not key_categories:
        return

    for finding in findings:
        if finding.line_number is None:
            continue
        categories = key_categories.get(finding.line_number)
        if categories is None:
            continue

        # Check if the finding's category matches any of the key's categories
        if finding.category not in categories:
            continue

        # Determine boost amount
        if finding.category == Category.SECRET:
            boost = config.env_boost_secret
        else:
            boost = config.env_boost_other

        # Find the key name for metadata (re-parse the line)
        line_idx = finding.line_number - 1
        key_name = _printable_name(
            _extract_env_key_name(lines[line_idx]) if 0 <= line_idx < len(lines) else None
        )

        _apply_boost(
            finding,
            boost,
            config.boost_cap,
            file_type="env",
            context=f"key={key_name}" if key_name else "env_key_match",
        )


# A key name is recorded in metadata and logs, which are printed. It is a
# *name*, so it is kept as written — unless it is too long to be one or
# contains a character that structures a URL, a path, a key-value pair or a
# quoted string, which is what a credential hiding in a "name" position (a
# JSON key that is a connection URL, say) looks like. Key classification
# looks for a keyword *within* a key, so the rest of a classified key is free
# text.
_MAX_PRINTABLE_NAME_LENGTH = 64
_UNPRINTABLE_NAME_CHARS = re.compile(r"[:/@=?&;|\\\"'<>\x00-\x1f]")


def _printable_name(name: str | None) -> str | None:
    """Return ``name`` if it may be recorded as a key name, else None."""
    if not name or len(name) > _MAX_PRINTABLE_NAME_LENGTH:
        return None
    if _UNPRINTABLE_NAME_CHARS.search(name):
        return None
    return name


def _extract_env_key_name(line: str) -> str | None:
    """Extract the key name from an .env KEY=value line."""
    m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
    return m.group(1) if m else None


def _handle_credential_file(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    file_path: str,
) -> None:
    """Blanket boost for findings in known credential files."""
    # Extract basename from file_path
    normalized = file_path.replace("\\", "/")
    filename = normalized.rsplit("/", 1)[-1] if "/" in normalized else file_path
    boosts = classify_credential_file(filename)
    if boosts is None:
        return

    for finding in findings:
        if finding.category not in boosts:
            continue

        boost_amount = boosts[finding.category]
        # Use config overrides for the actual boost values
        if finding.category == Category.SECRET:
            boost_amount = config.credential_file_boost_secret
        else:
            boost_amount = config.credential_file_boost_other

        _apply_boost(
            finding,
            boost_amount,
            config.boost_cap,
            file_type="credential",
            context=f"credential_file={filename}",
        )


def _handle_ini_file(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
    file_path: str,
) -> None:
    """Boost findings in INI/properties files based on key-name classification.

    Uses the same keyword registry as .env boosting. Dotted keys
    (``spring.datasource.password``) and hyphenated keys (``smtp-password``)
    are normalised to underscores before matching.
    """
    lines = _read_file_lines(root / file_path)
    if lines is None:
        return

    key_categories = parse_ini_keys(lines)
    if not key_categories:
        return

    for finding in findings:
        if finding.line_number is None:
            continue
        categories = key_categories.get(finding.line_number)
        if categories is None:
            continue

        if finding.category not in categories:
            continue

        if finding.category == Category.SECRET:
            boost = config.ini_boost_secret
        else:
            boost = config.ini_boost_other

        # Extract key name for metadata
        line_idx = finding.line_number - 1
        key_name = _printable_name(
            _extract_ini_key_name(lines[line_idx]) if 0 <= line_idx < len(lines) else None
        )

        _apply_boost(
            finding,
            boost,
            config.boost_cap,
            file_type="ini",
            context=f"key={key_name}" if key_name else "ini_key_match",
        )


def _extract_ini_key_name(line: str) -> str | None:
    """Extract the key name from an INI key=value line."""
    m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_./-]*)\s*[=:]", line)
    return m.group(1) if m else None


def _handle_csv_file(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
    file_path: str,
) -> None:
    """Adjust confidence for findings in CSV files based on column headers.

    Uses csv_column_index when available (set by _assign_csv_columns in the
    scanner pipeline). Falls back to find_all_csv_columns_for_match when
    the column index is not set, preferring the highest-impact column
    (PII > business > unclassified).
    """
    lines = _read_file_lines(root / file_path)
    if lines is None:
        return

    csv_ctx = parse_csv_context(lines)
    if csv_ctx is None:
        return

    # Propagate pii_dataset flag when file has >= 3 PII columns
    pii_count = REGISTRY.pii_header_count(csv_ctx.headers)
    if pii_count >= 3:
        for finding in findings:
            finding.metadata["pii_dataset"] = True

    # Priority order for fallback multi-column resolution
    _CATEGORY_PRIORITY = {"pii": 2, "business": 1}

    for finding in findings:
        if finding.line_number is None:
            continue
        # Skip findings on the header row itself
        if finding.line_number == 1:
            continue

        line_idx = finding.line_number - 1
        if line_idx < 0 or line_idx >= len(lines):
            continue

        # Use pre-assigned column index when available
        if finding.csv_column_index is not None:
            best_col_idx = finding.csv_column_index
            if best_col_idx >= len(csv_ctx.header_categories):
                continue
            best_col_category = csv_ctx.header_categories[best_col_idx]
        else:
            # Fallback: find all columns and pick highest-impact
            line_text = lines[line_idx]
            col_indices = find_all_csv_columns_for_match(line_text, finding.match, csv_ctx.dialect)
            if not col_indices:
                continue

            best_col_idx = None
            best_col_category = None
            best_priority = -1

            for idx in col_indices:
                if idx >= len(csv_ctx.header_categories):
                    continue
                cat = csv_ctx.header_categories[idx]
                priority = _CATEGORY_PRIORITY.get(cat, 0) if cat else 0
                if priority > best_priority:
                    best_priority = priority
                    best_col_idx = idx
                    best_col_category = cat

            if best_col_idx is None:
                continue

        # Recorded in metadata and logs. Safe to copy: a column only gets a
        # category when its normalised header *equals* a registry keyword
        # (parse_csv_context uses REGISTRY.exact_match), so the name of a
        # classified column is one of a fixed vocabulary, never free text.
        col_name = (
            csv_ctx.headers[best_col_idx] if best_col_idx < len(csv_ctx.headers) else "unknown"
        )

        if best_col_category == "pii" and finding.category == Category.PII:
            # Skip findings whose source plugin already factored the context
            # keyword in as primary evidence — boosting again is double-counting.
            # The ``co_occurrence_applied`` flag is set by:
            #   - ``structured_pii`` when the column/key name itself drove the
            #     match (see structured_pii.py ~line 745), and
            #   - ``presidio_pii`` when a PERSON match was promoted to Tier 1
            #     via an on-line context keyword (e.g. ``name:``).
            # In both cases the plugin has already rewarded the keyword
            # internally; an additional column-based boost here would be
            # double-counting the same signal.
            if finding.metadata.get("co_occurrence_applied"):
                continue
            # PII boost: applies to ALL PII rule_ids
            _apply_boost(
                finding,
                config.csv_boost_pii,
                config.boost_cap,
                file_type="csv",
                context=f"column={col_name}",
            )
        elif best_col_category == "business" and finding.rule_id in _CSV_LOWERABLE_RULE_IDS:
            # Business column lowering: only for numeric-pattern rule_ids
            _set_original_confidence(finding)
            old = finding.confidence
            finding.confidence = round(old * config.csv_lowering_factor, 4)
            finding.metadata["file_type_adjustment"] = True
            finding.metadata["file_type"] = "csv"
            finding.metadata["file_type_context"] = f"column={col_name}"
            finding.metadata["confidence_lowered"] = True
            finding.metadata["lowering_reason"] = (
                f"numeric pattern in business column '{col_name}'"
            )
            logger.info(
                "  \u2193 %s %s:%s confidence %.0f%% \u2192 %.0f%% (CSV column '%s')",
                finding.rule_id,
                finding.file_path,
                finding.line_number,
                old * 100,
                finding.confidence * 100,
                col_name,
            )


def _handle_json_yaml_file(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
    root: Path,
    file_path: str,
    file_type: str,
) -> None:
    """Boost findings in JSON/YAML files based on line-level key names."""
    lines = _read_file_lines(root / file_path)
    if lines is None:
        return

    is_yaml = file_type == "yaml"

    for finding in findings:
        if finding.line_number is None:
            continue

        # Skip findings whose source plugin already applied the context
        # keyword as primary evidence — boosting on the same key is
        # double-counting. The ``co_occurrence_applied`` flag is set by:
        #   - ``structured_pii`` when the key name itself classified the value
        #     (see structured_pii.py ~line 745), and
        #   - ``presidio_pii`` when a PERSON match was promoted to Tier 1 via
        #     an on-line context keyword (e.g. a YAML ``name:`` key).
        # In both cases the plugin has already rewarded the keyword internally;
        # applying the file-type key-name boost here would double-count.
        if finding.metadata.get("co_occurrence_applied"):
            continue

        line_idx = finding.line_number - 1
        if line_idx < 0 or line_idx >= len(lines):
            continue

        line_text = lines[line_idx]
        key_categories = extract_line_key_categories(line_text, is_yaml=is_yaml)
        if not key_categories:
            continue

        # Check if the finding's category matches any key category
        if finding.category not in key_categories:
            continue

        if finding.category == Category.SECRET:
            boost = config.json_yaml_boost_secret
        else:
            boost = config.json_yaml_boost_other

        # Extract key name for metadata context
        key_name = _printable_name(_extract_json_yaml_key(line_text, is_yaml=is_yaml))

        _apply_boost(
            finding,
            boost,
            config.boost_cap,
            file_type=file_type,
            context=f"key={key_name}" if key_name else "key_match",
        )


def _extract_json_yaml_key(line: str, *, is_yaml: bool = False) -> str | None:
    """Extract the key name from a JSON or YAML line for metadata."""
    try:
        if is_yaml:
            m = re.match(
                r'^\s*-?\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z_][A-Za-z0-9_]*))\s*:',
                line,
            )
            if m:
                return m.group(1) or m.group(2) or m.group(3)
        else:
            m = re.match(r'^\s*"([^"]+)"\s*:', line)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


def _apply_boost(
    finding: Finding,
    boost: float,
    cap: float,
    *,
    file_type: str,
    context: str,
) -> None:
    """Apply a confidence boost to a finding with file-type metadata.

    Records original confidence (once), applies the boost capped at the
    configured maximum, and sets file-type metadata on the finding.
    """
    _set_original_confidence(finding)
    old = finding.confidence
    finding.confidence = _boosted(old, boost, cap)
    finding.metadata["file_type_adjustment"] = True
    finding.metadata["file_type"] = file_type
    finding.metadata["file_type_context"] = context
    logger.info(
        "  \u2191 %s %s:%s confidence %.0f%% \u2192 %.0f%% (%s: %s)",
        finding.rule_id,
        finding.file_path,
        finding.line_number,
        old * 100,
        finding.confidence * 100,
        file_type,
        context,
    )


# ---- Pass 2: Co-occurrence boosting ----


def _apply_cooccurrence_boosting(
    findings: list[Finding],
    config: ContextAdjustmentConfig,
) -> None:
    """Boost confidence for findings that co-occur with different detectors nearby.

    Non-recursive: indexes all findings by (file, line) once, computes all
    boosts once. Each unique (category, rule_id) neighbor contributes at most
    one boost at its closest distance tier.
    """
    # Index findings by (file_path, commit, line_number): line numbers of
    # different commits, or of a commit and the working tree, are unrelated.
    line_index: dict[tuple[str, str | None, int], list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.line_number is not None:
            line_index[(finding.file_path, finding.commit, finding.line_number)].append(finding)

    if not line_index:
        return

    # Distance tiers: (offset_range, boost_amount)
    tiers: list[tuple[list[int], float]] = [
        ([0], config.boost_same_line),  # same line
        ([-1, 1], config.boost_adjacent),  # adjacent
        ([-2, 2], config.boost_nearby),  # nearby
    ]

    for finding in findings:
        if finding.line_number is None:
            continue

        # Findings whose source plugin already factored the on-line context
        # keyword in as primary evidence skip their own co-occurrence boost
        # to avoid double-counting. The ``co_occurrence_applied`` flag is set
        # by:
        #   - ``structured_pii`` on findings derived from JSON/YAML sibling
        #     keys (the key name is already the primary signal), and
        #   - ``presidio_pii`` when a PERSON match reached Tier 1 via an
        #     on-line context keyword.
        # These findings do NOT receive their own boost, but they DO still
        # act as neighbours and contribute boosts to OTHER findings nearby —
        # we only suppress self-boosting of a signal the plugin already
        # counted.
        if finding.metadata.get("co_occurrence_applied"):
            logger.info(
                "  ~ %s %s:%s skipping co-occurrence boost (already applied by plugin)",
                finding.rule_id,
                finding.file_path,
                finding.line_number,
            )
            continue

        own_key = (finding.category, finding.rule_id)
        boost = 0.0
        seen: set[tuple[Category, str]] = set()

        for offsets, amount in tiers:
            for offset in offsets:
                line = finding.line_number + offset
                neighbors = line_index.get((finding.file_path, finding.commit, line), [])
                for neighbor in neighbors:
                    if neighbor is finding:
                        continue
                    neighbor_key = (neighbor.category, neighbor.rule_id)
                    if neighbor_key != own_key and neighbor_key not in seen:
                        boost += amount
                        seen.add(neighbor_key)

        if boost > 0:
            _set_original_confidence(finding)
            old = finding.confidence
            finding.confidence = _boosted(old, boost, config.boost_cap)
            finding.metadata["confidence_boost"] = round(boost, 2)
            finding.metadata["boost_reason"] = "co-occurring findings within 2 lines"
            logger.info(
                "  \u2191 %s %s:%s confidence %.0f%% \u2192 %.0f%% (co-occurring findings)",
                finding.rule_id,
                finding.file_path,
                finding.line_number,
                old * 100,
                finding.confidence * 100,
            )


# ---- Pass 3: Test context flagging ----


def _flag_test_context(findings: list[Finding]) -> None:
    """Set test_context=True in metadata for findings in test files."""
    for finding in findings:
        if _is_test_path(finding.file_path):
            finding.metadata["test_context"] = True


def _is_test_path(file_path: str) -> bool:
    """Check whether a file path indicates test context.

    Matches directory patterns as path segment prefixes and file patterns
    against the filename. Uses forward-slash-normalized paths.
    """
    normalized = file_path.replace("\\", "/")

    # Check directory patterns: any segment prefix match
    for pattern in _TEST_DIR_PATTERNS:
        # Match "test/" as a path segment anywhere: "test/foo.py", "src/test/bar.py"
        if normalized.startswith(pattern) or f"/{pattern}" in f"/{normalized}":
            return True

    # Check file-level patterns against the filename
    filename = normalized.rsplit("/", 1)[-1] if "/" in normalized else normalized
    return any(fnmatch(filename, pattern) for pattern in _TEST_FILE_PATTERNS)


# ---- Helpers ----


def _boosted(old: float, boost: float, cap: float) -> float:
    """*old* raised by *boost*, at most to *cap*, rounded to 4 decimals.

    A boost never lowers a confidence: one already at or above the cap is
    kept. Before, the cap lowered it, so a cap below the trust thresholds
    could suppress findings and turn a RED repository GREEN. A kept value is
    only stripped of float noise (0.9500000000000001 becomes 0.95), which no
    threshold can tell apart.
    """
    raised = min(round(old + boost, 4), cap)
    if raised > old:
        return raised
    tidy = round(old, 4)
    return tidy if abs(tidy - old) < 1e-9 else old


def _set_original_confidence(finding: Finding) -> None:
    """Record the plugin-assigned confidence, but only once per finding."""
    if finding.original_confidence is None:
        finding.original_confidence = finding.confidence
