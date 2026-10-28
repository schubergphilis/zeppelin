"""File-type-aware parsers for structured file formats.

Provides parsing functions for .env, CSV, JSON/YAML, INI/properties,
and credential files.  Used by context_adjustment.py (Pass 1.5) to
extract structural metadata (key names, column headers) and map them
to finding categories.

Keyword data (secret, infrastructure, PII, and business keywords) comes
from the shared registry in ``keywords.py``. This module handles only
parsing and structural extraction; classification logic is delegated to
``REGISTRY.segment_match()`` and ``REGISTRY.exact_match()``.

Every parser is maximally defensive -- parsing errors fall back silently,
never crash. A failed parse simply means no file-type adjustment is applied.
"""

import csv
import io
import logging
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from zeppelin.keywords import REGISTRY, normalize_header
from zeppelin.models import Category

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# .env parsing
# ---------------------------------------------------------------------------

# Matches KEY=value lines, with optional `export` prefix.
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def parse_env_keys(lines: list[str]) -> dict[int, set[Category]]:
    """Parse .env file lines, return {line_number: set of matching categories}.

    Line numbers are 1-based (matching finding.line_number).
    Skips comments, blank lines, and lines that don't match KEY=value format.
    """
    result: dict[int, set[Category]] = {}

    for idx, line in enumerate(lines):
        try:
            stripped = line.strip()
            # Skip comments and blanks
            if not stripped or stripped.startswith("#"):
                continue
            m = _ENV_LINE_RE.match(line)
            if not m:
                continue
            key = m.group(1)
            categories = REGISTRY.segment_match(key)
            if categories:
                result[idx + 1] = categories  # 1-based line number
        except Exception:
            # Never crash on a single line
            continue

    return result


# ---------------------------------------------------------------------------
# Credential file detection
# ---------------------------------------------------------------------------

# Map of exact filenames to their category boosts.
_CREDENTIAL_FILES: dict[str, dict[Category, float]] = {
    "credentials": {Category.SECRET: 0.10},
    ".credentials": {Category.SECRET: 0.10},
    ".htpasswd": {Category.PII: 0.08, Category.SECRET: 0.10},
    ".netrc": {Category.SECRET: 0.10},
    "_netrc": {Category.SECRET: 0.10},
    ".pgpass": {Category.SECRET: 0.10, Category.INFRASTRUCTURE: 0.08},
}


def classify_credential_file(filename: str) -> dict[Category, float] | None:
    """Check if filename is a known credential file.

    Returns {Category: boost_amount} or None if not a credential file.
    Filename should be the basename only (no directory path).
    """
    return _CREDENTIAL_FILES.get(filename)


# ---------------------------------------------------------------------------
# CSV parsing
# ---------------------------------------------------------------------------


@dataclass
class CsvContext:
    """Parsed CSV file context for column-level adjustment."""

    headers: list[str]  # Column headers (lowercase, stripped)
    header_categories: list[str | None]  # "pii", "business", or None per column
    dialect: csv.Dialect | str  # Detected dialect


def parse_csv_context(lines: list[str]) -> CsvContext | None:
    """Parse CSV headers and classify columns.

    Returns None if: parsing fails, no headers detected (first row all numeric),
    or file is empty.
    """
    try:
        if not lines:
            return None

        # Join lines for sniffing (use up to first 8192 chars)
        sample = "\n".join(lines)[:8192]
        if not sample.strip():
            return None

        # Detect dialect
        try:
            dialect = csv.Sniffer().sniff(sample)
        except csv.Error:
            dialect = "excel"  # fall back to comma-delimited

        # Parse first row as headers
        reader = csv.reader(io.StringIO(lines[0]), dialect)
        try:
            headers_raw = next(reader)
        except StopIteration:
            return None

        if not headers_raw:
            return None

        # Check if all "headers" are numeric -- if so, no real header row
        all_numeric = all(_is_numeric(h.strip()) for h in headers_raw if h.strip())
        if all_numeric:
            return None

        headers = [normalize_header(h) for h in headers_raw]

        # Classify each column via the shared keyword registry
        header_categories: list[str | None] = []
        for h in headers:
            header_categories.append(REGISTRY.exact_match(h))

        return CsvContext(
            headers=headers,
            header_categories=header_categories,
            dialect=dialect,
        )

    except Exception:
        logger.debug("CSV parsing failed, skipping file-type adjustment")
        return None


def _is_numeric(s: str) -> bool:
    """Check if a string is purely numeric (int or float)."""
    if not s:
        return False
    try:
        float(s)
        return True
    except ValueError:
        return False


def find_csv_column_for_match(
    line_text: str,
    match: str,
    dialect: csv.Dialect | str,
) -> int | None:
    """Determine which CSV column contains the match text.

    Returns 0-based column index, or None if not found.
    If match appears in multiple columns, return the first.
    """
    try:
        reader = csv.reader(io.StringIO(line_text), dialect)
        row = next(reader)
        for col_idx, cell in enumerate(row):
            if match in cell:
                return col_idx
        return None
    except Exception:
        return None


def find_all_csv_columns_for_match(
    line_text: str,
    match: str,
    dialect: csv.Dialect | str,
) -> list[int]:
    """Find ALL CSV columns containing the match text.

    Returns list of 0-based column indices (may be empty).
    """
    try:
        reader = csv.reader(io.StringIO(line_text), dialect)
        row = next(reader)
        return [col_idx for col_idx, cell in enumerate(row) if match in cell]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# JSON/YAML line-level key extraction
# ---------------------------------------------------------------------------

# JSON key pattern: "key_name" followed by : at start of line (after optional whitespace).
# Anchored to prevent matching key-like patterns inside string values, e.g.
# "description": "Set password: abc" would NOT match "password".
_JSON_KEY_RE = re.compile(r'^\s*"([^"]+)"\s*:')

# YAML key pattern: unquoted, single-quoted, or double-quoted key followed by :
_YAML_KEY_RE = re.compile(r'^\s*-?\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z_][A-Za-z0-9_]*))\s*:')


def extract_line_key_categories(line: str, *, is_yaml: bool = False) -> set[Category]:
    """Extract key name from a JSON or YAML line, classify it.

    JSON pattern: "key_name" followed by :
    YAML pattern: key_name followed by : (at start of meaningful content)

    Uses the same segment-based keyword matching as .env classification.
    Returns empty set if no recognizable key found.
    """
    try:
        if is_yaml:
            m = _YAML_KEY_RE.match(line)
            if not m:
                return set()
            # One of the three groups will have matched
            key = m.group(1) or m.group(2) or m.group(3)
        else:
            m = _JSON_KEY_RE.match(line)
            if not m:
                return set()
            key = m.group(1)

        if not key:
            return set()

        return REGISTRY.segment_match(key)
    except Exception:
        return set()


# ---------------------------------------------------------------------------
# INI / properties / config file parsing
# ---------------------------------------------------------------------------

# Matches key=value or key: value lines in INI-style files.
# Supports dotted keys (spring.datasource.password) and bare keys (password).
# Does NOT match section headers [section], comments (# or ;), or blank lines.
_INI_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_./-]*)\s*[=:]\s*(.*?)\s*$")

# INI files by extension.
_INI_EXTENSIONS: frozenset[str] = frozenset({".ini", ".properties", ".cfg", ".conf"})

# INI files by exact filename (dot-files without a recognisable extension).
_INI_FILENAMES: frozenset[str] = frozenset({".my.cnf", ".pypirc"})


def _normalize_ini_key(key: str) -> str:
    """Normalize an INI key for segment matching.

    Replaces dots and hyphens with underscores so that dotted keys like
    ``spring.datasource.password`` and hyphenated keys like ``smtp-password``
    are matched by the keyword registry the same way as ``PASSWORD``.
    """
    return key.replace(".", "_").replace("-", "_")


def parse_ini_keys(lines: list[str]) -> dict[int, set[Category]]:
    """Parse INI/properties file lines, return {line_number: set of matching categories}.

    Line numbers are 1-based (matching finding.line_number).
    Skips comments (``#``, ``;``), section headers (``[…]``), and blank lines.
    """
    result: dict[int, set[Category]] = {}

    for idx, line in enumerate(lines):
        try:
            stripped = line.strip()
            # Skip blanks, comments, section headers
            if not stripped or stripped[0] in ("#", ";", "["):
                continue
            m = _INI_LINE_RE.match(line)
            if not m:
                continue
            key = _normalize_ini_key(m.group(1))
            categories = REGISTRY.segment_match(key)
            if categories:
                result[idx + 1] = categories  # 1-based
        except Exception:
            continue

    return result


# ---------------------------------------------------------------------------
# File type detection
# ---------------------------------------------------------------------------


def detect_file_type(file_path: str) -> str | None:
    """Determine the file type for context adjustment.

    Returns "env", "credential", "csv", "json", "yaml", "ini", or None.
    Uses the file path (basename and extension) to determine type.
    """
    # Use PurePosixPath to handle forward-slash paths consistently
    p = PurePosixPath(file_path.replace("\\", "/"))
    filename = p.name
    suffix = p.suffix.lower()

    # .env files: exactly ".env" or ".env.*" (e.g., .env.local, .env.production)
    if filename == ".env" or filename.startswith(".env."):
        return "env"

    # Credential files: check exact filename match
    if classify_credential_file(filename) is not None:
        return "credential"

    # CSV
    if suffix == ".csv":
        return "csv"

    # JSON
    if suffix == ".json":
        return "json"

    # YAML
    if suffix in (".yaml", ".yml"):
        return "yaml"

    # INI / properties / config files
    if suffix in _INI_EXTENSIONS or filename in _INI_FILENAMES:
        return "ini"

    return None
