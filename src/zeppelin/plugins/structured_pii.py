"""Structured PII detection plugin for CSV, JSON, and YAML files.

Detects PII in structured data files by classifying keys (JSON/YAML) or
column headers (CSV) using the shared keyword registry, then generating
findings for values whose PII subtype is NOT already handled by
``regex_pii`` (i.e., names, addresses, dates of birth).

The key insight: ``regex_pii`` catches emails, phone numbers, national IDs,
and financial identifiers via pattern matching on cell values. But names
like "Jan de Vries", addresses like "Keizersgracht 42", and birthdates
like "1985-03-14" have no reliable regex. For these, the key/column header
IS the evidence -- it tells us what the data means.

**CSV** — column headers classify columns; each data row cell produces a
finding. Confidence is based on header specificity alone.

**JSON and YAML** — every mapping (dict) at any depth is examined. Keys
are classified using the same keyword registry. A sibling co-occurrence
boost is applied: the more PII keys that appear in the same mapping, the
higher the confidence that each one is real PII. This is the structural
signal that distinguishes a person record from an unrelated config block
that happens to have a key called ``name``.

Sibling co-occurrence boost formula::

    sibling_boost = min((pii_sibling_count - 1) * sibling_boost_per_key, sibling_boost_cap)
    confidence = min(base_confidence + sibling_boost, 0.95)

JSON/YAML findings use ``key-inferred-*`` rule IDs (distinct from CSV
``column-inferred-*``) and set ``metadata["co_occurrence_applied"] = True``
so that the pipeline skips line-proximity co-occurrence boosting.

Confidence model:
    - ``name`` keys (first_name, last_name, etc.) -> 0.70
      High enough to flag for review, not so high that it auto-confirms.
      Rationale: a key named "first_name" almost always contains names,
      but the value could still be a placeholder, test data, or system account.
    - ``name_ambiguous`` keys (just "name") -> 0.35
      Low: "name" could mean product name, project name, server name.
      Suppressed alone (below 0.40), but reaches LOW with just one PII
      sibling (+0.05 = 0.40) and REVIEW with five siblings (+0.25 = 0.60).
    - ``address`` keys (street, city, zip, etc.) -> 0.60
      Lower than names because address fragments (city alone, zip alone)
      are less identifying. But when siblings like street+city+zip appear
      together, the sibling boost pushes confidence up.
    - ``address_ambiguous`` keys (just "address") -> 0.20
      Very low: "address" could be a MAC address, IP address, memory
      address, etc.
    - ``dob`` keys (date_of_birth, birthday, etc.) -> 0.65
      A key named "date_of_birth" is unambiguous about intent. Slightly
      lower than names because standalone dates are less identifying.

Configuration::

    [plugins.structured_pii]
    # How many PII keys/columns make a file a "PII dataset"
    pii_dataset_threshold = 3
    # Confidence overrides
    name_confidence = 0.70
    name_ambiguous_confidence = 0.35
    address_confidence = 0.60
    dob_confidence = 0.65
    # Max file size in bytes (default 16 MB)
    max_file_size = 16000000
    # Sibling co-occurrence boost (JSON/YAML only)
    sibling_boost_per_key = 0.05
    sibling_boost_cap = 0.30
    # Suppress values matching org-specific non-name terms
    false_positive_hints = ["exampleco", "treasury", "acme"]
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from zeppelin.fileutil import read_text
from zeppelin.format_parsers import CsvContext, parse_csv_context
from zeppelin.keywords import REGISTRY, normalize_header
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import ConfigOption, registry

try:
    import yaml

    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False

logger = logging.getLogger(__name__)

# Default max file size: 16 MB.  CSV exports of PII datasets can be large;
# this is generous enough for typical exports but prevents scanning
# multi-gigabyte database dumps.
_DEFAULT_MAX_FILE_SIZE = 16_000_000

# Placeholders and non-PII values commonly found in CSV cells.
# Case-insensitive comparison -- all entries here are uppercase.
_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "N/A",
        "NA",
        "NULL",
        "UNKNOWN",
        "NONE",
        "-",
        "TEST",
        "TBD",
        "TODO",
        "PLACEHOLDER",
        "SYSTEM",
        "ADMIN",
        "DEFAULT",
        "AUTOMATED",
        "SERVICE",
        "EXAMPLE",
        "SAMPLE",
        "DEMO",
        "ANONYMOUS",
        "GUEST",
        "REDACTED",
        "DELETED",
        "#N/A",
    }
)

# PII subtypes that regex_pii already handles via pattern matching on cell
# values. We skip these to avoid duplicate findings.
_REGEX_PII_SUBTYPES: frozenset[str] = frozenset(
    {
        "email",
        "phone",
        "national_id",
        "financial",
    }
)

# PII subtypes with insufficient signal on their own. A column header like
# "national_id" or "id_number" is too vague without an actual value pattern.
_INSUFFICIENT_SIGNAL_SUBTYPES: frozenset[str] = frozenset(
    {
        "general",
    }
)

# Mapping from PII subtype to JSON/YAML rule_id (key-inferred-* prefix).
# Distinct from CSV column-inferred-* so findings can be distinguished.
_KEY_INFERRED_RULE_IDS: dict[str, str] = {
    "name": "key-inferred-name",
    "name_ambiguous": "key-inferred-name",
    "address": "key-inferred-address",
    "address_ambiguous": "key-inferred-address",
    "address_postal": "key-inferred-address",
    "dob": "key-inferred-dob",
}


def _normalise_hint_entries(raw: list[str]) -> set[tuple[str, ...]]:
    result: set[tuple[str, ...]] = set()
    for entry in raw:
        if not isinstance(entry, str):
            continue
        words = tuple(entry.strip().lower().split())
        if words:
            result.add(words)
    return result


# ---------------------------------------------------------------------------
# Column action descriptors
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _ColumnAction:
    """What to do with cells in a classified PII column.

    Produced during header analysis; consumed during row iteration.
    """

    col_idx: int  # 0-based column index
    header_name: str  # Original (normalized) header for messages
    subtype: str  # PII subtype from keyword registry
    rule_id: str  # Finding rule_id
    confidence: float  # Plugin-assigned confidence
    severity: Severity  # Finding severity


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------


@registry.register
class StructuredPiiPlugin:
    """Key/column-header-based PII detector for CSV, JSON, and YAML files.

    Classifies keys (JSON/YAML) or column headers (CSV) using the shared
    keyword registry, then generates findings for values whose PII subtype
    cannot be caught by regex-based scanning (names, addresses, dates of
    birth).

    For JSON/YAML, a sibling co-occurrence boost is applied: the more PII
    keys in the same mapping, the higher the confidence for each finding.

    Configuration (all optional)::

        [plugins.structured_pii]
        pii_dataset_threshold = 3
        name_confidence = 0.70
        name_ambiguous_confidence = 0.35
        address_confidence = 0.60
        dob_confidence = 0.65
        max_file_size = 16000000
        sibling_boost_per_key = 0.05
        sibling_boost_cap = 0.30
        false_positive_hints = ["acme", "treasury"]
    """

    name = "structured_pii"
    version = "0.2.1"
    categories: ClassVar[list[Category]] = [Category.PII]
    # Values printed in reports (see zeppelin.redaction): boolean flags only.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {"co_occurrence_applied", "pii_dataset"}
    )

    def __init__(self) -> None:
        self._pii_dataset_threshold = 3
        self._name_confidence = 0.70
        self._name_ambiguous_confidence = 0.35
        self._address_confidence = 0.60
        self._address_ambiguous_confidence = 0.20
        self._dob_confidence = 0.65
        self._max_file_size = _DEFAULT_MAX_FILE_SIZE
        self._sibling_boost_per_key = 0.05
        self._sibling_boost_cap = 0.30
        self._false_positive_hints: set[tuple[str, ...]] = set()

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="pii_dataset_threshold",
                type="int",
                default=3,
                description="Minimum PII columns to flag a file as a PII dataset",
                min=1,
            ),
            ConfigOption(
                key="name_confidence",
                type="float",
                default=0.70,
                description="Confidence for name columns (first_name, last_name, etc.)",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="name_ambiguous_confidence",
                type="float",
                default=0.35,
                description="Confidence for ambiguous name columns (name, author, etc.)",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="address_confidence",
                type="float",
                default=0.60,
                description="Confidence for address columns (street, zip_code, etc.)",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="address_ambiguous_confidence",
                type="float",
                default=0.20,
                description="Confidence for ambiguous address columns (city, country, etc.)",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="dob_confidence",
                type="float",
                default=0.65,
                description="Confidence for date-of-birth columns",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="max_file_size",
                type="int",
                default=16_000_000,
                description="Skip files larger than this (bytes)",
                min=0,
            ),
            ConfigOption(
                key="sibling_boost_per_key",
                type="float",
                default=0.05,
                description="Confidence boost per co-occurring PII column in same file",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="sibling_boost_cap",
                type="float",
                default=0.30,
                description="Maximum total sibling boost",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="false_positive_hints",
                type="list[str]",
                default=[],
                description=(
                    "Words or phrases that indicate a value is not a person name. "
                    "When any entry's words all appear in the value, the finding is suppressed. "
                    "Use for org-specific terms: company names, project codenames, "
                    "system account names."
                ),
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        """Apply plugin-specific configuration from ``.zeppelin.toml``."""
        self._pii_dataset_threshold = config.get("pii_dataset_threshold", 3)
        self._name_confidence = config.get("name_confidence", 0.70)
        self._name_ambiguous_confidence = config.get("name_ambiguous_confidence", 0.35)
        self._address_confidence = config.get("address_confidence", 0.60)
        self._address_ambiguous_confidence = config.get("address_ambiguous_confidence", 0.20)
        self._dob_confidence = config.get("dob_confidence", 0.65)
        self._max_file_size = config.get("max_file_size", _DEFAULT_MAX_FILE_SIZE)
        self._sibling_boost_per_key = config.get("sibling_boost_per_key", 0.05)
        self._sibling_boost_cap = config.get("sibling_boost_cap", 0.30)
        fph_raw = config.get("false_positive_hints", [])
        self._false_positive_hints = _normalise_hint_entries(list(fph_raw))

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan CSV, JSON, and YAML files for key/header-inferred PII."""
        findings: list[Finding] = []
        for file_path in context.files:
            suffix = str(file_path).rsplit(".", 1)[-1].lower() if "." in str(file_path) else ""
            if suffix == "csv":
                findings.extend(self._scan_csv(context.root, file_path))
            elif suffix == "json":
                findings.extend(self._scan_json(context.root, file_path))
            elif suffix in ("yaml", "yml"):
                findings.extend(self._scan_yaml(context.root, file_path))
        return findings

    # ------------------------------------------------------------------
    # CSV scanning
    # ------------------------------------------------------------------

    def _scan_csv(self, root: Path, rel_path: Path) -> list[Finding]:
        """Scan a single CSV file for header-inferred PII."""
        abs_path = root / rel_path

        # Read file with size and binary checks
        text = read_text(abs_path, max_size=self._max_file_size)
        if text is None:
            return []

        # Additional binary check: null bytes in first 8192 bytes.
        # read_text checks 512 bytes; be more thorough for CSV files
        # that might have binary preambles.
        if "\x00" in text[:8192]:
            return []

        lines = text.splitlines()
        if not lines:
            return []

        # Parse CSV context to get headers and dialect
        csv_ctx = parse_csv_context(lines)
        if csv_ctx is None:
            return []

        # Classify headers using the keyword registry
        actions, pii_col_count = self._classify_headers(csv_ctx)
        if not any(a is not None for a in actions):
            return []

        pii_dataset = pii_col_count >= self._pii_dataset_threshold

        # Parse data rows and generate findings
        return self._scan_rows(
            lines=lines,
            dialect=csv_ctx.dialect,
            actions=actions,
            pii_dataset=pii_dataset,
            rel_path=rel_path,
        )

    def _classify_headers(
        self,
        csv_ctx: CsvContext,
    ) -> tuple[list[_ColumnAction | None], int]:
        """Classify each CSV column header and build action descriptors.

        Returns:
            A tuple of (actions, pii_col_count) where actions is a list
            parallel to the column headers (None for columns we skip), and
            pii_col_count is the total number of PII columns (including
            subtypes handled by regex_pii -- used for pii_dataset threshold).
        """
        actions: list[_ColumnAction | None] = []
        pii_col_count = 0

        for col_idx, raw_header in enumerate(csv_ctx.headers):
            # Normalize using the same logic the keyword registry expects
            normalized = normalize_header(raw_header)
            kw = REGISTRY.exact_match_detail(normalized)

            if kw is None or kw.category != Category.PII:
                actions.append(None)
                continue

            # This column IS a PII header -- count it regardless of subtype
            pii_col_count += 1

            # Skip subtypes handled by regex_pii or with insufficient signal
            if (
                kw.pii_subtype in _REGEX_PII_SUBTYPES
                or kw.pii_subtype in _INSUFFICIENT_SIGNAL_SUBTYPES
            ):
                actions.append(None)
                continue

            # Build action for actionable subtypes
            action = self._build_action(col_idx, raw_header, kw.pii_subtype)
            actions.append(action)

        return actions, pii_col_count

    def _build_action(
        self,
        col_idx: int,
        header_name: str,
        subtype: str,
    ) -> _ColumnAction | None:
        """Build a column action descriptor for an actionable PII subtype.

        Returns None if the subtype is not actionable (should not happen if
        caller filters correctly, but defensive).
        """
        if subtype == "name":
            return _ColumnAction(
                col_idx=col_idx,
                header_name=header_name,
                subtype=subtype,
                rule_id="column-inferred-name",
                confidence=self._name_confidence,
                severity=Severity.HIGH,
            )
        if subtype == "name_ambiguous":
            return _ColumnAction(
                col_idx=col_idx,
                header_name=header_name,
                subtype=subtype,
                rule_id="column-inferred-name",
                confidence=self._name_ambiguous_confidence,
                severity=Severity.HIGH,
            )
        if subtype in ("address", "address_postal"):
            return _ColumnAction(
                col_idx=col_idx,
                header_name=header_name,
                subtype=subtype,
                rule_id="column-inferred-address",
                confidence=self._address_confidence,
                severity=Severity.MEDIUM,
            )
        if subtype == "address_ambiguous":
            return _ColumnAction(
                col_idx=col_idx,
                header_name=header_name,
                subtype=subtype,
                rule_id="column-inferred-address",
                confidence=self._address_ambiguous_confidence,
                severity=Severity.MEDIUM,
            )
        if subtype == "dob":
            return _ColumnAction(
                col_idx=col_idx,
                header_name=header_name,
                subtype=subtype,
                rule_id="column-inferred-dob",
                confidence=self._dob_confidence,
                severity=Severity.MEDIUM,
            )
        # Unknown actionable subtype -- log and skip
        logger.warning("Unhandled PII subtype %r for column %r", subtype, header_name)
        return None

    def _scan_rows(
        self,
        *,
        lines: list[str],
        dialect: csv.Dialect | str,
        actions: list[_ColumnAction | None],
        pii_dataset: bool,
        rel_path: Path,
    ) -> list[Finding]:
        """Iterate data rows and generate findings for actionable columns."""
        findings: list[Finding] = []
        file_str = str(rel_path)

        # Build the full CSV text excluding the header for row parsing.
        # We re-join all lines and use csv.reader so that multiline quoted
        # fields are handled correctly.
        full_text = "\n".join(lines)
        reader = csv.reader(io.StringIO(full_text), dialect)

        try:
            next(reader)  # skip header row
        except StopIteration:
            return []

        # Data rows start at line 2 (header is line 1)
        for line_number, row in enumerate(reader, start=2):
            for action in actions:
                if action is None:
                    continue
                if action.col_idx >= len(row):
                    continue

                cell = row[action.col_idx]
                if not self._passes_heuristic(cell, action.subtype):
                    continue
                if self._false_positive_hints:
                    value_words = {w.lower() for w in cell.split()}
                    if any(
                        all(w in value_words for w in entry)
                        for entry in self._false_positive_hints
                    ):
                        continue

                metadata: dict[str, Any] = {}
                if pii_dataset:
                    metadata["pii_dataset"] = True

                findings.append(
                    Finding(
                        rule_id=action.rule_id,
                        category=Category.PII,
                        severity=action.severity,
                        confidence=action.confidence,
                        file_path=file_str,
                        line_number=line_number,
                        csv_column_index=action.col_idx,
                        match=cell,
                        context=(
                            f"CSV column '{action.header_name}' classified as {action.subtype}"
                        ),
                        description=(
                            f"Value in {action.subtype} column"
                            f" '{action.header_name}' likely contains PII"
                        ),
                        plugin=self.name,
                        metadata=metadata,
                    ),
                )

        return findings

    # ------------------------------------------------------------------
    # JSON scanning
    # ------------------------------------------------------------------

    def _scan_json(self, root: Path, rel_path: Path) -> list[Finding]:
        """Scan a single JSON file for key-inferred PII."""
        abs_path = root / rel_path

        text = read_text(abs_path, max_size=self._max_file_size)
        if text is None:
            return []

        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return []

        lines = text.splitlines()
        mappings = self._walk_mappings(data)
        return self._scan_mappings(mappings, lines, rel_path, file_format="json")

    # ------------------------------------------------------------------
    # YAML scanning
    # ------------------------------------------------------------------

    def _scan_yaml(self, root: Path, rel_path: Path) -> list[Finding]:
        """Scan a single YAML file for key-inferred PII.

        Skips gracefully if ``pyyaml`` is not installed.
        """
        if not _YAML_AVAILABLE:
            logger.debug("pyyaml not installed; skipping YAML file: %s", rel_path)
            return []

        abs_path = root / rel_path

        text = read_text(abs_path, max_size=self._max_file_size)
        if text is None:
            return []

        # Use safe_load_all to handle multi-document YAML (--- separators).
        # Kubernetes manifests commonly use this format.
        try:
            documents = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            return []

        lines = text.splitlines()
        mappings: list[dict] = []
        for doc in documents:
            if doc is not None:
                mappings.extend(self._walk_mappings(doc))
        return self._scan_mappings(mappings, lines, rel_path, file_format="yaml")

    # ------------------------------------------------------------------
    # Shared JSON/YAML mapping analysis
    # ------------------------------------------------------------------

    @staticmethod
    def _walk_mappings(data: Any) -> list[dict]:
        """Recursively find all mappings (dicts) in a parsed JSON/YAML structure.

        Returns a list of dicts. Each dict is a mapping whose keys should be
        classified and whose values should be checked for PII.
        """
        result: list[dict] = []
        if isinstance(data, dict):
            result.append(data)
            for value in data.values():
                result.extend(StructuredPiiPlugin._walk_mappings(value))
        elif isinstance(data, list):
            for item in data:
                result.extend(StructuredPiiPlugin._walk_mappings(item))
        return result

    def _classify_key(self, key_name: str) -> tuple[str | None, str | None, bool]:
        """Classify a single key from a JSON/YAML mapping.

        Returns:
            (pii_subtype, rule_id, is_pii_key) where:
            - pii_subtype and rule_id are set for actionable subtypes (name,
              address, dob) that this plugin generates findings for.
            - is_pii_key is True for ANY PII key (including email, phone, etc.)
              so the caller can count PII siblings for the co-occurrence boost.
        """
        normalized = normalize_header(key_name)
        kw = REGISTRY.exact_match_detail(normalized)

        if kw is None or kw.category != Category.PII:
            # Fallback: try segment matching for compound keys like
            # Emailadres_werk, Telefoonnummer_prive. If any PII segment
            # matches, the key counts as a PII sibling (for co-occurrence
            # boosting) even if we don't generate a finding for it.
            categories = REGISTRY.segment_match(normalized)
            if Category.PII in categories:
                return None, None, True  # PII sibling, but no actionable finding
            return None, None, False

        # It IS a PII key -- counts toward sibling count regardless
        is_pii_key = True

        # Skip subtypes handled by regex_pii or with insufficient signal
        if (
            kw.pii_subtype in _REGEX_PII_SUBTYPES
            or kw.pii_subtype in _INSUFFICIENT_SIGNAL_SUBTYPES
        ):
            return None, None, is_pii_key

        # Build rule_id for actionable subtypes
        rule_id = _KEY_INFERRED_RULE_IDS.get(kw.pii_subtype)
        if rule_id is None:
            logger.warning("Unhandled PII subtype %r for key %r", kw.pii_subtype, key_name)
            return None, None, is_pii_key

        return kw.pii_subtype, rule_id, is_pii_key

    def _base_confidence_for_subtype(self, subtype: str) -> float | None:
        """Return the base confidence for an actionable PII subtype."""
        if subtype == "name":
            return self._name_confidence
        if subtype == "name_ambiguous":
            return self._name_ambiguous_confidence
        if subtype in ("address", "address_postal"):
            return self._address_confidence
        if subtype == "address_ambiguous":
            return self._address_ambiguous_confidence
        if subtype == "dob":
            return self._dob_confidence
        return None

    def _severity_for_subtype(self, subtype: str) -> Severity:
        """Return the severity for an actionable PII subtype."""
        if subtype in ("name", "name_ambiguous"):
            return Severity.HIGH
        return Severity.MEDIUM

    def _scan_mappings(
        self,
        mappings: list[dict],
        lines: list[str],
        rel_path: Path,
        *,
        file_format: str,
    ) -> list[Finding]:
        """Process all mappings from a parsed JSON/YAML structure.

        For each mapping:
        1. Classify all keys
        2. Count PII siblings
        3. Generate findings for actionable subtypes with sibling-boosted confidence
        4. Recover line numbers from raw text
        """
        findings: list[Finding] = []
        file_str = str(rel_path)
        # Track line search position across mappings so repeated keys in
        # successive records (e.g., "Voornaam" in every AFAS employee)
        # get distinct line numbers.
        search_offset = 0

        for mapping in mappings:
            # Phase 1: classify all keys and count PII siblings
            actionable_keys: list[tuple[str, str, str, Any]] = []  # (key, subtype, rule_id, value)
            pii_sibling_count = 0

            for key, value in mapping.items():
                if not isinstance(key, str):
                    continue

                subtype, rule_id, is_pii = self._classify_key(key)
                if is_pii:
                    pii_sibling_count += 1
                if subtype is not None and rule_id is not None:
                    actionable_keys.append((key, subtype, rule_id, value))

            if not actionable_keys:
                continue

            pii_dataset = pii_sibling_count >= self._pii_dataset_threshold

            # Phase 2: generate findings with sibling boost.
            # Use mapping_offset for all keys in this mapping (they may
            # share a line in minified JSON). After the mapping, advance
            # search_offset past the furthest line found.
            mapping_offset = search_offset
            max_line_in_mapping = search_offset
            for key, subtype, rule_id, value in actionable_keys:
                # Convert value to string for heuristic check
                value_str = str(value) if value is not None else ""
                if not self._passes_heuristic(value_str, subtype):
                    continue
                if self._false_positive_hints:
                    value_words = {w.lower() for w in value_str.split()}
                    if any(
                        all(w in value_words for w in entry)
                        for entry in self._false_positive_hints
                    ):
                        continue

                base_confidence = self._base_confidence_for_subtype(subtype)
                if base_confidence is None:
                    continue

                # Apply sibling co-occurrence boost
                sibling_boost = min(
                    max(pii_sibling_count - 1, 0) * self._sibling_boost_per_key,
                    self._sibling_boost_cap,
                )
                confidence = min(base_confidence + sibling_boost, 0.95)

                # Recover line number from raw text. All keys in the same
                # mapping share the same start offset so they can find keys
                # on the same line (minified JSON).
                line_number = _find_key_line(lines, key, file_format, mapping_offset)
                if line_number is not None and line_number > max_line_in_mapping:
                    max_line_in_mapping = line_number

                # ``co_occurrence_applied`` signals to ``context_adjustment``
                # that this finding's source plugin has already counted the
                # on-line context keyword as primary evidence. Downstream
                # boosts (file-type key-name boost, co-occurrence self-boost)
                # will be skipped to avoid double-counting.
                #
                # This flag is also set by ``presidio_pii`` when it promotes
                # a PERSON match to Tier 1 via an on-line context keyword
                # (e.g. a YAML ``name:`` key on the same line). The two
                # setters share the flag because they express the same
                # invariant: "the keyword on this line has already been
                # rewarded internally; don't reward it again externally".
                metadata: dict[str, Any] = {"co_occurrence_applied": True}
                if pii_dataset:
                    metadata["pii_dataset"] = True

                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category=Category.PII,
                        severity=self._severity_for_subtype(subtype),
                        confidence=confidence,
                        file_path=file_str,
                        line_number=line_number,
                        match=value_str,
                        context=(f"{file_format.upper()} key '{key}' classified as {subtype}"),
                        description=(f"Value in {subtype} key '{key}' likely contains PII"),
                        plugin=self.name,
                        metadata=metadata,
                    ),
                )

            # Advance past this mapping's lines for the next mapping
            search_offset = max_line_in_mapping

        return findings

    # ------------------------------------------------------------------
    # Value heuristics
    # ------------------------------------------------------------------

    @staticmethod
    def _passes_heuristic(cell: str, subtype: str) -> bool:
        """Check if a cell value passes the heuristic for its subtype.

        Each subtype has a simple heuristic to skip empty cells, common
        placeholders, and clearly non-PII values. The goal is to reduce
        noise without suppressing real findings.
        """
        if subtype in ("name", "name_ambiguous"):
            return _is_plausible_name(cell)
        if subtype in ("address", "address_ambiguous"):
            return _is_plausible_address(cell)
        if subtype == "address_postal":
            return _is_plausible_postal_code(cell)
        if subtype == "dob":
            return _is_plausible_dob(cell)
        return False


# ---------------------------------------------------------------------------
# Heuristic functions
# ---------------------------------------------------------------------------


def _is_plausible_name(cell: str) -> bool:
    """Check if a cell value could plausibly be a person's name.

    Rejects empty/whitespace, common placeholders, and purely numeric values.
    Accepts anything with at least one Unicode letter character.
    """
    stripped = cell.strip()
    if not stripped:
        return False
    if stripped.upper() in _PLACEHOLDER_VALUES:
        return False
    if stripped.isdigit():
        return False
    # Must contain at least one alphabetic character
    return any(c.isalpha() for c in stripped)


def _is_plausible_address(cell: str) -> bool:
    """Check if a cell value could plausibly be an address component.

    Same rules as names: skip empty, placeholders, purely numeric.
    Accept if contains at least one letter (addresses mix letters and digits).
    """
    stripped = cell.strip()
    if not stripped:
        return False
    if stripped.upper() in _PLACEHOLDER_VALUES:
        return False
    if stripped.isdigit():
        return False
    return any(c.isalpha() for c in stripped)


def _is_plausible_postal_code(cell: str) -> bool:
    """Check if a cell value could plausibly be a postal/zip code.

    Unlike general address values, postal codes are often purely numeric
    (US ZIP "10001", German PLZ "10117") or alphanumeric (Dutch "1017 AB",
    UK "SW1A 1AA"). Accept any non-empty, non-placeholder value that
    contains at least one digit or letter.
    """
    stripped = cell.strip()
    if not stripped:
        return False
    if stripped.upper() in _PLACEHOLDER_VALUES:
        return False
    # Postal codes always contain at least one digit or letter
    return any(c.isalnum() for c in stripped)


def _is_plausible_dob(cell: str) -> bool:
    """Check if a cell value could plausibly be a date of birth.

    Skip empty cells. Accept if the cell contains at least one digit
    (dates in any format -- ISO, European, US -- always contain digits).
    """
    stripped = cell.strip()
    if not stripped:
        return False
    return any(c.isdigit() for c in stripped)


# ---------------------------------------------------------------------------
# Line number recovery for JSON/YAML
# ---------------------------------------------------------------------------

# Precompiled patterns for key lookup in raw text.
# JSON: look for "key_name" followed (possibly with whitespace) by a colon.
# YAML: look for key_name (optionally quoted) followed by a colon.
_JSON_KEY_RE_CACHE: dict[str, re.Pattern[str]] = {}
_YAML_KEY_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _find_key_line(
    lines: list[str],
    key: str,
    file_format: str,
    start_line: int = 0,
) -> int | None:
    """Find the line number (1-based) where a key appears in raw text.

    Does a forward scan through lines starting at *start_line* (0-based
    index). For JSON, looks for ``"key_name"\\s*:``. For YAML, looks for
    ``key_name\\s*:`` (with optional quoting).

    The *start_line* parameter allows callers to resume searching after a
    previous match, so repeated keys (e.g., ``"Voornaam"`` in every
    record of a JSON array) get distinct line numbers.

    Returns None if the key is not found from *start_line* onward.
    """
    escaped = re.escape(key)

    if file_format == "json":
        if key not in _JSON_KEY_RE_CACHE:
            _JSON_KEY_RE_CACHE[key] = re.compile(rf'"{escaped}"\s*:')
        pattern = _JSON_KEY_RE_CACHE[key]
    else:
        # YAML keys can be unquoted, single-quoted, or double-quoted
        if key not in _YAML_KEY_RE_CACHE:
            _YAML_KEY_RE_CACHE[key] = re.compile(
                rf"""(?:^|\s)(?:"{escaped}"|'{escaped}'|{escaped})\s*:""",
            )
        pattern = _YAML_KEY_RE_CACHE[key]

    for line_idx in range(start_line, len(lines)):
        if pattern.search(lines[line_idx]):
            return line_idx + 1  # 1-based

    return None
