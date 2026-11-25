"""Core data models for Zeppelin.

These models define the contracts between the scanning pipeline, plugins,
and reporting. Every plugin — internal or external wrapper — produces
Finding objects in this unified format.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from typing import Any

from zeppelin.fileutil import BINARY, TOO_LARGE, UNREADABLE
from zeppelin.pathutil import escape_undecodable


class Category(StrEnum):
    """What type of sensitive data was found."""

    SECRET = "secret"
    PII = "pii"
    INFRASTRUCTURE = "infrastructure"
    CUSTOM = "custom"


class Severity(StrEnum):
    """How severe the finding is."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class TrustLevel(StrEnum):
    """How much the scanner trusts this finding based on confidence.

    Set by the scanner during classification, not by plugins.
    """

    CONFIRMED = "confirmed"  # >= high threshold — fully trusted
    REVIEW = "review"  # >= medium, < high — needs human verification
    LOW = "low"  # >= low, < medium — reported, no TLP impact
    SUPPRESSED = "suppressed"  # < low — hidden unless --show-suppressed


class TLPLevel(StrEnum):
    """Traffic Light Protocol classification for a repository.

    GREEN: No findings — safe for AI tooling with any LLM.
    AMBER: Findings present, but no secrets or payment-card data — restricted
        (e.g., EU-hosted tools only, or manual review required).
    RED: Secrets / credentials or payment & cardholder (PCI) data present —
        no AI tooling until resolved and re-scanned.
    """

    GREEN = "green"
    AMBER = "amber"
    RED = "red"


class AllowSource(StrEnum):
    """How a finding was allowed — via a .zeppelin-allow file or inline comment.

    ORG_FILE distinguishes matches from an org-level .zeppelin-allow (loaded
    from the --org-config directory) from repo-level FILE matches. When both
    an org and a repo entry match, ORG_FILE takes precedence so the org-level
    provenance is preserved.
    """

    FILE = "file"
    ORG_FILE = "org_file"
    INLINE = "inline"


@dataclass(slots=True)
class Finding:
    """A single sensitive data finding produced by a plugin.

    Plugins populate all fields except ``allowed`` and ``allow_reason``,
    which are set by the core engine during allow-list resolution.

    The ``id`` property is a stable fingerprint computed from the finding's
    identity fields — plugins never set it directly.
    """

    # Identity
    rule_id: str  # Which rule/detector triggered (e.g., "bsn", "aws-access-key")

    # Classification
    category: Category
    severity: Severity
    confidence: float  # 0.0-1.0, from the plugin

    # Location
    file_path: str  # Relative path within the repo
    line_number: int | None = None
    csv_column_index: int | None = None  # 0-based column for CSV files (pipeline-derived)
    commit: str | None = None  # Git commit SHA (history scan)

    # Content
    match: str = ""  # The matched text (redacted in reports)
    context: str = ""  # Surrounding lines for human review
    description: str = ""  # Human-readable explanation

    # Source
    plugin: str = ""  # Which plugin produced this finding

    # Plugin-specific data that doesn't belong in the core format.
    # Wrapper plugins use this to preserve source tool details, e.g.:
    #   gitleaks:  {"gitleaks_rule": "aws-access-key-id", "entropy": 4.5}
    #   presidio:  {"entity_type": "PERSON", "ner_model": "en_core_web_lg"}
    #   trufflehog: {"verified": True}
    metadata: dict[str, Any] = field(default_factory=dict)

    # Allow-list resolution (populated by core engine, not plugins)
    allowed: bool = False
    allow_reason: str | None = None
    allow_source: AllowSource | None = None

    # Trust assessment (populated by core engine, not plugins)
    trust_level: TrustLevel | None = None

    # Context adjustment (populated by core engine, not plugins).
    # Records the plugin-assigned confidence before any adjustment.
    # None when no adjustment has been applied.
    original_confidence: float | None = None

    @property
    def id(self) -> str:
        """Stable fingerprint for deduplication and allow-list tracking.

        Derived from file_path, line_number, commit, match, and rule_id so
        that the same finding produces the same ID across runs.

        ``surrogatepass`` lets a file name that is not valid UTF-8 (a ``str``
        with surrogate escapes) be hashed without raising, and keeps the hash
        lossless: such a name never collides with its printable spelling. For
        any valid string it produces exactly the bytes of a plain UTF-8
        encode, so the id of every ordinary finding is unchanged.
        """
        content = f"{self.file_path}:{self.line_number}:{self.commit}:{self.match}:{self.rule_id}"
        return sha256(content.encode("utf-8", "surrogatepass")).hexdigest()[:16]

    @property
    def display_path(self) -> str:
        """``file_path`` as every report and allow entry spells it.

        Identical to ``file_path`` unless the file name is not valid UTF-8;
        see :func:`zeppelin.pathutil.escape_undecodable`. ``file_path`` itself
        stays the operating-system name so the file can be reopened.
        """
        return escape_undecodable(self.file_path)

    def redacted_match(self, visible_chars: int = 4) -> str:
        """Return the match with most characters replaced by asterisks.

        The match is printed, so it uses the printable spelling: a plugin can
        report a file name as the match (a keystore file, for example).
        """
        match = escape_undecodable(self.match)
        if len(match) <= visible_chars:
            return "*" * len(match)
        return match[:visible_chars] + "*" * (len(match) - visible_chars)


@dataclass(frozen=True, slots=True)
class PluginSkip:
    """A plugin that was configured off or could not be resolved.

    Diagnostic only — recorded in ``ScanResult.plugins_skipped`` so every
    output surface can tell the user a detector did not run. ``reason`` is one
    of three machine-readable codes:

    - ``"cli_flag"`` — removed from the effective set via ``--disable-plugin``
    - ``"config"`` — absent from ``plugins_enabled`` in configuration
    - ``"unknown"`` — expected to register but missing from the registry:
      either a name in the enabled set with no matching plugin, or a plugin
      module that failed to import (then ``name`` is the module's filename)
    """

    name: str
    reason: str

    @property
    def reason_label(self) -> str:
        """Human-readable rendering of ``reason`` (falls back to the raw code)."""
        return _SKIP_REASON_LABELS.get(self.reason, self.reason)


@dataclass(frozen=True, slots=True)
class PluginError:
    """A plugin that raised a non-fatal exception and was skipped over.

    Diagnostic only — recorded in ``ScanResult.plugin_errors`` so callers can
    tell that a detector was invoked but did not deliver. ``message`` is the
    exception rendered as text.
    """

    name: str
    message: str


# Human-readable rendering of PluginSkip.reason codes, shared by the CLI
# stderr warning line and the TUI banner.
_SKIP_REASON_LABELS = {
    "cli_flag": "disabled by --disable-plugin",
    "config": "disabled by configuration",
    # Covers both a typo'd configured name and a module that failed to import.
    "unknown": "not found in the registry",
}


def format_skipped_plugins(skips: list[PluginSkip]) -> str:
    """Render skipped plugins as a single human-readable sentence (no prefix)."""
    n = len(skips)
    noun = "plugin" if n == 1 else "plugins"
    details = ", ".join(f"{s.name} ({s.reason_label})" for s in skips)
    return f"{n} {noun} did not run: {details}"


@dataclass(frozen=True, slots=True)
class FileNotRead:
    """A scanned file whose content at least one plugin asked for and did not get.

    Diagnostic only — recorded in ``ScanResult.files_not_read``. ``reason`` is
    one of ``NOT_READ_REASONS``; when plugins differ, the first of them in that
    order. ``plugins`` names the plugins that did not read the file.
    """

    path: str
    reason: str
    plugins: tuple[str, ...]


# Reason codes in the order every output lists them, with their wording.
_NOT_READ_LABELS = {
    BINARY: "binary",
    TOO_LARGE: "over the size limit",
    UNREADABLE: "unreadable",
}
NOT_READ_REASONS = tuple(_NOT_READ_LABELS)


def not_read_label(reason: str) -> str:
    """Human-readable rendering of a ``FileNotRead.reason`` code."""
    return _NOT_READ_LABELS.get(reason, reason)


def count_files_not_read(files: list[FileNotRead]) -> dict[str, int]:
    """Number of files per reason code, every code present."""
    counts = dict.fromkeys(NOT_READ_REASONS, 0)
    for entry in files:
        counts[entry.reason] = counts.get(entry.reason, 0) + 1
    return counts


def files_not_read_summary(files: list[FileNotRead]) -> dict:
    """The counts every machine output carries: the total and the number per reason."""
    return {"total": len(files), "by_reason": count_files_not_read(files)}


def format_files_not_read(files: list[FileNotRead]) -> str:
    """Render the files that were not read as one sentence (no prefix)."""
    n = len(files)
    noun = "file" if n == 1 else "files"
    details = ", ".join(
        f"{count} {not_read_label(reason)}"
        for reason, count in count_files_not_read(files).items()
        if count
    )
    return f"{n} {noun} not read: {details}"


def format_plugin_errors(errors: list[PluginError]) -> str:
    """Render plugin errors as a single human-readable sentence (no prefix).

    Names only: ``PluginError.message`` is free-form exception text that can
    embed file paths or config values, which must not reach an output surface.
    The full detail stays in the logged exception.
    """
    n = len(errors)
    noun = "plugin" if n == 1 else "plugins"
    details = ", ".join(e.name for e in errors)
    return f"{n} {noun} raised an error and contributed no findings: {details}"


@dataclass(slots=True)
class ScanContext:
    """What gets passed to each plugin's ``scan()`` method.

    Internal plugins iterate over ``files`` and read content themselves.
    Wrapper plugins typically invoke an external CLI against ``root``.
    """

    root: Path  # Repository root (absolute path)
    files: list[Path] = field(default_factory=list)  # Relative paths, post-exclusion filtering
    scan_history: bool = False  # Also scan git history (set by the scanner for full walks only)
    # The exclude globs behind ``files``, for paths that are not on disk (git history).
    exclude_patterns: list[str] = field(default_factory=list)
    # Git revision range the history scan covers (a diff scan's commits); None means all.
    history_range: str | None = None


@dataclass(slots=True)
class ScanResult:
    """Output of the full scanning pipeline.

    ``findings`` contains everything post-dedup, including allow-listed
    findings (check ``finding.allowed``). ``suppressed`` holds findings
    below the confidence threshold — included in reports only with
    ``--show-suppressed``.

    ``timings`` (per-plugin ``scan()`` seconds), ``phase_timings`` (per
    pipeline-phase seconds, e.g. ``discovery``, ``plugins``,
    ``deduplication``, ``confidence_adjustment``, ``allow_list``,
    ``classification``), and ``total_seconds`` (the grand-total wall clock for
    the whole scan) are diagnostic only: they carry measurement data and do
    not affect classification, the TLP level, ``active_findings``,
    ``allowed_findings``, or the process exit code. Per-plugin ``timings`` nest
    within the ``plugins`` phase; an absent phase entry (e.g. ``discovery`` in
    single-file mode) is meaningful, not zero.

    ``plugins_ran`` (names of the plugins that executed, in execution order),
    ``plugins_skipped`` (plugins configured off or unresolvable, see
    :class:`PluginSkip`) and ``plugin_errors`` (plugins that raised a non-fatal
    exception, see :class:`PluginError`) are diagnostic only, with the same
    contract as ``timings``: they MUST NOT affect the TLP level,
    ``active_findings``, ``allowed_findings``, ``counts``, or the process exit
    code.

    A plugin that raised stays in ``plugins_ran`` — it was invoked — and is
    never added to ``plugins_skipped``, which covers plugins that were never
    started. It contributes NO findings for that run: its cache hits are
    discarded along with its fresh results. ``plugins_ran`` alone therefore
    overstates what was scanned, so a consumer that needs to know whether the
    findings are complete must consult both fields.

    ``pre_dedup_findings`` holds the findings as the plugins produced them,
    before cross-plugin deduplication and confidence filtering. It is populated
    only when the caller explicitly asks for retention (``Scanner`` takes
    ``retain_pre_dedup``); every other consumer leaves it empty and carries no
    second copy of the finding set. Diagnostic only, same contract as
    ``timings``.

    ``scanned_file_count`` is the number of files actually scanned (after
    excludes and regular-file filtering). It is ``None`` for the no-plugins
    early return; otherwise it reflects the final file set. Diagnostic only —
    used by the diff-scan banner to report how many files were scanned.

    ``files_not_read`` lists, ordered by path, the scanned files that a plugin
    asked the shared reader for and did not get (see :class:`FileNotRead`).
    Diagnostic only, same contract as ``timings``.
    """

    tlp_level: TLPLevel
    findings: list[Finding] = field(default_factory=list)
    suppressed: list[Finding] = field(default_factory=list)
    allow_errors: list[tuple[Path, str]] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    phase_timings: dict[str, float] = field(default_factory=dict)
    total_seconds: float = 0.0
    plugins_ran: list[str] = field(default_factory=list)
    plugins_skipped: list[PluginSkip] = field(default_factory=list)
    plugin_errors: list[PluginError] = field(default_factory=list)
    pre_dedup_findings: list[Finding] = field(default_factory=list)
    scanned_file_count: int | None = None
    files_not_read: list[FileNotRead] = field(default_factory=list)

    @property
    def active_findings(self) -> list[Finding]:
        """Findings that are not allow-listed — these drive classification."""
        return [f for f in self.findings if not f.allowed]

    @property
    def allowed_findings(self) -> list[Finding]:
        """Findings that were allow-listed with justification."""
        return [f for f in self.findings if f.allowed]

    @property
    def counts(self) -> dict[str, int | dict[str, int]]:
        """Summary counts for reporting."""
        active = self.active_findings
        active_by_trust = {
            TrustLevel.CONFIRMED.value: 0,
            TrustLevel.REVIEW.value: 0,
            TrustLevel.LOW.value: 0,
        }
        # Precondition: active findings are always classified CONFIRMED/REVIEW/
        # LOW by _filter_by_confidence (SUPPRESSED is routed to the separate
        # suppressed list, never into findings). The guard tolerates an
        # unclassified (None) trust_level without crashing; were one to occur it
        # would be excluded here, so the active == confirmed + review + low
        # invariant holds for any properly classified result.
        for finding in active:
            if finding.trust_level in active_by_trust:
                active_by_trust[finding.trust_level] += 1
        return {
            "total": len(self.findings),
            "active": len(active),
            "active_by_trust": active_by_trust,
            "allowed": len(self.allowed_findings),
            "suppressed": len(self.suppressed),
        }
