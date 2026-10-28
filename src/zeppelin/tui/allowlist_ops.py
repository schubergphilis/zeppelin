"""Collection of TUI-only allow-list views over a scan result.

Inline allow comments and org-level allow entries have no editable record
in the scanned repo — the TUI can display them but not change them. These
collectors project them out of a ``ScanResult`` for the allow-list
management screen. File-backed ``[[allow]]`` entries, which the screen can
edit, live in :mod:`zeppelin.allow_entries`.
"""

from __future__ import annotations

from dataclasses import dataclass

from zeppelin.models import Category, ScanResult

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class InlineAllowEntry:
    """A finding that was allowed via an inline source comment."""

    rule_id: str
    match: str
    reason: str
    file_path: str  # relative path to source file
    line_number: int | None
    category: Category  # for display context


@dataclass
class OrgAllowEntry:
    """A finding that was allowed by an org-level .zeppelin-allow entry.

    Org entries live outside the scanned repo and are read-only from the
    perspective of the TUI — they can be viewed but not edited here.
    """

    rule_id: str
    match: str
    reason: str
    file_path: str  # relative path of the finding inside the scanned repo
    line_number: int | None
    category: Category


# ---------------------------------------------------------------------------
# Inline collection
# ---------------------------------------------------------------------------


def collect_inline_entries(result: ScanResult) -> list[InlineAllowEntry]:
    """Collect findings that were allowed via inline comments.

    Scans both regular findings and suppressed findings for those
    with ``allow_source == AllowSource.INLINE``.
    """
    from zeppelin.models import AllowSource

    entries: list[InlineAllowEntry] = []
    for finding in list(result.findings) + list(result.suppressed):
        if finding.allow_source == AllowSource.INLINE:
            entries.append(
                InlineAllowEntry(
                    rule_id=finding.rule_id,
                    match=finding.match,
                    reason=finding.allow_reason or "",
                    file_path=finding.file_path,
                    line_number=finding.line_number,
                    category=finding.category,
                )
            )
    return entries


def collect_org_entries(result: ScanResult) -> list[OrgAllowEntry]:
    """Collect findings that were allowed by an org-level allow entry.

    Scans both regular findings and suppressed findings for those
    with ``allow_source == AllowSource.ORG_FILE``.
    """
    from zeppelin.models import AllowSource

    entries: list[OrgAllowEntry] = []
    for finding in list(result.findings) + list(result.suppressed):
        if finding.allow_source == AllowSource.ORG_FILE:
            entries.append(
                OrgAllowEntry(
                    rule_id=finding.rule_id,
                    match=finding.match,
                    reason=finding.allow_reason or "",
                    file_path=finding.file_path,
                    line_number=finding.line_number,
                    category=finding.category,
                )
            )
    return entries
