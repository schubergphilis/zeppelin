"""Reading, staleness analysis, and editing of ``.zeppelin-allow`` entries.

Where :mod:`zeppelin.allowlist` resolves allow entries during a scan, this
module treats them as editable records: it parses each ``[[allow]]`` block
into an :class:`AllowEntry` that remembers where it came from, and rewrites
or removes those blocks in place with line-level TOML surgery so the
formatting and comments of surrounding entries survive.

Coverage — which findings an entry applies to — is not decided here. It is
delegated to :func:`zeppelin.allowlist.entry_covers`, the single authority
the scanner also uses, so an entry the scanner is applying is never reported
stale.

:func:`apply_removals` is the write path for allow-file cleanup: it verifies
each entry is still where it was classified before cutting anything, and
returns per-file outcomes so a caller can report what actually happened
rather than what it intended.
"""

from __future__ import annotations

import logging
import re
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from zeppelin.allowlist import ALLOW_NOT_AN_ARRAY, entry_covers, entry_validity_error
from zeppelin.models import Finding
from zeppelin.pathutil import excludes_whole_tree

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class AllowEntry:
    """A single parsed [[allow]] entry with its source location.

    The text fields are always strings, so an entry can be displayed and
    located whatever the file held. A field the file gave another TOML type
    is rendered as text here (see :func:`field_text`) and the entry carries
    the reason it is invalid in ``invalid``: the rendering is for display
    only and never makes the entry valid.
    """

    rule_id: str
    match: str
    reason: str
    path: str | None  # scope path, if present
    source_file: Path  # absolute path to the .zeppelin-allow file
    source_file_rel: str  # relative path for display
    index_in_file: int  # 0-based index among [[allow]] entries in this file
    is_stale: bool = False  # True when no finding matches this entry
    affected_count: int = 0  # number of findings this entry covers
    # Why the allow-list engine rejects this entry, as the object of "has ...";
    # ``None`` when the raw TOML entry passed ``entry_validity_error``.
    invalid: str | None = None


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def load_allow_entries(root: Path) -> list[AllowEntry]:
    """Find and parse all .zeppelin-allow files, returning structured entries."""
    entries, _ = load_allow_entries_with_errors(root)
    return entries


def load_allow_entries_with_errors(
    root: Path,
    *,
    exclude_patterns: Sequence[str] = (),
) -> tuple[list[AllowEntry], list[tuple[Path, str]]]:
    """Load allow entries and the parse errors of the files that were skipped.

    Returns ``(entries, errors)`` where *errors* holds ``(file, message)`` for
    every ``.zeppelin-allow`` that could not be parsed. A caller that edits
    allow files needs those files named rather than silently absent: rewriting
    a file whose contents were never read would destroy entries it never saw.

    *exclude_patterns* selects the files in scope; see :func:`iter_allow_files`.

    Entries are returned in allow-list resolution order — lexicographic allow
    file path, then array-of-tables order within the file.
    """
    entries: list[AllowEntry] = []
    errors: list[tuple[Path, str]] = []
    for allow_file in iter_allow_files(root, exclude_patterns):
        try:
            with open(allow_file, "rb") as f:
                data = tomllib.load(f)
        except Exception as exc:
            logger.warning("Failed to parse %s, skipping", allow_file)
            errors.append((allow_file, str(exc)))
            continue

        allow_list = data.get("allow", [])
        if not isinstance(allow_list, list):
            logger.warning("Skipping %s: %s", allow_file, ALLOW_NOT_AN_ARRAY)
            errors.append((allow_file, ALLOW_NOT_AN_ARRAY))
            continue

        try:
            rel = str(allow_file.relative_to(root))
        except ValueError:
            rel = str(allow_file)

        for idx, raw in enumerate(allow_list):
            if not isinstance(raw, dict):
                continue
            entries.append(
                AllowEntry(
                    rule_id=field_text(raw.get("rule_id", "")),
                    match=field_text(raw.get("match", "")),
                    reason=field_text(raw.get("reason", "")),
                    path=_path_text(raw.get("path")),
                    source_file=allow_file,
                    source_file_rel=rel,
                    index_in_file=idx,
                    invalid=entry_validity_error(raw),
                )
            )
    return entries, errors


def field_text(value: object) -> str:
    """Render a raw allow-entry field as text for display and identity.

    A string is returned unchanged. Any other TOML value — only an invalid
    entry holds one — is rendered the way it reads in the file where that is
    unambiguous (``true``, ``123``), else with ``str()``.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _path_text(value: object) -> str | None:
    """The ``path`` field as text, ``None`` when absent or empty."""
    if value is None:
        return None
    return field_text(value) or None


def iter_allow_files(root: Path, exclude_patterns: Sequence[str] = ()) -> Iterator[Path]:
    """The ``.zeppelin-allow`` files under *root* in scope, in resolution order.

    *exclude_patterns* are the scan's exclude globs (see
    ``scanner.build_exclude_patterns``). An allow file inside a tree those
    globs exclude is skipped: no scan produces a finding there, so every entry
    in it would read as stale, and a vendored tree is not ours to rewrite in
    any case.

    The allow file's directory is the unit of that test, not the file itself —
    the default excludes name ``.zeppelin-allow`` (its match values are
    sensitive), so the file's own path always matches.

    A file whose real path lies outside *root* is skipped. Writes follow a
    symlink to its target, so a link pointing out of the tree would have
    cleanup rewrite an allow file it was never asked to touch, while the report
    named only the path inside the root.
    """
    resolved_root = root.resolve()
    for allow_file in sorted(root.rglob(".zeppelin-allow")):
        relative_dir = allow_file.parent.relative_to(root).as_posix()
        if relative_dir != "." and excludes_whole_tree(relative_dir, exclude_patterns):
            continue
        if not allow_file.resolve().is_relative_to(resolved_root):
            logger.warning("Skipping %s: it resolves outside the root being cleaned", allow_file)
            continue
        yield allow_file


# ---------------------------------------------------------------------------
# Raw-entry view
# ---------------------------------------------------------------------------


def as_raw_entry(entry: AllowEntry) -> dict[str, str]:
    """Render an ``AllowEntry`` in the raw-TOML dict shape the allow-list reads.

    Lets the shared predicates in :mod:`zeppelin.allowlist` — ``entry_covers``
    and ``entry_validity_error`` — judge a parsed entry exactly as they judge
    the entry the scanner loaded. An entry that was loaded invalid stays
    invalid: read its validity from :func:`entry_problem`, not from this view,
    whose fields are already rendered as text.
    """
    return {
        "rule_id": entry.rule_id,
        "match": entry.match,
        "reason": entry.reason,
        "path": entry.path or "",
    }


def entry_problem(entry: AllowEntry) -> str | None:
    """Why the allow-list engine rejects *entry*, or ``None`` when it applies it.

    The verdict ``entry_validity_error`` gave the raw TOML entry at load time
    when there was one; otherwise (an entry built in memory) the same
    predicate applied to its raw view.
    """
    if entry.invalid is not None:
        return entry.invalid
    return entry_validity_error(as_raw_entry(entry))


# ---------------------------------------------------------------------------
# Stale detection
# ---------------------------------------------------------------------------


def mark_stale_entries(
    entries: list[AllowEntry],
    findings: list[Finding],
    suppressed: list[Finding],
    root: Path,
) -> None:
    """Set ``is_stale`` and ``affected_count`` on each entry.

    An entry is stale when it covers no finding in *findings* or
    *suppressed*. ``affected_count`` is the number of findings it covers
    across both lists. Coverage is ``allowlist.entry_covers``, so a
    wildcard entry (no ``match``) counts every finding of its rule within
    its scope rather than reading as stale.

    An invalid entry (see :func:`entry_problem`) covers nothing — the scanner
    never applies it — so it counts no finding and reads as stale.
    """
    all_findings = list(findings) + list(suppressed)

    for entry in entries:
        if entry_problem(entry) is not None:
            entry.affected_count = 0
            entry.is_stale = True
            continue
        try:
            allow_dir = entry.source_file.parent.relative_to(root)
        except ValueError:
            # An allow file outside the scan root has no scope we can evaluate.
            entry.affected_count = 0
            entry.is_stale = True
            continue

        raw = as_raw_entry(entry)
        count = sum(1 for finding in all_findings if entry_covers(raw, finding, allow_dir))
        entry.affected_count = count
        entry.is_stale = count == 0


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------


def redact_match(match: object, visible_chars: int = 4) -> str:
    """Return the match with most characters replaced by asterisks.

    Standalone version of ``Finding.redacted_match`` for use with
    ``AllowEntry`` objects that do not carry a Finding reference.

    A value that is not a string — a hand-written ``match = 123456782`` in an
    entry that failed validation — is redacted as its text rendering rather
    than raising, so one mistyped entry cannot take down a screen or report
    that lists it.
    """
    match = field_text(match)
    if len(match) <= visible_chars:
        return "*" * len(match)
    return match[:visible_chars] + "*" * (len(match) - visible_chars)


# ---------------------------------------------------------------------------
# TOML escape
# ---------------------------------------------------------------------------


def _build_toml_escapes() -> dict[int, str]:
    # TOML 1.0 basic strings: "Any Unicode character may be used except those
    # that must be escaped: quotation mark, backslash, and the control
    # characters other than tab (U+0000 to U+0008, U+000A to U+001F, U+007F)."
    # Tab is legal unescaped; it is escaped anyway so it stays visible in a
    # review diff. U+0085, U+2028 and U+2029 are legal too, but editors and
    # Python's str.splitlines() treat them as line breaks, so a raw one would
    # split an entry in two for any line-oriented tool; they are escaped.
    # Everything else (including non-BMP characters) is written as-is.
    table = {c: f"\\u{c:04X}" for c in [*range(0x20), 0x7F]}
    table |= {ord("\t"): "\\t", ord("\n"): "\\n", ord("\r"): "\\r"}
    table |= {c: f"\\u{c:04X}" for c in (0x85, 0x2028, 0x2029)}
    table |= {ord('"'): '\\"', ord("\\"): "\\\\"}
    return table


_TOML_ESCAPES = _build_toml_escapes()


def escape_toml_string(value: str) -> str:
    """Return *value* as a quoted, single-line TOML basic string.

    The result round-trips: ``tomllib.loads(f"v = {escape_toml_string(s)}")``
    yields *s* for every string *s* that is valid Unicode. This is the only
    TOML string encoder for ``.zeppelin-allow`` files — a value it cannot
    represent would make the whole file unparseable, so that no entry in it
    applies.
    """
    return '"' + value.translate(_TOML_ESCAPES) + '"'


# ---------------------------------------------------------------------------
# Appending
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NewAllowEntry:
    """An ``[[allow]]`` entry to be appended to a ``.zeppelin-allow`` file."""

    rule_id: str
    match: str
    reason: str
    path: str | None = None  # scope path; omitted from the file when empty


def _format_new_entry(entry: NewAllowEntry, newline: str) -> str:
    lines = [
        "[[allow]]",
        f"rule_id = {escape_toml_string(entry.rule_id)}",
        f"match = {escape_toml_string(entry.match)}",
        f"reason = {escape_toml_string(entry.reason)}",
    ]
    if entry.path:
        lines.append(f"path = {escape_toml_string(entry.path)}")
    return newline.join(lines) + newline


def append_allow_entries(allow_file: Path, entries: Iterable[NewAllowEntry]) -> None:
    """Append ``[[allow]]`` entries to *allow_file*, creating it if absent.

    The single writer for new allow entries, shared by ``zeppelin baseline``
    and the TUI allow-list dialog. Every field goes through
    :func:`escape_toml_string`, so any value — multi-line PEM blocks, file
    names with control characters, quotes — reads back unchanged.

    Existing content is never rewritten: entries are appended after a blank
    line, using the file's line ending (CRLF if it already uses CRLF). The
    whole addition is encoded before the file is opened, so a value that
    cannot be encoded raises without leaving a partial entry behind.
    """
    entries = list(entries)
    if not entries:
        return

    existing = allow_file.read_bytes() if allow_file.is_file() else b""
    newline = "\r\n" if b"\r\n" in existing else "\n"
    if not existing or existing.endswith((b"\n\n", b"\r\n\r\n")):
        prefix = ""
    elif existing.endswith(b"\n"):
        prefix = newline
    else:
        prefix = newline * 2

    text = prefix + newline.join(_format_new_entry(e, newline) for e in entries)
    data = text.encode("utf-8")

    allow_file.parent.mkdir(parents=True, exist_ok=True)
    with open(allow_file, "ab") as f:
        f.write(data)


def read_existing_keys(allow_file: Path) -> set[tuple[str, str]]:
    """Return the ``(rule_id, match)`` pairs already present in *allow_file*.

    Used to avoid appending an entry that is already there. Only entries the
    scanner would apply are returned (see :func:`entry_validity_error`); a
    malformed entry does not make a finding "already covered". A missing file
    yields an empty set; an unreadable or unparseable one is logged and also
    yields an empty set, so the caller appends rather than fails.
    """
    if not allow_file.is_file():
        return set()
    try:
        with open(allow_file, "rb") as f:
            data = tomllib.load(f)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError):
        logger.warning(
            "Could not parse %s — existing entries will not be de-duplicated", allow_file
        )
        return set()
    allow_list = data.get("allow", [])
    if not isinstance(allow_list, list):
        logger.warning("Skipping %s: %s", allow_file, ALLOW_NOT_AN_ARRAY)
        return set()
    keys: set[tuple[str, str]] = set()
    for e in allow_list:
        # Count only entries the scanner would honour (see
        # entry_validity_error), which also guarantees string fields. A
        # hand-written ``match = 123`` never covers a finding, so treating it
        # as covered would leave the finding unbaselined.
        if entry_validity_error(e) is not None:
            continue
        keys.add((e.get("rule_id", ""), e.get("match", "")))
    return keys


# ---------------------------------------------------------------------------
# Line-level TOML surgery helpers
# ---------------------------------------------------------------------------


_TOML_LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")


def _toml_lines(text: str, *, keepends: bool = False) -> list[str]:
    """Split *text* into lines the way TOML defines them: at LF (or CRLF) only.

    ``str.splitlines()`` also breaks at U+000B, U+000C, U+001C-U+001E, U+0085,
    U+2028 and U+2029. A value holding one of those raw would then straddle
    two "lines", shifting every block index after it, so surgery would edit
    or delete the wrong entry.
    """
    lines = _TOML_LINE.findall(text)
    if keepends:
        return lines
    return [line.removesuffix("\n").removesuffix("\r") for line in lines]


_ALLOW_HEADER = re.compile(r"^\s*\[\[allow\]\]\s*$")
_REASON_LINE = re.compile(r'^(\s*reason\s*=\s*)".*"(.*)$')
_COMMENT_LINE = re.compile(r"^\s*#")


def _is_blank(line: str) -> bool:
    """Whether the line holds nothing but whitespace."""
    return not line.strip()


def _is_comment(line: str) -> bool:
    """Whether the whole line is a TOML comment."""
    return bool(_COMMENT_LINE.match(line))


def _entry_layout(lines: list[str]) -> tuple[list[int], list[int]]:
    """Header line and end-of-own-lines of every ``[[allow]]`` block.

    An entry's own lines run from its ``[[allow]]`` header to its last key
    line. Trailing blank and comment lines are excluded: a comment run
    documents the block that follows it, so it belongs to the next entry, not
    to the one above it.
    """
    headers = [index for index, line in enumerate(lines) if _ALLOW_HEADER.match(line)]
    own_ends: list[int] = []
    for position, header in enumerate(headers):
        end = headers[position + 1] if position + 1 < len(headers) else len(lines)
        while end > header + 1 and (_is_blank(lines[end - 1]) or _is_comment(lines[end - 1])):
            end -= 1
        own_ends.append(end)
    return headers, own_ends


def _find_block_bounds(lines: list[str], target_index: int) -> tuple[int, int] | None:
    """Find the line range [start, end) of the Nth ``[[allow]]`` block.

    The range spans the entry's own header and key lines only. Returns
    ``None`` if the target index is out of range.
    """
    headers, own_ends = _entry_layout(lines)
    if not 0 <= target_index < len(headers):
        return None
    return (headers[target_index], own_ends[target_index])


def _comment_run_start(lines: list[str], header: int) -> int:
    """First line of the comment run immediately above *header*.

    A blank line between the run and the header detaches it: such a run is a
    file header that documents no entry, and is always retained.
    """
    start = header
    while start > 0 and _is_comment(lines[start - 1]):
        start -= 1
    return start


def _documented_block(
    lines: list[str],
    headers: list[int],
    own_ends: list[int],
    index: int,
) -> range:
    """Entry indices documented by the comment run above entry *index*.

    A run documents the whole block of entries that follows it, up to the next
    comment run or the end of the file — not only the first of them.
    """
    last = index
    for position in range(index + 1, len(headers)):
        gap = range(own_ends[position - 1], headers[position])
        if any(_is_comment(lines[line_index]) for line_index in gap):
            break
        last = position
    return range(index, last + 1)


def _removal_range(
    lines: list[str],
    headers: list[int],
    own_ends: list[int],
    index: int,
    removing: set[int],
) -> tuple[int, int]:
    """Line range to delete for one entry, bounded at both ends.

    Extends backwards over the comment run above the entry only when every
    entry that run documents is going too, so a note explaining a group of
    siblings survives the removal of one of them. Extends forwards over the
    blank separator that followed the entry rather than the one above it,
    which keeps a detached file-header comment from re-attaching itself to
    whatever now follows.
    """
    start = headers[index]
    end = own_ends[index]

    run_start = _comment_run_start(lines, start)
    if run_start < start and all(
        member in removing for member in _documented_block(lines, headers, own_ends, index)
    ):
        start = run_start

    if end < len(lines) and _is_blank(lines[end]):
        end += 1
    elif _takes_blank_above(lines, start):
        start -= 1
    return (start, end)


def _takes_blank_above(lines: list[str], start: int) -> bool:
    """Whether the blank line above *start* can go with the entry below it.

    Only when there is one, and taking it would not glue a detached comment
    run onto whatever ends up following it.
    """
    if start == 0 or not _is_blank(lines[start - 1]):
        return False
    return not (start > 1 and _is_comment(lines[start - 2]))


def _removal_ranges(lines: list[str], indices: Iterable[int]) -> list[tuple[int, int]]:
    """Merged line ranges to delete for the given entry indices, in order."""
    headers, own_ends = _entry_layout(lines)
    removing = {index for index in indices if 0 <= index < len(headers)}

    merged: list[tuple[int, int]] = []
    for index in sorted(removing):
        start, end = _removal_range(lines, headers, own_ends, index, removing)
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _delete_ranges(lines: list[str], ranges: list[tuple[int, int]]) -> str:
    """Return the text of *lines* with the given ranges cut out."""
    remaining = list(lines)
    for start, end in reversed(ranges):
        del remaining[start:end]

    if ranges and ranges[-1][1] == len(lines):
        # The last entry took the file's tail with it; the separator that
        # used to precede it would otherwise be left dangling at the end.
        while remaining and _is_blank(remaining[-1]):
            remaining.pop()

    return "".join(remaining)


# ---------------------------------------------------------------------------
# Editing
# ---------------------------------------------------------------------------


def _raw_entry_at(text: str, index: int) -> object:
    """The raw TOML value of the *index*-th ``allow`` entry in *text*.

    ``None`` when the text does not parse, has no allow list, or has no
    entry at that position.
    """
    try:
        raw_entries = tomllib.loads(text).get("allow", [])
    except tomllib.TOMLDecodeError:
        return None
    if not isinstance(raw_entries, list) or index >= len(raw_entries):
        return None
    return raw_entries[index]


def reason_edit_refusal(entry: AllowEntry) -> str | None:
    """Why the reason of *entry* cannot be edited in place, or ``None`` if it can.

    :func:`edit_entry_reason` replaces a reason it recognises and inserts one
    where there is none. A ``reason`` key holding something other than a
    string (``reason = true``) is neither: inserting a second ``reason`` key
    would make the whole file unparseable, so that no entry in it applies.
    Such an entry has to be corrected in the file by hand.
    """
    try:
        text = entry.source_file.read_text()
    except OSError as exc:
        return f"{entry.source_file_rel} could not be read: {exc}"
    raw = _raw_entry_at(text, entry.index_in_file)
    if not isinstance(raw, dict):
        return f"entry {entry.index_in_file + 1} could not be found in {entry.source_file_rel}"
    if "reason" in raw and not isinstance(raw["reason"], str):
        return (
            f"its reason is not a quoted string; correct entry {entry.index_in_file + 1} "
            f"in {entry.source_file_rel} by hand"
        )
    return None


def edit_entry_reason(entry: AllowEntry, new_reason: str) -> None:
    """Rewrite the reason field of an allow entry in its source file.

    Uses line-level surgery: finds the Nth ``[[allow]]`` block and
    replaces its ``reason = "..."`` line. If no reason line exists, one
    is inserted after the last known key in the block.

    Raises ``ValueError`` without touching the file when
    :func:`reason_edit_refusal` refuses the entry. After the write the
    entry's validity is re-read from the file, so an entry that was invalid
    only for want of a reason becomes valid, and one invalid for another
    reason stays invalid.
    """
    refusal = reason_edit_refusal(entry)
    if refusal is not None:
        raise ValueError(refusal)
    lines = _toml_lines(entry.source_file.read_text(), keepends=True)

    bounds = _find_block_bounds(
        [ln.rstrip("\n\r") for ln in lines],
        entry.index_in_file,
    )
    if bounds is None:
        logger.warning("Could not locate entry %d in %s", entry.index_in_file, entry.source_file)
        return

    start, end = bounds
    escaped = escape_toml_string(new_reason)
    replaced = False

    for i in range(start, end):
        stripped = lines[i].rstrip("\n\r")
        m = _REASON_LINE.match(stripped)
        if m:
            # Preserve the original line ending
            ending = lines[i][len(stripped) :]
            lines[i] = f"{m.group(1)}{escaped}{m.group(2)}{ending}"
            replaced = True
            break

    if not replaced:
        # No reason line found -- insert one after the last key line in the block
        insert_at = start + 1
        for i in range(start + 1, end):
            stripped = lines[i].rstrip("\n\r").strip()
            if stripped and not _ALLOW_HEADER.match(stripped):
                insert_at = i + 1
            else:
                break
        # Determine line ending from surrounding lines
        ending = "\n"
        if start < len(lines):
            existing = lines[start]
            if existing.endswith("\r\n"):
                ending = "\r\n"
        lines.insert(insert_at, f"reason = {escaped}{ending}")

    text = "".join(lines)
    entry.source_file.write_text(text)
    entry.reason = new_reason
    raw = _raw_entry_at(text, entry.index_in_file)
    entry.invalid = (
        entry_validity_error(raw) if raw is not None else "an entry that could not be re-read"
    )


# ---------------------------------------------------------------------------
# Removal
# ---------------------------------------------------------------------------


def _file_has_allow_entries(text: str) -> bool:
    """Return True if the text contains at least one ``[[allow]]`` header."""
    return any(_ALLOW_HEADER.match(line) for line in _toml_lines(text))


def remove_entry(entry: AllowEntry) -> bool:
    """Remove an allow entry from its source file.

    Returns ``True`` if the file was deleted because it became empty
    (or had no remaining ``[[allow]]`` entries).
    """
    text = entry.source_file.read_text()
    lines = _toml_lines(text, keepends=True)
    plain_lines = [line.rstrip("\n\r") for line in lines]

    ranges = _removal_ranges(plain_lines, [entry.index_in_file])
    if not ranges:
        logger.warning("Could not locate entry %d in %s", entry.index_in_file, entry.source_file)
        return False

    remaining = _delete_ranges(lines, ranges)
    if not remaining.strip() or not _file_has_allow_entries(remaining):
        entry.source_file.unlink()
        return True

    entry.source_file.write_text(remaining)
    return False


def remove_entries_bulk(entries: list[AllowEntry]) -> list[Path]:
    """Remove multiple entries. Returns list of files that were deleted.

    Groups entries by source file and cuts every removal range of that file
    in one pass, so the ranges are all measured against the same unmodified
    line numbering.
    """
    deleted_files: list[Path] = []

    for source_file, file_entries in _group_by_file(entries).items():
        if not source_file.exists():
            continue

        lines = _toml_lines(source_file.read_text(), keepends=True)
        plain_lines = [line.rstrip("\n\r") for line in lines]
        ranges = _removal_ranges(plain_lines, [e.index_in_file for e in file_entries])

        remaining = _delete_ranges(lines, ranges)
        if not remaining.strip() or not _file_has_allow_entries(remaining):
            source_file.unlink()
            deleted_files.append(source_file)
        else:
            source_file.write_text(remaining)

    return deleted_files


def _group_by_file(entries: Iterable[AllowEntry]) -> dict[Path, list[AllowEntry]]:
    """Group entries by source file, in file-path then position order."""
    by_file: dict[Path, list[AllowEntry]] = {}
    for entry in entries:
        by_file.setdefault(entry.source_file, []).append(entry)
    return {
        path: sorted(file_entries, key=lambda e: e.index_in_file)
        for path, file_entries in sorted(by_file.items())
    }


# ---------------------------------------------------------------------------
# Applying a set of removals
# ---------------------------------------------------------------------------


class ApplyOutcome(StrEnum):
    """What happened to one allow file when removals were applied."""

    REWRITTEN = "rewritten"
    DELETED = "deleted"
    SKIPPED = "skipped"
    """Left untouched: its contents no longer match what was classified."""
    FAILED = "failed"
    """Nothing was removed: the file could not be read, written or deleted."""


_APPLIED = frozenset({ApplyOutcome.REWRITTEN, ApplyOutcome.DELETED})

_CUT_WOULD_LOSE_RETAINED = "would have lost entries that must be retained"


@dataclass(frozen=True, slots=True)
class FileOutcome:
    """The outcome of one allow file and the entries that were aimed at it."""

    path: Path
    outcome: ApplyOutcome
    entries: tuple[AllowEntry, ...]
    detail: str = ""
    """Why a file was skipped or failed, as the object of "the file ..."."""

    @property
    def applied(self) -> bool:
        """Whether this file's entries are actually gone from disk."""
        return self.outcome in _APPLIED


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """Per-file outcomes of applying a set of removals, in resolution order."""

    files: tuple[FileOutcome, ...] = ()

    @property
    def removed_entries(self) -> tuple[AllowEntry, ...]:
        """Entries that are gone from disk — never those of a skipped or failed file."""
        return tuple(entry for file in self.files if file.applied for entry in file.entries)

    @property
    def rewritten(self) -> tuple[FileOutcome, ...]:
        """Files that kept at least one entry."""
        return self._with(ApplyOutcome.REWRITTEN)

    @property
    def deleted(self) -> tuple[FileOutcome, ...]:
        """Files removed because no entry was left in them."""
        return self._with(ApplyOutcome.DELETED)

    @property
    def skipped(self) -> tuple[FileOutcome, ...]:
        """Files left unchanged because they changed underneath us."""
        return self._with(ApplyOutcome.SKIPPED)

    @property
    def failed(self) -> tuple[FileOutcome, ...]:
        """Files whose rewrite or deletion could not be carried out."""
        return self._with(ApplyOutcome.FAILED)

    @property
    def succeeded(self) -> bool:
        """Whether every file was applied or deliberately skipped, none failed."""
        return not self.failed

    def was_removed(self, entry: AllowEntry) -> bool:
        """Whether *entry* is gone from disk, so a report may claim it removed."""
        return any(file.applied for file in self.files if file.path == entry.source_file)

    def _with(self, outcome: ApplyOutcome) -> tuple[FileOutcome, ...]:
        return tuple(file for file in self.files if file.outcome is outcome)


def apply_removals(entries: Sequence[AllowEntry]) -> ApplyResult:
    """Delete the given entries from their allow files, one pass per file.

    Each file is re-read and re-verified first: entry positions are captured
    when the file is loaded, and the scan that decides staleness can take
    minutes, in which time someone else's edit shifts every later position.
    A file whose entry at a removal position no longer carries the classified
    ``rule_id``, ``match`` and ``path`` is left entirely alone rather than cut
    at stale offsets, and so is one that no longer parses.

    Every rewrite is verified against the file on disk afterwards: the cut is
    line surgery but a scan reads the file through a TOML parser, and a file
    that stops parsing suppresses nothing at all. A file whose retained
    entries did not survive verbatim is restored and reported as failed.

    A file left with no entries is deleted. Nothing is printed and no
    process exit is decided here: the outcomes are returned so the caller can
    report what happened and choose its exit code.
    """
    return ApplyResult(
        files=tuple(
            _apply_to_file(path, tuple(file_entries))
            for path, file_entries in _group_by_file(entries).items()
        )
    )


def _apply_to_file(path: Path, entries: tuple[AllowEntry, ...]) -> FileOutcome:
    """Remove every given entry from one allow file, or leave the file alone."""
    try:
        text = path.read_text()
    except FileNotFoundError:
        return FileOutcome(path, ApplyOutcome.SKIPPED, entries, "no longer exists")
    except OSError as exc:
        return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be read: {exc}")

    mismatch = _position_mismatch(text, entries)
    if mismatch is not None:
        return FileOutcome(path, ApplyOutcome.SKIPPED, entries, mismatch)

    retained = _retained_raw_entries(text, entries)
    lines = _toml_lines(text, keepends=True)
    plain_lines = [line.rstrip("\n\r") for line in lines]
    ranges = _removal_ranges(plain_lines, [entry.index_in_file for entry in entries])
    remaining = _delete_ranges(lines, ranges)

    if not remaining.strip() or not _file_has_allow_entries(remaining):
        if retained:
            # The cut left no entry behind while some had to survive; deleting
            # the file here would put them beyond recovery.
            return FileOutcome(path, ApplyOutcome.FAILED, entries, _CUT_WOULD_LOSE_RETAINED)
        try:
            path.unlink()
        except OSError as exc:
            return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be deleted: {exc}")
        return FileOutcome(path, ApplyOutcome.DELETED, entries)

    try:
        path.write_text(remaining)
    except OSError as exc:
        return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be written: {exc}")

    damage = _rewrite_damage(path, retained)
    if damage is None:
        return FileOutcome(path, ApplyOutcome.REWRITTEN, entries)

    try:
        path.write_text(text)
    except OSError as exc:
        return FileOutcome(
            path,
            ApplyOutcome.FAILED,
            entries,
            f"{damage}, and the original could not be restored: {exc}",
        )
    return FileOutcome(path, ApplyOutcome.FAILED, entries, f"{damage} — the original was restored")


def _retained_raw_entries(text: str, entries: tuple[AllowEntry, ...]) -> list[object]:
    """The raw TOML entries of *text* that are not being removed, in file order.

    Safe to parse unguarded: ``_position_mismatch`` has already established
    that *text* parses and that ``allow`` is a list.
    """
    raw_entries = tomllib.loads(text).get("allow", [])
    removing = {entry.index_in_file for entry in entries}
    return [raw for index, raw in enumerate(raw_entries) if index not in removing]


def _rewrite_damage(path: Path, retained: list[object]) -> str | None:
    """Why the rewritten file no longer holds *retained*, or ``None`` if it does.

    Position bookkeeping reconciles two readings of the same file — the TOML
    parser's and the ``[[allow]]`` header regex's — and they can agree on the
    entry count while disagreeing on where those entries start. Re-reading the
    result closes that whole class at once: what a scan will suppress tomorrow
    is exactly what the parser finds in this file now.
    """
    try:
        rewritten = path.read_text()
    except OSError as exc:
        return f"could not be re-read after the rewrite: {exc}"
    try:
        data = tomllib.loads(rewritten)
    except Exception as exc:
        return f"no longer parses after the rewrite: {exc}"
    if data.get("allow", []) != retained:
        return "no longer holds the entries that were to be retained"
    return None


def _position_mismatch(text: str, entries: tuple[AllowEntry, ...]) -> str | None:
    """Why the file no longer holds what was classified, or ``None`` if it does."""
    try:
        data = tomllib.loads(text)
    except Exception as exc:
        return f"can no longer be parsed: {exc}"

    raw_entries = data.get("allow", [])
    if not isinstance(raw_entries, list):
        return "no longer holds an allow list"

    # Line surgery cuts [[allow]] blocks, so any other spelling of the array
    # would leave the entries in place while the write reported success.
    headers = sum(1 for line in _toml_lines(text) if _ALLOW_HEADER.match(line))
    if headers != len(raw_entries):
        return "no longer writes its entries as [[allow]] blocks"

    for entry in entries:
        position = entry.index_in_file
        if position >= len(raw_entries):
            return f"no longer has an entry {position + 1}"
        raw = raw_entries[position]
        if not isinstance(raw, dict) or not _same_entry(entry, raw):
            return (
                f"no longer has {entry.rule_id} / {redact_match(entry.match)} "
                f"as entry {position + 1}"
            )
    return None


def _same_entry(entry: AllowEntry, raw: dict[str, object]) -> bool:
    """Whether a raw TOML entry is the one that was classified.

    Compared through the same text rendering the entry was loaded with, so an
    invalid entry holding a non-string field is still recognised in place.
    Validity is compared too: the rendering makes ``match = 123`` and
    ``match = "123"`` read alike, and only the first may be removed as invalid.
    """
    return (
        field_text(raw.get("rule_id", "")) == entry.rule_id
        and field_text(raw.get("match", "")) == entry.match
        and _path_text(raw.get("path")) == entry.path
        and (entry_validity_error(raw) is None) == (entry_problem(entry) is None)
    )
