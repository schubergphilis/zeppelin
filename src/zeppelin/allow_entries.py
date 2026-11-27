"""Reading, staleness analysis, and editing of ``.zeppelin-allow`` entries.

Where :mod:`zeppelin.allowlist` resolves allow entries during a scan, this
module treats them as editable records: it parses each ``[[allow]]`` block
into an :class:`AllowEntry` that remembers where it came from, and rewrites
or removes those blocks in place with line-level TOML surgery so the
formatting and comments of surrounding entries survive.

Surgery never trusts its own reading of the file. Before anything is cut or
replaced, every ``[[allow]]`` block must parse on its own to the entry the
TOML parser found at that position, and the result must parse to exactly the
entries that were meant to be left. A file that fails either check is left
byte-identical and the caller is told why.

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
import os
import re
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from zeppelin.allowlist import (
    ALLOW_FILENAME,
    NOT_AN_ALLOW_FILE,
    entry_covers,
    entry_validity_error,
    read_allow_file,
)
from zeppelin.fileutil import read_regular, write_regular
from zeppelin.models import Finding
from zeppelin.pathutil import excludes_whole_tree
from zeppelin.redaction import mask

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

    Returns ``(entries, errors)`` where *errors* holds ``(file, reason)`` for
    every ``.zeppelin-allow`` that is not an allow file (see
    ``allowlist.parse_allow_file``). A caller that edits
    allow files needs those files named rather than silently absent: rewriting
    a file whose contents were never read would destroy entries it never saw.

    *exclude_patterns* selects the files in scope; see :func:`iter_allow_files`.

    Entries are returned in allow-list resolution order — lexicographic allow
    file path, then array-of-tables order within the file.
    """
    entries: list[AllowEntry] = []
    errors: list[tuple[Path, str]] = []
    for allow_file in iter_allow_files(root, exclude_patterns):
        allow_list, problem = read_allow_file(allow_file)
        if problem is not None:
            logger.info(NOT_AN_ALLOW_FILE, allow_file, problem)
            errors.append((allow_file, problem))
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

    The allow file's directory is the unit of that test, not the file itself:
    a scan leaves an allow file out whatever the globs say.

    A symlink with the name is yielded like any other path: no reader or
    writer follows it (see ``allowlist.read_allow_file``), so the loader
    reports it as not an allow file instead of leaving it out unnamed.
    """
    for allow_file in sorted(root.rglob(ALLOW_FILENAME)):
        relative_dir = allow_file.parent.relative_to(root).as_posix()
        if relative_dir != "." and excludes_whole_tree(relative_dir, exclude_patterns):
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


def redact_match(match: object) -> str:
    """Return the match of an allow entry as asterisks, one per character.

    An entry names a rule, not a category, so nothing says its match is not a
    credential: no prefix is shown (see ``zeppelin.redaction.mask``).

    A value that is not a string — a hand-written ``match = 123456782`` in an
    entry that failed validation — is redacted as its text rendering rather
    than raising, so one mistyped entry cannot take down a screen or report
    that lists it.
    """
    return mask(field_text(match))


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


class NotAnAllowFileError(ValueError):
    """Raised instead of appending to an existing file that is not an allow file.

    ``problem`` is the reason alone, for a caller that words the refusal itself.
    """

    def __init__(self, allow_file: Path, problem: str) -> None:
        super().__init__(f"{allow_file} is not a Zeppelin allow file: {problem}")
        self.problem = problem


def append_refusal(allow_file: Path) -> str | None:
    """Why no entry may be appended to *allow_file*, or ``None`` when one may.

    An existing file that is not an allow file takes no entry: none of its
    entries is used, and the file is scanned, so an appended entry would
    suppress nothing and its ``match`` would be reported as a new finding.

    Existing is judged without following a link, so a symlink is refused
    whatever it points to, a dangling one included: appending through it
    would put match values in a file of the link's choosing.
    """
    if not os.path.lexists(allow_file):
        return None
    return read_allow_file(allow_file)[1]


def append_allow_entries(allow_file: Path, entries: Iterable[NewAllowEntry]) -> None:
    """Append ``[[allow]]`` entries to *allow_file*, creating it if absent.

    The single writer for new allow entries, shared by ``zeppelin baseline``
    and the TUI allow-list dialog. Every field goes through
    :func:`escape_toml_string`, so any value — multi-line PEM blocks, file
    names with control characters, quotes — reads back unchanged.

    Existing content is kept byte for byte: entries are appended after a
    blank line, using the file's line ending (CRLF if it already uses CRLF).
    The whole addition is encoded before anything is written, and the file is
    replaced atomically (see ``fileutil.write_regular``), so a value that
    cannot be encoded or a failed write leaves no partial entry behind.

    Raises :class:`NotAnAllowFileError`, writing nothing, when *allow_file*
    exists and is not an allow file (see :func:`append_refusal`), and
    ``OSError`` when the file or its directory cannot be written; the file
    is then as it was and no temporary file is left.
    """
    entries = list(entries)
    if not entries:
        return
    problem = append_refusal(allow_file)
    if problem is not None:
        raise NotAnAllowFileError(allow_file, problem)

    try:
        existing = read_regular(allow_file)
    except FileNotFoundError:
        existing = b""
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
    write_regular(allow_file, existing + data)


def read_existing_keys(allow_file: Path) -> set[tuple[str, str]]:
    """Return the ``(rule_id, match)`` pairs already present in *allow_file*.

    Used to avoid appending an entry that is already there. Only entries the
    scanner would apply are returned (see :func:`entry_validity_error`); a
    malformed entry does not make a finding "already covered". A missing file
    yields an empty set, and so does one that is not an allow file, so the
    caller appends rather than fails.
    """
    if not allow_file.is_file():
        return set()
    allow_list, problem = read_allow_file(allow_file)
    if problem is not None:
        logger.info(NOT_AN_ALLOW_FILE, allow_file, problem)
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


_ALLOW_HEADER = re.compile(
    r"""^[ \t]*\[\[[ \t]*(?:allow|"allow"|'allow')[ \t]*\]\][ \t]*(?:#.*)?$"""
)
_REASON_KEY = re.compile(r"""^[ \t]*(?:reason|"reason"|'reason')[ \t]*=[ \t]*""", re.MULTILINE)
_TOML_STRING = re.compile(
    r'''
      """(?:[^"\\]|\\.|"{1,2}(?!"))*"{3,5}
    | \'\'\'(?:[^']|'{1,2}(?!'))*'{3,5}
    | "(?:[^"\\\n]|\\.)*"
    | '[^'\n]*'
    ''',
    re.VERBOSE | re.DOTALL,
)
_COMMENT_LINE = re.compile(r"^\s*#")


def _is_blank(line: str) -> bool:
    """Whether the line holds nothing but whitespace."""
    return not line.strip()


def _is_comment(line: str) -> bool:
    """Whether the whole line is a TOML comment."""
    return bool(_COMMENT_LINE.match(line))


def _parsed(text: str) -> dict[str, object] | None:
    """The TOML document *text* holds, ``None`` when it does not parse."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None


@dataclass(frozen=True, slots=True)
class _Layout:
    """Where the ``[[allow]]`` blocks of a file sit, by line index.

    An entry's own lines run from its header to ``own_ends``. The blank and
    comment lines after them belong to no entry: a comment run documents the
    block that follows it, not the one above it.
    """

    headers: list[int]
    own_ends: list[int]
    preamble_end: int
    """End of the own lines of whatever precedes the first header."""

    def floor(self, index: int) -> int:
        """First line that can be a comment or blank line above entry *index*."""
        return self.own_ends[index - 1] if index else self.preamble_end


def _entry_layout(lines: list[str]) -> _Layout:
    """Locate the header and the own lines of every ``[[allow]]`` block."""
    headers = [index for index, line in enumerate(lines) if _ALLOW_HEADER.match(line)]
    ends = [*headers[1:], len(lines)]
    return _Layout(
        headers=headers,
        own_ends=[_own_end(lines, start, end) for start, end in zip(headers, ends, strict=True)],
        preamble_end=_own_end(lines, 0, headers[0] if headers else len(lines)),
    )


def _own_end(lines: list[str], start: int, end: int) -> int:
    """End of ``lines[start:end]`` without its trailing blank and comment lines.

    A line that reads as blank or as a comment can be the content of a
    multi-line string, its last line included (``# tail'''``). The tail is
    therefore only given up where what is left still parses to the same
    document: the lines after that point are then read from outside any
    string, and are what they look like.
    """
    own = end
    while own > start and (_is_blank(lines[own - 1]) or _is_comment(lines[own - 1])):
        own -= 1
    if own == end:
        return end
    whole = _parsed("\n".join(lines[start:end]))
    if whole is None:
        return end
    while own < end and _parsed("\n".join(lines[start:own])) != whole:
        own += 1
    return own


def _comment_run_start(lines: list[str], header: int, floor: int) -> int:
    """First line of the comment run immediately above *header*.

    A blank line between the run and the header detaches it: such a run is a
    file header that documents no entry, and is always retained. The run
    never reaches above *floor*, where the text of the previous entry ends.
    """
    start = header
    while start > floor and _is_comment(lines[start - 1]):
        start -= 1
    return start


def _documented_block(lines: list[str], layout: _Layout, index: int) -> range:
    """Entry indices documented by the comment run above entry *index*.

    A run documents the whole block of entries that follows it, up to the next
    comment run or the end of the file — not only the first of them.
    """
    last = index
    for position in range(index + 1, len(layout.headers)):
        gap = range(layout.own_ends[position - 1], layout.headers[position])
        if any(_is_comment(lines[line_index]) for line_index in gap):
            break
        last = position
    return range(index, last + 1)


def _removal_range(
    lines: list[str],
    layout: _Layout,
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
    start = layout.headers[index]
    end = layout.own_ends[index]
    floor = layout.floor(index)

    run_start = _comment_run_start(lines, start, floor)
    if run_start < start and all(
        member in removing for member in _documented_block(lines, layout, index)
    ):
        start = run_start

    if end < len(lines) and _is_blank(lines[end]):
        end += 1
    elif _takes_blank_above(lines, start, floor):
        start -= 1
    return (start, end)


def _takes_blank_above(lines: list[str], start: int, floor: int) -> bool:
    """Whether the blank line above *start* can go with the entry below it.

    Only when there is one, and taking it would not glue a detached comment
    run onto whatever ends up following it.
    """
    if start <= floor or not _is_blank(lines[start - 1]):
        return False
    return not (start - 1 > floor and _is_comment(lines[start - 2]))


def _removal_ranges(
    lines: list[str], layout: _Layout, indices: Iterable[int]
) -> list[tuple[int, int]]:
    """Merged line ranges to delete for the given entry indices, in order."""
    removing = {index for index in indices if 0 <= index < len(layout.headers)}

    merged: list[tuple[int, int]] = []
    for index in sorted(removing):
        start, end = _removal_range(lines, layout, index, removing)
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
# Reading and writing for surgery
# ---------------------------------------------------------------------------


def _read_allow_text(path: Path) -> str:
    """The file as the TOML parser reads it: UTF-8, line endings untouched.

    Never through a symlink: surgery must not rewrite or delete on the
    strength of a file the link points to.
    """
    return read_regular(path).decode("utf-8")


def _write_allow_text(path: Path, text: str) -> None:
    """Replace the file with *text*, byte for byte, atomically and never through a symlink."""
    write_regular(path, text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Editing
# ---------------------------------------------------------------------------


def _with_reason(entry: AllowEntry, new_reason: str) -> tuple[str, dict[str, object]]:
    """The file's text with the reason of *entry* set, and the entry it then holds.

    Raises ``ValueError`` saying why when the entry or its reason cannot be
    located, or when no rewrite parses back to exactly the other entries
    unchanged and this one with *new_reason*.
    """
    where = f"entry {entry.index_in_file + 1} in {entry.source_file_rel}"
    try:
        text = _read_allow_text(entry.source_file)
    except OSError as exc:
        raise ValueError(f"{entry.source_file_rel} could not be read: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"{entry.source_file_rel} can no longer be parsed: {exc}") from exc
    mismatch = _position_mismatch(text, (entry,))
    if mismatch is not None:
        raise ValueError(f"{entry.source_file_rel} {mismatch}")

    raw_entries = tomllib.loads(text)["allow"]
    raw = raw_entries[entry.index_in_file]
    if "reason" in raw and not isinstance(raw["reason"], str):
        raise ValueError(f"its reason is not a quoted string; correct {where} by hand")
    edited = {**raw, "reason": new_reason}
    expected = [*raw_entries]
    expected[entry.index_in_file] = edited

    for candidate in _reason_rewrites(text, entry.index_in_file, raw.get("reason"), new_reason):
        if _rewrite_damage(candidate, expected) is None:
            return candidate, edited
    if "reason" not in raw and any(isinstance(value, dict) for value in raw.values()):
        raise ValueError(
            "it ends in a sub-table, so a reason added after its last line "
            f"would not be the entry's own; add a reason to {where} by hand"
        )
    raise ValueError(f"its reason could not be set in place; correct {where} by hand")


def _reason_rewrites(
    text: str, index: int, old_reason: str | None, new_reason: str
) -> Iterator[str]:
    """Candidate texts with the reason of the *index*-th block replaced or inserted.

    A ``reason =`` line can also be the content of another key's multi-line
    string, so every string after one that parses to *old_reason* is offered
    and the caller keeps the rewrite that parses to what it expects. Any of
    the four TOML string styles is replaced by a single-line basic string.
    *old_reason* is ``None`` for an entry that has no reason yet.
    """
    lines = _toml_lines(text, keepends=True)
    layout = _entry_layout([line.rstrip("\n\r") for line in lines])
    escaped = escape_toml_string(new_reason)

    if old_reason is None:
        own_end = layout.own_ends[index]
        newline = "\r\n" if "\r\n" in text else "\n"
        if lines[own_end - 1].endswith("\n"):
            added = f"reason = {escaped}{newline}"
        else:
            added = f"{newline}reason = {escaped}"
        yield "".join([*lines[:own_end], added, *lines[own_end:]])
        return

    block_start = sum(len(line) for line in lines[: layout.headers[index]])
    block_end = sum(len(line) for line in lines[: layout.own_ends[index]])
    for key in _REASON_KEY.finditer(text, block_start, block_end):
        value = _TOML_STRING.match(text, key.end(), block_end)
        if value is not None and _parsed(f"v = {value.group()}") == {"v": old_reason}:
            yield text[: value.start()] + escaped + text[value.end() :]


def reason_edit_refusal(entry: AllowEntry) -> str | None:
    """Why the reason of *entry* cannot be edited in place, or ``None`` if it can.

    :func:`edit_entry_reason` replaces a reason it can locate and inserts one
    where there is none. It refuses a file whose entries it cannot locate
    unambiguously, and a ``reason`` key holding something other than a string
    (``reason = true``): such an entry has to be corrected in the file by hand.
    """
    try:
        _with_reason(entry, entry.reason)
    except ValueError as exc:
        return str(exc)
    return None


def edit_entry_reason(entry: AllowEntry, new_reason: str) -> None:
    """Rewrite the reason field of an allow entry in its source file.

    The entry is located from a parse of the file (see
    :func:`_position_mismatch`) and its reason string, in whichever TOML
    string style it is written, is replaced by *new_reason* as a single-line
    basic string. If the entry has no reason, one is inserted after its last
    key. Everything else in the file is kept byte for byte.

    Raises ``ValueError`` without touching the file when the entry cannot be
    located, when its reason is not a string, or when the result would not
    parse back to exactly the entries expected. After the write the entry
    carries the new reason and the validity the file now gives it, so an
    entry that was invalid only for want of a reason becomes valid, and one
    invalid for another reason stays invalid.
    """
    text, edited = _with_reason(entry, new_reason)
    try:
        _write_allow_text(entry.source_file, text)
    except OSError as exc:
        raise ValueError(f"{entry.source_file_rel} could not be written: {exc}") from exc
    entry.reason = new_reason
    entry.invalid = entry_validity_error(edited)


# ---------------------------------------------------------------------------
# Removal
# ---------------------------------------------------------------------------


def remove_entry(entry: AllowEntry) -> bool:
    """Remove an allow entry from its source file.

    Returns ``True`` if the file was deleted because no entry was left in it.
    Raises ``ValueError`` saying why, with the file untouched, when the entry
    cannot be removed (see :func:`apply_removals`).
    """
    outcome = _apply_to_file(entry.source_file, (entry,))
    if not outcome.applied:
        raise ValueError(f"{entry.source_file_rel} {outcome.detail}")
    return outcome.outcome is ApplyOutcome.DELETED


def shift_positions(entries: Iterable[AllowEntry], removed: Iterable[AllowEntry]) -> None:
    """Renumber *entries* still in a file that *removed* were cut from.

    Every entry below a removed one moved up, and a caller that keeps entries
    across removals would otherwise aim its next edit at the old position.
    """
    gone: dict[Path, list[int]] = {}
    for entry in removed:
        gone.setdefault(entry.source_file, []).append(entry.index_in_file)
    for entry in entries:
        above = sum(1 for index in gone.get(entry.source_file, ()) if index < entry.index_in_file)
        entry.index_in_file -= above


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
    at stale offsets, and so is one that no longer parses or whose entries
    cannot be located unambiguously (see :func:`_position_mismatch`).

    Every rewrite is verified before the file is replaced: the cut is line
    surgery but a scan reads the file through a TOML parser, and a file that
    stops parsing suppresses nothing at all. A result that would not parse to
    exactly the retained entries is never written and the file is reported as
    failed.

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
        text = _read_allow_text(path)
    except FileNotFoundError:
        return FileOutcome(path, ApplyOutcome.SKIPPED, entries, "no longer exists")
    except OSError as exc:
        return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be read: {exc}")
    except UnicodeDecodeError as exc:
        return FileOutcome(path, ApplyOutcome.SKIPPED, entries, f"can no longer be parsed: {exc}")

    mismatch = _position_mismatch(text, entries)
    if mismatch is not None:
        return FileOutcome(path, ApplyOutcome.SKIPPED, entries, mismatch)

    raw_entries = tomllib.loads(text)["allow"]
    removing = {entry.index_in_file for entry in entries}
    retained = [raw for index, raw in enumerate(raw_entries) if index not in removing]
    lines = _toml_lines(text, keepends=True)
    plain_lines = [line.rstrip("\n\r") for line in lines]
    layout = _entry_layout(plain_lines)
    ranges = _removal_ranges(plain_lines, layout, removing)
    remaining = _delete_ranges(lines, ranges)

    damage = _rewrite_damage(remaining, retained) or _leftover_damage(
        plain_lines, layout.headers, ranges, {index: raw_entries[index] for index in removing}
    )
    if damage is not None:
        return FileOutcome(path, ApplyOutcome.FAILED, entries, damage)

    if not retained:
        try:
            path.unlink()
        except OSError as exc:
            return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be deleted: {exc}")
        return FileOutcome(path, ApplyOutcome.DELETED, entries)

    try:
        _write_allow_text(path, remaining)
    except OSError as exc:
        return FileOutcome(path, ApplyOutcome.FAILED, entries, f"could not be written: {exc}")
    return FileOutcome(path, ApplyOutcome.REWRITTEN, entries)


def _leftover_damage(
    lines: list[str],
    headers: list[int],
    ranges: list[tuple[int, int]],
    removed: dict[int, object],
) -> str | None:
    """Why a cut would leave text of a removed entry behind, or ``None``.

    The parser does not see comments, so the tail of a removed value can
    survive as a line that reads as one while the entries still compare
    equal. What is cut from a removed block, from its header on, therefore
    has to parse on its own to that entry: nothing of it is then left.
    """
    block_ends = [*headers[1:], len(lines)]
    for index, raw in removed.items():
        header = headers[index]
        cut_end = next((end for start, end in ranges if start <= header < end), header)
        cut = "\n".join(lines[header : min(cut_end, block_ends[index])])
        if _parsed(cut) != {"allow": [raw]}:
            return "would keep part of a removed entry after the rewrite"
    return None


def _rewrite_damage(rewritten: str, expected: list[object]) -> str | None:
    """Why *rewritten* would not hold exactly *expected*, or ``None`` if it would.

    Surgery reconciles two readings of the same file, the TOML parser's and
    the ``[[allow]]`` header pattern's. Parsing the result before it replaces
    the file closes that whole class at once: what a scan will suppress
    tomorrow is exactly what the parser finds in this text now.
    """
    try:
        data = tomllib.loads(rewritten)
    except tomllib.TOMLDecodeError as exc:
        return f"would no longer parse after the rewrite: {exc}"
    if data.get("allow", []) != expected:
        return "would no longer hold the entries it is meant to after the rewrite"
    return None


def _position_mismatch(text: str, entries: tuple[AllowEntry, ...]) -> str | None:
    """Why the entries cannot be located in *text*, or ``None`` if they can."""
    try:
        data = tomllib.loads(text)
    except Exception as exc:
        return f"can no longer be parsed: {exc}"

    raw_entries = data.get("allow", [])
    if not isinstance(raw_entries, list):
        return "no longer holds an allow list"

    problem = _layout_problem(text, raw_entries)
    if problem is not None:
        return problem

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


_NOT_BLOCKS = "does not write every entry as an [[allow]] block of its own; change it by hand"


def _layout_problem(text: str, raw_entries: list[object]) -> str | None:
    """Why the ``[[allow]]`` header lines of *text* do not delimit *raw_entries*.

    Surgery works on header-delimited blocks while identities come from the
    parse, so each block has to parse on its own to the entry at its position.
    That rules out any other spelling of the array (``allow = [{...}]``), a
    header the pattern does not recognise, and a header-shaped line inside a
    multi-line string, whatever the two counts happen to be. It also rules out
    a table that is not an entry after the entries: it would be cut along
    with the entry above it.
    """
    lines = _toml_lines(text, keepends=True)
    headers = [
        index for index, line in enumerate(lines) if _ALLOW_HEADER.match(line.rstrip("\n\r"))
    ]
    if len(headers) != len(raw_entries):
        return _NOT_BLOCKS
    for start, end, raw in zip(headers, [*headers[1:], len(lines)], raw_entries, strict=True):
        block = _parsed("".join(lines[start:end]))
        if block is None or block.get("allow") != [raw]:
            return _NOT_BLOCKS
        others = sorted(key for key in block if key != "allow")
        if others:
            return (
                f"holds a table that is not an allow entry ({', '.join(others)}) "
                "after its entries; change it by hand"
            )
    return None


def _same_entry(entry: AllowEntry, raw: dict[str, object]) -> bool:
    """Whether a raw TOML entry is the one that was classified.

    Compared through the same text rendering the entry was loaded with, so an
    invalid entry holding a non-string field is still recognised in place.
    Validity is compared too: the rendering makes ``match = 123`` and
    ``match = "123"`` read alike, and only the first may be removed as invalid.
    The reason is compared so that, of two entries alike in everything else,
    the one that moved into a vacated position is not taken for the other.
    """
    return (
        field_text(raw.get("rule_id", "")) == entry.rule_id
        and field_text(raw.get("match", "")) == entry.match
        and field_text(raw.get("reason", "")) == entry.reason
        and _path_text(raw.get("path")) == entry.path
        and (entry_validity_error(raw) is None) == (entry_problem(entry) is None)
    )
