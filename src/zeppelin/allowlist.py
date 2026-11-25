"""Allow-list resolution for Zeppelin.

Implements two of the three allow-list mechanisms at scan time:
1. Per-directory .zeppelin-allow files (TOML format)
2. Inline comments (# zeppelin: allow(...))

The third mechanism — the ``zeppelin baseline`` command — writes bulk entries
to the root .zeppelin-allow file, which this module then reads on subsequent
scans. No separate file format is involved.

When an org config directory is supplied, its top-level ``.zeppelin-allow``
file is loaded as an additional, independent source. Org and repo entries
are UNIONed — both apply, neither replaces the other. Org matches take
precedence over repo matches so the org-level provenance survives.

``entry_covers`` is the single authority for which findings an allow entry
applies to, ``entry_validity_error`` for whether an entry is structurally
usable at all, and ``parse_allow_file`` for whether a file is an allow file.
Resolution here is defined by all three, and every other consumer (the scan's
file set, allow-file cleanup, the TUI's allow-list screen) must call them
rather than re-deriving the rules.
"""

import datetime
import difflib
import logging
import re
import tomllib
from pathlib import Path

from zeppelin.fileutil import SymlinkedFileError, open_regular, read_regular
from zeppelin.models import AllowSource, Finding
from zeppelin.pathutil import escape_undecodable
from zeppelin.redaction import mask

logger = logging.getLogger(__name__)

# Matches inline allow comments across common comment styles:
#   # zeppelin: allow(rule_id, reason="...")
#   // zeppelin: allow(rule_id, reason="...")
#   <!-- zeppelin: allow(rule_id, reason="...") -->
_INLINE_PATTERN = re.compile(
    r"""(?://|#|<!--)\s*zeppelin:\s*allow\(\s*"""
    r"""(?P<rule_id>[a-zA-Z0-9_-]+)"""
    r"""(?:\s*,\s*reason\s*=\s*"(?P<reason>[^"]*)")?\s*\)"""
)

# Reported like a parse error: `[allow]` for `[[allow]]` is valid TOML with the
# wrong shape, and a file whose entries never load must be named, not silently
# treated as empty.
ALLOW_NOT_AN_ARRAY = "'allow' is not an array of tables — write [[allow]], not [allow]"

ALLOW_FILENAME = ".zeppelin-allow"

# Completed with the file and the reason ``parse_allow_file`` gives. Loaders log
# it at info level: each command reports the file once, in its own output.
NOT_AN_ALLOW_FILE = "%s is not a Zeppelin allow file, so its entries are not used: %s"

_TOML_ERROR_POSITION = re.compile(r"\(at (line \d+, column \d+)\)\Z")
_KEYS_SHOWN = 3


def parse_allow_file(data: bytes) -> tuple[list, None] | tuple[None, str]:
    """Return ``(entries, None)`` when *data* is an allow file, else ``(None, reason)``.

    This is the single authority for "is this a Zeppelin allow file": the scan
    leaves a ``.zeppelin-allow`` out only when this says yes, and every loader
    uses the entries of exactly those files. A second copy of the rule would
    let the scan skip a file whose content no loader treats as allow entries.

    An allow file is UTF-8 TOML whose top level holds nothing but ``allow``,
    an array. An empty file or one with only comments is an allow file with
    no entries. The entries are returned raw: whether each is valid is
    ``entry_validity_error``'s question, so one bad entry does not turn the
    file into ordinary content.

    The reason never repeats text of the file: a file that is not an allow
    file is arbitrary content, and a key or a parser message quoting one can
    be a secret. Nothing in *data* makes this raise.
    """
    try:
        parsed = tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        return None, "not UTF-8 text"
    except tomllib.TOMLDecodeError as exc:
        position = _TOML_ERROR_POSITION.search(str(exc))
        return None, f"invalid TOML at {position.group(1)}" if position else "invalid TOML"
    except Exception:
        # tomllib recurses on nested arrays and tables.
        return None, "invalid TOML"
    others = [key for key in parsed if key != "allow"]
    if others:
        return None, _other_keys_problem(others)
    entries = parsed.get("allow", [])
    if not isinstance(entries, list):
        return None, ALLOW_NOT_AN_ARRAY
    return entries, None


def _other_keys_problem(keys: list[str]) -> str:
    """Say how many top-level keys other than ``allow`` a file holds, masked."""
    shown = [ascii(mask(key))[1:-1] for key in keys[:_KEYS_SHOWN]]
    if len(keys) > _KEYS_SHOWN:
        shown.append("...")
    noun = "1 top-level key" if len(keys) == 1 else f"{len(keys)} top-level keys"
    return (
        f"{noun} other than 'allow' ({', '.join(shown)}); "
        "an allow file holds only [[allow]] entries"
    )


def is_allow_file(data: bytes) -> bool:
    """Whether *data* is a Zeppelin allow file (see ``parse_allow_file``)."""
    return parse_allow_file(data)[1] is None


def read_allow_file(
    path: Path, *, follow_symlinks: bool = False
) -> tuple[list, None] | tuple[None, str]:
    """``parse_allow_file`` for the file at *path*; an unreadable one is not an allow file.

    Neither is a symlink, whatever it points to: an allow file in a repository
    is repository content, and a link would bring in entries from a file
    nobody reviewed with it. *follow_symlinks* is for the org allow file
    alone, whose path the operator names on the command line.
    """
    try:
        data = path.read_bytes() if follow_symlinks else read_regular(path)
    except SymlinkedFileError as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f"cannot be read: {exc.strerror or type(exc).__name__}"
    return parse_allow_file(data)


def apply_allow_list(
    findings: list[Finding],
    root: Path,
    org_config_dir: Path | None = None,
) -> tuple[list[Finding], list[tuple[Path, str]]]:
    """Apply allow-list rules to mark findings as allowed.

    Modifies findings in place (sets allowed/allow_reason/allow_source).

    Allow files are reloaded from disk on every call — there is no in-memory
    caching of allow entries. The function is also used by the TUI to
    re-resolve the allow-list against the current in-memory finding set
    after a write to ``.zeppelin-allow`` (no plugin re-execution required).
    Already-allowed findings are skipped, so re-calling additively is safe.

    When ``org_config_dir`` is provided, its top-level ``.zeppelin-allow``
    file is also loaded. Org entries with ``path`` scoping resolve relative
    to the scanned repo root (``root``), not the org config directory. If
    both an org and a repo entry match, the org entry wins — ``allow_source``
    is set to ``AllowSource.ORG_FILE`` with the org entry's reason.

    Returns (findings, parse_errors) where parse_errors is a list of
    (file_path, error_message) for .zeppelin-allow files that failed to parse
    (from either source).
    """
    repo_entries, errors = _load_allow_files(root)

    org_entries: list[dict] = []
    if org_config_dir is not None:
        org_entries, org_errors = load_org_allow_file(org_config_dir)
        errors.extend(org_errors)

    for finding in findings:
        if finding.allowed:
            continue
        # Printable spellings, once per finding rather than once per entry.
        shown = (escape_undecodable(finding.match), finding.display_path)

        # Org matches take precedence over repo matches — check org first.
        if org_entries:
            reason = _match_org_entry(finding, org_entries, shown)
            if reason is not None:
                finding.allowed = True
                finding.allow_reason = reason
                finding.allow_source = AllowSource.ORG_FILE
                continue

        # Check repo-level .zeppelin-allow files
        reason = _match_allow_entry(finding, repo_entries, shown)
        if reason is not None:
            finding.allowed = True
            finding.allow_reason = reason
            finding.allow_source = AllowSource.FILE
            continue

        # Check inline comments
        reason = _check_inline_comment(finding, root)
        if reason is not None:
            finding.allowed = True
            finding.allow_reason = reason
            finding.allow_source = AllowSource.INLINE

    return findings, errors


def entry_covers(entry: dict, finding: Finding, allow_dir: Path | None = None) -> bool:
    """Return whether an allow entry covers a finding.

    This is the single authority for "which findings does this entry apply
    to?" — scan-time resolution, allow-file cleanup and the TUI all decide
    coverage here instead of re-deriving it.

    An entry covers a finding when the rule ids are equal, the entry's
    ``match`` is a wildcard (absent or empty) or equals the finding's matched
    value, the entry's ``path`` scope holds, and the finding lies within the
    entry's allow-file directory.

    ``allow_dir`` is the directory holding the entry's ``.zeppelin-allow``
    file, relative to the scan root. ``None`` — or the scan root itself,
    ``Path(".")`` — imposes no directory constraint, which is what org-level
    entries and root-level allow files need. It is an explicit parameter so
    coverage stays evaluable for an entry that is not being resolved during a
    scan.

    Coverage is a property of the entry and the finding alone: when several
    entries cover one finding they all cover it, and only the first in
    resolution order supplies the reported reason.

    A ``match`` or ``path`` that is not a string covers nothing rather than
    raising. Loaders drop such entries as invalid before they get here (see
    ``entry_validity_error``); this guard keeps a caller that skipped that
    check from crashing or, worse, reading the field as a wildcard.
    """
    return _covers(
        entry, finding, allow_dir, escape_undecodable(finding.match), finding.display_path
    )


def _covers(
    entry: dict, finding: Finding, allow_dir: Path | None, shown_match: str, shown_path: str
) -> bool:
    """``entry_covers`` with the finding's printable spellings computed by the caller.

    An allow file is UTF-8 TOML, so an entry can only name a file (or a match)
    whose name is not valid UTF-8 by its printable spelling — the one every
    report shows — and that spelling is what an entry is compared with. For
    any other value it is the value itself, so this is the same single string
    comparison as before. Resolution computes the spellings once per finding
    and checks that finding against every entry with them.
    """
    if entry.get("rule_id", "") != finding.rule_id:
        return False

    match = entry.get("match", "")
    if not isinstance(match, str) or (match and match != shown_match):
        return False

    entry_path = entry.get("path", "")
    if not isinstance(entry_path, str):
        return False
    if entry_path:
        file_path = shown_path
        if entry_path.endswith("/"):
            # Directory scope: the finding must live under this directory.
            if not file_path.startswith(entry_path):
                return False
        elif file_path != entry_path:
            # File scope: the finding must be in this exact file.
            return False

    # The allow file's own directory bounds the entry; the scan root bounds nothing.
    if allow_dir is None or str(allow_dir) == ".":
        return True
    try:
        Path(finding.file_path).parent.relative_to(allow_dir)
    except ValueError:
        return False
    return True


def _load_allow_files(root: Path) -> tuple[dict[Path, list[dict]], list[tuple[Path, str]]]:
    """Load all .zeppelin-allow files under root.

    Returns (entries, errors) where entries maps directory (relative to root)
    to its allow entries, and errors is a list of (file_path, reason) for
    files that are not allow files (see ``parse_allow_file``).
    """
    entries: dict[Path, list[dict]] = {}
    errors: list[tuple[Path, str]] = []
    for allow_file in sorted(root.rglob(ALLOW_FILENAME)):
        raw, problem = read_allow_file(allow_file)
        if problem is not None:
            logger.info(NOT_AN_ALLOW_FILE, allow_file, problem)
            errors.append((allow_file, problem))
            continue
        entries[allow_file.parent.relative_to(root)] = _validate_entries(raw, allow_file)
    return entries, errors


def load_org_allow_file(
    org_config_dir: Path,
) -> tuple[list[dict], list[tuple[Path, str]]]:
    """Load the org-level .zeppelin-allow file.

    Only the top-level .zeppelin-allow in the org config directory is used —
    the org layer is a single, flat allow-list. Nested allow files inside the
    org directory are ignored. A symlink is followed here: the directory is
    the operator's own, not content of the scanned repository.
    """
    allow_file = org_config_dir / ALLOW_FILENAME
    if not allow_file.is_file():
        return [], []

    raw, problem = read_allow_file(allow_file, follow_symlinks=True)
    if problem is not None:
        logger.info(NOT_AN_ALLOW_FILE, allow_file, problem)
        return [], [(allow_file, problem)]
    return _validate_entries(raw, allow_file), []


def _match_allow_entry(
    finding: Finding, entries: dict[Path, list[dict]], shown: tuple[str, str]
) -> str | None:
    """Check if a finding matches any .zeppelin-allow entry.

    A .zeppelin-allow file applies to findings in its directory and all
    subdirectories; ``entry_covers`` enforces that scope from the allow
    file's directory, which is the key of *entries*. The first covering
    entry in iteration order supplies the reason.
    """
    shown_match, shown_path = shown
    for allow_dir, allow_list in entries.items():
        for entry in allow_list:
            reason = _entry_matches(entry, finding, shown_match, shown_path, allow_dir)
            if reason is not None:
                return reason

    return None


def _match_org_entry(finding: Finding, entries: list[dict], shown: tuple[str, str]) -> str | None:
    """Check if a finding matches any org-level allow entry.

    Org entries always apply across the whole scanned repo — there is no
    directory-of-allow-file scoping (the allow file lives outside the repo),
    hence no ``allow_dir``. Path scoping on individual entries resolves
    relative to the repo root.
    """
    shown_match, shown_path = shown
    for entry in entries:
        reason = _entry_matches(entry, finding, shown_match, shown_path)
        if reason is not None:
            return reason
    return None


# The whole allow-entry format; every key holds a string. Any other key makes
# the entry invalid: a misspelt ``match`` or ``path`` read as absent would widen
# what the entry covers.
ENTRY_FIELDS = ("rule_id", "match", "path", "reason")

# TOML's own names for the value types tomllib can return. ``bool`` is listed
# before ``int`` because it is a subclass of it.
_TOML_TYPE_NAMES: tuple[tuple[type, str], ...] = (
    (bool, "boolean"),
    (int, "integer"),
    (float, "float"),
    (list, "array"),
    (dict, "table"),
    (datetime.datetime, "date-time"),
    (datetime.date, "date"),
    (datetime.time, "time"),
)


def _toml_type_name(value: object) -> str:
    """Name *value*'s type the way a TOML author would, e.g. ``integer``."""
    for kind, name in _TOML_TYPE_NAMES:
        if isinstance(value, kind):
            return name
    return type(value).__name__


def _unknown_keys_problem(entry: dict) -> str:
    """Name the keys of *entry* that are not allow-entry fields.

    Keys are shown with ``ascii()``, so a look-alike letter or a control
    character is visible as an escape instead of reading like the field it
    imitates. A near miss of a field the entry lacks is answered with that
    field. A field the entry already has is never suggested: renaming the key
    to it would give a duplicate key, which makes the whole file unparseable.
    When a key gets no suggestion, the fields are listed.
    """
    keys = [key for key in entry if key not in ENTRY_FIELDS]
    named = []
    list_fields = False
    for key in keys:
        close = difflib.get_close_matches(key.casefold(), ENTRY_FIELDS, n=1, cutoff=0.7)
        if close and close[0] not in entry:
            named.append(f"{key!a} (did you mean {close[0]!r}?)")
        else:
            named.append(ascii(key))
            list_fields = True
    noun = "an unknown key" if len(keys) == 1 else "unknown keys"
    fields = f" (an entry takes {', '.join(ENTRY_FIELDS)})" if list_fields else ""
    return f"{noun} {', '.join(named)}{fields}"


def entry_validity_error(entry: object) -> str | None:
    """Return why an allow entry is structurally invalid, or ``None`` when it is valid.

    This is the single authority for entry validity: resolution drops the
    entries it rejects, and allow-file cleanup removes the same ones. A second
    copy of the rule would let cleanup keep an entry the scanner ignores —
    reported under the wrong reason, and surviving every run in which stale
    removal is refused.

    *entry* is whatever TOML put in the ``allow`` array, so it is typed as
    ``object``: a hand-written allow file can hold anything, and this
    predicate runs on the scan path where raising would abort the scan.

    An entry is valid when it is a table with no key outside
    :data:`ENTRY_FIELDS`, whose ``rule_id``, ``match``, ``path`` and
    ``reason`` are strings wherever present, with a ``rule_id`` and a
    ``reason`` that are not blank and a non-empty ``match`` or ``path``. An
    unknown key or a wrong-typed field invalidates the entry outright rather
    than being read as absent: ``mach = "123456782"`` or an unquoted
    ``match = 123456782`` taken as "no match" would turn an exact-value entry
    into a wildcard and suppress every finding of its rule.

    The returned text names the defect and reads as the object of "has ...".
    """
    if not isinstance(entry, dict):
        return "a value that is not a table"
    if any(key not in ENTRY_FIELDS for key in entry):
        return _unknown_keys_problem(entry)
    for field in ENTRY_FIELDS:
        value = entry.get(field, "")
        if not isinstance(value, str):
            return f"a non-string {field} ({_toml_type_name(value)})"
    if not entry.get("rule_id", "").strip():
        return "no rule_id (mandatory)"
    if not entry.get("reason", "").strip():
        return "no reason (mandatory)"
    if not entry.get("match", "") and not entry.get("path", ""):
        return "neither match nor path (one is required)"
    return None


def describe_entry(entry: object, position: int) -> str:
    """Name an allow entry for a message: ``allow entry 2 for 'bsn'``.

    *position* is the entry's 1-based index in its file's ``allow`` array,
    the one way to point at an entry whose ``rule_id`` is missing, blank,
    repeated or not a string. The matched value is never included: it is the
    sensitive data the entry exists to suppress.
    """
    rule_id = entry.get("rule_id") if isinstance(entry, dict) else None
    if isinstance(rule_id, str) and rule_id.strip():
        return f"allow entry {position} for {rule_id!r}"
    return f"allow entry {position}"


def _validate_entries(entries: list, source: Path) -> list[dict]:
    """Filter out structurally invalid allow entries, warning once per broken entry.

    *source* is named in every warning: an allow file is one of several in a
    repository, and "which file do I fix?" is the whole point of the message.
    The entry's position in the file answers "which entry?". An invalid entry
    is dropped on its own; the valid entries around it still apply.
    """
    valid = []
    for position, entry in enumerate(entries, start=1):
        problem = entry_validity_error(entry)
        if problem is not None:
            logger.warning(
                "%s: %s has %s, skipping", source, describe_entry(entry, position), problem
            )
            continue
        valid.append(entry)
    return valid


def _entry_matches(
    entry: dict,
    finding: Finding,
    shown_match: str,
    shown_path: str,
    allow_dir: Path | None = None,
) -> str | None:
    """Return the entry's reason when it covers the finding, else ``None``.

    Only called with entries that have already passed ``_validate_entries``,
    so the reason is non-empty.
    """
    if not _covers(entry, finding, allow_dir, shown_match, shown_path):
        return None
    return entry.get("reason", "")


def _check_inline_comment(finding: Finding, root: Path) -> str | None:
    """Check if the finding's source line has an inline allow comment.

    Never for a finding from git history: its line number is that of a past
    commit, and today's line there may accept a different value.
    """
    if finding.line_number is None or finding.commit is not None:
        return None

    file_path = root / finding.file_path
    fh = open_regular(file_path)
    if fh is None:
        return None

    try:
        with fh:
            lines = fh.read().decode("utf-8", errors="replace").splitlines()
        if finding.line_number < 1 or finding.line_number > len(lines):
            return None

        line = lines[finding.line_number - 1]
        m = _INLINE_PATTERN.search(line)
        if m and m.group("rule_id") == finding.rule_id:
            return m.group("reason") or "inline allow (no reason given)"

        # Also check the line immediately above (e.g. HCL/Terraform block comment style)
        if finding.line_number >= 2:
            line_above = lines[finding.line_number - 2]
            m = _INLINE_PATTERN.search(line_above)
            if m and m.group("rule_id") == finding.rule_id:
                return m.group("reason") or "inline allow (no reason given)"
    except Exception:
        logger.warning("Failed to read %s for inline allow check", file_path)

    return None
