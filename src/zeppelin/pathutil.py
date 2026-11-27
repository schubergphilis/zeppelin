"""Path helpers: segment-aware glob matching, the printable spelling of file names,
the terminal-safe spelling of scanned text, and finding executables without
searching the working directory."""

import codecs
import os
import re
import shutil
from collections.abc import Iterable
from fnmatch import fnmatch as _fnmatch_segment
from os import PathLike, fspath

# Python decodes each file-name byte that is not valid UTF-8 to a "surrogate
# escape", one code point in this range (byte 0xNN -> U+DCNN).
_SURROGATE_ESCAPES = range(0xDC80, 0xDD00)
_SURROGATES = range(0xD800, 0xE000)


def escape_undecodable(text: str) -> str:
    r"""Return *text* with every code point that UTF-8 cannot encode spelled out.

    On POSIX a file name is bytes, and a name whose bytes are not valid UTF-8
    reaches Python as a ``str`` with surrogate escapes. That string can be used
    to open the file, but it cannot be written to a UTF-8 report, JSON, SARIF
    or TOML file. This is the one printable spelling Zeppelin uses for such a
    name everywhere a person reads it or writes it into configuration:

    - a surrogate escape (an undecodable byte ``0xNN``) becomes ``\xNN``;
    - any other lone surrogate (no original byte exists) becomes ``\uNNNN``;
    - everything else is kept as is.

    Text that is already valid UTF-8 is returned unchanged — including a
    literal backslash and names that are not in Unicode normal form — so the
    spelling of every ordinary file name, and everything derived from it, is
    unaffected. The flip side is that a file literally named ``a\xfc`` and a
    file named ``a`` plus the byte ``0xfc`` share one printable spelling; the
    lossless name stays in ``Finding.file_path`` and in the finding id, so the
    two are still scanned, cached and deduplicated as two files.
    """
    if text.isascii():  # constant time in CPython: the common case costs nothing
        return text
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        pass
    else:
        return text
    return "".join(_escape_char(char) for char in text)


def _escape_char(char: str) -> str:
    code = ord(char)
    if code in _SURROGATE_ESCAPES:
        return f"\\x{code - 0xDC00:02x}"
    if code in _SURROGATES:
        return f"\\u{code:04x}"
    return char


def printable_path(path: str | PathLike[str]) -> str:
    """The printable spelling (see :func:`escape_undecodable`) of a path object or string."""
    return escape_undecodable(fspath(path))


# What a terminal or log viewer acts on instead of showing: C0 controls, DEL,
# C1 controls, the Unicode line and paragraph separators, the bidi controls,
# and the surrogates escape_undecodable spells out.
_TERMINAL_UNSAFE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u206f\ud800-\udfff]"
)
_SHORT_ESCAPES = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}


def terminal_safe(text: str | PathLike[str]) -> str:
    r"""Return *text* as one line that a terminal displays and never acts on.

    A file name, a rule id, matched text, a configuration value or the output
    of an external tool can hold an escape sequence that clears the screen, a
    newline that starts a forged report line, or a bidi control that reorders
    what follows. Every string that comes from the scanned repository passes
    through here before it is written to a text surface a person reads: the
    terminal report, warnings and errors, log lines, the crash report and the
    terminal UI. JSON, SARIF and result-json do not use it: their encoder
    escapes, and they keep the exact name.

    - tab, newline and carriage return become ``\t``, ``\n`` and ``\r``;
    - every other C0 control, DEL and every C1 control becomes ``\xNN``;
    - U+2028, U+2029 and the bidi controls (U+202A..U+202E, U+2066..U+2069,
      U+200E, U+200F, U+061C, and the deprecated U+206A..U+206F) become
      ``\uNNNN``;
    - a surrogate is spelled as :func:`escape_undecodable` spells it, so the
      result is a superset of the printable spelling;
    - everything else is kept: accented letters, CJK, emoji (and the joiners
      inside them) and a literal backslash.

    The result is for display only and is not a second identity of the text:
    allow entries, configuration and the machine-readable formats keep the
    printable spelling. Like that spelling it is not reversible: a literal
    ``\x1b`` in a name and an escaped ESC read the same.
    """
    text = fspath(text)
    if text.isprintable():  # no control, separator or surrogate: nothing to escape
        return text
    return _TERMINAL_UNSAFE.sub(_terminal_escape, text)


def _terminal_escape(match: re.Match[str]) -> str:
    char = match.group()
    short = _SHORT_ESCAPES.get(char)
    if short is not None:
        return short
    code = ord(char)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code in _SURROGATES:
        return _escape_char(char)
    return f"\\u{code:04x}"


# Name of a codec error handler that writes what an output stream cannot
# encode in the printable spelling, registered on import.
STREAM_ERRORS = "zeppelin-printable"


def _stream_error_handler(exc: UnicodeError) -> tuple[str, int]:
    """Codec error handler: spell unencodable characters like escape_undecodable.

    Installed on the CLI's stdout and stderr as a safety net, so anything that
    reaches them without passing through :func:`escape_undecodable` first — a
    log message quoting a path, say — is still written as valid output in the
    same spelling. A surrogate is escaped exactly as escape_undecodable does; any
    other character the stream's encoding cannot represent (only possible on a
    non-UTF-8 stream) is written as a Python backslash escape.
    """
    if not isinstance(exc, UnicodeEncodeError):
        raise exc
    pieces = []
    for char in exc.object[exc.start : exc.end]:
        escaped = _escape_char(char)
        if escaped == char:
            escaped = char.encode("ascii", "backslashreplace").decode("ascii")
        pieces.append(escaped)
    return "".join(pieces), exc.end


codecs.register_error(STREAM_ERRORS, _stream_error_handler)


def match_glob(path_str: str, pattern: str) -> bool:
    """Match a relative path against a glob pattern with segment awareness.

    Unlike ``fnmatch.fnmatch``, ``*`` only matches within a single path
    segment (it does not cross ``/``).  ``**`` matches zero or more
    segments, following ``.gitignore`` conventions.

    Examples::

        match_glob("vendor/lib.py", "vendor/*")       # True
        match_glob("vendor/sub/lib.py", "vendor/*")    # False
        match_glob("vendor/sub/lib.py", "vendor/**")   # True
        match_glob("src/vendor/lib.py", "**/vendor/*")  # True
    """
    path_str = path_str.strip("/")
    pattern = pattern.strip("/")
    if not pattern:
        return False

    path_parts = path_str.split("/")
    pat_parts = pattern.split("/")
    return _match_parts(path_parts, pat_parts)


def excludes_whole_tree(relative_dir: str, patterns: Iterable[str]) -> bool:
    """Whether every path under *relative_dir* is excluded by *patterns*.

    Only a subtree-terminated pattern — one whose last segment is ``**``, such
    as ``.git/**`` or ``**/node_modules/**`` — can say anything about a whole
    tree: trailing ``**`` matches any number of further segments, so a matching
    directory's descendants match too. ``build/*`` excludes a directory's own
    files but not its subdirectories, and a literal file pattern excludes
    nothing beneath itself, so neither answers this question.
    """
    return any(
        pattern.strip("/").split("/")[-1] == "**" and match_glob(relative_dir, pattern)
        for pattern in patterns
    )


def _match_parts(path_parts: list[str], pat_parts: list[str]) -> bool:
    """Recursively match path segments against pattern segments."""
    try:
        idx = pat_parts.index("**")
    except ValueError:
        # No ** -- exact segment count must match
        if len(path_parts) != len(pat_parts):
            return False
        return all(_fnmatch_segment(p, pp) for p, pp in zip(path_parts, pat_parts, strict=True))

    prefix = pat_parts[:idx]
    suffix = pat_parts[idx + 1 :]

    # Prefix must match the start of path
    if len(prefix) > len(path_parts):
        return False
    for i, pp in enumerate(prefix):
        if not _fnmatch_segment(path_parts[i], pp):
            return False

    # ** with no suffix matches everything remaining
    if not suffix:
        return True

    # Try matching suffix against every possible tail of the remaining path
    remaining = path_parts[len(prefix) :]
    for start in range(len(remaining) + 1):
        tail = remaining[start:]
        if _match_parts(tail, suffix):
            return True

    return False


def absolute_path_entries() -> list[str]:
    """The ``PATH`` entries that are absolute directories, in order.

    Empty and relative entries resolve against the working directory, which
    is usually the repository being scanned, so they are left out.
    """
    return [e for e in os.environ.get("PATH", os.defpath).split(os.pathsep) if os.path.isabs(e)]


def find_executable(name: str) -> str | None:
    """Absolute path of the command *name* in the absolute ``PATH`` entries, or None.

    Never the current directory, which ``shutil.which`` searches first on Windows.
    """
    for entry in absolute_path_entries():
        found = shutil.which(os.path.join(entry, name))
        if found is not None:
            return found
    return None
