"""Shared file-reading utilities for Zeppelin plugins.

Provides consistent binary detection, size limits, and encoding handling
so that all file-reading plugins use the same logic.
"""

import bisect
import codecs
import logging
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import BinaryIO

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SIZE = 1_000_000  # 1 MB
# The first _SNIFF_BYTES decide. A file that is not UTF-16 is text when its
# first _GATE_BYTES hold no NUL, or the window at most _MAX_STRAY_NULS.
_GATE_BYTES = 512
_SNIFF_BYTES = 8192
_MAX_STRAY_NULS = 8

# Why read_text returned None, as noted by record_unread().
BINARY = "binary"
TOO_LARGE = "too_large"
UNREADABLE = "unreadable"

# UTF-32 first: its little-endian mark starts with the UTF-16 one.
_BYTE_ORDER_MARKS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
    (codecs.BOM_UTF8, "utf-8-sig"),
)
_CONTROL = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
# A 16-bit unit made of two printable ASCII bytes: 8-bit text read as UTF-16.
_ASCII_PAIR = re.compile(
    "[" + "".join(f"{chr(b << 8 | 0x20)}-{chr(b << 8 | 0x7E)}" for b in range(0x20, 0x7F)) + "]"
)

_unread: ContextVar[dict[Path, str] | None] = ContextVar("zeppelin_unread", default=None)

# Flags absent on a platform are 0. O_NONBLOCK keeps an open of a FIFO swapped in
# after the lstat from blocking; the fstat check then rejects it.
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)


def is_regular_file(path: Path) -> bool:
    """Whether *path* itself is a regular file: a symlink is not, whatever it points to."""
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def _open_no_follow(path: Path) -> BinaryIO | None:
    """Open *path* for binary reading if it is a regular file, never through a symlink.

    The open itself refuses a symlink where the platform has ``O_NOFOLLOW``, and
    the type is checked again on the open descriptor, so a path replaced after
    the caller's ``lstat`` is not read either.
    """
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return os.fdopen(fd, "rb")
    except OSError:
        pass
    os.close(fd)
    return None


def open_regular(path: Path) -> BinaryIO | None:
    """Open *path* for binary reading, or return None unless it is a regular file.

    A symlink is never followed, whether it points to a file inside or outside
    the tree being scanned: the caller gets None, exactly as for a missing file,
    a directory, a FIFO or a device.
    """
    if not is_regular_file(path):
        return None
    return _open_no_follow(path)


@contextmanager
def record_unread() -> Iterator[dict[Path, str]]:
    """Collect the files ``read_text`` returns None for inside the block.

    Yields a dict that maps each such path, as it was passed to ``read_text``,
    to ``BINARY``, ``TOO_LARGE`` or ``UNREADABLE``.
    """
    noted: dict[Path, str] = {}
    token = _unread.set(noted)
    try:
        yield noted
    finally:
        _unread.reset(token)


def _not_read(path: Path, reason: str) -> None:
    noted = _unread.get()
    if noted is not None:
        noted[path] = reason


def _utf16_codec(head: bytes) -> str | None:
    """The UTF-16 codec for text without a byte order mark, or None if *head* is not such text.

    A byte order qualifies when the bytes decode in it without error or control
    characters and more characters are below U+0100 than look like two ASCII
    bytes. If both qualify, the one with more spaces and line ends wins.
    """
    head = head[: len(head) & ~1]
    shaped: list[tuple[int, int, str]] = []
    for codec in ("utf-16-le", "utf-16-be"):
        try:
            # Not final: a surrogate pair cut by the window end is not an error.
            text = codecs.getincrementaldecoder(codec)("strict").decode(head, False)
        except UnicodeDecodeError:
            continue
        if _CONTROL.search(text):
            continue
        narrow = len(text.encode("latin-1", "ignore"))
        if narrow > len(_ASCII_PAIR.findall(text)):
            # Not str.isspace(): read in the wrong order, a space is U+2000 and "0" is U+3000.
            spacing = sum(text.count(char) for char in " \t\n\r")
            shaped.append((spacing, narrow, codec))
    if len(shaped) == 2 and shaped[0][:2] == shaped[1][:2]:
        return None
    return max(shaped)[2] if shaped else None


def _text_codec(head: bytes) -> str | None:
    """The codec to decode a file with, judged from its first bytes; None for a binary file."""
    for mark, codec in _BYTE_ORDER_MARKS:
        if head.startswith(mark):
            return codec
    head = head[:_SNIFF_BYTES]
    nuls = head.count(0)
    if nuls == 0:
        return "utf-8"
    wide = _utf16_codec(head)
    if wide is not None:
        return wide
    if b"\x00" not in head[:_GATE_BYTES] or nuls <= _MAX_STRAY_NULS:
        return "utf-8"
    return None


def _decode(data: bytes | bytearray, codec: str) -> str:
    text = data.decode(codec, errors="replace")
    # A space, not nothing: a NUL usually separates two values.
    return text.replace("\x00", " ") if "\x00" in text else text


def decode(data: bytes) -> str:
    """Decode a whole file the way ``read_text`` does.

    For a reader that has to show or search a line of any scanned file:
    content that ``read_text`` calls binary is decoded as UTF-8.
    """
    return _decode(data, _text_codec(data[:_SNIFF_BYTES]) or "utf-8")


def read_text(path: Path, *, max_size: int = _DEFAULT_MAX_SIZE) -> str | None:
    """Read a file as text.

    The encoding is UTF-8 unless the file starts with a byte order mark or is
    UTF-16 without one; undecodable bytes become U+FFFD and a NUL character
    becomes a space.

    Returns None for binary files, oversized files, unreadable files, and
    anything that is not a regular file — a symlink included, which is never
    followed. Inside ``record_unread()`` the reason is noted.

    Oversized files are rejected by the ``lstat()`` size guard before any
    handle is opened. A binary file within the size limit is rejected after
    reading at most the leading sniff window — its remainder is never read.
    """
    try:
        info = path.lstat()
    except OSError:
        return _not_read(path, UNREADABLE)
    if not stat.S_ISREG(info.st_mode):
        return _not_read(path, UNREADABLE)
    if info.st_size > max_size:
        logger.debug("Skipping oversized file: %s", path)
        return _not_read(path, TOO_LARGE)
    fh = _open_no_follow(path)
    if fh is None:
        return _not_read(path, UNREADABLE)
    try:
        with fh:
            head = fh.read(_SNIFF_BYTES)
            codec = _text_codec(head)
            if codec is None:
                return _not_read(path, BINARY)
            buf = bytearray(head)
            buf += fh.read()
    except OSError:
        return _not_read(path, UNREADABLE)
    return _decode(buf, codec)


def line_index(text: str) -> list[int]:
    """Return the offsets of the newline characters in ``text``, ascending.

    Computed once per file, then reused for every match via ``line_number``.
    Invariant: ``line_number(line_index(text), pos) == text[:pos].count("\\n") + 1``.
    """
    offsets: list[int] = []
    start = 0
    while (i := text.find("\n", start)) != -1:
        offsets.append(i)
        start = i + 1
    return offsets


def line_number(newline_offsets: list[int], pos: int) -> int:
    """Return the 1-based line number of offset ``pos``.

    ``newline_offsets`` is the ascending list of newline offsets from
    ``line_index``. The result is O(log n) per lookup and satisfies the
    invariant ``line_number(line_index(text), pos) == text[:pos].count("\\n") + 1``.
    """
    return bisect.bisect_right(newline_offsets, pos - 1) + 1
