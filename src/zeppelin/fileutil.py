"""Shared file-reading utilities for Zeppelin plugins.

Provides consistent binary detection, size limits, and encoding handling
so that all file-reading plugins use the same logic.
"""

import bisect
import logging
import os
import stat
from pathlib import Path
from typing import BinaryIO

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SIZE = 1_000_000  # 1 MB
_BINARY_SNIFF_BYTES = 512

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


def read_text(path: Path, *, max_size: int = _DEFAULT_MAX_SIZE) -> str | None:
    """Read a file as UTF-8 text.

    Returns None for binary files, oversized files, unreadable files, and
    anything that is not a regular file — a symlink included, which is never
    followed. Binary detection: checks for null bytes in the first 512 bytes.

    Oversized files are rejected by the ``lstat()`` size guard before any
    handle is opened. A binary file within the size limit is rejected after
    reading at most the leading sniff window — its remainder is never read.
    """
    try:
        info = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > max_size:
        logger.debug("Skipping oversized file: %s", path)
        return None
    fh = _open_no_follow(path)
    if fh is None:
        return None
    try:
        with fh:
            head = fh.read(_BINARY_SNIFF_BYTES)
            if b"\x00" in head:
                return None  # binary file — bail before reading the rest
            buf = bytearray(head)
            buf += fh.read()
        return buf.decode("utf-8", errors="replace")
    except OSError:
        return None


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
