"""Shared file-reading utilities for Zeppelin plugins.

Provides consistent binary detection, size limits, and encoding handling
so that all file-reading plugins use the same logic.
"""

import bisect
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SIZE = 1_000_000  # 1 MB
_BINARY_SNIFF_BYTES = 512


def read_text(path: Path, *, max_size: int = _DEFAULT_MAX_SIZE) -> str | None:
    """Read a file as UTF-8 text.

    Returns None for binary files, oversized files, or unreadable files.
    Binary detection: checks for null bytes in the first 512 bytes.

    Oversized files are rejected by the ``stat()`` size guard before any
    handle is opened. A binary file within the size limit is rejected after
    reading at most the leading sniff window — its remainder is never read.
    """
    try:
        if path.stat().st_size > max_size:
            logger.debug("Skipping oversized file: %s", path)
            return None
        with path.open("rb") as fh:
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
