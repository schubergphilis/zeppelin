"""Shared file utilities for Zeppelin.

Provides consistent binary detection, size limits, and encoding handling
so that all file-reading plugins use the same logic, and the no-follow
reader and writer for the files Zeppelin keeps in a repository.
"""

import bisect
import codecs
import errno
import logging
import os
import re
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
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


# One wording for every command; completes "<path>: ..." and says what to do.
SYMLINK_REFUSED = (
    "it is a symbolic link, which is not followed; replace the link with a regular file"
)


class SymlinkedFileError(OSError):
    """One of Zeppelin's own files is a symlink: it is neither read nor written.

    ``.zeppelin.toml`` and ``.zeppelin-allow`` in a scanned repository are
    repository content, so a link there is chosen by whoever can commit. Its
    target may lie outside the repository, where reading it applies settings
    or allow entries nobody reviewed and writing it puts finding values in a
    place the repository picked.
    """

    def __init__(self) -> None:
        super().__init__(SYMLINK_REFUSED)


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


def _require_regular(mode: int, path: Path) -> None:
    """Raise an ``OSError`` that says what *path* is when *mode* is not a regular file's."""
    if stat.S_ISREG(mode):
        return
    if stat.S_ISDIR(mode):
        raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), str(path))
    if stat.S_ISFIFO(mode):
        what = "Is a FIFO"
    elif stat.S_ISSOCK(mode):
        what = "Is a socket"
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        what = "Is a device"
    else:
        what = "Not a regular file"
    raise OSError(errno.EINVAL, what, str(path))


def read_regular(path: Path, *, follow_symlinks: bool = False) -> bytes:
    """The bytes of the regular file at *path*, read without following a symlink.

    The raising counterpart of ``open_regular``, for ``.zeppelin.toml`` and
    ``.zeppelin-allow``: the caller has to say why a file was not used. Raises
    ``SymlinkedFileError`` when *path* is a symlink, whatever it points to,
    and another ``OSError`` when it is missing, unreadable or not a regular
    file; its ``strerror`` then says what the path is (a directory, a FIFO, a
    socket, a device). The type is decided on the opened descriptor and the
    open never blocks, so a FIFO with one of those names cannot hang a command.

    *follow_symlinks* is for the two files of the org directory, a path the
    operator names: a link there is followed, and its target has to be a
    regular file all the same.
    """
    flags = _OPEN_FLAGS
    if follow_symlinks:
        flags &= ~getattr(os, "O_NOFOLLOW", 0)
    elif path.is_symlink():
        raise SymlinkedFileError
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        # Replaced by a link after the check above: the open itself refused it.
        if not follow_symlinks and path.is_symlink():
            raise SymlinkedFileError from None
        try:
            mode = os.stat(path, follow_symlinks=follow_symlinks).st_mode
        except OSError:
            raise exc from None
        # A socket cannot be opened at all: say that, not the errno text.
        _require_regular(mode, path)
        raise
    try:
        _require_regular(os.fstat(fd).st_mode, path)
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        return fh.read()


def _overwrite(path: Path, data: bytes) -> None:
    """Write *data* over the file at *path* in place, then cut it to that length."""
    fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "r+b", buffering=0) as f:
        view = memoryview(data)
        while view:
            view = view[f.write(view) :]
        f.truncate()
        os.fsync(f.fileno())


def write_regular(path: Path, data: bytes) -> None:
    """Write *data* to the file at *path*, creating it if absent, never through a symlink.

    The one writer for ``.zeppelin.toml`` and ``.zeppelin-allow``.

    - A symlink at *path*, whatever it points to, is refused with
      ``SymlinkedFileError`` and nothing is written. Anything else there that
      is not a regular file (a directory, a FIFO, a socket) is refused with
      ``OSError`` and left in place.
    - An existing file that is not writable is refused with
      ``PermissionError``, as an in-place write would be.
    - A file with more than one hard link is written in place, so every
      name sees the new content (replacing it would silently detach this
      name from the others). Git does not record hard links, so one in a
      checkout was made on this machine and is not repository content. The
      old bytes are kept in memory and written back if the write fails
      part-way. That restore is best effort: it can itself fail (for example
      on a full disk), and a reader can see the partial content while it runs.
    - Otherwise the content goes to a temporary file next to *path*, which
      then replaces it atomically: readers see the old file or the complete
      new one, and a failure leaves the old file untouched and no temporary
      file behind. A rename replaces the directory entry itself, so a link
      put at *path* after the check above is replaced, not written through.
      The temporary file is created with ``open(..., "xb")`` (umask-derived
      mode); an existing file's mode is copied over.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise SymlinkedFileError
        _require_regular(info.st_mode, path)
        if not os.access(path, os.W_OK):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        if info.st_nlink > 1:
            old = read_regular(path)
            try:
                _overwrite(path, data)
            except BaseException:
                with suppress(OSError):
                    _overwrite(path, old)
                raise
            return
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        with open(tmp, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if info is not None:
            os.chmod(tmp, stat.S_IMODE(info.st_mode))
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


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
