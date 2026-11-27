"""Real binary formats, built in memory, for tests of the text-or-binary decision.

Each builder takes the text to hide inside the file, so a test can assert that
a detector does not report a value that is plainly present in the bytes.
"""

import gzip
import io
import py_compile
import random
import sqlite3
import struct
import zipfile
import zlib
from pathlib import Path


def png(text: str = "", *, size: int = 64) -> bytes:
    """A valid PNG image with *text* in an uncompressed tEXt chunk."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    rows = b"".join(b"\x00" + random.Random(row).randbytes(size * 3) for row in range(size))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
        + chunk(b"tEXt", b"Comment\x00" + text.encode())
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def zip_archive(text: str = "") -> bytes:
    """A ZIP archive holding *text* as a stored (uncompressed) member."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("notes.txt", text)
    return buffer.getvalue()


def sqlite_database(tmp_path: Path, text: str = "") -> bytes:
    """A SQLite database with *text* in a row."""
    path = tmp_path / "sample.sqlite"
    connection = sqlite3.connect(path)
    connection.execute("create table notes (body text)")
    connection.execute("insert into notes values (?)", (text,))
    connection.commit()
    connection.close()
    data = path.read_bytes()
    path.unlink()
    return data


def compiled_python(tmp_path: Path, text: str = "") -> bytes:
    """A ``.pyc`` file whose constants hold *text*."""
    source = tmp_path / "sample_module.py"
    source.write_text(f"VALUE = {text!r}\n")
    compiled = tmp_path / "sample_module.pyc"
    py_compile.compile(str(source), cfile=str(compiled), doraise=True)
    data = compiled.read_bytes()
    source.unlink()
    compiled.unlink()
    return data


def gzip_stream(size: int = 200_000) -> bytes:
    """A gzip stream of *size* incompressible bytes, larger than the sniff window."""
    return gzip.compress(random.Random(7).randbytes(size), mtime=0)
