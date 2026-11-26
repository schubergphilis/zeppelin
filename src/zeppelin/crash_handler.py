"""Crash handler for unhandled exceptions in Zeppelin."""

from __future__ import annotations

import os
import platform
import sys
import tempfile
import traceback
from datetime import datetime
from pathlib import Path

from zeppelin.pathutil import terminal_safe


def _crash_dir() -> Path:
    """Return the crash file directory.

    Uses XDG_DATA_HOME on Linux/macOS and LOCALAPPDATA on Windows.
    """
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    else:
        xdg = os.environ.get("XDG_DATA_HOME", "")
        base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "zeppelin" / "crashes"


def _get_version() -> str:
    # Cannot fail: this module is part of the ``zeppelin`` package, so the
    # package's __init__ has already run, and it always binds __version__
    # (falling back to FALLBACK_VERSION when distribution metadata is absent).
    import zeppelin

    return zeppelin.__version__


def format_traceback(exc: BaseException, *, python_escapes: bool = False) -> str:
    """The traceback of *exc*, with everything it quotes made terminal-safe.

    An exception message quotes file names and scanned text. Every message and
    every line of a stack frame stays on a line of its own, so a line break in
    a message cannot start a line that reads as part of the report.
    ``python_escapes`` keeps Python's ``\\udcNN`` for a name that is not valid
    UTF-8 instead of the printable spelling.
    """
    chunks = traceback.format_exception(type(exc), exc, exc.__traceback__)
    if python_escapes:
        chunks = [c.encode("utf-8", "backslashreplace").decode("utf-8") for c in chunks]
    return "".join(_safe_chunk(chunk) for chunk in chunks)


def _safe_chunk(chunk: str) -> str:
    # format_exception returns one string per header, stack frame and message.
    if chunk.lstrip(" |").startswith('File "'):
        return "\n".join(terminal_safe(line) for line in chunk.split("\n"))
    body = chunk.strip("\n")
    start = chunk.find(body)
    return chunk[:start] + terminal_safe(body) + chunk[start + len(body) :]


def write_crash_file(exc: BaseException, context: str) -> Path:
    """Serialize traceback + metadata to a timestamped crash file, return its path."""
    timestamp = datetime.now().isoformat(timespec="seconds")
    safe_ts = timestamp.replace(":", "-")
    filename = f"crash_{safe_ts}.txt"

    platform_info = (
        f"{platform.system()} {platform.release()} / Python {platform.python_version()}"
    )
    tb = format_traceback(exc, python_escapes=True)

    content = (
        "Zeppelin Crash Report\n"
        "=====================\n"
        f"Time:     {timestamp}\n"
        f"Version:  {_get_version()}\n"
        f"Platform: {platform_info}\n"
        f"Context:  {context}\n"
        "\n"
        f"{tb}"
    )

    # Try primary crash dir; fall back to temp dir
    for crash_dir in (_crash_dir(), Path(tempfile.gettempdir())):
        try:
            crash_dir.mkdir(parents=True, exist_ok=True)
            crash_path = crash_dir / filename
            # A traceback can quote a file name that is not valid UTF-8; a
            # strict encode would make the crash handler itself crash.
            crash_path.write_text(content, encoding="utf-8", errors="backslashreplace")
            return crash_path
        except OSError:
            continue

    # Both directories failed — should never reach here in practice
    raise OSError("Could not write crash file to any location")


def handle_crash(exc: BaseException, context: str) -> None:
    """Write crash file and print a user-friendly message, then raise SystemExit(255).

    255 is outside the TLP exit codes (0/1/2): exit 1 would read as AMBER to a CI
    gate that tolerates AMBER, although the scan never finished.
    """
    try:
        crash_path = write_crash_file(exc, context)
        print(
            f"\nZeppelin encountered an unexpected error and had to exit.\n"
            f"A crash report was saved to: {crash_path}\n"
            f"\nNote: the crash report may contain file paths or code snippets from the scanned\n"
            f"repository. Review it for sensitive content before sharing.\n"
            f"\nPlease report this at https://github.com/schubergphilis/zeppelin/issues",
            file=sys.stderr,
        )
    except BaseException:
        print(format_traceback(exc), end="", file=sys.stderr)
    raise SystemExit(255)
