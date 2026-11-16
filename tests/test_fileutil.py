"""Tests for shared file-reading utilities.

Spec: openspec/specs/shared-fileutil/spec.md
     openspec/specs/performance/spec.md
"""

import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from zeppelin import fileutil
from zeppelin.fileutil import is_regular_file, line_index, line_number, open_regular, read_text


class TestUtf8TextReading:
    """Requirement: utf8-text-reading"""

    def test_reads_utf8_file(self, tmp_path):
        """Scenario: valid UTF-8 file is read successfully"""
        f = tmp_path / "hello.txt"
        f.write_text("hello world", encoding="utf-8")
        assert read_text(f) == "hello world"

    def test_replaces_non_utf8_bytes(self, tmp_path):
        """Scenario: non-UTF-8 bytes are replaced"""
        f = tmp_path / "latin1.txt"
        f.write_bytes(b"caf\xe9 au lait")
        result = read_text(f)
        assert result is not None
        assert "caf" in result  # partial content preserved
        assert "\ufffd" in result  # replacement character for \xe9

    def test_empty_file_returns_empty_string(self, tmp_path):
        """Scenario: empty file returns empty string"""
        f = tmp_path / "empty.txt"
        f.write_text("", encoding="utf-8")
        assert read_text(f) == ""


class TestBinaryDetection:
    """Requirement: binary-detection"""

    def test_returns_none_for_binary_file(self, tmp_path):
        """Scenario: null byte in first 512 bytes"""
        f = tmp_path / "binary.bin"
        f.write_bytes(b"\x00\x01\x02\x03" + b"text content")
        assert read_text(f) is None

    def test_null_byte_at_position_511(self, tmp_path):
        """Scenario: null byte at position 511"""
        f = tmp_path / "edge_null.bin"
        f.write_bytes(b"a" * 511 + b"\x00" + b"more text")
        assert read_text(f) is None

    def test_binary_detection_only_checks_first_512_bytes(self, tmp_path):
        """Scenario: null byte only after first 512 bytes"""
        f = tmp_path / "late_null.txt"
        # null byte after first 512 bytes should NOT trigger binary detection
        f.write_bytes(b"a" * 512 + b"\x00")
        result = read_text(f)
        assert result is not None

    def test_file_of_only_null_bytes(self, tmp_path):
        """Scenario: file consisting entirely of null bytes"""
        f = tmp_path / "allnull.bin"
        f.write_bytes(b"\x00" * 100)
        assert read_text(f) is None


class TestSizeLimit:
    """Requirement: size-limit"""

    def test_file_at_max_size_is_accepted(self, tmp_path):
        """Scenario: file within size limit"""
        f = tmp_path / "edge.txt"
        f.write_text("x" * 100, encoding="utf-8")
        assert read_text(f, max_size=100) == "x" * 100

    def test_file_exceeding_max_size_is_rejected(self, tmp_path):
        """Scenario: file exceeding size limit"""
        f = tmp_path / "edge.txt"
        f.write_text("x" * 101, encoding="utf-8")
        assert read_text(f, max_size=100) is None

    def test_default_max_size_rejects_oversized(self, tmp_path):
        """Scenario: default size limit applies"""
        f = tmp_path / "big.txt"
        # Write 1_000_001 bytes — one byte over the 1 MB default
        f.write_bytes(b"x" * 1_000_001)
        assert read_text(f) is None

    def test_zero_max_size_rejects_non_empty(self, tmp_path):
        """Scenario: zero maximum size"""
        f = tmp_path / "tiny.txt"
        f.write_text("a", encoding="utf-8")
        assert read_text(f, max_size=0) is None


class TestGracefulFailure:
    """Requirement: graceful-failure"""

    def test_returns_none_for_missing_file(self, tmp_path):
        """Scenario: file does not exist"""
        assert read_text(tmp_path / "nonexistent.txt") is None

    def test_returns_none_for_permission_denied(self, tmp_path):
        """Scenario: permission denied"""
        f = tmp_path / "noperm.txt"
        f.write_text("secret", encoding="utf-8")
        f.chmod(0o000)
        try:
            assert read_text(f) is None
        finally:
            # Restore permissions so tmp_path cleanup succeeds
            f.chmod(stat.S_IRUSR | stat.S_IWUSR)

    def test_returns_none_for_directory(self, tmp_path):
        """Scenario: path is a directory"""
        d = tmp_path / "subdir"
        d.mkdir()
        assert read_text(d) is None


class TestNoFollowReading:
    """Requirement: no-follow-reading"""

    @pytest.fixture
    def outside(self, tmp_path: Path) -> Path:
        target = tmp_path / "outside" / "creds.txt"
        target.parent.mkdir()
        target.write_text("content outside the tree\n", encoding="utf-8")
        return target

    def test_symlink_to_file_outside_the_tree_is_not_read(self, tmp_path, outside):
        """Scenario: symlink to a regular file is not read"""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "notes.txt").symlink_to(outside)
        assert read_text(repo / "notes.txt") is None
        assert open_regular(repo / "notes.txt") is None
        assert not is_regular_file(repo / "notes.txt")

    def test_symlink_to_file_inside_the_tree_is_not_read(self, tmp_path):
        """Scenario: symlink to a regular file is not read (target in the same tree)"""
        (tmp_path / "real.txt").write_text("hello", encoding="utf-8")
        (tmp_path / "link.txt").symlink_to("real.txt")
        assert read_text(tmp_path / "link.txt") is None
        assert read_text(tmp_path / "real.txt") == "hello"

    def test_dangling_and_looping_symlinks_return_none(self, tmp_path):
        """Scenario: broken and looping symlinks do not raise"""
        (tmp_path / "dangling").symlink_to(tmp_path / "missing")
        (tmp_path / "loop_a").symlink_to("loop_b")
        (tmp_path / "loop_b").symlink_to("loop_a")
        for name in ("dangling", "loop_a"):
            assert read_text(tmp_path / name) is None
            assert open_regular(tmp_path / name) is None

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
    def test_fifo_is_not_opened_for_reading(self, tmp_path):
        """A FIFO returns None at once instead of blocking the reader."""
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        assert read_text(fifo) is None
        assert open_regular(fifo) is None

    def test_file_replaced_by_symlink_after_the_type_check_is_not_read(
        self, tmp_path, outside, monkeypatch
    ):
        """The open itself refuses a symlink, so a swap after lstat reads nothing."""
        if not hasattr(os, "O_NOFOLLOW"):
            pytest.skip("platform has no O_NOFOLLOW")
        path = tmp_path / "app.txt"
        path.write_text("hello", encoding="utf-8")
        real_lstat = Path.lstat

        def lstat_then_swap(self):
            info = real_lstat(self)
            if self == path:
                path.unlink()
                path.symlink_to(outside)
            return info

        monkeypatch.setattr(Path, "lstat", lstat_then_swap)
        assert read_text(path) is None

    def test_regular_file_opens(self, tmp_path):
        f = tmp_path / "a.txt"
        f.write_bytes(b"abc\n")
        fh = open_regular(f)
        assert fh is not None
        with fh:
            assert fh.read() == b"abc\n"


# ---------------------------------------------------------------------------
# Task 4.3 — Bounded binary read: spy on file-handle .read calls
# Spec: bounded-binary-read
# ---------------------------------------------------------------------------


class TestBoundedBinaryRead:
    """Requirement: bounded-binary-read (task 4.3).

    Assert that read_text bails on a binary file after reading at most the
    512-byte sniff window — the unbounded fh.read() must never be called.

    Strategy: monkeypatch the file opener to return a spy wrapper so we can
    record which arguments .read() was called with.
    """

    def _spy_open(self, raw_bytes: bytes):
        """Return a context-manager factory whose .read() calls are recorded."""
        calls: list = []

        class _SpyHandle:
            def read(self, n=-1):
                calls.append(n)
                if n == -1:
                    # Full read — return everything
                    return raw_bytes
                return raw_bytes[:n]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

        return _SpyHandle, calls

    def test_binary_bails_after_sniff_no_full_read(self, tmp_path):
        """Scenario: large binary rejected without full read.

        A file with a null byte within the first 512 bytes and a body much
        larger than 512 bytes must cause read_text to call fh.read(512) exactly
        once and never invoke the unbounded fh.read().
        """
        null_in_head = b"\x41" * 100 + b"\x00" + b"\x41" * 411  # null at pos 100, total 512
        big_body = b"\x42" * 10_000  # 10 KB body after the head
        raw_bytes = null_in_head + big_body

        f = tmp_path / "large_binary.bin"
        f.write_bytes(raw_bytes)

        spy_handle_cls, read_calls = self._spy_open(raw_bytes)

        real_open = fileutil._open_no_follow

        def patched_open(self_path):
            if self_path == f:
                return spy_handle_cls()
            return real_open(self_path)

        with patch.object(fileutil, "_open_no_follow", patched_open):
            result = read_text(f)

        assert result is None  # binary file correctly rejected

        # Must have called read(512) exactly once
        assert 512 in read_calls, f"Expected read(512) call, got: {read_calls}"

        # Must NOT have called the unbounded read (n == -1)
        assert -1 not in read_calls, (
            "Unbounded fh.read() was called — binary file was fully loaded"
        )

    def test_text_file_calls_both_reads(self, tmp_path):
        """A text file (no null in first 512 bytes) calls both read(512) and fh.read().

        This validates that the spy infrastructure works correctly: for text files,
        the second (unbounded) read IS expected.
        """
        text_bytes = b"Hello world, no nulls here.\n" * 5

        f = tmp_path / "text.txt"
        f.write_bytes(text_bytes)

        spy_handle_cls, read_calls = self._spy_open(text_bytes)

        real_open = fileutil._open_no_follow

        def patched_open(self_path):
            if self_path == f:
                return spy_handle_cls()
            return real_open(self_path)

        with patch.object(fileutil, "_open_no_follow", patched_open):
            result = read_text(f)

        assert result is not None
        # Both reads occurred: sniff (512) and then full body (-1)
        assert 512 in read_calls
        assert -1 in read_calls


# ---------------------------------------------------------------------------
# Task 4.4 — read_text regression tests
# Spec: bounded-binary-read (regression scenarios)
# ---------------------------------------------------------------------------


class TestReadTextRegressions:
    """Requirement: bounded-binary-read regression scenarios (task 4.4)."""

    def test_text_file_decoded_byte_identically(self, tmp_path):
        """Scenario: text file decoded byte-identically.

        The new chunked implementation must produce the same decoded string
        as the old whole-file implementation:
          path.read_bytes().decode("utf-8", errors="replace")
        """
        content = "Hello world\nLine 2\nLine 3\n"
        f = tmp_path / "utf8.txt"
        f.write_text(content, encoding="utf-8")

        reference = f.read_bytes().decode("utf-8", errors="replace")
        result = read_text(f)
        assert result == reference

    def test_multibyte_utf8_straddling_512_boundary(self, tmp_path):
        """Multi-byte character straddling the 512-byte boundary decodes correctly.

        The 3-byte UTF-8 sequence for U+20AC (€) is split so that 1 byte falls
        in the sniff head and 2 bytes fall in the body. The combined bytearray
        must decode identically to reading the whole file at once.
        """
        # Build content where a 3-byte char (€ = 0xE2 0x82 0xAC) straddles pos 512.
        # 511 bytes of 'a' + €(3 bytes) + some trailing text = first byte at pos 511.
        prefix = b"a" * 511
        euro = "€".encode()  # b'\xe2\x82\xac'
        suffix = b"end of file\n"
        raw = prefix + euro + suffix
        assert len(prefix) == 511  # euro starts at 511; first byte in sniff, rest in body

        f = tmp_path / "multibyte.txt"
        f.write_bytes(raw)

        reference = raw.decode("utf-8", errors="replace")
        result = read_text(f)
        assert result == reference

    def test_oversized_file_returns_none_without_opening(self, tmp_path):
        """Scenario: oversized file rejected by size guard — no handle opened.

        We spy on the file opener to confirm it is never called for an oversized file.
        """
        f = tmp_path / "huge.bin"
        f.write_bytes(b"x" * 1_001)  # 1_001 bytes > max_size=1_000

        open_calls: list = []
        real_open = fileutil._open_no_follow

        def patched_open(self_path):
            open_calls.append(self_path)
            return real_open(self_path)

        with patch.object(fileutil, "_open_no_follow", patched_open):
            result = read_text(f, max_size=1_000)

        assert result is None
        assert f not in open_calls, "the file must NOT be opened when it is oversized"

    def test_oserror_returns_none(self, tmp_path):
        """Scenario: unreadable file (OSError on stat) returns None."""
        missing = tmp_path / "does_not_exist.txt"
        assert read_text(missing) is None

    def test_null_byte_exactly_at_position_511(self, tmp_path):
        """Scenario: null byte exactly at position 511 is detected.

        Position 511 is the last byte of the 512-byte sniff window (indices 0-511).
        """
        data = b"a" * 511 + b"\x00" + b"safe text afterwards"
        f = tmp_path / "edge.bin"
        f.write_bytes(data)
        assert read_text(f) is None


# ---------------------------------------------------------------------------
# Task 4.5 — line_number / line_index property tests
# Spec: line-offset-index
# ---------------------------------------------------------------------------


class TestLineIndexAndLineNumber:
    """Requirement: line-offset-index (task 4.5).

    Property: line_number(line_index(text), pos) == text[:pos].count("\\n") + 1
    for all valid (text, pos) pairs.
    """

    def _check(self, text: str, pos: int) -> None:
        """Assert the property holds for a given (text, pos)."""
        expected = text[:pos].count("\n") + 1
        actual = line_number(line_index(text), pos)
        assert actual == expected, f"text={text!r}, pos={pos}: expected {expected}, got {actual}"

    @pytest.mark.parametrize(
        "text,positions",
        [
            # Empty string — only pos=0 is valid
            ("", [0]),
            # Single line, no trailing newline
            ("hello", [0, 1, 3, 5]),
            # Two lines with trailing newline
            ("foo\nbar\n", [0, 3, 4, 7, 8]),
            # Position at EOF on a no-trailing-newline string
            ("abc\ndef", [0, 3, 4, 7]),
            # CRLF content — only \n is counted in both old and new
            ("line1\r\nline2\r\n", [0, 5, 6, 7, 12, 13, 14]),
            # Multi-line with blank lines
            ("a\n\nb\n\nc\n", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ],
    )
    def test_property_holds_for_multiple_texts(self, text, positions):
        """Scenario: helper matches prefix-count across positions."""
        for pos in positions:
            self._check(text, pos)

    def test_pos_zero_always_line_one(self):
        """pos=0 is always line 1, regardless of content."""
        for text in ["", "a", "\n", "abc\ndef\nghi"]:
            assert line_number(line_index(text), 0) == 1

    def test_pos_at_newline_char(self):
        """Position on a newline character — counted as the line the newline ends."""
        text = "foo\nbar"
        # pos=3 is the newline — text[:3] = "foo" has 0 newlines → line 1
        assert line_number(line_index(text), 3) == 1

    def test_pos_just_after_newline(self):
        """Position immediately after a newline is on the next line."""
        text = "foo\nbar"
        # pos=4 is the 'b' — text[:4] = "foo\n" has 1 newline → line 2
        assert line_number(line_index(text), 4) == 2

    def test_crlf_only_newline_counted(self):
        """CRLF: only \\n counts; \\r is an ordinary preceding character.

        Old implementation: text[:pos].count("\\n") + 1
        New implementation must match exactly — \\r has no special meaning here.
        """
        text = "a\r\nb\r\nc"
        # Newlines at pos 2 (\n after \r) and pos 5
        offsets = line_index(text)
        assert offsets == [2, 5]  # only \n positions
        self._check(text, 0)
        self._check(text, 2)
        self._check(text, 3)
        self._check(text, 5)
        self._check(text, 6)

    def test_no_trailing_newline_eof(self):
        """EOF position on text with no trailing newline."""
        text = "abc\ndef"
        # EOF pos = 7 = len(text); text[:7] = "abc\ndef" has 1 newline → line 2
        self._check(text, len(text))

    def test_empty_string_line_index_is_empty(self):
        """line_index of empty string is empty list."""
        assert line_index("") == []

    def test_no_newlines_line_index_is_empty(self):
        """A file with no newlines has an empty offset list."""
        assert line_index("hello world") == []

    def test_line_index_ascending(self):
        """Offsets returned by line_index are strictly ascending."""
        text = "a\nb\nc\n"
        offsets = line_index(text)
        assert offsets == sorted(offsets)
        assert offsets == [1, 3, 5]

    @pytest.mark.parametrize(
        "text",
        [
            "single line no newline",
            "a\nb",
            "\n\n\n",
            "a" * 300 + "\n" + "b" * 300,
        ],
    )
    def test_full_scan_all_positions(self, text: str):
        """Property holds for every position in 0..len(text) for several texts."""
        offsets = line_index(text)
        for pos in range(len(text) + 1):
            expected = text[:pos].count("\n") + 1
            actual = line_number(offsets, pos)
            assert actual == expected, f"Failed for {text!r} at pos={pos}"
