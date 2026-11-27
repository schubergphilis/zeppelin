"""Tests for shared file-reading utilities.

Spec: openspec/specs/shared-fileutil/spec.md
     openspec/specs/performance/spec.md
"""

import os
import stat
import struct
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from tests import binary_samples
from zeppelin import fileutil
from zeppelin.fileutil import (
    BINARY,
    TOO_LARGE,
    UNREADABLE,
    decode,
    is_regular_file,
    line_index,
    line_number,
    open_regular,
    read_text,
    record_unread,
)

SAMPLE = 'server = "db01"\r\nowner = "Jan de Vries"\r\ntoken = "abc"\r\n'

# Prose with spaces and line ends, per script, for UTF-16 without a byte order mark.
PROSE = {
    "english": "The password was changed on 12 March.\r\nRegards, the service desk.\r\n",
    "dutch": "Uw aanvraag is ontvangen; het één-loket-bureau belt u terug.\r\n",
    "russian": "Уважаемый клиент, ваш пароль был изменён 12 марта.\r\n",
    "greek": "Αγαπητέ κύριε Παπαδόπουλε, ο κωδικός σας άλλαξε.\r\n",  # noqa: RUF001
    "arabic": "عزيزي المستخدم، تم تغيير كلمة المرور في 12 مارس.\r\n",
    "hindi": "प्रिय उपयोगकर्ता, आपका पासवर्ड 12 मार्च को बदल दिया गया था।\r\n",
    "thai": "เรียนผู้ใช้ รหัสผ่านของคุณถูกเปลี่ยนเมื่อวันที่ 12 มีนาคม\r\n",
    "korean": "고객님께, 비밀번호가 3월 12일에 변경되었습니다. 고객센터로 가 주세요.\r\n",
    "emoji": "deploy ok 🚀🚀 token rotated ✅\r\n",
}
CHINESE_PROSE = (
    "尊敬的用户您的密码已于三月十二日更改如有疑问请联系客服中心一开始最重要的是确认账户信息\n"
)
JAPANESE_PROSE = (
    "お客様各位　パスワードは３月１２日に変更されました。ご不明な点はサポートまで。\r\n"
)
# No character of it has a NUL byte in UTF-16, and it has no line end.
NO_NUL_PROSE = "尊敬的用户您的密码已于三月十二日更改如有疑问请联系客服中心" * 12
CHINESE_CSV = "张伟,北京市朝阳区建国路88号,13800138000,zhang.wei@example.com\r\n"
JAPANESE_CSV = "山田太郎,東京都千代田区丸の内1-1,090-1234-5678,yamada@example.com\r\n"
BYTE_ORDERS = ("utf-16-le", "utf-16-be")


def _read(tmp_path: Path, data: bytes, name: str = "sample.dat") -> str | None:
    path = tmp_path / name
    path.write_bytes(data)
    return read_text(path, max_size=50_000_000)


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


class TestEncodings:
    """Requirement: utf8-text-reading (encodings other than plain UTF-8)"""

    @pytest.mark.parametrize("byte_order", ["utf-16-le", "utf-16-be"])
    def test_utf16_with_byte_order_mark(self, tmp_path, byte_order):
        """Scenario: UTF-16 with a byte order mark"""
        mark = "\ufeff".encode(byte_order)
        text = _read(tmp_path, mark + SAMPLE.encode(byte_order))
        assert text == SAMPLE
        assert text.splitlines()[2] == 'token = "abc"'

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_utf16_without_byte_order_mark(self, tmp_path, byte_order):
        """Scenario: UTF-16 without a byte order mark"""
        assert _read(tmp_path, SAMPLE.encode(byte_order)) == SAMPLE

    @pytest.mark.parametrize("byte_order", ["utf-32-le", "utf-32-be"])
    def test_utf32_with_byte_order_mark(self, tmp_path, byte_order):
        """Scenario: UTF-32 with a byte order mark"""
        mark = "\ufeff".encode(byte_order)
        assert _read(tmp_path, mark + SAMPLE.encode(byte_order)) == SAMPLE

    def test_utf32_mark_is_not_taken_for_the_utf16_mark(self, tmp_path):
        """The UTF-32 LE mark starts with the bytes of the UTF-16 LE mark."""
        assert _read(tmp_path, "a\n".encode("utf-32")) == "a\n"

    def test_utf8_byte_order_mark_is_left_out(self, tmp_path):
        """Scenario: UTF-8 byte order mark is left out"""
        assert _read(tmp_path, b"\xef\xbb\xbfkey=value\n") == "key=value\n"

    def test_stray_nul_becomes_a_space(self, tmp_path):
        """Scenario: a stray NUL byte becomes a space"""
        assert _read(tmp_path, b"ab\x00cd") == "ab cd"

    def test_nul_beyond_the_sniffed_bytes_becomes_a_space(self, tmp_path):
        """Scenario: NUL bytes beyond the sniffed bytes become spaces"""
        data = b"a" * 20000 + b"\x00" + b"b" * 10
        text = _read(tmp_path, data)
        assert text == "a" * 20000 + " " + "b" * 10

    def test_character_outside_the_basic_plane_counts_once(self, tmp_path):
        """Scenario: characters outside the basic plane count once"""
        text = _read(tmp_path, "ok 🚀 done\r\n".encode("utf-16"))
        assert text == "ok 🚀 done\r\n"
        assert len(text) == len("ok ") + 1 + len(" done\r\n")

    def test_truncated_utf16_gets_a_replacement_character(self, tmp_path):
        text = _read(tmp_path, "abc".encode("utf-16") + b"d")
        assert text == "abc\ufffd"

    def test_latin1_is_read_as_utf8_with_replacement(self, tmp_path):
        text = _read(tmp_path, "één loket\n".encode("latin-1"))
        assert text == "\ufffd\ufffdn loket\n"


class TestBinaryDetection:
    """Requirement: binary-detection"""

    def test_text_with_three_control_bytes_in_front(self, tmp_path):
        """Scenario: null byte in first 512 bytes"""
        assert _read(tmp_path, b"\x00\x01\x02" + b"text content") == " \x01\x02text content"

    def test_null_byte_at_position_511(self, tmp_path):
        """Scenario: null byte at position 511"""
        body = b"x = 1\n" * 2000
        inside = body[:503] + b"\x00" * 9 + body[503:]
        assert inside[511] == 0 and inside[512] != 0
        assert _read(tmp_path, inside) is None
        beyond = body[:512] + b"\x00" * 9 + body[512:]
        assert _read(tmp_path, beyond) == (body[:512] + b" " * 9 + body[512:]).decode()

    def test_binary_detection_gate_is_the_first_512_bytes(self, tmp_path):
        """Scenario: null byte only after first 512 bytes"""
        assert _read(tmp_path, b"a" * 512 + b"\x00" * 5000) == "a" * 512 + " " * 5000

    def test_file_of_only_null_bytes(self, tmp_path):
        """Scenario: file consisting entirely of null bytes"""
        assert _read(tmp_path, b"\x00" * 100) is None
        assert _read(tmp_path, b"\x00" * 9) is None

    def test_eight_nul_bytes_are_text_nine_are_binary(self, tmp_path):
        """Scenario: eight NUL bytes are text, nine are binary"""
        body = b"x = 1\n" * 1700
        assert len(body) > 10000
        assert _read(tmp_path, b"\x00" * 8 + body) == " " * 8 + body.decode()
        assert _read(tmp_path, b"\x00" * 9 + body) is None

    def test_nul_bytes_beyond_the_sniff_window_do_not_count(self, tmp_path):
        """Scenario: NUL bytes beyond the first 8192 bytes do not count"""
        data = b"\x00" + b"a" * 8999 + b"\x00" * 1000
        assert _read(tmp_path, data) == " " + "a" * 8999 + " " * 1000

    def test_the_ninth_nul_at_the_window_end(self, tmp_path):
        """The window is bytes 0..8191: a ninth NUL at 8191 counts, at 8192 it does not."""
        head = b"\x00" * 8 + b"a" * 8183
        assert len(head) == 8191
        assert _read(tmp_path, head + b"\x00" + b"tail") is None
        assert _read(tmp_path, head + b"a\x00" + b"tail") is not None

    def test_real_binary_formats_are_binary(self, tmp_path):
        """Scenario: real binary formats are binary"""
        hidden = "contact: jan@devries.nl"
        samples = {
            "png": binary_samples.png(hidden),
            "zip": binary_samples.zip_archive(hidden),
            "sqlite": binary_samples.sqlite_database(tmp_path, hidden),
            "pyc": binary_samples.compiled_python(tmp_path, hidden),
            "gzip": binary_samples.gzip_stream(),
            "executable": Path(sys.executable).resolve().read_bytes()[:2_000_000],
        }
        assert len(samples["gzip"]) > 8192
        for name, data in samples.items():
            assert _read(tmp_path, data, f"sample.{name}") is None, name

    @pytest.mark.parametrize("script", sorted(PROSE))
    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_utf16_prose_without_a_mark(self, tmp_path, script, byte_order):
        """Scenario: UTF-16 text in a non-Latin script"""
        text = PROSE[script] * 20
        assert _read(tmp_path, text.encode(byte_order)) == text

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_directory_listing_with_box_characters(self, tmp_path, byte_order):
        """Scenario: UTF-16 text with some characters whose low byte is NUL"""
        text = "C:\\repo\r\n├───src\r\n│   ├───app\r\n│   └───lib\r\n└───docs\r\n" * 30
        assert _read(tmp_path, text.encode(byte_order)) == text

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_more_nul_low_bytes_than_nul_high_bytes(self, tmp_path, byte_order):
        """Scenario: more NUL low bytes than NUL high bytes"""
        text = (
            "┌" + "─" * 40 + "┐\r\n"
            "│ jan@devries.nl          0031 20 000 0000    │\r\n"
            "├" + "─" * 40 + "┤\r\n"
        ) * 12
        data = text.encode(byte_order)
        low_nuls = data[0::2] if byte_order == "utf-16-le" else data[1::2]
        high_nuls = data[1::2] if byte_order == "utf-16-le" else data[0::2]
        assert low_nuls.count(0) > high_nuls.count(0)
        assert _read(tmp_path, data) == text

    @pytest.mark.parametrize("prose", [CHINESE_PROSE, JAPANESE_PROSE])
    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_chinese_or_japanese_prose_without_a_mark_is_binary(self, tmp_path, prose, byte_order):
        """Scenario: Chinese prose without a byte order mark is binary"""
        text = prose * 40
        assert _read(tmp_path, text.encode(byte_order)) is None
        assert _read(tmp_path, "\ufeff".encode(byte_order) + text.encode(byte_order)) == text

    @pytest.mark.parametrize("row", [CHINESE_CSV, JAPANESE_CSV])
    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_chinese_text_with_ascii_structure(self, tmp_path, row, byte_order):
        """Scenario: Chinese text with ASCII structure is recognised"""
        text = row * 50
        assert _read(tmp_path, text.encode(byte_order)) == text

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_utf16_whose_first_512_bytes_hold_no_nul(self, tmp_path, byte_order):
        """Scenario: UTF-16 text whose first 512 bytes hold no NUL byte"""
        text = NO_NUL_PROSE[:340] + "\r\ncontact=jan@devries.nl\r\nbsn=123456782\r\n" * 4
        data = text.encode(byte_order)
        assert 0 not in data[:512]
        assert _read(tmp_path, data) == text

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_prose_whose_first_512_bytes_hold_no_nul_is_read_as_utf8(self, tmp_path, byte_order):
        """Scenario: Chinese prose with no NUL byte among its first 512 bytes"""
        text = NO_NUL_PROSE + "\n" + NO_NUL_PROSE
        data = text.encode(byte_order)
        assert 0 not in data[:512] and data.count(0) > 0
        misread = _read(tmp_path, data)
        assert misread is not None
        assert misread != text

    def test_utf8_text_before_16_bit_data_stays_utf8(self, tmp_path):
        """Text read as UTF-8 before is not taken for UTF-16 because of what follows it."""
        header = b"# format: counters\n" * 40
        assert len(header) > 512
        counters = struct.pack("<400H", *range(400))
        text = _read(tmp_path, header + counters)
        assert text is not None
        assert text.startswith(header.decode())

    def test_utf8_byte_order_mark_makes_a_file_text(self, tmp_path):
        """Scenario: UTF-8 byte order mark makes a file text"""
        data = b"\xef\xbb\xbf" + b"key=value\x00" * 20
        assert data[:512].count(0) == 20
        assert _read(tmp_path, data) == "key=value " * 20

    def test_stray_nul_at_an_odd_position_is_not_utf16(self, tmp_path):
        """Scenario: text with a stray NUL at an odd position is not UTF-16"""
        assert _read(tmp_path, b"abc\x00defghijklmn") == "abc defghijklmn"

    def test_16_bit_binary_data_is_not_utf16(self, tmp_path):
        """Scenario: 16-bit binary data is not UTF-16"""
        assert _read(tmp_path, struct.pack("<200H", *range(200))) is None

    def test_nul_separated_strings_are_not_utf16(self, tmp_path):
        """Scenario: NUL-separated strings are not UTF-16"""
        data = b"".join(b"KEY%02d=value\x00" % index for index in range(40))
        assert set(data[1::2]) >= {0} and 0 not in data[0::2]
        assert _read(tmp_path, data) is None

    def test_nul_separated_strings_at_mixed_positions_are_binary(self, tmp_path):
        data = b"\x00".join(b"KEY%d=value%d" % (index, index) for index in range(40))
        assert _read(tmp_path, data) is None

    @pytest.mark.parametrize("byte_order", ["utf-32-le", "utf-32-be"])
    def test_utf32_without_a_mark_is_binary(self, tmp_path, byte_order):
        """Scenario: UTF-32 without a byte order mark is binary"""
        assert _read(tmp_path, (SAMPLE * 5).encode(byte_order)) is None

    @pytest.mark.parametrize("byte_order", BYTE_ORDERS)
    def test_short_utf16_file_without_a_mark(self, tmp_path, byte_order):
        """Scenario: a short UTF-16 file without a byte order mark"""
        assert _read(tmp_path, "hello".encode(byte_order)) == "hello"

    def test_a_single_nul_byte_is_text(self, tmp_path):
        assert _read(tmp_path, b"\x00") == " "

    def test_surrogate_pair_cut_by_the_window_end(self, tmp_path):
        """A pair that straddles byte 8192 does not make UTF-16 text binary."""
        text = "a" * 4095 + "🚀" + " tail\r\n"
        data = text.encode("utf-16-le")
        assert data[8190:8192] == "🚀".encode("utf-16-le")[:2]
        assert _read(tmp_path, data) == text


class TestDecode:
    """Rule: one decoding for every re-read"""

    def test_decodes_utf16_like_read_text(self, tmp_path):
        data = SAMPLE.encode("utf-16")
        assert decode(data) == _read(tmp_path, data) == SAMPLE

    def test_binary_content_falls_back_to_utf8(self):
        data = binary_samples.png("line one\nline two")
        text = decode(data)
        assert "line one\nline two" in text
        assert "\x00" not in text


class TestRecordUnread:
    """The reasons read_text notes for the scan result's list of files not read."""

    def test_reasons(self, tmp_path):
        binary = tmp_path / "logo.png"
        binary.write_bytes(binary_samples.png())
        large = tmp_path / "large.txt"
        large.write_text("x" * 200)
        text = tmp_path / "notes.txt"
        text.write_text("hello")
        missing = tmp_path / "gone.txt"
        with record_unread() as noted:
            assert read_text(binary) is None
            assert read_text(large, max_size=100) is None
            assert read_text(text) == "hello"
            assert read_text(missing) is None
            assert read_text(tmp_path) is None
        assert noted == {
            binary: BINARY,
            large: TOO_LARGE,
            missing: UNREADABLE,
            tmp_path: UNREADABLE,
        }

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
    def test_permission_denied_is_unreadable(self, tmp_path):
        locked = tmp_path / "locked.txt"
        locked.write_text("text")
        locked.chmod(0o000)
        try:
            with record_unread() as noted:
                assert read_text(locked) is None
        finally:
            locked.chmod(0o644)
        assert noted == {locked: UNREADABLE}

    def test_nothing_is_noted_outside_the_block(self, tmp_path):
        binary = tmp_path / "logo.png"
        binary.write_bytes(binary_samples.png())
        with record_unread() as noted:
            pass
        assert read_text(binary) is None
        assert noted == {}

    def test_blocks_nest_and_restore(self, tmp_path):
        first = tmp_path / "a.png"
        second = tmp_path / "b.png"
        for path in (first, second):
            path.write_bytes(binary_samples.png())
        with record_unread() as outer:
            with record_unread() as inner:
                read_text(first)
            read_text(second)
        assert inner == {first: BINARY}
        assert outer == {second: BINARY}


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
    8192-byte sniff window — the unbounded fh.read() must never be called.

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

        A 16 MB binary file must cause read_text to call fh.read(8192) exactly
        once and never invoke the unbounded fh.read().
        """
        raw_bytes = binary_samples.png() + b"\x42" * 16_000_000

        f = tmp_path / "large_binary.bin"
        f.write_bytes(raw_bytes)

        spy_handle_cls, read_calls = self._spy_open(raw_bytes)

        real_open = fileutil._open_no_follow

        def patched_open(self_path):
            if self_path == f:
                return spy_handle_cls()
            return real_open(self_path)

        with patch.object(fileutil, "_open_no_follow", patched_open):
            result = read_text(f, max_size=20_000_000)

        assert result is None  # binary file correctly rejected

        assert read_calls == [8192], f"Expected one read(8192) call, got: {read_calls}"

        # Must NOT have called the unbounded read (n == -1)
        assert -1 not in read_calls, (
            "Unbounded fh.read() was called — binary file was fully loaded"
        )

    def test_text_file_calls_both_reads(self, tmp_path):
        """A text file calls both read(8192) and fh.read().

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
        # Both reads occurred: sniff (8192) and then full body (-1)
        assert 8192 in read_calls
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
