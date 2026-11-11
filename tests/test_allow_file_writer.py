"""The shared ``.zeppelin-allow`` writer must round-trip every string.

``zeppelin baseline`` and the TUI allow-list dialog both append ``[[allow]]``
entries through :func:`zeppelin.allow_entries.append_allow_entries`. A value
the writer cannot represent turns the whole allow file into invalid TOML:
the next scan rejects the file, so every entry in it — including earlier
hand-written ones — stops applying.

Values that reach the writer in practice and break a naive escaper:

- multi-line ``private-key`` matches (the PEM block, newlines included),
  with LF or CRLF line endings
- ``binary-keystore`` matches, which are the file path itself and so can
  contain any character a file name can (control characters, quotes,
  backslashes)
- custom or third-party ``rule_id`` values containing a double quote
"""

from __future__ import annotations

import random
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner

from zeppelin.cli import EXIT_CODES, main
from zeppelin.models import TLPLevel

# Synthetic PEM block: the body is base64 of the alphabet, not a real key.
_PEM_BODY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2"
_PEM_LINES = [
    "-----BEGIN RSA PRIVATE KEY-----",
    _PEM_BODY,
    _PEM_BODY,
    _PEM_BODY,
    "-----END RSA PRIVATE KEY-----",
]

_CONFIG = '[plugins]\nenabled = ["secrets_regex"]\n'

# Every character TOML 1.0 forbids unescaped in a basic string (all C0
# controls except tab, plus DEL), and the ones that need escaping anyway.
_CONTROL_CHARS = [chr(c) for c in range(0x20)] + ["\x7f"]

_AWKWARD_VALUES = [
    "",
    'say "hello"',
    "C:\\Users\\jan\\key.pem",
    "trailing backslash \\",
    '\\"',
    "\\n is not a newline",
    "\\u0041 is not an A",
    "line one\nline two",
    "crlf\r\nline",
    "bare\rreturn",
    "tab\there",
    "nul\x00byte",
    "bell\x07 escape\x1b unit-sep\x1f del\x7f",
    "line separator\u2028paragraph separator\u2029",
    "emoji \U0001f512 and \u00e9\u00e8 and \u4e2d\u6587",
    "next-line\x85 nbsp\xa0 bom\ufeff",
    "'single' and '''triple''' quotes",
    '"""triple double"""',
    "# not a comment",
    "[[allow]]",
    'match = "injected"\nreason = "nope"',
    "".join(_CONTROL_CHARS),
]


def _write_repo(root: Path, *, newline: str = "\n") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".zeppelin.toml").write_text(_CONFIG, encoding="utf-8")
    key = root / "id_rsa.txt"
    key.write_bytes((newline.join(_PEM_LINES) + newline).encode("utf-8"))
    return root


def _baseline(root: Path, reason: str = "onboarding") -> None:
    result = CliRunner().invoke(main, ["baseline", str(root), "--reason", reason])
    assert result.exit_code == 0, result.output


def _parse_allow(root: Path) -> list[dict]:
    with open(root / ".zeppelin-allow", "rb") as f:
        return tomllib.load(f)["allow"]


def _scan_exit_code(root: Path) -> tuple[int, str]:
    result = CliRunner().invoke(main, ["scan", str(root), "--no-cache"])
    return result.exit_code, result.output


# ---------------------------------------------------------------------------
# baseline through the real CLI entry point (no mocked scanner)
# ---------------------------------------------------------------------------


class TestBaselineRoundTrip:
    @pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
    def test_pem_private_key_baseline_parses_and_allows(self, tmp_path, newline):
        """A multi-line private-key match round-trips and the rescan is GREEN."""
        root = _write_repo(tmp_path / "repo", newline=newline)

        code, _ = _scan_exit_code(root)
        assert code == EXIT_CODES[TLPLevel.RED], "precondition: the synthetic PEM is detected"

        _baseline(root)

        entries = _parse_allow(root)
        assert len(entries) == 1
        assert entries[0]["rule_id"] == "private-key"
        assert entries[0]["match"].startswith("-----BEGIN RSA PRIVATE KEY-----" + newline)
        assert newline + _PEM_BODY + newline in entries[0]["match"]
        assert entries[0]["reason"] == "onboarding"
        assert "path" not in entries[0]

        code, output = _scan_exit_code(root)
        assert "Failed to parse" not in output
        assert code == EXIT_CODES[TLPLevel.GREEN], output

    def test_baseline_does_not_break_existing_hand_written_entries(self, tmp_path):
        """Appending to an existing file keeps every earlier entry parseable."""
        root = _write_repo(tmp_path / "repo")
        (root / ".zeppelin-allow").write_text(
            '# hand-written\n[[allow]]\nrule_id = "email"\nmatch = "jan@example.com"\n'
            'reason = "Synthetic test address"\n',
            encoding="utf-8",
        )

        _baseline(root)

        entries = _parse_allow(root)
        assert [e["rule_id"] for e in entries] == ["email", "private-key"]
        assert entries[0]["match"] == "jan@example.com"

    def test_baseline_twice_does_not_duplicate(self, tmp_path):
        """A second baseline sees the multi-line entry and adds nothing."""
        root = _write_repo(tmp_path / "repo", newline="\r\n")
        _baseline(root, reason="first")
        first = (root / ".zeppelin-allow").read_bytes()

        result = CliRunner().invoke(main, ["baseline", str(root), "--reason", "second"])
        assert result.exit_code == 0, result.output
        assert "No new findings" in result.output

        assert (root / ".zeppelin-allow").read_bytes() == first
        assert len(_parse_allow(root)) == 1

    @pytest.mark.parametrize(
        "name",
        ["ctrl\x01char.jks", "new\nline.p12", 'quote"and\\backslash.pfx', "del\x7fchar.keystore"],
        ids=["c0-control", "newline", "quote-backslash", "del"],
    )
    def test_keystore_file_name_round_trips(self, tmp_path, name):
        """binary-keystore uses the file path as the match; odd names must survive."""
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".zeppelin.toml").write_text(_CONFIG, encoding="utf-8")
        (root / name).write_bytes(b"\x00\x01binary keystore placeholder")

        _baseline(root)

        entries = _parse_allow(root)
        assert [(e["rule_id"], e["match"]) for e in entries] == [("binary-keystore", name)]

        code, output = _scan_exit_code(root)
        assert "Failed to parse" not in output
        assert code == EXIT_CODES[TLPLevel.GREEN], output

    def test_malformed_hand_written_entry_does_not_count_as_covered(self, tmp_path):
        """An entry the scanner ignores must not stop baseline from adding one.

        ``match = 123456782`` (an unquoted integer) never equals a finding's
        string match, so the scanner does not apply it. Baseline must still
        write a proper entry, or the finding stays active after onboarding.
        """
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["regex_pii"]\n', encoding="utf-8"
        )
        (root / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        (root / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = 123456782\nreason = "hand-written"\n',
            encoding="utf-8",
        )

        result = CliRunner().invoke(main, ["baseline", str(root), "--reason", "onboarding"])
        assert result.exit_code == 0, result.output
        assert "Added 1 entries" in result.output

        entries = _parse_allow(root)
        assert entries[-1] == {"rule_id": "bsn", "match": "123456782", "reason": "onboarding"}

        code, output = _scan_exit_code(root)
        assert code == EXIT_CODES[TLPLevel.GREEN], output

    @pytest.mark.parametrize(
        "existing",
        [
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n',
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = ""\n',
        ],
        ids=["no-reason", "empty-reason"],
    )
    def test_entry_without_reason_does_not_count_as_covered(self, tmp_path, existing):
        """The scanner skips an entry without a reason, so baseline must add one.

        The reason is mandatory: the scanner drops such an entry as invalid.
        Counting its (rule_id, match) as already present would leave the
        finding active after onboarding.
        """
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["regex_pii"]\n', encoding="utf-8"
        )
        (root / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        (root / ".zeppelin-allow").write_text(existing, encoding="utf-8")

        result = CliRunner().invoke(main, ["baseline", str(root), "--reason", "onboarding"])
        assert result.exit_code == 0, result.output
        assert "Added 1 entries" in result.output

        entries = _parse_allow(root)
        assert entries[-1] == {"rule_id": "bsn", "match": "123456782", "reason": "onboarding"}

        code, output = _scan_exit_code(root)
        assert "1 accepted" in output
        assert code == EXIT_CODES[TLPLevel.GREEN], output


# ---------------------------------------------------------------------------
# Shared writer and escaper
# ---------------------------------------------------------------------------


class TestEscapeTomlString:
    @pytest.mark.parametrize("value", _AWKWARD_VALUES)
    def test_awkward_value_round_trips(self, value):
        from zeppelin.allow_entries import escape_toml_string

        assert tomllib.loads(f"v = {escape_toml_string(value)}")["v"] == value

    @pytest.mark.parametrize("char", _CONTROL_CHARS, ids=lambda c: f"U+{ord(c):04X}")
    def test_every_control_character_round_trips(self, char):
        from zeppelin.allow_entries import escape_toml_string

        escaped = escape_toml_string(f"a{char}b")
        # The written form is a single line and holds no raw control character.
        assert all(ord(c) >= 0x20 and c != "\x7f" for c in escaped)
        assert tomllib.loads(f"v = {escaped}")["v"] == f"a{char}b"

    def test_short_forms_used_for_common_whitespace(self):
        from zeppelin.allow_entries import escape_toml_string

        assert escape_toml_string("a\nb\rc\td") == '"a\\nb\\rc\\td"'
        assert escape_toml_string("\x01\x7f") == '"\\u0001\\u007F"'

    def test_random_strings_round_trip(self):
        """Seeded fuzz over an alphabet weighted towards troublesome characters."""
        from zeppelin.allow_entries import escape_toml_string

        alphabet = [*_CONTROL_CHARS, '"', "\\", "'", "u", "0", "#", "=", "[", "]", " "]
        alphabet += ["\u2028", "\u2029", "\x85", "\xa0", "\ufeff", "\U0001f512", "\u00e9"]
        rng = random.Random(0x2E99E11)
        for _ in range(2000):
            value = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
            assert tomllib.loads(f"v = {escape_toml_string(value)}")["v"] == value, repr(value)


class TestAppendAllowEntries:
    def test_written_file_round_trips_every_field(self, tmp_path):
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        entries = [
            NewAllowEntry(rule_id=f'rule-"{i}"\\', match=value, reason=value, path=value or None)
            for i, value in enumerate(_AWKWARD_VALUES)
        ]
        append_allow_entries(allow_file, entries)

        parsed = tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"]
        assert len(parsed) == len(entries)
        for want, got in zip(entries, parsed, strict=True):
            assert got["rule_id"] == want.rule_id
            assert got["match"] == want.match
            assert got["reason"] == want.reason
            assert got.get("path") == want.path

    def test_rule_id_with_double_quote(self, tmp_path):
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entries(allow_file, [NewAllowEntry('gl-"custom"', "value", "reason")])
        parsed = tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"]
        assert parsed[0]["rule_id"] == 'gl-"custom"'

    def test_tui_wrapper_escapes_rule_id(self, tmp_path):
        """The TUI dialog's entry point goes through the same writer."""
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, 'gl-"custom"', "line\nvalue\x01", "reason", "src/")
        parsed = tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"]
        assert parsed == [
            {
                "rule_id": 'gl-"custom"',
                "match": "line\nvalue\x01",
                "reason": "reason",
                "path": "src/",
            }
        ]

    @pytest.mark.parametrize(
        "existing",
        [
            "",
            "# comment only, no trailing newline",
            '[[allow]]\nrule_id = "a"\nmatch = "b"\nreason = "c"',
            '[[allow]]\r\nrule_id = "a"\r\nmatch = "b"\r\nreason = "c"\r\n',
            '[[allow]]\nrule_id = "a"\nmatch = "b"\nreason = "c"\n\n\n',
        ],
        ids=["empty", "no-trailing-newline", "entry-no-newline", "crlf", "trailing-blank-lines"],
    )
    def test_appends_to_existing_content(self, tmp_path, existing):
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_bytes(existing.encode("utf-8"))
        append_allow_entries(allow_file, [NewAllowEntry("r", "m\nm", "why")])

        text = allow_file.read_bytes().decode("utf-8")
        assert text.startswith(existing)
        added = text[len(existing) :]
        # The file's own line ending is kept, so a CRLF file stays CRLF.
        if "\r\n" in existing:
            assert added.count("\n") == added.count("\r\n")
        else:
            assert "\r" not in added
        parsed = tomllib.loads(text)["allow"]
        assert parsed[-1] == {"rule_id": "r", "match": "m\nm", "reason": "why"}

    def test_no_entries_does_not_create_file(self, tmp_path):
        from zeppelin.allow_entries import append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entries(allow_file, [])
        assert not allow_file.exists()


class TestReadExistingKeys:
    def test_reads_back_what_the_writer_wrote(self, tmp_path):
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries, read_existing_keys

        allow_file = tmp_path / ".zeppelin-allow"
        values = ["a\r\nb", 'q"\\', "\x00\x7f"]
        append_allow_entries(allow_file, [NewAllowEntry("r", v, "why") for v in values])
        assert read_existing_keys(allow_file) == {("r", v) for v in values}

    def test_missing_file_is_empty(self, tmp_path):
        from zeppelin.allow_entries import read_existing_keys

        assert read_existing_keys(tmp_path / ".zeppelin-allow") == set()

    def test_unparseable_file_warns_and_is_empty(self, tmp_path, caplog):
        from zeppelin.allow_entries import read_existing_keys

        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text('[[allow]]\nmatch = "unterminated\n', encoding="utf-8")
        assert read_existing_keys(allow_file) == set()
        assert "will not be de-duplicated" in caplog.text


# ---------------------------------------------------------------------------
# Unencodable values
# ---------------------------------------------------------------------------


class TestUnencodableValue:
    def test_lone_surrogate_raises_and_leaves_file_unchanged(self, tmp_path):
        """No partial [[allow]] block when a later field cannot be encoded."""
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        original = b'[[allow]]\nrule_id = "a"\nmatch = "b"\nreason = "c"\n'
        allow_file.write_bytes(original)

        entries = [
            NewAllowEntry("ok", "fine", "first entry is encodable"),
            NewAllowEntry("bad", "fine", "reason with lone surrogate \udcff"),
        ]
        with pytest.raises(UnicodeEncodeError):
            append_allow_entries(allow_file, entries)
        assert allow_file.read_bytes() == original

    def test_lone_surrogate_does_not_create_file(self, tmp_path):
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        with pytest.raises(UnicodeEncodeError):
            append_allow_entries(allow_file, [NewAllowEntry("r", "bad\udcffname.jks", "x")])
        assert not allow_file.exists()


# ---------------------------------------------------------------------------
# Line separators: edit and remove must hit the right entry
# ---------------------------------------------------------------------------

# Characters str.splitlines() treats as line breaks but TOML does not.
_SPLITLINES_ONLY_BREAKS = ["\x85", "\u2028", "\u2029"]

_TRAP_NAME = "a{sep}[[allow]]{sep}.jks"


def _keystore_repo(root: Path, sep: str) -> Path:
    root.mkdir()
    (root / ".zeppelin.toml").write_text(_CONFIG, encoding="utf-8")
    for name in (_TRAP_NAME.format(sep=sep), "prod.jks", "test.jks"):
        (root / name).write_bytes(b"keystore placeholder")
    return root


def _raw_allow_file(root: Path, sep: str) -> Path:
    """A hand-written allow file holding the separator raw inside a value (legal TOML)."""
    allow_file = root / ".zeppelin-allow"
    blocks = [
        f'[[allow]]\nrule_id = "binary-keystore"\nmatch = "{name}"\nreason = "onboarding"\n'
        for name in (_TRAP_NAME.format(sep=sep), "prod.jks", "test.jks")
    ]
    allow_file.write_bytes("\n".join(blocks).encode("utf-8"))
    return allow_file


def _allow_by_match(root: Path) -> dict[str, str]:
    return {e["match"]: e["reason"] for e in _parse_allow(root)}


class TestLineSeparatorsInValues:
    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_writer_escapes_separator(self, sep):
        from zeppelin.allow_entries import escape_toml_string

        escaped = escape_toml_string(f"a{sep}b")
        assert sep not in escaped
        assert escaped == f'"a\\u{ord(sep):04X}b"'
        assert len(f"v = {escaped}".splitlines()) == 1

    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_baseline_then_remove_hits_the_right_entry(self, tmp_path, sep):
        from zeppelin.allow_entries import load_allow_entries, remove_entry

        root = _keystore_repo(tmp_path / "repo", sep)
        _baseline(root)
        assert sep not in (root / ".zeppelin-allow").read_text(encoding="utf-8")

        target = next(e for e in load_allow_entries(root) if e.match == "test.jks")
        remove_entry(target)
        assert set(_allow_by_match(root)) == {_TRAP_NAME.format(sep=sep), "prod.jks"}

    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_remove_entry_with_raw_separator_in_file(self, tmp_path, sep):
        from zeppelin.allow_entries import load_allow_entries, remove_entry

        root = _keystore_repo(tmp_path / "repo", sep)
        _raw_allow_file(root, sep)

        target = next(e for e in load_allow_entries(root) if e.match == "test.jks")
        remove_entry(target)
        assert set(_allow_by_match(root)) == {_TRAP_NAME.format(sep=sep), "prod.jks"}

    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_remove_entries_bulk_with_raw_separator_in_file(self, tmp_path, sep):
        from zeppelin.allow_entries import load_allow_entries, remove_entries_bulk

        root = _keystore_repo(tmp_path / "repo", sep)
        _raw_allow_file(root, sep)

        target = [e for e in load_allow_entries(root) if e.match == "test.jks"]
        remove_entries_bulk(target)
        assert set(_allow_by_match(root)) == {_TRAP_NAME.format(sep=sep), "prod.jks"}

    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_apply_removals_with_raw_separator_in_file(self, tmp_path, sep):
        from zeppelin.allow_entries import apply_removals, load_allow_entries

        root = _keystore_repo(tmp_path / "repo", sep)
        _raw_allow_file(root, sep)

        target = [e for e in load_allow_entries(root) if e.match == "test.jks"]
        result = apply_removals(target)
        assert [f.outcome.value for f in result.files] == ["rewritten"]
        assert set(_allow_by_match(root)) == {_TRAP_NAME.format(sep=sep), "prod.jks"}

    @pytest.mark.parametrize("raw", [False, True], ids=["written-by-baseline", "raw-in-file"])
    @pytest.mark.parametrize("sep", _SPLITLINES_ONLY_BREAKS, ids=lambda c: f"U+{ord(c):04X}")
    def test_edit_entry_reason_hits_the_right_entry(self, tmp_path, sep, raw):
        from zeppelin.allow_entries import edit_entry_reason, load_allow_entries

        root = _keystore_repo(tmp_path / "repo", sep)
        if raw:
            _raw_allow_file(root, sep)
        else:
            _baseline(root)

        target = next(e for e in load_allow_entries(root) if e.match == "test.jks")
        edit_entry_reason(target, "edited")
        assert _allow_by_match(root) == {
            _TRAP_NAME.format(sep=sep): "onboarding",
            "prod.jks": "onboarding",
            "test.jks": "edited",
        }
