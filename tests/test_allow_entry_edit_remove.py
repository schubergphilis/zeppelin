"""Editing and removing allow entries in files that use any valid TOML spelling.

The allow-list management screen edits reasons and removes entries through
``edit_entry_reason``, ``remove_entry`` and ``apply_removals``. A hand-written
``.zeppelin-allow`` is free to use single-quoted or multi-line strings, a
comment after a header, CRLF line endings or an inline array. Every case here
must end one of two ways: the right entry is changed and everything else is
kept byte for byte, or the edit is refused with a message and the file is
byte-identical. A file that no longer parses, or a different entry changed,
is the failure these tests exist to catch.

All values are synthetic placeholders.
"""

from __future__ import annotations

import asyncio
import random
import tomllib
from pathlib import Path

import pytest

from zeppelin.allow_entries import (
    AllowEntry,
    ApplyOutcome,
    apply_removals,
    edit_entry_reason,
    escape_toml_string,
    load_allow_entries,
    reason_edit_refusal,
    remove_entry,
)
from zeppelin.config import ZeppelinConfig
from zeppelin.models import ScanResult, TLPLevel

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_OLD = "Company name, not a person"
_NEW = "Reviewed: a placeholder organisation"

_A = "[[allow]]\nrule_id = 'rule-a'\nmatch = 'aaa'\nreason = 'first'\n"
_C = '[[allow]]\nrule_id = "rule-c"\nmatch = "ccc"\nreason = \'third\'\n'


def _write(root: Path, text: str | bytes, *, rel: str = ".zeppelin-allow") -> Path:
    allow_file = root / rel
    allow_file.parent.mkdir(parents=True, exist_ok=True)
    allow_file.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    return allow_file


def _parsed(allow_file: Path) -> list[dict]:
    """The entries a scan would read: the file must still be valid TOML."""
    return tomllib.loads(allow_file.read_bytes().decode("utf-8"))["allow"]


def _three(middle: str) -> str:
    return f"# Reviewed placeholders\n\n{_A}\n# Why the middle one is here\n{middle}\n{_C}"


def _entry(allow_file: Path, index: int, *, rule_id: str, match: str) -> AllowEntry:
    """An entry aimed at a position, for files the loader refuses to read."""
    return AllowEntry(
        rule_id=rule_id,
        match=match,
        reason="r",
        path=None,
        source_file=allow_file,
        source_file_rel=allow_file.name,
        index_in_file=index,
    )


# ---------------------------------------------------------------------------
# Replacing a reason, whatever string style it is written in
# ---------------------------------------------------------------------------

# (id, the text of the reason value as written in the file, what it parses to)
_REASON_STYLES = [
    ("basic", f'"{_OLD}"', _OLD),
    ("literal", f"'{_OLD}'", _OLD),
    ("literal-with-quote-and-hash", "'say \"no\" # not a comment'", 'say "no" # not a comment'),
    ("basic-with-escapes", '"a \\"b\\" \\\\ # not a comment"', 'a "b" \\ # not a comment'),
    ("multi-line-basic", '"""Company name,\nnot a person"""', "Company name,\nnot a person"),
    ("multi-line-literal", "'''Company name,\nnot a person'''", "Company name,\nnot a person"),
    (
        "multi-line-basic-trimmed",
        '"""\nCompany name, \\\n    not a person"""',
        "Company name, not a person",
    ),
    ("multi-line-basic-ending-in-quotes", '"""said "no""""', 'said "no"'),
    ("multi-line-literal-ending-in-quotes", "'''it's ''quoted'''''", "it's ''quoted''"),
    (
        "multi-line-basic-holding-a-blank-line-and-a-comment",
        '"""one\n\n# not a comment\ntwo"""',
        "one\n\n# not a comment\ntwo",
    ),
    ("empty-basic", '""', ""),
    ("empty-literal", "''", ""),
]

_KEY_SPELLINGS = ["reason = ", "reason=", "  reason   =\t", '"reason" = ', "'reason' = "]

_AWKWARD_REASONS = [
    'say "hi"',
    "back\\slash \\n is not a newline",
    "two\nlines\r\nand a third",
    "tab\there",
    "control \x00\x01\x1f\x7f characters",
    "it's '''literal''' and \"\"\"basic\"\"\"",
    "line separators \u0085\u2028\u2029 in a row",
    "caf\u00e9 \U0001f600",
    "# not a comment",
    "[[allow]]",
    " leading and trailing ",
]


class TestEditReasonStringStyles:
    @pytest.mark.parametrize(
        ("literal", "parsed"),
        [(literal, parsed) for _, literal, parsed in _REASON_STYLES],
        ids=[name for name, _, _ in _REASON_STYLES],
    )
    def test_reason_is_replaced_and_nothing_else_changes(self, tmp_path, literal, parsed):
        block = f"[[allow]]\nrule_id = 'rule-b'\nreason = {literal} # why\nmatch = 'bbb'\n"
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)
        assert entries[1].reason == parsed

        edit_entry_reason(entries[1], _NEW)

        after = allow_file.read_bytes().decode("utf-8")
        assert after == before.replace(f"reason = {literal} # why", f'reason = "{_NEW}" # why')
        assert [e["reason"] for e in _parsed(allow_file)] == ["first", _NEW, "third"]
        assert entries[1].reason == _NEW

    @pytest.mark.parametrize("key", _KEY_SPELLINGS)
    def test_key_spelling_is_kept(self, tmp_path, key):
        block = f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\n{key}'{_OLD}'\n"
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == before.replace(
            f"{key}'{_OLD}'", f'{key}"{_NEW}"'
        )
        assert _parsed(allow_file)[1]["reason"] == _NEW

    @pytest.mark.parametrize("new_reason", _AWKWARD_REASONS)
    @pytest.mark.parametrize(
        "literal",
        [f"'{_OLD}'", "'''Company name,\nnot a person'''", '"""Company name,\nnot a person"""'],
        ids=["literal", "multi-line-literal", "multi-line-basic"],
    )
    def test_any_new_reason_reads_back_exactly(self, tmp_path, literal, new_reason):
        block = f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = {literal}\n"
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], new_reason)

        assert _parsed(allow_file) == [
            {"rule_id": "rule-a", "match": "aaa", "reason": "first"},
            {"rule_id": "rule-b", "match": "bbb", "reason": new_reason},
            {"rule_id": "rule-c", "match": "ccc", "reason": "third"},
        ]
        assert allow_file.read_bytes().decode("utf-8") == before.replace(
            literal, escape_toml_string(new_reason)
        )

    def test_reason_shaped_line_inside_another_value_is_not_the_reason(self, tmp_path):
        """A multi-line ``match`` may hold a line that reads as a reason key."""
        block = (
            "[[allow]]\n"
            "rule_id = 'rule-b'\n"
            "match = '''\n"
            "reason = 'inside the match'\n"
            "'''\n"
            "reason = 'the real one'\n"
        )
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == before.replace(
            "'the real one'", f'"{_NEW}"'
        )
        assert _parsed(allow_file)[1] == {
            "rule_id": "rule-b",
            "match": "reason = 'inside the match'\n",
            "reason": _NEW,
        }

    def test_edit_twice_in_a_row(self, tmp_path):
        allow_file = _write(tmp_path, _three(f"[[allow]]\nrule_id='rule-b'\nreason='{_OLD}'\n"))
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], 'first "edit"')
        edit_entry_reason(entries[1], "second 'edit'")

        assert [e["reason"] for e in _parsed(allow_file)] == ["first", "second 'edit'", "third"]

    def test_unencodable_reason_leaves_the_file_unchanged(self, tmp_path):
        allow_file = _write(tmp_path, _three(f"[[allow]]\nrule_id='rule-b'\nreason='{_OLD}'\n"))
        before = allow_file.read_bytes()
        entries = load_allow_entries(tmp_path)

        with pytest.raises(ValueError):
            edit_entry_reason(entries[1], "lone surrogate \ud800")

        assert allow_file.read_bytes() == before
        assert entries[1].reason == _OLD


class TestInsertMissingReason:
    def test_inserted_after_the_last_key(self, tmp_path):
        block = "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\n"
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)
        assert entries[1].invalid is not None

        edit_entry_reason(entries[1], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == before.replace(
            "match = 'bbb'\n", f"match = 'bbb'\nreason = \"{_NEW}\"\n"
        )
        assert entries[1].invalid is None

    def test_last_key_is_a_multi_line_string(self, tmp_path):
        block = "[[allow]]\nrule_id = 'rule-b'\nmatch = '''\nbbb\n\n# not a comment\n'''\n"
        allow_file = _write(tmp_path, _three(block))
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)

        assert _parsed(allow_file)[1] == {
            "rule_id": "rule-b",
            "match": "bbb\n\n# not a comment\n",
            "reason": _NEW,
        }

    def test_entry_at_the_end_of_a_file_without_a_trailing_newline(self, tmp_path):
        allow_file = _write(tmp_path, f"{_A}\n[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == (
            f"{_A}\n[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = \"{_NEW}\""
        )

    def test_reason_that_would_land_in_a_sub_table_is_refused(self, tmp_path):
        block = "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\n[allow.meta]\nticket = 'none'\n"
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes()
        entries = load_allow_entries(tmp_path)

        refusal = reason_edit_refusal(entries[1]) or ""
        assert "it ends in a sub-table" in refusal
        assert "add a reason to entry 2 in .zeppelin-allow by hand" in refusal
        with pytest.raises(ValueError, match=r"entry 2 in \.zeppelin-allow by hand"):
            edit_entry_reason(entries[1], _NEW)
        assert allow_file.read_bytes() == before


# ---------------------------------------------------------------------------
# Locating the block: header spellings
# ---------------------------------------------------------------------------

_HEADERS = [
    "[[allow]] # legacy",
    "[[allow]]# legacy",
    "[[ allow ]]",
    "[[\tallow\t]]\t",
    "  [[allow]]",
    '[["allow"]]',
    "[['allow']]",
    "[[ allow ]] # [[allow]]",
]


def _headed(header: str) -> str:
    return (
        f"{header}\nrule_id = 'rule-a'\nmatch = 'aaa'\nreason = 'first'\n\n"
        "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'second'\n\n"
        f"{header}\nrule_id = 'rule-c'\nmatch = 'ccc'\nreason = 'third'\n"
    )


class TestHeaderSpellings:
    @pytest.mark.parametrize("header", _HEADERS)
    def test_removing_the_middle_entry_removes_the_middle_entry(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))
        entries = load_allow_entries(tmp_path)

        assert remove_entry(entries[1]) is False

        assert allow_file.read_bytes().decode("utf-8") == (
            f"{header}\nrule_id = 'rule-a'\nmatch = 'aaa'\nreason = 'first'\n\n"
            f"{header}\nrule_id = 'rule-c'\nmatch = 'ccc'\nreason = 'third'\n"
        )

    @pytest.mark.parametrize("header", _HEADERS)
    def test_removing_the_last_entry(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))
        entries = load_allow_entries(tmp_path)

        remove_entry(entries[2])

        assert [e["rule_id"] for e in _parsed(allow_file)] == ["rule-a", "rule-b"]

    @pytest.mark.parametrize("header", _HEADERS)
    def test_editing_the_last_entry_edits_the_last_entry(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[2], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == before.replace("'third'", f'"{_NEW}"')

    @pytest.mark.parametrize("header", _HEADERS)
    def test_bulk_removal(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))
        entries = load_allow_entries(tmp_path)

        result = apply_removals([entries[2], entries[0]])

        assert [file.outcome for file in result.files] == [ApplyOutcome.REWRITTEN]
        assert _parsed(allow_file) == [{"rule_id": "rule-b", "match": "bbb", "reason": "second"}]

    @pytest.mark.parametrize("header", _HEADERS)
    def test_removing_every_entry_deletes_the_file(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))

        result = apply_removals(load_allow_entries(tmp_path))

        assert [file.outcome for file in result.files] == [ApplyOutcome.DELETED]
        assert not allow_file.exists()


# ---------------------------------------------------------------------------
# Other valid layouts: they work, or they are refused and nothing is written
# ---------------------------------------------------------------------------


class TestLayoutsThatWork:
    def test_keys_in_another_order_with_extra_and_dotted_keys(self, tmp_path):
        block = (
            "[[allow]]\n"
            f"reason = '{_OLD}'\n"
            "meta.ticket = 'none'\n"
            "path = 'docs/'\n"
            "match = 'bbb'\n"
            "rule_id = 'rule-b'\n"
        )
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)
        assert allow_file.read_bytes().decode("utf-8") == before.replace(f"'{_OLD}'", f'"{_NEW}"')

        remove_entry(entries[1])
        assert [e["rule_id"] for e in _parsed(allow_file)] == ["rule-a", "rule-c"]

    def test_entry_with_a_sub_table(self, tmp_path):
        block = (
            f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = '{_OLD}'\n"
            "[allow.meta]\nticket = 'none'\n"
        )
        allow_file = _write(tmp_path, _three(block))
        before = allow_file.read_bytes().decode("utf-8")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)
        assert allow_file.read_bytes().decode("utf-8") == before.replace(f"'{_OLD}'", f'"{_NEW}"')

        remove_entry(entries[1])
        assert [e["rule_id"] for e in _parsed(allow_file)] == ["rule-a", "rule-c"]
        assert "ticket" not in allow_file.read_text(encoding="utf-8")

    def test_crlf_line_endings_are_kept(self, tmp_path):
        text = _three(f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = '{_OLD}'\n")
        allow_file = _write(tmp_path, text.replace("\n", "\r\n"))
        before = allow_file.read_bytes()
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)
        edited = before.replace(f"'{_OLD}'".encode(), f'"{_NEW}"'.encode())
        assert allow_file.read_bytes() == edited

        remove_entry(entries[0])
        after = allow_file.read_bytes()
        assert b"\n" not in after.replace(b"\r\n", b"")
        assert after == edited.replace(_A.replace("\n", "\r\n").encode() + b"\r\n", b"")

    def test_crlf_file_gets_a_crlf_reason_line(self, tmp_path):
        text = _three("[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\n")
        allow_file = _write(tmp_path, text.replace("\n", "\r\n"))
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[1], _NEW)

        assert f"match = 'bbb'\r\nreason = \"{_NEW}\"\r\n".encode() in allow_file.read_bytes()
        assert b"\n" not in allow_file.read_bytes().replace(b"\r\n", b"")

    def test_file_without_a_trailing_newline(self, tmp_path):
        text = _three(f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = '{_OLD}'\n")
        text = text.removesuffix("\n")
        allow_file = _write(tmp_path, text)
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[2], _NEW)
        assert allow_file.read_bytes().decode("utf-8") == text.removesuffix("'third'") + (
            f'"{_NEW}"'
        )

        remove_entry(entries[2])
        assert [e["rule_id"] for e in _parsed(allow_file)] == ["rule-a", "rule-b"]

    def test_duplicate_identical_entries_are_told_apart_by_position(self, tmp_path):
        twin = "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'twin'\n"
        allow_file = _write(tmp_path, f"{_A}\n{twin}\n{twin}\n{_C}")
        entries = load_allow_entries(tmp_path)

        edit_entry_reason(entries[2], _NEW)
        assert [e["reason"] for e in _parsed(allow_file)] == ["first", "twin", _NEW, "third"]

        remove_entry(entries[1])
        assert [e["reason"] for e in _parsed(allow_file)] == ["first", _NEW, "third"]
        edited_twin = twin.replace("'twin'", f'"{_NEW}"')
        assert allow_file.read_bytes().decode("utf-8") == f"{_A}\n{edited_twin}\n{_C}"

    def test_entry_in_a_nested_allow_file(self, tmp_path):
        root_file = _write(tmp_path, _A)
        nested = _write(
            tmp_path,
            _three(f"[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = '{_OLD}'\n"),
            rel="services/api/.zeppelin-allow",
        )
        root_before = root_file.read_bytes()
        entries = load_allow_entries(tmp_path)
        target = next(e for e in entries if e.rule_id == "rule-b")
        assert target.source_file == nested

        edit_entry_reason(target, _NEW)
        assert [e["reason"] for e in _parsed(nested)] == ["first", _NEW, "third"]

        remove_entry(target)
        assert [e["rule_id"] for e in _parsed(nested)] == ["rule-a", "rule-c"]
        assert root_file.read_bytes() == root_before

    def test_top_level_key_before_the_entries_makes_it_not_an_allow_file(self, tmp_path):
        """SPEC allow-file-recognition: none of its entries is loaded, so none is edited."""
        _write(tmp_path, f"schema = 1\n\n{_A}\n{_C}")

        assert load_allow_entries(tmp_path) == []


_INLINE = (
    "allow = [\n"
    "  { rule_id = 'rule-a', match = 'aaa', reason = 'first' },\n"
    "  { rule_id = 'rule-b', match = 'bbb', reason = 'second' },\n"
    "]\n"
)

_REFUSED_LAYOUTS = [
    ("inline-array", _INLINE),
    (
        "inline-array-on-one-line",
        "allow = [{rule_id='rule-a',match='aaa',reason='first'},"
        "{rule_id='rule-b',match='bbb',reason='second'}]\n",
    ),
    (
        "header-shaped-line-inside-a-string",
        "[[allow]]\nrule_id = 'rule-a'\nmatch = '''\n[[allow]]\n'''\nreason = 'first'\n\n"
        "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'second'\n",
    ),
    (
        "header-shaped-line-cancelled-by-an-unrecognised-header",
        "[[allow]]\nrule_id = 'rule-a'\nmatch = '''\n[[allow]]\n'''\nreason = 'first'\n\n"
        "[[\"\\u0061llow\"]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'second'\n",
    ),
    (
        "unrecognised-header",
        f"{_A}\n[[\"\\u0061llow\"]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'second'\n",
    ),
]


class TestLayoutsThatAreRefused:
    """Refused means: a message, and not one byte of the file changed."""

    @pytest.mark.parametrize(
        "text", [text for _, text in _REFUSED_LAYOUTS], ids=[name for name, _ in _REFUSED_LAYOUTS]
    )
    def test_edit_and_remove_refuse_and_leave_the_file_alone(self, tmp_path, text):
        allow_file = _write(tmp_path, text)
        before = allow_file.read_bytes()
        entries = load_allow_entries(tmp_path)
        assert [e.rule_id for e in entries] == ["rule-a", "rule-b"]

        for entry in entries:
            assert "[[allow]] block" in (reason_edit_refusal(entry) or "")
            with pytest.raises(ValueError, match=r"\.zeppelin-allow does not write every entry"):
                edit_entry_reason(entry, _NEW)
            with pytest.raises(ValueError, match=r"\.zeppelin-allow does not write every entry"):
                remove_entry(entry)
            assert entry.reason != _NEW

        result = apply_removals(entries)
        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert result.removed_entries == ()
        assert allow_file.read_bytes() == before

    @pytest.mark.parametrize("table", ["[settings]", "[[settings]]", "[settings.owner]"])
    def test_table_that_is_not_an_entry_after_the_entries_is_named(self, tmp_path, table):
        """Cutting the last entry's block would take the table with it."""
        allow_file = _write(tmp_path, f"{_A}\n{_C}")
        entries = load_allow_entries(tmp_path)
        # Added after loading: a file holding the table at load time is not an allow file.
        _write(tmp_path, f"{_A}\n{_C}\n{table}\nname = 'Exampleco'\n")
        before = allow_file.read_bytes()
        said = r"\.zeppelin-allow holds a table that is not an allow entry \(settings\)"

        for entry in entries:
            assert "(settings)" in (reason_edit_refusal(entry) or "")
            with pytest.raises(ValueError, match=said):
                edit_entry_reason(entry, _NEW)
            with pytest.raises(ValueError, match=said):
                remove_entry(entry)

        [outcome] = apply_removals(entries).files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert "not an allow entry (settings)" in outcome.detail
        assert allow_file.read_bytes() == before

    def test_twin_that_moved_into_the_position_is_not_taken_for_the_entry(self, tmp_path):
        """Two entries alike but for their reason; another editor deletes the first."""
        twin = "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\npath = 'docs/'\nreason = '{}'\n"
        allow_file = _write(tmp_path, f"{twin.format('one')}\n{twin.format('two')}")
        entries = load_allow_entries(tmp_path)
        allow_file.write_bytes(twin.format("two").encode())
        before = allow_file.read_bytes()

        assert "no longer has rule-b" in (reason_edit_refusal(entries[0]) or "")
        with pytest.raises(ValueError, match=r"no longer has rule-b / .* as entry 1"):
            edit_entry_reason(entries[0], _NEW)
        with pytest.raises(ValueError, match=r"no longer has rule-b / .* as entry 1"):
            remove_entry(entries[0])
        [outcome] = apply_removals([entries[0]]).files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert allow_file.read_bytes() == before

    def test_byte_order_mark(self, tmp_path):
        """The scanner cannot parse such a file either, so no entry is ever listed."""
        allow_file = _write(tmp_path, b"\xef\xbb\xbf" + _A.encode())
        before = allow_file.read_bytes()
        assert load_allow_entries(tmp_path) == []
        entry = _entry(allow_file, 0, rule_id="rule-a", match="aaa")

        assert "can no longer be parsed" in (reason_edit_refusal(entry) or "")
        with pytest.raises(ValueError, match="can no longer be parsed"):
            edit_entry_reason(entry, _NEW)
        with pytest.raises(ValueError, match="can no longer be parsed"):
            remove_entry(entry)
        assert apply_removals([entry]).removed_entries == ()
        assert allow_file.read_bytes() == before

    def test_file_that_is_not_utf8(self, tmp_path):
        allow_file = _write(tmp_path, _A.encode().replace(b"first", b"caf\xe9"))
        before = allow_file.read_bytes()
        entry = _entry(allow_file, 0, rule_id="rule-a", match="aaa")

        with pytest.raises(ValueError, match="can no longer be parsed"):
            edit_entry_reason(entry, _NEW)
        with pytest.raises(ValueError, match="can no longer be parsed"):
            remove_entry(entry)
        assert allow_file.read_bytes() == before

    def test_file_changed_since_it_was_loaded(self, tmp_path):
        allow_file = _write(tmp_path, f"{_A}\n{_C}")
        entries = load_allow_entries(tmp_path)
        allow_file.write_bytes(f"{_C}\n{_A}".encode())
        before = allow_file.read_bytes()

        with pytest.raises(ValueError, match=r"no longer has rule-a / .* as entry 1"):
            edit_entry_reason(entries[0], _NEW)
        with pytest.raises(ValueError, match=r"no longer has rule-a / .* as entry 1"):
            remove_entry(entries[0])
        assert allow_file.read_bytes() == before

    def test_file_that_is_gone(self, tmp_path):
        allow_file = _write(tmp_path, _A)
        [entry] = load_allow_entries(tmp_path)
        allow_file.unlink()

        with pytest.raises(ValueError, match="could not be read"):
            edit_entry_reason(entry, _NEW)
        with pytest.raises(ValueError, match="no longer exists"):
            remove_entry(entry)

    def test_bulk_removal_applies_the_files_it_can_and_names_the_one_it_cannot(self, tmp_path):
        good = _write(tmp_path, f"{_A}\n{_C}")
        refused = _write(tmp_path, _INLINE, rel="legacy/.zeppelin-allow")
        before = refused.read_bytes()
        entries = load_allow_entries(tmp_path)

        result = apply_removals(entries)

        assert not good.exists()
        assert refused.read_bytes() == before
        assert [file.path for file in result.deleted] == [good]
        [skipped] = result.skipped
        assert skipped.path == refused
        assert "[[allow]] block" in skipped.detail
        assert {e.source_file for e in result.removed_entries} == {good}


# ---------------------------------------------------------------------------
# Lines inside a multi-line string that read as comments or blank lines
# ---------------------------------------------------------------------------

_TAILED = (
    "[[allow]]\n"
    "rule_id = 'rule-a'\n"
    "{reason}"
    "match = '''\n"
    "placeholder-head\n"
    "\n"
    "# placeholder-middle\n"
    "# placeholder-tail-9f8e7d'''\n"
)
_TAILED_VALUE = "placeholder-head\n\n# placeholder-middle\n# placeholder-tail-9f8e7d"
_B = "[[allow]]\nrule_id = 'rule-b'\nmatch = 'bbb'\nreason = 'second'\n"

# What sits between the value's last line and the next header.
_BETWEEN = ["", "\n", "\n\n", "# About rule-b\n", "\n# About rule-b\n", "#\n\n# About rule-b\n"]


@pytest.mark.parametrize("between", _BETWEEN, ids=[repr(between) for between in _BETWEEN])
class TestCommentShapedLinesInsideAString:
    """The last line of a multi-line value may start with ``#``.

    Read by its prefix it is a comment: it then stays behind when its entry is
    removed, is cut when the entry below is removed, and a reason added to
    its entry lands inside the string.
    """

    def test_removing_the_entry_leaves_nothing_of_its_value(self, tmp_path, between):
        tailed = _TAILED.format(reason="reason = 'first'\n")
        allow_file = _write(tmp_path, tailed + between + _B)
        entries = load_allow_entries(tmp_path)
        assert entries[0].match == _TAILED_VALUE

        assert remove_entry(entries[0]) is False

        after = allow_file.read_bytes().decode("utf-8")
        assert "placeholder" not in after
        assert "rule-a" not in after
        assert after.endswith(_B)
        assert _parsed(allow_file) == [{"rule_id": "rule-b", "match": "bbb", "reason": "second"}]

    def test_removing_the_entry_below_keeps_the_value_whole(self, tmp_path, between):
        tailed = _TAILED.format(reason="reason = 'first'\n")
        allow_file = _write(tmp_path, tailed + between + _B)
        entries = load_allow_entries(tmp_path)

        assert remove_entry(entries[1]) is False

        after = allow_file.read_bytes().decode("utf-8")
        assert after.startswith(tailed)
        assert "rule-b" not in after
        assert _parsed(allow_file) == [
            {"rule_id": "rule-a", "match": _TAILED_VALUE, "reason": "first"}
        ]

    def test_adding_a_reason_puts_it_after_the_value(self, tmp_path, between):
        tailed = _TAILED.format(reason="")
        allow_file = _write(tmp_path, tailed + between + _B)
        entries = load_allow_entries(tmp_path)
        assert reason_edit_refusal(entries[0]) is None

        edit_entry_reason(entries[0], _NEW)

        assert allow_file.read_bytes().decode("utf-8") == (
            f'{tailed}reason = "{_NEW}"\n{between}{_B}'
        )
        assert _parsed(allow_file)[0] == {
            "rule_id": "rule-a",
            "match": _TAILED_VALUE,
            "reason": _NEW,
        }

    def test_bulk_removal_of_the_entry(self, tmp_path, between):
        tailed = _TAILED.format(reason="reason = 'first'\n")
        allow_file = _write(tmp_path, _B.replace("rule-b", "rule-0") + tailed + between + _B)
        entries = load_allow_entries(tmp_path)

        result = apply_removals([entries[1], entries[0]])

        assert [file.outcome for file in result.files] == [ApplyOutcome.REWRITTEN]
        after = allow_file.read_bytes().decode("utf-8")
        assert "placeholder" not in after
        assert after.endswith(_B)
        assert _parsed(allow_file) == [{"rule_id": "rule-b", "match": "bbb", "reason": "second"}]

    def test_value_above_the_first_entry_is_kept_whole(self, tmp_path, between):
        note = "note = '''\nplaceholder-head\n# placeholder-tail-9f8e7d'''\n"
        allow_file = _write(tmp_path, f"{between}{_B}\n{_C}")
        entries = load_allow_entries(tmp_path)
        # Added after loading: a file holding the key at load time is not an allow file.
        _write(tmp_path, f"{note}{between}{_B}\n{_C}")

        remove_entry(entries[0])

        after = allow_file.read_bytes().decode("utf-8")
        assert after.startswith(note)
        assert tomllib.loads(after) == {
            "note": "placeholder-head\n# placeholder-tail-9f8e7d",
            "allow": [{"rule_id": "rule-c", "match": "ccc", "reason": "third"}],
        }


# ---------------------------------------------------------------------------
# Positions after a removal
# ---------------------------------------------------------------------------


def _four() -> str:
    return "\n".join(
        f"[[allow]]\nrule_id = 'rule-{c}'\nmatch = '{c * 3}'\nreason = 'r'\n" for c in "abcd"
    )


class TestPositionsAfterRemoval:
    def test_entry_aimed_at_a_position_that_moved_is_refused(self, tmp_path):
        """Without renumbering, the second removal would cut the entry after it."""
        allow_file = _write(tmp_path, _four())
        entries = load_allow_entries(tmp_path)
        remove_entry(entries[1])
        before = allow_file.read_bytes()

        with pytest.raises(ValueError, match="no longer has rule-c"):
            remove_entry(entries[2])
        assert allow_file.read_bytes() == before

    def test_shift_positions_renumbers_the_entries_that_moved_up(self, tmp_path):
        from zeppelin.allow_entries import shift_positions

        allow_file = _write(tmp_path, _four())
        other = _write(tmp_path, _A, rel="docs/.zeppelin-allow")
        entries = load_allow_entries(tmp_path)
        [untouched] = [e for e in entries if e.source_file == other]
        a, b, c, d = (e for e in entries if e.source_file == allow_file)

        remove_entry(b)
        shift_positions(entries, [b])
        assert [e.index_in_file for e in (a, c, d)] == [0, 1, 2]
        assert untouched.index_in_file == 0

        remove_entry(c)
        shift_positions([a, d], [c])
        edit_entry_reason(d, _NEW)

        assert _parsed(allow_file) == [
            {"rule_id": "rule-a", "match": "aaa", "reason": "r"},
            {"rule_id": "rule-d", "match": "ddd", "reason": _NEW},
        ]


# ---------------------------------------------------------------------------
# Round trip: the file is re-parsed after every edit and every removal
# ---------------------------------------------------------------------------

_MIXED = (
    "# Reviewed placeholders for Exampleco\n"
    "\n"
    "[[allow]] # legacy\n"
    "rule_id = 'rule-0'\n"
    "match = 'value-0'\n"
    "reason = 'Company name, not a person'\n"
    "\n"
    "# Two siblings\n"
    "[[ allow ]]\n"
    'reason = """\n'
    "Spread over\n"
    'two lines"""\n'
    "match = 'value-1'\n"
    "rule_id = 'rule-1'\n"
    "[[allow]]\n"
    "rule_id = 'rule-2'\n"
    "match = '''\n"
    "reason = 'inside the match'\n"
    "'''\n"
    "reason = '''literal\n"
    "block'''   # trailing comment\n"
    "path = 'docs/'\n"
    "\n"
    "[[allow]]\n"
    "rule_id = 'rule-8'\n"
    "reason = 'has a tail'\n"
    "match = '''\n"
    "head-8\n"
    "\n"
    "# tail-8'''\n"
    "# About rule-9\n"
    "[[allow]]\n"
    "rule_id = 'rule-9'\n"
    "match = '''\n"
    "# tail-9'''\n"
    "\n"
    '[["allow"]]\n'
    'rule_id = "rule-3"\n'
    'match = "value-3"\n'
    "\n"
    "\n"
    "[[allow]]\n"
    'rule_id = "rule-4"\n'
    'match = "value-4"\n'
    '"reason" = "say \\"why\\" # here"\n'
    "meta.ticket = 'none'\n"
    "\n"
    "[[allow]]\n"
    "rule_id = 'rule-5'\n"
    "match = 'value-0'\n"
    "reason = 'Company name, not a person'\n"
    "[[allow]]\n"
    "rule_id = 'rule-5'\n"
    "match = 'value-0'\n"
    "reason = 'Company name, not a person'\n"
    "\n"
    "[[allow]]\n"
    "rule_id = 'rule-7'\n"
    "match = 'value-7'\n"
    "reason = ''"
)


class TestRoundTrip:
    @pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
    @pytest.mark.parametrize("seed", range(12))
    def test_every_edit_and_removal_leaves_exactly_the_expected_entries(
        self, tmp_path, seed, newline
    ):
        from zeppelin.allow_entries import shift_positions

        allow_file = _write(tmp_path, _MIXED.replace("\n", newline))
        entries = load_allow_entries(tmp_path)
        model = _parsed(allow_file)
        assert len(entries) == len(model) == 10
        rng = random.Random(seed)

        while entries:
            action = rng.choice(["edit", "edit", "remove", "bulk"])
            if action == "edit":
                position = rng.randrange(len(entries))
                reason = rng.choice(_AWKWARD_REASONS) + str(rng.randrange(1000))
                edit_entry_reason(entries[position], reason)
                model[position] = {**model[position], "reason": reason}
            else:
                count = 1 if action == "remove" else min(2, len(entries))
                positions = sorted(rng.sample(range(len(entries)), count))
                removed = [entries[position] for position in positions]
                if action == "remove":
                    remove_entry(removed[0])
                else:
                    assert apply_removals(removed).removed_entries == tuple(removed)
                entries = [entry for entry in entries if entry not in removed]
                shift_positions(entries, removed)
                gone = [model[position]["match"] for position in positions]
                model = [raw for position, raw in enumerate(model) if position not in positions]

            if not model:
                assert not allow_file.exists()
                break
            assert _parsed(allow_file) == model
            if action != "edit":
                text = allow_file.read_bytes().decode("utf-8")
                kept = {raw["match"] for raw in model}
                for match in gone:
                    leftover = [line for line in match.splitlines() if line and line in text]
                    assert match in kept or not leftover
            reloaded = load_allow_entries(tmp_path)
            assert [(e.index_in_file, e.rule_id, e.match, e.reason, e.path) for e in entries] == [
                (e.index_in_file, e.rule_id, e.match, e.reason, e.path) for e in reloaded
            ]
            if newline == "\r\n":
                assert b"\n" not in allow_file.read_bytes().replace(b"\r\n", b"")


class TestRepositoryOwnAllowFile:
    """This repository's own allow file: hundreds of entries, most single-quoted."""

    def test_edits_and_removals_on_a_copy(self, tmp_path):
        from zeppelin.allow_entries import shift_positions

        own = Path(__file__).resolve().parents[1] / ".zeppelin-allow"
        if not own.is_file():
            pytest.skip("not running from a repository checkout")
        allow_file = _write(tmp_path, own.read_bytes())
        entries = load_allow_entries(tmp_path)
        model = _parsed(allow_file)
        assert len(entries) == len(model) > 100
        assert all(reason_edit_refusal(entry) is None for entry in entries[:: len(entries) // 7])

        for position in (0, len(entries) // 2, len(entries) - 1):
            edit_entry_reason(entries[position], f'Reviewed "{position}" \\ again')
            model[position] = {**model[position], "reason": f'Reviewed "{position}" \\ again'}
            assert _parsed(allow_file) == model

        for position in (len(entries) - 1, len(entries) // 3, 0):
            removed = entries.pop(position)
            remove_entry(removed)
            shift_positions(entries, [removed])
            del model[position]
            assert _parsed(allow_file) == model

        result = apply_removals(entries[5:25])
        assert [file.outcome for file in result.files] == [ApplyOutcome.REWRITTEN]
        del model[5:25]
        assert _parsed(allow_file) == model


# ---------------------------------------------------------------------------
# Through the allow-list management screen
# ---------------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def _app(root: Path):
    from textual.app import App

    from zeppelin.tui.screens import AllowListManagementScreen

    result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[], suppressed=[])

    class _App(App):
        def on_mount(self) -> None:
            self.push_screen(AllowListManagementScreen(root, ZeppelinConfig(), result))

    return _App()


def _capture_notices(screen) -> list[str]:
    notices: list[str] = []
    screen.notify = lambda message, **_: notices.append(str(message))
    return notices


def _move_to(screen, rule_id: str) -> None:
    from textual.widgets import DataTable

    table = screen.query_one("#allowmgmt-table", DataTable)
    [key] = [key for key, entry in screen._row_key_to_entry.items() if entry.rule_id == rule_id]
    table.move_cursor(row=table.get_row_index(key))


class TestAllowListScreen:
    def test_editing_a_single_quoted_reason_keeps_the_file_valid(self, tmp_path):
        text = (
            f"[[allow]]\nrule_id = 'person_name'\nmatch = 'Exampleco'\nreason = '{_OLD}'\n\n{_C}"
        )
        allow_file = _write(tmp_path, text)

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                await pilot.press("e")
                await pilot.pause()
                assert type(app.screen).__name__ == "EditReasonDialog"
                app.screen.dismiss(_NEW)
                await pilot.pause()
                assert [entry.reason for entry in screen._entries] == [_NEW, "third"]
            return notices

        notices = _run(_test())
        assert notices == ["Reason updated"]
        assert allow_file.read_bytes().decode("utf-8") == text.replace(f"'{_OLD}'", f'"{_NEW}"')
        assert [e["reason"] for e in _parsed(allow_file)] == [_NEW, "third"]

    def test_editing_a_multi_line_reason_keeps_the_file_valid(self, tmp_path):
        text = (
            "[[allow]]\nrule_id = 'person_name'\nmatch = 'Exampleco'\n"
            f"reason = '''\nCompany name,\nnot a person'''\n\n{_C}"
        )
        allow_file = _write(tmp_path, text)

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                app.screen.dismiss(_NEW)
                await pilot.pause()

        _run(_test())
        assert [e["reason"] for e in _parsed(allow_file)] == [_NEW, "third"]

    @pytest.mark.parametrize("header", ["[[allow]] # legacy", "[[ allow ]]"])
    def test_deleting_the_middle_entry_deletes_the_middle_entry(self, tmp_path, header):
        allow_file = _write(tmp_path, _headed(header))

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                _move_to(screen, "rule-b")
                await pilot.pause()
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert [entry.rule_id for entry in screen._entries] == ["rule-a", "rule-c"]
            return notices

        notices = _run(_test())
        assert notices == ["Entry removed"]
        assert [e["rule_id"] for e in _parsed(allow_file)] == ["rule-a", "rule-c"]

    def test_deleting_two_entries_one_after_the_other(self, tmp_path):
        """The screen keeps its entries across a removal, so their positions must follow."""
        allow_file = _write(tmp_path, _four())

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                for rule_id in ("rule-b", "rule-c"):
                    _move_to(screen, rule_id)
                    await pilot.pause()
                    await pilot.press("d")
                    await pilot.pause()
                    await pilot.press("y")
                    await pilot.pause()
                _move_to(screen, "rule-d")
                await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                app.screen.dismiss(_NEW)
                await pilot.pause()
            return notices

        notices = _run(_test())
        assert notices == ["Entry removed", "Entry removed", "Reason updated"]
        assert _parsed(allow_file) == [
            {"rule_id": "rule-a", "match": "aaa", "reason": "r"},
            {"rule_id": "rule-d", "match": "ddd", "reason": _NEW},
        ]

    def test_bulk_delete_then_single_delete(self, tmp_path):
        allow_file = _write(tmp_path, _four())

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                screen._selected_entry_ids = {
                    id(entry) for entry in screen._entries if entry.rule_id in ("rule-a", "rule-c")
                }
                await pilot.press("D")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert [entry.rule_id for entry in screen._entries] == ["rule-b", "rule-d"]
                _move_to(screen, "rule-d")
                await pilot.pause()
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
            return notices

        notices = _run(_test())
        assert notices == ["Removed 2 entries", "Entry removed"]
        assert _parsed(allow_file) == [{"rule_id": "rule-b", "match": "bbb", "reason": "r"}]

    def test_inline_array_is_refused_with_a_message(self, tmp_path):
        allow_file = _write(tmp_path, _INLINE)
        before = allow_file.read_bytes()

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                await pilot.press("e")
                await pilot.pause()
                assert type(app.screen).__name__ != "EditReasonDialog"
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert len(screen._entries) == 2
                screen._selected_entry_ids = {id(entry) for entry in screen._entries}
                await pilot.press("D")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert len(screen._entries) == 2
            return notices

        notices = _run(_test())
        assert allow_file.read_bytes() == before
        assert [notice.split(":")[0] for notice in notices] == [
            "Cannot edit this reason",
            "Cannot remove this entry",
            "Nothing removed from .zeppelin-allow",
        ]
        assert all("[[allow]] block" in notice for notice in notices)

    def test_bulk_delete_reports_the_file_it_could_not_change(self, tmp_path):
        good = _write(tmp_path, f"{_A}\n{_C}")
        refused = _write(tmp_path, _INLINE, rel="legacy/.zeppelin-allow")
        before = refused.read_bytes()

        async def _test():
            app = _app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                notices = _capture_notices(screen)
                screen._selected_entry_ids = {id(entry) for entry in screen._entries}
                await pilot.press("D")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert {entry.source_file for entry in screen._entries} == {refused}
                assert len(screen._entries) == 2
            return notices

        notices = _run(_test())
        assert not good.exists()
        assert refused.read_bytes() == before
        assert len(notices) == 2
        assert notices[0].startswith("Nothing removed from legacy/.zeppelin-allow: it does not")
        assert notices[1] == "Removed 2 entries (1 file deleted)"
