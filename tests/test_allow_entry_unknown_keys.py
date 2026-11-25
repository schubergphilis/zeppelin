"""An allow entry means what its author wrote, or it is invalid.

Two slips used to pass validation and suppress findings nobody meant to
suppress:

- a key that is not part of the entry format was ignored, so a misspelt
  ``mach = "..."`` next to ``path = "data/"`` left a wildcard that accepted
  every finding of the rule under ``data/`` instead of the one value named;
- a ``reason`` of only whitespace counted as a justification.

Both now make the entry invalid, exactly like an entry without a reason: it is
named in a warning, suppresses nothing, and the valid entries around it still
apply. A naive fix that only looks for near misses of ``match`` would still let
``Match``, ``paths``, a look-alike letter or ``value = "..."`` through, so each
of those is a case here.

Every case runs through the real CLI entry point or a Textual Pilot. The two
BSNs are synthetic 11-proof test values.
"""

from __future__ import annotations

import asyncio
import logging
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner

from zeppelin.cli import EXIT_CODES, main
from zeppelin.config import ZeppelinConfig
from zeppelin.models import TLPLevel

# The entry under test always names _TARGET, which occurs once, in
# data/a.txt. _OTHER occurs in two more files under data/ and in one outside.
_TARGET = "123456782"
_OTHER = "111222333"

_CONFIG = '[plugins]\nenabled = ["regex_pii"]\n'

_REASON = "Synthetic test fixture"


def _entry(**fields: str) -> str:
    """A ``[[allow]]`` block from TOML source: ``_entry(rule_id='"bsn"')``."""
    return "\n".join(["[[allow]]", *(f"{key} = {value}" for key, value in fields.items())]) + "\n"


def _complete(**extra: str) -> str:
    """A valid exact-match entry for ``_TARGET``, plus *extra* keys."""
    return _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason=f'"{_REASON}"', **extra)


# Valid entries that accept the three _OTHER findings.
_VALID_OTHER = _entry(rule_id='"bsn"', match=f'"{_OTHER}"', reason='"Synthetic valid neighbour"')

# The slip the fix is about: ``mach`` for ``match``. Read as written it covers
# one value; with the key ignored it covers every BSN under data/.
_MISSPELT_MATCH = _entry(
    rule_id='"bsn"', mach=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'
)


def _repo(root: Path, allow: str | None = None, *, allow_rel: str = ".zeppelin-allow") -> Path:
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / ".zeppelin.toml").write_text(_CONFIG, encoding="utf-8")
    (root / "data" / "a.txt").write_text(f"bsn: {_TARGET}\n", encoding="utf-8")
    (root / "data" / "b.txt").write_text(f"bsn: {_OTHER}\n", encoding="utf-8")
    (root / "data" / "c.txt").write_text(f"bsn: {_OTHER}\n", encoding="utf-8")
    (root / "other.txt").write_text(f"bsn: {_OTHER}\n", encoding="utf-8")
    if allow is not None:
        (root / allow_rel).write_text(allow, encoding="utf-8")
    return root


def _org(root: Path, allow: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".zeppelin-allow").write_text(allow, encoding="utf-8")
    return root


def _invoke(*args: str):
    return CliRunner().invoke(main, list(args))


def _scan(root: Path, *extra: str):
    return _invoke("scan", str(root), "--no-cache", *extra)


def _warnings(caplog) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING)


def _allow_entries(root: Path) -> list[dict]:
    with open(root / ".zeppelin-allow", "rb") as f:
        return tomllib.load(f)["allow"]


# (case id, the entry, the text the report must contain). Each entry would
# accept more than its author wrote if the odd key were ignored.
_NEAR_MISSES = [
    ("mach", _MISSPELT_MATCH, "an unknown key 'mach' (did you mean 'match'?)"),
    (
        "case-Match",
        _entry(rule_id='"bsn"', Match=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'),
        "an unknown key 'Match' (did you mean 'match'?)",
    ),
    (
        "case-MATCH",
        _entry(rule_id='"bsn"', MATCH=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'),
        "an unknown key 'MATCH' (did you mean 'match'?)",
    ),
    (
        "matches",
        _entry(rule_id='"bsn"', matches=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'),
        "an unknown key 'matches' (did you mean 'match'?)",
    ),
    (
        "paths",
        _entry(rule_id='"bsn"', match=f'"{_OTHER}"', paths='"other.txt"', reason=f'"{_REASON}"'),
        "an unknown key 'paths' (did you mean 'path'?)",
    ),
    (
        "case-Path",
        _entry(rule_id='"bsn"', match=f'"{_OTHER}"', Path='"other.txt"', reason=f'"{_REASON}"'),
        "an unknown key 'Path' (did you mean 'path'?)",
    ),
    (
        "cyrillic-a-in-match",
        _entry(
            rule_id='"bsn"',
            **{'"m\u0430tch"': f'"{_TARGET}"'},
            path='"data/"',
            reason=f'"{_REASON}"',
        ),
        "an unknown key 'm\\u0430tch' (did you mean 'match'?)",
    ),
    (
        "cyrillic-a-in-path",
        _entry(
            rule_id='"bsn"',
            match=f'"{_OTHER}"',
            **{'"p\u0430th"': '"other.txt"'},
            reason=f'"{_REASON}"',
        ),
        "an unknown key 'p\\u0430th' (did you mean 'path'?)",
    ),
    (
        "zero-width-space-in-match",
        _entry(
            rule_id='"bsn"',
            **{'"mat\u200bch"': f'"{_TARGET}"'},
            path='"data/"',
            reason=f'"{_REASON}"',
        ),
        "an unknown key 'mat\\u200bch' (did you mean 'match'?)",
    ),
    (
        "trailing-space-in-match",
        _entry(
            rule_id='"bsn"', **{'"match "': f'"{_TARGET}"'}, path='"data/"', reason=f'"{_REASON}"'
        ),
        "an unknown key 'match ' (did you mean 'match'?)",
    ),
    (
        "fullwidth-match",
        _entry(
            rule_id='"bsn"',
            **{'"\uff4d\uff41\uff54\uff43\uff48"': f'"{_TARGET}"'},
            path='"data/"',
            reason=f'"{_REASON}"',
        ),
        "an unknown key '\\uff4d\\uff41\\uff54\\uff43\\uff48' "
        "(an entry takes rule_id, match, path, reason)",
    ),
    (
        "synonym-value",
        _entry(rule_id='"bsn"', value=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'),
        "an unknown key 'value' (an entry takes rule_id, match, path, reason)",
    ),
    (
        "synonym-file",
        _entry(rule_id='"bsn"', match=f'"{_OTHER}"', file='"other.txt"', reason=f'"{_REASON}"'),
        "an unknown key 'file' (an entry takes rule_id, match, path, reason)",
    ),
    (
        "mach-integer",
        _entry(rule_id='"bsn"', mach="123456782", path='"data/"', reason=f'"{_REASON}"'),
        "an unknown key 'mach' (did you mean 'match'?)",
    ),
    (
        "paths-array",
        _entry(rule_id='"bsn"', match=f'"{_OTHER}"', paths='["other.txt"]', reason=f'"{_REASON}"'),
        "an unknown key 'paths' (did you mean 'path'?)",
    ),
]

_NEAR_MISS_CASES = [pytest.param(entry, problem, id=case) for case, entry, problem in _NEAR_MISSES]

# Whitespace-only values in TOML source. The escapes matter: a file can hold
# a tab or a line break that no editor shows.
_BLANKS = [
    pytest.param('"   "', id="spaces"),
    pytest.param('"\\t"', id="tab-escape"),
    pytest.param('"\t"', id="raw-tab"),
    pytest.param('"\\n"', id="newline-escape"),
    pytest.param('" \\r\\n "', id="crlf"),
    pytest.param('"\\u00A0"', id="no-break-space"),
    pytest.param('"\\u3000"', id="ideographic-space"),
    pytest.param("'  '", id="literal-string"),
    pytest.param('"""\n  \n"""', id="multi-line-string"),
]


# ---------------------------------------------------------------------------
# zeppelin scan
# ---------------------------------------------------------------------------


class TestScanUnknownKey:
    def test_misspelt_match_does_not_leave_a_wildcard(self, tmp_path, caplog):
        """Three BSNs under ``data/`` and one elsewhere: none is accepted."""
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "4 active, 0 accepted" in result.output
        warnings = _warnings(caplog)
        assert (
            f"{root / '.zeppelin-allow'}: allow entry 1 for 'bsn' has an unknown key 'mach' "
            "(did you mean 'match'?), skipping"
        ) in warnings
        # The value the entry names is what it exists to hide.
        assert _TARGET not in warnings

    @pytest.mark.parametrize(("entry", "problem"), _NEAR_MISS_CASES)
    def test_entry_with_an_unknown_key_suppresses_nothing(self, tmp_path, caplog, entry, problem):
        root = _repo(tmp_path / "repo", entry)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "4 active, 0 accepted" in result.output
        assert f"allow entry 1 for 'bsn' has {problem}, skipping" in _warnings(caplog)

    @pytest.mark.parametrize(
        "extra",
        [
            {"ticket": '"SEC-1234"'},
            {"expires": "2026-01-01"},
            {"comment": '"reviewed by the platform team"'},
            {"plugin": '"regex_pii"'},
            {"meta": '{ ticket = "SEC-1234" }'},
        ],
        ids=["ticket", "expires", "comment", "plugin", "sub-table"],
    )
    def test_extra_key_next_to_a_complete_entry_is_invalid(self, tmp_path, caplog, extra):
        """No key is a free-form note: ``expires`` ignored would never expire."""
        root = _repo(tmp_path / "repo", _complete(**extra))
        [key] = extra

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        assert (
            f"allow entry 1 for 'bsn' has an unknown key '{key}' "
            "(an entry takes rule_id, match, path, reason), skipping"
        ) in _warnings(caplog)

    def test_every_unknown_key_is_named(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _complete(mach='"x"', ticket='"SEC-1234"', Path='"a"'))

        with caplog.at_level(logging.WARNING):
            _scan(root)

        # ``match`` is already there, so ``mach`` gets no suggestion.
        assert (
            "has unknown keys 'mach', 'ticket', 'Path' (did you mean 'path'?) "
            "(an entry takes rule_id, match, path, reason), skipping"
        ) in _warnings(caplog)

    def test_valid_entries_around_the_invalid_one_still_apply(self, tmp_path, caplog):
        allow = _VALID_OTHER + "\n" + _MISSPELT_MATCH + "\n" + _complete()
        root = _repo(tmp_path / "repo", allow)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        # Every finding is covered by a valid entry, so the invalid one costs
        # a warning and nothing else.
        assert result.exit_code == EXIT_CODES[TLPLevel.GREEN], result.output
        assert "0 active, 4 accepted" in result.output
        warnings = _warnings(caplog)
        assert "allow entry 2 for 'bsn' has an unknown key 'mach'" in warnings
        assert "allow entry 1" not in warnings
        assert "allow entry 3" not in warnings

    def test_corrected_entry_covers_only_the_value_it_names(self, tmp_path, caplog):
        """What the warning asks for: ``match`` spelt right accepts one finding."""
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH.replace("mach", "match"))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "3 active, 1 accepted" in result.output
        assert "allow entry" not in _warnings(caplog)

    def test_unknown_key_is_reported_before_a_wrong_typed_field(self, tmp_path, caplog):
        root = _repo(
            tmp_path / "repo",
            _entry(rule_id='"bsn"', match="5", paths='["data/"]', reason=f'"{_REASON}"'),
        )

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        assert "has an unknown key 'paths' (did you mean 'path'?), skipping" in _warnings(caplog)

    @pytest.mark.parametrize(
        ("fields", "problem"),
        [
            ({"match": "5"}, "a non-string match (integer)"),
            ({"match": f'"{_TARGET}"', "path": '["a"]'}, "a non-string path (array)"),
        ],
        ids=["match-integer", "path-array"],
    )
    def test_wrong_typed_field_is_still_reported_as_such(self, tmp_path, caplog, fields, problem):
        root = _repo(tmp_path / "repo", _entry(rule_id='"bsn"', reason=f'"{_REASON}"', **fields))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        assert f"allow entry 1 for 'bsn' has {problem}, skipping" in _warnings(caplog)

    def test_key_with_control_characters_is_escaped_in_the_report(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _complete(**{'"note\\u001b[31m\\n"': '"x"'}))

        with caplog.at_level(logging.WARNING):
            _scan(root)

        warnings = _warnings(caplog)
        assert "an unknown key 'note\\x1b[31m\\n'" in warnings
        assert "\x1b" not in warnings

    def test_nested_allow_file(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH, allow_rel="data/.zeppelin-allow")

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        assert (
            f"{root / 'data' / '.zeppelin-allow'}: allow entry 1 for 'bsn' has an unknown key"
            in _warnings(caplog)
        )

    def test_org_allow_file(self, tmp_path, caplog):
        """An org file reaches every repository: its misspelt entry must not widen."""
        root = _repo(tmp_path / "repo")
        org = _org(tmp_path / "org", _MISSPELT_MATCH + "\n" + _complete())

        with caplog.at_level(logging.WARNING):
            result = _scan(root, "--org-config", str(org))

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "3 active, 1 accepted" in result.output
        assert (
            f"{org / '.zeppelin-allow'}: allow entry 1 for 'bsn' has an unknown key 'mach'"
            in _warnings(caplog)
        )

    def test_cached_findings_do_not_keep_an_invalid_entry_in_force(self, tmp_path, caplog):
        """The cache holds findings, not verdicts: the entry is judged on every run."""
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH.replace("mach", "match"))
        first = _invoke("scan", str(root))
        assert "3 active, 1 accepted" in first.output
        assert (root / ".zeppelin-cache.json").is_file()

        (root / ".zeppelin-allow").write_text(_MISSPELT_MATCH, encoding="utf-8")
        with caplog.at_level(logging.WARNING):
            second = _invoke("scan", str(root), "--cache-readonly")

        assert "4 active, 0 accepted" in second.output
        assert "has an unknown key 'mach'" in _warnings(caplog)


class TestScanBlankValues:
    @pytest.mark.parametrize("blank", _BLANKS)
    def test_blank_reason_is_no_reason(self, tmp_path, caplog, blank):
        allow = _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason=blank) + "\n" + _VALID_OTHER
        root = _repo(tmp_path / "repo", allow)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "1 active, 3 accepted" in result.output
        warnings = _warnings(caplog)
        assert (
            f"{root / '.zeppelin-allow'}: allow entry 1 for 'bsn' has no reason (mandatory), "
            "skipping"
        ) in warnings
        assert "allow entry 2" not in warnings

    @pytest.mark.parametrize("blank", _BLANKS)
    def test_blank_rule_id_is_no_rule_id(self, tmp_path, caplog, blank):
        root = _repo(
            tmp_path / "repo", _entry(rule_id=blank, match=f'"{_TARGET}"', reason=f'"{_REASON}"')
        )

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        # A blank rule_id names nothing, so the entry is named by position alone.
        assert "allow entry 1 has no rule_id (mandatory), skipping" in _warnings(caplog)

    def test_reason_with_surrounding_whitespace_is_a_reason(self, tmp_path, caplog):
        root = _repo(
            tmp_path / "repo", _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"  x\\t"')
        )

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "3 active, 1 accepted" in result.output
        assert "allow entry" not in _warnings(caplog)

    def test_blank_reason_in_org_allow_file(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo")
        org = _org(
            tmp_path / "org", _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='" \\t "')
        )

        with caplog.at_level(logging.WARNING):
            result = _scan(root, "--org-config", str(org))

        assert "4 active, 0 accepted" in result.output
        assert f"{org / '.zeppelin-allow'}: allow entry 1 for 'bsn' has no reason" in _warnings(
            caplog
        )

    def test_blank_reason_in_nested_allow_file(self, tmp_path, caplog):
        allow = _entry(rule_id='"bsn"', path='"data/"', reason='"   "')
        root = _repo(tmp_path / "repo", allow, allow_rel="data/.zeppelin-allow")

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "4 active, 0 accepted" in result.output
        assert (
            f"{root / 'data' / '.zeppelin-allow'}: allow entry 1 for 'bsn' has no reason"
            in _warnings(caplog)
        )


# ---------------------------------------------------------------------------
# zeppelin baseline
# ---------------------------------------------------------------------------


class TestBaseline:
    def test_baseline_covers_what_the_misspelt_entry_seemed_to(self, tmp_path):
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH)

        result = _invoke("baseline", str(root), "--reason", "onboarding")

        assert result.exit_code == 0, result.output
        assert "Added 4 entries" in result.output
        assert _scan(root).exit_code == EXIT_CODES[TLPLevel.GREEN]

    @pytest.mark.parametrize(
        "invalid",
        [
            _complete(path='"elsewhere/"', ticket='"SEC-1234"'),
            _entry(rule_id='"bsn"', match=f'"{_TARGET}"', path='"elsewhere/"', reason='"  "'),
        ],
        ids=["unknown-key", "blank-reason"],
    )
    def test_invalid_entry_does_not_make_a_finding_already_covered(self, tmp_path, invalid):
        """Baseline reads the file itself to skip what is there; it must judge alike."""
        root = _repo(tmp_path / "repo", invalid + "\n" + _VALID_OTHER)

        result = _invoke("baseline", str(root), "--reason", "onboarding")

        assert result.exit_code == 0, result.output
        assert "Added 1 entries" in result.output
        assert _allow_entries(root)[-1] == {
            "rule_id": "bsn",
            "match": _TARGET,
            "reason": "onboarding",
        }
        assert _scan(root).exit_code == EXIT_CODES[TLPLevel.GREEN]

    def test_invalid_org_entry_is_not_taken_as_covering(self, tmp_path):
        root = _repo(tmp_path / "repo")
        org = _org(tmp_path / "org", _MISSPELT_MATCH)

        result = _invoke("baseline", str(root), "--reason", "onboarding", "--org-config", str(org))

        assert result.exit_code == 0, result.output
        assert "Added 4 entries" in result.output

    @pytest.mark.parametrize("reason", ["", "   ", "\t", " \n "], ids=repr)
    def test_blank_reason_is_refused_and_nothing_is_written(self, tmp_path, reason):
        """Baseline must not write entries the scanner then skips."""
        root = _repo(tmp_path / "repo")

        result = _invoke("baseline", str(root), "--reason", reason)

        assert result.exit_code == 2, result.output
        assert "--reason must not be blank" in result.output
        assert not (root / ".zeppelin-allow").exists()


# ---------------------------------------------------------------------------
# zeppelin clean
# ---------------------------------------------------------------------------


class TestClean:
    def test_dry_run_reports_the_misspelt_entry_as_invalid(self, tmp_path):
        allow = _MISSPELT_MATCH + "\n" + _VALID_OTHER
        root = _repo(tmp_path / "repo", allow)

        result = _invoke("clean", str(root), "--dry-run")

        assert result.exit_code == 0, result.output
        assert "Invalid (1)" in result.output
        assert "(entry 1) — has an unknown key 'mach' (did you mean 'match'?)" in result.output
        assert "(entry 2)" not in result.output
        assert "1 entry retained" in result.output
        assert _TARGET not in result.output
        assert (root / ".zeppelin-allow").read_text(encoding="utf-8") == allow

    def test_dry_run_reports_a_blank_reason_as_invalid(self, tmp_path):
        allow = _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"   "') + "\n" + _VALID_OTHER
        root = _repo(tmp_path / "repo", allow)

        result = _invoke("clean", str(root), "--dry-run")

        assert result.exit_code == 0, result.output
        assert "Invalid (1)" in result.output
        assert "(entry 1) — has no reason (mandatory)" in result.output
        assert "1 entry retained" in result.output

    @pytest.mark.parametrize(
        "invalid",
        [_MISSPELT_MATCH, _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"\\t"')],
        ids=["unknown-key", "blank-reason"],
    )
    def test_clean_removes_only_the_invalid_entry(self, tmp_path, invalid):
        root = _repo(tmp_path / "repo", invalid + "\n" + _VALID_OTHER)

        result = _invoke("clean", str(root))

        assert result.exit_code == 0, result.output
        assert [entry["match"] for entry in _allow_entries(root)] == [_OTHER]
        assert "1 active, 3 accepted" in _scan(root).output

    def test_nested_allow_file(self, tmp_path):
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH, allow_rel="data/.zeppelin-allow")

        result = _invoke("clean", str(root), "--dry-run")

        assert "Invalid (1)" in result.output
        assert "data/.zeppelin-allow (entry 1) — has an unknown key 'mach'" in result.output

    @pytest.mark.parametrize(
        "org_entry",
        [
            _entry(rule_id='"bsn"', mach=f'"{_TARGET}"', path='"data/"', reason=f'"{_REASON}"'),
            _entry(rule_id='"bsn"', path='"data/"', reason='"   "'),
        ],
        ids=["unknown-key", "blank-reason"],
    )
    def test_invalid_org_entry_subsumes_nothing(self, tmp_path, org_entry):
        """A repo entry must not be removed on the strength of an org entry nobody applies."""
        allow = _complete(path='"data/a.txt"')
        root = _repo(tmp_path / "repo", allow)
        org = _org(tmp_path / "org", org_entry)

        result = _invoke("clean", str(root), "--org-config", str(org))

        assert result.exit_code == 0, result.output
        assert "Org-subsumed" not in result.output
        assert (root / ".zeppelin-allow").read_text(encoding="utf-8") == allow


class TestCleanRechecksBeforeRemoving:
    """``clean`` classifies, scans, then rewrites; the author can fix the file between."""

    @pytest.mark.parametrize(
        ("classified", "on_disk"),
        [
            (_complete(ticket='"SEC-1234"'), _complete()),
            (_MISSPELT_MATCH, _MISSPELT_MATCH.replace("mach", "match")),
            (
                _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"   "'),
                _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason=f'"{_REASON}"'),
            ),
        ],
        ids=["extra-key-dropped", "key-respelt", "reason-filled-in"],
    )
    def test_corrected_entry_is_not_removed(self, tmp_path, classified, on_disk):
        from zeppelin.allow_entries import ApplyOutcome, apply_removals, load_allow_entries

        root = _repo(tmp_path / "repo", _VALID_OTHER + "\n" + classified)
        target = load_allow_entries(root)[1]
        assert target.invalid is not None, "precondition: classified invalid"

        corrected = _VALID_OTHER + "\n" + on_disk
        (root / ".zeppelin-allow").write_text(corrected, encoding="utf-8")

        result = apply_removals([target])

        assert result.files[0].outcome is ApplyOutcome.SKIPPED
        assert (root / ".zeppelin-allow").read_text(encoding="utf-8") == corrected


# ---------------------------------------------------------------------------
# TUI: allow-list management screen
# ---------------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def _scan_result(root: Path):
    """A real scan of *root*, as the TUI would hold it."""
    from zeppelin.config import load_config
    from zeppelin.plugins.base import discover_plugins
    from zeppelin.scanner import Scanner

    discover_plugins()
    return Scanner(load_config(root), cache_mode="off").scan(root)


def _app(root: Path):
    from textual.app import App

    from zeppelin.tui.screens import AllowListManagementScreen

    result = _scan_result(root)

    class _App(App):
        def on_mount(self) -> None:
            self.push_screen(AllowListManagementScreen(root, ZeppelinConfig(), result))

    return _App()


def _local_rows(screen) -> list[list[str]]:
    from textual.widgets import DataTable

    table = screen.query_one("#allowmgmt-table", DataTable)
    rows = [[str(cell) for cell in table.get_row(key)] for key in table.rows]
    return [row for row in rows if "LOCAL" in row[-1]]


def _detail(screen) -> str:
    from textual.widgets import Static

    return str(screen.query_one("#allowmgmt-detail", Static).render())


def _warning_line(screen):
    from textual.widgets import Static

    return screen.query_one("#allowmgmt-allow-error-warning", Static)


class TestAllowListScreen:
    @pytest.mark.parametrize(
        ("invalid", "problem"),
        [
            (_MISSPELT_MATCH, "an unknown key 'mach' (did you mean 'match'?)"),
            (
                _complete(ticket='"SEC-1234"'),
                "an unknown key 'ticket' (an entry takes rule_id, match, path, reason)",
            ),
            (
                _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"   "'),
                "no reason (mandatory)",
            ),
        ],
        ids=["misspelt-match", "extra-key", "blank-reason"],
    )
    def test_screen_marks_the_entry_invalid_and_says_why(self, tmp_path, invalid, problem):
        root = _repo(tmp_path / "repo", invalid + "\n" + _VALID_OTHER)

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                screen = app.screen
                first, second = _local_rows(screen)
                assert "INVALID" in first[-1]
                assert "INVALID" not in second[-1]
                assert "STALE" not in second[-1]

                warning = _warning_line(screen)
                assert warning.display is True
                assert "1 .zeppelin-allow entry is invalid" in str(warning.render())

                detail = _detail(screen)
                assert f"INVALID: has {problem}" in detail
                assert "(entry 1)" in detail
                # It suppresses nothing, so it counts no finding.
                assert screen._entries[0].affected_count == 0
                assert screen._entries[1].affected_count == 3

        _run(_test())

    def test_key_that_reads_as_markup_is_shown_as_text(self, tmp_path):
        root = _repo(tmp_path / "repo", _complete(**{'"[/red]"': '"x"'}))

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                assert "an unknown key '[/red]'" in _detail(app.screen)

        _run(_test())

    def test_filling_in_a_blank_reason_makes_the_entry_live(self, tmp_path):
        allow = _entry(rule_id='"bsn"', match=f'"{_TARGET}"', reason='"   "')
        root = _repo(tmp_path / "repo", allow)

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                screen = app.screen
                [row] = _local_rows(screen)
                assert "INVALID" in row[-1]

                await pilot.press("e")
                await pilot.pause()
                app.screen.dismiss(_REASON)
                await pilot.pause()

                [row] = _local_rows(screen)
                assert "INVALID" not in row[-1]
                assert "STALE" not in row[-1]
                assert _warning_line(screen).display is False
                assert "affects 1 finding" in _detail(screen)

        _run(_test())
        assert _allow_entries(root) == [{"rule_id": "bsn", "match": _TARGET, "reason": _REASON}]
        assert "3 active, 1 accepted" in _scan(root).output

    def test_reason_edit_leaves_an_unknown_key_entry_invalid(self, tmp_path):
        """The edit goes through, and the screen does not pretend it fixed the entry."""
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH + "\n" + _VALID_OTHER)
        before = (root / ".zeppelin-allow").read_text(encoding="utf-8")

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("e")
                await pilot.pause()
                assert type(app.screen).__name__ == "EditReasonDialog"
                app.screen.dismiss("Reviewed again")
                await pilot.pause()

                first, _ = _local_rows(screen)
                assert "INVALID" in first[-1]
                assert "an unknown key 'mach'" in _detail(screen)

        _run(_test())
        after = (root / ".zeppelin-allow").read_text(encoding="utf-8")
        assert after == before.replace(f'"{_REASON}"', '"Reviewed again"')
        assert "1 active, 3 accepted" in _scan(root).output

    def test_invalid_entry_can_be_removed_from_the_screen(self, tmp_path):
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH + "\n" + _VALID_OTHER)

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                screen = app.screen
                assert "INVALID" in _local_rows(screen)[0][-1]
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                [row] = _local_rows(screen)
                assert "INVALID" not in row[-1]
                assert _warning_line(screen).display is False

        _run(_test())
        assert _allow_entries(root) == [
            {"rule_id": "bsn", "match": _OTHER, "reason": "Synthetic valid neighbour"}
        ]

    def test_stale_selection_takes_the_invalid_entry_and_not_its_neighbour(self, tmp_path):
        root = _repo(tmp_path / "repo", _MISSPELT_MATCH + "\n" + _VALID_OTHER)

        async def _test():
            app = _app(root)
            async with app.run_test(headless=True, size=(200, 40)) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("S")
                await pilot.pause()
                assert screen._selected_entry_ids == {id(screen._entries[0])}

        _run(_test())


# ---------------------------------------------------------------------------
# The predicate itself
# ---------------------------------------------------------------------------


class TestEntryValidityError:
    @pytest.mark.parametrize(
        "entry",
        [
            {"rule_id": "bsn", "match": _TARGET, "reason": "r"},
            {"rule_id": "bsn", "path": "data/", "reason": "r"},
            {"rule_id": "bsn", "match": _TARGET, "path": "data/a.txt", "reason": "r"},
            {"rule_id": "bsn", "match": "", "path": "data/", "reason": " r "},
        ],
        ids=["exact", "wildcard", "exact-scoped", "empty-match"],
    )
    def test_entries_of_the_documented_format_are_valid(self, entry):
        from zeppelin.allowlist import entry_validity_error

        assert entry_validity_error(entry) is None

    @pytest.mark.parametrize(
        ("entry", "problem"),
        [
            (
                {"rule_id": "bsn", "mach": _TARGET, "path": "data/", "reason": "r"},
                "an unknown key 'mach' (did you mean 'match'?)",
            ),
            (
                {"rule": "bsn", "match": _TARGET, "reason": "r"},
                "an unknown key 'rule' (did you mean 'rule_id'?)",
            ),
            (
                {"rule-id": "bsn", "match": _TARGET, "reason": "r"},
                "an unknown key 'rule-id' (did you mean 'rule_id'?)",
            ),
            (
                {"ruleid": "bsn", "match": _TARGET, "reason": "r"},
                "an unknown key 'ruleid' (did you mean 'rule_id'?)",
            ),
            (
                {"rule_id": "bsn", "match": _TARGET, "paths": "data/", "reason": "r"},
                "an unknown key 'paths' (did you mean 'path'?)",
            ),
            (
                {"rule_id": "bsn", "match": _TARGET, "reasons": "r"},
                "an unknown key 'reasons' (did you mean 'reason'?)",
            ),
        ],
        ids=["mach", "rule", "rule-id", "ruleid", "paths", "reasons"],
    )
    def test_near_miss_of_a_missing_field_is_answered_with_that_field(self, entry, problem):
        from zeppelin.allowlist import entry_validity_error

        assert entry_validity_error(entry) == problem

    @pytest.mark.parametrize(
        "key",
        [
            # Resemble a field too little: ``author`` would be sent to ``path``.
            "author",
            "match_type",
            "rule_name",
            # Resemble a field the entry already has; following a hint would
            # write that key twice and no entry of the file would load.
            "reason_code",
            "reasons",
            "mach",
            "Match",
            "paths",
            "rule-id",
        ],
    )
    def test_no_field_is_suggested_that_would_mislead(self, key):
        from zeppelin.allowlist import entry_validity_error

        entry = {"rule_id": "bsn", "match": _TARGET, "path": "data/", "reason": "r", key: "x"}

        assert entry_validity_error(entry) == (
            f"an unknown key '{key}' (an entry takes rule_id, match, path, reason)"
        )

    def test_written_entries_are_valid(self, tmp_path):
        """What ``baseline`` and the TUI write is what the reader accepts."""
        from zeppelin.allow_entries import NewAllowEntry, append_allow_entries
        from zeppelin.allowlist import entry_validity_error

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entries(
            allow_file,
            [NewAllowEntry("bsn", _TARGET, "r"), NewAllowEntry("bsn", _OTHER, "r", "data/")],
        )

        with open(allow_file, "rb") as f:
            entries = tomllib.load(f)["allow"]
        assert [entry_validity_error(entry) for entry in entries] == [None, None]
