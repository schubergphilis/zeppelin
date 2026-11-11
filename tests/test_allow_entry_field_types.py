"""A wrong-typed field in an allow entry makes that entry invalid, nothing more.

TOML lets a hand-written ``.zeppelin-allow`` hold any value type, and an
unquoted ``match = 123456782`` or ``path = 123`` is an easy slip. Such an
entry must be reported as invalid and skipped like an entry without a reason:

- it never suppresses a finding — a naive "ignore the field that is not a
  string" fix would turn ``match = [...]`` into a wildcard and ``path = 123``
  into a repo-wide entry, suppressing more than the author wrote;
- a valid entry in the same file keeps working;
- ``scan``, ``baseline``, ``clean`` and the TUI never crash on it.

Every case runs through the real CLI entry point or a Textual Pilot, and
asserts on what the user sees: exit codes, active/accepted counts, messages.
All values are synthetic: ``123456782`` and ``111222333`` are 11-proof test
BSNs, not real ones.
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

# Two synthetic, 11-proof BSNs. The invalid entry under test always targets
# the first; a valid entry in the same file covers the second.
_TARGET = "123456782"
_OTHER = "111222333"

_CONFIG = '[plugins]\nenabled = ["regex_pii"]\n'

# TOML spellings of every non-string value type: (case id, the type name the
# report uses, TOML source). The falsy ones matter most: a check written as
# ``if value and not isinstance(value, str)`` lets ``match = false`` or
# ``path = 0`` through as an ABSENT field, turning the entry into a wildcard
# or dropping its scope, so it suppresses more than its author wrote.
_WRONG_TYPES = [
    ("integer", "integer", "123456782"),
    ("integer-zero", "integer", "0"),
    ("float", "float", "1.5"),
    ("float-zero", "float", "0.0"),
    ("boolean-true", "boolean", "true"),
    ("boolean-false", "boolean", "false"),
    ("array", "array", '["123456782"]'),
    ("empty-array", "array", "[]"),
    ("table", "table", '{ value = "123456782" }'),
    ("empty-table", "table", "{}"),
    ("date", "date", "2026-01-01"),
    ("date-time", "date-time", "2026-01-01T10:00:00Z"),
]

_FIELDS = ("rule_id", "match", "path", "reason")

_CASES = [
    pytest.param(field, type_name, value, id=f"{field}-{case_id}")
    for field in _FIELDS
    for case_id, type_name, value in _WRONG_TYPES
]


def _entry(**overrides: str) -> str:
    """A ``[[allow]]`` block; values are TOML source, not Python strings."""
    fields = {
        "rule_id": '"bsn"',
        "match": f'"{_TARGET}"',
        "path": '"data.txt"',
        "reason": '"Synthetic test fixture"',
    } | overrides
    lines = ["[[allow]]"] + [f"{key} = {value}" for key, value in fields.items()]
    return "\n".join(lines) + "\n"


_VALID_OTHER = _entry(match=f'"{_OTHER}"', reason='"Synthetic valid neighbour"')


def _repo(root: Path, allow: str | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".zeppelin.toml").write_text(_CONFIG, encoding="utf-8")
    (root / "data.txt").write_text(f"bsn: {_TARGET}\nbsn: {_OTHER}\n", encoding="utf-8")
    if allow is not None:
        (root / ".zeppelin-allow").write_text(allow, encoding="utf-8")
    return root


def _invoke(*args: str):
    return CliRunner().invoke(main, list(args))


def _scan(root: Path, *extra: str):
    return _invoke("scan", str(root), "--no-cache", *extra)


def _warnings(caplog) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING)


def _expected_problem(field: str, type_name: str) -> str:
    return f"a non-string {field} ({type_name})"


# ---------------------------------------------------------------------------
# zeppelin scan
# ---------------------------------------------------------------------------


class TestScan:
    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_wrong_type_is_reported_and_suppresses_nothing(
        self, tmp_path, caplog, field, type_name, value
    ):
        """The bad entry is named, skipped, and its valid neighbour still applies."""
        root = _repo(tmp_path / "repo", _entry(**{field: value}) + "\n" + _VALID_OTHER)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "1 active, 1 accepted" in result.output
        warnings = _warnings(caplog)
        assert str(root / ".zeppelin-allow") in warnings
        assert "allow entry 1" in warnings
        assert _expected_problem(field, type_name) in warnings
        # The valid neighbour is not reported.
        assert "allow entry 2" not in warnings

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_valid_entry_before_the_invalid_one_also_applies(
        self, tmp_path, field, type_name, value
    ):
        """Order does not matter: one bad entry never disables the whole file."""
        root = _repo(tmp_path / "repo", _VALID_OTHER + "\n" + _entry(**{field: value}))

        result = _scan(root)

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "1 active, 1 accepted" in result.output

    def test_empty_rule_id_is_invalid(self, tmp_path, caplog):
        """``rule_id`` is required; an empty one can never name a finding."""
        root = _repo(tmp_path / "repo", _entry(rule_id='""', path='""', match='""'))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "2 active, 0 accepted" in result.output
        assert "allow entry 1 has no rule_id (mandatory)" in _warnings(caplog)

    def test_missing_rule_id_is_invalid(self, tmp_path, caplog):
        allow = '[[allow]]\nmatch = "123456782"\nreason = "Synthetic test fixture"\n'
        root = _repo(tmp_path / "repo", allow)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "2 active, 0 accepted" in result.output
        assert "allow entry 1 has no rule_id (mandatory)" in _warnings(caplog)

    def test_empty_reason_is_invalid(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _entry(reason='""') + "\n" + _VALID_OTHER)

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "1 active, 1 accepted" in result.output
        assert "allow entry 1 for 'bsn' has no reason (mandatory)" in _warnings(caplog)

    def test_empty_match_with_a_path_is_a_valid_wildcard(self, tmp_path, caplog):
        """An empty string is the documented wildcard, not a type error."""
        root = _repo(tmp_path / "repo", _entry(match='""'))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert result.exit_code == EXIT_CODES[TLPLevel.GREEN], result.output
        assert "0 active, 2 accepted" in result.output
        assert "allow entry" not in _warnings(caplog)

    def test_empty_path_with_a_match_is_valid_and_unscoped(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _entry(path='""'))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "1 active, 1 accepted" in result.output
        assert "allow entry" not in _warnings(caplog)

    def test_empty_match_and_empty_path_is_invalid(self, tmp_path, caplog):
        root = _repo(tmp_path / "repo", _entry(match='""', path='""'))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "2 active, 0 accepted" in result.output
        assert "neither match nor path" in _warnings(caplog)

    def test_unknown_key_is_ignored(self, tmp_path, caplog):
        """Unknown keys stay ignored, whatever their type; the entry still applies."""
        root = _repo(tmp_path / "repo", _entry(expires="2026-01-01", ticket="[1, 2]"))

        with caplog.at_level(logging.WARNING):
            result = _scan(root)

        assert "1 active, 1 accepted" in result.output
        assert "allow entry" not in _warnings(caplog)

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_wrong_type_in_org_allow_file(self, tmp_path, caplog, field, type_name, value):
        """An invalid org entry is named and skipped; it cannot break every repo's scan."""
        root = _repo(tmp_path / "repo")
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin-allow").write_text(
            _entry(**{field: value}) + "\n" + _VALID_OTHER, encoding="utf-8"
        )

        with caplog.at_level(logging.WARNING):
            result = _scan(root, "--org-config", str(org))

        assert result.exit_code == EXIT_CODES[TLPLevel.AMBER], result.output
        assert "1 active, 1 accepted" in result.output
        warnings = _warnings(caplog)
        assert str(org / ".zeppelin-allow") in warnings
        assert _expected_problem(field, type_name) in warnings


# ---------------------------------------------------------------------------
# zeppelin baseline
# ---------------------------------------------------------------------------


class TestBaseline:
    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_baseline_adds_an_entry_for_what_the_invalid_one_targets(
        self, tmp_path, field, type_name, value
    ):
        """The invalid entry covers nothing, so baseline must add a real one."""
        root = _repo(tmp_path / "repo", _entry(**{field: value}) + "\n" + _VALID_OTHER)

        result = _invoke("baseline", str(root), "--reason", "onboarding")

        assert result.exit_code == 0, result.output
        assert "Added 1 entries" in result.output
        with open(root / ".zeppelin-allow", "rb") as f:
            added = tomllib.load(f)["allow"][-1]
        assert added == {"rule_id": "bsn", "match": _TARGET, "reason": "onboarding"}

        rescan = _scan(root)
        assert rescan.exit_code == EXIT_CODES[TLPLevel.GREEN], rescan.output

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_baseline_with_invalid_org_entry(self, tmp_path, field, type_name, value):
        root = _repo(tmp_path / "repo")
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin-allow").write_text(
            _entry(**{field: value}) + "\n" + _VALID_OTHER, encoding="utf-8"
        )

        result = _invoke("baseline", str(root), "--reason", "onboarding", "--org-config", str(org))

        assert result.exit_code == 0, result.output
        # The org's valid entry covers one finding; the invalid one covers nothing.
        assert "Added 1 entries" in result.output


# ---------------------------------------------------------------------------
# zeppelin clean
# ---------------------------------------------------------------------------


class TestClean:
    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_dry_run_reports_the_entry_as_invalid(self, tmp_path, field, type_name, value):
        allow = _entry(**{field: value}) + "\n" + _VALID_OTHER
        root = _repo(tmp_path / "repo", allow)

        result = _invoke("clean", str(root), "--dry-run")

        assert result.exit_code == 0, result.output
        assert "Invalid (1)" in result.output
        assert f"has {_expected_problem(field, type_name)}" in result.output
        assert "(entry 1)" in result.output
        # The valid neighbour is retained, not reported for removal.
        assert "(entry 2)" not in result.output
        assert "1 entry retained" in result.output
        if field == "match":
            # A mistyped match is still redacted, never reprinted in full.
            assert _TARGET not in result.output
        assert (root / ".zeppelin-allow").read_text(encoding="utf-8") == allow

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_clean_removes_only_the_invalid_entry(self, tmp_path, field, type_name, value):
        root = _repo(tmp_path / "repo", _entry(**{field: value}) + "\n" + _VALID_OTHER)

        result = _invoke("clean", str(root))

        assert result.exit_code == 0, result.output
        with open(root / ".zeppelin-allow", "rb") as f:
            remaining = tomllib.load(f)["allow"]
        assert [e["match"] for e in remaining] == [_OTHER]
        rescan = _scan(root)
        assert "1 active, 1 accepted" in rescan.output

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_invalid_org_entry_subsumes_nothing(self, tmp_path, field, type_name, value):
        """A repo entry the invalid org entry would cover must survive cleanup."""
        root = _repo(tmp_path / "repo", _entry(path='"data.txt"'))
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin-allow").write_text(
            _entry(**{field: value, "path": '""'}) if field != "path" else _entry(path=value),
            encoding="utf-8",
        )

        result = _invoke("clean", str(root), "--dry-run", "--org-config", str(org))

        assert result.exit_code == 0, result.output
        assert "Org-subsumed" not in result.output


# ---------------------------------------------------------------------------
# TUI: allow-list management screen and the inspector's allow dialog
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


def _rows(table) -> list[list[str]]:
    return [[str(cell) for cell in table.get_row(key)] for key in table.rows]


class TestAllowListScreen:
    def _app(self, root: Path, result):
        from textual.app import App

        from zeppelin.tui.screens import AllowListManagementScreen

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(root, ZeppelinConfig(), result))

        return _App()

    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_screen_marks_the_invalid_entry(self, tmp_path, field, type_name, value):
        from textual.widgets import DataTable, Static

        root = _repo(tmp_path / "repo", _entry(**{field: value}) + "\n" + _VALID_OTHER)
        result = _scan_result(root)

        async def _test():
            app = self._app(root, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                entry_rows = [row for row in _rows(table) if "LOCAL" in row[-1]]
                assert len(entry_rows) == 2
                assert "INVALID" in entry_rows[0][-1]
                assert "INVALID" not in entry_rows[1][-1]
                # The valid neighbour covers its finding, so it is not stale.
                assert "STALE" not in entry_rows[1][-1]

                warning = screen.query_one("#allowmgmt-allow-error-warning", Static)
                assert warning.display is True
                assert "1 .zeppelin-allow entry is invalid" in str(warning.render())

                # The cursor starts on the invalid entry; its detail says why.
                detail = str(screen.query_one("#allowmgmt-detail", Static).render())
                assert _expected_problem(field, type_name) in detail
                assert "(entry 1)" in detail

                # Unmasking the match must not crash either.
                await pilot.press("m")
                await pilot.pause()

        _run(_test())

    def test_screen_without_invalid_entries_shows_no_warning(self, tmp_path):
        from textual.widgets import Static

        root = _repo(tmp_path / "repo", _VALID_OTHER)
        result = _scan_result(root)

        async def _test():
            app = self._app(root, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#allowmgmt-allow-error-warning", Static)
                assert warning.display is False

        _run(_test())


class TestInspectorAllowDialog:
    @pytest.mark.parametrize(("field", "type_name", "value"), _CASES)
    def test_allow_write_next_to_an_invalid_entry(self, tmp_path, field, type_name, value):
        """Allow-listing re-resolves the file; an invalid entry must not crash it."""
        from textual.app import App

        from zeppelin.tui.dialogs import AllowListDialog, FindingInspectorScreen
        from zeppelin.tui.screens import ResultsScreen

        root = _repo(tmp_path / "repo", _entry(**{field: value}))
        result = _scan_result(root)
        assert len(result.findings) == 2

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(root, ZeppelinConfig(), result))

        async def _test():
            app = _App()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                inspector = app.screen
                assert isinstance(inspector, FindingInspectorScreen)
                target = inspector.finding
                inspector.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("Synthetic test fixture", root, None))
                await pilot.pause()
                assert target.allowed is True
                others = [f for f in result.findings if f is not target]
                assert [f.allowed for f in others] == [False]

        _run(_test())


# ---------------------------------------------------------------------------
# Defence in depth for callers that skip validation
# ---------------------------------------------------------------------------


class TestHelpersNeverRaise:
    def _finding(self):
        from zeppelin.models import Category, Finding, Severity

        return Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.txt",
            line_number=1,
            match=_TARGET,
        )

    @pytest.mark.parametrize(
        "entry",
        [
            {"rule_id": "bsn", "match": 123456782, "path": "data.txt"},
            {"rule_id": "bsn", "match": [_TARGET], "path": "data.txt"},
            {"rule_id": "bsn", "match": _TARGET, "path": 123},
            {"rule_id": "bsn", "match": _TARGET, "path": ["data.txt"]},
            {"rule_id": "bsn", "path": {"dir": "data.txt"}},
        ],
        ids=["match-int", "match-array", "path-int", "path-array", "wildcard-path-table"],
    )
    def test_entry_covers_treats_a_non_string_field_as_covering_nothing(self, entry):
        """Not a wildcard, not unscoped: a mistyped field covers nothing."""
        from zeppelin.allowlist import entry_covers

        assert entry_covers(entry, self._finding()) is False

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(123456782, "1234*****"), (True, "****"), ([_TARGET], "['12*********")],
    )
    def test_redact_match_accepts_any_value(self, value, expected):
        from zeppelin.allow_entries import redact_match

        assert redact_match(value) == expected


# ---------------------------------------------------------------------------
# TUI: editing a reason keeps the screen in step with the file
# ---------------------------------------------------------------------------


class TestEditReasonOnInvalidEntry:
    def _app(self, root: Path, result):
        from textual.app import App

        from zeppelin.tui.screens import AllowListManagementScreen

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(root, ZeppelinConfig(), result))

        return _App()

    def test_adding_the_missing_reason_makes_the_entry_live(self, tmp_path):
        """The INVALID mark must not outlive the defect the user just fixed.

        Otherwise the screen keeps calling a now-live entry "suppresses
        nothing" and ``S`` offers it for deletion.
        """
        from textual.widgets import DataTable, Static

        allow = f'[[allow]]\nrule_id = "bsn"\nmatch = "{_TARGET}"\n'
        root = _repo(tmp_path / "repo", allow)
        result = _scan_result(root)

        async def _test():
            app = self._app(root, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                warning = screen.query_one("#allowmgmt-allow-error-warning", Static)
                [row] = [r for r in _rows(table) if "LOCAL" in r[-1]]
                assert "INVALID" in row[-1]
                assert warning.display is True

                await pilot.press("e")
                await pilot.pause()
                app.screen.dismiss("Synthetic test fixture")
                await pilot.pause()

                # The file and the scanner now agree the entry is live ...
                assert "1 active, 1 accepted" in _scan(root).output
                # ... and so does the screen.
                [row] = [r for r in _rows(table) if "LOCAL" in r[-1]]
                assert "INVALID" not in row[-1]
                assert "STALE" not in row[-1]
                assert warning.display is False
                detail = str(screen.query_one("#allowmgmt-detail", Static).render())
                assert "INVALID" not in detail
                assert "affects 1 finding" in detail

                await pilot.press("S")
                await pilot.pause()
                assert screen._selected_entry_ids == set()

        _run(_test())

    def test_reason_edit_keeps_an_entry_invalid_for_another_defect(self, tmp_path):
        from textual.widgets import DataTable

        allow = '[[allow]]\nrule_id = "bsn"\nmatch = 123456782\n'
        root = _repo(tmp_path / "repo", allow)
        result = _scan_result(root)

        async def _test():
            app = self._app(root, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                app.screen.dismiss("Synthetic test fixture")
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                [row] = [r for r in _rows(table) if "LOCAL" in r[-1]]
                assert "INVALID" in row[-1]

        _run(_test())

    @pytest.mark.parametrize("value", ["true", "0", "[]", '{ text = "x" }', "2026-01-01"])
    def test_edit_refused_when_the_reason_is_not_a_string(self, tmp_path, value):
        """Inserting a second ``reason`` key would make the whole file unparseable."""
        from zeppelin.tui.dialogs import EditReasonDialog

        allow = (
            f'[[allow]]\nrule_id = "bsn"\nmatch = "{_TARGET}"\nreason = {value}\n\n' + _VALID_OTHER
        )
        root = _repo(tmp_path / "repo", allow)
        before = (root / ".zeppelin-allow").read_bytes()
        result = _scan_result(root)

        async def _test():
            app = self._app(root, result)
            notices: list[str] = []
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                screen.notify = lambda message, **_: notices.append(message)
                await pilot.press("e")
                await pilot.pause()
                assert not isinstance(app.screen, EditReasonDialog)
            return notices

        notices = _run(_test())
        assert (root / ".zeppelin-allow").read_bytes() == before
        assert len(notices) == 1
        assert "Cannot edit this reason" in notices[0]
        assert "entry 1" in notices[0]
        assert "by hand" in notices[0]

    def test_edit_helper_refuses_a_non_string_reason(self, tmp_path):
        from zeppelin.allow_entries import edit_entry_reason, load_allow_entries

        allow = f'[[allow]]\nrule_id = "bsn"\nmatch = "{_TARGET}"\nreason = true\n'
        root = _repo(tmp_path / "repo", allow)
        [entry] = load_allow_entries(root)

        with pytest.raises(ValueError, match="not a quoted string"):
            edit_entry_reason(entry, "Synthetic test fixture")
        assert (root / ".zeppelin-allow").read_text(encoding="utf-8") == allow


# ---------------------------------------------------------------------------
# clean: an entry corrected between classification and rewrite is kept
# ---------------------------------------------------------------------------


class TestApplyRemovalsRechecksValidity:
    """``clean`` classifies, scans, then rewrites; a user can fix the file between.

    The removal must re-check that the entry at that position is still the
    invalid one. Comparing only the text rendering would take ``match = 123``
    and ``match = "123"`` for the same entry and cut the corrected, now live
    one.
    """

    @pytest.mark.parametrize(
        ("classified", "on_disk"),
        [
            (_entry(match="123456782"), _entry(match=f'"{_TARGET}"')),
            (_entry(match="false", path='"data.txt"'), _entry(match='"false"')),
            (_entry(path="0"), _entry(path='"0"')),
            (_entry(reason="true"), _entry(reason='"true"')),
            (
                f'[[allow]]\nrule_id = "bsn"\nmatch = "{_TARGET}"\n',
                _entry(path='""', reason='"Reason added before the rewrite"'),
            ),
        ],
        ids=[
            "match-quoted",
            "match-false-quoted",
            "path-zero-quoted",
            "reason-quoted",
            "reason-added",
        ],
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

    def test_unchanged_invalid_entry_is_removed(self, tmp_path):
        from zeppelin.allow_entries import apply_removals, load_allow_entries

        root = _repo(tmp_path / "repo", _VALID_OTHER + "\n" + _entry(match="123456782"))
        target = load_allow_entries(root)[1]

        apply_removals([target])

        with open(root / ".zeppelin-allow", "rb") as f:
            assert [e["match"] for e in tomllib.load(f)["allow"]] == [_OTHER]
