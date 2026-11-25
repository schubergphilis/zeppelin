"""Tests for allow-list encoding safety.

Covers:
- suggest_reasons() produces ASCII-only predefined reasons
- ASCII validation logic for custom reason inputs
- _load_allow_files() and apply_allow_list() returning parse errors as structured data
- ScanResult stores allow_errors
- CLI prints parse errors to stderr

All test data uses obviously fake values -- no real secrets or PII.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from zeppelin.allowlist import _load_allow_files, apply_allow_list
from zeppelin.cli import main
from zeppelin.models import Category, Finding, ScanResult, Severity, TLPLevel
from zeppelin.tui.dialogs import suggest_reasons

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        category=Category.PII,
        severity=Severity.HIGH,
        confidence=0.90,
        file_path="src/app.py",
        line_number=10,
        match="fake-match-value-00000",
        plugin="regex_pii",
    )
    defaults.update(kwargs)
    return Finding(**defaults)


_VALID_TOML = (
    "[[allow]]\n"
    'rule_id = "test-rule"\n'
    'match = "fake-match-value-00000"\n'
    'reason = "Test fixture with synthetic data"\n'
)

_BROKEN_TOML = "this is not valid toml [[["


# ---------------------------------------------------------------------------
# Task 1.2 — suggest_reasons() returns ASCII-only strings
# ---------------------------------------------------------------------------


class TestSuggestReasonsAsciiOnly:
    """All strings returned by suggest_reasons() must be ASCII-only."""

    def _assert_all_ascii(self, reasons: list[str]) -> None:
        for reason in reasons:
            assert reason.isascii(), f"Non-ASCII character found in predefined reason: {reason!r}"

    def test_suggest_reasons_ascii_only_empty_list(self):
        """suggest_reasons() with no findings returns ASCII-only strings."""
        reasons = suggest_reasons([])
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_secret_finding(self):
        """suggest_reasons() for a SECRET finding returns ASCII-only strings."""
        finding = _make_finding(
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            rule_id="hardcoded-secret",
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_pii_finding(self):
        """suggest_reasons() for a PII finding returns ASCII-only strings."""
        finding = _make_finding(
            category=Category.PII,
            rule_id="email",
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_infrastructure_finding(self):
        """suggest_reasons() for an INFRASTRUCTURE finding returns ASCII-only strings."""
        finding = _make_finding(
            category=Category.INFRASTRUCTURE,
            rule_id="private-ip",
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_test_context_metadata(self):
        """suggest_reasons() for a finding with test_context metadata returns ASCII-only."""
        finding = _make_finding(
            category=Category.SECRET,
            rule_id="connection-string",
            metadata={"test_context": True},
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_pii_dataset_metadata(self):
        """suggest_reasons() for a finding with pii_dataset metadata returns ASCII-only."""
        finding = _make_finding(
            category=Category.PII,
            rule_id="bsn",
            metadata={"pii_dataset": True},
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_column_inferred_pii(self):
        """suggest_reasons() for column-inferred PII returns ASCII-only strings."""
        finding = _make_finding(
            category=Category.PII,
            rule_id="column-inferred-email",
        )
        reasons = suggest_reasons([finding])
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_ascii_only_mixed_categories(self):
        """suggest_reasons() with mixed-category findings returns ASCII-only strings."""
        findings = [
            _make_finding(category=Category.SECRET, rule_id="hardcoded-secret", line_number=1),
            _make_finding(category=Category.PII, rule_id="email", line_number=2),
            _make_finding(category=Category.INFRASTRUCTURE, rule_id="private-ip", line_number=3),
        ]
        reasons = suggest_reasons(findings)
        assert len(reasons) > 0
        self._assert_all_ascii(reasons)

    def test_suggest_reasons_no_em_dash(self):
        """No predefined reason contains an em dash (U+2014)."""
        categories = [Category.SECRET, Category.PII, Category.INFRASTRUCTURE, Category.CUSTOM]
        for cat in categories:
            finding = _make_finding(category=cat)
            reasons = suggest_reasons([finding])
            for reason in reasons:
                assert "\u2014" not in reason, f"Em dash found in reason for {cat!r}: {reason!r}"

    def test_suggest_reasons_no_curly_quotes(self):
        """No predefined reason contains curly quote characters."""
        finding = _make_finding(category=Category.PII, rule_id="person-name")
        reasons = suggest_reasons([finding])
        curly_quotes = {"\u2018", "\u2019", "\u201c", "\u201d"}
        for reason in reasons:
            found = curly_quotes & set(reason)
            assert not found, f"Curly quote character(s) {found!r} found in reason: {reason!r}"


# ---------------------------------------------------------------------------
# Task 2.3 — ASCII validation logic for custom reason strings
# ---------------------------------------------------------------------------


class TestAsciiReasonValidation:
    """The validation logic used by TUI dialogs must accept ASCII and reject non-ASCII."""

    def test_ascii_reason_accepted_plain(self):
        """A plain ASCII reason string passes str.isascii()."""
        reason = "Test fixture with synthetic data"
        assert reason.isascii()

    def test_ascii_reason_accepted_with_punctuation(self):
        """ASCII reason with common punctuation passes str.isascii()."""
        reason = "False positive - not actually sensitive data"
        assert reason.isascii()

    def test_ascii_reason_accepted_alphanumeric(self):
        """Alphanumeric ASCII reason passes str.isascii()."""
        reason = "Development environment only v2.0"
        assert reason.isascii()

    def test_ascii_reason_accepted_empty_string(self):
        """Empty string is technically ASCII (validation elsewhere rejects empty)."""
        assert "".isascii()

    def test_non_ascii_em_dash_rejected(self):
        """Em dash (U+2014) is detected as non-ASCII."""
        reason = "Test fixture \u2014 not real data"
        assert not reason.isascii()

    def test_non_ascii_curly_left_single_quote_rejected(self):
        """Left single curly quote (U+2018) is detected as non-ASCII."""
        reason = "It\u2018s a test fixture"
        assert not reason.isascii()

    def test_non_ascii_curly_right_single_quote_rejected(self):
        """Right single curly quote (U+2019) is detected as non-ASCII."""
        reason = "User\u2019s test data"
        assert not reason.isascii()

    def test_non_ascii_curly_double_quotes_rejected(self):
        """Curly double quotes (U+201C/U+201D) are detected as non-ASCII."""
        reason = "\u201cFake\u201d placeholder value"
        assert not reason.isascii()

    def test_non_ascii_accented_letter_rejected(self):
        """Accented Latin letter (e.g. é) is detected as non-ASCII."""
        reason = "Donn\u00e9es anonymis\u00e9es"
        assert not reason.isascii()

    def test_non_ascii_cjk_character_rejected(self):
        """CJK character is detected as non-ASCII."""
        reason = "\u6d4b\u8bd5\u6570\u636e"  # "test data" in simplified Chinese
        assert not reason.isascii()

    def test_non_ascii_en_dash_rejected(self):
        """En dash (U+2013) is detected as non-ASCII."""
        reason = "Pages 1\u20135"
        assert not reason.isascii()

    def test_ascii_hyphen_accepted(self):
        """ASCII hyphen-minus (U+002D) passes -- it is the safe replacement for em/en dash."""
        reason = "False positive - not sensitive"
        assert reason.isascii()

    @pytest.mark.parametrize(
        "reason",
        [
            "Test fixture with synthetic data",
            "False positive - not actually sensitive data",
            "Development/local connection string - not production",
            "Example or placeholder credential - not a real secret",
            "Anonymized data - not real PII",
            "Internal infrastructure reference - no external exposure risk",
            "Generic or role-based email address, not personal",
            "Not a person's name in this context",
            "Reviewed PII dataset - contains anonymized data",
        ],
    )
    def test_all_expected_predefined_reasons_are_ascii(self, reason: str):
        """Each expected predefined reason string is ASCII-safe."""
        assert reason.isascii(), f"Expected predefined reason is not ASCII: {reason!r}"


# ---------------------------------------------------------------------------
# append_allow_entry resilience — appending to files with invalid encoding
# ---------------------------------------------------------------------------


class TestAppendAllowEntryResilience:
    """append_allow_entry must not crash when the existing file has bad encoding."""

    def test_append_to_file_with_invalid_utf8(self, tmp_path):
        """Appending to a .zeppelin-allow with cp1252 bytes must not raise."""
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        # Write content with cp1252 em dash (byte 0x97) - invalid UTF-8
        allow_file.write_bytes(
            b"[[allow]]\n"
            b'rule_id = "old-rule"\n'
            b'match = "old-match"\n'
            b'reason = "Old reason \x97 not real"\n'
        )

        # Must not crash
        append_allow_entry(allow_file, "email", "dev@example.test", "Test reason")

        # The new entry must be present and original bytes preserved
        raw = allow_file.read_bytes()
        assert b'rule_id = "email"' in raw
        assert b'reason = "Test reason"' in raw
        assert b"\x97" in raw  # original bad byte preserved

    def test_append_to_file_with_multiple_bad_bytes(self, tmp_path):
        """Multiple non-UTF-8 bytes in existing file do not prevent appending."""
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        # cp1252 curly quotes (0x93, 0x94) and euro sign (0x80)
        allow_file.write_bytes(
            b'[[allow]]\nrule_id = "old"\nmatch = "old"\nreason = "\x93reviewed\x94 for \x80100"\n'
        )

        append_allow_entry(allow_file, "bsn", "123456782", "Test BSN")

        raw = allow_file.read_bytes()
        assert b'rule_id = "bsn"' in raw

    def test_append_rejects_non_ascii_reason(self, tmp_path):
        """append_allow_entry raises ValueError for non-ASCII reasons."""
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        with pytest.raises(ValueError, match="ASCII"):
            append_allow_entry(allow_file, "rule", "match", "reason \u2014 bad")


# ---------------------------------------------------------------------------
# Task 3.4 — Parse error collection from _load_allow_files / apply_allow_list
# ---------------------------------------------------------------------------


class TestLoadAllowFilesParseErrors:
    """_load_allow_files() reports broken .zeppelin-allow files in the errors list."""

    def test_load_allow_files_returns_errors_for_broken_file(self, tmp_path):
        """Broken .zeppelin-allow file is reported in the errors list."""
        (tmp_path / ".zeppelin-allow").write_text(_BROKEN_TOML)

        _entries, errors = _load_allow_files(tmp_path)

        assert len(errors) == 1
        err_path, err_msg = errors[0]
        assert err_path == tmp_path / ".zeppelin-allow"
        assert isinstance(err_msg, str)
        assert len(err_msg) > 0

    def test_load_allow_files_returns_errors_for_multiple_broken_files(self, tmp_path):
        """Each broken file appears as a separate entry in errors."""
        (tmp_path / "subdir_a").mkdir()
        (tmp_path / "subdir_b").mkdir()
        (tmp_path / "subdir_a" / ".zeppelin-allow").write_text(_BROKEN_TOML)
        (tmp_path / "subdir_b" / ".zeppelin-allow").write_text("[[[ also broken")

        _entries, errors = _load_allow_files(tmp_path)

        assert len(errors) == 2
        error_paths = {err[0] for err in errors}
        assert tmp_path / "subdir_a" / ".zeppelin-allow" in error_paths
        assert tmp_path / "subdir_b" / ".zeppelin-allow" in error_paths

    def test_load_allow_files_valid_and_broken_mixed(self, tmp_path):
        """Valid entries are loaded even when other files are broken."""
        (tmp_path / "good").mkdir()
        (tmp_path / "bad").mkdir()
        (tmp_path / "good" / ".zeppelin-allow").write_text(_VALID_TOML)
        (tmp_path / "bad" / ".zeppelin-allow").write_text(_BROKEN_TOML)

        entries, errors = _load_allow_files(tmp_path)

        # One broken file reported
        assert len(errors) == 1
        # Valid entries still loaded
        assert len(entries) == 1
        # The valid entries dict contains the allow list from good/
        good_rel = Path("good")
        assert good_rel in entries
        assert len(entries[good_rel]) == 1

    def test_load_allow_files_no_errors_for_valid_files(self, tmp_path):
        """No errors reported when all files parse cleanly."""
        (tmp_path / ".zeppelin-allow").write_text(_VALID_TOML)

        _entries, errors = _load_allow_files(tmp_path)

        assert errors == []

    def test_load_allow_files_empty_directory(self, tmp_path):
        """No errors and no entries when no .zeppelin-allow files exist."""
        entries, errors = _load_allow_files(tmp_path)

        assert entries == {}
        assert errors == []


class TestApplyAllowListPropagatesErrors:
    """apply_allow_list() returns parse errors alongside its findings result."""

    def test_apply_allow_list_returns_tuple(self, tmp_path):
        """apply_allow_list() always returns a 2-tuple."""
        findings = [_make_finding()]
        result = apply_allow_list(findings, tmp_path)
        assert isinstance(result, tuple)
        assert len(result) == 2

    def test_apply_allow_list_propagates_errors(self, tmp_path):
        """apply_allow_list returns parse errors alongside findings."""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / ".zeppelin-allow").write_text(_BROKEN_TOML)
        finding = _make_finding(file_path="src/app.py")

        result_findings, errors = apply_allow_list([finding], tmp_path)

        assert len(errors) == 1
        err_path, err_msg = errors[0]
        assert err_path == tmp_path / "src" / ".zeppelin-allow"
        assert isinstance(err_msg, str)
        # Finding is not allowed (broken file is skipped)
        assert result_findings[0].allowed is False

    def test_apply_allow_list_no_errors_on_clean_files(self, tmp_path):
        """apply_allow_list returns empty errors list when all files are valid."""
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / ".zeppelin-allow").write_text(_VALID_TOML)
        finding = _make_finding(file_path="src/app.py")

        result_findings, errors = apply_allow_list([finding], tmp_path)

        assert errors == []
        assert result_findings[0].allowed is True

    def test_apply_allow_list_errors_do_not_prevent_valid_matching(self, tmp_path):
        """Valid allow entries still match even when other files are broken."""
        (tmp_path / "good").mkdir()
        (tmp_path / "bad").mkdir()
        (tmp_path / "good" / ".zeppelin-allow").write_text(_VALID_TOML)
        (tmp_path / "bad" / ".zeppelin-allow").write_text(_BROKEN_TOML)

        finding = _make_finding(file_path="good/app.py")
        result_findings, errors = apply_allow_list([finding], tmp_path)

        assert len(errors) == 1
        assert result_findings[0].allowed is True

    def test_apply_allow_list_error_message_is_non_empty_string(self, tmp_path):
        """Error messages from parse failures are non-empty strings."""
        (tmp_path / ".zeppelin-allow").write_text(_BROKEN_TOML)
        findings = [_make_finding()]

        _result_findings, errors = apply_allow_list(findings, tmp_path)

        assert len(errors) == 1
        _path, msg = errors[0]
        assert isinstance(msg, str)
        assert msg.strip() != ""


# ---------------------------------------------------------------------------
# Task 4.3 — ScanResult stores allow_errors
# ---------------------------------------------------------------------------


class TestScanResultAllowErrors:
    """ScanResult carries allow_errors from the scanning pipeline."""

    def test_scan_result_stores_allow_errors(self):
        """ScanResult can store allow_errors."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(Path("bad.toml"), "parse error")],
        )
        assert len(result.allow_errors) == 1
        stored_path, stored_msg = result.allow_errors[0]
        assert stored_path == Path("bad.toml")
        assert stored_msg == "parse error"

    def test_scan_result_default_no_errors(self):
        """ScanResult defaults to empty allow_errors."""
        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[], suppressed=[])
        assert result.allow_errors == []

    def test_scan_result_stores_multiple_allow_errors(self):
        """ScanResult can store multiple parse errors."""
        errors = [
            (Path("dir_a/.zeppelin-allow"), "invalid TOML at line 3"),
            (Path("dir_b/.zeppelin-allow"), "unexpected character"),
        ]
        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[],
            suppressed=[],
            allow_errors=errors,
        )
        assert len(result.allow_errors) == 2

    def test_scan_result_allow_errors_are_path_str_tuples(self):
        """allow_errors entries are (Path, str) tuples."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(Path("some/.zeppelin-allow"), "error detail here")],
        )
        err_path, err_msg = result.allow_errors[0]
        assert isinstance(err_path, Path)
        assert isinstance(err_msg, str)


# ---------------------------------------------------------------------------
# Task 4.3 — TUI screens display warnings for parse errors
# ---------------------------------------------------------------------------


class TestTuiParseErrorWarningBanners:
    """TUI screens show/hide warning banners based on allow_errors.

    Screens are rooted at an empty ``tmp_path``: the allow-list management
    screen loads every ``.zeppelin-allow`` under its root, so rooting it at
    ``/tmp`` would pick up whatever other tests and tools left there.
    """

    def _make_results_app(self, root: Path, result: ScanResult):
        from textual.app import App

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import ResultsScreen

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(root, ZeppelinConfig(), result))

        return _App()

    def _make_allowmgmt_app(self, root: Path, result: ScanResult):
        from textual.app import App

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import AllowListManagementScreen

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(root, ZeppelinConfig(), result))

        return _App()

    def test_results_screen_shows_warning_when_errors(self, tmp_path):
        """ResultsScreen displays warning banner when allow_errors is non-empty."""
        import asyncio

        from textual.widgets import Static

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(Path("/tmp/.zeppelin-allow"), "bad encoding")],
        )

        async def _test():
            app = self._make_results_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#allow-error-warning", Static)
                assert warning.display is True
                text = str(warning.render())
                assert "1" in text
                assert "file is not a valid allow file" in text

        asyncio.run(_test())

    def test_results_screen_hides_warning_when_no_errors(self, tmp_path):
        """ResultsScreen hides warning banner when allow_errors is empty."""
        import asyncio

        from textual.widgets import Static

        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[], suppressed=[])

        async def _test():
            app = self._make_results_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#allow-error-warning", Static)
                assert warning.display is False

        asyncio.run(_test())

    def test_allowmgmt_screen_shows_warning_when_errors(self, tmp_path):
        """AllowListManagementScreen displays warning when allow_errors is non-empty."""
        import asyncio

        from textual.widgets import Static

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[
                (Path("/tmp/a/.zeppelin-allow"), "err1"),
                (Path("/tmp/b/.zeppelin-allow"), "err2"),
            ],
        )

        async def _test():
            app = self._make_allowmgmt_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#allowmgmt-allow-error-warning", Static)
                assert warning.display is True
                text = str(warning.render())
                assert "2" in text

        asyncio.run(_test())

    def test_banner_for_valid_toml_that_is_not_an_allow_file(self, tmp_path):
        """SPEC allow-file-recognition: banner for valid TOML that is not an allow file."""
        import asyncio

        from textual.widgets import Static

        from zeppelin.config import ZeppelinConfig
        from zeppelin.scanner import Scanner

        (tmp_path / ".zeppelin-allow").write_text(
            'title = "accepted"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Test fixture"\n'
        )
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result = Scanner(config, cache_mode="off").scan(tmp_path)
        expected = "Warning: 1 .zeppelin-allow file is not a valid allow file"

        async def _test():
            for app, widget in (
                (self._make_results_app(tmp_path, result), "#allow-error-warning"),
                (self._make_allowmgmt_app(tmp_path, result), "#allowmgmt-allow-error-warning"),
            ):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    warning = app.screen.query_one(widget, Static)
                    assert warning.display is True
                    assert expected in str(warning.render())

        asyncio.run(_test())

    def test_allowmgmt_screen_hides_warning_when_no_errors(self, tmp_path):
        """AllowListManagementScreen hides warning when allow_errors is empty."""
        import asyncio

        from textual.widgets import Static

        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[], suppressed=[])

        async def _test():
            app = self._make_allowmgmt_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#allowmgmt-allow-error-warning", Static)
                assert warning.display is False

        asyncio.run(_test())


# ---------------------------------------------------------------------------
# Task 5.2 — CLI warns on parse errors
# ---------------------------------------------------------------------------


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


def _mock_scanner_with_errors(scan_result: ScanResult):
    """Return a Scanner class mock that returns scan_result from .scan()."""
    mock = MagicMock()
    mock.return_value.scan.return_value = scan_result
    return mock


class TestCliWarnsOnParseErrors:
    """CLI prints allow-list parse errors to stderr."""

    def test_cli_warns_on_parse_errors(self, runner, tmp_path):
        """CLI outputs warning to stderr for unparseable .zeppelin-allow files."""
        broken_allow = tmp_path / ".zeppelin-allow"
        broken_allow.write_text(_BROKEN_TOML)

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(broken_allow, "invalid TOML syntax")],
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner_with_errors(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "Warning" in result.stderr or "warning" in result.stderr.lower()
        assert str(broken_allow) in result.stderr

    def test_cli_no_stderr_warning_on_clean_scan(self, runner, tmp_path):
        """CLI produces no allow-list warning when there are no parse errors."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[],
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner_with_errors(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "Failed to parse" not in result.stderr

    def test_cli_stderr_contains_error_path(self, runner, tmp_path):
        """CLI stderr warning includes the path of the broken file."""
        broken_allow = tmp_path / "src" / ".zeppelin-allow"
        broken_allow.parent.mkdir()
        broken_allow.write_text(_BROKEN_TOML)

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(broken_allow, "parse error detail")],
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner_with_errors(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert str(broken_allow) in result.stderr

    def test_cli_stderr_one_warning_per_broken_file(self, runner, tmp_path):
        """CLI prints one warning line per broken .zeppelin-allow file."""
        broken_a = tmp_path / "a" / ".zeppelin-allow"
        broken_b = tmp_path / "b" / ".zeppelin-allow"
        broken_a.parent.mkdir()
        broken_b.parent.mkdir()
        broken_a.write_text(_BROKEN_TOML)
        broken_b.write_text(_BROKEN_TOML)

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[
                (broken_a, "invalid TOML"),
                (broken_b, "invalid TOML"),
            ],
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner_with_errors(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert str(broken_a) in result.stderr
        assert str(broken_b) in result.stderr

    def test_cli_exit_code_unaffected_by_parse_errors(self, runner, tmp_path):
        """Parse errors alone do not change the scan exit code (TLP still governs)."""
        broken_allow = tmp_path / ".zeppelin-allow"
        broken_allow.write_text(_BROKEN_TOML)

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            allow_errors=[(broken_allow, "parse error")],
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner_with_errors(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        # GREEN -> exit code 0, regardless of parse errors
        assert result.exit_code == 0
