"""Tests for the gitleaks wrapper plugin."""

import json
import logging
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import PluginExecutionError, PluginInitError
from zeppelin.plugins.gitleaks import GitleaksPlugin

# All tests in this module assert the genuine fail-loud / raising behaviour of
# GitleaksPlugin.  They mock shutil.which and subprocess.run themselves, so
# the conftest autouse fixture must not neutralise them.
pytestmark = pytest.mark.real_gitleaks

_PATCH_WHICH = "zeppelin.plugins.gitleaks.shutil.which"
_PATCH_RUN = "subprocess.run"
_BINARY = "/usr/local/bin/gitleaks"
_PATCH_TOPLEVEL = "zeppelin.plugins.gitleaks.GitleaksPlugin._git_top_level"
_PATCH_GIT_DIR = "zeppelin.plugins.gitleaks.GitleaksPlugin._git_dir"


@pytest.fixture(autouse=True)
def _scan_the_root_directly():
    """These tests mock subprocess.run: skip the symbolic-link canary run and
    let gitleaks scan the root directly, as where links cannot be created
    (covered in test_gitleaks_trust_boundary.py)."""
    with patch("zeppelin.plugins.gitleaks._linked_source", return_value=None):
        yield


def _make_run(report_data, *, returncode: int = 0):
    """Return a subprocess.run side_effect that writes report_data on detect calls."""

    def fake_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = returncode
        result.stdout = "v8.18.0" if "version" in cmd else ""
        result.stderr = ""
        if "detect" in cmd:
            for i, arg in enumerate(cmd):
                if arg == "--report-path" and i + 1 < len(cmd):
                    content = "null" if report_data is None else json.dumps(report_data)
                    Path(cmd[i + 1]).write_text(content)
        return result

    return fake_run


class TestRaisesWhenMissing:
    """SPEC plugins-gitleaks/binary-not-installed-raises (converted from graceful-skip)."""

    # SPEC plugins-gitleaks/cli-invocation: binary not installed raises PluginInitError
    def test_raises_plugin_init_error_when_binary_not_found(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value=None),
            pytest.raises(PluginInitError) as exc_info,
        ):
            plugin.scan(context)
        assert exc_info.value.plugin_name == "gitleaks"

    def test_init_error_message_contains_install_guidance(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value=None),
            pytest.raises(PluginInitError) as exc_info,
        ):
            plugin.scan(context)
        msg = str(exc_info.value)
        # Message must point to where to get the binary
        assert "gitleaks" in msg.lower()
        # Message must include the disable opt-out
        assert "--disable-plugin gitleaks" in msg

    def test_not_fatal_plugin_base_but_exact_subtype(self, tmp_path):
        """PluginInitError is the precise type — not just FatalPluginError."""
        from zeppelin.plugins.base import FatalPluginError, PluginExecutionError

        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value=None),
            pytest.raises(PluginInitError),
        ):
            plugin.scan(context)

        # Verify the hierarchy for documentation completeness
        assert issubclass(PluginInitError, FatalPluginError)
        assert not issubclass(PluginInitError, PluginExecutionError)


class TestRaisesOnExecutionFailure:
    """SPEC plugins-gitleaks: error-exit, timeout, unexpected-subprocess-error now raise.

    Converted from graceful-skip tests (previously asserted ``== []``).
    """

    # SPEC plugins-gitleaks/cli-invocation: error exit code raises PluginExecutionError
    def test_error_exit_code_raises_plugin_execution_error(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=126)),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.plugin_name == "gitleaks"

    def test_error_exit_message_contains_exit_code(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=126)),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert "126" in str(exc_info.value)

    def test_exit_code_2_also_raises(self, tmp_path):
        """Exit codes 2..N (any > 1) must raise — only 0 and 1 are normal."""
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=2)),
            pytest.raises(PluginExecutionError),
        ):
            plugin.scan(context)

    def test_signal_kill_negative_returncode_raises(self, tmp_path):
        """OOM-kill / SIGKILL (returncode -9) must raise PluginExecutionError.

        Previously the check was ``if result.returncode > 1``, which silently
        skipped negative return codes — a process killed by SIGKILL (-9) or the
        OOM killer returned a falsy non-positive code and fell through to
        ``return []``.  The fix changed the guard to ``not in (0, 1)`` so every
        signal-killed process fails loud.  This test pins that regression.
        """
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=-9)),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.plugin_name == "gitleaks"
        assert "-9" in str(exc_info.value)

    # SPEC plugins-gitleaks/cli-invocation: missing report after exit 1 raises
    def test_exit_1_no_report_raises_execution_error(self, tmp_path):
        """Exit 1 (findings present) with no report file must raise — NOT return [].

        Exit 1 means gitleaks detected leaks; a missing report there means the
        findings were lost, so silently returning [] would report a clean scan
        and drop real secrets. (Exit 0 + no report is a legitimate clean result;
        that is covered separately in TestRegressionKeepGreen.)
        """
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            result = MagicMock()
            result.returncode = 1
            result.stdout = "v8.18.0" if "version" in cmd else ""
            result.stderr = ""
            # Deliberately do NOT write the report file.
            return result

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.plugin_name == "gitleaks"

    # SPEC plugins-gitleaks/cli-invocation: timeout raises PluginExecutionError
    def test_timeout_raises_plugin_execution_error(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise subprocess.TimeoutExpired(cmd="gitleaks", timeout=300)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.plugin_name == "gitleaks"

    def test_timeout_message_mentions_timeout(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise subprocess.TimeoutExpired(cmd="gitleaks", timeout=300)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        msg = str(exc_info.value).lower()
        assert "timeout" in msg or "timed out" in msg or "300" in msg

    # SPEC plugins-gitleaks/plugin-configuration: timeout out of range
    @pytest.mark.parametrize(
        "value", [0, -5, 604801, 99999999999999999999, "abc", True, None, 1.5e300]
    )
    def test_invalid_timeout_rejected_in_configure(self, value):
        with pytest.raises(PluginInitError, match="timeout option must be a whole number"):
            GitleaksPlugin().configure({"timeout": value})

    @pytest.mark.parametrize(("value", "expected"), [(1, 1), (604800, 604800), ("30", 30)])
    def test_valid_timeout_accepted(self, value, expected):
        plugin = GitleaksPlugin()
        plugin.configure({"timeout": value})
        assert plugin._timeout == expected

    # SPEC plugins-gitleaks/plugin-configuration: timeout
    def test_configured_timeout_is_used_and_named(self, tmp_path):
        plugin = GitleaksPlugin()
        plugin.configure({"timeout": 42})
        seen: list[float] = []

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock(returncode=0, stdout="v8.30.0", stderr="")
                return result
            seen.append(kwargs["timeout"])
            raise subprocess.TimeoutExpired(cmd="gitleaks", timeout=kwargs["timeout"])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(ScanContext(root=tmp_path))

        assert seen == [42]
        message = str(exc_info.value)
        assert "timed out after 42s" in message
        assert "timeout option of the gitleaks plugin" in message
        assert "extra_args" not in message

    # SPEC plugins-gitleaks/cli-invocation: unexpected subprocess error raises PluginExecutionError
    def test_oserror_raises_plugin_execution_error(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)
        original_exc = OSError("binary not executable")

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise original_exc

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.plugin_name == "gitleaks"

    def test_oserror_chained_as_cause(self, tmp_path):
        """The original OSError must be preserved as __cause__ for full tracebacks."""
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)
        original_exc = OSError("binary not executable")

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise original_exc

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            plugin.scan(context)

        assert exc_info.value.__cause__ is original_exc

    def test_execution_error_is_not_init_error(self, tmp_path):
        """Execution failures are PluginExecutionError, not PluginInitError."""
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=126)),
            pytest.raises(PluginExecutionError),
        ):
            plugin.scan(context)

        # Also verify it is NOT a PluginInitError
        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=126)),
        ):
            try:
                plugin.scan(context)
            except PluginInitError:
                pytest.fail("returncode>1 raised PluginInitError — should be PluginExecutionError")
            except PluginExecutionError:
                pass  # correct


class TestRegressionKeepGreen:
    """Regression guard: the 'fail-loud' change must NOT turn legitimate clean results into errors.

    Exit 0 (with or without a report) and exit 1 with a report are valid
    non-error outcomes. These cases are the naive-implementation trap — a clumsy
    refactor that raises on any non-zero exit would break them all. (Exit 1 with
    NO report is the opposite case and must raise — see
    TestRaisesOnExecutionFailure.test_exit_1_no_report_raises_execution_error.)
    """

    # SPEC plugins-gitleaks/cli-invocation: clean scan (exit code 0) still returns []
    def test_exit_0_no_report_returns_empty_not_raises(self, tmp_path):
        """Exit 0 with no report file written must return [] — NOT raise.

        Some gitleaks versions write no report when there are zero findings.
        """
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            result = MagicMock()
            result.returncode = 0
            result.stdout = "v8.18.0" if "version" in cmd else ""
            result.stderr = ""
            # Deliberately do NOT write the report file
            return result

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
        ):
            findings = plugin.scan(context)

        assert findings == []

    # SPEC plugins-gitleaks/cli-invocation: normal scan with findings (exit code 1)
    def test_exit_1_with_report_returns_findings(self, tmp_path):
        data = [
            {
                "RuleID": "github-pat",
                "Description": "GitHub PAT",
                "File": "deploy.sh",
                "StartLine": 3,
                "Secret": "ghp_1234567890abcdefABCDEF",
                "Match": "ghp_1234567890abcdefABCDEF",
                "Commit": "",
                "Entropy": 4.2,
                "Fingerprint": "fp-r1",
            }
        ]
        plugin = GitleaksPlugin()
        # files must include the reported path -- context.files is the
        # authoritative in-scope set the scanner would have already computed;
        # an empty set here would mean "nothing in scope" (see
        # TestExcludePathFiltering / TestFilterExcludedUnit).
        context = ScanContext(root=tmp_path, files=[Path("deploy.sh")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data, returncode=1)),
        ):
            findings = plugin.scan(context)

        assert len(findings) == 1
        assert findings[0].rule_id == "github-pat"

    # SPEC plugins-gitleaks/cli-invocation: clean scan (exit code 0) with empty report
    def test_exit_0_with_empty_report_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run([], returncode=0)),
        ):
            findings = plugin.scan(context)

        assert findings == []


class TestPluginVersion:
    # SPEC plugins-gitleaks: version bump to 0.2.1 -- excluded-path-filtering
    # fix (empty context.files now means "nothing in scope") invalidates
    # cached results, so plugin.version must bump per the cache-invalidation
    # convention in CLAUDE.md. 0.2.2: a finding in a file whose name is not
    # valid UTF-8 is mapped back to that file instead of being filtered out.
    # 0.3.0: scan_history adds a history run to the working-tree run, and a
    # report that cannot be read in full fails the scan. 0.3.1: a diff scan
    # with scan_history scans the history of its range. 0.4.0: gitleaks'
    # own suppressions in the scanned repository no longer apply.
    def test_version_is_0_4_0(self):
        assert GitleaksPlugin().version == "0.5.0"


class TestConvert:
    # SPEC plugins-gitleaks/report-parsing: valid report with one finding
    def test_converts_basic_finding(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "aws-access-key-id",
            "Description": "AWS Access Key ID",
            "File": "config.py",
            "StartLine": 5,
            "Secret": "AKIAIOSFODNN7EXAMPLE",
            "Match": "AKIAIOSFODNN7EXAMPLE",
            "Commit": "",
            "Entropy": 3.84,
            "Fingerprint": "abc123",
        }
        finding = plugin._convert(item, tmp_path)

        assert finding is not None
        assert finding.rule_id == "aws-access-key-id"
        assert finding.category == Category.SECRET
        assert finding.severity == Severity.CRITICAL
        # Rule "aws-access-key-id" is high-specificity (base 0.90); entropy 3.84
        # falls in the medium band (no bonus/penalty) -> 0.90
        assert finding.confidence == pytest.approx(0.90)
        assert finding.file_path == "config.py"
        assert finding.line_number == 5
        assert finding.match == "AKIAIOSFODNN7EXAMPLE"
        assert finding.plugin == "gitleaks"
        assert finding.metadata["entropy"] == 3.84
        assert finding.metadata["fingerprint"] == "abc123"

    # SPEC plugins-gitleaks/report-parsing: Secret field preferred over Match
    def test_prefers_secret_field_over_match(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "generic-api-key",
            "File": "app.py",
            "StartLine": 1,
            "Secret": "actual_secret_value",
            "Match": "api_key = actual_secret_value",
            "Commit": "",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.match == "actual_secret_value"

    # SPEC plugins-gitleaks/report-parsing: fallback to Match when Secret is empty
    def test_falls_back_to_match_when_secret_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "generic-api-key",
            "File": "app.py",
            "StartLine": 1,
            "Secret": "",
            "Match": "fallback-match",
            "Commit": "",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.match == "fallback-match"

    # SPEC plugins-gitleaks/report-parsing: absolute path made relative
    def test_absolute_path_made_relative(self, tmp_path):
        plugin = GitleaksPlugin()
        (tmp_path / "src").mkdir()
        item = {
            "RuleID": "generic-api-key",
            "File": str(tmp_path / "src" / "app.py"),
            "StartLine": 1,
            "Secret": "s3cr3t",
            "Match": "s3cr3t",
            "Commit": "",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.file_path == "src/app.py"

    # SPEC plugins-gitleaks/report-parsing: (implicit — relative paths preserved)
    def test_relative_path_unchanged(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "generic-api-key",
            "File": "src/app.py",
            "StartLine": 1,
            "Secret": "s3cr3t",
            "Match": "s3cr3t",
            "Commit": "",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.file_path == "src/app.py"

    # SPEC plugins-gitleaks/report-parsing: empty commit becomes None
    def test_empty_commit_becomes_none(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "generic-api-key",
            "File": "app.py",
            "StartLine": 1,
            "Secret": "s3cr3t",
            "Match": "s3cr3t",
            "Commit": "",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.commit is None

    # SPEC plugins-gitleaks/report-parsing: non-empty commit preserved
    def test_git_commit_preserved(self, tmp_path):
        plugin = GitleaksPlugin()
        item = {
            "RuleID": "generic-api-key",
            "File": "app.py",
            "StartLine": 1,
            "Secret": "s3cr3t",
            "Match": "s3cr3t",
            "Commit": "abc123def456",
            "Entropy": 3.0,
        }
        finding = plugin._convert(item, tmp_path)
        assert finding.commit == "abc123def456"

    # SPEC plugins-gitleaks/report-parsing: malformed item fails the scan
    def test_malformed_item_raises(self, tmp_path):
        plugin = GitleaksPlugin()
        with pytest.raises(PluginExecutionError):
            plugin._convert(None, tmp_path)


class TestParseReport:
    # SPEC plugins-gitleaks/report-parsing: empty report file
    def test_empty_file_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text("")
        assert plugin._parse_report(report, tmp_path) == []

    # SPEC plugins-gitleaks/report-parsing: null report
    def test_null_report_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text("null")
        assert plugin._parse_report(report, tmp_path) == []

    # SPEC plugins-gitleaks/report-parsing: (empty array edge case)
    def test_empty_array_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text("[]")
        assert plugin._parse_report(report, tmp_path) == []

    # SPEC plugins-gitleaks/report-parsing: valid report with one finding
    def test_parses_valid_report(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        data = [
            {
                "RuleID": "aws-access-key-id",
                "Description": "AWS Key",
                "File": "config.py",
                "StartLine": 1,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Commit": "",
                "Entropy": 3.5,
                "Fingerprint": "fp1",
            }
        ]
        report.write_text(json.dumps(data))
        findings = plugin._parse_report(report, tmp_path)
        assert len(findings) == 1
        assert findings[0].rule_id == "aws-access-key-id"

    # SPEC plugins-gitleaks/report-parsing: (report file does not exist)
    def test_missing_file_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        assert plugin._parse_report(tmp_path / "nonexistent.json", tmp_path) == []

    # SPEC plugins-gitleaks/report-parsing: missing report after exit 1
    def test_missing_file_after_exit_1_raises(self, tmp_path):
        plugin = GitleaksPlugin()
        with pytest.raises(PluginExecutionError, match="wrote no report file"):
            plugin._parse_report(tmp_path / "nonexistent.json", tmp_path, returncode=1)

    # SPEC plugins-gitleaks/report-parsing: corrupt report fails the scan
    @pytest.mark.parametrize("returncode", [0, 1])
    @pytest.mark.parametrize(
        "content",
        [
            "{invalid json content",
            '[\n {\n  "RuleID": "github-pat",\n  "Secret": "ghp_tr',
            '{"RuleID": "github-pat"}',
            '"text"',
            "[" * 100_000,
        ],
        ids=["invalid", "truncated", "object", "string", "deeply-nested"],
    )
    def test_corrupt_report_raises(self, tmp_path, content, returncode):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text(content)
        with pytest.raises(PluginExecutionError) as exc_info:
            plugin._parse_report(report, tmp_path, returncode=returncode)
        assert exc_info.value.plugin_name == "gitleaks"
        assert "ghp_tr" not in str(exc_info.value)
        assert exc_info.value.__cause__ is None

    def test_report_not_utf8_raises(self, tmp_path):
        report = tmp_path / "report.json"
        report.write_bytes(b'[{"RuleID": "x\xff"}]')
        with pytest.raises(PluginExecutionError, match="could not be read"):
            GitleaksPlugin()._parse_report(report, tmp_path, returncode=1)

    def test_unreadable_report_raises(self, tmp_path):
        report = tmp_path / "report.json"
        report.mkdir()
        with pytest.raises(PluginExecutionError, match="could not be read"):
            GitleaksPlugin()._parse_report(report, tmp_path, returncode=1)

    # SPEC plugins-gitleaks/report-parsing: report without findings after exit 1
    @pytest.mark.parametrize("content", ["", "null", "[]", "  \n"])
    def test_report_without_findings_after_exit_1_raises(self, tmp_path, content):
        report = tmp_path / "report.json"
        report.write_text(content)
        with pytest.raises(PluginExecutionError, match="lists none"):
            GitleaksPlugin()._parse_report(report, tmp_path, returncode=1)

    # SPEC plugins-gitleaks/report-parsing: malformed item fails the scan
    def test_malformed_item_beside_valid_raises(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        data = [
            None,
            {
                "RuleID": "aws-access-key-id",
                "File": "ok.py",
                "StartLine": 1,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Commit": "",
                "Entropy": 3.5,
            },
        ]
        report.write_text(json.dumps(data))
        with pytest.raises(PluginExecutionError, match="at index 0 could not be converted"):
            plugin._parse_report(report, tmp_path, returncode=1)


class TestExcludePathFiltering:
    # SPEC plugins-gitleaks/excluded-path-filtering: finding in excluded path filtered
    def test_findings_in_excluded_paths_are_filtered(self, tmp_path):
        data = [
            {
                "RuleID": "aws-access-key-id",
                "Description": "AWS Key",
                "File": "src/app.py",
                "StartLine": 5,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Commit": "",
                "Entropy": 3.84,
                "Fingerprint": "fp1",
            },
            {
                "RuleID": "generic-api-key",
                "Description": "API Key",
                "File": "vendor/lib.py",
                "StartLine": 10,
                "Secret": "some-api-key-value",
                "Match": "some-api-key-value",
                "Commit": "",
                "Entropy": 3.0,
                "Fingerprint": "fp2",
            },
        ]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("src/app.py")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data, returncode=1)),
        ):
            findings = plugin.scan(context)

        assert len(findings) == 1
        assert findings[0].file_path == "src/app.py"

    # SPEC plugins-gitleaks/excluded-path-filtering: empty files list yields no findings
    def test_empty_files_list_yields_no_findings(self, tmp_path):
        """Empty context.files means nothing is in scope -> return [].

        Regression test: the old implementation short-circuited on ``not
        context.files`` and returned every whole-tree finding unfiltered
        ("no restrictions"). That was wrong -- an empty file set means there
        are genuinely zero in-scope files (e.g. a diff scan of a PR that only
        deletes a file), so gitleaks must report nothing.
        """
        data = [
            {
                "RuleID": "aws-access-key-id",
                "Description": "AWS Key",
                "File": "config.py",
                "StartLine": 1,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Commit": "",
                "Entropy": 3.5,
                "Fingerprint": "fp1",
            },
            {
                "RuleID": "generic-api-key",
                "Description": "API Key",
                "File": "vendor/lib.py",
                "StartLine": 10,
                "Secret": "some-api-key-value",
                "Match": "some-api-key-value",
                "Commit": "",
                "Entropy": 3.0,
                "Fingerprint": "fp2",
            },
        ]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data, returncode=1)),
        ):
            findings = plugin.scan(context)

        assert findings == []

    # SPEC plugins-gitleaks/excluded-path-filtering: real-world diff-scan trigger
    def test_diff_scan_zero_changed_files_yields_no_gitleaks_findings(self, tmp_path):
        """Reproduces the exact bug scenario from a --changed-since diff scan.

        A PR that only deletes a file produces 0 changed files, so the
        scanner passes an empty context.files. Gitleaks nonetheless scans the
        whole working tree and its report includes secrets from a co-located
        fixture directory (e.g. ``.zeppelin-source/`` full of fake test
        secrets) that is outside the diff's scope. Those out-of-scope
        findings must never surface as a false RED.
        """
        data = [
            {
                "RuleID": "aws-access-key-id",
                "Description": "AWS Key",
                "File": ".zeppelin-source/tests/fixtures/aws_key.py",
                "StartLine": 1,
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Commit": "",
                "Entropy": 3.84,
                "Fingerprint": "fp-fixture-1",
            },
            {
                "RuleID": "github-pat",
                "Description": "GitHub PAT",
                "File": "unrelated/leftover.py",
                "StartLine": 42,
                "Secret": "ghp_1234567890abcdefABCDEF",
                "Match": "ghp_1234567890abcdefABCDEF",
                "Commit": "",
                "Entropy": 4.2,
                "Fingerprint": "fp-fixture-2",
            },
        ]
        plugin = GitleaksPlugin()
        # Diff scan of a PR that only deletes a file -> zero changed files.
        context = ScanContext(root=tmp_path, files=[])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data, returncode=1)),
        ):
            findings = plugin.scan(context)

        assert findings == []

    # SPEC plugins-gitleaks/excluded-path-filtering: all findings in excluded paths
    def test_all_findings_excluded(self, tmp_path):
        data = [
            {
                "RuleID": "generic-api-key",
                "Description": "API Key",
                "File": "secret.py",
                "StartLine": 1,
                "Secret": "some-api-key-value",
                "Match": "some-api-key-value",
                "Commit": "",
                "Entropy": 3.0,
                "Fingerprint": "fp1",
            },
        ]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("unrelated.py")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data, returncode=1)),
        ):
            findings = plugin.scan(context)

        assert findings == []


class TestFilterExcludedUnit:
    """Direct unit tests for GitleaksPlugin._filter_excluded.

    Exercises the method in isolation (no subprocess/report mocking) so the
    filtering rule itself — not the surrounding scan() plumbing — is pinned.
    """

    @staticmethod
    def _finding(file_path: str, rule_id: str = "generic-api-key") -> Finding:
        return Finding(
            rule_id=rule_id,
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.8,
            file_path=file_path,
            match="fake-secret-value",  # synthetic, not a real secret
            plugin="gitleaks",
        )

    # THE regression test: empty context.files must drop everything, even
    # though gitleaks produced findings across the whole tree.
    def test_empty_context_files_returns_empty_even_with_findings(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[])
        findings = [
            self._finding("config.py"),
            self._finding(".zeppelin-source/tests/fixtures/aws_key.py"),
        ]

        assert plugin._filter_excluded(findings, context) == []

    def test_non_empty_context_files_keeps_only_matching_paths(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("src/app.py")])
        findings = [
            self._finding("src/app.py"),
            self._finding("vendor/lib.py"),
        ]

        result = plugin._filter_excluded(findings, context)

        assert len(result) == 1
        assert result[0].file_path == "src/app.py"

    def test_finding_outside_non_empty_scope_is_dropped(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("unrelated.py")])
        findings = [self._finding("secret.py")]

        assert plugin._filter_excluded(findings, context) == []


class TestConfigure:
    # SPEC plugins-gitleaks/plugin-configuration: default configuration
    def test_defaults(self):
        plugin = GitleaksPlugin()
        plugin.configure({})
        assert plugin._binary == "gitleaks"
        assert plugin._min_confidence == 0.1
        assert plugin._extra_args == []

    # SPEC plugins-gitleaks/plugin-configuration: custom min_confidence
    def test_custom_min_confidence(self):
        plugin = GitleaksPlugin()
        plugin.configure({"min_confidence": 0.5})
        assert plugin._min_confidence == 0.5

    # SPEC plugins-gitleaks/plugin-configuration: legacy confidence key
    def test_backward_compat_confidence_key(self):
        """The old 'confidence' key still works as a floor."""
        plugin = GitleaksPlugin()
        plugin.configure({"confidence": 0.6})
        assert plugin._min_confidence == 0.6

    # SPEC plugins-gitleaks/plugin-configuration: custom binary path
    def test_custom_binary(self):
        plugin = GitleaksPlugin()
        plugin.configure({"binary": "/opt/gitleaks/gitleaks"})
        assert plugin._binary == "/opt/gitleaks/gitleaks"

    # SPEC plugins-gitleaks/plugin-configuration: extra_args
    def test_extra_args(self):
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": ["--config", "custom.toml"]})
        assert plugin._extra_args == ["--config", "custom.toml"]


class TestScanIntegration:
    # SPEC plugins-gitleaks/cli-invocation: normal scan with findings (exit code 1)
    def test_returns_findings_from_report(self, tmp_path):
        data = [
            {
                "RuleID": "github-pat",
                "Description": "GitHub Personal Access Token",
                "File": "deploy.sh",
                "StartLine": 3,
                "Secret": "ghp_1234567890abcdefABCDEF",
                "Match": "ghp_1234567890abcdefABCDEF",
                "Commit": "",
                "Entropy": 4.2,
                "Fingerprint": "fp123",
            }
        ]
        plugin = GitleaksPlugin()
        # files must include the reported path -- an empty context.files
        # means "nothing in scope" (see TestExcludePathFiltering).
        context = ScanContext(root=tmp_path, files=[Path("deploy.sh")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert len(findings) == 1
        assert findings[0].rule_id == "github-pat"
        assert findings[0].category == Category.SECRET
        assert findings[0].plugin == "gitleaks"

    # SPEC plugins-gitleaks/cli-invocation: --no-git flag when history disabled
    def test_no_git_flag_when_history_disabled(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, scan_history=False)
        captured: list[str] = []

        def fake_run(cmd, **kwargs):
            captured.extend(cmd)
            result = MagicMock()
            result.returncode = 0
            result.stdout = ""
            result.stderr = ""
            if "detect" in cmd:
                for i, arg in enumerate(cmd):
                    if arg == "--report-path" and i + 1 < len(cmd):
                        Path(cmd[i + 1]).write_text("null")
            return result

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
        ):
            plugin.scan(context)

        assert "--no-git" in captured

    # SPEC plugins-gitleaks/cli-invocation: history adds a run, it does not replace one
    def test_history_runs_in_addition_to_working_tree(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, scan_history=True)
        captured: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            if "detect" in cmd:
                captured.append(list(cmd))
            result = MagicMock()
            result.returncode = 0
            result.stdout = ""
            result.stderr = ""
            if "detect" in cmd:
                for i, arg in enumerate(cmd):
                    if arg == "--report-path" and i + 1 < len(cmd):
                        Path(cmd[i + 1]).write_text("null")
            return result

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            patch(_PATCH_TOPLEVEL, return_value=str(tmp_path)),
            patch(_PATCH_GIT_DIR, return_value=str(tmp_path / ".git")),
        ):
            plugin.scan(context)

        assert len(captured) == 2
        assert "--no-git" in captured[0]
        assert "--no-git" not in captured[1]

    # SPEC plugins-gitleaks/cli-invocation: error exit code raises (converted)
    def test_error_exit_code_raises(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(None, returncode=126)),
            pytest.raises(PluginExecutionError),
        ):
            plugin.scan(context)

    # SPEC plugins-gitleaks/cli-invocation: timeout raises (converted)
    def test_handles_timeout(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise subprocess.TimeoutExpired(cmd="gitleaks", timeout=300)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError),
        ):
            plugin.scan(context)

    # SPEC plugins-gitleaks/cli-invocation: unexpected subprocess error raises (converted)
    def test_handles_unexpected_error(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        def fake_run(cmd, **kwargs):
            if "version" in cmd:
                result = MagicMock()
                result.returncode = 0
                result.stdout = "v8.18.0"
                result.stderr = ""
                return result
            raise OSError("binary not executable")

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
            pytest.raises(PluginExecutionError),
        ):
            plugin.scan(context)

    # SPEC plugins-gitleaks/cli-invocation: clean scan (exit code 0)
    def test_empty_repo_returns_no_findings(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run([])),
        ):
            findings = plugin.scan(context)

        assert findings == []

    # SPEC plugins-gitleaks/cli-invocation: extra_args passed to command
    def test_extra_args_passed_to_command(self, tmp_path):
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": ["--config", "custom.toml"]})
        context = ScanContext(root=tmp_path)
        captured: list[str] = []

        def fake_run(cmd, **kwargs):
            captured.extend(cmd)
            result = MagicMock()
            result.returncode = 0
            result.stdout = ""
            result.stderr = ""
            if "detect" in cmd:
                for i, arg in enumerate(cmd):
                    if arg == "--report-path" and i + 1 < len(cmd):
                        Path(cmd[i + 1]).write_text("null")
            return result

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=fake_run),
        ):
            plugin.scan(context)

        assert "--config" in captured
        assert "custom.toml" in captured


class TestConfidenceComputation:
    """Gitleaks confidence varies by rule specificity and entropy."""

    # SPEC plugins-gitleaks/confidence-computation: high-specificity rule with high entropy
    def test_high_confidence_rule_high_entropy(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("aws-access-key-id", 4.8)
        assert conf == pytest.approx(0.95)

    # SPEC plugins-gitleaks/confidence-computation: high-specificity rule with low entropy
    def test_high_confidence_rule_low_entropy(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("aws-access-key-id", 2.5)
        assert conf == pytest.approx(0.75)

    # SPEC plugins-gitleaks/confidence-computation: generic rule with high entropy
    def test_generic_rule_high_entropy(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("generic-api-key", 4.8)
        assert conf == pytest.approx(0.75)

    # SPEC plugins-gitleaks/confidence-computation: generic rule with low entropy
    def test_generic_rule_low_entropy(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("generic-api-key", 2.5)
        assert conf == pytest.approx(0.55)

    # SPEC plugins-gitleaks/confidence-computation: unknown rule with medium entropy
    def test_unknown_rule_medium_entropy(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("some-custom-rule", 3.8)
        assert conf == pytest.approx(0.80)

    # SPEC plugins-gitleaks/confidence-computation: confidence clamped to 0.99 ceiling
    def test_confidence_never_exceeds_0_99(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("aws-access-key-id", 10.0)
        assert conf <= 0.99

    # SPEC plugins-gitleaks/confidence-computation: confidence clamped to min_confidence floor
    def test_confidence_never_below_0_1(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("generic-api-key", 0.0)
        assert conf >= 0.1

    # SPEC plugins-gitleaks/confidence-computation: min_confidence floor actually clamps
    def test_custom_min_confidence_clamps_low_result(self):
        plugin = GitleaksPlugin()
        plugin.configure({"min_confidence": 0.6})
        # generic rule (0.70) - low entropy penalty (0.15) = 0.55, clamped to 0.6
        conf = plugin._compute_confidence("generic-api-key", 2.5)
        assert conf == pytest.approx(0.6)

    # SPEC plugins-gitleaks/confidence-computation: boundary — entropy 3.5 no penalty
    def test_entropy_exactly_3_5_no_penalty(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("some-custom-rule", 3.5)
        assert conf == pytest.approx(0.80)

    # SPEC plugins-gitleaks/confidence-computation: boundary — entropy 3.49 penalty applies
    def test_entropy_just_below_3_5_penalty_applies(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("some-custom-rule", 3.49)
        assert conf == pytest.approx(0.65)

    # SPEC plugins-gitleaks/confidence-computation: boundary — entropy 4.5 bonus applies
    def test_entropy_exactly_4_5_bonus_applies(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("some-custom-rule", 4.5)
        assert conf == pytest.approx(0.85)

    # SPEC plugins-gitleaks/confidence-computation: boundary — entropy 4.49 no bonus
    def test_entropy_just_below_4_5_no_bonus(self):
        plugin = GitleaksPlugin()
        conf = plugin._compute_confidence("some-custom-rule", 4.49)
        assert conf == pytest.approx(0.80)


class TestNoCacheSupport:
    # SPEC plugins-gitleaks/no-per-file-cache: cache attribute
    def test_supports_cache_is_false(self):
        plugin = GitleaksPlugin()
        assert plugin.supports_cache is False


class TestConfigSchema:
    # SPEC plugins-gitleaks/plugin-configuration: config_schema() returns ConfigOption objects
    def test_config_schema_returns_options(self):
        schema = GitleaksPlugin.config_schema()
        assert len(schema) > 0
        keys = {opt.key for opt in schema}
        assert "binary" in keys
        assert "min_confidence" in keys
        assert "extra_args" in keys
        assert "suppress_placeholder_values" in keys
        timeout = next(opt for opt in schema if opt.key == "timeout")
        assert (timeout.type, timeout.default, timeout.min, timeout.max) == ("int", 300, 1, 604800)

    # SPEC plugins-gitleaks/plugin-configuration: non-list suppress value rejected
    def test_non_list_suppress_value_logs_warning_and_keeps_defaults(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": "not-a-list"})
        # Should retain defaults, not crash
        assert "REDACTED" in plugin._suppress_placeholder_values


# ---------------------------------------------------------------------------
# Conversion-failure error is content-free
# ---------------------------------------------------------------------------
#
# An item that fails conversion is malformed, so ANY of its fields may hold
# the secret or commit author data, including RuleID, File and StartLine.
# Every field of the crafted items below carries a distinct marker, as a
# string, as a number, inside a list, and as a dict key, and no marker may
# ever reach the error message or the log.

_MARK = "zpmark"  # every string marker starts with this
_NUM_MARKS = {
    "RuleID": 913_570_246_801_357_901,
    "File": 913_570_246_801_357_902,
    "StartLine": 913_570_246_801_357_903,
    "Entropy": 913_570_246_801_357_904,
    "item": 913_570_246_801_357_905,
}
_MARKERS = (_MARK, *(str(n) for n in _NUM_MARKS.values()))


def _mark(name: str) -> str:
    return f"{_MARK}-{name}-value"


def _marked_item(**overrides):
    """A gitleaks-shaped item in which every field is a distinct marker."""
    item = {
        name: _mark(name)
        for name in (
            "RuleID",
            "Description",
            "Match",
            "Secret",
            "File",
            "SymlinkFile",
            "Commit",
            "Author",
            "Email",
            "Date",
            "Message",
            "Fingerprint",
            "StartLine",
            "Link",
        )
    }
    item.update(
        {
            "EndLine": _NUM_MARKS["StartLine"] + 1,
            "StartColumn": _NUM_MARKS["StartLine"] + 2,
            "EndColumn": _NUM_MARKS["StartLine"] + 3,
            "Tags": [_mark("Tags")],
            "Entropy": None,
            # An unknown key whose NAME is a marker: the item's own keys must
            # never be iterated into the log.
            _mark("unknown-key"): _mark("unknown-value"),
        }
    )
    item.update(overrides)
    return item


def _as(kind: str, field: str):
    """The marker for ``field`` rendered as the given JSON shape."""
    return {
        "str": _mark(field),
        "num": _NUM_MARKS[field],
        "list": [_mark(field), _NUM_MARKS[field]],
        "dict": {_mark(f"{field}-key"): _mark(field)},
    }[kind]


_KINDS = ("str", "num", "list", "dict")

# Shapes that fail conversion. Entropy is the trigger in the first group (it
# also carries a marker where it can); the identifying fields vary across all
# four kinds so each is tried as a string, a number, a list and a dict key.
_FAILING_ITEMS = {
    **{
        f"entropy-{ent}-{field}-{kind}": _marked_item(
            Entropy=None if ent == "null" else _as(ent, "Entropy"), **{field: _as(kind, field)}
        )
        for ent in ("null", "str", "list", "dict")
        for field in ("RuleID", "File", "StartLine")
        for kind in _KINDS
    },
    # The identifying field is itself the trigger, with a valid Entropy.
    "file-num": _marked_item(Entropy=5.1, File=_as("num", "File")),
    "file-list": _marked_item(Entropy=5.1, File=_as("list", "File")),
    "file-dict": _marked_item(Entropy=5.1, File=_as("dict", "File")),
    "ruleid-list": _marked_item(Entropy=5.1, RuleID=_as("list", "RuleID")),
    "ruleid-dict": _marked_item(Entropy=5.1, RuleID=_as("dict", "RuleID")),
    "ruleid-empty-list": _marked_item(Entropy=5.1, RuleID=[]),
    # Not an object at all.
    "item-null": None,
    "item-str": _mark("item"),
    "item-num": _NUM_MARKS["item"],
    "item-list": [_mark("item"), _NUM_MARKS["item"], {_mark("item-key"): 1}],
}

# The whole error message, with nothing but fixed vocabulary in it.
_TYPE = r"(?:str|int|float|bool|NoneType|list|dict|absent)"
_ERROR_RE = re.compile(
    r"gitleaks report item at index (?:\?|\d+) could not be converted"
    r" \(\w+: (?:item is " + _TYPE + r"|"
    r"RuleID="
    + _TYPE
    + r" File="
    + _TYPE
    + r" StartLine="
    + _TYPE
    + r" Commit="
    + _TYPE
    + r" Secret="
    + _TYPE
    + r" Match="
    + _TYPE
    + r" Description="
    + _TYPE
    + r" Entropy="
    + _TYPE
    + r" Fingerprint="
    + _TYPE
    + r")\); the detected secrets would be lost, so the scan is not reported\. "
    r"Re-run the scan, or disable the gitleaks plugin to scan without secret detection "
    r"\(CLI: --disable-plugin gitleaks; TUI: Settings screen\)"
)


def _conversion_error(plugin, report, root, caplog) -> str:
    """Parse *report*, which must fail conversion, and return the error message."""
    with (
        caplog.at_level(logging.DEBUG, logger="zeppelin.plugins.gitleaks"),
        pytest.raises(PluginExecutionError) as exc_info,
    ):
        plugin._parse_report(report, root, returncode=1)
    # Not chained: a cause's text could quote the value.
    assert exc_info.value.__cause__ is None
    assert exc_info.value.__suppress_context__
    return str(exc_info.value)


def _assert_no_marker(text: str) -> None:
    for marker in _MARKERS:
        assert marker not in text, f"log output contains {marker!r}: {text!r}"


class TestConversionErrorIsContentFree:
    """SPEC plugins-gitleaks/report-parsing: an item that fails conversion
    fails the scan with an error that contains no value from the item."""

    @pytest.mark.parametrize("item", list(_FAILING_ITEMS.values()), ids=list(_FAILING_ITEMS))
    def test_failing_item_error_contains_no_value(self, tmp_path, caplog, item):
        report = tmp_path / "report.json"
        report.write_text(json.dumps([_VALID_ITEM, _VALID_ITEM, _VALID_ITEM, item]))
        message = _conversion_error(GitleaksPlugin(), report, tmp_path, caplog)

        assert _ERROR_RE.fullmatch(message), message
        assert "at index 3 " in message
        _assert_no_marker(message)
        _assert_no_marker(caplog.text)

    def test_error_describes_field_types(self, tmp_path, caplog):
        item = _marked_item(RuleID=[], StartLine=_NUM_MARKS["StartLine"], Entropy=None)
        del item["Fingerprint"]
        report = tmp_path / "report.json"
        report.write_text(json.dumps([item]))
        message = _conversion_error(GitleaksPlugin(), report, tmp_path, caplog)
        assert message.startswith(
            "gitleaks report item at index 0 could not be converted (TypeError: "
            "RuleID=list File=str StartLine=int Commit=str Secret=str Match=str "
            "Description=str Entropy=NoneType Fingerprint=absent); "
        )

    def test_non_object_item_reports_type_only(self, tmp_path, caplog):
        report = tmp_path / "report.json"
        report.write_text(json.dumps([_VALID_ITEM] * 5 + [_mark("item")]))
        message = _conversion_error(GitleaksPlugin(), report, tmp_path, caplog)
        assert message.startswith(
            "gitleaks report item at index 5 could not be converted "
            "(AttributeError: item is str); "
        )


# A fully valid gitleaks item: the right type in every field the plugin reads.
_VALID_ITEM = {
    "RuleID": "aws-access-key-id",
    "Description": "AWS Access Key",
    "File": "config/settings.py",
    "StartLine": 7,
    "Commit": "",
    "Secret": "AKIA0000000000000000",
    "Match": 'aws_key = "AKIA0000000000000000"',
    "Entropy": 3.9,
    "Fingerprint": "config/settings.py:aws-access-key-id:7",
}

# Every JSON shape a field can hold, as a marker where the shape allows one.
_JSON_SHAPES = {
    "str": _mark("wrong-type"),
    "int": _NUM_MARKS["item"],
    "float": 1.5,
    "bool": True,
    "list": [_mark("wrong-type")],
    "dict": {_mark("wrong-type-key"): _mark("wrong-type")},
    "null": None,
}

# The shapes each field accepts. Absence takes the field's default; null is
# accepted only where it already converted before (it means "no value").
_ACCEPTED_SHAPES = {
    "RuleID": {"str"},
    "File": {"str"},
    "StartLine": {"int", "null"},
    "Commit": {"str", "null"},
    "Secret": {"str", "null"},
    "Match": {"str", "null"},
    "Description": {"str", "null"},
    "Entropy": {"int", "float"},
    "Fingerprint": {"str", "null"},
}

_WRONG_TYPED_ITEMS = {
    f"{field}-{shape}": {**_VALID_ITEM, "File": "other.py", field: value}
    for field, accepted in _ACCEPTED_SHAPES.items()
    for shape, value in _JSON_SHAPES.items()
    if shape not in accepted
}


class TestWrongTypedFieldFailsTheScan:
    """SPEC plugins-gitleaks/report-parsing: an item with a field of the wrong
    JSON type fails conversion like any other malformed item, and fails the
    scan with the content-free error; nothing after conversion sees it."""

    @pytest.mark.parametrize(
        "item", list(_WRONG_TYPED_ITEMS.values()), ids=list(_WRONG_TYPED_ITEMS)
    )
    def test_wrong_typed_item_fails_the_scan(self, tmp_path, caplog, item):
        report = tmp_path / "report.json"
        report.write_text(json.dumps([_VALID_ITEM, item, _VALID_ITEM]))
        message = _conversion_error(GitleaksPlugin(), report, tmp_path, caplog)

        assert _ERROR_RE.fullmatch(message), message
        assert "at index 1 " in message
        _assert_no_marker(message)
        _assert_no_marker(caplog.text)

    @pytest.mark.parametrize(
        ("field", "shape"),
        [
            (field, shape)
            for field, accepted in _ACCEPTED_SHAPES.items()
            for shape in sorted(accepted)
        ],
    )
    def test_accepted_shapes_convert_to_well_typed_finding(self, tmp_path, field, shape):
        value = {"str": "text", "int": 12, "float": 4.7, "null": None}[shape]
        finding = GitleaksPlugin()._convert({**_VALID_ITEM, field: value}, tmp_path)
        assert finding is not None
        assert isinstance(finding.rule_id, str)
        assert isinstance(finding.file_path, str)
        assert finding.line_number is None or type(finding.line_number) is int
        assert finding.commit is None or isinstance(finding.commit, str)
        assert isinstance(finding.match, str)
        assert isinstance(finding.description, str)
        assert isinstance(finding.metadata["gitleaks_rule"], str)
        assert type(finding.metadata["entropy"]) in (int, float)
        assert isinstance(finding.metadata["fingerprint"], str)

    def test_null_secret_falls_back_to_match(self, tmp_path):
        finding = GitleaksPlugin()._convert({**_VALID_ITEM, "Secret": None}, tmp_path)
        assert finding.match == _VALID_ITEM["Match"]

    def test_absent_optional_fields_take_defaults(self, tmp_path):
        finding = GitleaksPlugin()._convert({"RuleID": "github-pat", "File": "a.env"}, tmp_path)
        assert finding.rule_id == "github-pat"
        assert finding.file_path == "a.env"
        assert finding.line_number is None
        assert finding.commit is None
        assert finding.match == ""
        assert finding.description == ""
        assert finding.metadata == {
            "gitleaks_rule": "github-pat",
            "entropy": 0.0,
            "fingerprint": "",
        }

    # SPEC plugins-gitleaks/report-parsing: an item without RuleID or File
    @pytest.mark.parametrize(
        "item",
        [
            {},
            {"RuleID": "github-pat"},
            {"File": "a.env"},
            {"RuleID": "", "File": "a.env"},
            {"RuleID": "github-pat", "File": ""},
        ],
        ids=["empty", "no-file", "no-rule", "empty-rule", "empty-file"],
    )
    def test_item_without_rule_or_file_fails(self, tmp_path, item):
        with pytest.raises(PluginExecutionError, match="ValueError"):
            GitleaksPlugin()._convert({**item, "Secret": "s3cr3t-value"}, tmp_path, index=0)


class TestLogSafe:
    """``_log_safe`` renders fields of findings that DID convert (rule id and
    file path in the placeholder-suppression debug line)."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, "-"),
            ("github-pat", "github-pat"),
            (7, "7"),
            (5.1, "5.1"),
            (True, "True"),
            ([_mark("list")], "<list>"),
            ({"k": _mark("dict")}, "<dict>"),
            ("line1\nline2\ttab\x00", "line1\\nline2\\ttab\\x00"),
            ("a\x1b[31mb", "a\\x1b[31mb"),
            ("a\x9b31mb\u202ec", "a\\x9b31mb\\u202ec"),
            # The cap applies to the final text, suffix included.
            pytest.param("x" * 80, "x" * 80, id="80-chars"),
            pytest.param("x" * 81, "x" * 67 + "...(81 chars)", id="81-chars"),
            pytest.param("\x1b" * 20, "\\x1b" * 20, id="escaped-exactly-80"),
            # Short input whose escaped form exceeds the cap.
            pytest.param("\x1b" * 21, ("\\x1b" * 21)[:67] + "...(21 chars)", id="escaped-over-80"),
            pytest.param("\x1b" * 500, ("\\x1b" * 500)[:66] + "...(500 chars)", id="long-escaped"),
            # Larger than int's max_str_digits: repr() would raise ValueError.
            pytest.param(10**5000, "<int>", id="huge-int"),
        ],
    )
    def test_rendering(self, value, expected):
        from zeppelin.plugins.gitleaks import _log_safe

        assert _log_safe(value) == expected
        assert len(_log_safe(value)) <= 80


_HOSTILE_NAME = "creds\x1b[2J\x1b[31m\nzeppelin.cli: TLP: GREEN.env"


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the real gitleaks binary")
@pytest.mark.skipif(sys.platform == "win32", reason="file name with a newline")
def test_placeholder_debug_line_escapes_hostile_file_name_real_gitleaks(tmp_path, caplog):
    """Real gitleaks, real plugin path: a placeholder finding in a file whose
    name holds a terminal escape and a newline is logged at DEBUG on a single
    line with the control characters escaped."""
    rules = tmp_path / "org-gitleaks.toml"
    rules.write_text(
        "[[rules]]\n"
        'id = "exampleco-placeholder-token"\n'
        "regex = '''exampleco_token\\s*=\\s*\"(CHANGEME)\"'''\n"
        "secretGroup = 1\n"
    )
    (tmp_path / _HOSTILE_NAME).write_text('exampleco_token = "CHANGEME"\n')
    plugin = GitleaksPlugin()
    plugin.configure({"extra_args": ["--config", str(rules)]})
    context = ScanContext(root=tmp_path, files=[Path(_HOSTILE_NAME)])
    with caplog.at_level(logging.DEBUG, logger="zeppelin.plugins.gitleaks"):
        findings = plugin.scan(context)
    assert [f.metadata.get("suppress_placeholder_values") for f in findings] == [True]

    lines = [
        r.getMessage()
        for r in caplog.records
        if r.getMessage().startswith("Suppressed placeholder finding")
    ]
    assert len(lines) == 1, [r.getMessage() for r in caplog.records]
    line = lines[0]
    assert "rule=exampleco-placeholder-token" in line
    assert "\x1b" not in line
    assert "\n" not in line
    assert "creds\\x1b[2J\\x1b[31m\\nzeppelin.cli: TLP: GREEN.env" in line
    # The suppressed value is a credential candidate: no character of it is logged.
    assert line.endswith("match='********'")


_STANDIN_GITLEAKS = """\
#!{python}
# Stand-in for the gitleaks binary: answers "version", copies a crafted
# report to the --report-path target, writes the given stderr and exits with
# the given code (1: "leaks found").
import shutil, sys

args = sys.argv[1:]
if args[:1] == ["version"]:
    print("v8.30.0-standin")
    sys.exit(0)
shutil.copyfile({report!r}, args[args.index("--report-path") + 1])
sys.stderr.write({stderr!r})
sys.exit({exit_code})
"""


def _run_cli_with_standin(tmp_path, report_text, *, stderr="", exit_code=1, extra=()):
    """Run a real ``zeppelin scan`` subprocess against a one-file repository,
    with a stand-in ``gitleaks`` on PATH that writes *report_text*."""
    import os

    import zeppelin

    report = tmp_path / "crafted-report.json"
    report.write_text(report_text)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    standin = bin_dir / "gitleaks"
    standin.write_text(
        _STANDIN_GITLEAKS.format(
            python=sys.executable, report=str(report), stderr=stderr, exit_code=exit_code
        )
    )
    standin.chmod(0o755)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "settings.py").write_text('DEBUG = False\naws_key = "AKIA0000000000000000"\n')
    (repo / ".zeppelin.toml").write_text('[plugins]\nenabled = ["gitleaks"]\n')

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    src_dir = str(Path(zeppelin.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src_dir, env.get("PYTHONPATH")) if p)

    cmd = [
        sys.executable,
        "-c",
        "from zeppelin.cli import _cli_entry; _cli_entry()",
        "scan",
        str(repo),
        "--no-cache",
        "--non-interactive",
        *extra,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120, check=False)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in executable uses a POSIX shebang")
@pytest.mark.parametrize("verbose", [False, True], ids=["default", "verbose"])
def test_cli_scan_does_not_leak_unconvertible_item(tmp_path, verbose):
    """End to end: a report whose items fail conversion fails the scan (exit
    255), and no value from those items reaches stderr or stdout."""
    report = json.dumps(
        [
            _marked_item(File="settings.py"),
            _marked_item(RuleID=_as("dict", "RuleID"), File=_as("num", "File")),
            _marked_item(StartLine=_as("num", "StartLine"), Entropy=_as("str", "Entropy")),
            _mark("item"),
        ]
    )
    proc = _run_cli_with_standin(tmp_path, report, extra=["-v"] if verbose else [])

    _assert_no_marker(proc.stderr)
    _assert_no_marker(proc.stdout)
    assert proc.returncode == 255, proc.stderr
    assert "gitleaks report item at index 0 could not be converted" in proc.stderr, proc.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in executable uses a POSIX shebang")
def test_cli_scan_fails_on_wrong_typed_item_beside_valid_ones(tmp_path):
    """End to end: one valid item beside an item whose Secret is a list fails
    the scan (exit 255) instead of reporting the valid one alone."""
    report = json.dumps(
        [
            {**_VALID_ITEM, "File": "settings.py", "StartLine": 2},
            {**_WRONG_TYPED_ITEMS["Secret-list"], "File": "settings.py"},
        ]
    )
    proc = _run_cli_with_standin(tmp_path, report, extra=["--format", "json"])

    assert proc.returncode == 255, proc.stderr
    assert "at index 1 could not be converted" in proc.stderr, proc.stderr
    assert "Traceback" not in proc.stderr, proc.stderr
    assert proc.stdout == ""
    _assert_no_marker(proc.stderr)


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in executable uses a POSIX shebang")
@pytest.mark.parametrize(
    ("report", "exit_code"),
    [
        (
            '[\n {\n  "RuleID": "aws-access-key-id",\n  "File": "settings.py",'
            '\n  "Secret": "AKIA00',
            1,
        ),
        ("{invalid", 0),
        ("null", 1),
        ('[{"RuleID": "aws-access-key-id", "StartLine": 2, "Secret": "AKIA00"}]', 1),
        ('[{"File": "settings.py", "StartLine": 2, "Secret": "AKIA00"}]', 1),
    ],
    ids=["truncated-exit-1", "invalid-exit-0", "null-exit-1", "no-file", "no-rule"],
)
def test_cli_scan_fails_on_corrupt_report(tmp_path, report, exit_code):
    """End to end: a report that cannot be read in full is not a GREEN scan."""
    proc = _run_cli_with_standin(tmp_path, report, exit_code=exit_code)

    assert proc.returncode == 255, proc.stderr + proc.stdout
    assert "plugin 'gitleaks' failed" in proc.stderr, proc.stderr
    assert "AKIA00" not in proc.stderr + proc.stdout
    assert "GREEN" not in proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in executable uses a POSIX shebang")
def test_cli_error_exit_does_not_echo_gitleaks_stderr(tmp_path):
    """End to end: gitleaks exits 3 after writing a trace line that carries a
    matched value; Zeppelin's error names the exit code and none of stderr."""
    trace = (
        "7:23AM TRC skipping finding: low entropy entropy=0.39 "
        f"finding={_mark('trace')} path=settings.py rule-id=generic-api-key\n"
        "7:23AM ERR something failed\n"
    )
    proc = _run_cli_with_standin(tmp_path, "[]", stderr=trace, exit_code=3)

    assert proc.returncode == 255, proc.stderr
    assert "gitleaks exited with code 3" in proc.stderr, proc.stderr
    assert "gitleaks detect --source" in proc.stderr
    _assert_no_marker(proc.stderr)
    _assert_no_marker(proc.stdout)
    assert "TRC" not in proc.stderr


_TRACE_PASSWORD = "aaaaaaaaaaaa1"


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the real gitleaks binary")
def test_real_gitleaks_trace_output_not_in_error(tmp_path):
    """Real gitleaks at trace level, exiting 3 on a leak: its stderr names the
    low-entropy value it skipped, and Zeppelin's error must not."""
    import hashlib

    root = tmp_path / "r"
    root.mkdir()
    token = "ghp_" + hashlib.sha256(b"synthetic").hexdigest()[:36]
    (root / "config.env").write_text(f'password = "{_TRACE_PASSWORD}"\nGITHUB_TOKEN={token}\n')
    extra = ["--log-level", "trace", "--exit-code", "3", "--no-banner", "--no-color"]
    direct = subprocess.run(
        [shutil.which("gitleaks"), "detect", "--source", str(root), "--no-git", *extra],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    # The premise: gitleaks itself prints the value on stderr.
    assert direct.returncode == 3
    assert f"finding={_TRACE_PASSWORD}" in direct.stderr

    plugin = GitleaksPlugin()
    plugin.configure({"extra_args": extra})
    with pytest.raises(PluginExecutionError) as exc_info:
        plugin.scan(ScanContext(root=root, files=[Path("config.env")]))
    message = str(exc_info.value)
    assert "gitleaks exited with code 3" in message
    assert _TRACE_PASSWORD not in message
    assert token not in message
