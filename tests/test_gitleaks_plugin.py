"""Tests for the gitleaks wrapper plugin."""

import json
import logging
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
    # convention in CLAUDE.md.
    def test_version_is_0_2_1(self):
        assert GitleaksPlugin().version == "0.2.1"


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

    # SPEC plugins-gitleaks/report-parsing: malformed item skipped
    def test_returns_none_on_malformed_item(self, tmp_path):
        plugin = GitleaksPlugin()
        assert plugin._convert(None, tmp_path) is None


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

    # SPEC plugins-gitleaks/report-parsing: (invalid JSON returns empty)
    def test_invalid_json_returns_empty(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text("{invalid json content")
        assert plugin._parse_report(report, tmp_path) == []

    # SPEC plugins-gitleaks/report-parsing: malformed item skipped
    def test_skips_malformed_items_keeps_valid(self, tmp_path):
        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        data = [
            None,  # malformed — should be skipped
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
        findings = plugin._parse_report(report, tmp_path)
        assert len(findings) == 1
        assert findings[0].rule_id == "aws-access-key-id"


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

    # SPEC plugins-gitleaks/cli-invocation: --no-git flag absent when history enabled
    def test_no_git_flag_absent_when_history_enabled(self, tmp_path):
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, scan_history=True)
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

        assert "--no-git" not in captured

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

    # SPEC plugins-gitleaks/plugin-configuration: non-list suppress value rejected
    def test_non_list_suppress_value_logs_warning_and_keeps_defaults(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": "not-a-list"})
        # Should retain defaults, not crash
        assert "REDACTED" in plugin._suppress_placeholder_values


# ---------------------------------------------------------------------------
# Conversion-failure warning must never leak matched values or author data
# ---------------------------------------------------------------------------

# Obviously synthetic values. Each is distinctive enough that finding it as a
# substring of the log proves the field leaked.
_SYNTH_SECRET = "ghp_SYNTHETICzeppelinTESTtoken000000000000"
_SYNTH_MATCH = f"token = {_SYNTH_SECRET}"
_SYNTH_AUTHOR = "Jan de Vries"
_SYNTH_EMAIL = "jan.devries@exampleco.example"
_SYNTH_MESSAGE = "chore: add Exampleco staging credentials"
_LEAK_MARKERS = (_SYNTH_SECRET, "SYNTHETICzeppelin", _SYNTH_AUTHOR, _SYNTH_EMAIL, _SYNTH_MESSAGE)


def _gitleaks_item(**overrides):
    """A gitleaks 8.30-shaped report item carrying synthetic sensitive values."""
    item = {
        "RuleID": "github-pat",
        "Description": "GitHub Personal Access Token",
        "StartLine": 7,
        "EndLine": 7,
        "StartColumn": 9,
        "EndColumn": 48,
        "Match": _SYNTH_MATCH,
        "Secret": _SYNTH_SECRET,
        "File": "config/settings.py",
        "SymlinkFile": "",
        "Commit": "0123456789abcdef0123456789abcdef01234567",
        "Entropy": 5.1,
        "Author": _SYNTH_AUTHOR,
        "Email": _SYNTH_EMAIL,
        "Date": "2026-01-01T00:00:00Z",
        "Message": _SYNTH_MESSAGE,
        "Tags": [],
        "Fingerprint": "0123456789abcdef:config/settings.py:github-pat:7",
    }
    item.update(overrides)
    return item


def _conversion_warnings(caplog):
    return [
        r
        for r in caplog.records
        if r.name == "zeppelin.plugins.gitleaks" and r.levelno == logging.WARNING
    ]


def _assert_no_leak(text: str) -> None:
    for marker in _LEAK_MARKERS:
        assert marker not in text, f"log output leaked {marker!r}: {text!r}"


class TestConversionWarningRedaction:
    """SPEC plugins-gitleaks/report-parsing: conversion warnings never contain
    matched values or commit author data."""

    @pytest.mark.parametrize(
        ("overrides", "rule_text", "file_text"),
        [
            pytest.param({"Entropy": None}, "github-pat", "config/settings.py", id="entropy-null"),
            pytest.param({"Entropy": "5.1"}, "github-pat", "config/settings.py", id="entropy-str"),
            # Entropy carrying the secret itself: float() would put the value
            # into the exception message, so the exception text must not be logged.
            pytest.param(
                {"Entropy": _SYNTH_SECRET}, "github-pat", "config/settings.py", id="entropy-secret"
            ),
            pytest.param({"File": 123}, "github-pat", "123", id="file-int"),
            pytest.param({"RuleID": []}, "<list>", "config/settings.py", id="ruleid-list"),
        ],
    )
    def test_failing_shape_warns_without_leaking(self, caplog, overrides, rule_text, file_text):
        plugin = GitleaksPlugin()
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            result = plugin._convert(_gitleaks_item(**overrides), Path("/repo"))

        # Skip behaviour is unchanged: the item is dropped.
        assert result is None
        warnings = _conversion_warnings(caplog)
        assert len(warnings) == 1
        message = warnings[0].getMessage()
        assert f"rule={rule_text}" in message
        assert f"file={file_text}" in message
        assert "line=7" in message
        _assert_no_leak(caplog.text)
        # The exception that caused the failure must not drag item content in
        # through a traceback either.
        assert warnings[0].exc_info is None

    @pytest.mark.parametrize(
        "item",
        [
            pytest.param(None, id="null-item"),
            pytest.param(_SYNTH_SECRET, id="string-item"),
            pytest.param([_SYNTH_SECRET, _SYNTH_EMAIL], id="list-item"),
        ],
    )
    def test_non_dict_item_warns_without_leaking(self, caplog, item):
        plugin = GitleaksPlugin()
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        assert len(_conversion_warnings(caplog)) == 1
        _assert_no_leak(caplog.text)

    def test_ruleid_list_containing_secret_is_not_rendered(self, caplog):
        plugin = GitleaksPlugin()
        item = _gitleaks_item(RuleID=[_SYNTH_SECRET, _SYNTH_EMAIL])
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        assert "rule=<list>" in _conversion_warnings(caplog)[0].getMessage()
        _assert_no_leak(caplog.text)

    def test_file_dict_containing_secret_is_not_rendered(self, caplog):
        plugin = GitleaksPlugin()
        item = _gitleaks_item(File={"path": _SYNTH_SECRET, "author": _SYNTH_AUTHOR})
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        assert "file=<dict>" in _conversion_warnings(caplog)[0].getMessage()
        _assert_no_leak(caplog.text)

    def test_very_long_ruleid_is_truncated(self, caplog):
        # The secret sits past the truncation point: a naive str() would log it.
        plugin = GitleaksPlugin()
        long_rule = "r" * 10_000 + _SYNTH_SECRET
        item = _gitleaks_item(RuleID=long_rule, Entropy=None)
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        message = _conversion_warnings(caplog)[0].getMessage()
        assert len(message) < 500
        assert f"{len(long_rule)} chars" in message
        _assert_no_leak(caplog.text)

    def test_very_long_file_is_truncated(self, caplog):
        plugin = GitleaksPlugin()
        item = _gitleaks_item(File="d/" * 5_000 + _SYNTH_SECRET, Entropy=None)
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        assert len(_conversion_warnings(caplog)[0].getMessage()) < 500
        _assert_no_leak(caplog.text)

    def test_newlines_in_fields_cannot_forge_log_lines(self, caplog):
        plugin = GitleaksPlugin()
        item = _gitleaks_item(
            RuleID="github-pat\nzeppelin.cli: TLP: GREEN",
            File="a.py\r\nzeppelin.scanner: forged\x1b[2K",
            StartLine="7\n8",
            Entropy=None,
        )
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            assert plugin._convert(item, Path("/repo")) is None
        message = _conversion_warnings(caplog)[0].getMessage()
        assert "\n" not in message
        assert "\r" not in message
        assert "\x1b" not in message
        # The content is still identifiable, just escaped.
        assert "github-pat" in message
        assert "a.py" in message

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, "-"),
            ("github-pat", "github-pat"),
            (7, "7"),
            (5.1, "5.1"),
            (True, "True"),
            ([_SYNTH_SECRET], "<list>"),
            ({"k": _SYNTH_SECRET}, "<dict>"),
            ("line1\nline2\ttab\x00", "line1\\nline2\\ttab\\x00"),
            # Larger than int's max_str_digits: repr() would raise ValueError.
            pytest.param(10**5000, "<int>", id="huge-int"),
        ],
    )
    def test_log_safe_rendering(self, value, expected):
        from zeppelin.plugins.gitleaks import _log_safe

        assert _log_safe(value) == expected

    def test_parse_report_skips_bad_item_keeps_good_and_does_not_leak(self, tmp_path, caplog):
        report = tmp_path / "report.json"
        report.write_text(
            json.dumps(
                [
                    _gitleaks_item(Entropy=None),
                    _gitleaks_item(RuleID="aws-access-key-id", Secret="AKIASYNTHETIC0000000"),
                ]
            )
        )
        plugin = GitleaksPlugin()
        with caplog.at_level(logging.DEBUG, logger="zeppelin.plugins.gitleaks"):
            findings = plugin._parse_report(report, tmp_path)
        assert [f.rule_id for f in findings] == ["aws-access-key-id"]
        _assert_no_leak(caplog.text)


_STANDIN_GITLEAKS = """\
#!{python}
# Stand-in for the gitleaks binary: answers "version" and copies a crafted
# report to the --report-path target, then exits 1 ("leaks found").
import shutil, sys

args = sys.argv[1:]
if args[:1] == ["version"]:
    print("v8.30.0-standin")
    sys.exit(0)
shutil.copyfile({report!r}, args[args.index("--report-path") + 1])
sys.exit(1)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="stand-in executable uses a POSIX shebang")
def test_cli_scan_does_not_leak_secret_from_unconvertible_item(tmp_path):
    """End to end: a real ``zeppelin scan`` subprocess, with a stand-in
    ``gitleaks`` on PATH writing a report item that fails conversion, never
    prints the secret, the match or the commit author to stderr or stdout."""
    import os

    import zeppelin

    report = tmp_path / "crafted-report.json"
    report.write_text(json.dumps([_gitleaks_item(Entropy=None, File="settings.py")]))

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    standin = bin_dir / "gitleaks"
    standin.write_text(_STANDIN_GITLEAKS.format(python=sys.executable, report=str(report)))
    standin.chmod(0o755)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "settings.py").write_text("DEBUG = False\n")
    (repo / ".zeppelin.toml").write_text('[plugins]\nenabled = ["gitleaks"]\n')

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    src_dir = str(Path(zeppelin.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src_dir, env.get("PYTHONPATH")) if p)

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from zeppelin.cli import _cli_entry; _cli_entry()",
            "scan",
            str(repo),
            "--no-cache",
            "--non-interactive",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )

    # The conversion path was really exercised: the warning is on stderr and
    # names the rule and file.
    assert "github-pat" in proc.stderr, proc.stderr
    assert "settings.py" in proc.stderr, proc.stderr
    _assert_no_leak(proc.stderr)
    _assert_no_leak(proc.stdout)
