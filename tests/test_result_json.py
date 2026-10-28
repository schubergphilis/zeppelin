"""Tests for the result JSON output.

Bound to: openspec/changes/central-scan-management/design.md (Decision 7)
and the `--format result-json` CLI flag.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from zeppelin.cli import main
from zeppelin.models import (
    AllowSource,
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.result_json import SCHEMA_VERSION, build_result_json


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="app.py",
        line_number=1,
        match="s3cr3t",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _result(**kwargs) -> ScanResult:
    defaults: dict = dict(tlp_level=TLPLevel.GREEN, findings=[], suppressed=[])
    return ScanResult(**{**defaults, **kwargs})


def _mock_scanner(scan_result: ScanResult) -> MagicMock:
    mock = MagicMock()
    mock.return_value.scan.return_value = scan_result
    return mock


# ---------------------------------------------------------------------------
# Top-level fields: presence and types
# ---------------------------------------------------------------------------


class TestTopLevelFields:
    """Every key in Decision 7 must be present with the right type."""

    def _payload(self, tmp_path) -> dict:
        return build_result_json(
            _result(tlp_level=TLPLevel.GREEN),
            scan_root=tmp_path,
        )

    def test_schema_version_is_integer_one(self, tmp_path):
        payload = self._payload(tmp_path)
        assert payload["schema_version"] == SCHEMA_VERSION == 1
        assert isinstance(payload["schema_version"], int)

    def test_repo_ref_sha_are_string_or_null(self, tmp_path):
        payload = self._payload(tmp_path)
        for key in ("repo", "ref", "sha"):
            assert key in payload
            assert payload[key] is None or isinstance(payload[key], str)

    def test_scanned_at_is_utc_iso_8601(self, tmp_path):
        payload = self._payload(tmp_path)
        assert isinstance(payload["scanned_at"], str)
        # Basic shape: YYYY-MM-DDTHH:MM:SSZ
        assert payload["scanned_at"].endswith("Z")
        assert "T" in payload["scanned_at"]
        assert len(payload["scanned_at"]) == 20

    def test_classification_is_uppercase_tlp(self, tmp_path):
        for tlp, expected in [
            (TLPLevel.GREEN, "GREEN"),
            (TLPLevel.AMBER, "AMBER"),
            (TLPLevel.RED, "RED"),
        ]:
            payload = build_result_json(_result(tlp_level=tlp), scan_root=tmp_path)
            assert payload["classification"] == expected

    def test_zeppelin_version_is_string(self, tmp_path):
        payload = self._payload(tmp_path)
        assert isinstance(payload["zeppelin_version"], str)
        assert payload["zeppelin_version"]  # non-empty

    def test_org_config_loaded_is_boolean(self, tmp_path):
        payload = self._payload(tmp_path)
        assert isinstance(payload["org_config_loaded"], bool)

    def test_org_config_ref_present_and_nullable(self, tmp_path):
        payload = self._payload(tmp_path)
        assert "org_config_ref" in payload
        assert payload["org_config_ref"] is None or isinstance(payload["org_config_ref"], str)

    def test_plugins_enabled_is_list_of_strings(self, tmp_path):
        # plugins_enabled is now sourced from result.plugins_ran
        result = _result(plugins_ran=["regex_pii", "gitleaks"])
        payload = build_result_json(result, scan_root=tmp_path)
        assert isinstance(payload["plugins_enabled"], list)
        assert payload["plugins_enabled"] == ["regex_pii", "gitleaks"]

    def test_plugin_versions_is_mapping(self, tmp_path):
        result = _result(plugins_ran=["regex_pii"])
        payload = build_result_json(result, scan_root=tmp_path)
        assert isinstance(payload["plugin_versions"], dict)
        # regex_pii is a registered plugin so a version must resolve
        assert "regex_pii" in payload["plugin_versions"]
        assert isinstance(payload["plugin_versions"]["regex_pii"], str)

    def test_summary_has_trust_breakdown_and_allowed_split(self, tmp_path):
        payload = self._payload(tmp_path)
        summary = payload["summary"]
        for key in (
            "total_findings",
            "confirmed",
            "review",
            "low",
            "suppressed",
            "allowed",
            "allowed_by_org",
            "allowed_by_repo",
        ):
            assert key in summary
            assert isinstance(summary[key], int)

    def test_by_category_has_four_uppercase_keys(self, tmp_path):
        payload = self._payload(tmp_path)
        by_cat = payload["by_category"]
        assert set(by_cat.keys()) == {"SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"}
        for v in by_cat.values():
            assert isinstance(v, int)


# ---------------------------------------------------------------------------
# Summary: trust-level and allowed counts match scan output
# ---------------------------------------------------------------------------


class TestSummaryCounts:
    def test_trust_level_breakdown_matches_active_findings(self, tmp_path):
        findings = [
            _finding(rule_id="a", line_number=1, trust_level=TrustLevel.CONFIRMED),
            _finding(rule_id="b", line_number=2, trust_level=TrustLevel.CONFIRMED),
            _finding(rule_id="c", line_number=3, trust_level=TrustLevel.REVIEW),
            _finding(rule_id="d", line_number=4, trust_level=TrustLevel.LOW),
            _finding(rule_id="e", line_number=5, trust_level=TrustLevel.LOW),
            _finding(rule_id="f", line_number=6, trust_level=TrustLevel.LOW),
        ]
        # Suppressed findings live in a separate list (below low threshold)
        suppressed = [_finding(rule_id="g", confidence=0.1, line_number=7)]
        result = _result(tlp_level=TLPLevel.RED, findings=findings, suppressed=suppressed)
        payload = build_result_json(result, scan_root=tmp_path)

        summary = payload["summary"]
        assert summary["confirmed"] == 2
        assert summary["review"] == 1
        assert summary["low"] == 3
        assert summary["suppressed"] == 1
        assert summary["allowed"] == 0
        assert summary["total_findings"] == 6  # active + allowed, NOT suppressed

    def test_org_vs_repo_allowed_split(self, tmp_path):
        """SPEC design.md Decision 7: allowed_by_org / allowed_by_repo split."""
        findings = [
            _finding(
                rule_id="org1",
                line_number=1,
                allowed=True,
                allow_reason="org",
                allow_source=AllowSource.ORG_FILE,
            ),
            _finding(
                rule_id="org2",
                line_number=2,
                allowed=True,
                allow_reason="org",
                allow_source=AllowSource.ORG_FILE,
            ),
            _finding(
                rule_id="repo1",
                line_number=3,
                allowed=True,
                allow_reason="repo",
                allow_source=AllowSource.FILE,
            ),
            _finding(
                rule_id="inline1",
                line_number=4,
                allowed=True,
                allow_reason="inline",
                allow_source=AllowSource.INLINE,
            ),
        ]
        result = _result(tlp_level=TLPLevel.GREEN, findings=findings)
        payload = build_result_json(result, scan_root=tmp_path)

        summary = payload["summary"]
        assert summary["allowed"] == 4
        # ORG_FILE entries are counted as org; FILE and INLINE are repo-level
        assert summary["allowed_by_org"] == 2
        assert summary["allowed_by_repo"] == 2
        assert summary["allowed_by_org"] + summary["allowed_by_repo"] == summary["allowed"]

    def test_by_category_counts_active_not_allowed(self, tmp_path):
        findings = [
            _finding(rule_id="s1", category=Category.SECRET, line_number=1),
            _finding(rule_id="p1", category=Category.PII, line_number=2),
            _finding(rule_id="p2", category=Category.PII, line_number=3),
            _finding(rule_id="i1", category=Category.INFRASTRUCTURE, line_number=4),
            # Allowed PII must not count in by_category (by_category is active-only)
            _finding(
                rule_id="allowed",
                category=Category.PII,
                line_number=5,
                allowed=True,
                allow_reason="test",
                allow_source=AllowSource.FILE,
            ),
        ]
        result = _result(tlp_level=TLPLevel.RED, findings=findings)
        payload = build_result_json(result, scan_root=tmp_path)

        assert payload["by_category"] == {
            "SECRET": 1,
            "PII": 2,
            "INFRASTRUCTURE": 1,
            "CUSTOM": 0,
        }


# ---------------------------------------------------------------------------
# org_config_loaded and org_config_ref
# ---------------------------------------------------------------------------


class TestOrgConfigLoaded:
    def test_false_when_flag_not_provided(self, tmp_path):
        payload = build_result_json(_result(), scan_root=tmp_path, org_config_dir=None)
        assert payload["org_config_loaded"] is False
        assert payload["org_config_ref"] is None

    def test_false_when_directory_missing(self, tmp_path):
        payload = build_result_json(
            _result(),
            scan_root=tmp_path,
            org_config_dir=tmp_path / "does-not-exist",
        )
        assert payload["org_config_loaded"] is False
        assert payload["org_config_ref"] is None

    def test_false_when_directory_empty(self, tmp_path):
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        payload = build_result_json(
            _result(),
            scan_root=tmp_path,
            org_config_dir=org_dir,
        )
        assert payload["org_config_loaded"] is False
        assert payload["org_config_ref"] is None

    def test_true_when_zeppelin_toml_present(self, tmp_path):
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("")
        payload = build_result_json(
            _result(),
            scan_root=tmp_path,
            org_config_dir=org_dir,
        )
        assert payload["org_config_loaded"] is True

    def test_true_when_only_allow_file_present(self, tmp_path):
        """An org-level allow file alone counts as a successful org load."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        (org_dir / ".zeppelin-allow").write_text("")
        payload = build_result_json(
            _result(),
            scan_root=tmp_path,
            org_config_dir=org_dir,
        )
        assert payload["org_config_loaded"] is True


# ---------------------------------------------------------------------------
# Git metadata on the scanned repo
# ---------------------------------------------------------------------------


def _git_available() -> bool:
    try:
        subprocess.run(
            ["git", "--version"],
            capture_output=True,
            check=True,
        )
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


@pytest.mark.skipif(not _git_available(), reason="git is not installed")
class TestGitMetadata:
    def test_null_when_outside_git_repo(self, tmp_path):
        payload = build_result_json(_result(), scan_root=tmp_path)
        assert payload["repo"] is None
        assert payload["ref"] is None
        assert payload["sha"] is None

    def test_sha_and_ref_populated_inside_git_repo(self, tmp_path):
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=tmp_path, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.test"],
            cwd=tmp_path,
            check=True,
        )
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
        subprocess.run(
            ["git", "config", "commit.gpgsign", "false"],
            cwd=tmp_path,
            check=True,
        )
        (tmp_path / "file.txt").write_text("hello")
        subprocess.run(["git", "add", "file.txt"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

        payload = build_result_json(_result(), scan_root=tmp_path)
        assert payload["ref"] == "main"
        assert payload["sha"] is not None
        assert len(payload["sha"]) == 40  # full SHA-1
        # No remote configured -> repo is None
        assert payload["repo"] is None

    def test_repo_derived_from_https_origin(self, tmp_path):
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        subprocess.run(
            ["git", "remote", "add", "origin", "https://github.com/schubergphilis/zeppelin.git"],
            cwd=tmp_path,
            check=True,
        )

        payload = build_result_json(_result(), scan_root=tmp_path)
        assert payload["repo"] == "schubergphilis/zeppelin"

    def test_repo_derived_from_ssh_origin(self, tmp_path):
        subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
        subprocess.run(
            ["git", "remote", "add", "origin", "git@github.com:schubergphilis/zeppelin.git"],
            cwd=tmp_path,
            check=True,
        )

        payload = build_result_json(_result(), scan_root=tmp_path)
        assert payload["repo"] == "schubergphilis/zeppelin"

    def test_org_config_ref_is_sha_of_org_repo(self, tmp_path):
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=org_dir, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.test"],
            cwd=org_dir,
            check=True,
        )
        subprocess.run(["git", "config", "user.name", "Test"], cwd=org_dir, check=True)
        subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=org_dir, check=True)
        (org_dir / ".zeppelin.toml").write_text("")
        subprocess.run(["git", "add", ".zeppelin.toml"], cwd=org_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=org_dir, check=True)

        payload = build_result_json(
            _result(),
            scan_root=tmp_path,
            org_config_dir=org_dir,
        )
        assert payload["org_config_loaded"] is True
        assert isinstance(payload["org_config_ref"], str)
        assert len(payload["org_config_ref"]) == 40


# ---------------------------------------------------------------------------
# CLI integration: --format result-json
# ---------------------------------------------------------------------------


class TestResultJsonCli:
    """End-to-end through the CLI — verifies the flag is wired up."""

    @pytest.fixture
    def runner(self):
        return CliRunner()

    def test_format_result_json_emits_schema(self, runner, tmp_path):
        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert payload["schema_version"] == 1
        assert payload["classification"] == "GREEN"
        assert "summary" in payload
        assert "by_category" in payload
        assert "plugin_versions" in payload

    def test_result_json_no_finding_detail_leaked(self, runner, tmp_path):
        """Matched values must never appear in result-json output."""
        finding = _finding(
            rule_id="bsn",
            category=Category.PII,
            line_number=7,
            match="SUPER_SECRET_VALUE_123",
        )
        scan_result = _result(tlp_level=TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])
        assert "SUPER_SECRET_VALUE_123" not in out.output
        # Also no "findings" array and no rule_id detail
        payload = json.loads(out.output)
        assert "findings" not in payload

    def test_result_json_no_match_length_leaked(self, runner, tmp_path):
        """result-json is exempt from the match-length surfacing added for
        JSON/plain/rich output — it carries no finding-level
        detail at all, so no matched text, file path, line number, or
        match_length key may appear anywhere in the output."""
        finding = _finding(
            rule_id="fake-secret",
            category=Category.SECRET,
            file_path="config.py",
            line_number=7,
            match="fake-synthetic-secret-0123456789abcdefghijklmno",  # 47 chars, obviously fake
        )
        scan_result = _result(tlp_level=TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])

        assert "match_length" not in out.output
        assert "fake-synthetic-secret" not in out.output
        assert "config.py" not in out.output
        payload = json.loads(out.output)
        assert "findings" not in payload

    def test_exit_code_reflects_tlp(self, runner, tmp_path):
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(tlp_level=TLPLevel.AMBER)),
        ):
            out = runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])
        assert out.exit_code == 1  # AMBER -> 1

    def test_org_config_flag_sets_org_config_loaded(self, runner, tmp_path):
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("")

        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--format",
                    "result-json",
                    "--org-config",
                    str(org_dir),
                ],
            )
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert payload["org_config_loaded"] is True

    def test_org_config_absent_flag_false(self, runner, tmp_path):
        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert payload["org_config_loaded"] is False
        assert payload["org_config_ref"] is None

    def test_plugins_enabled_reflects_cli_overrides(self, runner, tmp_path):
        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--format",
                    "result-json",
                    "--disable-plugin",
                    "regex_pii",
                ],
            )
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert "regex_pii" not in payload["plugins_enabled"]


# ---------------------------------------------------------------------------
# Task 4.3 — build_result_json include_timing parameter
#
# Spec: openspec/specs/cli-interface/spec.md
# Scenario: result-json gains a timing block only with the flag
# Design Decision 4: include_timing=True adds timing block; False (default)
# leaves payload byte-identical.
# ---------------------------------------------------------------------------


class TestBuildResultJsonTiming:
    """Unit tests for build_result_json(..., include_timing=...).

    Tests use build_result_json directly to avoid CLI plumbing overhead.
    """

    # Canonical set of pre-existing top-level keys (Decision 7 schema).
    # The "timing" key is the new addition tested here; all others must
    # remain present regardless of include_timing.
    _BASELINE_KEYS: ClassVar[set[str]] = {
        "schema_version",
        "repo",
        "ref",
        "sha",
        "scanned_at",
        "classification",
        "zeppelin_version",
        "org_config_loaded",
        "org_config_ref",
        "plugins_enabled",
        "plugin_versions",
        "plugins_skipped",
        "plugin_errors",
        "summary",
        "by_category",
    }

    def _make_result(self) -> ScanResult:
        # plugins_ran populates plugins_enabled/plugin_versions in the payload
        return ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[_finding()],
            suppressed=[],
            timings={"regex_pii": 0.3, "infrastructure": 0.1},
            phase_timings={"discovery": 0.05, "plugins": 0.4, "classification": 0.01},
            total_seconds=1.5,
            plugins_ran=["regex_pii", "infrastructure"],
        )

    def test_default_no_timing_key(self, tmp_path):
        """include_timing defaults to False — no 'timing' key in payload."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
        )
        assert "timing" not in payload, (
            "Default build_result_json must not include a 'timing' key."
        )

    def test_explicit_false_no_timing_key(self, tmp_path):
        """include_timing=False explicitly — no 'timing' key in payload."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=False,
        )
        assert "timing" not in payload

    def test_include_timing_true_adds_timing_block(self, tmp_path):
        """include_timing=True adds a top-level 'timing' dict."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        assert "timing" in payload, "include_timing=True must add 'timing' key."
        timing = payload["timing"]
        assert isinstance(timing, dict)

    def test_timing_block_has_total_seconds_float(self, tmp_path):
        """'timing.total_seconds' is a float matching ScanResult.total_seconds."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        timing = payload["timing"]
        assert "total_seconds" in timing
        assert isinstance(timing["total_seconds"], (int, float))
        assert timing["total_seconds"] == pytest.approx(1.5)

    def test_timing_block_has_plugins_dict(self, tmp_path):
        """'timing.plugins' is a dict mapping executed plugin names to floats."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        timing = payload["timing"]
        assert "plugins" in timing
        assert isinstance(timing["plugins"], dict)

    def test_timing_plugins_values_match_result_timings(self, tmp_path):
        """'timing.plugins' contains exactly the entries from result.timings."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={"regex_pii": 0.3, "infrastructure": 0.1},
            total_seconds=1.5,
            plugins_ran=["regex_pii", "infrastructure"],
        )
        payload = build_result_json(
            result,
            scan_root=tmp_path,
            include_timing=True,
        )
        assert payload["timing"]["plugins"]["regex_pii"] == pytest.approx(0.3)
        assert payload["timing"]["plugins"]["infrastructure"] == pytest.approx(0.1)
        assert len(payload["timing"]["plugins"]) == 2

    def test_include_timing_true_preserves_all_baseline_keys(self, tmp_path):
        """All pre-existing top-level keys remain when include_timing=True."""
        payload_false = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=False,
        )
        payload_true = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        # Every key present without timing must still be present with timing.
        missing = payload_false.keys() - payload_true.keys()
        assert not missing, f"Keys lost when include_timing=True: {missing}"
        # Core baseline keys must always be present.
        assert self._BASELINE_KEYS.issubset(payload_true.keys()), (
            f"Baseline keys missing: {self._BASELINE_KEYS - payload_true.keys()}"
        )

    def test_include_timing_false_does_not_add_timing_key(self, tmp_path):
        """Switching from True back to False omits the timing key."""
        payload_true = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        payload_false = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=False,
        )
        assert "timing" in payload_true
        assert "timing" not in payload_false

    def test_timing_only_contains_executed_plugins(self, tmp_path):
        """timing.plugins mirrors result.timings exactly — not plugins_ran."""
        # plugins_ran has plugins_ran=["regex_pii"] but only regex_pii has a timing entry.
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={"regex_pii": 0.4},
            total_seconds=1.0,
            plugins_ran=["regex_pii"],
        )
        payload = build_result_json(
            result,
            scan_root=tmp_path,
            include_timing=True,
        )
        plugins_map = payload["timing"]["plugins"]
        assert list(plugins_map.keys()) == ["regex_pii"], (
            "timing.plugins must only contain plugins that executed, "
            "not the full plugins_ran list."
        )

    def test_timing_total_seconds_zero_for_empty_scan(self, tmp_path):
        """total_seconds=0.0 is valid and round-trips as a number."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={},
            total_seconds=0.0,
        )
        payload = build_result_json(
            result,
            scan_root=tmp_path,
            include_timing=True,
        )
        assert payload["timing"]["total_seconds"] == 0.0
        assert payload["timing"]["plugins"] == {}
        assert payload["timing"]["phases"] == {}

    def test_timing_block_has_phases_dict(self, tmp_path):
        """'timing.phases' is a dict mapping executed phase names to floats."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        phases = payload["timing"]["phases"]
        assert isinstance(phases, dict)
        assert all(isinstance(v, (int, float)) for v in phases.values())

    def test_timing_phases_values_match_result_phase_timings(self, tmp_path):
        """'timing.phases' contains exactly the entries from result.phase_timings."""
        payload = build_result_json(
            self._make_result(),
            scan_root=tmp_path,
            include_timing=True,
        )
        phases = payload["timing"]["phases"]
        assert phases["discovery"] == pytest.approx(0.05)
        assert phases["plugins"] == pytest.approx(0.4)
        assert phases["classification"] == pytest.approx(0.01)
        assert len(phases) == 3


# ---------------------------------------------------------------------------
# SPEC surface-disabled-plugins-and-cache-refresh
# Task 3.4 — result-json plugins_skipped payload (cli-interface/result-json-plugins-skipped)
# ---------------------------------------------------------------------------


class TestResultJsonPluginsSkipped:
    """SPEC cli-interface/result-json-plugins-skipped:
    plugins_skipped field is always present; plugins_enabled/plugin_versions
    sourced from result.plugins_ran.
    """

    def test_plugins_skipped_empty_when_nothing_skipped(self, tmp_path):
        """SPEC: empty array when nothing skipped."""
        result = _result(plugins_ran=["regex_pii"])
        payload = build_result_json(result, scan_root=tmp_path)
        assert "plugins_skipped" in payload
        assert payload["plugins_skipped"] == []

    def test_plugins_skipped_present_as_list_of_objects(self, tmp_path):
        """SPEC: skipped plugin appears as {name, reason} object."""
        from zeppelin.models import PluginSkip

        result = _result(
            plugins_ran=[],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="cli_flag")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["plugins_skipped"] == [{"name": "presidio_pii", "reason": "cli_flag"}]

    def test_plugins_skipped_disabled_plugin_not_in_plugins_enabled(self, tmp_path):
        """SPEC: disabled plugin does not appear in plugins_enabled or plugin_versions."""
        from zeppelin.models import PluginSkip

        result = _result(
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="cli_flag")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert "presidio_pii" not in payload["plugins_enabled"]
        assert "presidio_pii" not in payload["plugin_versions"]

    def test_plugins_enabled_sourced_from_plugins_ran(self, tmp_path):
        """SPEC: plugins_enabled in payload equals result.plugins_ran."""
        result = _result(plugins_ran=["regex_pii", "gitleaks"])
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["plugins_enabled"] == ["regex_pii", "gitleaks"]

    def test_schema_version_remains_1(self, tmp_path):
        """SPEC: additive field — schema_version stays 1."""
        from zeppelin.models import PluginSkip

        result = _result(
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="gitleaks", reason="config")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["schema_version"] == 1

    def test_multiple_skipped_plugins_all_present(self, tmp_path):
        """Multiple skipped plugins appear as separate objects in the array."""
        from zeppelin.models import PluginSkip

        result = _result(
            plugins_ran=[],
            plugins_skipped=[
                PluginSkip(name="presidio_pii", reason="cli_flag"),
                PluginSkip(name="gitleaks", reason="config"),
                PluginSkip(name="bad-name", reason="unknown"),
            ],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        skipped = payload["plugins_skipped"]
        assert len(skipped) == 3
        names = [s["name"] for s in skipped]
        assert "presidio_pii" in names
        assert "gitleaks" in names
        assert "bad-name" in names
        reasons = {s["name"]: s["reason"] for s in skipped}
        assert reasons["presidio_pii"] == "cli_flag"
        assert reasons["gitleaks"] == "config"
        assert reasons["bad-name"] == "unknown"


# ---------------------------------------------------------------------------
# SPEC surface-plugin-failures
# Task 5.4 — result-json plugin_errors payload (cli-interface/result-json-plugin-errors)
# ---------------------------------------------------------------------------


class TestResultJsonPluginErrors:
    """SPEC cli-interface/result-json-plugin-errors:
    plugin_errors field is always present, name-only, [] when nothing raised,
    schema_version stays 1."""

    def test_plugin_errors_empty_when_nothing_raised(self, tmp_path):
        """SPEC: empty array when no plugin raised."""
        result = _result(plugins_ran=["regex_pii"])
        payload = build_result_json(result, scan_root=tmp_path)
        assert "plugin_errors" in payload
        assert payload["plugin_errors"] == []

    def test_plugin_error_present_as_name_only_object(self, tmp_path):
        """SPEC: a raised plugin appears as {"name": <str>} -- no message key."""
        from zeppelin.models import PluginError

        result = _result(
            plugins_ran=["presidio_pii"],
            plugin_errors=[PluginError(name="presidio_pii", message="boom: /etc/shadow")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["plugin_errors"] == [{"name": "presidio_pii"}]

    def test_plugin_error_message_never_leaks_into_payload(self, tmp_path):
        """SPEC: the exception's rendered text must never reach result-json --
        it is free-form and can embed a file path or config value."""
        from zeppelin.models import PluginError

        result = _result(
            plugins_ran=["gitleaks"],
            plugin_errors=[
                PluginError(name="gitleaks", message="permission denied: /home/alice/repo/.env")
            ],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        [entry] = payload["plugin_errors"]
        assert entry == {"name": "gitleaks"}
        assert "message" not in entry
        assert "/home/alice" not in json.dumps(payload)

    def test_schema_version_remains_1(self, tmp_path):
        """SPEC: additive field -- schema_version stays 1."""
        from zeppelin.models import PluginError

        result = _result(
            plugins_ran=["regex_pii"],
            plugin_errors=[PluginError(name="regex_pii", message="crashed")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["schema_version"] == 1

    def test_multiple_plugin_errors_all_present(self, tmp_path):
        """Multiple raised plugins appear as separate objects in the array."""
        from zeppelin.models import PluginError

        result = _result(
            plugins_ran=["presidio_pii", "gitleaks"],
            plugin_errors=[
                PluginError(name="presidio_pii", message="oom"),
                PluginError(name="gitleaks", message="exit 126"),
            ],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        errors = payload["plugin_errors"]
        assert len(errors) == 2
        assert {"name": "presidio_pii"} in errors
        assert {"name": "gitleaks"} in errors

    def test_plugin_errors_and_plugins_skipped_are_independent(self, tmp_path):
        """A plugin can appear in both fields at once conceptually, but they
        are sourced independently -- one carries no information about the
        other."""
        from zeppelin.models import PluginError, PluginSkip

        result = _result(
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
            plugin_errors=[PluginError(name="gitleaks", message="exit 126")],
        )
        payload = build_result_json(result, scan_root=tmp_path)
        assert payload["plugins_skipped"] == [{"name": "presidio_pii", "reason": "config"}]
        assert payload["plugin_errors"] == [{"name": "gitleaks"}]


# ---------------------------------------------------------------------------
# Task 4.3 — result_json scan_mode / base_ref + diff-scan terminal banner
# ---------------------------------------------------------------------------


class TestScanModeField:
    """SPEC cli-interface/result-json-scan-mode (Task 4.3).

    ``scan_mode`` is always present; ``base_ref`` is present iff scan_mode == "diff".
    Pre-existing keys must all still be present.
    """

    _REQUIRED_KEYS: ClassVar[set[str]] = {
        "schema_version",
        "repo",
        "ref",
        "sha",
        "scanned_at",
        "classification",
        "zeppelin_version",
        "org_config_loaded",
        "org_config_ref",
        "plugins_enabled",
        "plugin_versions",
        "plugins_skipped",
        "summary",
        "by_category",
        "scan_mode",
    }

    def test_full_scan_has_scan_mode_full(self, tmp_path):
        """A normal (full) scan emits scan_mode == "full".

        SPEC: cli-interface/result-json-scan-mode — full scan reports scan_mode full
        """
        payload = build_result_json(_result(), scan_root=tmp_path, scan_mode="full")
        assert payload["scan_mode"] == "full"

    def test_full_scan_has_no_base_ref_key(self, tmp_path):
        """A full scan does not include a base_ref key.

        SPEC: cli-interface/result-json-scan-mode — full scan reports scan_mode full
        """
        payload = build_result_json(_result(), scan_root=tmp_path, scan_mode="full")
        assert "base_ref" not in payload

    def test_full_scan_all_pre_existing_keys_present(self, tmp_path):
        """All pre-existing result-json keys are still present in a full scan.

        SPEC: cli-interface/result-json-scan-mode — schema_version stays 1, no keys removed
        """
        payload = build_result_json(_result(), scan_root=tmp_path, scan_mode="full")
        for key in self._REQUIRED_KEYS:
            assert key in payload, f"expected key '{key}' missing from full scan payload"

    def test_schema_version_stays_1(self, tmp_path):
        """schema_version remains 1 in both full and diff mode.

        SPEC: cli-interface/result-json-scan-mode — schema_version stays 1
        """
        full_payload = build_result_json(_result(), scan_root=tmp_path, scan_mode="full")
        diff_payload = build_result_json(
            _result(), scan_root=tmp_path, scan_mode="diff", base_ref="main"
        )
        assert full_payload["schema_version"] == 1
        assert diff_payload["schema_version"] == 1

    def test_diff_scan_has_scan_mode_diff(self, tmp_path):
        """A diff scan emits scan_mode == "diff".

        SPEC: cli-interface/result-json-scan-mode — diff scan reports scan_mode diff and base ref
        """
        payload = build_result_json(
            _result(), scan_root=tmp_path, scan_mode="diff", base_ref="main"
        )
        assert payload["scan_mode"] == "diff"

    def test_diff_scan_includes_base_ref(self, tmp_path):
        """A diff scan includes the base ref used.

        SPEC: cli-interface/result-json-scan-mode — diff scan reports scan_mode diff and base ref
        """
        payload = build_result_json(
            _result(), scan_root=tmp_path, scan_mode="diff", base_ref="origin/main"
        )
        assert payload["base_ref"] == "origin/main"

    def test_diff_scan_all_pre_existing_keys_present(self, tmp_path):
        """All pre-existing result-json keys are still present in a diff scan.

        SPEC: cli-interface/result-json-scan-mode — pre-existing result-json keys unchanged
        """
        payload = build_result_json(
            _result(), scan_root=tmp_path, scan_mode="diff", base_ref="main"
        )
        for key in self._REQUIRED_KEYS:
            assert key in payload, f"expected key '{key}' missing from diff scan payload"

    def test_scan_mode_placed_after_scanned_at(self, tmp_path):
        """scan_mode is placed right after scanned_at in the payload key order.

        SPEC: cli-interface/result-json-scan-mode — scan_mode placed right after scanned_at
        """
        payload = build_result_json(_result(), scan_root=tmp_path, scan_mode="full")
        keys = list(payload.keys())
        scanned_at_idx = keys.index("scanned_at")
        scan_mode_idx = keys.index("scan_mode")
        assert scan_mode_idx == scanned_at_idx + 1, (
            f"scan_mode (index {scan_mode_idx}) must follow scanned_at "
            f"(index {scanned_at_idx}) immediately"
        )


class TestDiffScanCli:
    """CLI integration for --changed-since: result-json scan_mode and terminal banner.

    SPEC: cli-interface/result-json-scan-mode and cli-interface/diff-scan-terminal-banner
    """

    @pytest.fixture
    def runner(self):
        return CliRunner()

    def test_result_json_full_scan_mode(self, runner, tmp_path):
        """--format result-json on a full scan reports scan_mode full.

        SPEC: cli-interface/result-json-scan-mode — full scan reports scan_mode full
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json"],
            )
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert payload["scan_mode"] == "full"
        assert "base_ref" not in payload

    def test_result_json_diff_scan_mode(self, runner, tmp_path):
        """--format result-json on a diff scan reports scan_mode diff and base_ref.

        SPEC: cli-interface/result-json-scan-mode — diff scan reports scan_mode diff and base ref
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN, scanned_file_count=1)
        with (
            patch(
                "zeppelin.cli.gitutil.changed_files",
                return_value=[Path("app.py")],
            ),
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
        ):
            out = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--changed-since",
                    "main",
                    "--format",
                    "result-json",
                ],
            )
        assert out.exit_code == 0
        payload = json.loads(out.output)
        assert payload["scan_mode"] == "diff"
        assert payload["base_ref"] == "main"

    def test_diff_scan_terminal_banner_rich(self, runner, tmp_path):
        """Diff scan shows the banner in rich (interactive) mode.

        SPEC: cli-interface/diff-scan-terminal-banner — diff scan shows a partial-scan banner
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN, scanned_file_count=2)
        with (
            patch(
                "zeppelin.cli.gitutil.changed_files",
                return_value=[Path("a.py"), Path("b.py")],
            ),
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main"],
            )
        combined = out.output or ""
        assert "Diff scan" in combined
        assert "NOT a full-repo scan" in combined

    def test_diff_scan_terminal_banner_plain(self, runner, tmp_path):
        """Diff scan shows the banner in plain (non-interactive) mode.

        SPEC: cli-interface/diff-scan-terminal-banner — diff scan shows a partial-scan banner
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN, scanned_file_count=3)
        with (
            patch(
                "zeppelin.cli.gitutil.changed_files",
                return_value=[Path("a.py"), Path("b.py"), Path("c.py")],
            ),
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main", "--non-interactive"],
            )
        combined = out.output or ""
        assert "Diff scan" in combined
        assert "NOT a full-repo scan" in combined

    def test_diff_scan_banner_single_file_wording(self, runner, tmp_path):
        """Banner uses singular 'file' when exactly 1 file changed.

        SPEC: cli-interface/diff-scan-terminal-banner
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN, scanned_file_count=1)
        with (
            patch(
                "zeppelin.cli.gitutil.changed_files",
                return_value=[Path("a.py")],
            ),
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main", "--non-interactive"],
            )
        combined = out.output or ""
        assert "1 changed file scanned since main" in combined

    def test_diff_scan_banner_zero_files_wording(self, runner, tmp_path):
        """Banner uses '0 changed files to scan' when the diff is empty.

        SPEC: cli-interface/diff-scan-terminal-banner — diff scan with no changed files states zero
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN, scanned_file_count=0)
        with (
            patch("zeppelin.cli.gitutil.changed_files", return_value=[]),
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main", "--non-interactive"],
            )
        combined = out.output or ""
        assert "0 changed files to scan since main" in combined
        assert "NOT a full-repo scan" in combined

    def test_full_scan_shows_no_diff_banner(self, runner, tmp_path):
        """A full scan does not show the diff-scan notice.

        SPEC: cli-interface/diff-scan-terminal-banner — full scan shows no diff banner
        """
        scan_result = _result(tlp_level=TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
            )
        combined = out.output or ""
        assert "Diff scan" not in combined
        assert "NOT a full-repo scan" not in combined
