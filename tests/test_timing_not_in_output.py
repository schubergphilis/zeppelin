"""Tests that timing fields do not leak into machine-readable output.

Spec: openspec/specs/performance/spec.md
Requirement: per-plugin-timing (task 4.8)
Spec: openspec/specs/cli-interface/spec.md
Requirement: timing-output

Design Decision 3: ScanResult.timings and total_seconds are diagnostic only.
They MUST NOT appear in --format json or --format sarif under any circumstances,
even when --timing is passed.

For --format result-json the contract is conditional (Decision 5 / task 4.1):
  - Without --timing: no timing key in payload (byte-identical to previous behaviour)
  - With --timing: payload gains a top-level "timing" object with total_seconds
    (float) and plugins (dict mapping executed plugin names to floats); all
    pre-existing keys remain present.

The JSON output is built field-by-field in cli._output_json (not serialised
wholesale from the dataclass), so json/sarif are structurally protected.
This test suite locks that contract so a future refactor cannot accidentally
expose the fields.

Coverage:
  - --format json: timing keys absent at all nesting depths, even with --timing
  - --format sarif: timing keys absent at all nesting depths, even with --timing
  - --format result-json (no flag): no "timing" key
  - --format result-json (with --timing): well-formed timing block present,
    all pre-existing keys preserved
"""

from __future__ import annotations

import json
from typing import ClassVar
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from zeppelin.cli import main
from zeppelin.models import (
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# These are the exact field names from ScanResult's timing attributes and
# plausible mis-serialization variants.  "total" is intentionally excluded —
# it is a legitimate counts key ("counts.total").
_TIMING_KEYS = {"timings", "total_seconds", "elapsed", "plugin_timings", "phase_timings", "phases"}


def _contains_timing_key(obj, *, _path: str = "") -> list[str]:
    """Recursively walk obj and return paths where a timing-like key appears."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kpath = f"{_path}.{k}" if _path else k
            if str(k).lower() in _TIMING_KEYS:
                hits.append(kpath)
            hits.extend(_contains_timing_key(v, _path=kpath))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(_contains_timing_key(item, _path=f"{_path}[{i}]"))
    return hits


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        category=Category.INFRASTRUCTURE,
        severity=Severity.MEDIUM,
        confidence=0.85,
        file_path="config.tf",
        line_number=1,
        match="192.0.2.1",  # RFC 5737 documentation range — safe in tests
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _result_with_timings(**kwargs) -> ScanResult:
    """Build a ScanResult that has populated timings/total_seconds."""
    return ScanResult(
        tlp_level=TLPLevel.AMBER,
        findings=[_finding()],
        suppressed=[],
        timings={"regex_pii": 0.123, "infrastructure": 0.456},
        phase_timings={"discovery": 0.01, "plugins": 0.5, "classification": 0.02},
        total_seconds=2.5,
        **kwargs,
    )


def _mock_scanner(scan_result: ScanResult) -> MagicMock:
    mock = MagicMock()
    mock.return_value.scan.return_value = scan_result
    return mock


# ---------------------------------------------------------------------------
# JSON output (--format json)
# ---------------------------------------------------------------------------


class TestJsonOutputNoTimingKeys:
    """--format json must not expose timings/total_seconds at any level.

    Spec: openspec/specs/performance/spec.md
    Spec: openspec/specs/cli-interface/spec.md
    Scenario: json and sarif never include timing

    This holds even when --timing is passed — timing is run-level diagnostics,
    not finding data, and json/sarif are finding-shaped formats.
    """

    def _invoke_json(self, tmp_path, scan_result: ScanResult, extra_args=()) -> dict:
        runner = CliRunner()
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "json", *extra_args],
            )
        assert result.exit_code in (0, 1, 2), f"CLI error: {result.output}"
        return json.loads(result.output)

    def test_json_no_timing_keys_in_top_level(self, tmp_path):
        """Top-level keys must not include timings, total_seconds, or similar."""
        data = self._invoke_json(tmp_path, _result_with_timings())
        hits = _contains_timing_key(data)
        assert hits == [], (
            f"Timing keys found in JSON output at paths: {hits}. "
            "ScanResult.timings/total_seconds must not leak into --format json."
        )

    def test_json_no_timing_keys_with_timing_flag(self, tmp_path):
        """--timing flag must not cause timing keys to appear in --format json."""
        data = self._invoke_json(tmp_path, _result_with_timings(), extra_args=["--timing"])
        hits = _contains_timing_key(data)
        assert hits == [], (
            f"Timing keys found in JSON output with --timing flag at paths: {hits}. "
            "--format json must never include timing even when --timing is passed."
        )

    def test_json_has_expected_top_level_keys(self, tmp_path):
        """Top-level JSON must have exactly the expected schema keys."""
        data = self._invoke_json(tmp_path, _result_with_timings())
        expected_keys = {"tlp_level", "counts", "counts_by_category", "counts_by_rule", "findings"}
        assert expected_keys.issubset(data.keys()), (
            f"Missing expected keys: {expected_keys - data.keys()}"
        )

    def test_json_no_timing_keys_with_suppressed(self, tmp_path):
        """Timing keys must not appear even when --show-suppressed is used."""
        suppressed_finding = _finding(
            confidence=0.3,
            trust_level=TrustLevel.SUPPRESSED,
        )
        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[_finding()],
            suppressed=[suppressed_finding],
            timings={"regex_pii": 1.5},
            total_seconds=3.0,
        )
        data = self._invoke_json(tmp_path, result, extra_args=["--show-suppressed"])
        hits = _contains_timing_key(data)
        assert hits == [], f"Timing keys found: {hits}"

    def test_json_no_timing_keys_empty_result(self, tmp_path):
        """Timing fields absent even for a GREEN scan with no findings."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={"regex_pii": 0.05},
            total_seconds=0.1,
        )
        data = self._invoke_json(tmp_path, result)
        hits = _contains_timing_key(data)
        assert hits == [], f"Timing keys found: {hits}"

    def test_json_no_timing_keys_group_by_rule(self, tmp_path):
        """Timing fields absent with --group-by rule."""
        data = self._invoke_json(
            tmp_path, _result_with_timings(), extra_args=["--group-by", "rule"]
        )
        hits = _contains_timing_key(data)
        assert hits == [], f"Timing keys found: {hits}"

    def test_json_no_timing_keys_group_by_category(self, tmp_path):
        """Timing fields absent with --group-by category."""
        data = self._invoke_json(
            tmp_path, _result_with_timings(), extra_args=["--group-by", "category"]
        )
        hits = _contains_timing_key(data)
        assert hits == [], f"Timing keys found: {hits}"


# ---------------------------------------------------------------------------
# SARIF output (--format sarif)
# ---------------------------------------------------------------------------


class TestSarifOutputNoTimingKeys:
    """--format sarif must not expose timings/total_seconds at any level.

    Spec: openspec/specs/cli-interface/spec.md
    Scenario: json and sarif never include timing

    This holds even when --timing is passed.
    """

    def _invoke_sarif(self, tmp_path, scan_result: ScanResult, extra_args=()) -> dict:
        runner = CliRunner()
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "sarif", *extra_args],
            )
        assert result.exit_code in (0, 1, 2), f"CLI error: {result.output}"
        return json.loads(result.output)

    def test_sarif_no_timing_keys(self, tmp_path):
        """SARIF output must contain no timing-like keys at any nesting depth."""
        data = self._invoke_sarif(tmp_path, _result_with_timings())
        hits = _contains_timing_key(data)
        assert hits == [], (
            f"Timing keys found in SARIF output at paths: {hits}. "
            "ScanResult.timings/total_seconds must not leak into --format sarif."
        )

    def test_sarif_no_timing_keys_with_timing_flag(self, tmp_path):
        """--timing flag must not cause timing keys to appear in --format sarif."""
        data = self._invoke_sarif(tmp_path, _result_with_timings(), extra_args=["--timing"])
        hits = _contains_timing_key(data)
        assert hits == [], (
            f"Timing keys found in SARIF output with --timing flag at paths: {hits}. "
            "--format sarif must never include timing even when --timing is passed."
        )

    def test_sarif_has_required_structure(self, tmp_path):
        """SARIF output has the expected top-level structure."""
        data = self._invoke_sarif(tmp_path, _result_with_timings())
        assert "$schema" in data
        assert "version" in data
        assert "runs" in data
        assert isinstance(data["runs"], list)
        assert len(data["runs"]) >= 1

    def test_sarif_no_timing_keys_empty_result(self, tmp_path):
        """SARIF output has no timing keys for a GREEN scan."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={"regex_pii": 0.05},
            total_seconds=0.1,
        )
        data = self._invoke_sarif(tmp_path, result)
        hits = _contains_timing_key(data)
        assert hits == [], f"Timing keys found: {hits}"


# ---------------------------------------------------------------------------
# result-json output (--format result-json)
# ---------------------------------------------------------------------------


class TestResultJsonOutputTimingConditional:
    """--format result-json timing block is conditional on --timing.

    Spec: openspec/specs/cli-interface/spec.md
    Scenario: result-json gains a timing block only with the flag

    Without --timing: no "timing" key present at any depth (byte-identical to
    the original contract).
    With --timing: payload gains a top-level "timing" object with a float
    "total_seconds" and a "plugins" dict mapping executed plugin names to
    floats; all pre-existing keys remain present.
    """

    # Pre-existing top-level keys that must always be present regardless of
    # whether --timing is passed. If this set drifts from the real schema,
    # test_result_json.py will catch it — this just guards against the timing
    # block accidentally removing an existing key.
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
        "summary",
        "by_category",
    }

    def _invoke_result_json(
        self, tmp_path, scan_result: ScanResult, extra_args: tuple = ()
    ) -> dict:
        runner = CliRunner()
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", *extra_args],
            )
        assert result.exit_code in (0, 1, 2), f"CLI error: {result.output}"
        return json.loads(result.output)

    def test_result_json_no_timing_key_without_flag(self, tmp_path):
        """Without --timing the payload must contain no timing key at any depth."""
        data = self._invoke_result_json(tmp_path, _result_with_timings())
        # The top-level "timing" key must not appear.
        assert "timing" not in data, (
            "result-json must not include a 'timing' key unless --timing is passed."
        )
        # Also check that no timing-like key leaked anywhere in the payload.
        hits = _contains_timing_key(data)
        assert hits == [], (
            f"Timing keys found in result-json at paths: {hits}. "
            "ScanResult.timings/total_seconds must not leak without --timing."
        )

    def test_result_json_timing_block_present_with_flag(self, tmp_path):
        """With --timing the payload gains a well-formed top-level 'timing' block."""
        data = self._invoke_result_json(tmp_path, _result_with_timings(), extra_args=("--timing",))
        assert "timing" in data, "Expected 'timing' key in result-json with --timing."
        timing = data["timing"]
        assert isinstance(timing, dict), f"'timing' must be a dict, got {type(timing)}"
        assert "total_seconds" in timing, "'timing' must have 'total_seconds'."
        assert isinstance(timing["total_seconds"], (int, float)), (
            f"'total_seconds' must be a number, got {type(timing['total_seconds'])}"
        )
        assert "plugins" in timing, "'timing' must have 'plugins'."
        assert isinstance(timing["plugins"], dict), (
            f"'plugins' must be a dict, got {type(timing['plugins'])}"
        )
        # The mocked result carries timings for "regex_pii" and "infrastructure".
        # Both must appear in the plugins map with float values.
        for plugin_name in ("regex_pii", "infrastructure"):
            assert plugin_name in timing["plugins"], f"Expected '{plugin_name}' in timing.plugins."
            assert isinstance(timing["plugins"][plugin_name], (int, float)), (
                f"Timing for '{plugin_name}' must be a number."
            )

    def test_result_json_timing_block_values_match_result(self, tmp_path):
        """The timing values in the block match the ScanResult.timings dict."""
        data = self._invoke_result_json(tmp_path, _result_with_timings(), extra_args=("--timing",))
        timing = data["timing"]
        assert timing["total_seconds"] == 2.5
        assert timing["plugins"]["regex_pii"] == pytest.approx(0.123)
        assert timing["plugins"]["infrastructure"] == pytest.approx(0.456)

    def test_result_json_timing_preserves_all_baseline_keys(self, tmp_path):
        """All pre-existing result-json keys remain present when --timing is used."""
        data_without = self._invoke_result_json(tmp_path, _result_with_timings())
        data_with = self._invoke_result_json(
            tmp_path, _result_with_timings(), extra_args=("--timing",)
        )
        # Every key present without --timing must still be present with --timing.
        missing = data_without.keys() - data_with.keys()
        assert not missing, f"Keys present without --timing but missing with --timing: {missing}"
        # Core baseline must always be present.
        assert self._BASELINE_KEYS.issubset(data_with.keys()), (
            f"Baseline keys missing from result-json with --timing: "
            f"{self._BASELINE_KEYS - data_with.keys()}"
        )
