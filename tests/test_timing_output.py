"""Tests for the --timing flag terminal output and exit-code invariance.

Spec: openspec/specs/cli-interface/spec.md
Requirements: timing-output, scenarios:
  - terminal timing table shown only with the flag
  - cached plugins are shown as not timed, with a hint
  - timing output does not affect classification or exit code

Coverage (task 4.2):
  - With --timing --non-interactive: executed plugins shown with seconds and
    percentage, the total line, and the --no-cache hint appear.
  - Without --timing: none of the timing summary text appears.
  - Plugins absent from result.timings appear as "cached/not run".
  - Direct unit test of _output_timing covering the "cached/not run" path.

Coverage (task 4.4):
  - --timing does not change TLP, exit code, or findings vs the same scan
    without --timing.

All fixture data is anonymized/synthetic (RFC 5737 IPs where network addresses
are needed, no real PII or secrets).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from zeppelin.cli import _output_timing, main
from zeppelin.models import (
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_TIMING_HINT = "Tip: re-run with --no-cache to time every plugin."


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-infra",
        category=Category.INFRASTRUCTURE,
        severity=Severity.MEDIUM,
        confidence=0.85,
        file_path="terraform/main.tf",
        line_number=12,
        match="192.0.2.1",  # RFC 5737 documentation range — safe in tests
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _result_with_timings(**kwargs) -> ScanResult:
    """Build a ScanResult with two executed plugins and one absent (cached).

    ``plugins_ran`` includes all three names so the CLI passes them to
    ``_output_timing``.  ``gitleaks`` is deliberately absent from ``timings``
    so that the "cached/not run" path is exercised.
    """
    defaults = dict(
        tlp_level=TLPLevel.AMBER,
        findings=[_finding()],
        suppressed=[],
        timings={"regex_pii": 0.5, "infrastructure": 0.2},
        plugins_ran=["regex_pii", "infrastructure", "gitleaks"],
        phase_timings={
            "discovery": 0.05,
            "plugins": 0.7,
            "deduplication": 0.01,
            "confidence_adjustment": 0.02,
            "allow_list": 0.03,
            "classification": 0.01,
        },
        total_seconds=1.0,
    )
    return ScanResult(**{**defaults, **kwargs})


def _mock_scanner(scan_result: ScanResult) -> MagicMock:
    mock = MagicMock()
    mock.return_value.scan.return_value = scan_result
    return mock


# ---------------------------------------------------------------------------
# Task 4.2 — direct unit tests of _output_timing
# ---------------------------------------------------------------------------


class TestOutputTimingUnit:
    """Unit tests for cli._output_timing (plain=True path).

    These call the helper directly with a known plugin_names list so the
    "cached/not run" path is exercised without coupling to how the CLI
    resolves plugins_enabled from the registry.
    """

    def _capture_plain(self, result: ScanResult, plugin_names: list[str]) -> str:
        """Capture stdout from _output_timing(plain=True)."""
        import builtins

        captured: list[str] = []
        original_print = builtins.print

        def _capture(*args, **kwargs):
            file = kwargs.get("file")
            if file is None:
                captured.append(" ".join(str(a) for a in args))
            else:
                original_print(*args, **kwargs)

        with patch("builtins.print", side_effect=_capture):
            _output_timing(result, plugin_names, plain=True)

        return "\n".join(captured)

    def test_executed_plugins_shown_with_seconds_and_percentage(self):
        """Each plugin in result.timings appears with its time and pct."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["regex_pii", "infrastructure", "gitleaks"])
        assert "regex_pii" in output
        assert "0.500s" in output
        assert "infrastructure" in output
        assert "0.200s" in output

    def test_absent_plugin_shown_as_cached_not_run(self):
        """A plugin name not in result.timings must appear as 'cached/not run'."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["regex_pii", "infrastructure", "gitleaks"])
        assert "gitleaks" in output
        assert "cached/not run" in output

    def test_total_line_present(self):
        """A 'total' footer line appears with the total_seconds value."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["regex_pii", "infrastructure"])
        assert "total" in output
        assert "1.000s" in output

    def test_hint_present(self):
        """The --no-cache hint appears in the output."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["regex_pii", "infrastructure"])
        assert _TIMING_HINT in output

    def test_sorted_descending_by_elapsed(self):
        """Plugins are listed in descending order of elapsed seconds."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["infrastructure", "regex_pii"])
        # regex_pii (0.5s) must appear before infrastructure (0.2s)
        regex_pos = output.index("regex_pii")
        infra_pos = output.index("infrastructure")
        assert regex_pos < infra_pos, "regex_pii (0.5s) should appear before infrastructure (0.2s)"

    def test_absent_plugins_sorted_after_timed_plugins(self):
        """Plugins absent from timings (key=-1) are sorted after all timed ones."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["gitleaks", "regex_pii", "infrastructure"])
        # gitleaks has no timing (-1 sort key), so it must appear last
        regex_pos = output.index("regex_pii")
        infra_pos = output.index("infrastructure")
        gitleaks_pos = output.index("gitleaks")
        assert regex_pos < gitleaks_pos, "Timed plugin must precede cached plugin"
        assert infra_pos < gitleaks_pos, "Timed plugin must precede cached plugin"

    def test_percentage_guard_when_total_seconds_zero(self):
        """pct defaults to 0 when total_seconds is 0 (avoids ZeroDivisionError)."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={"regex_pii": 0.0},
            total_seconds=0.0,
        )
        # Should not raise; the guard `secs / total if total else 0` applies.
        output = self._capture_plain(result, ["regex_pii"])
        assert "regex_pii" in output

    def test_empty_plugin_list_produces_only_total_and_hint(self):
        """When plugin_names is empty only the total and hint appear."""
        result = _result_with_timings()
        output = self._capture_plain(result, [])
        assert "total" in output
        assert _TIMING_HINT in output
        assert "regex_pii" not in output
        assert "infrastructure" not in output

    def test_multiple_absent_plugins_all_shown(self):
        """All absent plugins are individually marked as cached/not run."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            timings={},
            total_seconds=0.5,
        )
        output = self._capture_plain(result, ["plugin_a", "plugin_b", "plugin_c"])
        for name in ("plugin_a", "plugin_b", "plugin_c"):
            assert name in output
        assert output.count("cached/not run") == 3

    def test_scan_phases_section_present_in_pipeline_order(self):
        """A 'Scan phases' section lists phases in canonical pipeline order."""
        result = _result_with_timings()
        output = self._capture_plain(result, ["regex_pii", "infrastructure"])
        assert "Scan phases" in output
        positions = [
            output.index(p)
            for p in (
                "discovery",
                "plugins",
                "deduplication",
                "confidence_adjustment",
                "allow_list",
                "classification",
            )
        ]
        assert positions == sorted(positions), "phases must render in pipeline order"

    def test_absent_phase_shown_as_na(self):
        """A phase missing from phase_timings (e.g. single-file discovery) is n/a."""
        result = _result_with_timings(phase_timings={"plugins": 0.7, "classification": 0.01})
        output = self._capture_plain(result, ["regex_pii"])
        # discovery did not run -> shown as n/a, not 0.000s
        discovery_line = next(ln for ln in output.splitlines() if "discovery" in ln)
        assert "n/a" in discovery_line


# ---------------------------------------------------------------------------
# Task 4.2 — CLI integration tests (--non-interactive + --timing)
# ---------------------------------------------------------------------------


class TestTerminalTimingCli:
    """CLI-level tests for the --timing flag with --non-interactive output.

    The CliRunner captures stdout, so we use --non-interactive (plain path)
    which uses print() and is captured faithfully by the runner.

    Plugin name resolution: the CLI resolves plugins_enabled from
    config.plugins_enabled (or registry.default_names when not configured).
    Because the scanner is mocked, the actual plugin list comes from the
    registry defaults. We therefore assert on:
      - Plugins that ARE in result.timings (always shown with seconds).
      - The total line and hint (always shown).
      - The "cached/not run" text (present whenever a registered default plugin
        is not in result.timings — guaranteed since the mock only populates two).
    """

    @pytest.fixture
    def runner(self):
        return CliRunner()

    def _invoke(
        self,
        runner: CliRunner,
        tmp_path,
        scan_result: ScanResult,
        extra_args: tuple = (),
    ) -> str:
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive", *extra_args],
            )
        assert result.exit_code in (0, 1, 2), f"CLI exited unexpectedly: {result.output}"
        return result.output

    def test_timing_flag_shows_executed_plugin_seconds(self, runner, tmp_path):
        """With --timing, executed plugins appear with their elapsed time."""
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
            extra_args=("--timing",),
        )
        assert "regex_pii" in output
        assert "0.500s" in output
        assert "infrastructure" in output
        assert "0.200s" in output

    def test_timing_flag_shows_total_line(self, runner, tmp_path):
        """With --timing, a 'total' line with total_seconds appears."""
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
            extra_args=("--timing",),
        )
        assert "total" in output
        assert "1.000s" in output

    def test_timing_flag_shows_no_cache_hint(self, runner, tmp_path):
        """With --timing, the --no-cache hint appears in output."""
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
            extra_args=("--timing",),
        )
        assert _TIMING_HINT in output

    def test_timing_flag_shows_cached_not_run_for_absent_plugins(self, runner, tmp_path):
        """With --timing, plugins absent from result.timings appear as 'cached/not run'."""
        # The registry has more default plugins than the two in result.timings,
        # so at least one will be marked cached/not run.
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
            extra_args=("--timing",),
        )
        assert "cached/not run" in output

    def test_timing_flag_shows_scan_phases_section(self, runner, tmp_path):
        """With --timing, the scan-phase breakdown appears with the discovery phase."""
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
            extra_args=("--timing",),
        )
        assert "Scan phases" in output
        assert "discovery" in output

    def test_no_timing_flag_produces_no_timing_summary(self, runner, tmp_path):
        """Without --timing, none of the timing summary text appears."""
        output = self._invoke(
            runner,
            tmp_path,
            _result_with_timings(),
        )
        assert "Plugin timing" not in output
        assert "Scan phases" not in output
        assert "cached/not run" not in output
        assert _TIMING_HINT not in output
        # The timing section header must be absent.
        assert "0.500s" not in output

    def test_timing_summary_absent_without_flag_even_with_findings(self, runner, tmp_path):
        """Timing summary is driven by the flag only — not by findings presence."""
        result = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[
                _finding(
                    rule_id="secret-key",
                    category=Category.SECRET,
                    severity=Severity.CRITICAL,
                    confidence=0.98,
                )
            ],
            suppressed=[],
            timings={"regex_pii": 0.9, "infrastructure": 0.05},
            total_seconds=2.0,
        )
        output = self._invoke(runner, tmp_path, result)
        assert _TIMING_HINT not in output
        assert "cached/not run" not in output


# ---------------------------------------------------------------------------
# Task 4.4 — --timing must not change TLP or exit code
# ---------------------------------------------------------------------------


class TestTimingDoesNotAffectClassification:
    """Spec scenario: timing output does not affect classification or exit code.

    Two otherwise identical CliRunner invocations — one with --timing and one
    without — must produce identical TLP level strings and identical exit codes.
    Tested across all three TLP levels to cover the full range.
    """

    @pytest.fixture
    def runner(self):
        return CliRunner()

    @pytest.mark.parametrize(
        "tlp_level, expected_exit_code",
        [
            (TLPLevel.GREEN, 0),
            (TLPLevel.AMBER, 1),
            (TLPLevel.RED, 2),
        ],
    )
    def test_exit_code_unchanged_by_timing_flag(
        self,
        runner,
        tmp_path,
        tlp_level: TLPLevel,
        expected_exit_code: int,
    ):
        """--timing must not change the process exit code for any TLP level."""
        scan_result = ScanResult(
            tlp_level=tlp_level,
            findings=[_finding()] if tlp_level != TLPLevel.GREEN else [],
            suppressed=[],
            timings={"regex_pii": 0.3},
            total_seconds=0.5,
        )

        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
            )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive", "--timing"],
            )

        assert without_timing.exit_code == expected_exit_code, (
            f"Expected exit code {expected_exit_code} for TLP={tlp_level.value} "
            f"without --timing, got {without_timing.exit_code}"
        )
        assert with_timing.exit_code == expected_exit_code, (
            f"Expected exit code {expected_exit_code} for TLP={tlp_level.value} "
            f"with --timing, got {with_timing.exit_code}"
        )
        assert without_timing.exit_code == with_timing.exit_code, (
            "--timing must not change the exit code."
        )

    @pytest.mark.parametrize(
        "tlp_level",
        [TLPLevel.GREEN, TLPLevel.AMBER, TLPLevel.RED],
    )
    def test_tlp_string_unchanged_by_timing_flag(self, runner, tmp_path, tlp_level: TLPLevel):
        """The TLP level printed in terminal output is unchanged by --timing."""
        scan_result = ScanResult(
            tlp_level=tlp_level,
            findings=[_finding()] if tlp_level != TLPLevel.GREEN else [],
            suppressed=[],
            timings={"regex_pii": 0.3},
            total_seconds=0.5,
        )
        tlp_str = tlp_level.value.upper()

        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
            )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive", "--timing"],
            )

        # Both outputs must contain the TLP level string.
        assert f"TLP: {tlp_str}" in without_timing.output, (
            "TLP string missing from output without --timing"
        )
        assert f"TLP: {tlp_str}" in with_timing.output, (
            "TLP string missing from output with --timing"
        )

    def test_timing_flag_with_json_format_does_not_change_exit_code(self, runner, tmp_path):
        """--timing with --format json must not change the exit code."""
        scan_result = _result_with_timings()

        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "json"],
            )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "json", "--timing"],
            )

        assert without_timing.exit_code == with_timing.exit_code, (
            "--timing must not change exit code even for --format json."
        )

    def test_timing_flag_with_result_json_format_does_not_change_exit_code(self, runner, tmp_path):
        """--timing with --format result-json must not change the exit code."""
        scan_result = _result_with_timings()

        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json"],
            )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_timing = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--timing"],
            )

        assert without_timing.exit_code == with_timing.exit_code, (
            "--timing must not change exit code for --format result-json."
        )
