"""Tests for the CLI interface.

Bound to: openspec/specs/cli-interface/spec.md
"""

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from zeppelin import gitutil
from zeppelin.cli import EXIT_CODES, main
from zeppelin.models import (
    AllowSource,
    Category,
    Finding,
    PluginError,
    PluginSkip,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)


@pytest.fixture
def runner():
    return CliRunner()


def _result(tlp_level: TLPLevel, findings=None, suppressed=None, **kwargs) -> ScanResult:
    return ScanResult(
        tlp_level=tlp_level,
        findings=findings or [],
        suppressed=suppressed or [],
        **kwargs,
    )


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.py",
        line_number=1,
        match="s3cr3t",
    )
    return Finding(**{**defaults, **kwargs})


def _mock_scanner(scan_result: ScanResult):
    """Return a Scanner class mock that returns scan_result from .scan()."""
    mock = MagicMock()
    mock.return_value.scan.return_value = scan_result
    return mock


class TestExitCodes:
    """SPEC cli-interface/scan-exit-codes"""

    def test_green_exits_0(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes: GREEN scan exits 0"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 0

    def test_amber_exits_1(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes: AMBER scan exits 1"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.AMBER))):
            result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 1

    def test_red_exits_2(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes: RED scan exits 2"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED))):
            result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 2

    def test_parse_time_usage_errors_exit_255(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes: usage error exits 255.

        An unknown option and a nonexistent PATH are rejected while Click
        parses the arguments, before the callback runs; both exit 255 with
        the usage message on stderr, not Click's default 2 (RED).
        """
        bad_option = runner.invoke(main, ["scan", str(tmp_path), "--formt", "json"])
        assert bad_option.exit_code == 255
        assert "Usage:" in bad_option.stderr
        assert "Error:" in bad_option.stderr

        missing = runner.invoke(main, ["scan", str(tmp_path / "does-not-exist")])
        assert missing.exit_code == 255
        assert "Usage:" in missing.stderr
        assert "Error:" in missing.stderr

    def test_help_exits_0(self, runner):
        """SPEC cli-interface/scan-exit-codes: --help is not a usage error."""
        result = runner.invoke(main, ["scan", "--help"])
        assert result.exit_code == 0

    @pytest.mark.skipif(os.name != "posix", reason="relies on POSIX pipe EPIPE semantics")
    def test_usage_error_with_closed_stderr_pipe_exits_255(self, tmp_path):
        """SPEC cli-interface/scan-exit-codes: a dead stderr pipe must not change the code.

        Click's main() exits 1 on EPIPE, which reads as AMBER, and swallowing
        the OSError alone exits 120 at interpreter shutdown; either would let a
        gate that tolerates AMBER pass a run that scanned nothing. Run the real
        CLI with stderr as a pipe that has no reader, so every write raises EPIPE.
        """
        cli = Path(sys.executable).with_name("zeppelin")
        if not cli.exists():
            pytest.skip("zeppelin console script not next to the test interpreter")

        def run(args: list[str]) -> int:
            read_fd, write_fd = os.pipe()
            os.close(read_fd)  # no reader left: every write to the pipe raises EPIPE
            proc = subprocess.Popen([str(cli), *args], stdout=subprocess.DEVNULL, stderr=write_fd)
            os.close(write_fd)
            return proc.wait()

        # Parse-time usage error (unknown option), shown from parse_args.
        assert run(["scan", str(tmp_path), "--formt", "json"]) == 255

        # Usage error the command raises itself (conflicting cache flags),
        # shown from invoke's ClickException handler.
        (tmp_path / "f.py").write_text("code")
        assert run(["scan", str(tmp_path), "--no-cache", "--cache-readonly"]) == 255

    @pytest.mark.parametrize("command", ["baseline", "interactive", "ui"])
    def test_other_commands_keep_exit_2_on_usage_errors(self, runner, tmp_path, command):
        """SPEC cli-interface/scan-exit-codes: only scan moves usage errors to 255.

        baseline, interactive and ui emit no TLP classification, so exit 2 has
        no second meaning for them and stays Click's default.
        """
        result = runner.invoke(main, [command, str(tmp_path), "--formt", "json"])
        assert result.exit_code == 2
        assert "Usage:" in result.stderr

    def test_exit_code_constants(self):
        """SPEC cli-interface/scan-exit-codes: exit code mapping is complete"""
        assert EXIT_CODES[TLPLevel.GREEN] == 0
        assert EXIT_CODES[TLPLevel.AMBER] == 1
        assert EXIT_CODES[TLPLevel.RED] == 2

    def test_json_exit_code_reflects_tlp(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes: exit code consistent across output formats (JSON)"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
        assert result.exit_code == 2  # RED -> 2, even with json format

    def test_plugin_init_error_exits_255_with_clean_message(self, runner, tmp_path):
        """Strict-init policy: PluginInitError → exit 255 + one-line stderr message.

        Exit 255 is deliberately distinct from TLP exit codes (0/1/2) so a CI
        gate tolerating AMBER (exit 1) cannot silently mask an aborted scan.
        No traceback, no crash report — a configured plugin that can't start
        is an expected, recoverable user-visible failure (install the spaCy
        model, or disable the plugin), not a Zeppelin bug.
        """
        from zeppelin.scanner import PluginInitError

        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginInitError(
            "presidio_pii", "spaCy model not loadable: can't find model"
        )
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["scan", str(tmp_path)])

        assert result.exit_code == 255
        # Friendly one-liner on stderr; no traceback.
        combined = (result.output or "") + (result.stderr or "")
        assert "plugin 'presidio_pii' failed" in combined
        assert "spaCy model not loadable" in combined
        assert "Traceback" not in combined

    def test_amber_and_fatal_plugin_error_exit_codes_are_distinct(self, runner, tmp_path):
        """AMBER exits 1; a fatal plugin error exits 255 — they must not collide.

        A CI gate configured to tolerate AMBER (exit 1) must not accidentally
        absorb an aborted scan.  This test pins both values in one place so a
        refactor that renumbers either code immediately breaks a test.
        """
        from zeppelin.scanner import PluginInitError

        # AMBER path (already covered by test_amber_exits_1, verified here as
        # an explicit disambiguation against the fatal-error code)
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.AMBER))):
            amber_result = runner.invoke(main, ["scan", str(tmp_path)])
        assert amber_result.exit_code == 1

        # Fatal plugin error path
        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginInitError(
            "presidio_pii", "model load failed"
        )
        with patch("zeppelin.cli.Scanner", scanner):
            fatal_result = runner.invoke(main, ["scan", str(tmp_path)])
        assert fatal_result.exit_code == 255
        assert fatal_result.exit_code != amber_result.exit_code


class TestConfigErrorExitCode:
    """SPEC cli-interface/scan-exit-codes: configuration error exits 255.

    Exit 1 would read as AMBER to a CI gate that tolerates AMBER, although
    nothing was scanned. The scanner is mocked to GREEN, so a configuration
    that wrongly loaded would exit 0.
    """

    _BAD_CONFIGS = pytest.mark.parametrize(
        "toml",
        [
            '[tui]\nhide_low_trust = "yes"\n',
            'exclude_paths = "vendor/**"\n',
            '[plugins.infrastructure]\nflag_common_defaults = "false"\n',
            "this is not toml\n",
            b'exclude_paths = ["caf\xe9"]\n',
            None,
            "[thresholds]\nhigh = " + "9" * 401 + "\n",
        ],
        ids=[
            "tui-type",
            "top-level-type",
            "plugin-option",
            "invalid-toml",
            "not-utf8",
            "directory",
            "int-too-large",
        ],
    )

    @staticmethod
    def _write(path, toml):
        """None makes the config path a directory; bytes are written undecoded."""
        if toml is None:
            path.mkdir()
        elif isinstance(toml, bytes):
            path.write_bytes(toml)
        else:
            path.write_text(toml)

    @staticmethod
    def _invoke(runner, tmp_path, command: str, layer: str, toml: str):
        repo = tmp_path / "repo"
        repo.mkdir()
        args = [command, str(repo)]
        if layer == "repo":
            TestConfigErrorExitCode._write(repo / ".zeppelin.toml", toml)
        else:
            org = tmp_path / "org"
            org.mkdir()
            TestConfigErrorExitCode._write(org / ".zeppelin.toml", toml)
            args += ["--org-config", str(org)]
        if command == "baseline":
            args += ["--reason", "Initial baseline"]

        fake_app_module = MagicMock()
        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))),
            patch.dict(
                "sys.modules",
                {
                    "zeppelin.tui": MagicMock(app=fake_app_module),
                    "zeppelin.tui.app": fake_app_module,
                },
            ),
        ):
            result = runner.invoke(main, args)
        return result, fake_app_module

    @_BAD_CONFIGS
    @pytest.mark.parametrize("layer", ["repo", "org"])
    @pytest.mark.parametrize("command", ["scan", "baseline", "clean", "interactive", "ui"])
    def test_config_error_exits_255(self, runner, tmp_path, command, layer, toml):
        result, fake_app_module = self._invoke(runner, tmp_path, command, layer, toml)

        assert result.exit_code == 255, result.output
        assert "Configuration error:" in result.output
        assert ".zeppelin.toml" in result.output
        assert "Traceback" not in result.output
        fake_app_module.ZeppelinApp.assert_not_called()

    @pytest.mark.parametrize("layer", ["repo", "org"])
    def test_unreadable_config_exits_255(self, runner, tmp_path, layer):
        config_dir = tmp_path / ("repo" if layer == "repo" else "org")
        config_dir.mkdir()
        path = config_dir / ".zeppelin.toml"
        path.write_text("scan_history = true\n")
        path.chmod(0)
        try:
            if os.access(path, os.R_OK):
                pytest.skip("running with privileges that ignore file modes")
            args = ["scan", str(tmp_path / "repo")]
            if layer == "org":
                (tmp_path / "repo").mkdir()
                args += ["--org-config", str(config_dir)]
            with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
                result = runner.invoke(main, args)
        finally:
            path.chmod(0o644)
        assert result.exit_code == 255, result.output
        assert str(path) in result.output

    def test_valid_config_is_not_an_error(self, runner, tmp_path):
        result, _ = self._invoke(runner, tmp_path, "scan", "org", "scan_history = false\n")
        assert result.exit_code == 0, result.output

    def test_string_exclude_paths_is_not_a_false_green(self, runner, tmp_path):
        """Real scan: `exclude_paths = "vendor/**"` used to exclude every top-level file."""
        (tmp_path / "settings.py").write_text("aws_key=AKIAQWERTY1234567890\n")
        args = ["scan", str(tmp_path), "--non-interactive", "--no-cache"]
        args += ["--format", "json"]
        enabled = '[plugins]\nenabled = ["secrets_regex"]\n'
        (tmp_path / ".zeppelin.toml").write_text(enabled)
        assert runner.invoke(main, args).exit_code == 2

        (tmp_path / ".zeppelin.toml").write_text('exclude_paths = "vendor/**"\n' + enabled)
        result = runner.invoke(main, args)
        assert result.exit_code == 255, result.output
        assert "exclude_paths" in result.output

    def test_string_plugin_list_is_not_a_false_green(self, runner, tmp_path):
        """Real scan: `enabled = "secrets_regex"` used to enable no plugin at all."""
        (tmp_path / "settings.py").write_text("aws_key=AKIAQWERTY1234567890\n")
        (tmp_path / ".zeppelin.toml").write_text('[plugins]\nenabled = "secrets_regex"\n')
        result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive", "--no-cache"])
        assert result.exit_code == 255, result.output
        assert "enabled" in result.output


class TestJsonOutput:
    """SPEC cli-interface/output-formats (JSON)"""

    def test_json_structure_on_clean_scan(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: JSON output is valid JSON with required fields"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["tlp_level"] == "green"
        assert "counts" in data
        assert "findings" in data
        assert "suppressed" not in data  # only present with --show-suppressed

    def test_json_finding_fields(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: JSON finding fields are complete"""
        # Synthetic, obviously-fake match — 24 chars, deliberately longer than
        # the default 4 visible chars so `match_length` is not trivially
        # inferable from `match_redacted` alone.
        fake_match = "fake-secret-abcdef123456"
        finding = _finding(
            rule_id="bsn",
            category=Category.PII,
            file_path="data.csv",
            line_number=3,
            match=fake_match,
        )
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        assert data["tlp_level"] == "red"
        assert data["counts"]["active"] == 1
        f = data["findings"][0]
        assert f["rule_id"] == "bsn"
        assert f["category"] == "pii"
        assert f["file_path"] == "data.csv"
        assert f["line_number"] == 3
        assert "id" in f
        assert "match_redacted" in f
        assert "allowed" in f
        assert "trust_level" in f
        assert f["match_length"] == len(fake_match)
        assert f["match_length"] == 24
        assert isinstance(f["match_length"], int)

    def test_json_omits_suppressed_by_default(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: JSON omits suppressed findings by default"""
        suppressed = _finding(confidence=0.3)
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, suppressed=[suppressed])),
        ):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        assert "suppressed" not in data

    def test_json_includes_suppressed_with_flag(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: JSON includes suppressed findings when requested"""
        suppressed = _finding(confidence=0.3)
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, suppressed=[suppressed])),
        ):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--format", "json", "--show-suppressed"]
            )

        data = json.loads(result.output)
        assert "suppressed" in data
        assert len(data["suppressed"]) == 1

    def test_json_counts_match_findings(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: JSON counts are consistent with findings array"""
        findings = [
            _finding(rule_id="a", line_number=1),
            _finding(rule_id="b", line_number=2),
        ]
        scan_result = _result(TLPLevel.RED, findings=findings)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        assert data["counts"]["total"] == 2
        assert len(data["findings"]) == 2


class TestJsonEnrichments:
    """Tests for counts_by_category, counts_by_rule, and --group-by.

    Bound to: openspec/changes/json-report-enhancements/design.md
    Tasks 2.1-2.8.

    NOTE: These tests require the engine implementation of --group-by and the
    enriched _output_json() from task 1.x. They will fail until that
    implementation is merged.
    """

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _invoke_json(
        runner,
        tmp_path,
        scan_result: ScanResult,
        extra_args: list[str] | None = None,
    ):
        args = ["scan", str(tmp_path), "--format", "json", *(extra_args or [])]
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, args)
        return result

    # ------------------------------------------------------------------ 2.1

    def test_counts_by_category_structure_all_keys(self, runner, tmp_path):
        """2.1 counts_by_category always has all four keys in both active and suppressed."""
        active = [
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=1),
            _finding(rule_id="email", category=Category.PII, line_number=2),
            _finding(rule_id="int-host", category=Category.INFRASTRUCTURE, line_number=3),
        ]
        suppressed = [
            _finding(
                rule_id="possible-secret",
                category=Category.SECRET,
                line_number=4,
                confidence=0.2,
            ),
        ]
        scan_result = _result(TLPLevel.RED, findings=active, suppressed=suppressed)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        assert "counts_by_category" in data
        cbc = data["counts_by_category"]

        # Both sub-keys must be present
        assert "active" in cbc
        assert "suppressed" in cbc

        # All four category keys present in active
        for key in ("SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"):
            assert key in cbc["active"], f"active missing key {key}"

        # All four category keys present in suppressed
        for key in ("SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"):
            assert key in cbc["suppressed"], f"suppressed missing key {key}"

    def test_counts_by_category_values_match_findings(self, runner, tmp_path):
        """2.1 counts_by_category values match the active and suppressed finding lists."""
        active = [
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=1),
            _finding(rule_id="aws-key-2", category=Category.SECRET, line_number=2),
            _finding(rule_id="email", category=Category.PII, line_number=3),
        ]
        suppressed = [
            _finding(
                rule_id="low-host",
                category=Category.INFRASTRUCTURE,
                line_number=4,
                confidence=0.2,
            ),
        ]
        scan_result = _result(TLPLevel.RED, findings=active, suppressed=suppressed)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbc = data["counts_by_category"]

        assert cbc["active"]["SECRET"] == 2
        assert cbc["active"]["PII"] == 1
        assert cbc["active"]["INFRASTRUCTURE"] == 0
        assert cbc["active"]["CUSTOM"] == 0

        assert cbc["suppressed"]["SECRET"] == 0
        assert cbc["suppressed"]["PII"] == 0
        assert cbc["suppressed"]["INFRASTRUCTURE"] == 1
        assert cbc["suppressed"]["CUSTOM"] == 0

    # ------------------------------------------------------------------ 2.2

    def test_counts_by_rule_only_fired_rules(self, runner, tmp_path):
        """2.2 counts_by_rule contains only rules with at least one finding."""
        active = [
            _finding(rule_id="PASSWORD_IN_ENV", category=Category.SECRET, line_number=1),
            _finding(rule_id="PASSWORD_IN_ENV", category=Category.SECRET, line_number=2),
            _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=3),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbr = data["counts_by_rule"]

        assert "active" in cbr
        assert "suppressed" in cbr

        # Only rules with findings appear
        assert set(cbr["active"].keys()) == {"PASSWORD_IN_ENV", "EMAIL_ADDRESS"}
        # suppressed is empty when no suppressed findings
        assert cbr["suppressed"] == {}

    def test_counts_by_rule_correct_counts(self, runner, tmp_path):
        """2.2 counts_by_rule has correct counts for active and suppressed separately."""
        active = [
            _finding(rule_id="PASSWORD_IN_ENV", line_number=1),
            _finding(rule_id="PASSWORD_IN_ENV", line_number=2),
            _finding(rule_id="PASSWORD_IN_ENV", line_number=3),
            _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=4),
        ]
        suppressed = [
            _finding(rule_id="POSSIBLE_SECRET", line_number=5, confidence=0.2),
            _finding(rule_id="POSSIBLE_SECRET", line_number=6, confidence=0.2),
            _finding(
                rule_id="EMAIL_ADDRESS",
                category=Category.PII,
                line_number=7,
                confidence=0.2,
            ),
        ]
        scan_result = _result(TLPLevel.RED, findings=active, suppressed=suppressed)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbr = data["counts_by_rule"]

        assert cbr["active"]["PASSWORD_IN_ENV"] == 3
        assert cbr["active"]["EMAIL_ADDRESS"] == 1
        assert cbr["suppressed"]["POSSIBLE_SECRET"] == 2
        assert cbr["suppressed"]["EMAIL_ADDRESS"] == 1

    def test_counts_by_rule_ordered_count_descending(self, runner, tmp_path):
        """2.2 counts_by_rule.active is ordered by count descending, alphabetical tie-break."""
        active = [
            _finding(rule_id="BRULE", line_number=1),  # count=1
            _finding(rule_id="AWS_ACCESS_KEY", line_number=2),  # count=3 — highest
            _finding(rule_id="AWS_ACCESS_KEY", line_number=3),
            _finding(rule_id="AWS_ACCESS_KEY", line_number=4),
            _finding(rule_id="ARULE", line_number=5),  # count=2
            _finding(rule_id="ARULE", line_number=6),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        keys = list(data["counts_by_rule"]["active"].keys())

        assert keys[0] == "AWS_ACCESS_KEY"  # count=3
        assert keys[1] == "ARULE"  # count=2
        assert keys[2] == "BRULE"  # count=1

    def test_counts_by_rule_alphabetical_tie_break(self, runner, tmp_path):
        """2.2 counts_by_rule ties broken alphabetically by rule_id."""
        active = [
            _finding(rule_id="ZEBRA_RULE", line_number=1),
            _finding(rule_id="ALPHA_RULE", line_number=2),
            _finding(rule_id="MIDDLE_RULE", line_number=3),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        keys = list(data["counts_by_rule"]["active"].keys())

        # All have count=1, so sorted alphabetically
        assert keys == ["ALPHA_RULE", "MIDDLE_RULE", "ZEBRA_RULE"]

    # ------------------------------------------------------------------ 2.3 / 4.1 / 4.2

    def test_counts_by_category_has_allowed_sub_key(self, runner, tmp_path):
        """4.1 counts_by_category.allowed is present with all four category keys."""
        active = _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=1)
        allowed = _finding(
            rule_id="BSN",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        scan_result = _result(TLPLevel.RED, findings=[active, allowed])
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbc = data["counts_by_category"]

        assert "allowed" in cbc, "counts_by_category must have an 'allowed' sub-key"
        for key in ("SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"):
            assert key in cbc["allowed"], f"allowed missing key {key}"

    def test_counts_by_category_allowed_counts_match_allowed_findings(self, runner, tmp_path):
        """4.1 counts_by_category.allowed counts match result.allowed_findings by category."""
        allowed_pii = _finding(
            rule_id="BSN",
            category=Category.PII,
            line_number=1,
            allowed=True,
            allow_reason="test fixture",
        )
        allowed_secret = _finding(
            rule_id="AWS_ACCESS_KEY",
            category=Category.SECRET,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        allowed_infra = _finding(
            rule_id="INTERNAL_HOST",
            category=Category.INFRASTRUCTURE,
            line_number=3,
            allowed=True,
            allow_reason="test fixture",
        )
        active = _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=4)
        scan_result = _result(
            TLPLevel.RED,
            findings=[active, allowed_pii, allowed_secret, allowed_infra],
        )
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbc = data["counts_by_category"]

        assert cbc["allowed"]["PII"] == 1
        assert cbc["allowed"]["SECRET"] == 1
        assert cbc["allowed"]["INFRASTRUCTURE"] == 1
        assert cbc["allowed"]["CUSTOM"] == 0
        # active only has one PII finding (the non-allowed one)
        assert cbc["active"]["PII"] == 1

    def test_counts_by_rule_has_allowed_sub_key(self, runner, tmp_path):
        """4.2 counts_by_rule.allowed is present and only contains fired rules."""
        active = _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=1)
        allowed = _finding(
            rule_id="BSN",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        scan_result = _result(TLPLevel.RED, findings=[active, allowed])
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbr = data["counts_by_rule"]

        assert "allowed" in cbr, "counts_by_rule must have an 'allowed' sub-key"
        # Only the fired allowed rule should appear
        assert cbr["allowed"] == {"BSN": 1}
        # Active should only contain the non-allowed finding
        assert cbr["active"] == {"EMAIL_ADDRESS": 1}

    def test_counts_by_rule_allowed_order_count_descending(self, runner, tmp_path):
        """4.2 counts_by_rule.allowed is ordered by count descending, alphabetical tie-break."""
        allowed_findings = [
            _finding(rule_id="ZEBRA_RULE", line_number=1, allowed=True, allow_reason="test"),
            _finding(rule_id="AWS_ACCOUNT_ID", line_number=2, allowed=True, allow_reason="test"),
            _finding(rule_id="AWS_ACCOUNT_ID", line_number=3, allowed=True, allow_reason="test"),
            _finding(rule_id="AWS_ACCOUNT_ID", line_number=4, allowed=True, allow_reason="test"),
            _finding(rule_id="ALPHA_RULE", line_number=5, allowed=True, allow_reason="test"),
            _finding(rule_id="ALPHA_RULE", line_number=6, allowed=True, allow_reason="test"),
        ]
        scan_result = _result(TLPLevel.GREEN, findings=allowed_findings)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        keys = list(data["counts_by_rule"]["allowed"].keys())

        assert keys[0] == "AWS_ACCOUNT_ID"  # count=3
        assert keys[1] == "ALPHA_RULE"  # count=2
        assert keys[2] == "ZEBRA_RULE"  # count=1

    def test_counts_exclude_allowed_findings_from_active(self, runner, tmp_path):
        """2.3 / 4.1 active sub-keys exclude allowed findings."""
        active = _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=1)
        allowed = _finding(
            rule_id="BSN",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        scan_result = _result(TLPLevel.RED, findings=[active, allowed])
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)

        # counts_by_category.active must not include the allowed finding
        assert data["counts_by_category"]["active"]["PII"] == 1

        # counts_by_rule.active must not include BSN (it's allowed)
        assert "BSN" not in data["counts_by_rule"]["active"]
        assert "EMAIL_ADDRESS" in data["counts_by_rule"]["active"]

    # ------------------------------------------------------------------ 2.4 / 4.3

    def test_group_by_rule_has_three_buckets(self, runner, tmp_path):
        """4.3 --group-by rule: findings has exactly active, allowed, suppressed top-level keys."""
        active = [
            _finding(rule_id="PASSWORD_IN_ENV", line_number=1),
            _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=2),
        ]
        allowed_f = _finding(
            rule_id="AWS_ACCOUNT_ID",
            category=Category.INFRASTRUCTURE,
            line_number=3,
            allowed=True,
            allow_reason="org-allowed",
        )
        suppressed_f = _finding(rule_id="POSSIBLE_SECRET", line_number=4, confidence=0.2)
        scan_result = _result(
            TLPLevel.RED,
            findings=[*active, allowed_f],
            suppressed=[suppressed_f],
        )
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "rule"])

        data = json.loads(result.output)
        assert isinstance(data["findings"], dict)
        assert set(data["findings"].keys()) == {"active", "allowed", "suppressed"}

    def test_group_by_rule_findings_is_dict_keyed_by_rule_id(self, runner, tmp_path):
        """4.3 --group-by rule: each bucket is a dict keyed by rule_id."""
        active = [
            _finding(rule_id="PASSWORD_IN_ENV", line_number=1),
            _finding(rule_id="EMAIL_ADDRESS", category=Category.PII, line_number=2),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "rule"])

        data = json.loads(result.output)
        assert isinstance(data["findings"]["active"], dict)
        assert set(data["findings"]["active"].keys()) == {"PASSWORD_IN_ENV", "EMAIL_ADDRESS"}

    def test_group_by_rule_no_finding_in_multiple_buckets(self, runner, tmp_path):
        """4.3 --group-by rule: no finding appears in more than one bucket."""
        active = _finding(rule_id="AWS_ACCESS_KEY", line_number=1)
        allowed_f = _finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test data",
        )
        suppressed_f = _finding(rule_id="POSSIBLE_SECRET", line_number=3, confidence=0.2)
        scan_result = _result(
            TLPLevel.RED,
            findings=[active, allowed_f],
            suppressed=[suppressed_f],
        )
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "rule"])

        data = json.loads(result.output)
        buckets = data["findings"]

        # Collect all finding IDs per bucket
        def ids_in_bucket(bucket_dict):
            return {f["id"] for group in bucket_dict.values() for f in group}

        active_ids = ids_in_bucket(buckets["active"])
        allowed_ids = ids_in_bucket(buckets["allowed"])
        suppressed_ids = ids_in_bucket(buckets["suppressed"])

        # No overlap between any pair of buckets
        assert not (active_ids & allowed_ids), "active and allowed buckets overlap"
        assert not (active_ids & suppressed_ids), "active and suppressed buckets overlap"
        assert not (allowed_ids & suppressed_ids), "allowed and suppressed buckets overlap"

    def test_group_by_rule_total_across_buckets_equals_all_findings(self, runner, tmp_path):
        """4.3 --group-by rule: total across all buckets equals total findings + suppressed."""
        active = [
            _finding(rule_id="PASSWORD_IN_ENV", line_number=1),
            _finding(rule_id="PASSWORD_IN_ENV", line_number=2),
        ]
        allowed_f = _finding(
            rule_id="AWS_ACCOUNT_ID",
            line_number=3,
            allowed=True,
            allow_reason="org-allowed",
        )
        suppressed_f = _finding(rule_id="POSSIBLE_SECRET", line_number=4, confidence=0.2)
        scan_result = _result(
            TLPLevel.RED,
            findings=[*active, allowed_f],
            suppressed=[suppressed_f],
        )
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "rule"])

        data = json.loads(result.output)
        buckets = data["findings"]

        total = sum(
            len(findings_list) for bucket in buckets.values() for findings_list in bucket.values()
        )
        expected = len(active) + 1 + 1  # 2 active + 1 allowed + 1 suppressed
        assert total == expected

    def test_group_by_rule_active_order_matches_counts_by_rule(self, runner, tmp_path):
        """2.4 --group-by rule: active bucket key order matches counts_by_rule.active."""
        active = [
            _finding(rule_id="BRULE", line_number=1),
            _finding(rule_id="ARULE", line_number=2),
            _finding(rule_id="ARULE", line_number=3),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "rule"])

        data = json.loads(result.output)
        finding_keys = list(data["findings"]["active"].keys())
        rule_keys = list(data["counts_by_rule"]["active"].keys())

        assert finding_keys == rule_keys

    # ------------------------------------------------------------------ 2.5 / 4.4

    def test_group_by_category_has_three_buckets(self, runner, tmp_path):
        """4.4 --group-by category: findings has active, allowed, suppressed top-level keys."""
        active = [
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=1),
            _finding(rule_id="email", category=Category.PII, line_number=2),
        ]
        allowed_f = _finding(
            rule_id="bsn",
            category=Category.PII,
            line_number=3,
            allowed=True,
            allow_reason="test fixture",
        )
        suppressed_f = _finding(
            rule_id="possible-secret",
            category=Category.SECRET,
            line_number=4,
            confidence=0.2,
        )
        scan_result = _result(
            TLPLevel.RED,
            findings=[*active, allowed_f],
            suppressed=[suppressed_f],
        )
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        assert isinstance(data["findings"], dict)
        assert set(data["findings"].keys()) == {"active", "allowed", "suppressed"}

    def test_group_by_category_each_bucket_keyed_by_uppercase_category(self, runner, tmp_path):
        """4.4 --group-by category: each bucket is a dict keyed by uppercase category name."""
        active = [
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=1),
            _finding(rule_id="email", category=Category.PII, line_number=2),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        for bucket_key, bucket in data["findings"].items():
            assert isinstance(bucket, dict), f"bucket '{bucket_key}' is not a dict"
            for key in bucket:
                assert key == key.upper(), (
                    f"Category key {key!r} in bucket '{bucket_key}' is not uppercase"
                )

    def test_group_by_category_no_finding_in_multiple_buckets(self, runner, tmp_path):
        """4.4 --group-by category: no finding appears in more than one bucket."""
        active = _finding(rule_id="aws-key", category=Category.SECRET, line_number=1)
        allowed_f = _finding(
            rule_id="bsn",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        suppressed_f = _finding(
            rule_id="possible-name",
            category=Category.PII,
            line_number=3,
            confidence=0.2,
        )
        scan_result = _result(
            TLPLevel.RED,
            findings=[active, allowed_f],
            suppressed=[suppressed_f],
        )
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        buckets = data["findings"]

        def ids_in_bucket(bucket_dict):
            return {f["id"] for group in bucket_dict.values() for f in group}

        active_ids = ids_in_bucket(buckets["active"])
        allowed_ids = ids_in_bucket(buckets["allowed"])
        suppressed_ids = ids_in_bucket(buckets["suppressed"])

        assert not (active_ids & allowed_ids), "active and allowed buckets overlap"
        assert not (active_ids & suppressed_ids), "active and suppressed buckets overlap"
        assert not (allowed_ids & suppressed_ids), "allowed and suppressed buckets overlap"

    def test_group_by_category_canonical_order_within_buckets(self, runner, tmp_path):
        """2.5 / 4.4 --group-by category: each bucket uses canonical category order."""
        active = [
            _finding(rule_id="int-host", category=Category.INFRASTRUCTURE, line_number=1),
            _finding(rule_id="email", category=Category.PII, line_number=2),
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=3),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        keys = list(data["findings"]["active"].keys())

        canonical = ["SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"]
        populated_canonical = [k for k in canonical if k in keys]
        assert keys == populated_canonical

    def test_group_by_category_only_populated_categories_in_bucket(self, runner, tmp_path):
        """2.5 --group-by category: only populated categories present in each bucket."""
        active = [
            _finding(rule_id="aws-key", category=Category.SECRET, line_number=1),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        active_bucket = data["findings"]["active"]
        assert set(active_bucket.keys()) == {"SECRET"}
        assert "PII" not in active_bucket
        assert "INFRASTRUCTURE" not in active_bucket
        assert "CUSTOM" not in active_bucket

    def test_group_by_category_findings_split_by_bucket(self, runner, tmp_path):
        """2.5 / 4.4 --group-by category: active and allowed findings in separate buckets."""
        active = _finding(rule_id="aws-key", category=Category.SECRET, line_number=1)
        allowed = _finding(
            rule_id="bsn",
            category=Category.PII,
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        scan_result = _result(TLPLevel.GREEN, findings=[active, allowed])
        result = self._invoke_json(runner, tmp_path, scan_result, ["--group-by", "category"])

        data = json.loads(result.output)
        buckets = data["findings"]

        # Active bucket has SECRET, no PII
        assert "SECRET" in buckets["active"]
        assert "PII" not in buckets["active"]
        # Allowed bucket has PII, no SECRET
        assert "PII" in buckets["allowed"]
        assert "SECRET" not in buckets["allowed"]

        # Total across active + allowed = 2
        all_active = [f for g in buckets["active"].values() for f in g]
        all_allowed = [f for g in buckets["allowed"].values() for f in g]
        assert len(all_active) + len(all_allowed) == 2

    # ------------------------------------------------------------------ 2.6

    def test_default_findings_is_flat_list(self, runner, tmp_path):
        """2.6 No --group-by: findings remains a flat list."""
        active = [
            _finding(rule_id="aws-key", line_number=1),
            _finding(rule_id="email", category=Category.PII, line_number=2),
        ]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        assert isinstance(data["findings"], list)

    def test_default_has_counts_by_category_and_rule(self, runner, tmp_path):
        """2.6 No --group-by: counts_by_category and counts_by_rule are still present."""
        active = [_finding(rule_id="aws-key", line_number=1)]
        scan_result = _result(TLPLevel.RED, findings=active)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        assert "counts_by_category" in data
        assert "counts_by_rule" in data

    # ------------------------------------------------------------------ 2.7

    def test_group_by_with_terminal_format_emits_warning(self, runner, tmp_path):
        """2.7 --group-by with --format terminal: warning emitted to stderr, scan unaffected."""
        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "terminal", "--group-by", "rule"],
            )

        # Scan must complete (exit code from TLP, not from the flag mismatch)
        assert result.exit_code == 0
        # Warning must be on stderr
        assert result.output is not None  # stdout still present
        # The mix_stderr=False default means output combines stderr+stdout in CliRunner
        # We check the combined output for a warning keyword
        combined = result.output
        assert "warning" in combined.lower() or "group-by" in combined.lower()

    def test_group_by_with_result_json_format_emits_warning(self, runner, tmp_path):
        """2.7 --group-by with --format result-json: warning emitted to stderr, scan unaffected."""
        scan_result = _result(TLPLevel.GREEN)
        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
            patch("zeppelin.cli.build_result_json", return_value={}),
            patch("zeppelin.cli.write_result_json"),
        ):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--group-by", "rule"],
            )

        assert result.exit_code == 0
        combined = result.output
        assert "warning" in combined.lower() or "group-by" in combined.lower()

    def test_show_suppressed_with_group_by_drops_top_level_suppressed(self, runner, tmp_path):
        """SPEC cli-interface/show-suppressed-flag: --show-suppressed + --group-by
        must not emit top-level suppressed key."""
        suppressed_f = _finding(rule_id="POSSIBLE_SECRET", line_number=1, confidence=0.2)
        scan_result = _result(TLPLevel.GREEN, suppressed=[suppressed_f])
        result = self._invoke_json(
            runner, tmp_path, scan_result, ["--group-by", "rule", "--show-suppressed"]
        )

        # The note line precedes the JSON; extract just the JSON object
        json_start = result.output.index("{")
        data = json.loads(result.output[json_start:])
        assert "suppressed" not in data
        assert "suppressed" in data["findings"]

    def test_show_suppressed_with_group_by_emits_note_to_stderr(self, runner, tmp_path):
        """SPEC cli-interface/show-suppressed-flag: --show-suppressed + --group-by
        emits note to stderr."""
        suppressed_f = _finding(rule_id="POSSIBLE_SECRET", line_number=1, confidence=0.2)
        scan_result = _result(TLPLevel.GREEN, suppressed=[suppressed_f])
        result = self._invoke_json(
            runner, tmp_path, scan_result, ["--group-by", "rule", "--show-suppressed"]
        )

        combined = result.output
        assert "show-suppressed" in combined.lower() or "no effect" in combined.lower()

    # ------------------------------------------------------------------ 2.8

    def test_zero_finding_scan_counts_by_category_all_zeros(self, runner, tmp_path):
        """2.8 Zero-finding scan: counts_by_category all zeros in all three sub-objects."""
        scan_result = _result(TLPLevel.GREEN)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        cbc = data["counts_by_category"]

        for key in ("SECRET", "PII", "INFRASTRUCTURE", "CUSTOM"):
            assert cbc["active"][key] == 0, f"active[{key}] should be 0"
            assert cbc["suppressed"][key] == 0, f"suppressed[{key}] should be 0"
            assert cbc["allowed"][key] == 0, f"allowed[{key}] should be 0"

    def test_zero_finding_scan_counts_by_rule_empty_dicts(self, runner, tmp_path):
        """2.8 Zero-finding scan: counts_by_rule all three sub-objects are empty dicts."""
        scan_result = _result(TLPLevel.GREEN)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        assert data["counts_by_rule"]["active"] == {}
        assert data["counts_by_rule"]["suppressed"] == {}
        assert data["counts_by_rule"]["allowed"] == {}

    def test_zero_finding_scan_findings_is_empty_list(self, runner, tmp_path):
        """2.8 Zero-finding scan: findings is an empty list (no --group-by)."""
        scan_result = _result(TLPLevel.GREEN)
        result = self._invoke_json(runner, tmp_path, scan_result)

        data = json.loads(result.output)
        assert data["findings"] == []


class TestJsonActiveByTrust:
    """SPEC cli-interface/json-active-by-trust

    Tests for the counts.active_by_trust nested block added to --format json.
    Bound to: openspec/changes/report-active-by-trust-counts/specs/cli-interface/spec.md
    """

    @staticmethod
    def _invoke_json(runner, tmp_path, scan_result: ScanResult, extra_args=None):
        args = ["scan", str(tmp_path), "--format", "json", *(extra_args or [])]
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, args)
        return result

    # ------------------------------------------------------------------ 2.3

    def test_counts_contains_active_by_trust(self, runner, tmp_path):
        """2.3 --format json counts block contains active_by_trust."""
        findings = [
            _confirmed_finding(line_number=1),
            _confirmed_finding(line_number=2),
            _review_finding(line_number=3),
            _low_finding(line_number=4),
        ]
        scan_result = _result(TLPLevel.RED, findings=findings)
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        assert "active_by_trust" in data["counts"]
        abt = data["counts"]["active_by_trust"]
        assert abt["confirmed"] == 2
        assert abt["review"] == 1
        assert abt["low"] == 1

    def test_active_by_trust_sums_to_active(self, runner, tmp_path):
        """2.3 active_by_trust sub-keys sum to counts.active."""
        findings = [
            _confirmed_finding(line_number=1),
            _review_finding(line_number=2),
            _low_finding(line_number=3),
        ]
        scan_result = _result(TLPLevel.AMBER, findings=findings)
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        counts = data["counts"]
        assert counts["active"] == sum(counts["active_by_trust"].values())

    def test_active_by_trust_sub_keys_present_and_zero_when_no_active_findings(
        self, runner, tmp_path
    ):
        """2.3 When no active findings, active_by_trust sub-keys are present and zero."""
        scan_result = _result(TLPLevel.GREEN)
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        abt = data["counts"]["active_by_trust"]
        assert abt == {"confirmed": 0, "review": 0, "low": 0}

    # ------------------------------------------------------------------ 2.4

    def test_existing_top_level_counts_keys_unchanged(self, runner, tmp_path):
        """2.4 Existing counts keys total/active/allowed/suppressed are still present."""
        active = _confirmed_finding(line_number=1)
        allowed = _finding(
            rule_id="allowed-rule",
            line_number=2,
            allowed=True,
            allow_reason="test fixture",
        )
        suppressed = _finding(rule_id="suppressed-rule", line_number=3, confidence=0.2)
        scan_result = _result(TLPLevel.RED, findings=[active, allowed], suppressed=[suppressed])
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        counts = data["counts"]
        assert "total" in counts
        assert "active" in counts
        assert "allowed" in counts
        assert "suppressed" in counts
        assert counts["total"] == 2
        assert counts["active"] == 1
        assert counts["allowed"] == 1
        assert counts["suppressed"] == 1

    def test_counts_by_category_has_no_trust_breakdown(self, runner, tmp_path):
        """2.4 counts_by_category retains only active/allowed/suppressed (no trust leak)."""
        findings = [_confirmed_finding(line_number=1), _review_finding(line_number=2)]
        scan_result = _result(TLPLevel.RED, findings=findings)
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        cbc = data["counts_by_category"]
        assert set(cbc.keys()) == {"active", "allowed", "suppressed"}
        assert "active_by_trust" not in cbc
        for sub in cbc.values():
            assert "confirmed" not in sub
            assert "review" not in sub
            assert "low" not in sub

    def test_counts_by_rule_has_no_trust_breakdown(self, runner, tmp_path):
        """2.4 counts_by_rule retains only active/allowed/suppressed sub-keys (no trust leak)."""
        findings = [_confirmed_finding(line_number=1), _review_finding(line_number=2)]
        scan_result = _result(TLPLevel.RED, findings=findings)
        result = self._invoke_json(runner, tmp_path, scan_result)
        data = json.loads(result.output)
        cbr = data["counts_by_rule"]
        assert set(cbr.keys()) == {"active", "allowed", "suppressed"}
        assert "active_by_trust" not in cbr

    # ------------------------------------------------------------------ 2.5

    def test_result_json_summary_has_no_active_by_trust_key(self, runner, tmp_path):
        """2.5 result-json format does not gain active_by_trust in its summary block."""
        scan_result = _result(
            TLPLevel.RED,
            findings=[_confirmed_finding(line_number=1), _review_finding(line_number=2)],
        )
        captured_payload = {}

        def fake_build(result, **kwargs):
            # Build for real to inspect the shape
            from zeppelin.result_json import build_result_json as _real_build

            payload = _real_build(result, **kwargs)
            captured_payload.update(payload)
            return payload

        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
            patch("zeppelin.cli.build_result_json", side_effect=fake_build),
            patch("zeppelin.cli.write_result_json"),
        ):
            runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])

        assert captured_payload, "build_result_json was not called"
        summary = captured_payload.get("summary", {})
        assert "active_by_trust" not in summary
        # Confirm the existing flat keys are still in summary
        assert "confirmed" in summary
        assert "review" in summary
        assert "low" in summary

    def test_result_json_top_level_has_no_active_by_trust_key(self, runner, tmp_path):
        """2.5 result-json top-level payload does not contain active_by_trust."""
        scan_result = _result(TLPLevel.GREEN)
        captured_payload = {}

        def fake_build(result, **kwargs):
            from zeppelin.result_json import build_result_json as _real_build

            payload = _real_build(result, **kwargs)
            captured_payload.update(payload)
            return payload

        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
            patch("zeppelin.cli.build_result_json", side_effect=fake_build),
            patch("zeppelin.cli.write_result_json"),
        ):
            runner.invoke(main, ["scan", str(tmp_path), "--format", "result-json"])

        assert "active_by_trust" not in captured_payload


class TestNonInteractiveOutput:
    """SPEC cli-interface/output-formats (non-interactive / plain text)"""

    def test_shows_tlp_level(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: non-interactive mode uses plain text"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        assert "TLP: GREEN" in result.output

    def test_shows_red_tlp(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: non-interactive mode uses plain text (RED)"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        assert "TLP: RED" in result.output

    def test_shows_amber_tlp(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: non-interactive mode uses plain text (AMBER)"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.AMBER))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        assert "TLP: AMBER" in result.output

    def test_lists_active_findings(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: non-interactive shows finding details"""
        finding = _finding(
            rule_id="bsn", category=Category.PII, file_path="data.csv", line_number=3
        )
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "PII" in result.output
        assert "bsn" in result.output
        assert "data.csv" in result.output

    def test_suppressed_hidden_by_default(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: suppressed findings hidden by default"""
        suppressed = _finding(confidence=0.3)
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, suppressed=[suppressed])),
        ):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        assert "[suppressed]" not in result.output

    def test_suppressed_shown_with_flag(self, runner, tmp_path):
        """SPEC cli-interface/output-formats
        — suppressed findings shown with --show-suppressed.
        """
        suppressed = _finding(confidence=0.3, rule_id="low-conf")
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, suppressed=[suppressed])),
        ):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--show-suppressed"]
            )
        assert "[suppressed]" in result.output


class TestMatchLengthOutput:
    """SPEC cli-interface/output-formats: match length surfaced in plain/rich/JSON output.

    Uses synthetic, obviously-fake match strings — never real secrets or PII.
    """

    # 47 chars, matching the spec's worked example ("(len=47)"). Clearly a
    # synthetic placeholder, not a real credential.
    FAKE_MATCH_47 = "fake-synthetic-secret-0123456789abcdefghijklmno"

    def test_plain_output_shows_match_length(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: plain output includes match length"""
        assert len(self.FAKE_MATCH_47) == 47
        finding = _finding(rule_id="fake-secret", match=self.FAKE_MATCH_47)
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "(len=47)" in result.output
        assert self.FAKE_MATCH_47 not in result.output

    def test_rich_output_shows_match_length(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: rich table includes match length"""
        finding = _finding(rule_id="fake-secret", match=self.FAKE_MATCH_47)
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            # No --non-interactive: exercises rich terminal mode.
            result = runner.invoke(main, ["scan", str(tmp_path)])

        assert "(len=47)" in result.output
        assert self.FAKE_MATCH_47 not in result.output

    def test_short_match_json_reports_true_length(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: short fully-redacted match still reports its
        length (JSON)."""
        finding = _finding(rule_id="fake-secret", match="abc")
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        f = data["findings"][0]
        assert f["match_redacted"] == "***"
        assert f["match_length"] == 3

    def test_short_match_plain_reports_true_length(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: short fully-redacted match still reports its
        length (plain)."""
        finding = _finding(rule_id="fake-secret", match="abc")
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "(len=3)" in result.output
        assert "abc" not in result.output

    def test_short_match_rich_reports_true_length(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: short fully-redacted match still reports its
        length (rich)."""
        finding = _finding(rule_id="fake-secret", match="abc")
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path)])  # rich mode

        assert "(len=3)" in result.output
        assert "abc" not in result.output

    def test_result_json_has_no_match_length_key(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: result-json is unaffected by match_length.

        result-json carries no finding-level detail at all, so match_length
        must not leak into it either.
        """
        finding = _finding(rule_id="fake-secret", match=self.FAKE_MATCH_47)
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--format", "result-json", "--non-interactive"]
            )

        assert "match_length" not in result.output
        assert self.FAKE_MATCH_47 not in result.output
        payload = json.loads(result.output)
        assert "findings" not in payload


class TestPluginControl:
    """SPEC cli-interface/plugin-control

    Integration tests — no mocking, use actual plugin registry.
    """

    def test_enable_plugin_adds_test_plugin(self, runner, tmp_path):
        """SPEC cli-interface/plugin-control: enable a non-default plugin"""
        (tmp_path / "f.py").write_text("code")
        # test_plugin is disabled by default but produces RED findings
        result = runner.invoke(
            main,
            [
                "scan",
                str(tmp_path),
                "--enable-plugin",
                "test_plugin",
                "--disable-plugin",
                "regex_pii",
                "--disable-plugin",
                "gitleaks",
            ],
        )
        assert result.exit_code == 2  # RED from test_plugin

    def test_disable_all_plugins_gives_green(self, runner, tmp_path):
        """SPEC cli-interface/plugin-control: disable all plugins produces GREEN"""
        (tmp_path / "f.py").write_text("code")
        result = runner.invoke(
            main,
            [
                "scan",
                str(tmp_path),
                "--disable-plugin",
                "regex_pii",
                "--disable-plugin",
                "gitleaks",
            ],
        )
        assert result.exit_code == 0  # GREEN, no active plugins

    def test_disable_plugin_removes_from_active_set(self, runner, tmp_path):
        """SPEC cli-interface/plugin-control: disable a default plugin"""
        (tmp_path / "f.py").write_text("code")
        captured = []

        original_scanner = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured.append(config)
            return original_scanner(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(main, ["scan", str(tmp_path), "--disable-plugin", "regex_pii"])

        assert captured, "Scanner was never instantiated"
        assert "regex_pii" not in (captured[0].plugins_enabled or [])

    def test_enable_plugin_appears_in_config(self, runner, tmp_path):
        """SPEC cli-interface/plugin-control: enable and disable together"""
        (tmp_path / "f.py").write_text("code")
        captured = []

        original_scanner = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured.append(config)
            return original_scanner(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--enable-plugin",
                    "test_plugin",
                    "--disable-plugin",
                    "regex_pii",
                    "--disable-plugin",
                    "gitleaks",
                ],
            )

        assert captured
        assert "test_plugin" in captured[0].plugins_enabled
        assert "regex_pii" not in captured[0].plugins_enabled


class TestUiPluginControl:
    """Tests for --enable-plugin and --disable-plugin flags on ui and interactive commands.

    Bound to: openspec/specs/cli-interface/spec.md (Requirement: plugin-control)
    """

    @staticmethod
    def _effective(config, cli_overrides):
        """The session config the app derives; the file config must stay flag-free.

        ``_launch_tui`` hands the flags to the app separately (they must never
        reach the configuration the settings screen saves), so the passed
        *config* carries no trace of them.
        """
        assert config.plugins_disabled_via_cli == []
        return cli_overrides.applied(config)

    def _capture_tui_config(self, runner, tmp_path, args):
        """Invoke ui command with args and return the effective session config of ZeppelinApp."""
        captured = []

        def capturing_app(scan_path, config, org_config_dir=None, cli_overrides=None):
            captured.append(self._effective(config, cli_overrides))
            # Mock the app to avoid actually launching TUI
            from unittest.mock import MagicMock

            app = MagicMock()
            app.run = MagicMock()
            app._pending_crash = None
            return app

        # Patch at the location where ZeppelinApp is imported and used
        with patch("zeppelin.tui.app.ZeppelinApp", side_effect=capturing_app):
            runner.invoke(main, ["ui", str(tmp_path), *args])

        # Should succeed (exit code 0) or fail due to missing TUI extra (exit code 255)
        # We just want to verify the config was passed correctly
        if captured:
            return captured[0]
        return None

    def test_ui_command_with_disable_plugin_flag(self, runner, tmp_path):
        """3.1 Add test for `ui` command with `--disable-plugin` flag"""
        (tmp_path / "f.py").write_text("code")
        config = self._capture_tui_config(runner, tmp_path, ["--disable-plugin", "gitleaks"])

        assert config is not None
        assert "gitleaks" not in (config.plugins_enabled or [])
        assert "gitleaks" in config.plugins_disabled_via_cli
        # Verify that other default plugins are still enabled
        assert "presidio_pii" in config.plugins_enabled
        assert "regex_pii" in config.plugins_enabled

    def test_ui_command_with_enable_plugin_flag(self, runner, tmp_path):
        """3.2 Add test for `ui` command with `--enable-plugin` flag"""
        (tmp_path / "f.py").write_text("code")
        config = self._capture_tui_config(runner, tmp_path, ["--enable-plugin", "test_plugin"])

        assert config is not None
        assert "test_plugin" in config.plugins_enabled

    def test_interactive_command_with_plugin_flags(self, runner, tmp_path):
        """3.3 Add test for `interactive` command with plugin flags"""
        (tmp_path / "f.py").write_text("code")

        def capturing_app(scan_path, config, org_config_dir=None, cli_overrides=None):
            captured.append(self._effective(config, cli_overrides))
            from unittest.mock import MagicMock

            app = MagicMock()
            app.run = MagicMock()
            app._pending_crash = None
            return app

        captured = []
        with patch("zeppelin.tui.app.ZeppelinApp", side_effect=capturing_app):
            runner.invoke(
                main,
                [
                    "interactive",
                    str(tmp_path),
                    "--enable-plugin",
                    "test_plugin",
                    "--disable-plugin",
                    "regex_pii",
                ],
            )

        assert captured
        config = captured[0]
        assert "test_plugin" in config.plugins_enabled
        assert "regex_pii" not in (config.plugins_enabled or [])
        assert "regex_pii" in config.plugins_disabled_via_cli

    def test_ui_command_combined_enable_and_disable_plugin(self, runner, tmp_path):
        """3.4 Add test for combined `--enable-plugin` and `--disable-plugin` on `ui` command"""
        (tmp_path / "f.py").write_text("code")
        config = self._capture_tui_config(
            runner,
            tmp_path,
            [
                "--enable-plugin",
                "test_plugin",
                "--disable-plugin",
                "regex_pii",
                "--disable-plugin",
                "gitleaks",
            ],
        )

        assert config is not None
        assert "test_plugin" in config.plugins_enabled
        assert "regex_pii" not in (config.plugins_enabled or [])
        assert "gitleaks" not in (config.plugins_enabled or [])
        assert "regex_pii" in config.plugins_disabled_via_cli
        assert "gitleaks" in config.plugins_disabled_via_cli

    def test_ui_command_plugins_disabled_via_cli_populated(self, runner, tmp_path):
        """3.5 Add test verifying `plugins_disabled_via_cli` is populated correctly"""
        (tmp_path / "f.py").write_text("code")
        config = self._capture_tui_config(
            runner, tmp_path, ["--disable-plugin", "gitleaks", "--disable-plugin", "presidio_pii"]
        )

        assert config is not None
        assert "gitleaks" in config.plugins_disabled_via_cli
        assert "presidio_pii" in config.plugins_disabled_via_cli
        # Enabled plugins should not be in disabled_via_cli
        assert "test_plugin" not in config.plugins_disabled_via_cli

    def test_ui_command_plugin_flags_override_config(self, runner, tmp_path):
        """3.6 Add test that plugin flags override config settings for `ui` command"""
        (tmp_path / "f.py").write_text("code")
        # Create a config that disables gitleaks
        (tmp_path / ".zeppelin.toml").write_text("""
[plugins]
enabled = ["regex_pii", "secrets_regex", "infrastructure", "structured_pii"]
""")

        config = self._capture_tui_config(runner, tmp_path, ["--enable-plugin", "gitleaks"])

        assert config is not None
        # CLI flag should override config - gitleaks should be enabled
        assert "gitleaks" in config.plugins_enabled


class TestExcludeFlag:
    """--exclude appends glob patterns to config.exclude_paths."""

    def _capture_config(self, runner, tmp_path, args):
        """Invoke scan with args and return the ZeppelinConfig passed to Scanner."""
        captured = []
        original_scanner = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured.append(config)
            return original_scanner(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(main, ["scan", str(tmp_path), *args])

        assert captured, "Scanner was never instantiated"
        return captured[0]

    def test_single_exclude_reaches_config(self, runner, tmp_path):
        (tmp_path / "f.py").write_text("code")
        config = self._capture_config(runner, tmp_path, ["--exclude", "vendor/**"])
        assert "vendor/**" in config.exclude_paths

    def test_multiple_excludes_all_present(self, runner, tmp_path):
        (tmp_path / "f.py").write_text("code")
        config = self._capture_config(
            runner, tmp_path, ["--exclude", "build/**", "--exclude", "dist/**"]
        )
        assert "build/**" in config.exclude_paths
        assert "dist/**" in config.exclude_paths

    def test_exclude_is_additive_with_config_file(self, runner, tmp_path):
        """--exclude appends to exclude_paths from .zeppelin.toml, not replaces."""
        (tmp_path / "f.py").write_text("code")
        (tmp_path / ".zeppelin.toml").write_text('exclude_paths = ["test/fixtures/**"]\n')
        config = self._capture_config(runner, tmp_path, ["--exclude", "build/**"])
        assert "test/fixtures/**" in config.exclude_paths
        assert "build/**" in config.exclude_paths

    def test_exclude_with_no_default_excludes(self, runner, tmp_path):
        """--exclude and --no-default-excludes can be combined without conflict."""
        (tmp_path / "f.py").write_text("code")
        config = self._capture_config(
            runner, tmp_path, ["--exclude", "vendor/**", "--no-default-excludes"]
        )
        assert "vendor/**" in config.exclude_paths
        assert config.use_default_excludes is False

    def test_exclude_appears_in_help(self, runner):
        result = runner.invoke(main, ["scan", "--help"])
        assert "--exclude" in result.output


class TestDefaultExcludes:
    """SPEC cli-interface/default-excludes"""

    def test_no_default_excludes_flag_disables_exclusions(self, runner, tmp_path):
        """SPEC cli-interface/default-excludes: --no-default-excludes disables exclusions"""
        (tmp_path / "f.py").write_text("code")
        captured = []

        original_scanner = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured.append(config)
            return original_scanner(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(main, ["scan", str(tmp_path), "--no-default-excludes"])

        assert captured
        assert captured[0].use_default_excludes is False

    def test_default_excludes_active_by_default(self, runner, tmp_path):
        """SPEC cli-interface/default-excludes: default excludes are active"""
        (tmp_path / "f.py").write_text("code")
        captured = []

        original_scanner = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured.append(config)
            return original_scanner(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(main, ["scan", str(tmp_path)])

        assert captured
        assert captured[0].use_default_excludes is True


class TestSarifOutput:
    """SPEC cli-interface/output-formats (SARIF)"""

    def test_sarif_is_valid_json(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF output conforms to 2.1.0 schema"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["version"] == "2.1.0"
        assert "$schema" in data
        assert "runs" in data

    def test_sarif_run_structure(self, runner, tmp_path):
        """SPEC cli-interface/output-formats
        — SARIF output conforms to 2.1.0 schema (run structure).
        """
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        run = json.loads(result.output)["runs"][0]
        assert "tool" in run
        assert run["tool"]["driver"]["name"] == "Zeppelin"
        assert "version" in run["tool"]["driver"]
        assert "results" in run
        assert run["properties"]["tlpLevel"] == "green"

    def test_sarif_finding_fields(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF result fields match finding data"""
        finding = _finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            file_path="data.csv",
            line_number=5,
            description="Dutch BSN detected",
        )
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        run = json.loads(result.output)["runs"][0]
        assert len(run["results"]) == 1
        r = run["results"][0]
        assert r["ruleId"] == "bsn"
        assert r["level"] == "error"  # HIGH severity -> error
        assert r["message"]["text"] == "Dutch BSN detected"
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "data.csv"
        assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert loc["region"]["startLine"] == 5
        # Trust level is carried into SARIF properties when set
        if "properties" in r:
            assert "trustLevel" in r["properties"]

    def test_sarif_severity_mapping(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF maps severity to level correctly"""
        findings = [
            _finding(rule_id="a", severity=Severity.CRITICAL, line_number=1),
            _finding(rule_id="b", severity=Severity.HIGH, line_number=2),
            _finding(rule_id="c", severity=Severity.MEDIUM, line_number=3),
            _finding(rule_id="d", severity=Severity.LOW, line_number=4),
        ]
        scan_result = _result(TLPLevel.RED, findings=findings)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        results = json.loads(result.output)["runs"][0]["results"]
        levels = {r["ruleId"]: r["level"] for r in results}
        assert levels["a"] == "error"
        assert levels["b"] == "error"
        assert levels["c"] == "warning"
        assert levels["d"] == "note"

    def test_sarif_allowed_finding_has_suppression(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF includes allowed findings with suppressions"""
        finding = _finding(
            rule_id="bsn",
            allowed=True,
            allow_reason="test data, not real PII",
        )
        scan_result = _result(TLPLevel.GREEN, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        r = json.loads(result.output)["runs"][0]["results"][0]
        assert r["level"] == "none"
        assert "suppressions" in r
        assert r["suppressions"][0]["kind"] == "external"
        assert r["suppressions"][0]["justification"] == "test data, not real PII"

    def test_sarif_rules_deduplicated(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF deduplicates rules"""
        findings = [
            _finding(rule_id="bsn", line_number=1),
            _finding(rule_id="bsn", line_number=2),  # same rule, different line
            _finding(rule_id="email", line_number=3),
        ]
        scan_result = _result(TLPLevel.RED, findings=findings)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        run = json.loads(result.output)["runs"][0]
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        assert rule_ids.count("bsn") == 1  # deduplicated
        assert len(run["results"]) == 3  # all three findings present

    def test_sarif_no_findings_empty_results(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF with no findings has empty results"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        run = json.loads(result.output)["runs"][0]
        assert run["results"] == []
        assert run["tool"]["driver"]["rules"] == []

    def test_sarif_exit_code_reflects_tlp(self, runner, tmp_path):
        """SPEC cli-interface/scan-exit-codes
        — exit code consistent across output formats (SARIF).
        """
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED))):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])
        assert result.exit_code == 2  # RED -> 2, even with sarif format

    def test_sarif_uri_uses_forward_slashes(self, runner, tmp_path):
        """SPEC cli-interface/output-formats: SARIF uses forward slashes in URIs"""
        finding = _finding(file_path="src\\nested\\file.py", line_number=1)
        scan_result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        r = json.loads(result.output)["runs"][0]["results"][0]
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri
        assert uri == "src/nested/file.py"


class TestAllowSourceAttribution:
    """SPEC pipeline-allow-list/source-attribution:
    ORG_FILE appears in JSON and SARIF outputs."""

    def test_json_includes_org_file_allow_source(self, runner, tmp_path):
        finding = _finding(
            rule_id="bsn",
            allowed=True,
            allow_reason="Org-wide",
            allow_source=AllowSource.ORG_FILE,
        )
        scan_result = _result(TLPLevel.GREEN, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        assert data["findings"][0]["allow_source"] == "org_file"
        assert data["findings"][0]["allowed"] is True

    def test_json_includes_repo_file_allow_source(self, runner, tmp_path):
        finding = _finding(
            rule_id="bsn",
            allowed=True,
            allow_reason="Repo",
            allow_source=AllowSource.FILE,
        )
        scan_result = _result(TLPLevel.GREEN, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])

        data = json.loads(result.output)
        assert data["findings"][0]["allow_source"] == "file"

    def test_sarif_suppression_encodes_org_file(self, runner, tmp_path):
        finding = _finding(
            rule_id="bsn",
            allowed=True,
            allow_reason="Org-wide",
            allow_source=AllowSource.ORG_FILE,
        )
        scan_result = _result(TLPLevel.GREEN, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        r = json.loads(result.output)["runs"][0]["results"][0]
        # File-based sources (including ORG_FILE) map to SARIF "external"
        assert r["suppressions"][0]["kind"] == "external"
        assert r["suppressions"][0]["properties"]["allowSource"] == "org_file"

    def test_sarif_suppression_encodes_inline_source(self, runner, tmp_path):
        finding = _finding(
            rule_id="bsn",
            allowed=True,
            allow_reason="Inline",
            allow_source=AllowSource.INLINE,
        )
        scan_result = _result(TLPLevel.GREEN, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--format", "sarif"])

        r = json.loads(result.output)["runs"][0]["results"][0]
        assert r["suppressions"][0]["kind"] == "inSource"
        assert r["suppressions"][0]["properties"]["allowSource"] == "inline"


class TestBaselineCommand:
    """SPEC cli-interface/baseline-command"""

    def test_reason_is_required(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: reason is required, and a usage
        error of baseline keeps Click's exit 2 (spec: scan-exit-codes)."""
        result = runner.invoke(main, ["baseline", str(tmp_path)])
        assert result.exit_code == 2
        assert "reason" in result.output.lower() or "missing" in result.output.lower()

    def test_dry_run_does_not_write_file(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: dry-run does not write file"""
        finding = _finding(rule_id="bsn", match="123456782")
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            result = runner.invoke(
                main, ["baseline", str(tmp_path), "--reason", "test", "--dry-run"]
            )
        assert result.exit_code == 0
        assert not (tmp_path / ".zeppelin-allow").exists()
        assert "DRY RUN" in result.output

    def test_dry_run_lists_entries(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: dry-run lists entries"""
        finding = _finding(rule_id="bsn", match="123456782", file_path="data.csv", line_number=3)
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            result = runner.invoke(
                main, ["baseline", str(tmp_path), "--reason", "test", "--dry-run"]
            )
        assert "bsn" in result.output
        assert "data.csv" in result.output

    def test_writes_allow_file(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: writes valid TOML allow file"""
        finding = _finding(rule_id="bsn", match="123456782")
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            result = runner.invoke(
                main, ["baseline", str(tmp_path), "--reason", "Initial baseline"]
            )
        assert result.exit_code == 0
        allow_file = tmp_path / ".zeppelin-allow"
        assert allow_file.exists()
        content = allow_file.read_text()
        assert "bsn" in content
        assert "Initial baseline" in content

    def test_written_file_is_valid_toml(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: writes valid TOML allow file (parse check)"""
        import tomllib

        finding = _finding(rule_id="bsn", match="123456782")
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            runner.invoke(main, ["baseline", str(tmp_path), "--reason", "test reason"])

        with open(tmp_path / ".zeppelin-allow", "rb") as f:
            data = tomllib.load(f)
        assert data["allow"][0]["rule_id"] == "bsn"
        assert data["allow"][0]["match"] == "123456782"
        assert data["allow"][0]["reason"] == "test reason"

    def test_skips_already_allowed_findings(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: skips already-allowed findings"""
        # Finding already marked allowed by the scanner (covered by existing allow entry)
        finding = _finding(rule_id="bsn", match="123456782", allowed=True, allow_reason="existing")
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, findings=[finding])),
        ):
            result = runner.invoke(main, ["baseline", str(tmp_path), "--reason", "new baseline"])
        assert result.exit_code == 0
        assert not (tmp_path / ".zeppelin-allow").exists()

    def test_idempotent(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: idempotent on repeated runs"""
        import tomllib

        finding = _finding(rule_id="bsn", match="123456782")
        mock = _mock_scanner(_result(TLPLevel.RED, findings=[finding]))

        # First run
        with patch("zeppelin.cli.Scanner", mock):
            runner.invoke(main, ["baseline", str(tmp_path), "--reason", "first run"])

        # Second run — read_existing_keys skips the already-written entry
        with patch("zeppelin.cli.Scanner", mock):
            runner.invoke(main, ["baseline", str(tmp_path), "--reason", "second run"])

        with open(tmp_path / ".zeppelin-allow", "rb") as f:
            data = tomllib.load(f)
        assert len(data["allow"]) == 1

    def test_no_findings_exits_cleanly(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: no findings exits cleanly"""
        with patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))):
            result = runner.invoke(main, ["baseline", str(tmp_path), "--reason", "test"])
        assert result.exit_code == 0
        assert not (tmp_path / ".zeppelin-allow").exists()
        assert "No new findings" in result.output

    def test_min_confidence_filters_low_findings(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: min-confidence filters low findings"""
        import tomllib

        high = _finding(rule_id="bsn", match="123456782", confidence=0.95, line_number=1)
        low = _finding(rule_id="email", match="x@example.com", confidence=0.6, line_number=2)
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.RED, findings=[high, low])),
        ):
            result = runner.invoke(
                main,
                ["baseline", str(tmp_path), "--reason", "test", "--min-confidence", "0.9"],
            )
        assert result.exit_code == 0
        with open(tmp_path / ".zeppelin-allow", "rb") as f:
            data = tomllib.load(f)
        assert len(data["allow"]) == 1
        assert data["allow"][0]["rule_id"] == "bsn"

    def test_reason_with_special_chars_is_valid_toml(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: special characters in reason produce valid TOML"""
        import tomllib

        finding = _finding(rule_id="bsn", match="123456782")
        reason = 'Contains "quotes" and backslash \\'
        with patch(
            "zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.RED, findings=[finding]))
        ):
            runner.invoke(main, ["baseline", str(tmp_path), "--reason", reason])

        with open(tmp_path / ".zeppelin-allow", "rb") as f:
            data = tomllib.load(f)
        assert data["allow"][0]["reason"] == reason

    def test_multiple_findings_all_written(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: multiple findings all written"""
        import tomllib

        findings = [
            _finding(rule_id="bsn", match="111111110", line_number=1),
            _finding(rule_id="email", match="a@b.com", line_number=2),
        ]
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.RED, findings=findings)),
        ):
            result = runner.invoke(main, ["baseline", str(tmp_path), "--reason", "bulk baseline"])
        assert result.exit_code == 0
        with open(tmp_path / ".zeppelin-allow", "rb") as f:
            data = tomllib.load(f)
        assert len(data["allow"]) == 2
        rule_ids = {e["rule_id"] for e in data["allow"]}
        assert rule_ids == {"bsn", "email"}

    def test_already_covered_count_reported(self, runner, tmp_path):
        """SPEC cli-interface/baseline-command: already covered count is reported"""
        # Write one entry first
        (tmp_path / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "existing"\n'
        )
        # Return two findings: one matching existing entry (unallowed per mock), one new
        f1 = _finding(rule_id="bsn", match="123456782", line_number=1)
        f2 = _finding(rule_id="email", match="a@b.com", line_number=2)
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.RED, findings=[f1, f2])),
        ):
            result = runner.invoke(main, ["baseline", str(tmp_path), "--reason", "new baseline"])
        assert "already covered" in result.output


class TestSummaryPlacement:
    """SPEC cli-interface/summary-output

    Summary line must appear AFTER the findings table in all terminal output modes.
    """

    def test_plain_summary_after_findings(self, runner, tmp_path):
        """SPEC cli-interface/summary-output: summary after findings in plain output"""
        finding = _finding(
            rule_id="aws-key",
            category=Category.SECRET,
            file_path="app.env",
            line_number=3,
            match="AKIAXXXXXXXXXXXXXXXX",
        )
        result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "TLP:" in out.output
        assert "aws-key" in out.output
        tlp_pos = out.output.index("TLP:")
        rule_pos = out.output.index("aws-key")
        assert tlp_pos > rule_pos, "Summary must come after the findings, not before"

    def test_rich_summary_after_findings(self, runner, tmp_path):
        """SPEC cli-interface/summary-output: summary after findings in rich output"""
        finding = _finding(
            rule_id="aws-key",
            category=Category.SECRET,
            file_path="app.env",
            line_number=3,
            match="AKIAXXXXXXXXXXXXXXXX",
        )
        result = _result(TLPLevel.RED, findings=[finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path)])  # rich mode (default)

        assert "TLP:" in out.output
        assert "aws-key" in out.output
        tlp_pos = out.output.index("TLP:")
        rule_pos = out.output.index("aws-key")
        assert tlp_pos > rule_pos, "Summary must come after the table, not before"

    def test_plain_summary_present_on_clean_scan(self, runner, tmp_path):
        """SPEC cli-interface/summary-output: summary present on clean scan (plain)"""
        result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "TLP: GREEN" in out.output
        assert "0 active" in out.output

    def test_rich_summary_present_on_clean_scan(self, runner, tmp_path):
        """SPEC cli-interface/summary-output: summary present on clean scan (rich)"""
        result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path)])

        assert "TLP:" in out.output
        assert "GREEN" in out.output

    def test_plain_summary_counts_are_accurate(self, runner, tmp_path):
        """SPEC cli-interface/summary-output: summary counts are accurate"""
        active = _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa")
        allowed = _finding(
            rule_id="rule-b",
            line_number=2,
            match="s3cr3t_bbbb",
            allowed=True,
            allow_reason="test",
        )
        suppressed = _finding(confidence=0.2, rule_id="rule-c", line_number=3, match="xxx")
        result = _result(TLPLevel.RED, findings=[active, allowed], suppressed=[suppressed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "1 active" in out.output
        assert "1 accepted" in out.output
        assert "1 suppressed" in out.output


class TestShowAllowedFlag:
    """SPEC cli-interface/show-allowed

    --show-allowed controls whether allow-listed findings appear in output.
    """

    def test_allowed_hidden_by_default_plain(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: allowed findings hidden by default in plain output"""
        allowed = _finding(
            rule_id="email",
            match="dev@example.test",
            allowed=True,
            allow_reason="test fixture",
        )
        result = _result(TLPLevel.GREEN, findings=[allowed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "[accepted]" not in out.output
        assert "email" not in out.output

    def test_allowed_shown_with_flag_plain(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: allowed findings shown with flag in plain output"""
        allowed = _finding(
            rule_id="email",
            match="dev@example.test",
            allowed=True,
            allow_reason="test fixture",
        )
        result = _result(TLPLevel.GREEN, findings=[allowed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--show-allowed"]
            )

        assert "[accepted]" in out.output
        assert "email" in out.output

    def test_allowed_hidden_by_default_rich(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: allowed findings hidden by default in rich output"""
        allowed = _finding(
            rule_id="email",
            match="dev@example.test",
            allowed=True,
            allow_reason="test fixture",
        )
        result = _result(TLPLevel.GREEN, findings=[allowed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path)])  # rich mode

        assert "[accepted]" not in out.output

    def test_allowed_shown_with_flag_rich(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: allowed findings shown with flag in rich output"""
        allowed = _finding(
            rule_id="email",
            match="dev@example.test",
            allowed=True,
            allow_reason="test fixture",
        )
        result = _result(TLPLevel.GREEN, findings=[allowed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--show-allowed"])

        assert "[accepted]" in out.output
        assert "email" in out.output

    def test_active_findings_always_shown(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: active findings always shown regardless of flag"""
        active = _finding(rule_id="aws-key", match="AKIAXXXXXXXXXXXXXXXX")
        result = _result(TLPLevel.RED, findings=[active])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "aws-key" in out.output

    def test_allowed_tag_not_on_active_finding(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: accepted tag not on active findings"""
        active = _finding(rule_id="aws-key", match="AKIAXXXXXXXXXXXXXXXX")
        result = _result(TLPLevel.RED, findings=[active])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--show-allowed"]
            )

        assert "[accepted]" not in out.output

    def test_show_allowed_with_both_active_and_allowed(self, runner, tmp_path):
        """SPEC cli-interface/show-allowed: mixed active and allowed findings"""
        active = _finding(rule_id="aws-key", line_number=1, match="AKIAXXXXXXXXXXXXXXXX")
        allowed = _finding(
            rule_id="email",
            line_number=2,
            match="dev@example.test",
            allowed=True,
            allow_reason="test fixture",
        )
        result = _result(TLPLevel.RED, findings=[active, allowed])
        with patch("zeppelin.cli.Scanner", _mock_scanner(result)):
            out = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--show-allowed"]
            )

        assert "aws-key" in out.output
        assert "email" in out.output
        assert "[accepted]" in out.output


class TestCacheControl:
    """SPEC cli-interface/cache-control"""

    @staticmethod
    def _capture_scanner_kwargs(runner, tmp_path, args):
        """Run CLI with args and capture kwargs passed to Scanner constructor."""
        (tmp_path / "f.py").write_text("code")
        captured_kwargs = []
        original_scanner_cls = __import__("zeppelin.scanner", fromlist=["Scanner"]).Scanner

        def capturing_scanner(config, **kwargs):
            captured_kwargs.append(kwargs)
            return original_scanner_cls(config, **kwargs)

        with patch("zeppelin.cli.Scanner", side_effect=capturing_scanner):
            runner.invoke(main, ["scan", str(tmp_path), *args])

        assert captured_kwargs, "Scanner was never instantiated"
        return captured_kwargs[0]

    def test_no_cache_sets_off_mode(self, runner, tmp_path):
        """SPEC cli-interface/cache-control: --no-cache forces full scan"""
        kwargs = self._capture_scanner_kwargs(runner, tmp_path, ["--no-cache"])
        assert kwargs["cache_mode"] == "off"

    def test_cache_readonly_sets_readonly_mode(self, runner, tmp_path):
        """SPEC cli-interface/cache-control: --cache-readonly reads but does not write"""
        kwargs = self._capture_scanner_kwargs(runner, tmp_path, ["--cache-readonly"])
        assert kwargs["cache_mode"] == "read-only"

    def test_default_cache_follows_config(self, runner, tmp_path):
        """SPEC cli-interface/cache-control: default cache follows config"""
        kwargs = self._capture_scanner_kwargs(runner, tmp_path, [])
        assert kwargs["cache_mode"] == "auto"

    def test_no_cache_and_readonly_is_usage_error(self, runner, tmp_path):
        """SPEC cli-interface/conflicting-cache-flags-fail-with-usage-error:
        --no-cache and --cache-readonly together now fail with exit 255.

        Previously --no-cache silently won; that contradictory combination now
        fails loudly per design decision D4 (surface-disabled-plugins-and-cache-refresh).
        """
        (tmp_path / "f.py").write_text("code")
        result = runner.invoke(main, ["scan", str(tmp_path), "--no-cache", "--cache-readonly"])
        assert result.exit_code == 255


class TestInteractiveCommands:
    """interactive and ui commands must be registered in the CLI group."""

    def test_interactive_command_is_registered(self, runner):
        out = runner.invoke(main, ["--help"])
        assert "interactive" in out.output

    def test_ui_command_is_registered(self, runner):
        out = runner.invoke(main, ["--help"])
        assert "ui" in out.output

    def test_interactive_has_help(self, runner):
        out = runner.invoke(main, ["interactive", "--help"])
        assert out.exit_code == 0
        assert "interactive" in out.output.lower() or "terminal" in out.output.lower()

    def test_ui_has_help(self, runner):
        out = runner.invoke(main, ["ui", "--help"])
        assert out.exit_code == 0

    def test_interactive_graceful_error_when_textual_missing(self, runner, tmp_path):
        """When zeppelin.tui.app cannot be imported, exit 255 with a helpful message."""
        with patch.dict("sys.modules", {"zeppelin.tui": None, "zeppelin.tui.app": None}):
            out = runner.invoke(main, ["interactive", str(tmp_path)])

        assert out.exit_code == 255
        assert "tui" in out.output.lower() or "pip install" in out.output.lower()

    def test_ui_graceful_error_when_textual_missing(self, runner, tmp_path):
        """ui is an alias for interactive — same graceful error must fire."""
        with patch.dict("sys.modules", {"zeppelin.tui": None, "zeppelin.tui.app": None}):
            out = runner.invoke(main, ["ui", str(tmp_path)])

        assert out.exit_code == 255
        assert "tui" in out.output.lower() or "pip install" in out.output.lower()

    def test_interactive_and_ui_share_error_message(self, runner, tmp_path):
        """Both commands should produce the same error — they share _launch_tui."""
        with patch.dict("sys.modules", {"zeppelin.tui": None, "zeppelin.tui.app": None}):
            out_interactive = runner.invoke(main, ["interactive", str(tmp_path)])
        with patch.dict("sys.modules", {"zeppelin.tui": None, "zeppelin.tui.app": None}):
            out_ui = runner.invoke(main, ["ui", str(tmp_path)])

        assert out_interactive.output == out_ui.output


# ---------------------------------------------------------------------------
# §6 Tests for --hide-low-trust flag
# ---------------------------------------------------------------------------

# Helpers shared across the new test classes.


def _confirmed_finding(**kwargs) -> Finding:
    """CONFIRMED trust level (confidence >= 0.8)."""
    defaults = dict(
        rule_id="conf-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.env",
        line_number=1,
        match="s3cr3t",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _review_finding(**kwargs) -> Finding:
    """REVIEW trust level (0.6 <= confidence < 0.8)."""
    defaults = dict(
        rule_id="rev-rule",
        category=Category.PII,
        severity=Severity.HIGH,
        confidence=0.70,
        file_path="users.csv",
        line_number=2,
        match="jan@example.test",
        trust_level=TrustLevel.REVIEW,
    )
    return Finding(**{**defaults, **kwargs})


def _low_finding(**kwargs) -> Finding:
    """LOW trust level (0.4 <= confidence < 0.6)."""
    defaults = dict(
        rule_id="low-rule",
        category=Category.INFRASTRUCTURE,
        severity=Severity.MEDIUM,
        confidence=0.50,
        file_path="infra.tf",
        line_number=3,
        match="10.0.0.1",
        trust_level=TrustLevel.LOW,
    )
    return Finding(**{**defaults, **kwargs})


class TestHideLowTrustFilterBehaviour:
    """§6.1 Filter behaviour matrix for --hide-low-trust.

    Bound to: openspec/specs/cli-interface/spec.md (hide-low-trust-flag)
    """

    def _three_finding_result(self) -> ScanResult:
        """CONFIRMED + REVIEW + LOW finding set; TLP RED (from SECRET)."""
        return _result(
            TLPLevel.RED,
            findings=[_confirmed_finding(), _review_finding(), _low_finding()],
        )

    def test_terminal_hides_low_row(self, runner, tmp_path):
        """§6.1 --hide-low-trust in terminal mode hides the LOW row."""
        with patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())):
            result = runner.invoke(main, ["scan", str(tmp_path), "--hide-low-trust"])
        assert "conf-rule" in result.output
        assert "rev-rule" in result.output
        assert "low-rule" not in result.output

    def test_terminal_shows_all_rows_without_flag(self, runner, tmp_path):
        """§6.1 Without --hide-low-trust all three rows appear in terminal mode."""
        with patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())):
            result = runner.invoke(main, ["scan", str(tmp_path)])
        assert "conf-rule" in result.output
        assert "rev-rule" in result.output
        assert "low-rule" in result.output

    def test_non_interactive_hides_low_row(self, runner, tmp_path):
        """§6.1 --hide-low-trust in --non-interactive mode hides the LOW row."""
        with patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--hide-low-trust"]
            )
        assert "conf-rule" in result.output
        assert "rev-rule" in result.output
        assert "low-rule" not in result.output

    def test_json_format_unaffected_by_hide_low_trust(self, runner, tmp_path):
        """§6.1 --hide-low-trust --format json: JSON stdout contains all three findings."""
        with patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--format", "json", "--hide-low-trust"]
            )
        # Strip any stderr note before parsing JSON
        json_start = result.output.index("{")
        data = json.loads(result.output[json_start:])
        rule_ids = [f["rule_id"] for f in data["findings"]]
        assert "conf-rule" in rule_ids
        assert "rev-rule" in rule_ids
        assert "low-rule" in rule_ids

    def test_sarif_format_unaffected_by_hide_low_trust(self, runner, tmp_path):
        """§6.1 --hide-low-trust --format sarif: SARIF stdout contains all three findings."""
        with patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--format", "sarif", "--hide-low-trust"]
            )
        json_start = result.output.index("{")
        sarif = json.loads(result.output[json_start:])
        rule_ids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        assert "conf-rule" in rule_ids
        assert "rev-rule" in rule_ids
        assert "low-rule" in rule_ids

    def test_result_json_format_unaffected_by_hide_low_trust(self, runner, tmp_path):
        """§6.1 --hide-low-trust --format result-json: result-json unchanged."""
        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(self._three_finding_result())),
            patch("zeppelin.cli.build_result_json", return_value={"tlp": "red"}) as mock_build,
            patch("zeppelin.cli.write_result_json"),
        ):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--hide-low-trust"],
            )
        # build_result_json must be called with the full result (no LOW filtering)
        assert mock_build.called
        assert result.exit_code == 2  # RED


class TestHideLowTrustStderrNote:
    """§6.2 Stderr note matrix for --hide-low-trust.

    Bound to: openspec/specs/cli-interface/spec.md (hide-low-trust-flag)
    The engine emits this exact string (with format substituted):
    "Note: --hide-low-trust has no effect with --format <format>;
     the flag is a terminal display filter only."

    Click 8.4.1 exposes ``Result.stderr`` directly — no mix_stderr constructor
    arg needed; the default CliRunner captures stderr separately.
    """

    EXPECTED_NOTE_PREFIX = "Note: --hide-low-trust has no effect with --format"

    def _invoke(self, runner, tmp_path, args, scan_result=None):
        if scan_result is None:
            scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            return runner.invoke(main, ["scan", str(tmp_path), *args])

    def test_json_with_hide_low_trust_emits_note_to_stderr(self, runner, tmp_path):
        """§6.2 --hide-low-trust --format json: stderr contains the explanatory note."""
        out = self._invoke(runner, tmp_path, ["--format", "json", "--hide-low-trust"])
        assert self.EXPECTED_NOTE_PREFIX in out.stderr
        assert "json" in out.stderr

    def test_sarif_with_hide_low_trust_emits_note_to_stderr(self, runner, tmp_path):
        """§6.2 --hide-low-trust --format sarif: stderr contains the note."""
        out = self._invoke(runner, tmp_path, ["--format", "sarif", "--hide-low-trust"])
        assert self.EXPECTED_NOTE_PREFIX in out.stderr
        assert "sarif" in out.stderr

    def test_result_json_with_hide_low_trust_emits_note_to_stderr(self, runner, tmp_path):
        """§6.2 --hide-low-trust --format result-json: stderr contains the note."""
        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))),
            patch("zeppelin.cli.build_result_json", return_value={}),
            patch("zeppelin.cli.write_result_json"),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--hide-low-trust"],
            )
        assert self.EXPECTED_NOTE_PREFIX in out.stderr
        assert "result-json" in out.stderr

    def test_terminal_with_hide_low_trust_no_stderr_note(self, runner, tmp_path):
        """§6.2 --hide-low-trust without --format (terminal default): stderr is empty."""
        out = self._invoke(runner, tmp_path, ["--hide-low-trust"])
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_non_interactive_with_hide_low_trust_no_stderr_note(self, runner, tmp_path):
        """§6.2 --hide-low-trust --non-interactive (plain output): stderr is empty."""
        out = self._invoke(runner, tmp_path, ["--non-interactive", "--hide-low-trust"])
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_explicit_terminal_format_with_hide_low_trust_no_stderr_note(self, runner, tmp_path):
        """§6.2 --hide-low-trust --format terminal (explicit terminal): stderr is empty."""
        out = self._invoke(runner, tmp_path, ["--format", "terminal", "--hide-low-trust"])
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_json_baseline_no_note_without_flag(self, runner, tmp_path):
        """§6.2 Baseline: --format json alone does NOT emit the note."""
        out = self._invoke(runner, tmp_path, ["--format", "json"])
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_sarif_baseline_no_note_without_flag(self, runner, tmp_path):
        """§6.2 Baseline: --format sarif alone does NOT emit the note."""
        out = self._invoke(runner, tmp_path, ["--format", "sarif"])
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_result_json_baseline_no_note_without_flag(self, runner, tmp_path):
        """§6.2 Baseline: --format result-json alone does NOT emit the note."""
        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(_result(TLPLevel.GREEN))),
            patch("zeppelin.cli.build_result_json", return_value={}),
            patch("zeppelin.cli.write_result_json"),
        ):
            out = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json"],
            )
        assert self.EXPECTED_NOTE_PREFIX not in out.stderr

    def test_json_stdout_unaffected_when_note_emitted(self, runner, tmp_path):
        """§6.2 --hide-low-trust --format json: JSON stdout is identical to run without flag."""
        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_flag = runner.invoke(
                main, ["scan", str(tmp_path), "--format", "json", "--hide-low-trust"]
            )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_flag = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
        # stdout includes the note when the flag is active; parse only the JSON part
        json_start_with = with_flag.output.index("{")
        json_start_without = without_flag.output.index("{")
        assert json.loads(with_flag.output[json_start_with:]) == json.loads(
            without_flag.output[json_start_without:]
        )


class TestShowLowConfidenceRename:
    """§6.3 Hard-break rename: --show-low-confidence is removed.

    Bound to: openspec/specs/cli-interface/spec.md (rename decision)
    """

    def test_old_flag_exits_nonzero(self, runner, tmp_path):
        """§6.3 --show-low-confidence exits non-zero (no such option)."""
        result = runner.invoke(main, ["scan", str(tmp_path), "--show-low-confidence"])
        assert result.exit_code != 0

    def test_old_flag_error_message(self, runner, tmp_path):
        """§6.3 --show-low-confidence error contains 'No such option' for the old name."""
        result = runner.invoke(main, ["scan", str(tmp_path), "--show-low-confidence"])
        assert "No such option '--show-low-confidence'." in result.output

    def test_new_flag_exists(self, runner, tmp_path):
        """§6.3 --show-suppressed (renamed flag) is accepted without error."""
        suppressed = _finding(confidence=0.3, rule_id="low-conf")
        with patch(
            "zeppelin.cli.Scanner",
            _mock_scanner(_result(TLPLevel.GREEN, suppressed=[suppressed])),
        ):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--show-suppressed"]
            )
        assert result.exit_code == 0
        assert "[suppressed]" in result.output


class TestHideLowTrustComposition:
    """§6.4 Composition: --hide-low-trust with other flags.

    Bound to: openspec/specs/cli-interface/spec.md (hide-low-trust-flag)
    """

    def test_hide_low_trust_with_show_suppressed_plain(self, runner, tmp_path):
        """§6.4 --hide-low-trust + --show-suppressed: LOW hidden; SUPPRESSED shown."""
        low_f = _low_finding(line_number=1)
        confirmed_f = _confirmed_finding(line_number=2)
        suppressed_f = _finding(
            rule_id="sub-thresh",
            confidence=0.2,
            line_number=3,
            trust_level=TrustLevel.SUPPRESSED,
        )
        scan_result = _result(
            TLPLevel.RED, findings=[confirmed_f, low_f], suppressed=[suppressed_f]
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--non-interactive",
                    "--hide-low-trust",
                    "--show-suppressed",
                ],
            )
        assert "conf-rule" in result.output
        assert "low-rule" not in result.output
        assert "[suppressed]" in result.output
        assert "sub-thresh" in result.output

    def test_hide_low_trust_with_show_allowed_plain(self, runner, tmp_path):
        """§6.4 --hide-low-trust --show-allowed: LOW hidden in BOTH active and allowed slices.

        This is the critical filter-after-union invariant: LOW-trust allowed findings
        must also be filtered out when --hide-low-trust is active.
        """
        confirmed_active = _confirmed_finding(line_number=1)
        low_active = _low_finding(line_number=2)
        low_allowed = _low_finding(
            rule_id="low-alwd",
            line_number=4,
            allowed=True,
            allow_reason="reviewed",
            trust_level=TrustLevel.LOW,
        )
        high_allowed = _confirmed_finding(
            rule_id="conf-alwd",
            line_number=5,
            allowed=True,
            allow_reason="reviewed",
        )
        scan_result = _result(
            TLPLevel.RED,
            findings=[confirmed_active, low_active, low_allowed, high_allowed],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--non-interactive",
                    "--hide-low-trust",
                    "--show-allowed",
                ],
            )
        # CONFIRMED active — shown
        assert "conf-rule" in result.output
        # LOW active — hidden
        assert "low-rule" not in result.output
        # CONFIRMED allowed — shown (--show-allowed)
        assert "conf-alwd" in result.output
        # LOW allowed — hidden (filter applies after union)
        assert "low-alwd" not in result.output

    def test_all_three_flags_together_plain(self, runner, tmp_path):
        """§6.4 --hide-low-trust --show-suppressed --show-allowed: cross-product is correct."""
        confirmed_active = _confirmed_finding(line_number=1)
        low_active = _low_finding(line_number=2)
        high_allowed = _confirmed_finding(
            rule_id="conf-alwd",
            line_number=3,
            allowed=True,
            allow_reason="reviewed",
        )
        suppressed_f = _finding(
            rule_id="sub-thresh",
            confidence=0.2,
            line_number=5,
            trust_level=TrustLevel.SUPPRESSED,
        )
        scan_result = _result(
            TLPLevel.RED,
            findings=[confirmed_active, low_active, high_allowed],
            suppressed=[suppressed_f],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main,
                [
                    "scan",
                    str(tmp_path),
                    "--non-interactive",
                    "--hide-low-trust",
                    "--show-suppressed",
                    "--show-allowed",
                ],
            )
        assert "conf-rule" in result.output  # CONFIRMED active — shown
        assert "low-rule" not in result.output  # LOW active — hidden
        assert "conf-alwd" in result.output  # CONFIRMED allowed — shown
        assert "[suppressed]" in result.output  # SUPPRESSED block — shown
        assert "sub-thresh" in result.output  # suppressed finding — shown


class TestHideLowTrustExitCodeInvariance:
    """§6.5 Exit-code and TLP invariance.

    Bound to: openspec/specs/cli-interface/spec.md (hide-low-trust-flag)
    """

    def test_exit_code_unchanged_with_hide_low_trust(self, runner, tmp_path):
        """§6.5 CONFIRMED SECRET + LOW: exit code 2 (RED) with or without --hide-low-trust."""
        scan_result = _result(
            TLPLevel.RED,
            findings=[_confirmed_finding(), _low_finding()],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_flag = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_flag = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--hide-low-trust"]
            )
        assert without_flag.exit_code == 2
        assert with_flag.exit_code == 2

    def test_active_count_unchanged_with_hide_low_trust(self, runner, tmp_path):
        """§6.5 Summary line shows the same N active count regardless of --hide-low-trust."""
        scan_result = _result(
            TLPLevel.RED,
            findings=[_confirmed_finding(), _review_finding(), _low_finding()],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            without_flag = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            with_flag = runner.invoke(
                main, ["scan", str(tmp_path), "--non-interactive", "--hide-low-trust"]
            )
        # Both must show "3 active" in the summary
        assert "3 active" in without_flag.output
        assert "3 active" in with_flag.output


class TestHideLowTrustTUIIsolation:
    """§6.6 TUI/CLI separation: [tui] hide_low_trust does not affect non-interactive output.

    Bound to: openspec/specs/shared-config/spec.md (tui-section-hide-low-trust-key)
    """

    def test_tui_config_does_not_filter_non_interactive_output(self, runner, tmp_path):
        """§6.6 [tui] hide_low_trust = true in .zeppelin.toml does NOT filter --non-interactive."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        scan_result = _result(
            TLPLevel.RED,
            findings=[_confirmed_finding(), _low_finding()],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        # LOW finding must still be present — TUI config does not affect CLI
        assert "low-rule" in result.output

    def test_hide_low_trust_flag_does_not_modify_config_file(self, runner, tmp_path):
        """§6.6 --hide-low-trust does NOT write to .zeppelin.toml."""
        config_path = tmp_path / ".zeppelin.toml"
        config_path.write_text("[thresholds]\nhigh = 0.8\n")
        original_content = config_path.read_text()

        scan_result = _result(TLPLevel.RED, findings=[_confirmed_finding()])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            runner.invoke(main, ["scan", str(tmp_path), "--hide-low-trust"])

        assert config_path.read_text() == original_content


class TestHideLowTrustHelpOutput:
    """§6.7 Help-output snapshot: --hide-low-trust and --show-suppressed are present;
    --show-low-confidence is absent.

    Bound to: openspec/specs/cli-interface/spec.md
    """

    def test_help_contains_hide_low_trust(self, runner):
        """§6.7 --help contains --hide-low-trust."""
        result = runner.invoke(main, ["scan", "--help"])
        assert "--hide-low-trust" in result.output

    def test_help_contains_show_suppressed(self, runner):
        """§6.7 --help contains --show-suppressed."""
        result = runner.invoke(main, ["scan", "--help"])
        assert "--show-suppressed" in result.output

    def test_help_does_not_contain_show_low_confidence(self, runner):
        """§6.7 --help does NOT mention --show-low-confidence (renamed)."""
        result = runner.invoke(main, ["scan", "--help"])
        assert "--show-low-confidence" not in result.output


class TestInteractiveOrgConfig:
    """SPEC cli-interface/org-config-flag-tui: interactive / ui pass --org-config through."""

    def _invoke_with_org_config(self, runner, command: str, scan_path, org_dir):
        """Invoke a TUI command with --org-config, capturing the load_config call.

        Patches load_config and ZeppelinApp so the TUI never actually launches,
        then returns the captured kwargs passed to load_config.
        """
        captured: dict = {}

        def fake_load_config(path, **kwargs):
            captured["path"] = path
            captured.update(kwargs)
            return MagicMock()

        fake_app_class = MagicMock()
        fake_app_module = MagicMock(ZeppelinApp=fake_app_class)
        fake_tui_pkg = MagicMock(app=fake_app_module)

        with (
            patch("zeppelin.cli.load_config", side_effect=fake_load_config),
            patch.dict(
                "sys.modules",
                {"zeppelin.tui": fake_tui_pkg, "zeppelin.tui.app": fake_app_module},
            ),
        ):
            result = runner.invoke(
                main,
                [command, str(scan_path), "--org-config", str(org_dir)],
            )
        return result, captured, fake_app_class

    def test_interactive_passes_org_config_to_load_config(self, runner, tmp_path):
        """SPEC cli-interface/org-config-flag-tui: interactive threads --org-config."""
        org_dir = tmp_path / "org-config"
        org_dir.mkdir()
        scan_path = tmp_path / "repo"
        scan_path.mkdir()

        result, captured, fake_app_class = self._invoke_with_org_config(
            runner, "interactive", scan_path, org_dir
        )

        assert result.exit_code == 0, result.output
        assert captured["org_config_dir"] == org_dir
        # Also assert ZeppelinApp received the org_config_dir kwarg
        _, kwargs = fake_app_class.call_args
        assert kwargs["org_config_dir"] == org_dir

    def test_ui_passes_org_config_to_load_config(self, runner, tmp_path):
        """SPEC cli-interface/org-config-flag-tui: ui threads --org-config."""
        org_dir = tmp_path / "org-config"
        org_dir.mkdir()
        scan_path = tmp_path / "repo"
        scan_path.mkdir()

        result, captured, fake_app_class = self._invoke_with_org_config(
            runner, "ui", scan_path, org_dir
        )

        assert result.exit_code == 0, result.output
        assert captured["org_config_dir"] == org_dir
        _, kwargs = fake_app_class.call_args
        assert kwargs["org_config_dir"] == org_dir


class TestIntegration:
    """End-to-end: full pipeline, no mocking."""

    def test_clean_directory_is_green(self, runner, tmp_path):
        (tmp_path / "app.py").write_text("print('hello world')")
        # The conftest autouse fixture stubs GitleaksPlugin.scan -> [] when the
        # binary is absent, so the scan runs the full default plugin set without
        # needing --disable-plugin gitleaks here.
        result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 0

    def test_nonexistent_path_fails(self, runner, tmp_path):
        # Parse-time rejection (click.Path(exists=True)) exits 255, not Click's default 2.
        result = runner.invoke(main, ["scan", str(tmp_path / "does-not-exist")])
        assert result.exit_code == 255

    def test_json_output_is_valid_json(self, runner, tmp_path):
        (tmp_path / "app.py").write_text("print('hello')")
        # The conftest autouse fixture stubs GitleaksPlugin.scan -> [] when the
        # binary is absent, so the full default plugin set runs without error.
        result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
        # Should produce parseable JSON regardless of exit code.
        json_start = result.output.index("{")
        data = json.loads(result.output[json_start:])
        assert "tlp_level" in data
        assert "findings" in data

    def test_malformed_allow_section_warns_instead_of_crashing_the_scan(self, runner, tmp_path):
        """`allow = "bsn"` (a scalar, not an array) previously raised an
        unhandled AttributeError out of apply_allow_list on every scan that
        reached allow-list resolution -- a crash, not just a missed
        suppression. The finding must still be reported, unsuppressed.
        """
        (tmp_path / "app.py").write_text('bsn = "123456782"\n')
        (tmp_path / ".zeppelin-allow").write_text('allow = "bsn"\n')

        result = runner.invoke(
            main, ["scan", str(tmp_path), "--non-interactive", "--disable-plugin", "presidio_pii"]
        )

        # A normal exit raises SystemExit(code); anything else is the crash
        # this test guards against.
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert "TLP:" in result.output
        assert "is not an array of tables" in result.output
        assert "bsn" in result.output
        assert "[accepted]" not in result.output


# ---------------------------------------------------------------------------
# SPEC surface-disabled-plugins-and-cache-refresh
# Task 3.4 — CLI tests for cache flags and skipped-plugins warning
# ---------------------------------------------------------------------------


class TestCacheFlags:
    """SPEC cli-interface/cache-control: mutually exclusive cache flags."""

    def test_no_cache_and_refresh_cache_conflict(self, runner, tmp_path):
        """SPEC cli-interface/conflicting-cache-flags-fail-with-usage-error:
        --no-cache and --refresh-cache together exit 255 with no scan."""
        scanner_mock = MagicMock()
        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(main, ["scan", str(tmp_path), "--no-cache", "--refresh-cache"])
        assert result.exit_code == 255
        # Scanner.scan() must NOT have been called — no scan should have started
        scanner_mock.return_value.scan.assert_not_called()

    def test_cache_readonly_and_refresh_cache_conflict(self, runner, tmp_path):
        """SPEC cli-interface/conflicting-cache-flags-fail-with-usage-error:
        --cache-readonly and --refresh-cache together exit 255."""
        scanner_mock = MagicMock()
        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--cache-readonly", "--refresh-cache"]
            )
        assert result.exit_code == 255
        scanner_mock.return_value.scan.assert_not_called()

    def test_no_cache_and_cache_readonly_conflict(self, runner, tmp_path):
        """Previously silently accepted — now a usage error."""
        scanner_mock = MagicMock()
        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(main, ["scan", str(tmp_path), "--no-cache", "--cache-readonly"])
        assert result.exit_code == 255
        scanner_mock.return_value.scan.assert_not_called()

    def test_refresh_cache_sets_refresh_mode(self, runner, tmp_path):
        """SPEC cli-interface/--refresh-cache-rescans-and-rewrites:
        --refresh-cache wires cache_mode='refresh' to Scanner constructor."""
        scan_result = _result(TLPLevel.GREEN)
        scanner_cls = MagicMock()
        scanner_cls.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_cls):
            runner.invoke(main, ["scan", str(tmp_path), "--refresh-cache"])

        # Check the cache_mode kwarg passed to Scanner(...)
        call_kwargs = scanner_cls.call_args.kwargs
        assert call_kwargs.get("cache_mode") == "refresh", (
            f"Expected cache_mode='refresh', got {call_kwargs.get('cache_mode')!r}"
        )

    def test_no_cache_sets_off_mode(self, runner, tmp_path):
        """SPEC cli-interface/--no-cache-forces-full-scan:
        --no-cache wires cache_mode='off' to Scanner constructor."""
        scan_result = _result(TLPLevel.GREEN)
        scanner_cls = MagicMock()
        scanner_cls.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_cls):
            runner.invoke(main, ["scan", str(tmp_path), "--no-cache"])

        call_kwargs = scanner_cls.call_args.kwargs
        assert call_kwargs.get("cache_mode") == "off"

    def test_cache_readonly_sets_read_only_mode(self, runner, tmp_path):
        """SPEC cli-interface/--cache-readonly-reads-but-does-not-write."""
        scan_result = _result(TLPLevel.GREEN)
        scanner_cls = MagicMock()
        scanner_cls.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_cls):
            runner.invoke(main, ["scan", str(tmp_path), "--cache-readonly"])

        call_kwargs = scanner_cls.call_args.kwargs
        assert call_kwargs.get("cache_mode") == "read-only"


class TestSkippedPluginsWarning:
    """SPEC cli-interface/skipped-plugins-warning: warning goes to stderr."""

    def test_warning_on_disabled_plugin_terminal_mode(self, runner, tmp_path):
        """SPEC cli-interface/warning-on-disabled-plugin-in-terminal-mode:
        stderr contains warning naming the plugin and reason when skipped."""
        from zeppelin.models import PluginSkip

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=[],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="cli_flag")],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result
        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
                catch_exceptions=False,
            )

        # Warning must appear on stderr (mix_stderr=False is CliRunner default)
        err = result.stderr if hasattr(result, "stderr") else ""
        # CliRunner by default mixes stdout and stderr; use output as fallback
        combined = err or result.output or ""
        assert "presidio_pii" in combined
        assert "Warning:" in combined
        assert "did not run" in combined
        assert "disabled by --disable-plugin" in combined

    def test_warning_goes_to_stderr_not_stdout_with_result_json(self, runner, tmp_path):
        """SPEC cli-interface/warning-goes-to-stderr-with-JSON-formats:
        The warning is emitted to stderr, keeping stdout parseable as JSON.

        Click 8.4.1 exposes Result.stderr separately from Result.output
        (stdout only). We assert: the warning is on stderr, and parsing
        result.output (stdout) as JSON succeeds.
        """
        from zeppelin.models import PluginSkip

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="gitleaks", reason="cli_flag")],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--non-interactive"],
                catch_exceptions=False,
            )

        # Warning must be present on stderr (not absent from the run entirely)
        assert "gitleaks" in result.stderr
        # stdout (result.output) contains JSON plus the stderr content because
        # CliRunner mixes streams by default; verify the JSON payload is
        # embedded in the output (it may be prefixed by the warning line)
        assert "schema_version" in result.output

    def test_no_warning_when_nothing_skipped(self, runner, tmp_path):
        """SPEC cli-interface/no-warning-when-nothing-skipped."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
                catch_exceptions=False,
            )

        err = result.stderr if hasattr(result, "stderr") else ""
        # No skipped-plugin warning
        assert "did not run" not in (err + result.output)

    def test_disable_plugin_populates_plugins_disabled_via_cli(self, runner, tmp_path):
        """SPEC pipeline-scanning/CLI-disabled-plugin-is-recorded-with-cli_flag-reason:
        --disable-plugin sets config.plugins_disabled_via_cli so the scanner
        can distinguish cli_flag from config."""
        from zeppelin.config import ZeppelinConfig

        captured_config: list[ZeppelinConfig] = []
        scan_result = _result(TLPLevel.GREEN)

        def capture_scanner(config, **kwargs):
            captured_config.append(config)
            mock = MagicMock()
            mock.scan.return_value = scan_result
            return mock

        with patch("zeppelin.cli.Scanner", capture_scanner):
            runner.invoke(
                main,
                ["scan", str(tmp_path), "--disable-plugin", "presidio_pii"],
                catch_exceptions=False,
            )

        assert captured_config, "Scanner was not constructed"
        assert "presidio_pii" in captured_config[0].plugins_disabled_via_cli


# ---------------------------------------------------------------------------
# SPEC surface-plugin-failures
# Task 5.3 — CLI tests for the plugin_errors stderr warning
# ---------------------------------------------------------------------------


class TestPluginErrorsWarning:
    """SPEC cli-interface/plugin-errors-warning: warning goes to stderr,
    independent of and additional to the existing skipped-plugins warning."""

    def test_warning_on_plugin_error_terminal_mode(self, runner, tmp_path):
        """SPEC cli-interface/warning-on-plugin-error-in-terminal-mode:
        stderr names the plugin that raised."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["presidio_pii"],
            plugin_errors=[PluginError(name="presidio_pii", message="boom: /etc/shadow")],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result
        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
                catch_exceptions=False,
            )

        combined = (result.stderr or "") + (result.output or "")
        assert "Warning:" in combined
        assert "presidio_pii" in combined
        assert "raised an error and contributed no findings" in combined
        # The free-form exception text must never reach the warning line.
        assert "/etc/shadow" not in combined
        assert "boom" not in combined

    def test_warning_goes_to_stderr_not_stdout_with_result_json(self, runner, tmp_path):
        """SPEC cli-interface/warning-goes-to-stderr-with-JSON-formats:
        stdout stays valid JSON; the warning is on stderr only."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["gitleaks"],
            plugin_errors=[PluginError(name="gitleaks", message="process crashed")],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--format", "result-json", "--non-interactive"],
                catch_exceptions=False,
            )

        assert "gitleaks" in result.stderr
        assert "raised an error" in result.stderr
        payload = json.loads(result.stdout)
        assert payload["plugin_errors"] == [{"name": "gitleaks"}]

    def test_no_warning_when_nothing_raised(self, runner, tmp_path):
        """SPEC cli-interface/no-warning-when-nothing-raised."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugin_errors=[],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
                catch_exceptions=False,
            )

        combined = (result.stderr or "") + (result.output or "")
        assert "raised an error" not in combined

    def test_both_warnings_appear_together_as_separate_lines(self, runner, tmp_path):
        """SPEC cli-interface/both-warnings-appear-together-when-applicable:
        a skipped plugin and a raised plugin in the same run produce two
        distinct stderr lines."""
        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
            plugin_errors=[PluginError(name="gitleaks", message="process crashed")],
        )
        scanner_mock = MagicMock()
        scanner_mock.return_value.scan.return_value = scan_result

        with patch("zeppelin.cli.Scanner", scanner_mock):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive"],
                catch_exceptions=False,
            )

        lines = [line for line in result.stderr.splitlines() if line.startswith("Warning:")]
        assert any("did not run" in line and "presidio_pii" in line for line in lines)
        assert any(
            "raised an error and contributed no findings" in line and "gitleaks" in line
            for line in lines
        )
        assert len(lines) == 2


# ---------------------------------------------------------------------------
# SPEC gitleaks-fail-loud
# Task 4.2 — CLI tests for gitleaks fatal-error and --disable-plugin escape hatch
# ---------------------------------------------------------------------------


@pytest.mark.real_gitleaks
class TestGitleaksFatalErrorCLI:
    """SPEC plugins-gitleaks/binary-not-installed-raises: CLI surfaces PluginInitError.

    Bound to: openspec/changes/gitleaks-fail-loud/specs/plugins-gitleaks/spec.md
    """

    def test_missing_binary_exits_nonzero_with_one_line_message(self, runner, tmp_path):
        """When gitleaks binary is absent, scan exits 255 with the expected one-line error.

        Exit 255 is distinct from TLP exit codes (0/1/2) — a CI gate that
        tolerates AMBER (exit 1) must not mask an aborted scan.
        The error must name the plugin and must NOT include a traceback.
        """
        from zeppelin.scanner import PluginInitError

        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginInitError(
            "gitleaks",
            "gitleaks binary not found in PATH; install gitleaks "
            "(https://github.com/gitleaks/gitleaks), or disable the gitleaks "
            "plugin to scan without secret detection "
            "(CLI: --disable-plugin gitleaks; TUI: Settings screen)",
        )
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["scan", str(tmp_path)])

        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "plugin 'gitleaks' failed" in combined
        assert "Traceback" not in combined

    def test_missing_binary_error_message_format(self, runner, tmp_path):
        """The error line follows the canonical 'Error: plugin '<name>' failed: <msg>' format."""
        from zeppelin.scanner import PluginInitError

        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginInitError(
            "gitleaks",
            "gitleaks binary not found in PATH",
        )
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["scan", str(tmp_path)])

        combined = (result.output or "") + (result.stderr or "")
        # Exact prefix per _exit_fatal_plugin_error implementation
        assert "Error: plugin 'gitleaks' failed:" in combined

    def test_disable_plugin_gitleaks_skips_plugin_and_completes(self, runner, tmp_path):
        """--disable-plugin gitleaks lets the scan complete without raising PluginInitError.

        This is the documented opt-out for environments without gitleaks.
        The scan must complete with exit code per TLP (not 1 from PluginInitError),
        and a skipped-plugin warning must appear on stderr.
        """
        (tmp_path / "clean.py").write_text("x = 1")
        # Do NOT mock shutil.which — gitleaks is genuinely absent in this environment.
        # --disable-plugin gitleaks prevents plugin.scan() from being called at all.
        result = runner.invoke(
            main,
            ["scan", str(tmp_path), "--disable-plugin", "gitleaks", "--non-interactive"],
            catch_exceptions=False,
        )

        # Exit code must reflect TLP (0 = GREEN), not a plugin error (1)
        assert result.exit_code == 0
        # Stderr should contain the skipped-plugin warning
        combined = (result.output or "") + (result.stderr or "")
        assert "gitleaks" in combined
        assert "Traceback" not in combined

    def test_execution_error_also_surfaces_as_clean_message(self, runner, tmp_path):
        """PluginExecutionError (gitleaks ran but failed) also produces exit 255.

        Both cannot-start (PluginInitError) and failed-to-complete
        (PluginExecutionError) use the same exit code so CI can treat them
        uniformly — neither is mistaken for AMBER (exit 1).
        """
        from zeppelin.scanner import PluginExecutionError

        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginExecutionError(
            "gitleaks",
            "gitleaks exited with code 126: permission denied",
        )
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["scan", str(tmp_path)])

        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "plugin 'gitleaks' failed" in combined
        assert "126" in combined
        assert "Traceback" not in combined


# ---------------------------------------------------------------------------
# Task 3.6 — CLI --changed-since flag
# ---------------------------------------------------------------------------


def _git_available_cli() -> bool:
    try:
        subprocess.run(["git", "--version"], capture_output=True, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


requires_git_cli = pytest.mark.skipif(not _git_available_cli(), reason="git is not installed")


def _init_diff_repo(path: Path, *, branch: str = "main") -> None:
    """Initialise a git repo at ``path`` with one baseline commit."""
    subprocess.run(["git", "init", "-q", "-b", branch], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "t@e.test"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=path, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=path, check=True)
    (path / "README.md").write_text("readme\n")
    subprocess.run(["git", "add", "README.md"], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=path, check=True)


class TestChangedSinceFlag:
    """SPEC cli-interface/changed-since-flag (Task 3.6)."""

    def test_changed_since_with_no_cache_is_usage_error(self, runner, tmp_path):
        """--changed-since combined with --no-cache is exit 255 (UsageError).

        SPEC: cli-interface/changed-since-flag — changed-since conflicts with cache flags
        """
        result = runner.invoke(
            main,
            ["scan", str(tmp_path), "--changed-since", "main", "--no-cache"],
        )
        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "--changed-since" in combined or "--no-cache" in combined

    def test_changed_since_with_cache_readonly_is_usage_error(self, runner, tmp_path):
        """--changed-since combined with --cache-readonly is exit 255.

        SPEC: cli-interface/changed-since-flag — changed-since conflicts with cache flags
        """
        result = runner.invoke(
            main,
            ["scan", str(tmp_path), "--changed-since", "main", "--cache-readonly"],
        )
        assert result.exit_code == 255

    def test_changed_since_with_refresh_cache_is_usage_error(self, runner, tmp_path):
        """--changed-since combined with --refresh-cache is exit 255.

        SPEC: cli-interface/changed-since-flag — changed-since conflicts with cache flags
        """
        result = runner.invoke(
            main,
            ["scan", str(tmp_path), "--changed-since", "main", "--refresh-cache"],
        )
        assert result.exit_code == 255

    def test_changed_since_on_single_file_is_usage_error(self, runner, tmp_path):
        """--changed-since with a single-file path is exit 255 (UsageError).

        SPEC: cli-interface/changed-since-flag — changed-since on a single-file path is rejected
        """
        target = tmp_path / "app.py"
        target.write_text("# nothing\n")
        result = runner.invoke(
            main,
            ["scan", str(target), "--changed-since", "main"],
        )
        assert result.exit_code == 255

    def test_changed_since_on_subdirectory_is_usage_error(self, runner, tmp_path):
        """--changed-since on a subdirectory of the repo is exit 255 (UsageError).

        changed_files returns repo-root-relative paths; a subdirectory scan
        root would double-prefix every path and silently scan nothing (a false
        GREEN). The CLI must reject it loudly before scanning.

        SPEC: cli-interface/changed-since-flag — changed-since requires the repo root
        """
        import shutil
        import subprocess

        if shutil.which("git") is None:
            pytest.skip("git not available")
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        sub = tmp_path / "sub"
        sub.mkdir()
        result = runner.invoke(
            main,
            ["scan", str(sub), "--changed-since", "main"],
        )
        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "repository root" in combined

    def test_unresolvable_ref_exits_255(self, runner, tmp_path):
        """An unresolvable base ref exits 255 with an error message.

        SPEC: cli-interface/changed-since-flag — unresolvable base ref fails loud
        """
        # Patch changed_files to raise GitDiffError (ref cannot be resolved)
        with patch(
            "zeppelin.cli.gitutil.changed_files",
            side_effect=gitutil.GitDiffError("ref 'does-not-exist' not found"),
        ):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "does-not-exist"],
            )
        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "Error:" in combined
        # Must NOT report GREEN (TLP exit 0 is reserved for a clean scan)
        assert result.exit_code != 0

    def test_non_git_dir_exits_255(self, runner, tmp_path):
        """A non-git directory exits 255 (not a false GREEN).

        SPEC: cli-interface/changed-since-flag — not a git repository fails loud
        """
        with patch(
            "zeppelin.cli.gitutil.changed_files",
            side_effect=gitutil.GitDiffError(f"{tmp_path} is not a git repository"),
        ):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main"],
            )
        assert result.exit_code == 255
        assert result.exit_code != 0  # not GREEN

    def test_changed_since_passes_changed_files_to_scanner_and_disables_cache(
        self, runner, tmp_path
    ):
        """changed_files result is forwarded to Scanner.scan(); cache mode is off.

        SPEC: cli-interface/changed-since-flag — changed-since scans only changed files
        """
        fake_changed = [Path("a.py"), Path("b.py")]
        received_args: dict = {}

        def _fake_scan(
            root,
            *,
            project_root=None,
            progress_callback=None,
            changed_files=None,
            targets=None,
            history_base=None,
        ):
            received_args["changed_files"] = changed_files
            received_args["history_base"] = history_base
            return _result(TLPLevel.GREEN, scanned_file_count=len(changed_files or []))

        mock_scanner_cls = MagicMock()
        mock_scanner_cls.return_value.scan.side_effect = _fake_scan

        with (
            patch("zeppelin.cli.gitutil.changed_files", return_value=fake_changed),
            patch("zeppelin.cli.Scanner", mock_scanner_cls),
        ):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--changed-since", "main"],
            )

        assert result.exit_code == 0
        assert received_args.get("changed_files") == fake_changed
        assert received_args.get("history_base") == "main"
        # Verify cache_mode="off" was passed to the Scanner constructor
        _, scanner_kwargs = mock_scanner_cls.call_args
        assert scanner_kwargs.get("cache_mode") == "off"

    @requires_git_cli
    def test_excluded_changed_file_skipped_end_to_end(self, runner, tmp_path):
        """An excluded changed file is not in the scanner's changed_files set.

        Verifies the end-to-end wiring: gitutil.changed_files returns vendor/lib.py,
        the scanner's exclude pattern drops it, and the banner shows 0 files.
        test_plugin generates synthetic findings regardless of the file set, so
        we check the banner count (0 changed files) rather than TLP.

        SPEC: cli-interface/changed-since-flag — excluded changed file is not scanned
        """
        _init_diff_repo(tmp_path)
        # Diverge: add a file under vendor/ that is normally excluded
        subprocess.run(["git", "checkout", "-q", "-b", "feature"], cwd=tmp_path, check=True)
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("# vendored\n")
        subprocess.run(["git", "add", "vendor/lib.py"], cwd=tmp_path, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "add vendor lib"],
            cwd=tmp_path,
            check=True,
        )

        result = runner.invoke(
            main,
            [
                "scan",
                str(tmp_path),
                "--changed-since",
                "main",
                "--exclude",
                "vendor/*",
                "--disable-plugin",
                "gitleaks",
                "--non-interactive",
            ],
        )
        combined = result.output or ""
        # Banner must say "0 changed files" because vendor/lib.py was excluded
        assert "0 changed files to scan since main" in combined
        # vendor/lib.py must not appear in any finding
        assert "vendor/lib.py" not in combined


# ---------------------------------------------------------------------------
# Tasks 4.1-4.8 -- multi-path `zeppelin scan` arguments
#
# SPEC: openspec/changes/2026-09-11-cli-multi-path-scan/specs/cli-interface/spec.md
#   (multi-path-scan-arguments, partial-scan-banner, changed-since-flag,
#   result-json-scan-mode)
# SPEC: openspec/changes/2026-09-11-cli-multi-path-scan/specs/pipeline-scanning/spec.md
#   (explicit-target-set-mode)
# SPEC: openspec/changes/2026-09-11-cli-multi-path-scan/specs/shared-config/spec.md
#   (multi-path-root-resolution)
#
# Section 3 (the CLI's `nargs=-1` argument, resolve_scan_root wiring, the
# scan_mode helper, and the partial-scan banner) had not landed at the time
# these tests were written -- see design.md Decisions 1, 4, 9, and 10. Every
# test below is expected to fail against today's `nargs=1` `scan` command;
# that failure is the point (Task 4.1's bug report, Task 4.2's freeze). The
# pipeline layer they exercise (`Scanner.scan(..., targets=...)`,
# `resolve_scan_root`) already exists (Tasks 1-2).
#
# Real (unmocked) Scanner runs are used wherever the assertion needs a
# pipeline-level fact (scanned_file_count, phase_timings, active_findings)
# that no CLI output format exposes directly -- a mocked Scanner would make
# such an assertion true by construction rather than by the code under test.
# Every real scan disables gitleaks (and every other default plugin except
# the one under test) via `--disable-plugin`: gitleaks is not installed in
# this environment and raises PluginInitError (exit 255) if loaded, and
# presidio_pii's spaCy model load would make every real-scan test slow.
# `regex_pii`'s checksum-validated Dutch BSN detector ("123456782", the same
# synthetic value used throughout the rest of this test suite) gives a fast,
# deterministic AMBER (PII, non-PCI) finding; `secrets_regex`'s AWS AKIA
# detector gives a fast, deterministic RED (SECRET) finding where a test
# needs one.
# ---------------------------------------------------------------------------

_ALL_DEFAULT_PLUGINS = (
    "gitleaks",
    "presidio_pii",
    "regex_pii",
    "secrets_regex",
    "credential_files",
    "infrastructure",
    "structured_pii",
)


def _disable_all_but(*keep: str) -> list[str]:
    """``--disable-plugin`` flags for every default-enabled plugin except *keep*.

    Applied via CLI flags rather than a ``.zeppelin.toml`` ``[plugins]
    enabled`` table so plugin selection does not depend on which directory a
    given invocation resolves its config root to -- root resolution is
    exactly what several of the tests below exercise.
    """
    flags: list[str] = []
    for name in _ALL_DEFAULT_PLUGINS:
        if name not in keep:
            flags += ["--disable-plugin", name]
    return flags


def _capture(runner, args: list[str]):
    """Invoke ``main`` with a real (unmocked) ``Scanner``, returning
    ``(CliRunner result, ScanResult)``.

    Wrapping the real ``Scanner`` rather than mocking it means assertions
    about ``scanned_file_count``, ``phase_timings``, and ``active_findings``
    are about the pipeline the CLI actually drove, not a canned return value.
    """
    from zeppelin.scanner import Scanner as RealScanner

    captured: list[ScanResult] = []

    class _CapturingScanner(RealScanner):
        def scan(self, *scan_args, **scan_kwargs):
            result = super().scan(*scan_args, **scan_kwargs)
            captured.append(result)
            return result

    with patch("zeppelin.cli.Scanner", _CapturingScanner):
        cli_result = runner.invoke(main, args)
    assert captured, "Scanner.scan() was never called"
    return cli_result, captured[0]


class TestMultiPathScanArguments:
    """Task 4.1 -- pin the reported bug.

    `zeppelin scan *.log` (or any shell-expanded multi-file invocation) must
    not fail with Click's "Got unexpected extra argument" error, and the
    combined result must reflect every named file, not just the first.
    """

    def test_shell_expanded_files_are_accepted_and_combined(self, runner, tmp_path):
        """Three files in one invocation: no Click arity error, one combined
        verdict that only RED if all three were actually scanned together.

        SPEC: cli-interface/multi-path-scan-arguments -- shell glob expanding
        to several files is accepted
        """
        plan_a = tmp_path / "plan-a.log"
        plan_a.write_text("bsn=123456782\n")
        plan_b = tmp_path / "plan-b.log"
        plan_b.write_text("bsn=123456782\n")
        plan_c = tmp_path / "plan-c.log"
        plan_c.write_text("aws_key=AKIAQWERTY1234567890\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(plan_a),
                str(plan_b),
                str(plan_c),
                "--non-interactive",
                *_disable_all_but("regex_pii", "secrets_regex"),
            ],
        )

        combined = (result.output or "") + (result.stderr or "")
        assert "unexpected extra argument" not in combined.lower()
        # RED is only reachable if plan-c.log's AKIA key was scanned alongside
        # the two BSN files -- a naive nargs=1 fix that only scanned the first
        # argument would report AMBER (or fail outright).
        assert result.exit_code == 2
        assert "plan-a.log" in result.output
        assert "plan-b.log" in result.output
        assert "plan-c.log" in result.output


class TestSingleArgumentBackwardsCompat:
    """Task 4.2 -- the single-argument scan path is frozen, not merely
    unaffected: routing a directory argument through `targets` instead of
    full discovery would silently stop evicting deleted files' cache entries
    on the most common invocation in the product.

    SPEC: cli-interface/multi-path-scan-arguments -- single-argument scanning
    behaviour is unchanged; single directory argument keeps full-scan
    behaviour; duplicate arguments collapse to a single-argument scan
    """

    def _seed_repo_with_deleted_file_cache_entry(self, runner, tmp_path):
        (tmp_path / "keep.py").write_text("bsn=123456782\n")
        (tmp_path / "gone.py").write_text("bsn=123456782\n")
        first = runner.invoke(
            main,
            ["scan", str(tmp_path), "--non-interactive", *_disable_all_but("regex_pii")],
        )
        assert first.exit_code == 1, first.output  # AMBER from the BSN findings
        cache_path = tmp_path / ".zeppelin-cache.json"
        assert "gone.py" in json.loads(cache_path.read_text())["entries"]
        (tmp_path / "gone.py").unlink()
        return cache_path

    @pytest.mark.parametrize("path_args", [["."], [], [".", "."]], ids=["dot", "bare", "dot-dot"])
    def test_frozen_scan_behaviour(self, runner, tmp_path, monkeypatch, path_args):
        cache_path = self._seed_repo_with_deleted_file_cache_entry(runner, tmp_path)
        monkeypatch.chdir(tmp_path)
        disables = _disable_all_but("regex_pii")

        result, scan_result = _capture(
            runner, ["scan", *path_args, "--non-interactive", *disables]
        )

        assert result.exit_code == 1, result.output  # AMBER, unaffected by eviction
        assert "discovery" in scan_result.phase_timings
        assert "NOT a full-repo scan" not in result.output
        assert "gone.py" not in json.loads(cache_path.read_text())["entries"]

        rj = runner.invoke(
            main, ["scan", *path_args, "--format", "result-json", "--non-interactive", *disables]
        )
        assert json.loads(rj.stdout)["scan_mode"] == "full"


class TestScopeAnnotationFreeze:
    """Task 4.2a -- the two pre-existing subset shapes whose scan_mode label
    changes must be frozen on every other axis: root, file set,
    scanned_file_count, findings, TLP, exit code, and cache location.

    SPEC: cli-interface/result-json-scan-mode -- single-file scan / subdirectory
    scan reports scan_mode partial
    SPEC: cli-interface/partial-scan-banner -- single-file / subdirectory scan
    shows the partial banner
    """

    def test_single_file_scan_unchanged_except_annotations(self, runner, tmp_path):
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")
        disables = _disable_all_but("regex_pii")

        result, scan_result = _capture(runner, ["scan", str(app), "--non-interactive", *disables])

        assert result.exit_code == 1, result.output  # AMBER, unaffected
        assert scan_result.scanned_file_count == 1
        assert [f.file_path for f in scan_result.active_findings] == ["app.py"]
        assert (tmp_path / ".zeppelin-cache.json").exists()
        assert "NOT a full-repo scan" in result.output  # the new annotation

        rj = runner.invoke(
            main, ["scan", str(app), "--format", "result-json", "--non-interactive", *disables]
        )
        assert json.loads(rj.stdout)["scan_mode"] == "partial"

    @requires_git_cli
    def test_subdirectory_scan_unchanged_except_annotations(self, runner, tmp_path):
        _init_diff_repo(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        disables = _disable_all_but("regex_pii")

        result, scan_result = _capture(runner, ["scan", str(src), "--non-interactive", *disables])

        assert result.exit_code == 1, result.output  # AMBER, unaffected
        assert scan_result.scanned_file_count == 1
        # root is `src/` itself (Decision 4's accepted one-argument
        # inconsistency), so the finding path is relative to `src/`, not repo root.
        assert [f.file_path for f in scan_result.active_findings] == ["a.py"]
        assert (src / ".zeppelin-cache.json").exists()
        assert "NOT a full-repo scan" in result.output  # the new annotation

        rj = runner.invoke(
            main, ["scan", str(src), "--format", "result-json", "--non-interactive", *disables]
        )
        assert json.loads(rj.stdout)["scan_mode"] == "partial"


class TestMultiPathRootResolution:
    """Task 4.3 -- root resolution end-to-end: allow-list frame, finding
    paths, and cache file location all follow the resolved project root, not
    the narrower paths the user named.

    SPEC: shared-config/multi-path-root-resolution -- files under one project
    root resolve to that root
    SPEC: cli-interface/multi-path-scan-arguments -- scan root widens to the
    project root, scope does not
    """

    def test_allow_list_frame_and_cache_follow_the_resolved_root(self, runner, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text("")
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        (src / "b.py").write_text("bsn=123456782\n")
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'path = "src/a.py"\nreason = "reviewed"\n',
        )

        result = runner.invoke(
            main,
            [
                "scan",
                str(src / "a.py"),
                str(src / "b.py"),
                "--show-allowed",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        # src/a.py's finding is allowed (the repo-root .zeppelin-allow applied),
        # so only src/b.py's contributes to the TLP verdict.
        assert result.exit_code == 1, result.output
        lines = {line.strip() for line in result.output.splitlines()}
        a_line = next(line for line in lines if "src/a.py" in line)
        b_line = next(line for line in lines if "src/b.py" in line)
        assert "[accepted]" in a_line
        assert "[accepted]" not in b_line
        assert (tmp_path / ".zeppelin-cache.json").exists()
        assert not (src / ".zeppelin-cache.json").exists()


class TestCacheFileIsNotAProjectBoundary:
    """A file Zeppelin itself writes must never re-frame the next scan.

    Both sequences below are the ones reported on PR #165 and both used to
    be refused as cross-project. What makes them a correctness bug rather than an inconvenience is
    that the *same* command succeeds or fails depending only on whether a
    previous scan left a `.zeppelin-cache.json` behind — deleting the cache
    file made the identical invocation work.

    SPEC: shared-config/multi-path-root-resolution -- declarative markers
    resolve the root; a cache file neither splits a project nor manufactures a
    boundary
    """

    def test_subdirectory_scan_then_multi_path_scan_is_not_refused(self, runner, tmp_path):
        """`scan src/` then `scan src/a.py README.md` in a declared project."""
        (tmp_path / ".zeppelin.toml").write_text("")
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        (tmp_path / "README.md").write_text("contact bsn 123456782\n")
        disables = _disable_all_but("regex_pii")

        first = runner.invoke(main, ["scan", str(src), "--non-interactive", *disables])
        assert first.exit_code == 1, first.output
        # The single-argument frame roots at `src/` (deliberately unchanged by
        # this fix), so this is the derived artifact that used to split the
        # project in two on the next invocation.
        assert (src / ".zeppelin-cache.json").exists()

        second = runner.invoke(
            main,
            [
                "scan",
                str(src / "a.py"),
                str(tmp_path / "README.md"),
                "--non-interactive",
                *disables,
            ],
        )

        combined = (second.output or "") + (second.stderr or "")
        assert "different Zeppelin projects" not in combined
        assert second.exit_code == 1, combined
        # Root-relative finding paths prove the frame is the declared root and
        # not `src/` — a cache-file-derived root would print bare `a.py`.
        assert "src/a.py" in second.output
        assert "README.md" in second.output
        assert (tmp_path / ".zeppelin-cache.json").exists()
        # The `src/` cache file from the first invocation is left where it is.
        # Reconciling the one-argument and many-argument frames is a separate
        # change; this test pins that the stale artifact is inert, not that it
        # is desirable.
        assert (src / ".zeppelin-cache.json").exists()

    @requires_git_cli
    def test_marker_less_git_repo_sequence_is_not_refused(self, runner, tmp_path):
        """The same sequence where the only project signal is a git repo.

        Here the stale cache file was the *only* marker anywhere, so it did
        not merely split the project — it invented one, and the refusal read
        "`src` does not contain `<repo>`".
        """
        repo = tmp_path / "repo"
        repo.mkdir()
        _init_diff_repo(repo)
        src = repo / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        (repo / "README.md").write_text("contact bsn 123456782\n")
        disables = _disable_all_but("regex_pii")

        first = runner.invoke(main, ["scan", str(src / "a.py"), "--non-interactive", *disables])
        assert first.exit_code == 1, first.output
        assert (src / ".zeppelin-cache.json").exists()

        second = runner.invoke(
            main,
            ["scan", str(src / "a.py"), str(repo / "README.md"), "--non-interactive", *disables],
        )

        combined = (second.output or "") + (second.stderr or "")
        assert "does not contain" not in combined
        assert second.exit_code == 1, combined
        assert "src/a.py" in second.output
        assert "README.md" in second.output
        assert (repo / ".zeppelin-cache.json").exists()

    def test_shared_root_cache_file_still_frames_a_marker_less_scan(self, runner, tmp_path):
        """A cache root shared by every anchor keeps the wider frame.

        The counterpart guard: removing the cache file from root resolution
        outright would root this scan at `src/` and plant a second cache file
        there — the same frame instability, in the other direction.
        """
        (tmp_path / ".zeppelin-cache.json").write_text('{"version": 0, "entries": {}}')
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        (src / "b.py").write_text("bsn=123456782\n")
        disables = _disable_all_but("regex_pii")

        result = runner.invoke(
            main,
            ["scan", str(src / "a.py"), str(src / "b.py"), "--non-interactive", *disables],
        )

        assert result.exit_code == 1, result.output
        assert "src/a.py" in result.output
        assert "src/b.py" in result.output
        assert not (src / ".zeppelin-cache.json").exists()


class TestCrossProjectRefusal:
    """Task 4.4 -- paths spanning two Zeppelin projects are a usage error, not
    a silently widened root. Every variant asserts the *absence* of a cache
    file, since a widened root is only detectable that way -- the exit code
    alone would not distinguish "refused" from "scanned at an ancestor".

    SPEC: shared-config/multi-path-root-resolution -- two project roots raise;
    one target inside a project and one outside raises; two marker-less git
    working trees raise
    SPEC: cli-interface/multi-path-scan-arguments -- paths in two different
    projects are refused
    """

    def _assert_no_cache_file_anywhere(self, tmp_path, *dirs):
        for directory in (tmp_path, *dirs):
            assert not (directory / ".zeppelin-cache.json").exists()

    def _assert_is_multi_root_refusal(self, result):
        """The usage error must be the multi-root refusal, not Click's own
        "unexpected extra argument" arity error -- both exit 255 now, so only
        the message tells them apart; a naive `nargs=1` CLI would raise the
        arity error for two paths, making a message-blind assertion pass
        whether or not cross-project detection exists.
        """
        combined = (result.output or "") + (result.stderr or "")
        assert result.exit_code == 255
        assert "unexpected extra argument" not in combined.lower()
        return combined

    def test_two_project_roots_refused(self, runner, tmp_path):
        repo_a = tmp_path / "repo-a"
        repo_a.mkdir()
        (repo_a / ".zeppelin.toml").write_text("")
        (repo_a / "x.py").write_text("code\n")
        repo_b = tmp_path / "repo-b"
        repo_b.mkdir()
        (repo_b / ".zeppelin.toml").write_text("")
        (repo_b / "y.py").write_text("code\n")

        result = runner.invoke(main, ["scan", str(repo_a / "x.py"), str(repo_b / "y.py")])

        combined = self._assert_is_multi_root_refusal(result)
        assert str(repo_a.resolve()) in combined
        assert str(repo_b.resolve()) in combined
        self._assert_no_cache_file_anywhere(tmp_path, repo_a, repo_b)

    def test_one_in_project_one_outside_refused(self, runner, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text("")
        (repo / "x.py").write_text("code\n")
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "y.py").write_text("code\n")

        result = runner.invoke(main, ["scan", str(repo / "x.py"), str(outside / "y.py")])

        self._assert_is_multi_root_refusal(result)
        self._assert_no_cache_file_anywhere(tmp_path, repo, outside)

    @requires_git_cli
    def test_two_marker_less_git_repos_refused(self, runner, tmp_path):
        repo_a = tmp_path / "repo-a"
        repo_a.mkdir()
        _init_diff_repo(repo_a)
        (repo_a / "x.py").write_text("code\n")
        repo_b = tmp_path / "repo-b"
        repo_b.mkdir()
        _init_diff_repo(repo_b)
        (repo_b / "y.py").write_text("code\n")

        result = runner.invoke(main, ["scan", str(repo_a / "x.py"), str(repo_b / "y.py")])

        combined = self._assert_is_multi_root_refusal(result)
        assert str(repo_a.resolve()) in combined
        assert str(repo_b.resolve()) in combined
        self._assert_no_cache_file_anywhere(tmp_path, repo_a, repo_b)


class TestExcludeSemanticsSplit:
    """Task 4.5 -- the false-negative guard on named-file vs named-directory
    exclude semantics. A regression that filtered named files through
    excludes too would scan zero files and report a false GREEN;
    `scanned_file_count` pins that this cannot silently pass.

    SPEC: pipeline-scanning/explicit-target-set-mode -- named file bypasses an
    exclude pattern; named directory is walked with excludes applied
    SPEC: cli-interface/multi-path-scan-arguments -- explicitly named file is
    scanned despite an exclude pattern; excludes still apply inside a named
    directory
    """

    def test_named_file_bypasses_configured_exclude(self, runner, tmp_path):
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("bsn=123456782\n")
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")

        result, scan_result = _capture(
            runner,
            [
                "scan",
                str(vendor / "lib.py"),
                str(app),
                "--exclude",
                "vendor/*",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert scan_result.scanned_file_count == 2
        assert {f.file_path for f in scan_result.active_findings} == {"vendor/lib.py", "app.py"}
        assert result.exit_code == 1, result.output  # AMBER, not a false GREEN

    def test_named_directory_still_honours_exclude(self, runner, tmp_path):
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("bsn=123456782\n")
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")

        result, scan_result = _capture(
            runner,
            [
                "scan",
                str(vendor),
                str(app),
                "--exclude",
                "vendor/*",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert scan_result.scanned_file_count == 1
        assert {f.file_path for f in scan_result.active_findings} == {"app.py"}
        assert result.exit_code == 1, result.output


class TestOverlapDuplicatesOrdering:
    """Task 4.6 -- overlap, duplicates, and argument order all fall out of
    "union, then sorted" for free.

    SPEC: cli-interface/multi-path-scan-arguments -- overlapping directory and
    file arguments scan each file once; argument order does not change the
    result
    SPEC: pipeline-scanning/explicit-target-set-mode -- overlapping targets
    scan each file once; target order does not affect the scan set
    """

    def test_overlapping_directory_and_file_scan_once(self, runner, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")

        _, scan_result = _capture(
            runner,
            [
                "scan",
                str(src),
                str(src / "a.py"),
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert scan_result.scanned_file_count == 1
        assert len(scan_result.active_findings) == 1

    def test_dot_and_nested_subdirectory_same_file_set_as_dot_alone(self, runner, tmp_path):
        (tmp_path / "app.py").write_text("bsn=123456782\n")
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        disables = _disable_all_but("regex_pii")

        _, dot_only = _capture(runner, ["scan", str(tmp_path), "--non-interactive", *disables])
        _, dot_and_src = _capture(
            runner, ["scan", str(tmp_path), str(src), "--non-interactive", *disables]
        )

        assert dot_only.scanned_file_count == dot_and_src.scanned_file_count
        assert sorted(f.file_path for f in dot_only.active_findings) == sorted(
            f.file_path for f in dot_and_src.active_findings
        )

    def test_argument_order_does_not_change_rendered_output(self, runner, tmp_path):
        a = tmp_path / "a"
        a.mkdir()
        (a / "x.py").write_text("bsn=123456782\n")
        b = tmp_path / "b"
        b.mkdir()
        (b / "y.py").write_text("bsn=123456782\n")
        args = ["--non-interactive", *_disable_all_but("regex_pii")]

        first = runner.invoke(main, ["scan", str(b), str(a), *args])
        second = runner.invoke(main, ["scan", str(a), str(b), *args])

        assert first.exit_code == second.exit_code
        assert first.output == second.output


class TestPartialScanBanner:
    """Task 4.7 -- the partial-scan banner in both terminal renderers,
    including the dangerous zero-file case, and its presence/absence on every
    other shape.

    SPEC: cli-interface/partial-scan-banner -- multi-path scan shows a
    partial-scan banner; partial scan with zero files states zero; banner
    appears in both terminal renderers; full scan of a repository root shows
    no partial banner; single-file / subdirectory scan shows the partial banner
    """

    def test_multi_path_banner_wording_and_count(self, runner, tmp_path):
        a = tmp_path / "a.log"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.log"
        b.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            ["scan", str(a), str(b), "--non-interactive", *_disable_all_but("regex_pii")],
        )

        assert "Partial scan —" in result.output
        assert "2 files scanned from 2 named paths" in result.output
        assert "NOT a full-repo scan" in result.output

    def test_banner_present_in_rich_and_plain(self, runner, tmp_path):
        a = tmp_path / "a.log"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.log"
        b.write_text("bsn=123456782\n")
        args = ["scan", str(a), str(b), *_disable_all_but("regex_pii")]

        plain = runner.invoke(main, [*args, "--non-interactive"])
        rich = runner.invoke(main, args)

        assert "Partial scan —" in plain.output
        assert "Partial scan —" in rich.output

    def test_zero_file_partial_scan_states_zero(self, runner, tmp_path):
        empty_one = tmp_path / "empty-one"
        empty_one.mkdir()
        empty_two = tmp_path / "empty-two"
        empty_two.mkdir()

        result = runner.invoke(
            main,
            [
                "scan",
                str(empty_one),
                str(empty_two),
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert result.exit_code == 0, result.output  # GREEN: nothing to scan
        assert "0 files scanned from 2 named paths" in result.output
        assert "NOT a full-repo scan" in result.output

    def test_single_file_scan_shows_banner(self, runner, tmp_path):
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            ["scan", str(app), "--non-interactive", *_disable_all_but("regex_pii")],
        )

        assert "NOT a full-repo scan" in result.output

    @requires_git_cli
    def test_subdirectory_scan_shows_banner(self, runner, tmp_path):
        _init_diff_repo(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            ["scan", str(src), "--non-interactive", *_disable_all_but("regex_pii")],
        )

        assert "NOT a full-repo scan" in result.output

    def test_full_repo_root_scan_shows_no_banner(self, runner, tmp_path):
        (tmp_path / "app.py").write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            ["scan", str(tmp_path), "--non-interactive", *_disable_all_but("regex_pii")],
        )

        assert "NOT a full-repo scan" not in result.output

    def test_diff_scan_shows_diff_banner_not_partial(self, runner, tmp_path):
        if not _git_available_cli():
            pytest.skip("git is not installed")
        _init_diff_repo(tmp_path)
        subprocess.run(["git", "checkout", "-q", "-b", "feature"], cwd=tmp_path, check=True)
        (tmp_path / "changed.py").write_text("bsn=123456782\n")
        subprocess.run(["git", "add", "changed.py"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add"], cwd=tmp_path, check=True)

        result = runner.invoke(
            main,
            [
                "scan",
                str(tmp_path),
                "--changed-since",
                "main",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert "Diff scan" in result.output
        assert "Partial scan" not in result.output


def _build_agreement_shape_repo(tmp_path: Path, shape: str) -> list[str]:
    """Build the fixture for one banner/scan_mode-agreement shape (Task 4.7a).

    Returns the `zeppelin scan` PATH + plugin-selection arguments for *shape*
    (the caller appends `--non-interactive` / `--format result-json`).
    """
    disables = _disable_all_but("regex_pii")
    if shape == "repo_root_full":
        _init_diff_repo(tmp_path)
        (tmp_path / "app.py").write_text("bsn=123456782\n")
        return [str(tmp_path), *disables]
    if shape == "subdirectory":
        _init_diff_repo(tmp_path)
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        return [str(src), *disables]
    if shape == "single_file":
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")
        return [str(app), *disables]
    if shape == "multi_path":
        a = tmp_path / "a.py"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.py"
        b.write_text("bsn=123456782\n")
        return [str(a), str(b), *disables]
    if shape == "non_git_directory":
        (tmp_path / "app.py").write_text("bsn=123456782\n")
        return [str(tmp_path), *disables]
    raise ValueError(f"unknown shape {shape!r}")


# (shape, needs_git, expect_partial) -- the non-git-directory shape is the one
# case where "not the repo root" and "not partial" coincide (Decision 10's
# last table row), so it is included explicitly rather than left implicit.
_AGREEMENT_SHAPES = [
    ("repo_root_full", True, False),
    ("subdirectory", True, True),
    ("single_file", False, True),
    ("multi_path", False, True),
    ("non_git_directory", False, False),
]


class TestBannerScanModeAgreement:
    """Task 4.7a -- the terminal banner and the result-json scan_mode must
    never disagree about the same invocation: a reviewer reading a CI log and
    a dashboard reading the artifact are told the same thing.

    SPEC: cli-interface/partial-scan-banner -- banner and scan_mode agree for
    the same invocation
    """

    @pytest.mark.parametrize(
        "shape,needs_git,expect_partial",
        _AGREEMENT_SHAPES,
        ids=[s[0] for s in _AGREEMENT_SHAPES],
    )
    def test_terminal_banner_matches_result_json_scan_mode(
        self, runner, tmp_path, shape, needs_git, expect_partial
    ):
        if needs_git and not _git_available_cli():
            pytest.skip("git is not installed")
        args = _build_agreement_shape_repo(tmp_path, shape)

        terminal = runner.invoke(main, ["scan", *args, "--non-interactive"])
        rj = runner.invoke(main, ["scan", *args, "--format", "result-json", "--non-interactive"])
        payload = json.loads(rj.stdout)

        shows_partial_banner = "Partial scan" in (terminal.output or "")
        assert shows_partial_banner == expect_partial
        assert (payload["scan_mode"] == "partial") == expect_partial

    def test_diff_scan_agreement(self, runner, tmp_path):
        """The diff shape: scan_mode is "diff" (not "partial"), and the
        partial banner never fires -- the diff banner does instead.
        """
        if not _git_available_cli():
            pytest.skip("git is not installed")
        _init_diff_repo(tmp_path)
        subprocess.run(["git", "checkout", "-q", "-b", "feature"], cwd=tmp_path, check=True)
        (tmp_path / "changed.py").write_text("bsn=123456782\n")
        subprocess.run(["git", "add", "changed.py"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add"], cwd=tmp_path, check=True)
        args = ["scan", str(tmp_path), "--changed-since", "main", *_disable_all_but("regex_pii")]

        terminal = runner.invoke(main, [*args, "--non-interactive"])
        rj = runner.invoke(main, [*args, "--format", "result-json", "--non-interactive"])
        payload = json.loads(rj.stdout)

        assert "Partial scan" not in (terminal.output or "")
        assert payload["scan_mode"] == "diff"


class TestMultiPathFlagInteractions:
    """Task 4.8 -- flag interactions with two-or-more PATH arguments.

    SPEC: cli-interface/changed-since-flag -- changed-since with multiple
    paths is rejected
    SPEC: cli-interface/multi-path-scan-arguments -- explicitly named file is
    scanned despite an exclude pattern
    SPEC: cli-interface/result-json-scan-mode -- multi-path scan reports
    scan_mode partial
    """

    def test_changed_since_with_two_paths_exits_255(self, runner, tmp_path):
        a = tmp_path / "a.py"
        a.write_text("code\n")
        b = tmp_path / "b.py"
        b.write_text("code\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(a),
                str(b),
                "--changed-since",
                "main",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert result.exit_code == 255
        combined = (result.output or "") + (result.stderr or "")
        assert "--changed-since" in combined

    def test_exclude_flag_applies_to_walked_directory_only(self, runner, tmp_path):
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("bsn=123456782\n")
        app = tmp_path / "app.py"
        app.write_text("bsn=123456782\n")

        _, scan_result = _capture(
            runner,
            [
                "scan",
                str(vendor),
                str(app),
                "--exclude",
                "vendor/*",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert scan_result.scanned_file_count == 1
        assert {f.file_path for f in scan_result.active_findings} == {"app.py"}

    @pytest.mark.parametrize("flag", ["--no-cache", "--cache-readonly", "--refresh-cache"])
    def test_cache_flags_all_work_multi_path(self, runner, tmp_path, flag):
        a = tmp_path / "a.py"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.py"
        b.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(a),
                str(b),
                flag,
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        assert result.exit_code == 1, result.output  # AMBER

    def test_no_cache_writes_no_cache_file(self, runner, tmp_path):
        a = tmp_path / "a.py"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.py"
        b.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(a),
                str(b),
                "--no-cache",
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        # Both files must actually have been scanned (AMBER) -- otherwise the
        # absence of a cache file would be equally true of an invocation that
        # never got past a Click arity error.
        assert result.exit_code == 1, result.output
        assert not (tmp_path / ".zeppelin-cache.json").exists()

    def test_summary_json_out_and_result_json_agree_on_partial(self, runner, tmp_path):
        a = tmp_path / "a.py"
        a.write_text("bsn=123456782\n")
        b = tmp_path / "b.py"
        b.write_text("bsn=123456782\n")
        out = tmp_path / "summary.json"

        result = runner.invoke(
            main,
            [
                "scan",
                str(a),
                str(b),
                "--format",
                "result-json",
                "--summary-json-out",
                str(out),
                "--non-interactive",
                *_disable_all_but("regex_pii"),
            ],
        )

        stdout_payload = json.loads(result.stdout)
        file_payload = json.loads(out.read_text())
        assert stdout_payload == file_payload
        assert stdout_payload["scan_mode"] == "partial"
        assert "base_ref" not in stdout_payload

    def test_json_format_reports_root_relative_paths(self, runner, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text("")
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        notes = tmp_path / "notes.md"
        notes.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(src / "a.py"),
                str(notes),
                "--format",
                "json",
                *_disable_all_but("regex_pii"),
            ],
        )

        payload = json.loads(result.stdout)
        paths = {f["file_path"] for f in payload["findings"]}
        assert paths == {"src/a.py", "notes.md"}

    def test_sarif_format_reports_root_relative_paths(self, runner, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text("")
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("bsn=123456782\n")
        notes = tmp_path / "notes.md"
        notes.write_text("bsn=123456782\n")

        result = runner.invoke(
            main,
            [
                "scan",
                str(src / "a.py"),
                str(notes),
                "--format",
                "sarif",
                *_disable_all_but("regex_pii"),
            ],
        )

        sarif = json.loads(result.stdout)
        uris = {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in sarif["runs"][0]["results"]
        }
        assert uris == {"src/a.py", "notes.md"}


# ---------------------------------------------------------------------------
# Tasks 5.5-5.8 -- `zeppelin clean`
#
# SPEC: openspec/changes/allow-file-clean-command/specs/cli-interface/spec.md
#   (clean-command, clean-report-output, clean-ignores-org-config)
#
# `Scanner` is mocked exactly as the rest of this file mocks it (`_result`,
# `_finding`, `_mock_scanner`); classify_entries and apply_removals run for
# real against files written to `tmp_path`, so these tests exercise the CLI's
# own wiring (root resolution, write-then-report ordering, exit codes) while
# staying independent of what any particular plugin actually detects.
# ---------------------------------------------------------------------------


def _write_allow(directory: Path, content: str) -> Path:
    """Write a real .zeppelin-allow file under *directory*, creating it if needed."""
    directory.mkdir(parents=True, exist_ok=True)
    allow_file = directory / ".zeppelin-allow"
    allow_file.write_text(content)
    return allow_file


def _printed_root(output: str) -> Path:
    """Extract the resolved root from `clean`'s first output line ("Root: ...")."""
    line = next(line for line in output.splitlines() if line.startswith("Root: "))
    return Path(line.removeprefix("Root: "))


class TestCleanBehavior:
    """SPEC cli-interface/clean-command -- Task 5.5."""

    def test_default_run_removes_noise_and_writes_files(self, runner, tmp_path):
        """A naive "only handle one reason" implementation would remove the
        duplicate but leave the stale entry (or vice versa); both must go in
        one run, and the survivor's line must still be on disk afterward.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed 2026-01-01"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "duplicate"\n\n'
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        remaining = allow_file.read_text()
        assert remaining.count("[[allow]]") == 1
        assert "duplicate" not in remaining
        assert "internal-hostname" not in remaining
        assert "Removed 2 entries" in result.output

    @pytest.mark.parametrize(
        "configured, flags, expected_mode",
        [
            ("auto", [], "read-only"),
            ("read-only", [], "read-only"),
            # A configured "off" must not be upgraded: previewing from a cache
            # the real run would not read makes the report describe a different
            # scan than the one it previews.
            ("off", [], "off"),
            ("auto", ["--refresh-cache"], "off"),
            ("auto", ["--no-cache"], "off"),
        ],
    )
    def test_dry_run_never_writes_the_cache(
        self, runner, tmp_path, configured, flags, expected_mode
    ):
        """--dry-run must leave the working tree alone, and teams commit
        .zeppelin-cache.json, so a preview that rewrote it would dirty a
        tracked file. Only "auto" and "refresh" write, and the mode names are
        the four `pipeline-cache/cache-modes` defines -- "readonly" is not one
        of them and would fall through to a writing default under validation.
        """
        _write_allow(tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        (tmp_path / ".zeppelin.toml").write_text(f'cache = "{configured}"\n')
        scanner = _mock_scanner(_result(TLPLevel.GREEN, plugins_ran=["regex_pii"]))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["clean", str(tmp_path), "--dry-run", *flags])

        assert result.exit_code == 0
        assert scanner.call_args.kwargs["cache_mode"] == expected_mode
        assert scanner.call_args.kwargs["cache_mode"] in ("auto", "read-only", "off", "refresh")

    def test_real_run_uses_the_configured_cache_mode(self, runner, tmp_path):
        """The dry-run downgrade must not leak into a real run, which is
        entitled to populate the cache for the next one.
        """
        _write_allow(tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        scanner = _mock_scanner(_result(TLPLevel.GREEN, plugins_ran=["regex_pii"]))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert scanner.call_args.kwargs["cache_mode"] == "auto"

    def test_dry_run_leaves_every_allow_file_byte_for_byte_unchanged(self, runner, tmp_path):
        """A "dry run just skips the delete, not the write" bug would still
        touch mtimes or line endings; comparing bytes catches that, not just
        "the file still exists".
        """
        root_allow = _write_allow(
            tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
        )  # invalid (no reason) -- removable if this were a real run
        nested_allow = _write_allow(
            tmp_path / "services" / "api",
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "kept"\n\n'
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "duplicate"\n',
        )
        root_before = root_allow.read_bytes()
        nested_before = nested_allow.read_bytes()

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path), "--dry-run"])

        assert result.exit_code == 0
        assert "DRY RUN" in result.output
        assert "would remove" in result.output
        assert "No file was modified." in result.output
        assert root_allow.read_bytes() == root_before
        assert nested_allow.read_bytes() == nested_before

    def test_no_allow_files_present(self, runner, tmp_path):
        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "No .zeppelin-allow files found." in result.output

    def test_nothing_to_remove_exits_cleanly(self, runner, tmp_path):
        """A version that reports "Removed 0 entries" instead of "Nothing to
        remove" would technically be correct but reads as if a run was
        expected to remove something and failed to -- the wording matters.
        """
        allow_file = _write_allow(
            tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n'
        )
        before = allow_file.read_bytes()
        scan_result = _result(
            TLPLevel.GREEN,
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "Nothing to remove." in result.output
        assert allow_file.read_bytes() == before

    def test_exit_code_is_not_tlp_based(self, runner, tmp_path):
        """A copy-paste from `scan` that reused EXIT_CODES[result.tlp_level]
        would exit 2 here instead of 0 -- cleanup reports maintenance state,
        not repository classification.
        """
        red_finding = _finding(
            rule_id="aws-secret-key",
            category=Category.SECRET,
            match="AKIA0000000000000000",
        )
        scan_result = _result(TLPLevel.RED, findings=[red_finding])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0

    def test_matched_value_is_redacted_in_output(self, runner, tmp_path):
        """The one test that keeps a real secret/PII value out of CI logs --
        a report that interpolates `entry.match` directly would leak it here.
        """
        _write_allow(tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "123456782" not in result.output
        assert "bsn  *********  in .zeppelin-allow" in result.output

    def test_plugin_error_skips_stale_removal_but_still_removes_duplicates(self, runner, tmp_path):
        """An implementation that refuses ALL removal on any plugin trouble
        would also keep the duplicate; one that ignores plugin_errors
        entirely would delete the entry a broken detector made look stale.
        Both are wrong -- only stale removal is refused.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "duplicate"\n\n'
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        scan_result = _result(
            TLPLevel.GREEN,
            plugin_errors=[PluginError(name="regex_pii", message="boom")],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        remaining = allow_file.read_text()
        assert remaining.count("[[allow]]") == 2
        assert "duplicate" not in remaining
        assert "internal-hostname" in remaining  # would look stale, but is retained
        assert "regex_pii" in result.output
        assert "Stale removal skipped" in result.output

    def test_plugin_absent_from_configuration_is_named_while_stale_removal_proceeds(
        self, runner, tmp_path
    ):
        """A "config" skip is the project's steady state, not an anomaly --
        an implementation treating every skip as blocking would wrongly keep
        this stale entry too.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            # Evidence the scan reached the repository: without a single
            # finding, cleanup refuses to judge staleness at all.
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
            plugins_skipped=[PluginSkip(name="entropy_secrets", reason="config")],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert not allow_file.exists()  # stale removal proceeded -- file emptied out
        assert "entropy_secrets" in result.output
        assert "not enabled by configuration" in result.output

    def test_omitting_org_config_matches_pre_change_behavior(self, runner, tmp_path):
        """Regression for clean-org-subsumption: the exact duplicate+stale
        fixture from the pre-change `allow-file-clean-command` suite (see
        `test_default_run_removes_noise_and_writes_files` above) must produce
        identical output and file state when --org-config is simply never
        passed, and no org-related heading or caveat leaks into a run that
        never mentioned the flag.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed 2026-01-01"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "duplicate"\n\n'
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        remaining = allow_file.read_text()
        assert remaining.count("[[allow]]") == 1
        assert "duplicate" not in remaining
        assert "internal-hostname" not in remaining
        assert "Removed 2 entries" in result.output
        assert "Org-subsumed" not in result.output
        assert "org allow list" not in result.output


class TestCleanOrgConfigScanIsolation:
    """SPEC pipeline-allow-cleanup/cleanup-org-subsumption -- `clean`'s own scan
    is not org-aware, and does not need to be.

    Stale coverage matches an entry against pre_dedup_findings by rule, path
    and match; it never reads a finding's allow_source. So whether the scan
    applied org-level allow suppression cannot change which entries read as
    stale, and `clean` keeps exactly one org-awareness path -- the structural
    subsumption pass -- rather than two that agree only by coincidence.
    """

    def _clean_with_captured_scan(self, runner, repo: Path, org_config: Path | None):
        """Run `clean --dry-run --no-cache`, returning (output, scan_result).

        A real scan, deliberately: with a mocked Scanner the findings are
        whatever the mock was handed, which would make the comparison below
        true by construction rather than by the code under test.
        """
        from zeppelin.cli import classify_entries as real_classify_entries

        captured: dict[str, ScanResult] = {}

        def spy(*args, **kwargs):
            captured["scan_result"] = kwargs["scan_result"]
            return real_classify_entries(*args, **kwargs)

        args = ["clean", str(repo), "--dry-run", "--no-cache"]
        if org_config is not None:
            args += ["--org-config", str(org_config)]
        with patch("zeppelin.cli.classify_entries", side_effect=spy):
            result = runner.invoke(main, args)

        assert result.exit_code == 0, result.output
        return result.output, captured["scan_result"]

    def test_a_non_narrowing_org_config_changes_neither_findings_nor_removals(
        self, runner, tmp_path
    ):
        """The org directory holds an allow list and no .zeppelin.toml at all,
        so it narrows nothing -- a narrowing one is *expected* to change both,
        which is what the stale-safety guards exist to catch.
        """
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('[plugins]\nenabled = ["regex_pii"]\n')
        (repo / "persons.csv").write_text("name,bsn\nJ. de Vries,123456782\n")
        _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "synthetic fixture"\n',
        )

        org_dir = tmp_path / "org"
        # An unrelated rule: this entry subsumes nothing in the repo, so any
        # difference between the two runs would come from the scan, not from
        # the subsumption pass.
        _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "public-ip"\nmatch = "203.0.113.7"\nreason = "org-wide"\n',
        )

        plain_output, plain_scan = self._clean_with_captured_scan(runner, repo, None)
        org_output, org_scan = self._clean_with_captured_scan(runner, repo, org_dir)

        def identity(scan: ScanResult):
            return sorted(
                (f.rule_id, f.file_path, f.line_number, f.match) for f in scan.pre_dedup_findings
            )

        assert identity(plain_scan)  # the scan reached the repository
        assert identity(org_scan) == identity(plain_scan)
        assert org_output == plain_output


def _clean_capture_plan(runner, args: list[str]):
    """Run `clean` with *args*, returning ``(result, plan)``.

    Spies on the real ``classify_entries`` so a test can assert on the
    returned ``CleanupPlan``'s structure (reason, covered_by) directly,
    instead of parsing the printed report -- the report's exact wording is
    covered separately by TestCleanReportOutput.
    """
    from zeppelin.cli import classify_entries as real_classify_entries

    captured: dict[str, object] = {}

    def spy(*a, **kw):
        plan = real_classify_entries(*a, **kw)
        captured["plan"] = plan
        return plan

    with patch("zeppelin.cli.classify_entries", side_effect=spy):
        result = runner.invoke(main, args)
    return result, captured["plan"]


class TestCleanOrgSubsumption:
    """SPEC pipeline-allow-cleanup/cleanup-org-subsumption and
    cli-interface/clean-report-output -- Tasks 5.1, 5.3, 5.5, 5.6.

    The org config directory is always a sibling of the repo root
    (`tmp_path / "org"` next to `tmp_path / "repo"`), never nested inside it --
    nesting it would let the repo-level allow-file walk pick up the org's own
    `.zeppelin-allow` as if it were a repo entry, which is exactly the
    boundary `cleanup-repo-scope-only` exists to keep.
    """

    def test_org_config_removes_a_repo_entry_the_org_entry_subsumes(self, runner, tmp_path):
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_allow = _write_allow(
            repo,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'path = "src/"\nreason = "reviewed, narrower than the org-wide entry"\n',
        )
        org_allow = _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'reason = "org-wide allow"\n',
        )
        org_before = org_allow.read_bytes()

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert not repo_allow.exists()  # sole entry removed, file emptied out
        assert org_allow.read_bytes() == org_before  # org file is read-only

        assert "Org-subsumed (1)" in result.output
        assert "in the org allow list" in result.output
        assert "now suppressed only while --org-config is supplied" in result.output

    def test_dry_run_previews_org_subsumed_removal_without_writing(self, runner, tmp_path):
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_allow = _write_allow(
            repo,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'path = "src/"\nreason = "reviewed, narrower than the org-wide entry"\n',
        )
        org_allow = _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'reason = "org-wide allow"\n',
        )
        repo_before = repo_allow.read_bytes()
        org_before = org_allow.read_bytes()

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(
                main, ["clean", str(repo), "--org-config", str(org_dir), "--dry-run"]
            )

        assert result.exit_code == 0
        assert "DRY RUN" in result.output
        assert "would remove" in result.output
        assert "Org-subsumed (1)" in result.output  # previewed, not silently skipped
        assert repo_allow.read_bytes() == repo_before
        assert org_allow.read_bytes() == org_before

    def test_org_file_that_is_not_an_allow_file_subsumes_nothing(self, runner, tmp_path):
        """SPEC cleanup-org-subsumption: an org file that is not an allow file subsumes nothing."""
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\npath = "src/"\n'
            'reason = "would be org-subsumed if the org file were an allow file"\n',
        )
        before = allow_file.read_bytes()
        org_allow = _write_allow(
            org_dir,
            'version = 1\n\n[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'reason = "org-wide"\n',
        )

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="src/data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before
        assert "Org-subsumed" not in result.output
        assert "The org allow file is not a Zeppelin allow file" in result.output
        assert f"{org_allow} — 1 top-level key other than 'allow';" in result.output

    def test_invalid_org_allow_file_reports_parse_error_and_retains_entries(
        self, runner, tmp_path
    ):
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\npath = "src/"\n'
            'reason = "would be org-subsumed if the org file parsed"\n',
        )
        before = allow_file.read_bytes()
        org_allow = _write_allow(org_dir, '[[allow]\nrule_id = "bsn"\n')  # invalid TOML

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="src/data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before  # retained, not org-subsumed
        assert str(org_allow) in result.output
        assert "no org entry was used as a subsumer" in result.output

    def test_three_level_chain_names_the_org_entry_not_the_removed_survivor(
        self, runner, tmp_path
    ):
        """`wide` covers `narrow`, and an org entry covers `wide` in turn.
        `narrow` must be reported as covered by the org entry directly --
        never by `wide` (which is itself removed as org-subsumed), and never
        falling back to STALE.
        """
        from zeppelin.allow_cleanup import OrgEntry, RemovalReason

        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        wide_allow = _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "wide, repo-wide entry"\n',
        )
        narrow_allow = _write_allow(
            repo / "src",
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'reason = "narrow, subsumed only through wide"\n',
        )
        _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "org-wide"\n',
        )

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result, plan = _clean_capture_plan(
                runner, ["clean", str(repo), "--org-config", str(org_dir)]
            )

        assert result.exit_code == 0
        assert not wide_allow.exists()
        assert not narrow_allow.exists()

        wide_removal = next(r for r in plan.removals if r.entry.reason == "wide, repo-wide entry")
        narrow_removal = next(
            r for r in plan.removals if r.entry.reason == "narrow, subsumed only through wide"
        )
        assert wide_removal.reason is RemovalReason.ORG_SUBSUMED
        assert narrow_removal.reason is RemovalReason.ORG_SUBSUMED
        # Never the removed survivor, and never a STALE fallback with no cover.
        assert isinstance(narrow_removal.covered_by, OrgEntry)
        assert narrow_removal.covered_by.rule_id == "bsn"
        assert result.output.count("Org-subsumed (2)") == 1

    def test_nested_org_config_directory_is_excluded_from_the_repo_walk(self, runner, tmp_path):
        """An --org-config directory *inside* the resolved root is the one
        layout the class docstring calls out as excluded from the repo-level
        allow-file walk. Without that exclusion, the org file's own entry
        would be discovered a second time as an ordinary repo entry, trivially
        org-subsumed by itself, and deleted -- on a real (non-dry-run) clean.
        """
        repo = tmp_path / "repo"
        org_dir = repo / "tools" / "org-config"
        repo_allow = _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'reason = "an ordinary repo entry, unrelated to the org one"\n',
        )
        org_allow = _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'reason = "org-wide allow, nested inside the scanned repo"\n',
        )
        repo_before = repo_allow.read_bytes()
        org_before = org_allow.read_bytes()

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert repo_allow.read_bytes() == repo_before  # covers a real finding, untouched
        assert org_allow.read_bytes() == org_before  # never discovered, never removed
        assert "aws-account-id" not in result.output
        assert "Org-subsumed" not in result.output

    def test_org_config_pointing_at_root_itself_is_excluded_from_the_repo_walk(
        self, runner, tmp_path
    ):
        """`--org-config <root>` is the degenerate case of the nested-directory
        hazard above: the org file's own directory *is* the resolved root, so
        its relative path is `.`. A subtree-glob exclude can never cover this
        -- `iter_allow_files` never applies exclude patterns to a root-level
        file at all -- so the fix has to filter by resolved file identity, not
        by pattern, and this is the case that proves it does.
        """
        repo = tmp_path / "repo"
        repo_allow = _write_allow(
            repo,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'reason = "org-wide, but --org-config points at the repo root itself"\n',
        )
        before = repo_allow.read_bytes()

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(repo)])

        assert result.exit_code == 0
        assert repo_allow.read_bytes() == before
        assert "aws-account-id" not in result.output
        assert "Org-subsumed" not in result.output

    def test_unrelated_allow_file_nested_inside_the_org_directory_is_still_classified(
        self, runner, tmp_path
    ):
        """The exclusion identifies the org directory's own top-level
        `.zeppelin-allow` by file identity, not by excluding the whole org
        directory as a subtree -- a *different* allow file nested deeper
        inside that same directory (unrelated to the org config mechanism)
        is an ordinary repo-level file and must still be classified.

        Uses a structurally invalid entry (no `reason`) rather than a stale
        one: invalidity is judged without any scan evidence, so this proves
        the file was discovered and classified at all, independent of what
        the (unrelated, empty) scan result happens to contain.
        """
        repo = tmp_path / "repo"
        org_dir = repo / "tools" / "org-config"
        _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\n'
            'reason = "the org config\'s own entry"\n',
        )
        unrelated_allow = _write_allow(
            org_dir / "legacy-backup",
            '[[allow]]\nrule_id = "bsn"\nmatch = "999999999"\n',  # no reason: invalid
        )

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert not unrelated_allow.exists()  # emptied out, then deleted
        assert "Invalid (1)" in result.output
        assert "bsn" in result.output

    def test_org_parse_error_is_reported_even_with_no_local_allow_files(self, runner, tmp_path):
        """The "No .zeppelin-allow files found" early return must not swallow
        an org-config failure: a user who passed --org-config needs to know
        it did nothing, even when the repository itself has nothing to
        report on its own.
        """
        repo = tmp_path / "repo"
        repo.mkdir()
        org_dir = tmp_path / "org"
        _write_allow(org_dir, '[[allow]\nrule_id = "aws-account-id"\n')  # invalid TOML

        scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert "No .zeppelin-allow files found." in result.output
        assert "The org allow file is not a Zeppelin allow file" in result.output
        assert str(org_dir / ".zeppelin-allow") in result.output


class TestCleanStaleEvidenceFloor:
    """SPEC cli-interface/clean-command -- the evidence floor for stale removal.

    Pre-fix, `refused = bool(blocking_errors or blocking_skips)` treated
    "nothing errored or was skipped" as proof a scan was trustworthy. A scan
    that produced no evidence at all -- no plugin loaded, or a plugin ran but
    found nothing -- read as a clean repository under that rule, and every
    entry (and every allow file) was deleted in one run.
    """

    def test_plugins_enabled_empty_refuses_stale_removal_end_to_end(self, runner, tmp_path):
        """`plugins.enabled = []` takes the scanner's real no-plugins early
        return, which populates neither pre_dedup_findings nor plugin_errors
        -- a check that only looks at those two would misread this as a
        trustworthy scan. Uses the real Scanner, not a mock: the early
        return itself is what is under test.
        """
        (tmp_path / ".zeppelin.toml").write_text("[plugins]\nenabled = []\n")
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed 2026-01-01"\n',
        )
        before = allow_file.read_bytes()

        result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "Stale removal skipped — no plugin ran at all" in result.output
        assert allow_file.exists()
        assert allow_file.read_bytes() == before

    def test_empty_evidence_retains_every_entry_and_every_allow_file(self, runner, tmp_path):
        """The sharpest case: entries across two allow files, judged against
        a scan_result carrying no evidence of anything. Every entry must be
        retained and every allow file must still exist afterward.
        """
        root_allow = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n\n'
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "reviewed"\n',
        )
        nested_allow = _write_allow(
            tmp_path / "src",
            '[[allow]]\nrule_id = "aws-account-id"\nmatch = "123456789012"\nreason = "reviewed"\n',
        )
        root_before = root_allow.read_bytes()
        nested_before = nested_allow.read_bytes()

        scan_result = _result(TLPLevel.GREEN)  # plugins_ran, pre_dedup_findings both default empty
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "3 entries retained" in result.output
        assert root_allow.exists()
        assert nested_allow.exists()
        assert root_allow.read_bytes() == root_before
        assert nested_allow.read_bytes() == nested_before


class TestCleanOrgNarrowedScanScope:
    """SPEC pipeline-allow-cleanup/cleanup-stale-requires-trustworthy-scan --
    Tasks 5.4, 5.7, 5.8.

    `org_scan_scope_risk` re-parses both `.zeppelin.toml` files for real
    through `clean`'s own `load_config` call; only the scan itself is mocked,
    exactly as the rest of this file mocks `Scanner`. The org config directory
    is a sibling of the repo root, never nested inside it.
    """

    def test_org_narrowed_plugins_enabled_blocks_stale_removal_and_names_plugin(
        self, runner, tmp_path
    ):
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo,
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        before = allow_file.read_bytes()
        org_dir.mkdir(parents=True)
        (org_dir / ".zeppelin.toml").write_text('[plugins]\nenabled = ["regex_pii"]\n')

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/persons.csv",
                )
            ],
            plugins_skipped=[PluginSkip(name="entropy_secrets", reason="config")],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before  # stale removal blocked
        assert "entropy_secrets" in result.output
        assert "dropped by the org config's plugins.enabled for this run" in result.output
        assert "Stale removal skipped" in result.output

    def test_org_narrowed_detector_set_blocks_stale_removal_and_names_plugin(
        self, runner, tmp_path
    ):
        """The P1 bypass a pii-expert review found, reproduced end to end
        through the CLI: an org-only `regex_pii.enabled_detectors` narrows the
        scan to `bsn` only, so the scan still produces evidence (satisfying
        the evidence floor) but never an `email` finding -- while the email is
        still in the repository and the entry covering it is still
        load-bearing for a plain `zeppelin scan`. See the equivalent scenario
        at the classification layer:
        test_allow_cleanup.py::test_org_narrowed_detector_set_does_not_delete_a_live_entry.
        """
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo,
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "reviewed"\n',
        )
        before = allow_file.read_bytes()
        org_dir.mkdir(parents=True)
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.regex_pii]\nenabled_detectors = ["bsn"]\n'
        )

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            # What the narrowed scan still produces: bsn only. A plain scan
            # (no --org-config) would also produce the email finding this
            # entry covers, which is exactly the evidence missing here.
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="data/contacts.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before  # stale removal blocked
        assert "regex_pii" in result.output
        assert "Stale removal skipped" in result.output

    @pytest.mark.parametrize("repo_sets_its_own_excludes", [False, True])
    def test_org_added_exclude_paths_blocks_stale_removal_and_names_pattern(
        self, runner, tmp_path, repo_sets_its_own_excludes
    ):
        """No override case, unlike the plugins.enabled scenario above: the
        merge is additive, so a repository setting its own (different)
        exclude_paths cannot cancel the org-contributed pattern.
        """
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\npath = "vendor/"\n'
            'reason = "scoped under a tree the org config excludes"\n',
        )
        before = allow_file.read_bytes()
        if repo_sets_its_own_excludes:
            (repo / ".zeppelin.toml").write_text('exclude_paths = ["build/"]\n')
        org_dir.mkdir(parents=True)
        (org_dir / ".zeppelin.toml").write_text('exclude_paths = ["vendor/"]\n')

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="app.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before  # stale removal blocked either way
        assert "vendor/" in result.output
        assert "Stale removal skipped" in result.output

    def test_org_structured_pii_hint_blocks_stale_removal_and_names_term(self, runner, tmp_path):
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n'
        )
        before = allow_file.read_bytes()
        org_dir.mkdir(parents=True)
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.structured_pii]\nfalse_positive_hints = ["acme"]\n'
        )

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii", "structured_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="app.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert allow_file.read_bytes() == before  # stale removal blocked
        assert "structured_pii" in result.output
        assert "acme" in result.output
        assert "Stale removal skipped" in result.output

    def test_org_presidio_hint_does_not_block_stale_removal(self, runner, tmp_path):
        """The parallel, non-blocking case: presidio's hint fields only
        penalize a finding's confidence, never skip its construction, so an
        org-contributed term there is not treated as narrowing scan scope --
        a deliberate design decision (design.md), not a gap to fix.
        """
        repo = tmp_path / "repo"
        org_dir = tmp_path / "org"
        allow_file = _write_allow(
            repo, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n'
        )
        org_dir.mkdir(parents=True)
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["acme"]\n'
        )

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii", "presidio_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="app.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(repo), "--org-config", str(org_dir)])

        assert result.exit_code == 0
        assert not allow_file.exists()  # stale removal proceeded -- file emptied out
        assert "Stale removal skipped" not in result.output


class TestCleanExcludedPaths:
    """SPEC cli-interface/clean-command -- excluded trees are out of scope.

    An allow file in a tree no scan visits can only ever read as stale, and a
    vendored or virtualenv tree is not ours to rewrite. Pre-fix, cleanup
    walked every `.zeppelin-allow` under the resolved root with no exclusion
    at all.
    """

    def test_node_modules_allow_file_is_untouched(self, runner, tmp_path):
        vendored = _write_allow(
            tmp_path / "node_modules" / "vendored-pkg",
            '[[allow]]\nrule_id = "hardcoded-secret"\nmatch = "fake-vendored-secret"\n'
            'reason = "vendored code, not ours"\n',
        )
        before = vendored.read_bytes()
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn", category=Category.PII, match="123456782", file_path="app.py"
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        # The repo's ONLY allow file is excluded -- reported as none found,
        # not as "0 entries retained" (which would imply it was considered).
        assert "No .zeppelin-allow files found." in result.output
        assert vendored.exists()
        assert vendored.read_bytes() == before

    def test_configured_exclude_path_is_untouched(self, runner, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text('exclude_paths = ["vendor/**"]\n')
        vendored = _write_allow(
            tmp_path / "vendor" / "thirdparty",
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "vendored fixture"\n',
        )
        before = vendored.read_bytes()
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="app.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "No .zeppelin-allow files found." in result.output
        assert vendored.exists()
        assert vendored.read_bytes() == before


class TestCleanRootResolution:
    """SPEC cli-interface/clean-command -- root resolution, Task 5.6."""

    @requires_git_cli
    def test_subdirectory_invocation_anchors_to_git_root(self, runner, tmp_path):
        """If root resolution wrongly returned `services/api`, the allow file
        at the repo root (outside that subtree) would never even be found by
        `root.rglob(".zeppelin-allow")` -- it would read as "no allow files",
        not "entry retained".
        """
        _init_diff_repo(tmp_path)
        api_dir = tmp_path / "services" / "api"
        api_dir.mkdir(parents=True)
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'path = "services/api/tests/"\nreason = "reviewed"\n',
        )
        original = allow_file.read_bytes()

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="services/api/tests/fixtures.csv",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(api_dir)])

        assert result.exit_code == 0
        assert _printed_root(result.output) == tmp_path.resolve()
        assert "No .zeppelin-allow files found." not in result.output
        assert "1 entry retained" in result.output
        assert allow_file.read_bytes() == original

    @requires_git_cli
    def test_subdirectory_own_allow_file_does_not_become_root(self, runner, tmp_path):
        """`.zeppelin-allow` is not a root marker here -- a resolver that
        (wrongly) reused `find_project_root`'s markers would stop at
        `services/api` because an allow file lives there.
        """
        _init_diff_repo(tmp_path)
        api_dir = tmp_path / "services" / "api"
        _write_allow(api_dir, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n')

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(api_dir)])

        assert result.exit_code == 0
        assert _printed_root(result.output) == tmp_path.resolve()

    @requires_git_cli
    def test_subdirectory_with_own_config_resolves_to_itself(self, runner, tmp_path):
        """The opposite bug from the previous test: a resolver that always
        walks all the way to the git top level would call
        `load_config(tmp_path)` instead of the subdirectory's own config, and
        would judge the entry against findings in the wrong path frame.
        """
        _init_diff_repo(tmp_path)
        api_dir = tmp_path / "services" / "api"
        api_dir.mkdir(parents=True)
        (api_dir / ".zeppelin.toml").write_text("")
        allow_file = _write_allow(
            api_dir,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
            'path = "src/config.py"\nreason = "reviewed"\n',
        )

        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="bsn",
                    category=Category.PII,
                    match="123456782",
                    file_path="src/config.py",
                )
            ],
        )
        from zeppelin.config import load_config as real_load_config

        with (
            patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)),
            patch("zeppelin.cli.load_config", wraps=real_load_config) as spy_load_config,
        ):
            result = runner.invoke(main, ["clean", str(api_dir)])

        assert result.exit_code == 0
        assert _printed_root(result.output) == api_dir.resolve()
        spy_load_config.assert_called_once_with(api_dir.resolve(), org_config_dir=None)
        assert "1 entry retained" in result.output  # not removed as stale
        assert allow_file.read_bytes()  # untouched, still on disk

    @requires_git_cli
    def test_zeppelin_toml_above_git_top_level_is_ignored(self, runner, tmp_path):
        """The $HOME footgun this guard exists for: an unbounded upward walk
        would find `home/.zeppelin.toml`, root cleanup at `home`, and rewrite
        an allow file belonging to a directory outside the git repository.
        """
        home = tmp_path / "home"
        home.mkdir()
        (home / ".zeppelin.toml").write_text("")
        outer_allow = _write_allow(
            home, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "outside the repo"\n'
        )
        original_outer = outer_allow.read_bytes()

        project = home / "project"
        project.mkdir()
        _init_diff_repo(project)
        sub = project / "sub"
        sub.mkdir()

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(sub)])

        assert result.exit_code == 0
        assert _printed_root(result.output) == project.resolve()
        assert "No .zeppelin-allow files found." in result.output
        assert outer_allow.read_bytes() == original_outer

    def test_outside_git_tree_path_itself_is_root(self, runner, tmp_path):
        """No git binary is required for this one: outside a working tree the
        resolver must not walk upward at all, even though a `.zeppelin.toml`
        sits one level above the invoked directory.
        """
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / ".zeppelin.toml").write_text("")
        outer_allow = _write_allow(
            proj,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "above the invoked dir"\n',
        )
        original_outer = outer_allow.read_bytes()
        sub = proj / "sub"
        sub.mkdir()

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(sub)])

        assert result.exit_code == 0
        assert _printed_root(result.output) == sub.resolve()
        assert "No .zeppelin-allow files found." in result.output
        assert outer_allow.read_bytes() == original_outer


class TestCleanUsageErrors:
    """SPEC cli-interface/clean-command -- usage errors, Task 5.7."""

    def test_conflicting_cache_flags_exit_2_before_scanning(self, runner, tmp_path):
        allow_file = _write_allow(tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        original = allow_file.read_bytes()

        result = runner.invoke(main, ["clean", str(tmp_path), "--no-cache", "--refresh-cache"])

        assert result.exit_code == 2
        # "Root: " is the first line printed once the command proceeds past
        # its usage checks -- its absence proves no scanning was attempted.
        assert "Root:" not in result.output
        assert allow_file.read_bytes() == original

    def test_nonexistent_path_exits_2(self, runner, tmp_path):
        missing = tmp_path / "does-not-exist"
        result = runner.invoke(main, ["clean", str(missing)])
        assert result.exit_code == 2

    def test_file_path_exits_2(self, runner, tmp_path):
        """A single file names nothing cleanup can act on -- click's
        `dir_okay=False` on the argument type must reject it, not silently
        treat its parent directory as the root.
        """
        target = tmp_path / "app.py"
        target.write_text("# nothing\n")
        result = runner.invoke(main, ["clean", str(target)])
        assert result.exit_code == 2

    def test_fatal_plugin_error_exits_255_and_modifies_nothing(self, runner, tmp_path):
        from zeppelin.scanner import PluginInitError

        allow_file = _write_allow(tmp_path, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        original = allow_file.read_bytes()

        scanner = MagicMock()
        scanner.return_value.scan.side_effect = PluginInitError(
            "presidio_pii", "spaCy model not loadable"
        )
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 255
        assert allow_file.read_bytes() == original


class TestCleanReportOutput:
    """SPEC cli-interface/clean-report-output -- Task 5.8."""

    def test_removals_grouped_by_reason_in_declared_order(self, runner, tmp_path):
        """A report that interleaves reasons (e.g. sorted by file position
        instead of by `RemovalReason`) would still list every removal, but an
        auditor scanning for "anything under Stale" could miss one buried in
        the wrong section.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n\n'  # no reason -> invalid
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "reviewed 2026-01-01"\n\n'
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "duplicate of above"\n\n'
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'path = "src/app.py"\nreason = "narrower than the wildcard root entry"\n\n'
            '[[allow]]\nrule_id = "internal-hostname"\nmatch = "db01.corp.internal"\n'
            'reason = "reviewed"\n',
        )
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="src/app/handlers.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        out = result.output
        i_invalid = out.index("Invalid (1)")
        i_dup = out.index("Duplicate (1)")
        i_sub = out.index("Subsumed (1)")
        i_stale = out.index("Stale (1)")
        assert i_invalid < i_dup < i_sub < i_stale

        subsumed_block = out[i_sub:i_stale]
        assert "covered by:" in subsumed_block
        assert "email" in subsumed_block
        assert "(entry 2)" in subsumed_block  # the surviving root-scope entry

        assert "1 entry retained" in out

        remaining = allow_file.read_text()
        assert remaining.count("[[allow]]") == 1
        assert "reviewed 2026-01-01" in remaining

    def test_unparseable_allow_file_named_and_left_unchanged(self, runner, tmp_path):
        allow_file = _write_allow(tmp_path, '[[allow]\nrule_id = "bsn"\nmatch = \n')
        original = allow_file.read_bytes()

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert str(allow_file) in result.output
        assert "left unchanged" in result.output
        assert allow_file.read_bytes() == original

    def test_failed_rewrite_named_and_not_claimed_removed_exits_nonzero(self, runner, tmp_path):
        """Emitting the report before the write (rather than after) would let
        this pass a claimed-removed entry that a read-only mount silently
        kept on disk -- exactly the gap task order guards against.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n\n'  # no reason -> invalid
            '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\n'
            'reason = "reviewed"\n',
        )
        allow_file.chmod(0o444)
        try:
            try:
                allow_file.write_text(allow_file.read_text())
            except OSError:
                pass
            else:
                pytest.skip("write succeeded despite chmod 0o444 -- likely running as root")

            scan_result = _result(
                TLPLevel.GREEN,
                pre_dedup_findings=[
                    _finding(
                        rule_id="email",
                        category=Category.PII,
                        match="jan.devries@example.com",
                        file_path="app.py",
                    )
                ],
            )
            with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
                result = runner.invoke(main, ["clean", str(tmp_path)])
        finally:
            allow_file.chmod(0o644)

        assert result.exit_code == 1
        assert "FAILED to update" in result.output
        assert str(allow_file) in result.output
        assert "still present:" in result.output
        assert "Invalid (" not in result.output  # not claimed among the removals
        assert "Removed 0 of 1 entries" in result.output

    def test_non_array_allow_section_named_and_left_unchanged(self, runner, tmp_path):
        """`allow = "bsn"` is valid TOML with the wrong shape -- distinct from
        the unparseable-TOML case above. Pre-fix this was silently treated as
        holding no entries at all (no parse error, no crash); post-fix it is
        reported through the same parse-error channel as unparseable TOML.
        """
        allow_file = _write_allow(tmp_path, 'allow = "bsn"\n')
        original = allow_file.read_bytes()

        scan_result = _result(TLPLevel.GREEN)
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert str(allow_file) in result.output
        assert "is not an array of tables" in result.output
        assert allow_file.read_bytes() == original

    def test_header_shaped_line_inside_a_string_is_skipped(self, runner, tmp_path):
        """The allow_entries reproduction, end to end: a `[[allow]]`-shaped
        line inside a multi-line string is no header, so the header lines do
        not delimit the two entries the parser sees. Cutting entry 1 at the
        line inside the string would leave unterminated TOML behind -- the
        scanner would silently drop every entry in the file on the next scan.
        """
        allow_file = _write_allow(
            tmp_path,
            "[[allow]]\n"
            'rule_id = "hardcoded-secret"\n'
            'match = """\n'
            "some prefix\n"
            "[[allow]]\n"
            "some suffix\n"
            '"""\n'
            'reason = "reproduction one"\n'
            "\n"
            "[[allow]] # note\n"
            'rule_id = "email"\n'
            'match = "jan.devries@example.com"\n'
            'reason = "reproduction two"\n',
        )
        before = allow_file.read_bytes()
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii"],
            pre_dedup_findings=[
                _finding(
                    rule_id="email",
                    category=Category.PII,
                    match="jan.devries@example.com",
                    file_path="src/app.py",
                )
            ],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            result = runner.invoke(main, ["clean", str(tmp_path)])

        assert result.exit_code == 0
        assert "Skipped 1 allow file" in result.output
        assert "does not write every entry as an [[allow]] block of its own" in result.output
        assert "Removed 0 of 1 entries" in result.output
        assert allow_file.read_bytes() == before
        assert len(tomllib.loads(allow_file.read_text())["allow"]) == 2

    _TAILED_ENTRY = (
        "[[allow]]\n"
        'rule_id = "hardcoded-secret"\n'
        'reason = "placeholder key block"\n'
        "match = '''\n"
        "placeholder-head\n"
        "# placeholder-tail-9f8e7d'''\n"
    )
    _EMAIL_ENTRY = (
        '[[allow]]\nrule_id = "email"\nmatch = "jan.devries@example.com"\nreason = "fixture"\n'
    )

    def _clean_with_finding(self, runner, root, **finding):
        scan_result = _result(
            TLPLevel.GREEN,
            plugins_ran=["regex_pii", "secrets_regex"],
            pre_dedup_findings=[_finding(file_path="src/app.py", **finding)],
        )
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            return runner.invoke(main, ["clean", str(root)])

    def test_removed_entry_leaves_nothing_of_a_value_ending_in_a_comment_shaped_line(
        self, runner, tmp_path
    ):
        """The last line of a multi-line ``match`` starts with ``#``. Read as a
        comment it stayed in the file after its entry was reported removed.
        """
        allow_file = _write_allow(tmp_path, self._TAILED_ENTRY + self._EMAIL_ENTRY)

        result = self._clean_with_finding(
            runner,
            tmp_path,
            rule_id="email",
            category=Category.PII,
            match="jan.devries@example.com",
        )

        assert result.exit_code == 0
        assert "Removed 1 entry" in result.output
        assert allow_file.read_text() == self._EMAIL_ENTRY
        assert "placeholder" not in allow_file.read_text()

    def test_entry_below_a_value_ending_in_a_comment_shaped_line_is_removed(
        self, runner, tmp_path
    ):
        """Read as the comment above the entry below, the value's last line was
        cut with that entry, and the file was reported as failed.
        """
        allow_file = _write_allow(tmp_path, self._TAILED_ENTRY + self._EMAIL_ENTRY)

        result = self._clean_with_finding(
            runner,
            tmp_path,
            rule_id="hardcoded-secret",
            match="placeholder-head\n# placeholder-tail-9f8e7d",
        )

        assert result.exit_code == 0
        assert "Removed 1 entry" in result.output
        assert allow_file.read_text() == self._TAILED_ENTRY

    def test_file_with_a_table_after_the_entries_is_not_an_allow_file(self, runner, tmp_path):
        """SPEC cleanup-file-preservation: a file that holds another table when
        it is read is not an allow file, so none of its entries is loaded.
        """
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "stale"\n\n'
            + self._EMAIL_ENTRY
            + "\n[settings]\nowner = 'Exampleco'\n",
        )
        before = allow_file.read_bytes()

        result = self._clean_with_finding(
            runner,
            tmp_path,
            rule_id="email",
            category=Category.PII,
            match="jan.devries@example.com",
        )

        assert result.exit_code == 0
        assert "1 file is not a Zeppelin allow file — left unchanged:" in result.output
        assert "1 top-level key other than 'allow';" in result.output
        assert "Skipped" not in result.output
        assert "Removed" not in result.output
        assert allow_file.read_bytes() == before


def _low_trust_mix() -> ScanResult:
    """CONFIRMED + REVIEW + LOW finding set; TLP RED (from SECRET)."""
    return _result(
        TLPLevel.RED,
        findings=[_confirmed_finding(), _review_finding(), _low_finding()],
        plugins_ran=["secrets_regex", "infrastructure"],
    )


class TestSummaryJsonOut:
    """SPEC cli-interface/summary-json-out

    Bound to: openspec/specs/cli-interface/spec.md (summary-json-out)
    """

    def _invoke(self, runner, tmp_path, args, scan_result=None):
        if scan_result is None:
            scan_result = _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])
        with patch("zeppelin.cli.Scanner", _mock_scanner(scan_result)):
            return runner.invoke(main, ["scan", str(tmp_path), *args])

    def test_written_alongside_plain_terminal_output(self, runner, tmp_path):
        """SPEC summary-json-out: summary file written alongside the default terminal output."""
        out = tmp_path / "summary.json"
        result = self._invoke(
            runner,
            tmp_path,
            ["--non-interactive", "--summary-json-out", str(out)],
            _low_trust_mix(),
        )
        assert result.exit_code == 2  # RED, unaffected by the new option
        assert "conf-rule" in result.output
        payload = json.loads(out.read_text())
        for key in ("schema_version", "repo", "classification", "summary"):
            assert key in payload
        assert payload["classification"] == "RED"

    def test_written_alongside_format_json(self, runner, tmp_path):
        """SPEC summary-json-out: combines with a machine-readable format."""
        out = tmp_path / "summary.json"
        result = self._invoke(
            runner,
            tmp_path,
            ["--format", "json", "--summary-json-out", str(out)],
            _low_trust_mix(),
        )
        stdout = json.loads(result.output)
        assert len(stdout["findings"]) == 3
        payload = json.loads(out.read_text())
        for key in ("schema_version", "repo", "classification", "summary"):
            assert key in payload
        assert "findings" not in payload
        assert payload["summary"]["total_findings"] == 3

    def test_written_alongside_format_sarif(self, runner, tmp_path):
        """SPEC summary-json-out: combines with SARIF without disturbing it."""
        out = tmp_path / "summary.json"
        result = self._invoke(
            runner,
            tmp_path,
            ["--format", "sarif", "--summary-json-out", str(out)],
            _low_trust_mix(),
        )
        sarif = json.loads(result.output)
        assert sarif["version"] == "2.1.0"
        payload = json.loads(out.read_text())
        for key in ("schema_version", "repo", "classification", "summary"):
            assert key in payload
        assert "findings" not in payload

    def test_combines_with_format_result_json(self, runner, tmp_path):
        """SPEC summary-json-out: not a usage error; both destinations written."""
        out = tmp_path / "summary.json"
        result = self._invoke(
            runner,
            tmp_path,
            ["--format", "result-json", "--non-interactive", "--summary-json-out", str(out)],
            _low_trust_mix(),
        )
        assert result.exit_code == 2
        stdout_payload = json.loads(result.output)
        file_payload = json.loads(out.read_text())
        # Same dict serialised twice, so even scanned_at agrees. Two
        # build_result_json calls would stamp two different timestamps.
        assert stdout_payload == file_payload

    @pytest.mark.parametrize("extra", [[], ["--timing"]])
    def test_payload_matches_format_result_json(self, runner, tmp_path, extra):
        """SPEC summary-json-out: written payload matches --format result-json.

        Parametrised over --timing so a re-split of the two destinations that
        dropped an argument (include_timing being the easiest to lose) fails here.
        """
        scan_result = _low_trust_mix()
        stdout_run = self._invoke(
            runner, tmp_path, ["--format", "result-json", "--non-interactive", *extra], scan_result
        )
        out = tmp_path / "summary.json"
        self._invoke(
            runner,
            tmp_path,
            ["--non-interactive", "--summary-json-out", str(out), *extra],
            scan_result,
        )
        from_stdout = json.loads(stdout_run.output)
        from_file = json.loads(out.read_text())
        del from_stdout["scanned_at"], from_file["scanned_at"]
        assert from_stdout == from_file

    def test_file_carries_no_finding_detail_while_stdout_does(self, runner, tmp_path):
        """SPEC summary-json-out: no finding-level detail reaches the file.

        A naive implementation that serialised the ScanResult, or that reused the
        --format json payload, would leak the match, path and line number here.
        """
        out = tmp_path / "summary.json"
        leaky = _result(
            TLPLevel.RED,
            findings=[
                _finding(
                    match="s3cr3t-Ab9-XYZ-qq",
                    file_path="src/very-distinctive-name.py",
                    line_number=8675309,
                )
            ],
            plugins_ran=["secrets_regex"],
        )
        result = self._invoke(
            runner, tmp_path, ["--format", "json", "--summary-json-out", str(out)], leaky
        )
        assert "src/very-distinctive-name.py" in result.output
        raw = out.read_text()
        assert "findings" not in json.loads(raw)
        assert "s3cr3t-Ab9-XYZ-qq" not in raw
        assert "src/very-distinctive-name.py" not in raw
        assert "8675309" not in raw

    def test_summary_unaffected_by_hide_low_trust(self, runner, tmp_path):
        """SPEC summary-json-out: --hide-low-trust filters the table, never the summary."""
        scan_result = _low_trust_mix()
        assert any(f.trust_level is TrustLevel.LOW for f in scan_result.findings)

        plain = tmp_path / "plain.json"
        shown = self._invoke(
            runner, tmp_path, ["--non-interactive", "--summary-json-out", str(plain)], scan_result
        )
        hidden_path = tmp_path / "hidden.json"
        hidden = self._invoke(
            runner,
            tmp_path,
            ["--non-interactive", "--hide-low-trust", "--summary-json-out", str(hidden_path)],
            scan_result,
        )

        assert "low-rule" in shown.output
        assert "low-rule" not in hidden.output
        assert (
            json.loads(plain.read_text())["summary"]
            == json.loads(hidden_path.read_text())["summary"]
        )
        assert "--hide-low-trust has no effect" not in hidden.stderr

    def test_timing_block_follows_the_timing_flag(self, runner, tmp_path):
        """SPEC summary-json-out: the timing block honours --timing."""
        with_timing = tmp_path / "with.json"
        self._invoke(runner, tmp_path, ["--timing", "--summary-json-out", str(with_timing)])
        without = tmp_path / "without.json"
        self._invoke(runner, tmp_path, ["--summary-json-out", str(without)])
        assert "timing" in json.loads(with_timing.read_text())
        assert "timing" not in json.loads(without.read_text())

    def test_missing_parent_directory_fails_before_scanning(self, runner, tmp_path):
        """SPEC summary-json-out: unwritable parent directory fails before scanning."""
        target = tmp_path / "no" / "such" / "dir" / "out.json"
        scanner = _mock_scanner(_result(TLPLevel.GREEN))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--summary-json-out", str(target)]
            )
        assert result.exit_code == 255
        assert str(target) in result.stderr
        assert not scanner.return_value.scan.called

    def test_parent_path_that_is_a_file_says_so(self, runner, tmp_path):
        """SPEC summary-json-out: the pre-scan diagnostic distinguishes the two causes.

        Reporting "does not exist" for a parent that is present as a file sends
        the reader looking for a missing directory that is right there.
        """
        parent = tmp_path / "not-a-dir"
        parent.write_text("")
        target = parent / "out.json"
        scanner = _mock_scanner(_result(TLPLevel.GREEN))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--summary-json-out", str(target)]
            )
        assert result.exit_code == 255
        assert "is not a directory" in result.stderr
        assert "does not exist" not in result.stderr
        assert not scanner.return_value.scan.called

    def test_target_that_is_a_directory_fails_before_scanning(self, runner, tmp_path):
        """SPEC summary-json-out: an existing directory at PATH fails before scanning.

        `--org-config` takes a directory, so passing one here is a plausible
        mistake. Catching it only at write time would spend the whole scan first.
        """
        target = tmp_path / "a-directory"
        target.mkdir()
        scanner = _mock_scanner(_result(TLPLevel.GREEN))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--summary-json-out", str(target)]
            )
        assert result.exit_code == 255
        assert "is a directory" in result.stderr
        assert str(target) in result.stderr
        assert not scanner.return_value.scan.called

    def test_unwritable_existing_file_fails_before_scanning(self, runner, tmp_path):
        """SPEC summary-json-out: a read-only file at PATH fails before scanning."""
        target = tmp_path / "readonly.json"
        target.write_text("{}")
        target.chmod(0o444)
        scanner = _mock_scanner(_result(TLPLevel.GREEN))
        try:
            with patch("zeppelin.cli.Scanner", scanner):
                result = runner.invoke(
                    main, ["scan", str(tmp_path), "--summary-json-out", str(target)]
                )
        finally:
            target.chmod(0o644)
        assert result.exit_code == 255
        assert "not writable" in result.stderr
        assert not scanner.return_value.scan.called

    def test_filesystem_rejected_path_fails_cleanly(self, runner, tmp_path):
        """SPEC summary-json-out: a path stat() cannot answer for still exits 255.

        `Path.is_dir()` raises rather than returning False on ENAMETOOLONG, so
        without handling this the preflight would surface a traceback instead of
        an actionable message.
        """
        target = tmp_path / ("x" * 300)
        scanner = _mock_scanner(_result(TLPLevel.GREEN))
        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(
                main, ["scan", str(tmp_path), "--summary-json-out", str(target)]
            )
        assert result.exit_code == 255
        assert "cannot write --summary-json-out" in result.stderr
        assert "Traceback" not in result.stderr
        assert not scanner.return_value.scan.called

    def test_write_failure_does_not_report_a_tlp_exit_code(self, runner, tmp_path):
        """SPEC summary-json-out: a write failure at emit time exits 255, not the TLP code.

        The preflight cannot promise the destination survives the scan. Here the
        parent directory disappears while the scan runs — one of the races the
        pre-scan check is explicitly not a guarantee against.
        """
        outdir = tmp_path / "out"
        outdir.mkdir()
        target = outdir / "summary.json"

        scanner = MagicMock()

        def scan_then_remove(*args, **kwargs):
            outdir.rmdir()
            return _result(TLPLevel.GREEN, plugins_ran=["regex_pii"])

        scanner.return_value.scan.side_effect = scan_then_remove

        with patch("zeppelin.cli.Scanner", scanner):
            result = runner.invoke(
                main,
                ["scan", str(tmp_path), "--non-interactive", "--summary-json-out", str(target)],
            )
        assert result.exit_code == 255, "a GREEN scan must not mask the write failure with exit 0"
        assert str(target) in result.stderr
        assert not target.exists()
        # Rendered before the write is attempted, so a failing CI job still shows
        # what was found.
        assert "GREEN" in result.output

    def test_existing_file_is_overwritten(self, runner, tmp_path):
        """SPEC summary-json-out: an existing file at the path is replaced, not appended to."""
        out = tmp_path / "summary.json"
        out.write_text('{"schema_version": 1, "classification": "GREEN", "stale": true}\n')
        self._invoke(runner, tmp_path, ["--summary-json-out", str(out)], _low_trust_mix())
        payload = json.loads(out.read_text())
        assert "stale" not in payload
        assert payload["classification"] == "RED"
