"""Tests for the gitleaks plugin suppress_placeholder_values feature.

Real-world trigger: gitleaks' hashicorp-tf-password rule was matching
"REDACTED" in sanitised Terraform files. Any finding whose matched value,
after stripping surrounding quotes and whitespace, appears in the
suppress_placeholder_values list must be returned marked, so that the
pipeline reports it as suppressed and not as an active finding.

Design under test
-----------------
- Default list includes: REDACTED, CHANGEME, PLACEHOLDER, YOUR_PASSWORD_HERE,
  REPLACE_ME, EXAMPLE, TODO, FIXME, DUMMY, FAKE, TEST, SAMPLE
- Comparison is case-insensitive
- Quotes (single and double) are stripped, then whitespace is stripped
- A user-supplied list REPLACES the defaults (not extends them)
- An empty list disables suppression entirely
- Values that are not on the list pass through unchanged
"""

import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from zeppelin.models import ScanContext
from zeppelin.plugins.gitleaks import GitleaksPlugin

# Tests that call plugin.scan() mock shutil.which themselves and assert on the
# real GitleaksPlugin behaviour — the conftest autouse stub must not override them.
pytestmark = pytest.mark.real_gitleaks

# ---------------------------------------------------------------------------
# Constants shared across tests
# ---------------------------------------------------------------------------

_PATCH_WHICH = "zeppelin.plugins.gitleaks.shutil.which"
_PATCH_RUN = "subprocess.run"
_BINARY = "/usr/local/bin/gitleaks"

# A gitleaks report item template for the hashicorp-tf-password rule —
# the exact real-world scenario that motivated this feature.
_TF_PASSWORD_ITEM_TEMPLATE = {
    "RuleID": "hashicorp-tf-password",
    "Description": "HashiCorp Terraform password",
    "File": "infrastructure/main.tf",
    "StartLine": 14,
    "Commit": "",
    "Entropy": 2.1,
    "Fingerprint": "fp-tf-001",
}


def _make_run(report_data, *, returncode: int = 1):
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


def _marked(findings) -> list[bool]:
    """Per finding, whether the placeholder list marked it as suppressed."""
    return [f.metadata.get("suppress_placeholder_values") is True for f in findings]


def _tf_item(match_value: str) -> dict:
    """Build a gitleaks report item for the TF password rule with the given match."""
    return {**_TF_PASSWORD_ITEM_TEMPLATE, "Secret": match_value, "Match": match_value}


# ---------------------------------------------------------------------------
# Unit tests: _is_placeholder_value
# ---------------------------------------------------------------------------


class TestIsPlaceholderValue:
    """Unit tests for the internal placeholder-detection helper.

    These test the raw logic in isolation so that integration failures
    can be distinguished from core-logic failures.
    """

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (unquoted)
    def test_redacted_is_placeholder(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("REDACTED") is True

    # SPEC plugins-gitleaks/placeholder-suppression: (default blocklist — CHANGEME)
    def test_changeme_is_placeholder(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("CHANGEME") is True

    # SPEC plugins-gitleaks/placeholder-suppression: (default blocklist — PLACEHOLDER)
    def test_placeholder_is_placeholder(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("PLACEHOLDER") is True

    # SPEC plugins-gitleaks/placeholder-suppression: real secret not suppressed
    def test_real_value_is_not_placeholder(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("xK9#mP2$vL5@nQ8") is False

    # SPEC plugins-gitleaks/placeholder-suppression: case-insensitive match
    def test_case_insensitive_redacted(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("redacted") is True

    # SPEC plugins-gitleaks/placeholder-suppression: case-insensitive match
    def test_case_insensitive_mixed(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("Changeme") is True

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (double-quoted)
    def test_double_quoted_redacted(self):
        """Gitleaks returns the matched substring including surrounding quotes."""
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value('"REDACTED"') is True

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (single-quoted)
    def test_single_quoted_redacted(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("'REDACTED'") is True

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (unquoted)
    def test_no_quotes_redacted(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value("REDACTED") is True

    # SPEC plugins-gitleaks/placeholder-suppression: quoted with inner whitespace
    def test_quoted_with_whitespace(self):
        """Whitespace inside quotes but outside the token is stripped."""
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value('"  REDACTED  "') is True

    # SPEC plugins-gitleaks/placeholder-suppression: real secret not suppressed
    def test_high_entropy_value_not_placeholder(self):
        plugin = GitleaksPlugin()
        assert plugin._is_placeholder_value('"xK9#mP2$vL5@nQ8"') is False

    # Custom suppress list

    # SPEC plugins-gitleaks/placeholder-suppression: custom list replaces defaults
    def test_custom_list_suppresses_custom_value(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": ["CUSTOM_PLACEHOLDER"]})
        assert plugin._is_placeholder_value("CUSTOM_PLACEHOLDER") is True

    # SPEC plugins-gitleaks/placeholder-suppression: custom list replaces defaults
    def test_custom_list_does_not_suppress_redacted(self):
        """User-supplied list replaces defaults — REDACTED is no longer suppressed."""
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": ["CUSTOM_PLACEHOLDER"]})
        assert plugin._is_placeholder_value("REDACTED") is False

    # SPEC plugins-gitleaks/placeholder-suppression: empty list disables suppression
    def test_empty_list_disables_suppression(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": []})
        assert plugin._is_placeholder_value("REDACTED") is False

    # SPEC plugins-gitleaks/placeholder-suppression: empty list disables suppression
    def test_empty_list_disables_suppression_changeme(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": []})
        assert plugin._is_placeholder_value("CHANGEME") is False

    # SPEC plugins-gitleaks/placeholder-suppression: (custom list case-insensitive)
    def test_custom_list_case_insensitive(self):
        """Custom entries also match case-insensitively."""
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": ["CUSTOM_PLACEHOLDER"]})
        assert plugin._is_placeholder_value('"custom_placeholder"') is True


# ---------------------------------------------------------------------------
# Integration tests: suppress_placeholder_values via scan()
# ---------------------------------------------------------------------------


class TestSuppressPlaceholderValuesIntegration:
    """End-to-end tests that run through scan() to confirm suppression
    works in the real pipeline path, not just in the helper method."""

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (double-quoted)
    def test_default_suppresses_double_quoted_redacted(self, tmp_path):
        """The motivating case: hashicorp-tf-password matching "REDACTED"."""
        data = [_tf_item('"REDACTED"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: case-insensitive match
    def test_default_suppresses_lowercase_redacted(self, tmp_path):
        data = [_tf_item('"redacted"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: (default blocklist — CHANGEME integration)
    def test_default_suppresses_changeme(self, tmp_path):
        data = [_tf_item('"CHANGEME"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: (default blocklist — PLACEHOLDER integration)
    def test_default_suppresses_placeholder(self, tmp_path):
        data = [_tf_item('"PLACEHOLDER"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: real secret not suppressed
    def test_real_value_not_suppressed(self, tmp_path):
        """A high-entropy realistic secret must pass through."""
        data = [_tf_item('"xK9#mP2$vL5@nQ8"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert len(findings) == 1
        assert findings[0].match == '"xK9#mP2$vL5@nQ8"'
        assert _marked(findings) == [False]

    # SPEC plugins-gitleaks/placeholder-suppression: custom list replaces defaults
    def test_custom_list_suppresses_custom_suppresses_not_redacted(self, tmp_path):
        """User list replaces defaults: CUSTOM_PLACEHOLDER is suppressed,
        but REDACTED now passes through."""
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": ["CUSTOM_PLACEHOLDER"]})
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        data_custom = [_tf_item('"CUSTOM_PLACEHOLDER"')]
        data_redacted = [_tf_item('"REDACTED"')]

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data_custom)),
        ):
            findings_custom = plugin.scan(context)

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data_redacted)),
        ):
            findings_redacted = plugin.scan(context)

        assert _marked(findings_custom) == [True], "CUSTOM_PLACEHOLDER should be suppressed"
        assert _marked(findings_redacted) == [False], "REDACTED is not in the custom list"

    # SPEC plugins-gitleaks/placeholder-suppression: empty list disables suppression
    def test_empty_list_disables_suppression_via_scan(self, tmp_path):
        """With suppress_placeholder_values = [], REDACTED must produce a finding."""
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": []})
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        data = [_tf_item('"REDACTED"')]

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert len(findings) == 1
        assert findings[0].match == '"REDACTED"'
        assert _marked(findings) == [False]

    # SPEC plugins-gitleaks/placeholder-suppression: only placeholder findings dropped
    # from mixed report
    def test_only_placeholder_findings_are_marked(self, tmp_path):
        """Suppression is per-finding: only the placeholder is marked."""
        data = [
            _tf_item('"REDACTED"'),  # should be suppressed
            {
                "RuleID": "github-pat",
                "Description": "GitHub Personal Access Token",
                "File": "deploy.sh",
                "StartLine": 3,
                "Secret": "ghp_1234567890abcdefABCDEF",
                "Match": "ghp_1234567890abcdefABCDEF",
                "Commit": "",
                "Entropy": 4.2,
                "Fingerprint": "fp-gh-001",
            },
        ]
        plugin = GitleaksPlugin()
        context = ScanContext(
            root=tmp_path, files=[Path("infrastructure/main.tf"), Path("deploy.sh")]
        )

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert [f.rule_id for f in findings] == ["hashicorp-tf-password", "github-pat"]
        assert _marked(findings) == [True, False]

    # SPEC plugins-gitleaks/placeholder-suppression: a placeholder finding in an excluded file
    def test_placeholder_in_a_file_out_of_scope_is_not_returned(self, tmp_path):
        data = [_tf_item('"REDACTED"')]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("deploy.sh")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert findings == []

    # SPEC plugins-gitleaks/placeholder-suppression: a placeholder finding in a scan result
    def test_placeholder_finding_in_a_scan_result(self, tmp_path):
        from zeppelin.config import ZeppelinConfig
        from zeppelin.models import TLPLevel
        from zeppelin.scanner import Scanner

        (tmp_path / "infrastructure").mkdir()
        (tmp_path / "infrastructure" / "main.tf").write_text('password = "CHANGEME"\n')
        config = ZeppelinConfig(plugins_enabled=["gitleaks"])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run([_tf_item('"CHANGEME"')])),
        ):
            result = Scanner(config, cache_mode="off").scan(tmp_path)

        assert result.counts["active"] == 0
        assert result.counts["suppressed"] == 1
        assert result.tlp_level is TLPLevel.GREEN

    # SPEC plugins-gitleaks/placeholder-suppression: the mark survives the history scan
    def test_placeholder_from_the_history_scan_keeps_the_mark(self, tmp_path):
        from zeppelin.plugins.gitleaks import _as_history_finding

        plugin = GitleaksPlugin()
        report = tmp_path / "report.json"
        report.write_text(json.dumps([{**_tf_item('"REDACTED"'), "Commit": "c6c88a5d0f1e"}]))
        (finding,) = plugin._parse_report(report, tmp_path, returncode=1)
        in_history = _as_history_finding(finding, "old/main.tf")

        assert in_history.commit == "c6c88a5d0f1e"
        assert _marked([in_history]) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: a placeholder finding under a lossy file name
    def test_placeholder_under_a_lossy_file_name_keeps_the_mark(self, tmp_path):
        name = os.fsdecode(b"caf\xe9.tf")
        (tmp_path / name).write_text('password = "REDACTED"\n')
        lossy = os.fsencode(name).decode("utf-8", "replace")
        data = [{**_tf_item('"REDACTED"'), "File": lossy, "StartLine": 1}]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path(name)])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert [f.file_path for f in findings] == [name]
        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (single-quoted)
    def test_single_quoted_value_suppressed(self, tmp_path):
        """Single-quoted placeholders are also stripped and matched."""
        data = [_tf_item("'REDACTED'")]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]

    # SPEC plugins-gitleaks/placeholder-suppression: REDACTED suppressed (unquoted)
    def test_unquoted_value_suppressed(self, tmp_path):
        """Values without any surrounding quotes are also suppressed."""
        data = [_tf_item("REDACTED")]
        plugin = GitleaksPlugin()
        context = ScanContext(root=tmp_path, files=[Path("infrastructure/main.tf")])

        with (
            patch(_PATCH_WHICH, return_value=_BINARY),
            patch(_PATCH_RUN, side_effect=_make_run(data)),
        ):
            findings = plugin.scan(context)

        assert _marked(findings) == [True]


# ---------------------------------------------------------------------------
# Unit tests: configure() — suppress_placeholder_values option
# ---------------------------------------------------------------------------


class TestConfigureSuppressPlaceholderValues:
    """Verify that configure() correctly sets the suppress list."""

    # SPEC plugins-gitleaks/plugin-configuration: (default suppress list includes REDACTED)
    def test_default_includes_redacted(self):
        plugin = GitleaksPlugin()
        plugin.configure({})
        assert "REDACTED" in {v.upper() for v in plugin._suppress_placeholder_values}

    # SPEC plugins-gitleaks/plugin-configuration: (default suppress list includes CHANGEME)
    def test_default_includes_changeme(self):
        plugin = GitleaksPlugin()
        plugin.configure({})
        assert "CHANGEME" in {v.upper() for v in plugin._suppress_placeholder_values}

    # SPEC plugins-gitleaks/plugin-configuration: (default suppress list includes PLACEHOLDER)
    def test_default_includes_placeholder(self):
        plugin = GitleaksPlugin()
        plugin.configure({})
        assert "PLACEHOLDER" in {v.upper() for v in plugin._suppress_placeholder_values}

    # SPEC plugins-gitleaks/plugin-configuration: custom suppress list
    def test_custom_list_stored(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": ["MY_SENTINEL"]})
        assert plugin._suppress_placeholder_values == frozenset({"MY_SENTINEL"})

    # SPEC plugins-gitleaks/plugin-configuration: empty suppress list
    def test_empty_list_stored(self):
        plugin = GitleaksPlugin()
        plugin.configure({"suppress_placeholder_values": []})
        assert plugin._suppress_placeholder_values == frozenset()

    # SPEC plugins-gitleaks/plugin-configuration: (defaults present without configure())
    def test_fresh_instance_has_defaults(self):
        """Defaults must be present even without calling configure()."""
        plugin = GitleaksPlugin()
        assert "REDACTED" in {v.upper() for v in plugin._suppress_placeholder_values}
