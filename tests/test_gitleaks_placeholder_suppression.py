"""Tests for the gitleaks plugin suppress_placeholder_values feature.

Real-world trigger: gitleaks' hashicorp-tf-password rule was matching
"REDACTED" in sanitised Terraform files. Any finding whose matched value,
after stripping surrounding quotes and whitespace, appears in the
suppress_placeholder_values list must be dropped before it enters the
pipeline.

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

        assert findings == []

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

        assert findings == []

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

        assert findings == []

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

        assert findings == []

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

        assert findings_custom == [], "CUSTOM_PLACEHOLDER should be suppressed"
        assert len(findings_redacted) == 1, "REDACTED not in custom list — should pass through"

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

    # SPEC plugins-gitleaks/placeholder-suppression: only placeholders dropped
    def test_only_placeholder_findings_are_dropped(self, tmp_path):
        """Suppression is per-finding: real findings in the same report survive."""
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

        assert len(findings) == 1
        assert findings[0].rule_id == "github-pat"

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

        assert findings == []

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

        assert findings == []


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
