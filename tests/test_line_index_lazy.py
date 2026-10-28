"""Tests for lazy line_index build at plugin call sites.

Spec: openspec/specs/performance/spec.md
Requirement: line-offset-index  (task 4.7)

Design Decision 5: the index must be built lazily — only on first match —
so that files with zero findings pay no newline-scan cost.  The `is None`
sentinel guards against the `idx or []` rebuild trap on single-line files.

Coverage plan:
  1. Zero-finding file — line_index not called at all (per plugin).
  2. Multi-finding file — line_index called at most once per file.
  3. Single-line (newline-free) multi-match file — `is None` sentinel: index
     built exactly once (not once per match).
  4. Presidio (skipped when spaCy/Presidio not installed) — index built once
     per file, not once per result.

NOTE on spy targets:
  Each plugin module binds its own `line_index` name via
  ``from zeppelin.fileutil import line_index``.  We must patch the
  module-local binding (e.g. ``zeppelin.plugins.infrastructure.line_index``),
  not ``zeppelin.fileutil.line_index``, so that calls through that module-
  local reference are counted.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from zeppelin.models import ScanContext

# ---------------------------------------------------------------------------
# Presidio availability probe
# ---------------------------------------------------------------------------

try:
    import spacy
    from presidio_analyzer import AnalyzerEngine  # noqa: F401

    spacy.load("en_core_web_lg")
    _HAS_PRESIDIO = True
except (ImportError, OSError):
    _HAS_PRESIDIO = False

presidio_required = pytest.mark.skipif(
    not _HAS_PRESIDIO,
    reason="presidio + spacy en_core_web_lg not installed",
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _write_and_scan(plugin, filename: str, text: str) -> list:
    """Write text to a temp file and return plugin findings."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path(filename)])
        return plugin.scan(ctx)


def _infrastructure_plugin():
    from zeppelin.plugins.infrastructure import InfrastructurePlugin

    p = InfrastructurePlugin()
    p.configure({"enabled_detectors": ["private-ip", "aws-arn"]})
    return p


def _regex_pii_plugin(detectors=("bsn", "email")):
    from zeppelin.plugins.regex_pii import RegexPiiPlugin

    p = RegexPiiPlugin()
    p.configure({"enabled_detectors": list(detectors)})
    return p


def _secrets_regex_plugin():
    from zeppelin.plugins.secrets_regex import SecretsRegexPlugin

    p = SecretsRegexPlugin()
    p.configure({"enabled_detectors": ["hardcoded-secret"]})
    return p


# ---------------------------------------------------------------------------
# 1. infrastructure.py — lazy line_index
# ---------------------------------------------------------------------------


class TestInfrastructureLazyIndex:
    """line_index must NOT be called for a zero-finding file.

    The infrastructure plugin calls _run_detector once per enabled detector,
    with the idx sentinel scoped to each _run_detector call.  The lazy
    invariant is therefore: line_index is called at most once per
    (detector, file) pair — NOT once per match within that pair.
    This catches the per-match rebuild trap while matching the actual code shape.
    """

    ZERO_FINDING_TEXT = "# No infrastructure here\nJust comments.\n"

    # Single-detector, multi-match fixture: three private IPs on different lines.
    # With a single active detector, call_count == 1 means "once per file".
    MULTI_IP_TEXT = (
        "# Network configuration\n"
        "\n"
        "primary   = '10.0.0.1'\n"
        "secondary = '10.0.0.2'\n"
        "tertiary  = '10.0.0.3'\n"
    )

    def _single_detector_plugin(self):
        from zeppelin.plugins.infrastructure import InfrastructurePlugin

        p = InfrastructurePlugin()
        p.configure({"enabled_detectors": ["private-ip"]})
        return p

    def test_zero_findings_no_line_index_call(self):
        """Zero-finding file: line_index must never be called."""
        plugin = self._single_detector_plugin()

        with patch("zeppelin.plugins.infrastructure.line_index") as mock_li:
            findings = _write_and_scan(plugin, "empty.tf", self.ZERO_FINDING_TEXT)

        assert findings == []
        mock_li.assert_not_called()

    def test_multi_match_single_detector_index_built_once(self):
        """Single detector, three IP matches: line_index called exactly once.

        The idx sentinel (`if idx is None`) must prevent rebuilding the index
        for the second and third matches.  If the code used `idx or line_index(text)`
        the empty-list case would trigger a rebuild — this test ensures the
        `is None` form is used.
        """
        plugin = self._single_detector_plugin()

        with patch(
            "zeppelin.plugins.infrastructure.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "network.tf", self.MULTI_IP_TEXT)

        assert len(findings) >= 2  # at least two private-IP findings
        # One detector, multiple matches → index built at most once
        assert mock_li.call_count <= 1


# ---------------------------------------------------------------------------
# 2. regex_pii.py — lazy line_index (both _run_detector and phone paths)
# ---------------------------------------------------------------------------


class TestRegexPiiLazyIndex:
    """line_index must NOT be called for a zero-finding file.

    The regex_pii plugin calls _run_detector once per enabled detector, with
    the idx sentinel scoped to each _run_detector call.  The key invariant is:
    for a single detector with multiple matches, line_index is called exactly
    once — not once per match.
    """

    ZERO_FINDING_TEXT = "# No PII in this file.\nJust comments.\n"

    # Single-detector multi-match: two valid BSNs on different lines.
    # BSN checksums:
    #   123456782 — valid (passes 11-check)
    #   200000007 — valid (passes 11-check)
    MULTI_BSN_TEXT = (
        "# Workforce register\nemployee_1_bsn: 123456782\n\nemployee_2_bsn: 200000007\n"
    )

    SINGLE_LINE_MULTI_MATCH = "bsn: 123456782 other: 200000007"  # no newline at all

    def test_zero_findings_no_line_index_call(self):
        """Zero-finding file: line_index must never be called."""
        plugin = _regex_pii_plugin(detectors=("bsn",))

        with patch("zeppelin.plugins.regex_pii.line_index") as mock_li:
            findings = _write_and_scan(plugin, "empty.txt", self.ZERO_FINDING_TEXT)

        assert findings == []
        mock_li.assert_not_called()

    def test_single_detector_multi_match_index_built_once(self):
        """Single detector, two BSN matches on different lines: index built once.

        The idx sentinel prevents rebuilding the index between matches within
        the same _run_detector call.
        """
        plugin = _regex_pii_plugin(detectors=("bsn",))

        with patch(
            "zeppelin.plugins.regex_pii.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "data.txt", self.MULTI_BSN_TEXT)

        assert len(findings) >= 2
        # One detector, two matches → index built at most once
        assert mock_li.call_count <= 1

    def test_single_line_multikey_index_sentinel(self):
        """Single-line file with multiple BSN matches: index built at most once.

        Guards the `is None` sentinel: a file with no newlines produces an empty
        list from line_index.  If the code used `idx or line_index(text)` instead
        of `if idx is None`, that empty list would be falsy and line_index would
        be called once per match — defeating the optimization.
        """
        plugin = _regex_pii_plugin(detectors=("bsn",))

        with patch(
            "zeppelin.plugins.regex_pii.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "minified.txt", self.SINGLE_LINE_MULTI_MATCH)

        # Both BSNs should be found on the same (only) line
        assert len(findings) >= 2
        # index built at most once despite multiple matches
        assert mock_li.call_count <= 1


# ---------------------------------------------------------------------------
# 3. secrets_regex.py — lazy line_index
# ---------------------------------------------------------------------------


class TestSecretsRegexLazyIndex:
    """line_index must NOT be called for a zero-finding file."""

    ZERO_FINDING_TEXT = "# No secrets here\nDEBUG = False\n"

    MULTI_FINDING_TEXT = (
        "# Application configuration\n"
        "\n"
        "DEBUG = False\n"
        "\n"
        "secret_key = 'xK9mP2vL5nQ7wR8tY3zA6bC1dE4fG0hJ2kMnOpQrStUvWxYz'\n"
        "\n"
        "\n"
        "# Worker config\n"
        "api_token = 'hJ5kL9mN3pQ7rS1tU4vW8xY2zA6bC0dE3fG7iJkLmNoPqRs'\n"
    )

    # Single line with two assignment-style secrets (no newlines)
    SINGLE_LINE_MULTI_MATCH = (
        "xsecret_key='xK9mP2vL5nQ7wR8tY3zA6bC1dE4fG0hJ2kMnOpQrStUvWxYz' "
        "api_token='hJ5kL9mN3pQ7rS1tU4vW8xY2zA6bC0dE3fG7iJkLmNoPqRs'"
    )

    def test_zero_findings_no_line_index_call(self):
        """Zero-finding file: line_index must never be called."""
        plugin = _secrets_regex_plugin()

        with patch("zeppelin.plugins.secrets_regex.line_index") as mock_li:
            findings = _write_and_scan(plugin, "config.py", self.ZERO_FINDING_TEXT)

        assert findings == []
        mock_li.assert_not_called()

    def test_multi_finding_file_index_built_at_most_once(self):
        """Multi-finding file: line_index called at most once per file."""
        plugin = _secrets_regex_plugin()

        with patch(
            "zeppelin.plugins.secrets_regex.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "config.py", self.MULTI_FINDING_TEXT)

        assert len(findings) >= 1
        assert mock_li.call_count <= 1

    def test_single_line_no_newline_index_sentinel(self):
        """Single-line no-newline file: is None sentinel prevents rebuild per match.

        Even though line_index returns [] (falsy), it must be called at most
        once — `if idx is None` guards this correctly.
        """
        plugin = _secrets_regex_plugin()

        with patch(
            "zeppelin.plugins.secrets_regex.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "oneliner.py", self.SINGLE_LINE_MULTI_MATCH)

        # At least one secret found on the single line
        assert len(findings) >= 1
        # Index built at most once despite multiple matches
        assert mock_li.call_count <= 1


# ---------------------------------------------------------------------------
# 4. presidio_pii.py — lazy line_index (only when Presidio available)
# ---------------------------------------------------------------------------


@presidio_required
class TestPresidioLazyIndex:
    """presidio_pii builds the index once per file, not once per result.

    Design Decision 5: _analyze_text builds idx lazily (only if results exist)
    before the result loop, then threads it into _make_finding so the index
    is not rebuilt per result.

    Spy target: ``zeppelin.plugins.presidio_pii.line_index`` — the module-
    local binding imported via ``from zeppelin.fileutil import line_index``.
    """

    # Multi-person fixture — Presidio should produce at least two PERSON findings
    MULTI_FINDING_TEXT = (
        "# Patient records\n"
        "# Synthetic data only\n"
        "\n"
        "Patient: Thomas Bergmann\n"
        "Referred by: Klaus Mueller\n"
        "\n"
        "\n"
        "# Archived record\n"
        "Contact: Maria Elena Rodriguez\n"
    )

    ZERO_FINDING_TEXT = "# No persons mentioned here.\nDEBUG = True\n"

    def _plugin(self):
        from zeppelin.plugins.presidio_pii import PresidioPiiPlugin

        p = PresidioPiiPlugin()
        p.configure({})
        return p

    def test_multi_finding_file_index_built_at_most_once(self):
        """line_index called at most once for a file with multiple Presidio results."""
        plugin = self._plugin()

        with patch(
            "zeppelin.plugins.presidio_pii.line_index",
            wraps=__import__("zeppelin.fileutil", fromlist=["line_index"]).line_index,
        ) as mock_li:
            findings = _write_and_scan(plugin, "records.txt", self.MULTI_FINDING_TEXT)

        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 2, (
            f"Expected at least 2 person-name findings, got: "
            f"{[(f.match, f.line_number) for f in person_findings]}"
        )
        # index built at most once per file (not once per result)
        assert mock_li.call_count <= 1, (
            f"line_index called {mock_li.call_count} times — "
            "expected at most 1 (built once in _analyze_text, not per result)"
        )

    def test_zero_finding_file_no_index_call(self):
        """A file with no Presidio results must not trigger line_index at all.

        _analyze_text only builds the index when there are results: the guard
        `if results and newline_offsets is None` must hold.
        """
        plugin = self._plugin()

        with patch("zeppelin.plugins.presidio_pii.line_index") as mock_li:
            findings = _write_and_scan(plugin, "clean.txt", self.ZERO_FINDING_TEXT)

        # May or may not find something — only assert index not called when 0 findings
        if len(findings) == 0:
            mock_li.assert_not_called()
