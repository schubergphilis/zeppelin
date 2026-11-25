"""Tests for core data models.

Spec: openspec/specs/shared-data-models/spec.md
"""

import re
from hashlib import sha256

import pytest

from zeppelin.models import (
    AllowSource,
    Category,
    Finding,
    PluginError,
    PluginSkip,
    ScanContext,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
    format_plugin_errors,
    format_skipped_plugins,
)


class TestFinding:
    """Spec: finding-id-computation, redacted-match-display, finding-defaults."""

    def test_id_is_deterministic(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        f2 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        assert f1.id == f2.id

    def test_id_differs_by_line(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        f2 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=20,
            match="123456782",
        )
        assert f1.id != f2.id

    def test_id_differs_by_commit(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        f2 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
            commit="abc123",
        )
        assert f1.id != f2.id

    def test_id_differs_by_rule(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        f2 = Finding(
            rule_id="ssn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        assert f1.id != f2.id

    def test_id_differs_by_file_path(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/a.py",
            line_number=10,
            match="123456782",
        )
        f2 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/b.py",
            line_number=10,
            match="123456782",
        )
        assert f1.id != f2.id

    def test_id_differs_by_match(self):
        f1 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="secret1",
        )
        f2 = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="secret2",
        )
        assert f1.id != f2.id

    def test_id_stable_across_severity_and_category(self):
        f1 = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="value",
        )
        f2 = Finding(
            rule_id="test",
            category=Category.PII,
            severity=Severity.LOW,
            confidence=0.50,
            file_path="src/app.py",
            line_number=10,
            match="value",
        )
        assert f1.id == f2.id

    def test_id_is_16_hex_characters(self):
        f = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
            line_number=1,
            match="x",
        )
        assert re.fullmatch(r"[0-9a-f]{16}", f.id)

    def test_id_matches_sha256_prefix(self):
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/app.py",
            line_number=10,
            match="123456782",
        )
        content = f"{f.file_path}:{f.line_number}:{f.commit}:{f.match}:{f.rule_id}"
        expected = sha256(content.encode()).hexdigest()[:16]
        assert f.id == expected

    @pytest.mark.parametrize(
        "category,match,expected",
        [
            (Category.SECRET, "AKIA1234567890EXAMPLE", "*********************"),
            (Category.SECRET, "abcde", "*****"),  # not four of its five characters
            (Category.SECRET, "", ""),
            (Category.INFRASTRUCTURE, "db-01.corp.exampleco.internal", "db-0" + "*" * 25),
            (Category.PII, "abc", "***"),
            (Category.PII, "abcdefg", "*******"),  # a quarter is one character: none shown
            (Category.PII, "abcdefgh", "ab******"),
            (Category.PII, "abcdefghijkl", "abc*********"),
            (Category.PII, "abcdefghijklmnop", "abcd************"),
            (Category.PII, "", ""),
        ],
    )
    def test_redacted_match(self, category, match, expected):
        f = Finding(
            rule_id="test",
            category=category,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
            match=match,
        )
        assert f.redacted_match() == expected

    def test_metadata_default_empty(self):
        f = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
        )
        assert f.metadata == {}

    def test_metadata_preserved(self):
        f = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
            metadata={"gitleaks_rule": "aws-key", "entropy": 4.5},
        )
        assert f.metadata["entropy"] == 4.5

    def test_metadata_not_shared_between_instances(self):
        f1 = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
        )
        f2 = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
        )
        f1.metadata["injected"] = True
        assert f2.metadata == {}

    def test_allow_list_fields_default_to_not_allowed(self):
        f = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
        )
        assert f.allowed is False
        assert f.allow_reason is None
        assert f.allow_source is None

    def test_trust_and_confidence_fields_default_to_none(self):
        f = Finding(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=1.0,
            file_path="f.py",
        )
        assert f.trust_level is None
        assert f.original_confidence is None


class TestScanResultTimings:
    """Spec: openspec/specs/shared-data-models/spec.md
    Requirement: scan-result-timings (task 4.1)
    """

    def _make_finding(self, **kwargs):
        defaults = dict(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="f.py",
        )
        defaults.update(kwargs)
        return Finding(**defaults)

    def test_timings_defaults_to_empty_dict(self):
        """Scenario: timing fields default to empty — timings is {}."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.timings == {}

    def test_total_seconds_defaults_to_zero(self):
        """Scenario: timing fields default to empty — total_seconds is 0.0."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.total_seconds == 0.0

    def test_timings_not_shared_between_instances(self):
        """Default timings dict is independent per instance (field_factory)."""
        r1 = ScanResult(tlp_level=TLPLevel.GREEN)
        r2 = ScanResult(tlp_level=TLPLevel.GREEN)
        r1.timings["plugin_a"] = 1.5
        assert "plugin_a" not in r2.timings

    def test_populated_timings_do_not_affect_tlp_level(self):
        """Scenario: timing does not affect classification — tlp_level unaffected."""
        f = self._make_finding(trust_level=TrustLevel.CONFIRMED)
        result_no_timing = ScanResult(tlp_level=TLPLevel.RED, findings=[f])
        result_with_timing = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[f],
            timings={"plugin_a": 0.123, "plugin_b": 0.456},
            total_seconds=5.0,
        )
        assert result_no_timing.tlp_level == result_with_timing.tlp_level

    def test_populated_timings_do_not_affect_active_findings(self):
        """Scenario: timing does not affect classification — active_findings unaffected."""
        active = self._make_finding()
        allowed = self._make_finding(allowed=True, allow_reason="baseline")
        result_no_timing = ScanResult(tlp_level=TLPLevel.RED, findings=[active, allowed])
        result_with_timing = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[active, allowed],
            timings={"regex_pii": 0.8},
            total_seconds=2.5,
        )
        assert len(result_no_timing.active_findings) == len(result_with_timing.active_findings)
        assert len(result_no_timing.allowed_findings) == len(result_with_timing.allowed_findings)

    def test_populated_timings_do_not_affect_allowed_findings(self):
        """Two ScanResults with identical findings but different timing compare equal."""
        f = self._make_finding(allowed=True, allow_reason="ok")
        r1 = ScanResult(tlp_level=TLPLevel.GREEN, findings=[f], timings={}, total_seconds=0.0)
        r2 = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[f],
            timings={"plugin_x": 99.9},
            total_seconds=200.0,
        )
        assert r1.tlp_level == r2.tlp_level
        assert r1.active_findings == r2.active_findings
        assert r1.allowed_findings == r2.allowed_findings

    def test_timings_roundtrip(self):
        """Populated timings are stored and retrieved verbatim."""
        t = {"regex_pii": 0.123, "infrastructure": 0.456}
        result = ScanResult(tlp_level=TLPLevel.AMBER, timings=t, total_seconds=1.234)
        assert result.timings == t
        assert result.total_seconds == 1.234


class TestScanResult:
    """Spec: scan-result-active-findings, scan-result-allowed-findings, scan-result-counts."""

    def _make_finding(self, *, allowed=False, **kwargs):
        defaults = dict(
            rule_id="test",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="f.py",
        )
        defaults.update(kwargs)
        return Finding(**defaults, allowed=allowed)

    def test_active_vs_allowed(self):
        active = self._make_finding()
        allowed = self._make_finding(allowed=True, allow_reason="test fixture")
        result = ScanResult(tlp_level=TLPLevel.RED, findings=[active, allowed])
        assert len(result.active_findings) == 1
        assert len(result.allowed_findings) == 1

    def test_all_findings_allowed_means_no_active(self):
        f1 = self._make_finding(allowed=True, allow_reason="reason1")
        f2 = self._make_finding(allowed=True, allow_reason="reason2")
        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[f1, f2])
        assert result.active_findings == []
        assert len(result.allowed_findings) == 2

    def test_no_allowed_findings(self):
        f1 = self._make_finding()
        f2 = self._make_finding()
        result = ScanResult(tlp_level=TLPLevel.RED, findings=[f1, f2])
        assert result.allowed_findings == []
        assert len(result.active_findings) == 2

    def test_empty_findings_active_and_allowed(self):
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.active_findings == []
        assert result.allowed_findings == []

    def test_counts(self):
        """Scenario: mixed counts — 1 active CONFIRMED + 1 allowed + 1 suppressed."""
        active = self._make_finding(trust_level=TrustLevel.CONFIRMED)
        allowed = self._make_finding(allowed=True, allow_reason="test fixture")
        suppressed = self._make_finding(confidence=0.3)
        result = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[active, allowed],
            suppressed=[suppressed],
        )
        assert result.counts == {
            "total": 2,
            "active": 1,
            "active_by_trust": {"confirmed": 1, "review": 0, "low": 0},
            "allowed": 1,
            "suppressed": 1,
        }

    def test_empty_result(self):
        """Scenario: empty result — all keys present and zero."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.counts == {
            "total": 0,
            "active": 0,
            "active_by_trust": {"confirmed": 0, "review": 0, "low": 0},
            "allowed": 0,
            "suppressed": 0,
        }

    def test_only_suppressed_findings(self):
        """Scenario: only suppressed — suppressed=3, active_by_trust all zero."""
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            suppressed=[
                self._make_finding(confidence=0.1),
                self._make_finding(confidence=0.2),
                self._make_finding(confidence=0.15),
            ],
        )
        assert result.counts == {
            "total": 0,
            "active": 0,
            "active_by_trust": {"confirmed": 0, "review": 0, "low": 0},
            "allowed": 0,
            "suppressed": 3,
        }

    def test_counts_active_by_trust_breakdown(self):
        """Scenario: active findings broken down by trust level — 2 CONFIRMED, 1 REVIEW, 1 LOW."""
        findings = [
            self._make_finding(trust_level=TrustLevel.CONFIRMED, line_number=1),
            self._make_finding(trust_level=TrustLevel.CONFIRMED, line_number=2),
            self._make_finding(trust_level=TrustLevel.REVIEW, line_number=3),
            self._make_finding(trust_level=TrustLevel.LOW, line_number=4),
        ]
        result = ScanResult(tlp_level=TLPLevel.AMBER, findings=findings)
        counts = result.counts
        assert counts["active"] == 4
        assert counts["active_by_trust"] == {"confirmed": 2, "review": 1, "low": 1}

    def test_counts_active_by_trust_invariant(self):
        """active == sum(active_by_trust.values()) across a mixed finding set."""
        findings = [
            self._make_finding(trust_level=TrustLevel.CONFIRMED, line_number=1),
            self._make_finding(trust_level=TrustLevel.REVIEW, line_number=2),
            self._make_finding(trust_level=TrustLevel.LOW, line_number=3),
            self._make_finding(trust_level=TrustLevel.CONFIRMED, line_number=4),
            self._make_finding(trust_level=TrustLevel.LOW, line_number=5),
        ]
        allowed = self._make_finding(
            allowed=True, allow_reason="test", trust_level=TrustLevel.CONFIRMED, line_number=6
        )
        suppressed = self._make_finding(confidence=0.1, line_number=7)
        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[*findings, allowed],
            suppressed=[suppressed],
        )
        counts = result.counts
        assert counts["active"] == sum(counts["active_by_trust"].values())

    def test_counts_suppressed_not_in_active_by_trust(self):
        """SUPPRESSED findings must not appear in active_by_trust."""
        suppressed = [
            self._make_finding(confidence=0.1, trust_level=TrustLevel.SUPPRESSED, line_number=i)
            for i in range(3)
        ]
        result = ScanResult(tlp_level=TLPLevel.GREEN, suppressed=suppressed)
        counts = result.counts
        assert counts["active_by_trust"] == {"confirmed": 0, "review": 0, "low": 0}
        assert counts["suppressed"] == 3

    def test_counts_active_by_trust_all_keys_present_when_zero(self):
        """active_by_trust sub-keys are always present, even when zero."""
        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[self._make_finding(trust_level=TrustLevel.CONFIRMED)],
        )
        active_by_trust = result.counts["active_by_trust"]
        assert "confirmed" in active_by_trust
        assert "review" in active_by_trust
        assert "low" in active_by_trust
        assert active_by_trust["review"] == 0
        assert active_by_trust["low"] == 0

    def test_counts_active_by_trust_position_after_active(self):
        """active_by_trust is the key immediately after active in insertion order."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        keys = list(result.counts.keys())
        active_idx = keys.index("active")
        trust_idx = keys.index("active_by_trust")
        assert trust_idx == active_idx + 1


class TestEnums:
    """Spec: enum-definitions."""

    def test_category_has_exactly_four_members(self):
        expected = {Category.SECRET, Category.PII, Category.INFRASTRUCTURE, Category.CUSTOM}
        assert set(Category) == expected

    def test_severity_has_exactly_four_members(self):
        expected = {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}
        assert set(Severity) == expected

    def test_trust_level_has_exactly_four_members(self):
        expected = {TrustLevel.CONFIRMED, TrustLevel.REVIEW, TrustLevel.LOW, TrustLevel.SUPPRESSED}
        assert set(TrustLevel) == expected

    def test_tlp_level_has_exactly_three_members(self):
        expected = {TLPLevel.GREEN, TLPLevel.AMBER, TLPLevel.RED}
        assert set(TLPLevel) == expected

    def test_allow_source_has_exactly_three_members(self):
        expected = {AllowSource.FILE, AllowSource.ORG_FILE, AllowSource.INLINE}
        assert set(AllowSource) == expected

    def test_tlp_values(self):
        assert TLPLevel.GREEN.value == "green"
        assert TLPLevel.AMBER.value == "amber"
        assert TLPLevel.RED.value == "red"

    @pytest.mark.parametrize(
        "member,expected_str",
        [
            (Category.SECRET, "secret"),
            (Category.PII, "pii"),
            (Category.INFRASTRUCTURE, "infrastructure"),
            (Category.CUSTOM, "custom"),
            (Severity.CRITICAL, "critical"),
            (Severity.HIGH, "high"),
            (Severity.MEDIUM, "medium"),
            (Severity.LOW, "low"),
            (TrustLevel.CONFIRMED, "confirmed"),
            (TrustLevel.REVIEW, "review"),
            (TrustLevel.LOW, "low"),
            (TrustLevel.SUPPRESSED, "suppressed"),
            (TLPLevel.GREEN, "green"),
            (TLPLevel.AMBER, "amber"),
            (TLPLevel.RED, "red"),
            (AllowSource.FILE, "file"),
            (AllowSource.ORG_FILE, "org_file"),
            (AllowSource.INLINE, "inline"),
        ],
    )
    def test_enum_serializes_to_lowercase(self, member, expected_str):
        assert str(member) == expected_str
        assert f"{member}" == expected_str


class TestFormatSkippedPlugins:
    """Spec: shared rendering of PluginSkip lists for CLI and TUI."""

    def test_reason_label_maps_known_codes(self):
        assert PluginSkip("gitleaks", "cli_flag").reason_label == "disabled by --disable-plugin"
        assert PluginSkip("gitleaks", "config").reason_label == "disabled by configuration"
        assert PluginSkip("gitleaks", "unknown").reason_label == "not found in the registry"

    def test_reason_label_falls_back_to_raw_code(self):
        assert PluginSkip("gitleaks", "weird_code").reason_label == "weird_code"

    def test_singular_noun_for_one_skip(self):
        result = format_skipped_plugins([PluginSkip("gitleaks", "config")])
        assert result == "1 plugin did not run: gitleaks (disabled by configuration)"

    def test_plural_noun_and_join_for_multiple_skips(self):
        result = format_skipped_plugins(
            [PluginSkip("gitleaks", "cli_flag"), PluginSkip("mystery", "unknown")]
        )
        assert result == (
            "2 plugins did not run: gitleaks (disabled by --disable-plugin), "
            "mystery (not found in the registry)"
        )


class TestFormatPluginErrors:
    """Spec: shared rendering of PluginError lists for the CLI stderr warning."""

    def test_singular_noun_for_one_error(self):
        result = format_plugin_errors([PluginError("presidio_pii", "boom")])
        assert result == "1 plugin raised an error and contributed no findings: presidio_pii"

    def test_plural_noun_and_join_for_multiple_errors(self):
        result = format_plugin_errors(
            [PluginError("presidio_pii", "boom"), PluginError("gitleaks", "exit 126")]
        )
        assert result == (
            "2 plugins raised an error and contributed no findings: presidio_pii, gitleaks"
        )

    def test_exception_message_never_appears_in_output(self):
        # message is free-form exception text that can embed a file path or
        # config value -- it must never reach this output surface.
        result = format_plugin_errors(
            [PluginError("gitleaks", "permission denied: /home/alice/repo/.env")]
        )
        assert "/home/alice" not in result
        assert "permission denied" not in result
        assert result == "1 plugin raised an error and contributed no findings: gitleaks"


class TestScanContext:
    # SPEC shared-data-models/scan-context: ScanContext created with defaults
    def test_defaults(self):
        from pathlib import Path

        context = ScanContext(root=Path("/repo"))
        assert context.files == []
        assert context.scan_history is False
        assert context.exclude_patterns == []
