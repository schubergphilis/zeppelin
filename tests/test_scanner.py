"""Tests for the scanning pipeline."""

import logging
import os
import tempfile
from enum import StrEnum
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest

from zeppelin.config import ThresholdConfig, ZeppelinConfig
from zeppelin.models import (
    Category,
    Finding,
    ScanContext,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.scanner import (
    Scanner,
    TrustLevelNotAssignedError,
    _worst_tlp,
    is_pci_rule,
    is_red,
)


class TestClassification:
    """Test TLP classification logic."""

    def _scan_with_findings(self, findings, thresholds=None):
        """Helper: run classification on a pre-built list of findings.

        Pipelines through _filter_by_confidence so trust levels are set
        before _classify is called — matching the real scan() pipeline.
        """
        config = ZeppelinConfig()
        if thresholds:
            config.thresholds = thresholds
        scanner = Scanner(config)
        # Filter to non-allowed findings, then assign trust levels
        non_allowed = [f for f in findings if not f.allowed]
        active, _suppressed = scanner._filter_by_confidence(non_allowed)
        return scanner._classify(active)

    def test_no_findings_is_green(self):
        """SPEC pipeline-classification/green-when-clean: no findings produces GREEN"""
        assert self._scan_with_findings([]) == TLPLevel.GREEN

    def test_high_confidence_secret_is_red(self):
        """SPEC pipeline-classification/category-determines-tlp: SECRET maps to RED"""
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            match="secret",
        )
        assert self._scan_with_findings([f]) == TLPLevel.RED

    def test_high_confidence_pii_non_financial_is_amber(self):
        """SPEC pipeline-classification/category-determines-tlp: non-PCI PII maps to AMBER.

        Only the financial / payment-card subset of PII (PCI) is escalated to
        RED — names, BSN, SSN, email, phone are AMBER.
        """
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.92,
            file_path="f.py",
            match="123456782",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_high_confidence_iban_is_amber(self):
        """IBAN is PII but not PCI (PCI = card data only) — natural TLP AMBER."""
        f = Finding(
            rule_id="iban",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="f.py",
            match="NL91ABNA0417164300",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_high_confidence_credit_card_is_red(self):
        """A credit_card rule_id (PCI) is RED even when the category is PII."""
        f = Finding(
            rule_id="credit_card",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="f.py",
            match="4111-1111-1111-1111",
        )
        assert self._scan_with_findings([f]) == TLPLevel.RED

    def test_high_confidence_infra_is_amber(self):
        """SPEC pipeline-classification/category-determines-tlp: INFRASTRUCTURE maps to AMBER"""
        f = Finding(
            rule_id="ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.91,
            file_path="f.py",
            match="10.0.0.1",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_medium_confidence_secret_is_red(self):
        """REVIEW-trust SECRET still applies its natural TLP (RED).

        SPEC: pipeline-classification/trust-level-display
        """
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.75,
            file_path="f.py",
            match="maybe-secret",
        )
        assert self._scan_with_findings([f]) == TLPLevel.RED

    def test_high_confidence_custom_is_amber(self):
        """SPEC pipeline-classification/category-determines-tlp: CUSTOM maps to AMBER"""
        f = Finding(
            rule_id="custom-pattern",
            category=Category.CUSTOM,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="f.py",
            match="proprietary-id",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_medium_confidence_custom_is_amber(self):
        """REVIEW-trust CUSTOM still applies its natural TLP (AMBER).

        SPEC: pipeline-classification/trust-level-display
        """
        f = Finding(
            rule_id="custom-pattern",
            category=Category.CUSTOM,
            severity=Severity.MEDIUM,
            confidence=0.75,
            file_path="f.py",
            match="proprietary-id",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_medium_confidence_infra_is_amber(self):
        """REVIEW-trust INFRASTRUCTURE still applies its natural TLP (AMBER).

        SPEC: pipeline-classification/trust-level-display
        """
        f = Finding(
            rule_id="ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.75,
            file_path="f.py",
            match="10.0.0.1",
        )
        assert self._scan_with_findings([f]) == TLPLevel.AMBER

    def test_low_confidence_has_no_impact(self):
        """LOW-trust findings are excluded from classification.

        SPEC: pipeline-classification/low-findings-excluded
        """
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.55,
            file_path="f.py",
            match="maybe",
        )
        assert self._scan_with_findings([f]) == TLPLevel.GREEN

    def test_allowed_findings_dont_affect_classification(self):
        """Allow-listed findings do not affect TLP.

        SPEC: pipeline-classification/allowed-findings-excluded
        """
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            match="secret",
            allowed=True,
            allow_reason="test fixture",
        )
        assert self._scan_with_findings([f]) == TLPLevel.GREEN

    def test_suppressed_pii_yields_green(self):
        """PII below the low threshold is suppressed and does not affect TLP.

        A finding with confidence 0.30 (below the default low threshold of 0.40) is
        SUPPRESSED. SUPPRESSED findings are excluded from the active list entirely,
        so _classify sees no participating findings and returns GREEN. The category
        (PII → natural RED) is irrelevant because the finding never reaches classification.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.30,
            file_path="data.py",
            match="999999990",
        )
        result = self._scan_with_findings([f])
        assert result == TLPLevel.GREEN

    def test_classify_directly_skips_suppressed_findings(self):
        """_classify skips SUPPRESSED findings even when bypassing _filter_by_confidence."""
        scanner = Scanner(ZeppelinConfig())
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.10,
            file_path="data.py",
            match="999999990",
        )
        f.trust_level = TrustLevel.SUPPRESSED
        assert scanner._classify([f]) == TLPLevel.GREEN

    def test_classify_rejects_unassigned_trust_level(self):
        """_classify raises on trust_level=None instead of silently classifying.

        A finding that bypasses _filter_by_confidence still has the default
        trust_level=None. Before this guard, `None in (LOW, SUPPRESSED)` was
        False, so the finding fell through and its category drove TLP — a
        0.10-confidence SECRET would flip the repo to RED with no audit trail.
        Failing loudly surfaces the broken caller instead.

        SPEC: pipeline-classification/low-findings-excluded
        """
        scanner = Scanner(ZeppelinConfig())
        f = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.10,
            file_path="config.py",
            match="maybe-secret-token",
        )
        assert f.trust_level is None
        with pytest.raises(TrustLevelNotAssignedError, match="api-key"):
            scanner._classify([f])

    def test_low_secret_plus_confirmed_infra_yields_amber(self):
        """LOW-trust SECRET does not elevate TLP above its co-participant.

        A LOW-confidence SECRET (0.55, between low=0.40 and medium=0.60 thresholds)
        is excluded from TLP classification. The only participating finding is a
        CONFIRMED INFRASTRUCTURE finding (0.91), which maps to AMBER. Result: AMBER,
        not RED. This validates that a LOW-trust SECRET cannot trigger RED.

        SPEC: pipeline-classification/low-findings-excluded
        """
        secret = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.55,
            file_path="config.py",
            match="maybe-secret-token",
            line_number=1,
        )
        infra = Finding(
            rule_id="ip-address",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.91,
            file_path="config.py",
            match="10.20.30.40",
            line_number=2,
        )
        result = self._scan_with_findings([secret, infra])
        assert result == TLPLevel.AMBER

    def test_worst_level_wins(self):
        """SPEC pipeline-classification/worst-level-wins: RED dominates AMBER when both present"""
        red = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            match="secret",
        )
        amber = Finding(
            rule_id="ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.91,
            file_path="f.py",
            match="10.0.0.1",
            line_number=2,
        )
        assert self._scan_with_findings([amber, red]) == TLPLevel.RED

    def test_custom_thresholds(self):
        """Custom thresholds override default classification.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.85,
            file_path="f.py",
            match="secret",
        )
        # With default thresholds (high=0.8), 0.85 is CONFIRMED -> RED
        assert self._scan_with_findings([f]) == TLPLevel.RED
        # With raised medium threshold (0.9), 0.85 is LOW -> no classification impact -> GREEN
        assert (
            self._scan_with_findings([f], ThresholdConfig(high=0.95, medium=0.9)) == TLPLevel.GREEN
        )


class TestDeduplication:
    """Exact-ID dedup keeps highest confidence per ID.

    SPEC: pipeline-deduplication/exact-id-dedup
    """

    def _dedup(self, findings):
        scanner = Scanner(ZeppelinConfig())
        return scanner._deduplicate(findings)

    def test_higher_confidence_non_secret_does_not_hide_a_secret(self):
        """SPEC pipeline-deduplication/exact-id-dedup: a secret is never hidden"""
        secret = Finding(
            rule_id="github-pat",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.9,
            file_path="f.py",
            line_number=1,
            match="tok",
            plugin="gitleaks",
        )
        pii = Finding(
            rule_id="github-pat",
            category=Category.PII,
            severity=Severity.LOW,
            confidence=1.0,
            file_path="f.py",
            line_number=1,
            match="tok",
            plugin="regex_pii",
        )
        assert self._dedup([secret, pii]) == [secret, pii]
        # A lower-confidence non-secret adds nothing and is still dropped.
        pii.confidence = 0.8
        assert self._dedup([pii, secret]) == [secret]

    def test_removes_duplicates_keeps_highest_confidence(self):
        """SPEC pipeline-deduplication/exact-id-dedup: duplicate ID keeps highest confidence"""
        f1 = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            line_number=1,
            match="AKIA123",
        )
        f2 = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.85,
            file_path="f.py",
            line_number=1,
            match="AKIA123",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 1
        assert result[0].confidence == 0.95

    def test_lower_confidence_duplicate_first_still_keeps_highest(self):
        """Order of input does not affect which duplicate wins.

        SPEC: pipeline-deduplication/exact-id-dedup
        """
        f_low = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.70,
            file_path="f.py",
            line_number=1,
            match="AKIA123",
        )
        f_high = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            line_number=1,
            match="AKIA123",
        )
        result = self._dedup([f_low, f_high])
        assert len(result) == 1
        assert result[0].confidence == 0.95

    def test_different_locations_not_deduped(self):
        """SPEC pipeline-deduplication/exact-id-dedup: different files are not duplicates"""
        f1 = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="a.py",
            line_number=1,
            match="AKIA123",
        )
        f2 = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="b.py",
            line_number=1,
            match="AKIA123",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 2

    def test_single_finding_passes_through(self):
        """SPEC pipeline-deduplication/exact-id-dedup: single finding passes through"""
        f = Finding(
            rule_id="key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="f.py",
            line_number=1,
            match="AKIA123",
        )
        result = self._dedup([f])
        assert len(result) == 1
        assert result[0] is f

    def test_empty_input_returns_empty(self):
        """SPEC pipeline-deduplication/exact-id-dedup: empty input produces empty output"""
        result = self._dedup([])
        assert result == []

    def test_three_duplicates_keeps_best(self):
        """Three findings with same ID collapse to one.

        SPEC: pipeline-deduplication/exact-id-dedup
        """
        findings = [
            Finding(
                rule_id="key",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=c,
                file_path="f.py",
                line_number=1,
                match="AKIA123",
            )
            for c in [0.70, 0.95, 0.80]
        ]
        result = self._dedup(findings)
        assert len(result) == 1
        assert result[0].confidence == 0.95


class TestConfidenceFiltering:
    def test_splits_by_threshold(self):
        """Findings below the low threshold are suppressed, not active.

        SPEC: pipeline-classification/low-findings-excluded
        """
        config = ZeppelinConfig()
        scanner = Scanner(config)
        above = Finding(
            rule_id="a",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.6,
            file_path="f.py",
        )
        below = Finding(
            rule_id="b",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.3,
            file_path="f.py",
        )
        active, suppressed = scanner._filter_by_confidence([above, below])
        assert len(active) == 1
        assert len(suppressed) == 1
        assert active[0].rule_id == "a"
        assert suppressed[0].rule_id == "b"


class TestTrustLevels:
    """Tests for trust level assignment and its effect on classification."""

    def _filter(self, findings, thresholds=None):
        """Helper: assign trust levels via _filter_by_confidence."""
        from zeppelin.config import ZeppelinConfig

        config = ZeppelinConfig()
        if thresholds:
            config.thresholds = thresholds
        scanner = Scanner(config)
        return scanner._filter_by_confidence(findings)

    def test_confirmed_trust_level(self):
        """Confidence >= high threshold is CONFIRMED.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="f.py",
            match="123456782",
        )
        active, _ = self._filter([f])
        assert active[0].trust_level == TrustLevel.CONFIRMED

    def test_review_trust_level(self):
        """Confidence between medium and high threshold is REVIEW.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="ssn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="f.py",
            match="078-05-1120",
        )
        active, _ = self._filter([f])
        assert active[0].trust_level == TrustLevel.REVIEW

    def test_review_at_medium_boundary(self):
        """Confidence exactly at medium threshold is REVIEW.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="ssn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.60,
            file_path="f.py",
            match="078-05-1120",
        )
        active, _ = self._filter([f])
        assert active[0].trust_level == TrustLevel.REVIEW

    def test_confirmed_at_high_boundary(self):
        """Confidence exactly at high threshold (0.80) is CONFIRMED.

        The implementation uses >= so the boundary value itself is CONFIRMED, not REVIEW.
        A naive implementation using > would fail this test.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.80,
            file_path="config.py",
            match="sk-fake-boundary-key",
        )
        active, _ = self._filter([f])
        assert active[0].trust_level == TrustLevel.CONFIRMED

    def test_low_at_low_boundary(self):
        """Confidence exactly at low threshold (0.40) is LOW.

        The implementation uses >= so the boundary value itself is LOW, not SUPPRESSED.
        A naive implementation using > would fail this test and suppress the finding silently.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="phone",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.40,
            file_path="data.py",
            match="+31600000000",
        )
        active, suppressed = self._filter([f])
        assert len(suppressed) == 0
        assert active[0].trust_level == TrustLevel.LOW

    def test_low_trust_level(self):
        """Confidence between low and medium threshold is LOW.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.55,
            file_path="f.py",
            match="maybe@email",
        )
        active, _ = self._filter([f])
        assert active[0].trust_level == TrustLevel.LOW

    def test_suppressed_not_in_active(self):
        """Confidence below low threshold is SUPPRESSED.

        SPEC: pipeline-classification/confidence-determines-trust
        """
        f = Finding(
            rule_id="phone",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.3,
            file_path="f.py",
            match="+1234",
        )
        active, suppressed = self._filter([f])
        assert len(active) == 0
        assert len(suppressed) == 1

    def test_review_secret_still_red(self):
        """The critical behavioral change: medium-confidence SECRET is RED, not AMBER.

        SPEC: pipeline-classification/trust-level-display
        """
        from zeppelin.config import ZeppelinConfig

        f = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.75,
            file_path="f.py",
            match="sk-test-abc123",
        )
        active, _ = self._filter([f])
        scanner = Scanner(ZeppelinConfig())
        tlp = scanner._classify(active)
        assert tlp == TLPLevel.RED

    def test_review_infra_still_amber(self):
        """REVIEW-trust INFRASTRUCTURE still contributes its natural TLP.

        SPEC: pipeline-classification/trust-level-display
        """
        from zeppelin.config import ZeppelinConfig

        f = Finding(
            rule_id="env-url",
            category=Category.INFRASTRUCTURE,
            severity=Severity.LOW,
            confidence=0.75,
            file_path="f.py",
            match="https://staging.app.com",
        )
        active, _ = self._filter([f])
        scanner = Scanner(ZeppelinConfig())
        tlp = scanner._classify(active)
        assert tlp == TLPLevel.AMBER

    def test_low_secret_no_classification_impact(self):
        """LOW-trust findings do not affect the TLP level.

        SPEC: pipeline-classification/low-findings-excluded
        """
        from zeppelin.config import ZeppelinConfig

        f = Finding(
            rule_id="maybe-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.55,
            file_path="f.py",
            match="maybe-secret",
        )
        active, _ = self._filter([f])
        scanner = Scanner(ZeppelinConfig())
        tlp = scanner._classify(active)
        assert tlp == TLPLevel.GREEN


class TestIsPciRule:
    """The PCI rule_id matcher accepts the token or a `-`/`_`-anchored suffix.

    Regression coverage for the boundary anchor: bare-suffix matches like
    ``"bcc_num"`` ending in ``"cc_num"`` must NOT register as PCI.
    """

    @pytest.mark.parametrize(
        "rule_id",
        [
            "credit_card",
            "creditcard",
            "cc_number",
            "cc_num",
            "CREDIT_CARD",  # case-insensitive
            "column-inferred-credit_card",
            "key-inferred-cc_number",
            "column_inferred_credit_card",  # underscore-anchored variant
        ],
    )
    def test_matches(self, rule_id):
        assert is_pci_rule(rule_id) is True

    @pytest.mark.parametrize(
        "rule_id",
        [
            "",
            "bsn",
            "iban",
            "email",
            "bcc_num",  # bare-suffix match without `-`/`_` boundary — must NOT match
            "discreditcard",  # ditto
            "xcc_number",
            "my-creditcard-ish",  # `-ish` suffix doesn't end in a PCI token
        ],
    )
    def test_does_not_match(self, rule_id):
        assert is_pci_rule(rule_id) is False


class TestIsRed:
    """The shared ``is_red(finding)`` helper drives both _natural_tlp and TUI sort."""

    def test_secret_is_red(self):
        f = Finding(
            rule_id="anything",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.9,
            file_path="f.py",
        )
        assert is_red(f) is True

    def test_pii_with_pci_rule_id_is_red(self):
        f = Finding(
            rule_id="credit_card",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.9,
            file_path="f.py",
        )
        assert is_red(f) is True

    def test_pii_without_pci_rule_id_is_not_red(self):
        f = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.9,
            file_path="f.py",
        )
        assert is_red(f) is False

    def test_infrastructure_is_not_red(self):
        f = Finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.9,
            file_path="f.py",
        )
        assert is_red(f) is False


class TestNaturalTlpUnknownCategory:
    """_natural_tlp raises rather than silently AMBER-ing an unknown Category.

    CLAUDE.md adds new behaviour via openspec — the explicit raise prevents
    a future ``Category`` member from being absorbed by a default branch.
    """

    def test_unknown_category_raises(self):
        # Build a Finding whose `category` is a sentinel value not in the
        # enumerated branches. Construct without going through __init__'s
        # type checks by mutating after creation.
        f = Finding(
            rule_id="x",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.9,
            file_path="f.py",
        )

        class _FutureCategory(StrEnum):
            FUTURE = "future"

        f.category = _FutureCategory.FUTURE  # type: ignore[assignment]
        scanner = Scanner(ZeppelinConfig())
        with pytest.raises(ValueError, match="Unknown finding category"):
            scanner._natural_tlp(f)


class TestWorstTlp:
    @pytest.mark.parametrize(
        "a,b,expected",
        [
            (TLPLevel.GREEN, TLPLevel.GREEN, TLPLevel.GREEN),
            (TLPLevel.GREEN, TLPLevel.AMBER, TLPLevel.AMBER),
            (TLPLevel.AMBER, TLPLevel.AMBER, TLPLevel.AMBER),
            (TLPLevel.AMBER, TLPLevel.RED, TLPLevel.RED),
            (TLPLevel.RED, TLPLevel.GREEN, TLPLevel.RED),
        ],
    )
    def test_worst_tlp(self, a, b, expected):
        """Repository TLP is the worst level across all participating findings.

        SPEC: pipeline-classification/worst-level-wins
        """
        assert _worst_tlp(a, b) == expected


class TestCrossPluginDedup:
    """Cross-plugin dedup groups by (file, line, match, csv_column) keeping highest confidence.

    SPEC: pipeline-deduplication/cross-plugin-dedup
    """

    def _dedup(self, findings):
        scanner = Scanner(ZeppelinConfig())
        return scanner._deduplicate_cross_plugin(findings)

    def test_higher_confidence_non_secret_does_not_hide_a_secret(self):
        """SPEC pipeline-deduplication/cross-plugin-dedup: a secret is never hidden"""
        secret = Finding(
            rule_id="generic-api-key",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.7,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="gitleaks",
        )
        pii = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="regex_pii",
        )
        other = Finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.9,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="presidio",
        )
        result = self._dedup([pii, secret, other])
        assert sorted(f.plugin for f in result) == ["gitleaks", "regex_pii"]

    def test_same_file_line_category_keeps_highest_confidence(self):
        """Same email from two plugins keeps best.

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="regex_pii",
        )
        f2 = Finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="presidio",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 1
        assert result[0].plugin == "presidio"
        assert result[0].confidence == 0.95

    def test_different_categories_on_same_line_both_kept(self):
        """Different match values on same line both kept.

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="regex_pii",
        )
        f2 = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="app.py",
            line_number=10,
            match="AKIA...",
            plugin="gitleaks",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 2

    def test_none_line_numbers_never_grouped(self):
        """SPEC pipeline-deduplication/cross-plugin-dedup: None line numbers never grouped"""
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=None,
            match="a@b.com",
            plugin="regex_pii",
        )
        f2 = Finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="app.py",
            line_number=None,
            match="a@b.com",
            plugin="presidio",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 2

    def test_different_files_same_line_not_grouped(self):
        """SPEC pipeline-deduplication/cross-plugin-dedup: same line different files not grouped"""
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="a.py",
            line_number=5,
            match="a@b.com",
            plugin="regex_pii",
        )
        f2 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="b.py",
            line_number=5,
            match="a@b.com",
            plugin="regex_pii",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 2

    def test_different_pii_types_same_line_all_kept(self):
        """Different match values on same line both kept (SQL INSERT scenario).

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        bsn = Finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="dump.sql",
            line_number=29,
            match="111111110",
            plugin="regex_pii",
        )
        iban = Finding(
            rule_id="iban",
            category=Category.PII,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="dump.sql",
            line_number=29,
            match="NL91ABNA0417164300",
            plugin="regex_pii",
        )
        email = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="dump.sql",
            line_number=29,
            match="jan@devries.nl",
            plugin="regex_pii",
        )
        phone = Finding(
            rule_id="phone",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="dump.sql",
            line_number=29,
            match="+31612345678",
            plugin="regex_pii",
        )
        result = self._dedup([bsn, iban, email, phone])
        assert len(result) == 4
        rule_ids = {f.rule_id for f in result}
        assert rule_ids == {"bsn", "iban", "email", "phone"}

    def test_cross_category_same_match_deduplicates(self):
        """Different categories same match deduplicates.

        Category is NOT part of the dedup grouping key. Two findings with the same
        file_path, line_number, and match value are merged even when their categories
        differ (e.g. PII vs SECRET). The higher-confidence finding wins.

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="regex_pii",
        )
        f2 = Finding(
            rule_id="email",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="gitleaks",
        )
        result = self._dedup([f1, f2])
        assert len(result) == 1
        assert result[0].confidence == 0.95

    def test_single_finding_passes_through(self):
        """SPEC pipeline-deduplication/cross-plugin-dedup: single finding passes through"""
        f = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="a@b.com",
            plugin="regex_pii",
        )
        result = self._dedup([f])
        assert len(result) == 1
        assert result[0] is f

    def test_empty_input_returns_empty(self):
        """SPEC pipeline-deduplication/cross-plugin-dedup: empty input produces empty output"""
        result = self._dedup([])
        assert result == []

    def test_csv_column_index_differentiates_findings(self):
        """CSV findings in different columns survive cross-plugin dedup.

        SPEC: pipeline-deduplication/csv-column-assignment
        """
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="data.csv",
            line_number=2,
            match="a@b.com",
            plugin="regex_pii",
            csv_column_index=1,
        )
        f2 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.90,
            file_path="data.csv",
            line_number=2,
            match="a@b.com",
            plugin="regex_pii",
            csv_column_index=3,
        )
        result = self._dedup([f1, f2])
        assert len(result) == 2

    def test_csv_same_column_deduplicates(self):
        """Same match in same CSV column deduplicates.

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        f1 = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="data.csv",
            line_number=2,
            match="a@b.com",
            plugin="regex_pii",
            csv_column_index=1,
        )
        f2 = Finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="a@b.com",
            plugin="presidio",
            csv_column_index=1,
        )
        result = self._dedup([f1, f2])
        assert len(result) == 1
        assert result[0].confidence == 0.95

    def test_three_plugins_same_match_keeps_best(self):
        """Three plugins detecting the same match collapse to one.

        SPEC: pipeline-deduplication/cross-plugin-dedup
        """
        findings = [
            Finding(
                rule_id=rid,
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=c,
                file_path="app.py",
                line_number=10,
                match="a@b.com",
                plugin=p,
            )
            for rid, c, p in [
                ("email", 0.85, "regex_pii"),
                ("EMAIL_ADDRESS", 0.95, "presidio"),
                ("email-pattern", 0.90, "gitleaks"),
            ]
        ]
        result = self._dedup(findings)
        assert len(result) == 1
        assert result[0].confidence == 0.95
        assert result[0].plugin == "presidio"


class TestPipelineOrdering:
    """Dedup passes and CSV column assignment run in correct order.

    SPEC: pipeline-deduplication/pipeline-ordering
    """

    def test_scan_calls_dedup_then_csv_then_cross_plugin(self):
        """_deduplicate runs before _assign_csv_columns before _deduplicate_cross_plugin.

        SPEC: pipeline-deduplication/pipeline-ordering
        """
        from unittest.mock import patch

        call_order = []

        def track(name, original):
            def wrapper(*args, **kwargs):
                call_order.append(name)
                return original(*args, **kwargs)

            return wrapper

        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        scanner = Scanner(config)

        with (
            patch.object(
                scanner, "_deduplicate", side_effect=track("dedup", scanner._deduplicate)
            ),
            patch.object(
                scanner,
                "_assign_csv_columns",
                side_effect=track("csv", scanner._assign_csv_columns),
            ),
            patch.object(
                scanner,
                "_deduplicate_cross_plugin",
                side_effect=track("cross", scanner._deduplicate_cross_plugin),
            ),
        ):
            import tempfile
            from pathlib import Path

            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "app.py").write_text("print('hello')")
                scanner.scan(Path(tmp))

        assert call_order == ["dedup", "csv", "cross"]


class TestEndToEnd:
    """SPEC pipeline-scanning: Integration tests for the full scanning pipeline.

    Covers file discovery (file-discovery), exclude patterns, default excludes,
    plugin loading (plugin-loading), sequential execution (sequential-execution),
    and end-to-end scan results.
    """

    def test_full_pipeline_with_test_plugin(self):
        """Full pipeline produces findings from test_plugin with dedup applied.

        SPEC: pipeline-scanning/sequential-execution
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["test_plugin"])
            result = Scanner(config).scan(Path(tmp))

            assert result.tlp_level == TLPLevel.RED
            assert result.counts["active"] > 0
            # Co-occurrence boosting may lift the custom-keyword finding above
            # the suppression threshold (0.30 + 0.10 = 0.40 = LOW), so we
            # check total counts rather than requiring suppressed > 0.
            assert result.counts["active"] + result.counts["suppressed"] >= 6
            # Dedup removed the duplicate aws-access-key
            aws = [f for f in result.findings if f.rule_id == "aws-access-key"]
            assert len(aws) == 1

    def test_exclude_paths(self):
        """SPEC pipeline-scanning/file-discovery: user exclude pattern filters vendor directory."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            vendor = Path(tmp) / "vendor"
            vendor.mkdir()
            (vendor / "lib.py").write_text("vendored")

            config = ZeppelinConfig(exclude_paths=["vendor/*"])
            scanner = Scanner(config)
            files = scanner._discover_files(Path(tmp))
            assert all("vendor" not in str(f) for f in files)

    def test_default_excludes_skips_git_dir(self):
        """SPEC pipeline-scanning/file-discovery: default excludes filter .git directory."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            git_dir = Path(tmp) / ".git" / "objects"
            git_dir.mkdir(parents=True)
            (git_dir / "abc123").write_text("fake git object")

            # Default: .git/ excluded
            config = ZeppelinConfig()
            files = Scanner(config)._discover_files(Path(tmp).resolve())
            assert all(".git" not in str(f) for f in files)
            assert any("app.py" in str(f) for f in files)

    def test_default_excludes_skips_venv(self):
        """SPEC pipeline-scanning/file-discovery: default excludes filter .venv directory."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            venv = Path(tmp) / ".venv" / "lib"
            venv.mkdir(parents=True)
            (venv / "requests.py").write_text("third-party")

            config = ZeppelinConfig()
            files = Scanner(config)._discover_files(Path(tmp).resolve())
            assert all(".venv" not in str(f) for f in files)
            assert any("app.py" in str(f) for f in files)

    def test_default_excludes_skips_node_modules(self):
        """Default excludes filter node_modules directory.

        SPEC: pipeline-scanning/file-discovery
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "index.js").write_text("code")
            nm = Path(tmp) / "node_modules" / "axios"
            nm.mkdir(parents=True)
            (nm / "index.js").write_text("axios")

            config = ZeppelinConfig()
            files = Scanner(config)._discover_files(Path(tmp).resolve())
            assert all("node_modules" not in str(f) for f in files)

    def test_no_default_excludes_includes_git_dir(self):
        """Disabling default excludes includes .git directory.

        SPEC: pipeline-scanning/file-discovery
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            git_dir = Path(tmp) / ".git" / "objects"
            git_dir.mkdir(parents=True)
            (git_dir / "abc123").write_text("fake git object")

            # Override: scan everything
            config = ZeppelinConfig(use_default_excludes=False)
            files = Scanner(config)._discover_files(Path(tmp).resolve())
            assert any(".git" in str(f) for f in files)

    def test_plugin_selection(self):
        """Nonexistent plugin is skipped, scan returns GREEN with zero findings.

        SPEC: pipeline-scanning/plugin-loading
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            # Enable only a nonexistent plugin -> no findings
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            result = Scanner(config).scan(Path(tmp))
            assert result.tlp_level == TLPLevel.GREEN
            assert result.counts["total"] == 0

    def test_discover_files_returns_relative_paths(self):
        """Discovered file paths are relative to the scan root.

        SPEC: pipeline-scanning/file-discovery
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "app.py").write_text("code")
            sub = root / "sub"
            sub.mkdir()
            (sub / "lib.py").write_text("code")

            config = ZeppelinConfig()
            files = Scanner(config)._discover_files(root)
            for f in files:
                assert not f.is_absolute(), f"Expected relative path, got {f}"
            assert Path("app.py") in files
            assert Path("sub/lib.py") in files

    def test_default_excludes_skips_pycache(self):
        """Default excludes filter __pycache__ directory.

        SPEC: pipeline-scanning/file-discovery
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            pycache = Path(tmp) / "__pycache__"
            pycache.mkdir()
            (pycache / "app.cpython-313.pyc").write_text("bytecode")

            config = ZeppelinConfig()
            files = Scanner(config)._discover_files(Path(tmp).resolve())
            assert all("__pycache__" not in str(f) for f in files)
            assert any("app.py" in str(f) for f in files)

    def test_single_file_scan(self):
        """Scanning a single file produces findings for that file only.

        SPEC: pipeline-scanning/single-file-mode
        """
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secret.py"
            target.write_text("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'")
            # Also create another file that should NOT be scanned
            (Path(tmp) / "clean.py").write_text("print('hello')")

            config = ZeppelinConfig(plugins_enabled=["test_plugin"])
            result = Scanner(config).scan(target)

            # All findings should reference only the target file
            for f in result.findings:
                assert f.file_path == "secret.py", (
                    f"Finding references {f.file_path}, expected only secret.py"
                )

    def test_failing_plugin_does_not_abort_scan(self):
        """A failing plugin is caught and other plugins still run.

        SPEC: pipeline-scanning/sequential-execution
        """
        from unittest.mock import patch

        from zeppelin.models import ScanContext

        class CrashPlugin:
            name = "crash_plugin"
            version = "0.0.1"
            description = "A plugin that always raises"
            categories: ClassVar[list[Category]] = [Category.SECRET]

            def configure(self, config):
                pass

            def scan(self, context: ScanContext) -> list[Finding]:
                raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            config = ZeppelinConfig(plugins_enabled=["test_plugin"])
            scanner = Scanner(config)

            # _load_plugins now returns (plugins, skipped) — patch must match.
            real_plugins, real_skipped = scanner._load_plugins()
            crash = CrashPlugin()
            with patch.object(
                scanner,
                "_load_plugins",
                return_value=([crash, *real_plugins], real_skipped),
            ):
                result = scanner.scan(Path(tmp))

            # test_plugin still produced findings despite crash_plugin failing
            assert result.counts["active"] + result.counts["suppressed"] > 0

    def test_plugin_init_error_aborts_scan(self):
        """Strict-init policy: PluginInitError propagates out of scanner.scan().

        Distinct from generic plugin failures (which are caught and logged).
        An init failure means a configured detector did not run — silent skip
        would let users believe a clean GREEN result includes that detector's
        coverage.
        """
        from unittest.mock import patch

        from zeppelin.models import ScanContext
        from zeppelin.scanner import PluginInitError

        class InitFailPlugin:
            name = "init_fail"
            version = "0.0.1"
            description = "A plugin whose first scan raises PluginInitError"
            categories: ClassVar[list[Category]] = [Category.PII]

            def configure(self, config):
                pass

            def scan(self, context: ScanContext) -> list[Finding]:
                raise PluginInitError("init_fail", "spaCy model not loadable")

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("code")
            config = ZeppelinConfig(plugins_enabled=["init_fail"])
            scanner = Scanner(config)

            # _load_plugins now returns (plugins, skipped) — patch must match.
            with (
                patch.object(scanner, "_load_plugins", return_value=([InitFailPlugin()], [])),
                pytest.raises(PluginInitError) as exc_info,
            ):
                scanner.scan(Path(tmp))
            assert exc_info.value.plugin_name == "init_fail"


class TestSegmentAwareExclusion:
    """Verify segment-aware glob matching through the scanner's _discover_files."""

    def test_single_star_excludes_direct_child_only(self):
        """vendor/* must match vendor/lib.py but NOT vendor/sub/lib.py."""
        with tempfile.TemporaryDirectory() as tmp:
            vendor = Path(tmp) / "vendor"
            vendor.mkdir()
            (vendor / "lib.py").write_text("vendored")
            sub = vendor / "sub"
            sub.mkdir()
            (sub / "lib.py").write_text("nested vendored")
            (Path(tmp) / "app.py").write_text("code")

            config = ZeppelinConfig(exclude_paths=["vendor/*"], use_default_excludes=False)
            files = Scanner(config)._discover_files(Path(tmp))
            paths = [str(f) for f in files]

            assert "vendor/lib.py" not in paths, "vendor/lib.py should be excluded by vendor/*"
            assert "vendor/sub/lib.py" in paths, (
                "vendor/sub/lib.py must NOT be excluded — * does not cross /"
            )
            assert "app.py" in paths

    def test_node_modules_pattern_excludes_nested(self):
        """**/node_modules/** must exclude node_modules at any depth."""
        with tempfile.TemporaryDirectory() as tmp:
            # top-level node_modules
            nm_top = Path(tmp) / "node_modules" / "axios"
            nm_top.mkdir(parents=True)
            (nm_top / "index.js").write_text("axios")
            # nested node_modules under a package
            nm_nested = Path(tmp) / "packages" / "foo" / "node_modules" / "bar"
            nm_nested.mkdir(parents=True)
            (nm_nested / "index.js").write_text("bar")
            (Path(tmp) / "index.js").write_text("code")

            config = ZeppelinConfig(
                exclude_paths=["**/node_modules/**"], use_default_excludes=False
            )
            files = Scanner(config)._discover_files(Path(tmp))
            paths = [str(f) for f in files]

            assert not any("node_modules" in p for p in paths), (
                "**/node_modules/** should exclude all node_modules paths"
            )
            assert "index.js" in paths

    def test_pycache_pattern_excludes_nested(self):
        """**/__pycache__/** must exclude __pycache__ directories at any depth."""
        with tempfile.TemporaryDirectory() as tmp:
            # shallow __pycache__
            pc_shallow = Path(tmp) / "__pycache__"
            pc_shallow.mkdir()
            (pc_shallow / "mod.pyc").write_text("bytecode")
            # deeply nested __pycache__
            pc_deep = Path(tmp) / "src" / "zeppelin" / "__pycache__"
            pc_deep.mkdir(parents=True)
            (pc_deep / "scanner.pyc").write_text("bytecode")
            (Path(tmp) / "app.py").write_text("code")

            config = ZeppelinConfig(
                exclude_paths=["**/__pycache__/**"], use_default_excludes=False
            )
            files = Scanner(config)._discover_files(Path(tmp))
            paths = [str(f) for f in files]

            assert not any("__pycache__" in p for p in paths), (
                "**/__pycache__/** should exclude all __pycache__ paths"
            )
            assert "app.py" in paths


def _reference_discover(scanner: Scanner, root: Path) -> list[Path]:
    """Old full-walk-then-filter discovery — the behavior new pruning must match.

    Kept verbatim from the pre-pruning implementation so the equivalence test
    has an independent oracle: rglob everything, sort, then drop excluded paths.
    """
    patterns = scanner._build_exclude_patterns()
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if scanner._is_excluded(str(relative), patterns):
            continue
        files.append(relative)
    return files


def _build_rich_tree(root: Path) -> None:
    """Plant a tree exercising every prune / no-prune branch."""
    # Ordinary source at several depths.
    (root / "app.py").write_text("code")
    (root / "src").mkdir()
    (root / "src" / "main.py").write_text("code")
    (root / "src" / "pkg").mkdir()
    (root / "src" / "pkg" / "util.py").write_text("code")

    # Subtree-terminated default excludes — these SHOULD be pruned.
    (root / ".git" / "objects" / "ab").mkdir(parents=True)
    (root / ".git" / "objects" / "ab" / "deadbeef").write_text("git object")
    (root / "node_modules" / "axios" / "lib" / "core").mkdir(parents=True)
    (root / "node_modules" / "axios" / "lib" / "core" / "index.js").write_text("axios")
    (root / "src" / "__pycache__").mkdir()
    (root / "src" / "__pycache__" / "main.cpython-313.pyc").write_text("bytecode")


class TestPrunedFileDiscovery:
    """SPEC performance/pruned-file-discovery: discovery prunes excluded subtrees
    during the walk while staying byte-identical to full-walk-then-filter."""

    def test_excluded_subtree_never_descended(self, tmp_path):
        """No-descent: os.walk must never descend a pruned subtree."""
        _build_rich_tree(tmp_path)
        scanner = Scanner(ZeppelinConfig())

        visited: list[str] = []
        real_walk = os.walk

        def spy_walk(top, *args, **kwargs):
            # Delegate to the real walk, yielding its own tuples so the
            # caller's in-place dirnames pruning still takes effect.
            for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                visited.append(str(Path(dirpath).relative_to(tmp_path)))
                yield dirpath, dirnames, filenames

        with patch("zeppelin.scanner.os.walk", spy_walk):
            scanner._discover_files(tmp_path)

        # Excluded directories themselves are never yielded as a walked dir,
        # so nothing beneath them is enumerated.
        assert not any(v == ".git" or v.startswith(".git/") for v in visited)
        assert not any("node_modules" in v for v in visited)
        assert not any("__pycache__" in v for v in visited)
        # Non-excluded dirs ARE descended.
        assert "src" in visited
        assert "src/pkg" in visited

    def test_byte_identical_to_reference_default_config(self, tmp_path):
        """Equivalence (defaults): same elements, same order as full-walk-then-filter."""
        _build_rich_tree(tmp_path)
        scanner = Scanner(ZeppelinConfig())
        assert scanner._discover_files(tmp_path) == _reference_discover(scanner, tmp_path)

    def test_byte_identical_to_reference_custom_excludes(self, tmp_path):
        """Equivalence (custom excludes): a user subtree pattern matches the reference."""
        _build_rich_tree(tmp_path)
        (tmp_path / "vendor" / "deep" / "nested").mkdir(parents=True)
        (tmp_path / "vendor" / "deep" / "nested" / "lib.py").write_text("vendored")
        scanner = Scanner(ZeppelinConfig(exclude_paths=["vendor/**"]))
        result = scanner._discover_files(tmp_path)
        assert result == _reference_discover(scanner, tmp_path)
        assert not any("vendor" in str(f) for f in result)

    def test_segment_only_pattern_does_not_over_prune(self, tmp_path):
        """build/* excludes build's direct files but NOT nested build/sub/."""
        (tmp_path / "build").mkdir()
        (tmp_path / "build" / "a.txt").write_text("direct")
        (tmp_path / "build" / "sub").mkdir()
        (tmp_path / "build" / "sub" / "a.txt").write_text("nested")
        scanner = Scanner(ZeppelinConfig(exclude_paths=["build/*"], use_default_excludes=False))
        paths = {str(f) for f in scanner._discover_files(tmp_path)}
        assert "build/a.txt" not in paths
        assert "build/sub/a.txt" in paths

    def test_middle_glob_pattern_does_not_over_prune(self, tmp_path):
        """a/**/c matches the file a/c but NOT a/c/d under a dir named c."""
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "c").mkdir()  # a dir literally named 'c'
        (tmp_path / "a" / "c" / "d").write_text("kept")
        (tmp_path / "a" / "x").mkdir()
        (tmp_path / "a" / "x" / "c").write_text("excluded")  # file named 'c'
        scanner = Scanner(ZeppelinConfig(exclude_paths=["a/**/c"], use_default_excludes=False))
        paths = {str(f) for f in scanner._discover_files(tmp_path)}
        assert "a/x/c" not in paths  # file a/x/c matches a/**/c
        assert "a/c/d" in paths  # dir a/c must NOT be pruned

    def test_directory_named_like_literal_exclude_not_over_pruned(self, tmp_path):
        """A dir named exactly like a literal file exclude is not pruned."""
        # .zeppelin-allow is a literal default exclude; here it's a directory.
        (tmp_path / ".zeppelin-allow").mkdir()
        (tmp_path / ".zeppelin-allow" / "keep.txt").write_text("kept")
        scanner = Scanner(ZeppelinConfig())
        result = scanner._discover_files(tmp_path)
        assert result == _reference_discover(scanner, tmp_path)
        assert Path(".zeppelin-allow/keep.txt") in result

    def test_output_is_sorted_and_stable(self, tmp_path):
        """Output is sorted and identical across repeated runs."""
        _build_rich_tree(tmp_path)
        scanner = Scanner(ZeppelinConfig())
        run1 = scanner._discover_files(tmp_path)
        run2 = scanner._discover_files(tmp_path)
        assert run1 == run2 == sorted(run1)

    def test_empty_repo_returns_empty(self, tmp_path):
        """An empty repository yields no files."""
        assert Scanner(ZeppelinConfig())._discover_files(tmp_path) == []

    def test_root_with_only_excluded_dirs_returns_empty(self, tmp_path):
        """A root containing only excluded subtrees yields no files."""
        (tmp_path / ".git" / "objects").mkdir(parents=True)
        (tmp_path / ".git" / "objects" / "x").write_text("obj")
        (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
        (tmp_path / "node_modules" / "pkg" / "i.js").write_text("js")
        assert Scanner(ZeppelinConfig())._discover_files(tmp_path) == []

    def test_symlinked_dir_not_followed(self, tmp_path):
        """Directory symlinks are not followed (os.walk default), matching rglob."""
        (tmp_path / "real").mkdir()
        (tmp_path / "real" / "file.py").write_text("code")
        link = tmp_path / "link"
        link.symlink_to(tmp_path / "real", target_is_directory=True)
        scanner = Scanner(ZeppelinConfig())
        result = scanner._discover_files(tmp_path)
        assert result == _reference_discover(scanner, tmp_path)
        # The real file is found once via its real path; the symlink is not descended.
        assert Path("real/file.py") in result
        assert not any(str(f).startswith("link/") for f in result)

    def test_special_files_excluded_like_old_behavior(self, tmp_path):
        """Non-regular entries (dangling symlinks, FIFOs) must be excluded.

        os.walk lists every non-directory entry, but the old rglob+is_file()
        discovery kept only regular files. Including a FIFO would later hang the
        scan when a plugin calls read_text() (open("rb") blocks on a FIFO), and
        dangling symlinks break the byte-identical guarantee. A symlink to a
        real file is a regular file once resolved and must be kept, matching old
        behavior.
        """
        (tmp_path / "real.txt").write_text("code")
        os.symlink(tmp_path / "nonexistent", tmp_path / "dangling.txt")
        os.symlink(tmp_path / "real.txt", tmp_path / "link_to_real.txt")
        if hasattr(os, "mkfifo"):
            os.mkfifo(tmp_path / "pipe")

        scanner = Scanner(ZeppelinConfig())
        result = scanner._discover_files(tmp_path)
        # Equivalence to the old full-walk-then-filter oracle (the regression guard).
        assert result == _reference_discover(scanner, tmp_path)
        paths = {str(f) for f in result}
        assert "real.txt" in paths
        assert "link_to_real.txt" in paths  # symlink to a regular file is kept
        assert "dangling.txt" not in paths  # dangling symlink excluded
        if hasattr(os, "mkfifo"):
            assert "pipe" not in paths  # FIFO excluded — would hang read_text otherwise


class TestProgressCallback:
    """Scanner.scan() must accept a progress_callback and invoke it at key stages.

    SPEC: pipeline-scanning/progress-callback
    """

    def test_progress_callback_is_called(self):
        """A provided callback must be invoked at least once during a scan.

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert len(messages) > 0

    def test_progress_callback_receives_discovering_files(self):
        """The first callback message is 'Discovering files...'.

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert messages[0] == "Discovering files..."

    def test_progress_callback_receives_loading_plugins(self):
        """'Loading plugins...' message appears after file discovery.

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert any("Loading plugins" in m for m in messages)

    def test_progress_callback_receives_plugin_name(self):
        """Callback mentions plugin name when a real plugin runs.

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["test_plugin"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert any("test_plugin" in m for m in messages)

    def test_progress_callback_none_does_not_raise(self):
        """SPEC pipeline-scanning/progress-callback: None callback does not raise."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            # Must complete without exception
            Scanner(config).scan(Path(tmp), progress_callback=None)

    def test_progress_callback_omitted_does_not_raise(self):
        """SPEC pipeline-scanning/progress-callback: omitted callback does not raise."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            Scanner(config).scan(Path(tmp))

    def test_progress_callback_receives_classifying(self):
        """'Classifying...' message appears near the end of the pipeline.

        Uses test_plugin so the full pipeline runs (early-return when no
        plugins are loaded would skip the later pipeline stages).

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["test_plugin"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert any("Classifying" in m for m in messages)

    def test_progress_callback_called_with_strings(self):
        """Every callback invocation receives a plain string argument.

        SPEC: pipeline-scanning/progress-callback
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text("print('hello')")
            config = ZeppelinConfig(plugins_enabled=["nonexistent"])
            messages: list[str] = []
            Scanner(config).scan(Path(tmp), progress_callback=messages.append)
            assert all(isinstance(m, str) for m in messages)


class TestAssignCsvColumns:
    """_assign_csv_columns assigns csv_column_index to CSV findings.

    SPEC: pipeline-deduplication/csv-column-assignment
    """

    def _scanner(self) -> Scanner:
        return Scanner(ZeppelinConfig())

    def test_csv_finding_with_line_number_gets_column_assigned(self):
        """A finding in a CSV file with a line_number gets csv_column_index set.

        The CSV has headers 'name,email,phone'. The finding matches the email cell
        on line 2. After _assign_csv_columns the finding's csv_column_index must be 1
        (0-based index of the email column).

        SPEC: pipeline-deduplication/csv-column-assignment
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_content = "name,email,phone\nAlice Fake,alice@example.invalid,+31600000001\n"
            (root / "contacts.csv").write_text(csv_content)

            finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.90,
                file_path="contacts.csv",
                line_number=2,
                match="alice@example.invalid",
            )
            scanner = self._scanner()
            scanner._assign_csv_columns([finding], root)

            assert finding.csv_column_index == 1

    def test_finding_without_line_number_skipped(self):
        """Findings with line_number=None are not processed.

        _assign_csv_columns groups only findings that have a line_number. A finding
        with line_number=None must not have csv_column_index assigned even when the
        file is a CSV.

        SPEC: pipeline-deduplication/csv-column-assignment
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "contacts.csv").write_text("name,email\nBob Fake,bob@example.invalid\n")

            finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.90,
                file_path="contacts.csv",
                line_number=None,
                match="bob@example.invalid",
            )
            scanner = self._scanner()
            scanner._assign_csv_columns([finding], root)

            assert finding.csv_column_index is None

    def test_non_csv_file_skipped(self):
        """Findings in non-CSV files are not processed.

        Only files where detect_file_type() returns "csv" (i.e. .csv extension) are
        eligible for column assignment. A finding in a .py file with a line_number must
        not have csv_column_index set.

        SPEC: pipeline-deduplication/csv-column-assignment
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.py").write_text('EMAIL = "carol@example.invalid"\n')

            finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.90,
                file_path="config.py",
                line_number=1,
                match="carol@example.invalid",
            )
            scanner = self._scanner()
            scanner._assign_csv_columns([finding], root)

            assert finding.csv_column_index is None

    def test_existing_csv_column_index_not_overwritten(self):
        """A finding that already has csv_column_index set is not overwritten.

        The method guards with `if col is not None and finding.csv_column_index is None`.
        If a plugin pre-set the column index, that value must be preserved.

        SPEC: pipeline-deduplication/csv-column-assignment
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data.csv").write_text("id,email\n1,dave@example.invalid\n")

            finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.90,
                file_path="data.csv",
                line_number=2,
                match="dave@example.invalid",
                csv_column_index=99,  # pre-set by plugin
            )
            scanner = self._scanner()
            scanner._assign_csv_columns([finding], root)

            assert finding.csv_column_index == 99


# ---------------------------------------------------------------------------
# Task 4.2 — Scanner-level timing tests
# Spec: openspec/specs/performance/spec.md
# Requirement: per-plugin-timing, total-scan-timing
# ---------------------------------------------------------------------------


def _fake_finding(file_path: str = "fake.txt") -> Finding:
    """Return a minimal synthetic finding for testing. No real PII/secrets."""
    return Finding(
        rule_id="test-rule",
        category=Category.INFRASTRUCTURE,
        severity=Severity.LOW,
        confidence=0.85,
        file_path=file_path,
        line_number=1,
        match="192.0.2.1",  # RFC 5737 documentation address — not real infra
    )


class _FakePlugin:
    """Minimal plugin that returns one synthetic finding per scan call."""

    name: ClassVar[str] = "fake_plugin"
    version: ClassVar[str] = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.INFRASTRUCTURE]
    supports_cache: ClassVar[bool] = False  # always scanned fresh

    def __init__(self, findings=None):
        self._findings = findings

    def scan(self, context: ScanContext) -> list[Finding]:
        if self._findings is not None:
            return list(self._findings)
        return [_fake_finding(str(f)) for f in context.files]

    def configure(self, config: dict) -> None:
        pass


class _RaisingPlugin:
    """Plugin whose scan() always raises, simulating a plugin crash."""

    name: ClassVar[str] = "raising_plugin"
    version: ClassVar[str] = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.INFRASTRUCTURE]
    supports_cache: ClassVar[bool] = False

    def scan(self, context: ScanContext) -> list[Finding]:
        raise RuntimeError("Simulated plugin crash")

    def configure(self, config: dict) -> None:
        pass


class TestScannerTiming:
    """Spec: per-plugin-timing, total-scan-timing (task 4.2).

    Tests are driven via Scanner._run_plugins directly to avoid the overhead of
    real plugin discovery and file-system walks, which are covered elsewhere.
    """

    def _make_scanner(self, cache_mode: str = "off") -> Scanner:
        config = ZeppelinConfig()
        return Scanner(config, cache_mode=cache_mode)

    def _run(self, plugins, files=None, tmp_dir=None):
        """Run _run_plugins with a synthetic ScanContext."""
        from zeppelin.cache import ScanCache

        if tmp_dir is None:
            raise ValueError("tmp_dir required")
        root = Path(tmp_dir)
        file_paths = [Path(f) for f in (files or ["fake.txt"])]
        context = ScanContext(root=root, files=file_paths)
        cache = ScanCache()
        scanner = self._make_scanner()
        findings, timings, _errors = scanner._run_plugins(plugins, context, cache)
        return findings, timings

    def test_one_entry_per_executed_plugin(self, tmp_path):
        """Scenario: elapsed time recorded for each executed plugin.

        Two plugins that both execute scan() produce exactly two entries
        in the returned timings dict.
        """
        plugin_a = _FakePlugin()
        plugin_b = _FakePlugin()
        plugin_b.name = "fake_plugin_b"

        _findings, timings = self._run([plugin_a, plugin_b], tmp_dir=str(tmp_path))

        assert "fake_plugin" in timings
        assert "fake_plugin_b" in timings
        assert len(timings) == 2

    def test_timing_values_are_non_negative_floats(self, tmp_path):
        """Elapsed seconds must be non-negative floats."""
        plugin = _FakePlugin()
        _, timings = self._run([plugin], tmp_dir=str(tmp_path))

        elapsed = timings["fake_plugin"]
        assert isinstance(elapsed, float)
        assert elapsed >= 0.0

    def test_total_seconds_non_negative_and_gte_plugin_sum(self, tmp_path):
        """Scenario: total elapsed recorded for a scan.

        total_seconds covers discovery + plugin execution + post-processing,
        so it must be >= sum of per-plugin timings.
        """
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        scanner = Scanner(config, cache_mode="off")

        # Write a file with a valid BSN so regex_pii actually executes.
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        result = scanner.scan(tmp_path)

        assert isinstance(result.total_seconds, float)
        assert result.total_seconds >= 0.0
        assert result.total_seconds >= sum(result.timings.values())

    def test_findings_identical_to_run_without_timing(self, tmp_path):
        """Scenario: timing does not alter findings or their order.

        Running the same scan twice produces identical findings.
        """
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        result1 = Scanner(config, cache_mode="off").scan(tmp_path)
        result2 = Scanner(config, cache_mode="off").scan(tmp_path)

        ids1 = [f.id for f in result1.findings]
        ids2 = [f.id for f in result2.findings]
        assert ids1 == ids2

    def test_info_log_emitted_for_executed_plugin(self, tmp_path, caplog):
        """Scenario: elapsed time emitted to logs.

        An INFO-level log line mentioning the plugin name and elapsed time
        is emitted for each executed plugin.
        """
        plugin = _FakePlugin()
        with caplog.at_level(logging.INFO, logger="zeppelin.scanner"):
            self._run([plugin], tmp_dir=str(tmp_path))

        timing_logs = [r for r in caplog.records if "scan took" in r.message]
        assert len(timing_logs) >= 1
        assert "fake_plugin" in timing_logs[0].message

    def test_fully_cached_plugin_has_no_timing_entry(self, tmp_path):
        """A plugin that is fully served from cache produces no timings entry.

        When all files are cache hits the missed_files list is empty and
        plugin.scan() is never called, so no entry should appear.
        """
        # Seed the cache with a pre-existing entry for regex_pii
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan populates the cache
        Scanner(config, cache_mode="auto").scan(tmp_path)

        # Second scan: file unchanged, cache should be a full hit
        result2 = Scanner(config, cache_mode="auto").scan(tmp_path)

        # regex_pii must NOT appear in timings (it was fully cached)
        assert "regex_pii" not in result2.timings

    def test_partial_cache_records_timing_entry(self, tmp_path):
        """The missed-files (partial-cache) path records a timings entry.

        When some files are cache hits and at least one is a miss, plugin.scan()
        runs on the missed subset and must record a timing entry for the plugin
        (covers the missed_files branch, distinct from the fully-cached case).
        """
        (tmp_path / "a.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan populates the cache for a.txt
        Scanner(config, cache_mode="auto").scan(tmp_path)

        # Add a new file: it is a cache miss while a.txt stays a hit
        (tmp_path / "b.txt").write_text("nothing sensitive here\n", encoding="utf-8")
        result2 = Scanner(config, cache_mode="auto").scan(tmp_path)

        # regex_pii ran on the missed file, so it has a timing entry
        assert "regex_pii" in result2.timings
        assert result2.timings["regex_pii"] >= 0.0

    def test_raising_plugin_gets_no_entry_sibling_still_recorded(self, tmp_path, caplog):
        """Scenario: a raising plugin does not break accumulation.

        The sibling (fake_plugin) still records its timing; the raising plugin
        has no entry and the scan completes without error.
        """
        good = _FakePlugin()
        bad = _RaisingPlugin()

        with caplog.at_level(logging.ERROR, logger="zeppelin.scanner"):
            findings, timings = self._run([good, bad], tmp_dir=str(tmp_path))

        # good plugin: has an entry
        assert "fake_plugin" in timings
        assert timings["fake_plugin"] >= 0.0

        # bad plugin: no entry (scan() raised)
        assert "raising_plugin" not in timings

        # Scan completes — findings from the good plugin are preserved
        assert len(findings) >= 1

    def test_no_plugins_leaves_total_seconds_zero(self, tmp_path):
        """The no-plugins early return leaves total_seconds at 0.0.

        Design Decision 7: the no-plugins path exits before the timer stops.
        """
        config = ZeppelinConfig(plugins_enabled=[])
        result = Scanner(config, cache_mode="off").scan(tmp_path)
        assert result.total_seconds == 0.0
        assert result.timings == {}


class TestScannerPhaseTiming:
    """SPEC performance/phase-timing + shared-data-models/scan-result-timings:
    per-phase wall-clock timing is recorded as measurement-only diagnostics."""

    _PHASES: ClassVar[set[str]] = {
        "discovery",
        "plugins",
        "deduplication",
        "confidence_adjustment",
        "allow_list",
        "classification",
    }

    def test_phase_timings_populated_for_multifile_scan(self, tmp_path):
        """A multi-file scan records every executed phase as a non-negative float,
        and the phases sum to no more than total_seconds (breakdown, not partition)."""
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result = Scanner(config, cache_mode="off").scan(tmp_path)

        assert set(result.phase_timings) == self._PHASES
        for secs in result.phase_timings.values():
            assert isinstance(secs, float)
            assert secs >= 0.0
        assert sum(result.phase_timings.values()) <= result.total_seconds + 1e-9

    def test_plugins_phase_gte_per_plugin_sum(self, tmp_path):
        """Per-plugin timings nest within the plugins phase."""
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result = Scanner(config, cache_mode="off").scan(tmp_path)

        assert result.phase_timings["plugins"] >= sum(result.timings.values())

    def test_single_file_mode_omits_discovery_phase(self, tmp_path):
        """Single-file scans never run discovery, so there is no discovery entry —
        but the other phases are still recorded."""
        target = tmp_path / "data.txt"
        target.write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result = Scanner(config, cache_mode="off").scan(target)

        assert "discovery" not in result.phase_timings
        assert "plugins" in result.phase_timings
        assert "classification" in result.phase_timings

    def test_phase_timing_does_not_alter_findings(self, tmp_path):
        """Instrumentation is neutral: findings (and their order) are unchanged."""
        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        r1 = Scanner(config, cache_mode="off").scan(tmp_path)
        r2 = Scanner(config, cache_mode="off").scan(tmp_path)
        assert [f.id for f in r1.findings] == [f.id for f in r2.findings]

    def test_phase_timings_defaults_empty(self):
        """ScanResult constructed without timing args defaults phase_timings to {}."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.phase_timings == {}


# ---------------------------------------------------------------------------
# SPEC surface-disabled-plugins-and-cache-refresh
# Tasks 2.3 — plugin-run-metadata, strict-init-contract, shared-data-models
# ---------------------------------------------------------------------------


class TestPluginSkipModel:
    """SPEC shared-data-models/scan-result-plugin-run-metadata

    PluginSkip is a frozen dataclass; ScanResult defaults are empty lists.
    """

    def test_scan_result_defaults_empty(self):
        """SPEC shared-data-models: defaults are empty."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.plugins_ran == []
        assert result.plugins_skipped == []

    def test_plugin_skip_is_frozen(self):
        """SPEC shared-data-models: PluginSkip modification is rejected."""
        from zeppelin.models import PluginSkip

        skip = PluginSkip(name="presidio_pii", reason="config")
        with pytest.raises((AttributeError, TypeError)):
            skip.name = "other"  # type: ignore[misc]

    def test_metadata_does_not_affect_tlp(self):
        """SPEC shared-data-models/metadata-does-not-affect-classification:
        two ScanResults identical except for plugins_skipped have same TLP."""
        from zeppelin.models import PluginSkip

        base = ScanResult(tlp_level=TLPLevel.AMBER, findings=[], suppressed=[])
        with_skip = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[],
            suppressed=[],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
        )
        assert base.tlp_level == with_skip.tlp_level
        assert base.active_findings == with_skip.active_findings
        assert base.allowed_findings == with_skip.allowed_findings

    def test_metadata_does_not_affect_active_findings(self):
        """SPEC shared-data-models: plugins_skipped non-empty, active_findings unchanged."""
        from zeppelin.models import PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_skipped=[PluginSkip(name="gitleaks", reason="cli_flag")],
        )
        assert result.active_findings == []


class TestLoadPluginsSkipRecording:
    """SPEC pipeline-scanning/plugin-run-metadata

    _load_plugins() records skips with correct reasons.
    """

    def test_default_scan_nothing_skipped(self, tmp_path):
        """SPEC pipeline-scanning/nothing-skipped-on-default-scan:
        plugins_enabled=None -> plugins_skipped==[], plugins_ran lists all defaults."""
        config = ZeppelinConfig()  # plugins_enabled=None -> all defaults
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)
        assert result.plugins_skipped == []
        # plugins_ran must list something (at least the registered defaults)
        assert isinstance(result.plugins_ran, list)
        # All entries are strings (plugin names)
        assert all(isinstance(n, str) for n in result.plugins_ran)

    def test_omitted_default_plugin_recorded_with_config_reason(self, tmp_path):
        """SPEC pipeline-scanning/disabled-default-plugin-is-recorded-with-config-reason:
        a default-enabled plugin absent from plugins_enabled -> reason="config"."""
        from zeppelin.plugins.base import registry

        (tmp_path / "f.py").write_text("code")
        # Pick a plugin that is default-enabled
        default_names = registry.default_names
        if not default_names:
            pytest.skip("No default-enabled plugins registered")
        omitted = default_names[0]
        # Enable all defaults EXCEPT the first one
        remaining = default_names[1:] if len(default_names) > 1 else []
        config = ZeppelinConfig(
            plugins_enabled=remaining,
            plugins_disabled_via_cli=[],  # empty -> reason="config"
        )
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)

        skip_names = {s.name for s in result.plugins_skipped}
        assert omitted in skip_names
        skipped_entry = next(s for s in result.plugins_skipped if s.name == omitted)
        assert skipped_entry.reason == "config"
        assert omitted not in result.plugins_ran

    def test_cli_disabled_plugin_recorded_with_cli_flag_reason(self, tmp_path):
        """SPEC pipeline-scanning/CLI-disabled-plugin-is-recorded-with-cli_flag-reason:
        plugin in plugins_disabled_via_cli -> reason="cli_flag"."""
        from zeppelin.plugins.base import registry

        (tmp_path / "f.py").write_text("code")
        default_names = registry.default_names
        if not default_names:
            pytest.skip("No default-enabled plugins registered")
        disabled = default_names[0]
        remaining = [n for n in default_names if n != disabled]
        config = ZeppelinConfig(
            plugins_enabled=remaining,
            plugins_disabled_via_cli=[disabled],  # CLI flag path
        )
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)

        skip_names = [s.name for s in result.plugins_skipped]
        assert disabled in skip_names
        skipped_entry = next(s for s in result.plugins_skipped if s.name == disabled)
        assert skipped_entry.reason == "cli_flag"
        assert disabled not in result.plugins_ran

    def test_unknown_plugin_name_recorded_with_unknown_reason(self, tmp_path):
        """SPEC pipeline-scanning/unknown-plugin-name-is-recorded:
        typo'd name in plugins_enabled -> reason="unknown", and default-enabled
        plugins absent from the effective set still get "config" skips.

        This is the naive-impl trap: a naive impl might only check for unknown
        names, forgetting that ALL default-enabled plugins not in the enabled set
        also need to appear in plugins_skipped. Both must co-occur.
        """
        from zeppelin.plugins.base import registry

        (tmp_path / "f.py").write_text("code")
        typo = "presidio-pii"  # hyphen typo for presidio_pii
        # Use only the typo — this means every default-enabled plugin is absent
        config = ZeppelinConfig(plugins_enabled=[typo])
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)

        # The typo name must appear as "unknown"
        skip_names_by_reason = {s.name: s.reason for s in result.plugins_skipped}
        assert typo in skip_names_by_reason
        assert skip_names_by_reason[typo] == "unknown"

        # Every default-enabled plugin must ALSO be recorded as "config" (or
        # "cli_flag" if applicable), since none of them are in the enabled set.
        for name in registry.default_names:
            assert name in skip_names_by_reason, (
                f"Default-enabled plugin {name!r} should appear in plugins_skipped"
            )
            assert skip_names_by_reason[name] in ("config", "cli_flag")

    def test_plugins_ran_populated_in_execution_order(self, tmp_path):
        """SPEC pipeline-scanning: plugins_ran lists executed plugins in order."""
        (tmp_path / "f.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)

        assert result.plugins_ran == ["test_plugin"]

    def test_default_enabled_plugins_not_in_enabled_set_get_config_not_unknown(self, tmp_path):
        """Known default plugins absent from plugins_enabled are "config", NOT "unknown".

        A naive impl might mark all absent names "unknown". The correct impl
        only marks names unknown if they are also not in the registry.
        """
        from zeppelin.plugins.base import registry

        (tmp_path / "f.py").write_text("code")
        default_names = registry.default_names
        if len(default_names) < 2:
            pytest.skip("Need at least 2 default-enabled plugins")
        # Enable only the last default plugin; all others are absent
        config = ZeppelinConfig(plugins_enabled=[default_names[-1]])
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)

        for skip in result.plugins_skipped:
            if skip.name in set(default_names):
                assert skip.reason in ("config", "cli_flag"), (
                    f"Known default plugin {skip.name!r} must be 'config'/'cli_flag', "
                    f"got {skip.reason!r}"
                )


# ---------------------------------------------------------------------------
# Task 5.1 — surface-plugin-failures: widened unknown-skip recording
# pipeline-scanning/plugin-run-metadata (MODIFIED)
# ---------------------------------------------------------------------------


class TestLoadPluginsUnregisteredModuleRecording:
    """SPEC pipeline-scanning/plugin-run-metadata (MODIFIED):

    A module that fails to import is simulated by popping a real registered
    plugin from ``registry._plugins`` for the test's duration (restored in
    ``finally``) rather than patching ``importlib.import_module`` — discover_plugins()
    already ran at conftest.py import time, so patching the import afterward
    cannot un-register an already-registered plugin.
    """

    def _pop(self, name):
        from zeppelin.plugins.base import registry

        return registry._plugins.pop(name)

    def _restore(self, name, entry):
        from zeppelin.plugins.base import registry

        registry._plugins[name] = entry

    def test_default_path_records_popped_plugin_as_unknown(self, tmp_path):
        """SPEC: a module that fails to import is recorded on the default path."""
        (tmp_path / "f.py").write_text("code")
        entry = self._pop("regex_pii")
        try:
            config = ZeppelinConfig()  # plugins_enabled=None -> default path
            scanner = Scanner(config)
            result = scanner.scan(tmp_path)
        finally:
            self._restore("regex_pii", entry)

        skip_names_by_reason = {s.name: s.reason for s in result.plugins_skipped}
        assert skip_names_by_reason.get("regex_pii") == "unknown"
        assert "regex_pii" not in result.plugins_ran

    def test_explicit_list_records_unlisted_popped_plugin_as_unknown(self, tmp_path):
        """SPEC: a module that fails to import is recorded even when not named
        in the enabled set -- regex_pii is never mentioned in plugins_enabled
        at all, yet its failed import must still surface."""
        (tmp_path / "f.py").write_text("code")
        entry = self._pop("regex_pii")
        try:
            config = ZeppelinConfig(plugins_enabled=["gitleaks"])
            scanner = Scanner(config)
            result = scanner.scan(tmp_path)
        finally:
            self._restore("regex_pii", entry)

        skip_names_by_reason = {s.name: s.reason for s in result.plugins_skipped}
        assert skip_names_by_reason.get("regex_pii") == "unknown"

    def test_popped_plugin_listed_in_enabled_set_recorded_exactly_once(self, tmp_path):
        """SPEC: a failed-import module named in the enabled set is recorded
        only once.

        The naive-impl trap: the explicit-list loop already flags a
        listed-but-missing name as "unknown"; a naive merge of
        registry.unregistered_modules would add a SECOND PluginSkip entry for
        the same name instead of deduplicating against it.
        """
        (tmp_path / "f.py").write_text("code")
        entry = self._pop("regex_pii")
        try:
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            scanner = Scanner(config)
            result = scanner.scan(tmp_path)
        finally:
            self._restore("regex_pii", entry)

        matches = [s for s in result.plugins_skipped if s.name == "regex_pii"]
        assert len(matches) == 1
        assert matches[0].reason == "unknown"

    def test_opt_in_plugin_popped_is_recorded_unknown_on_default_path(self, tmp_path):
        """An opt-in (default_enabled=False) plugin's failed import is NOT
        swallowed by the "don't record unenabled opt-ins" exclusion -- import
        failure is a broken state, not a normal opt-in absence."""
        (tmp_path / "f.py").write_text("code")
        entry = self._pop("test_plugin")
        try:
            config = ZeppelinConfig()  # default path; test_plugin was never enabled anyway
            scanner = Scanner(config)
            result = scanner.scan(tmp_path)
        finally:
            self._restore("test_plugin", entry)

        skip_names_by_reason = {s.name: s.reason for s in result.plugins_skipped}
        assert skip_names_by_reason.get("test_plugin") == "unknown"

    def test_opt_in_plugin_popped_is_recorded_unknown_on_explicit_list_path(self, tmp_path):
        """Same guarantee on the explicit plugins_enabled path: test_plugin is
        absent from the list either way, so a naive impl might treat its
        absence as the ordinary "opt-in never enabled" case and drop it."""
        (tmp_path / "f.py").write_text("code")
        entry = self._pop("test_plugin")
        try:
            config = ZeppelinConfig(plugins_enabled=["gitleaks"])
            scanner = Scanner(config)
            result = scanner.scan(tmp_path)
        finally:
            self._restore("test_plugin", entry)

        skip_names_by_reason = {s.name: s.reason for s in result.plugins_skipped}
        assert skip_names_by_reason.get("test_plugin") == "unknown"

    def test_healthy_registry_default_scan_still_nothing_skipped(self, tmp_path):
        """SPEC pipeline-scanning/nothing-skipped-on-default-scan (regression
        guard): with every module registered (no popped/broken plugins), the
        unregistered-module merge contributes nothing and plugins_skipped stays
        empty -- the now-conditional invariant still holds in the healthy case."""
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        assert registry.unregistered_modules == set(), (
            "test pollution: a previous test left a plugin un-registered"
        )
        (tmp_path / "f.py").write_text("code")
        config = ZeppelinConfig()
        scanner = Scanner(config)
        result = scanner.scan(tmp_path)
        assert result.plugins_skipped == []


# ---------------------------------------------------------------------------
# Task 1.7 — plugin-error-recording, shared-data-models/scan-result-plugin-run-metadata (MODIFIED)
# ---------------------------------------------------------------------------


class TestPluginErrorModel:
    """SPEC shared-data-models/scan-result-plugin-run-metadata (MODIFIED):

    PluginError is a frozen dataclass; ScanResult.plugin_errors defaults to an
    empty list and never affects classification.
    """

    def test_scan_result_defaults_empty(self):
        """SPEC shared-data-models: plugin_errors defaults to an empty list."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.plugin_errors == []

    def test_plugin_error_is_frozen(self):
        """SPEC shared-data-models: PluginError modification is rejected."""
        from zeppelin.models import PluginError

        error = PluginError(name="gitleaks", message="boom")
        with pytest.raises((AttributeError, TypeError)):
            error.name = "other"  # type: ignore[misc]

    def test_plugin_errors_do_not_affect_classification(self):
        """SPEC shared-data-models/plugin-errors-do-not-affect-classification:
        two ScanResults identical except for plugin_errors compare equal on
        tlp_level, active_findings, allowed_findings, and counts."""
        from zeppelin.models import PluginError

        f = Finding(
            rule_id="api-key",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="config.py",
            match="fake-secret-token",
            trust_level=TrustLevel.CONFIRMED,
        )
        base = ScanResult(tlp_level=TLPLevel.RED, findings=[f])
        with_error = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[f],
            plugin_errors=[PluginError(name="gitleaks", message="process crashed")],
        )
        assert base.tlp_level == with_error.tlp_level
        assert base.active_findings == with_error.active_findings
        assert base.allowed_findings == with_error.allowed_findings
        assert base.counts == with_error.counts


class TestPluginErrorRecording:
    """SPEC pipeline-scanning/plugin-error-recording:

    A non-fatal plugin exception is recorded in ScanResult.plugin_errors while
    the scan continues; FatalPluginError still propagates untouched.
    """

    def _run(self, plugins, tmp_dir):
        """Run _run_plugins with a synthetic ScanContext (shares TestScannerTiming's harness)."""
        from zeppelin.cache import ScanCache

        context = ScanContext(root=Path(tmp_dir), files=[Path("fake.txt")])
        cache = ScanCache()
        scanner = Scanner(ZeppelinConfig(), cache_mode="off")
        return scanner._run_plugins(plugins, context, cache)

    def test_raising_plugin_recorded_in_plugin_errors(self, tmp_path):
        """SPEC plugin-error-recording/non-fatal-plugin-exception-is-recorded."""
        good = _FakePlugin()
        bad = _RaisingPlugin()

        findings, _timings, errors = self._run([good, bad], tmp_path)

        assert len(errors) == 1
        assert errors[0].name == "raising_plugin"
        assert "Simulated plugin crash" in errors[0].message
        # The scan completes with findings from the surviving plugin.
        assert len(findings) >= 1

    def test_clean_scan_leaves_plugin_errors_empty(self, tmp_path):
        """SPEC plugin-error-recording/successful-scan-records-no-errors."""
        _findings, _timings, errors = self._run([_FakePlugin()], tmp_path)
        assert errors == []

    def test_failing_plugin_stays_in_ran_not_in_skipped(self, tmp_path):
        """SPEC plugin-error-recording/failing-plugin-still-appears-as-run:
        driven through Scanner.scan() so plugins_ran/plugins_skipped/plugin_errors
        are all populated together."""
        (tmp_path / "app.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        scanner = Scanner(config)
        real_plugins, real_skipped = scanner._load_plugins()
        crash = _RaisingPlugin()
        with patch.object(
            scanner, "_load_plugins", return_value=([crash, *real_plugins], real_skipped)
        ):
            result = scanner.scan(tmp_path)

        assert any(e.name == "raising_plugin" for e in result.plugin_errors)
        assert "raising_plugin" in result.plugins_ran
        assert all(s.name != "raising_plugin" for s in result.plugins_skipped)
        # test_plugin's findings still landed despite the crash.
        assert result.counts["active"] + result.counts["suppressed"] > 0

    def test_fatal_plugin_error_propagates_and_is_not_recorded(self, tmp_path):
        """SPEC plugin-error-recording/fatal-plugin-errors-still-propagate.

        A non-fatal failure runs first (it would end up in plugin_errors),
        followed by a plugin raising FatalPluginError. The scan must abort with
        FatalPluginError rather than swallow it and return a ScanResult — the
        only way for the fatal error to end up "recorded" would be for the scan
        to catch it too and complete normally instead of raising.
        """
        from zeppelin.scanner import FatalPluginError, PluginExecutionError

        class _FatalPlugin:
            name = "fatal_plugin"
            version = "0.1.0"
            categories: ClassVar[list[Category]] = [Category.SECRET]
            supports_cache = False

            def configure(self, config):
                pass

            def scan(self, context):
                raise PluginExecutionError("fatal_plugin", "process killed by OOM")

        (tmp_path / "app.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        scanner = Scanner(config)
        real_plugins, real_skipped = scanner._load_plugins()
        with (
            patch.object(
                scanner,
                "_load_plugins",
                return_value=([_RaisingPlugin(), _FatalPlugin(), *real_plugins], real_skipped),
            ),
            pytest.raises(FatalPluginError),
        ):
            scanner.scan(tmp_path)

    def test_partial_findings_from_crashed_plugin_are_not_kept(self, tmp_path):
        """The case that matters most: findings built before a mid-scan raise
        never reach the result. ``all_findings.extend(...)`` runs only after the
        whole plugin body returns, so a plugin that constructs findings and then
        raises contributes none of them — not a subset, not partial data. A naive
        re-implementation that streamed results into the accumulator as they were
        produced (instead of returning them atomically) would leak the
        "partial-should-never-appear" rule_id here.
        """

        class _PartialCrashPlugin:
            name = "partial_crash"
            version = "0.1.0"
            categories: ClassVar[list[Category]] = [Category.INFRASTRUCTURE]
            supports_cache = False

            def configure(self, config):
                pass

            def scan(self, context):
                partial = [_fake_finding("partial-a.txt"), _fake_finding("partial-b.txt")]
                for f in partial:
                    f.rule_id = "partial-should-never-appear"
                raise RuntimeError("crashed after building partial results")

        good = _FakePlugin()
        findings, _timings, errors = self._run([good, _PartialCrashPlugin()], tmp_path)

        assert len(errors) == 1
        assert errors[0].name == "partial_crash"
        assert all(f.rule_id != "partial-should-never-appear" for f in findings)
        # Only the surviving plugin's own finding made it through.
        assert len(findings) == 1


# ---------------------------------------------------------------------------
# Task 1.9 — pre-dedup-finding-retention, shared-data-models/scan-result-pre-dedup-findings (ADDED)
# ---------------------------------------------------------------------------


class TestPreDedupFindingsModel:
    """SPEC shared-data-models/scan-result-pre-dedup-findings (ADDED):
    pre_dedup_findings defaults to an empty list.
    """

    def test_scan_result_defaults_empty(self):
        """SPEC shared-data-models/field-defaults-to-empty."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        assert result.pre_dedup_findings == []


class TestPreDedupRetention:
    """SPEC pipeline-scanning/pre-dedup-finding-retention:

    Scanner(retain_pre_dedup=True) captures the plugin-produced findings before
    cross-plugin dedup and confidence filtering; opt-out leaves the field empty
    and never changes the reported findings.
    """

    def _pair(self):
        """Two findings for the same match/location, different rule_id/confidence —
        the shape _deduplicate_cross_plugin groups on (file_path, line_number,
        match, csv_column_index), simulating regex_pii and presidio agreeing on
        one email address."""
        low = Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="jan.devries@example.com",
            plugin="regex_pii",
        )
        high = Finding(
            rule_id="EMAIL_ADDRESS",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="app.py",
            line_number=10,
            match="jan.devries@example.com",
            plugin="presidio",
        )
        return low, high

    def _scan_pair(self, tmp_path, *, retain_pre_dedup):
        low, high = self._pair()

        class PluginLow(_FakePlugin):
            name = "plugin_low"

            def scan(self, context):
                return [low]

        class PluginHigh(_FakePlugin):
            name = "plugin_high"

            def scan(self, context):
                return [high]

        (tmp_path / "app.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["plugin_low", "plugin_high"])
        scanner = Scanner(config, cache_mode="off", retain_pre_dedup=retain_pre_dedup)
        with patch.object(
            scanner, "_load_plugins", return_value=([PluginLow(), PluginHigh()], [])
        ):
            return scanner.scan(tmp_path)

    def test_retention_captures_both_findings_of_deduplicated_pair(self, tmp_path):
        """SPEC pre-dedup-finding-retention/retention-requested-populates-the-field."""
        result = self._scan_pair(tmp_path, retain_pre_dedup=True)

        pre_by_rule = {f.rule_id: f.confidence for f in result.pre_dedup_findings}
        assert pre_by_rule == {"email": 0.85, "EMAIL_ADDRESS": 0.95}
        # findings keeps only the higher-confidence winner
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "EMAIL_ADDRESS"

    def test_retention_not_requested_leaves_field_empty(self, tmp_path):
        """SPEC pre-dedup-finding-retention/retention-not-requested-leaves-the-field-empty."""
        result = self._scan_pair(tmp_path, retain_pre_dedup=False)

        assert result.pre_dedup_findings == []
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "EMAIL_ADDRESS"

    def test_findings_suppressed_and_tlp_identical_with_and_without_retention(self, tmp_path):
        """SPEC pre-dedup-finding-retention/retention-does-not-change-the-reported-findings."""
        result_off = self._scan_pair(tmp_path, retain_pre_dedup=False)
        result_on = self._scan_pair(tmp_path, retain_pre_dedup=True)

        assert [f.id for f in result_off.findings] == [f.id for f in result_on.findings]
        assert [f.id for f in result_off.suppressed] == [f.id for f in result_on.suppressed]
        assert result_off.tlp_level == result_on.tlp_level

    def test_retention_captures_below_threshold_finding(self, tmp_path):
        """SPEC pre-dedup-finding-retention: the snapshot precedes confidence
        filtering, so a below-threshold finding is retained even though it is
        suppressed (excluded from `findings`).
        """
        below = Finding(
            rule_id="custom-keyword",
            category=Category.CUSTOM,
            severity=Severity.LOW,
            confidence=0.05,
            file_path="notes.txt",
            line_number=1,
            match="internal-project-codename",
            plugin="regex_custom",
        )

        class PluginBelow(_FakePlugin):
            name = "plugin_below"

            def scan(self, context):
                return [below]

        (tmp_path / "notes.txt").write_text("notes")
        config = ZeppelinConfig(plugins_enabled=["plugin_below"])
        scanner = Scanner(config, cache_mode="off", retain_pre_dedup=True)
        with patch.object(scanner, "_load_plugins", return_value=([PluginBelow()], [])):
            result = scanner.scan(tmp_path)

        assert any(f.rule_id == "custom-keyword" for f in result.pre_dedup_findings)
        assert all(f.rule_id != "custom-keyword" for f in result.findings)
        assert any(f.rule_id == "custom-keyword" for f in result.suppressed)


class TestPluginInitErrorIdentity:
    """SPEC shared-plugin-system/strict-init-contract:
    PluginInitError from plugins.base and scanner are the same object."""

    def test_plugin_init_error_importable_from_base(self):
        """SPEC shared-plugin-system: importable from plugins.base."""
        from zeppelin.plugins.base import PluginInitError as BaseError

        assert BaseError is not None

    def test_scanner_re_exports_same_class(self):
        """SPEC shared-plugin-system: scanner re-export is the same class object."""
        from zeppelin.plugins.base import PluginInitError as BaseError
        from zeppelin.scanner import PluginInitError as ScannerError

        assert ScannerError is BaseError

    def test_plugin_init_error_carries_plugin_name(self):
        """SPEC shared-plugin-system: PluginInitError exposes plugin_name."""
        from zeppelin.scanner import PluginInitError

        exc = PluginInitError("presidio_pii", "spaCy model not loadable")
        assert exc.plugin_name == "presidio_pii"
        assert "spaCy model not loadable" in str(exc)

    def test_plugin_init_error_propagates_not_caught(self, tmp_path):
        """SPEC pipeline-scanning/PluginInitError-aborts-scan:
        raises propagate through Scanner.scan(); runtime exceptions do not."""
        from zeppelin.scanner import PluginInitError

        class InitFailPlugin:
            name = "init_fail"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = [Category.PII]

            def configure(self, config):
                pass

            def scan(self, context):
                raise PluginInitError("init_fail", "model not available")

        (tmp_path / "f.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["init_fail"])
        scanner = Scanner(config)
        with (
            patch.object(scanner, "_load_plugins", return_value=([InitFailPlugin()], [])),
            pytest.raises(PluginInitError),
        ):
            scanner.scan(tmp_path)

    def test_fatal_family_importable_from_base(self):
        """SPEC shared-plugin-system/fatal-plugin-error-contract:
        all three names importable from plugins.base."""
        from zeppelin.plugins.base import (  # noqa: F401
            FatalPluginError,
            PluginExecutionError,
            PluginInitError,
        )

        assert FatalPluginError is not None
        assert PluginExecutionError is not None

    def test_fatal_family_importable_from_scanner(self):
        """SPEC shared-plugin-system/fatal-plugin-error-contract:
        scanner re-exports are the same class objects as plugins.base."""
        from zeppelin.plugins.base import FatalPluginError as BaseFatal
        from zeppelin.plugins.base import PluginExecutionError as BaseExec
        from zeppelin.scanner import FatalPluginError as ScannerFatal
        from zeppelin.scanner import PluginExecutionError as ScannerExec

        assert ScannerFatal is BaseFatal
        assert ScannerExec is BaseExec

    def test_init_and_execution_errors_are_fatal_subclasses(self):
        """SPEC shared-plugin-system/fatal-plugin-error-contract:
        PluginInitError and PluginExecutionError subclass FatalPluginError."""
        from zeppelin.scanner import (
            FatalPluginError,
            PluginExecutionError,
            PluginInitError,
        )

        assert issubclass(PluginInitError, FatalPluginError)
        assert issubclass(PluginExecutionError, FatalPluginError)

    def test_execution_error_carries_plugin_name(self):
        """SPEC shared-plugin-system/fatal-plugin-error-contract:
        PluginExecutionError exposes plugin_name via the shared base."""
        from zeppelin.scanner import PluginExecutionError

        exc = PluginExecutionError("gitleaks", "process timed out after 30s")
        assert exc.plugin_name == "gitleaks"
        assert "process timed out after 30s" in str(exc)

    def test_plugin_execution_error_propagates_not_caught(self, tmp_path):
        """SPEC pipeline-scanning/PluginExecutionError-aborts-scan:
        a PluginExecutionError from scan() propagates through Scanner.scan()."""
        from zeppelin.scanner import PluginExecutionError

        class ExecFailPlugin:
            name = "exec_fail"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = [Category.SECRET]

            def configure(self, config):
                pass

            def scan(self, context):
                raise PluginExecutionError("exec_fail", "gitleaks exited with status 2")

        (tmp_path / "f.py").write_text("code")
        config = ZeppelinConfig(plugins_enabled=["exec_fail"])
        scanner = Scanner(config)
        with (
            patch.object(scanner, "_load_plugins", return_value=([ExecFailPlugin()], [])),
            pytest.raises(PluginExecutionError),
        ):
            scanner.scan(tmp_path)


# ---------------------------------------------------------------------------
# Negative-path pins — fail-loud and cache-integrity contracts
# ---------------------------------------------------------------------------


class TestConfigureRaisesPluginInitError:
    """SPEC pipeline-scanning/strict-init-contract:
    PluginInitError raised in configure() propagates out of Scanner.scan().

    configure() is called in _load_plugins() with no exception handler.
    Pinning this prevents a future refactor from silently catching the error
    and letting users believe a detector with a broken configuration ran.
    """

    def test_configure_plugin_init_error_propagates(self, tmp_path):
        """A plugin whose configure() raises PluginInitError aborts the scan.

        The precise exception subclass must propagate — not a generic Exception
        or FatalPluginError base.  Tested via the real _load_plugins() path by
        temporarily injecting the fake plugin into the registry so configure()
        is called by the real code path.
        """
        from zeppelin.plugins.base import registry
        from zeppelin.scanner import FatalPluginError, PluginInitError

        class ConfigFailPlugin:
            name = "config_fail_init"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = [Category.PII]

            def configure(self, config: dict) -> None:
                raise PluginInitError("config_fail_init", "invalid configuration value")

            def scan(self, context: ScanContext) -> list[Finding]:
                return []

        (tmp_path / "app.py").write_text("code")
        # Temporarily inject the plugin into the registry so _load_plugins
        # can find it and call configure() on it.
        registry._plugins["config_fail_init"] = (ConfigFailPlugin, False)
        try:
            config = ZeppelinConfig(plugins_enabled=["config_fail_init"])
            scanner = Scanner(config)
            with pytest.raises(PluginInitError) as exc_info:
                scanner.scan(tmp_path)
        finally:
            registry._plugins.pop("config_fail_init", None)

        assert exc_info.value.plugin_name == "config_fail_init"
        assert issubclass(type(exc_info.value), FatalPluginError)


class TestFatalPluginErrorNoCacheSave:
    """SPEC pipeline-scanning: cache.save() must never run on an aborted scan.

    If a FatalPluginError is raised during _run_plugins, Scanner.scan() must
    propagate it before reaching the cache.save() call.  A refactor that moves
    cache.save() earlier (e.g. into _run_plugins itself) would silently persist
    partial scan results — this test pins that the cache file is absent.
    """

    def test_fatal_error_in_plugin_b_leaves_no_cache_file(self, tmp_path):
        """Two plugins: A runs fine (would be cached), B raises FatalPluginError.

        After the scan raises, the cache file must NOT exist on disk.  This is
        a disk-state assertion, not an in-memory one: only absence of the file
        proves that cache.save() never ran.
        """
        from zeppelin.cache import CACHE_FILENAME
        from zeppelin.scanner import FatalPluginError, PluginExecutionError

        (tmp_path / "app.py").write_text("bsn: 123456782\n")

        finding = _fake_finding("app.py")

        class PluginA(_FakePlugin):
            name = "plugin_a_ok"
            version = "0.1.0"
            supports_cache = True

            def scan(self, context):
                return [finding]

        class PluginB:
            name = "plugin_b_fatal"
            version = "0.1.0"
            categories: ClassVar[list[Category]] = [Category.SECRET]
            supports_cache = False

            def configure(self, config):
                pass

            def scan(self, context):
                raise PluginExecutionError("plugin_b_fatal", "process killed by OOM")

        config = ZeppelinConfig(plugins_enabled=["plugin_a_ok", "plugin_b_fatal"])
        scanner = Scanner(config, cache_mode="auto")

        with (
            patch.object(
                scanner,
                "_load_plugins",
                return_value=([PluginA(), PluginB()], []),
            ),
            pytest.raises(FatalPluginError),
        ):
            scanner.scan(tmp_path)

        cache_file = tmp_path / CACHE_FILENAME
        assert not cache_file.exists(), (
            "cache.save() must not run when Scanner.scan() aborts with FatalPluginError; "
            f"found unexpected cache file at {cache_file}"
        )


# ---------------------------------------------------------------------------
# Task 2.5 — Scanner.scan() with explicit changed_files set
# ---------------------------------------------------------------------------


class TestChangedFilesMode:
    """SPEC pipeline-scanning/changed-file-set-mode (Task 2.5).

    Exercises scanner.scan(root, changed_files=[...]) — diff mode.
    """

    def test_only_supplied_files_are_scanned(self, tmp_path):
        """Only a.py and b.py are scanned; a secret in c.py is not found.

        SPEC: pipeline-scanning/changed-file-set-mode — pipeline scans only supplied files
        """
        # Plant a detectable secret ONLY in c.py (the file NOT in the diff set)
        (tmp_path / "a.py").write_text("# nothing here\n")
        (tmp_path / "b.py").write_text("# nothing here either\n")
        # c.py has a secret: it will surface if (incorrectly) scanned
        (tmp_path / "c.py").write_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n")

        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("a.py"), Path("b.py")],
        )
        scanned_paths = {f.file_path for f in result.findings}
        assert "c.py" not in scanned_paths, (
            "c.py must not be scanned — it was not in the supplied changed_files set"
        )

    def test_exclude_pattern_still_drops_supplied_path(self, tmp_path):
        """A supplied path that matches an exclude pattern is dropped.

        SPEC: pipeline-scanning/changed-file-set-mode — excludes still apply to the supplied set
        """
        (tmp_path / "app.py").write_text("# clean\n")
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n")

        config = ZeppelinConfig(
            plugins_enabled=["test_plugin"],
            exclude_paths=["vendor/*"],
            use_default_excludes=False,
        )
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("app.py"), Path("vendor/lib.py")],
        )
        scanned_paths = {f.file_path for f in result.findings}
        assert not any("vendor" in p for p in scanned_paths), (
            "vendor/lib.py matched the exclude pattern and must not be scanned"
        )

    def test_missing_path_is_dropped_silently(self, tmp_path):
        """A path that does not exist on disk is dropped without raising.

        SPEC: pipeline-scanning/changed-file-set-mode — non-regular-file paths are dropped
        """
        (tmp_path / "real.py").write_text("# nothing\n")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        # does_not_exist.py is not on disk — must be silently skipped
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("real.py"), Path("does_not_exist.py")],
        )
        # No crash is the primary assertion; also verify a non-existent file is
        # never in the finding list
        scanned_paths = {f.file_path for f in result.findings}
        assert "does_not_exist.py" not in scanned_paths

    def test_dangling_symlink_path_is_dropped(self, tmp_path):
        """A supplied path that is a dangling symlink is dropped (is_file() == False).

        is_file() follows symlinks: a symlink to a regular file returns True and
        is kept (same as full discovery). A dangling symlink returns False and is
        dropped — this covers the "non-regular-file" case portably.

        SPEC: pipeline-scanning/changed-file-set-mode — non-regular-file paths are dropped
        """
        real = tmp_path / "real.py"
        real.write_text("# nothing\n")
        # Dangling symlink — target does not exist
        dangling = tmp_path / "dangling.py"
        dangling.symlink_to(tmp_path / "does_not_exist.py")

        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("real.py"), Path("dangling.py")],
        )
        scanned_paths = {f.file_path for f in result.findings}
        assert "dangling.py" not in scanned_paths, (
            "dangling.py is a dangling symlink — is_file() is False, must be dropped"
        )

    def test_empty_supplied_set_returns_green(self, tmp_path):
        """An empty changed_files set scans nothing and returns GREEN.

        SPEC: pipeline-scanning/changed-file-set-mode — empty supplied set scans nothing
        """
        # Plant a secret that would fire if any file were scanned
        (tmp_path / "secret.py").write_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        result = Scanner(config).scan(tmp_path, changed_files=[])

        assert result.tlp_level == TLPLevel.GREEN
        assert result.scanned_file_count == 0

    def test_scanned_file_count_populated(self, tmp_path):
        """scanned_file_count reflects the final post-exclude file count.

        SPEC: pipeline-scanning/changed-file-set-mode (and models.ScanResult.scanned_file_count)
        """
        (tmp_path / "a.py").write_text("# nothing\n")
        (tmp_path / "b.py").write_text("# nothing\n")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("a.py"), Path("b.py")],
        )
        assert result.scanned_file_count == 2

    def test_scanned_file_count_after_exclusion(self, tmp_path):
        """scanned_file_count is reduced when a supplied path is excluded."""
        (tmp_path / "keep.py").write_text("# nothing\n")
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("# vendored\n")

        config = ZeppelinConfig(
            plugins_enabled=["test_plugin"],
            exclude_paths=["vendor/*"],
            use_default_excludes=False,
        )
        result = Scanner(config).scan(
            tmp_path,
            changed_files=[Path("keep.py"), Path("vendor/lib.py")],
        )
        # vendor/lib.py excluded → only keep.py scanned
        assert result.scanned_file_count == 1


# ---------------------------------------------------------------------------
# pipeline-scanning/file-discovery (MODIFIED) — discovery start directory
# ---------------------------------------------------------------------------


class TestDiscoveryStartDirectory:
    """SPEC pipeline-scanning/file-discovery (MODIFIED).

    ``_discover_files(root, start=...)`` walks ``start`` while keeping both the
    returned paths and the exclude matching in the ``root`` frame.
    """

    def test_start_none_is_identical_to_start_root(self, tmp_path):
        """The full-scan call site (``start=None``) is unchanged.

        A regression here means the most common invocation in the product
        changed its file set.
        """
        (tmp_path / "a.py").write_text("x")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "b.py").write_text("x")
        (tmp_path / "src" / "sub").mkdir()
        (tmp_path / "src" / "sub" / "c.py").write_text("x")
        scanner = Scanner(ZeppelinConfig())

        default_start = scanner._discover_files(tmp_path)

        assert default_start == scanner._discover_files(tmp_path, start=tmp_path)
        assert default_start == [Path("a.py"), Path("src/b.py"), Path("src/sub/c.py")]

    def test_discovery_below_the_scan_root_returns_scan_root_relative_paths(self, tmp_path):
        """Scenario: discovery below the scan root returns scan-root-relative paths.

        ``src/sub/app.py``, not ``app.py`` — findings, cache keys, and
        allow-list matching all live in the scan-root frame.
        """
        sub = tmp_path / "src" / "sub"
        sub.mkdir(parents=True)
        (sub / "app.py").write_text("x")
        (tmp_path / "outside.py").write_text("x")

        files = Scanner(ZeppelinConfig())._discover_files(tmp_path, start=sub)

        assert files == [Path("src/sub/app.py")]

    def test_exclude_patterns_match_the_scan_root_frame_below_the_root(self, tmp_path):
        """Scenario: exclude patterns match the scan-root frame below the root.

        The pattern is written as ``src/vendor/*`` — against the project
        frame. Matching it relative to the start directory would turn it into
        a pattern that covers nothing.
        """
        vendor = tmp_path / "src" / "vendor"
        vendor.mkdir(parents=True)
        (vendor / "lib.py").write_text("x")
        (tmp_path / "src" / "app.py").write_text("x")
        config = ZeppelinConfig(exclude_paths=["src/vendor/*"], use_default_excludes=False)

        files = Scanner(config)._discover_files(tmp_path, start=tmp_path / "src")

        assert files == [Path("src/app.py")]

    def test_default_excludes_still_apply_below_the_root(self, tmp_path):
        """Subtree pruning works from a start directory too."""
        src = tmp_path / "src"
        (src / "__pycache__").mkdir(parents=True)
        (src / "__pycache__" / "app.cpython-313.pyc").write_text("x")
        (src / "app.py").write_text("x")

        files = Scanner(ZeppelinConfig())._discover_files(tmp_path, start=src)

        assert files == [Path("src/app.py")]

    def test_start_limits_the_walk_to_its_own_subtree(self, tmp_path):
        """Nothing outside ``start`` is discovered, including siblings."""
        (tmp_path / "root.py").write_text("x")
        a = tmp_path / "a"
        a.mkdir()
        (a / "in.py").write_text("x")
        b = tmp_path / "b"
        b.mkdir()
        (b / "out.py").write_text("x")

        files = Scanner(ZeppelinConfig())._discover_files(tmp_path, start=a)

        assert files == [Path("a/in.py")]


# ---------------------------------------------------------------------------
# pipeline-scanning/explicit-target-set-mode
# ---------------------------------------------------------------------------


class _ScanSetRecorder:
    """Records the exact file set each scan hands to the plugins.

    ``supports_cache = False`` so it always receives the complete file set
    (the cache path hands a plugin only its cache misses) and always runs,
    even for a repeat scan of unchanged files.
    """

    name = "scan_set_recorder"
    version = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.CUSTOM]
    supports_cache = False
    seen: ClassVar[list[list[Path]]] = []

    @classmethod
    def config_schema(cls):
        return []

    def configure(self, config):
        pass

    def scan(self, context):
        type(self).seen.append(list(context.files))
        return []


@pytest.fixture
def scan_set():
    """Register the recorder plugin and yield the recorded file sets."""
    from zeppelin.plugins.base import registry

    _ScanSetRecorder.seen = []
    registry.register(_ScanSetRecorder, default_enabled=False)
    try:
        yield _ScanSetRecorder.seen
    finally:
        registry._plugins.pop(_ScanSetRecorder.name, None)


def _recorder_config(**kwargs) -> ZeppelinConfig:
    return ZeppelinConfig(plugins_enabled=[_ScanSetRecorder.name], **kwargs)


class TestExplicitTargetsValidation:
    """SPEC pipeline-scanning/explicit-target-set-mode — mutual exclusion and containment."""

    def test_targets_with_changed_files_raises(self, tmp_path):
        """Scenario: combining explicit targets with a changed-file set raises.

        The two sets differ on exactly the semantics that matters — a
        human-named file bypasses excludes, a git-derived one does not — so
        there is no correct way to serve both.
        """
        (tmp_path / "a.py").write_text("x")

        with pytest.raises(ValueError, match="mutually exclusive"):
            Scanner(ZeppelinConfig()).scan(
                tmp_path,
                changed_files=[Path("a.py")],
                targets=[tmp_path / "a.py"],
            )

    def test_targets_with_a_file_scan_root_raises(self, tmp_path):
        """A single-file scan root is its own scope mode; combining them raises."""
        target = tmp_path / "a.py"
        target.write_text("x")

        with pytest.raises(ValueError, match="scan root that is itself a file"):
            Scanner(ZeppelinConfig()).scan(target, targets=[target])

    def test_target_outside_the_scan_root_raises(self, tmp_path):
        """A target outside the root raises rather than being dropped.

        Silently dropping it would shrink the scan set without telling
        anyone — the false-GREEN mechanism this whole feature guards against.
        """
        root = tmp_path / "repo"
        root.mkdir()
        outside = tmp_path / "elsewhere.py"
        outside.write_text("x")

        with pytest.raises(ValueError, match="outside the scan root"):
            Scanner(ZeppelinConfig()).scan(root, targets=[outside])

    def test_target_above_the_scan_root_raises(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()

        with pytest.raises(ValueError, match="outside the scan root"):
            Scanner(ZeppelinConfig()).scan(root, targets=[tmp_path])

    def test_the_scan_root_itself_is_a_legal_target(self, tmp_path, scan_set):
        (tmp_path / "a.py").write_text("x")

        result = Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path])

        assert scan_set[-1] == [Path("a.py")]
        assert result.scanned_file_count == 1

    def test_relative_targets_are_resolved_against_the_root(self, tmp_path, scan_set):
        (tmp_path / "a.py").write_text("x")
        (tmp_path / "b.py").write_text("x")

        Scanner(_recorder_config()).scan(tmp_path, targets=[Path("a.py")])

        assert scan_set[-1] == [Path("a.py")]


class TestExplicitTargetExpansion:
    """SPEC pipeline-scanning/explicit-target-set-mode — expansion rules."""

    def test_named_files_are_scanned_and_nothing_else(self, tmp_path, scan_set):
        """Scenario: named files are scanned and nothing else."""
        for name in ("a.log", "b.log", "c.log"):
            (tmp_path / name).write_text("x")

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[tmp_path / "a.log", tmp_path / "b.log"]
        )

        assert scan_set[-1] == [Path("a.log"), Path("b.log")]
        assert result.scanned_file_count == 2

    def test_named_directory_is_walked_with_excludes_applied(self, tmp_path, scan_set):
        """Scenario: named directory is walked with excludes applied."""
        src = tmp_path / "src"
        (src / "vendor").mkdir(parents=True)
        (src / "app.py").write_text("x")
        (src / "vendor" / "lib.py").write_text("x")
        config = _recorder_config(exclude_paths=["src/vendor/*"], use_default_excludes=False)

        result = Scanner(config).scan(tmp_path, targets=[src])

        assert scan_set[-1] == [Path("src/app.py")]
        assert result.scanned_file_count == 1

    def test_named_file_bypasses_an_exclude_pattern(self, tmp_path, scan_set):
        """Scenario: named file bypasses an exclude pattern.

        ``scanned_file_count`` is asserted explicitly: the failure mode is a
        scan of zero files reporting GREEN, which no finding-based assertion
        would distinguish from a genuinely clean file.
        """
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("x")
        config = _recorder_config(exclude_paths=["vendor/*"], use_default_excludes=False)

        result = Scanner(config).scan(tmp_path, targets=[vendor / "lib.py"])

        assert scan_set[-1] == [Path("vendor/lib.py")]
        assert result.scanned_file_count == 1

    def test_named_file_bypasses_a_default_exclude(self, tmp_path, scan_set):
        """Naming an allow-list file scans it — the accepted over-report.

        Both ``.zeppelin-allow`` and ``.zeppelin-cache.json`` are only in the
        default excludes, so naming one bypasses that. A carve-out would be a
        path that silently skips a file the user named.
        """
        (tmp_path / ".zeppelin-allow").write_text("# entries\n")

        result = Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path / ".zeppelin-allow"])

        assert scan_set[-1] == [Path(".zeppelin-allow")]
        assert result.scanned_file_count == 1

    def test_named_file_under_a_named_directory_beats_the_directory_exclude(
        self, tmp_path, scan_set
    ):
        """``scan dir/ dir/excluded.py`` scans the excluded file.

        The walk of ``dir/`` drops it; naming it puts it back. Decision 5
        resolves the conflict at file granularity with no special case.
        """
        d = tmp_path / "dir"
        d.mkdir()
        (d / "kept.py").write_text("x")
        (d / "excluded.py").write_text("x")
        config = _recorder_config(exclude_paths=["dir/excluded.py"], use_default_excludes=False)

        result = Scanner(config).scan(tmp_path, targets=[d, d / "excluded.py"])

        assert scan_set[-1] == [Path("dir/excluded.py"), Path("dir/kept.py")]
        assert result.scanned_file_count == 2

    def test_overlapping_targets_scan_each_file_once(self, tmp_path, scan_set):
        """Scenario: overlapping targets scan each file once."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("x")

        result = Scanner(_recorder_config()).scan(tmp_path, targets=[src, src / "a.py"])

        assert scan_set[-1] == [Path("src/a.py")]
        assert result.scanned_file_count == 1

    def test_a_named_directory_nested_under_another_collapses(self, tmp_path, scan_set):
        """``scan . src/`` is the same file set as ``scan .``."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("x")
        (tmp_path / "root.py").write_text("x")

        Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path, src])
        with_nested = scan_set[-1]
        Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path])

        assert with_nested == scan_set[-1] == [Path("root.py"), Path("src/a.py")]

    def test_target_order_does_not_affect_the_scan_set(self, tmp_path, scan_set):
        """Scenario: target order does not affect the scan set."""
        a = tmp_path / "a"
        a.mkdir()
        (a / "one.py").write_text("x")
        b = tmp_path / "b"
        b.mkdir()
        (b / "two.py").write_text("x")

        Scanner(_recorder_config()).scan(tmp_path, targets=[b, a])
        Scanner(_recorder_config()).scan(tmp_path, targets=[a, b])

        assert scan_set[-2] == scan_set[-1] == [Path("a/one.py"), Path("b/two.py")]

    def test_duplicate_targets_collapse(self, tmp_path, scan_set):
        (tmp_path / "a.py").write_text("x")

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[tmp_path / "a.py", tmp_path / "a.py"]
        )

        assert scan_set[-1] == [Path("a.py")]
        assert result.scanned_file_count == 1

    def test_paths_are_relative_to_the_scan_root_not_the_target(self, tmp_path, scan_set):
        """Scenario: paths are relative to the scan root, not the target."""
        sub = tmp_path / "src" / "sub"
        sub.mkdir(parents=True)
        (sub / "app.py").write_text("x")

        Scanner(_recorder_config()).scan(tmp_path, targets=[sub])

        assert scan_set[-1] == [Path("src/sub/app.py")]

    def test_dangling_symlink_target_is_not_scanned(self, tmp_path, scan_set):
        """Scenario: non-regular targets are not scanned (dangling symlink)."""
        (tmp_path / "app.py").write_text("x")
        dangling = tmp_path / "dangling.py"
        dangling.symlink_to(tmp_path / "does_not_exist.py")

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[tmp_path / "app.py", dangling]
        )

        assert scan_set[-1] == [Path("app.py")]
        assert result.scanned_file_count == 1

    def test_fifo_target_is_not_scanned(self, tmp_path, scan_set):
        """Scenario: non-regular targets are not scanned (FIFO).

        A FIFO that reached the readers would block forever on ``open("rb")``.
        """
        (tmp_path / "app.py").write_text("x")
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)

        result = Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path / "app.py", fifo])

        assert scan_set[-1] == [Path("app.py")]
        assert result.scanned_file_count == 1

    def test_empty_target_list_scans_nothing(self, tmp_path, scan_set):
        """An empty target list is an explicit empty scope, not a full walk."""
        (tmp_path / "app.py").write_text("x")

        result = Scanner(_recorder_config()).scan(tmp_path, targets=[])

        assert scan_set[-1] == []
        assert result.scanned_file_count == 0
        assert result.tlp_level == TLPLevel.GREEN

    def test_named_empty_directories_scan_nothing(self, tmp_path, scan_set):
        """Two empty named directories produce GREEN over zero files."""
        for name in ("empty", "alsoempty"):
            (tmp_path / name).mkdir()

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[tmp_path / "empty", tmp_path / "alsoempty"]
        )

        assert scan_set[-1] == []
        assert result.scanned_file_count == 0
        assert result.tlp_level == TLPLevel.GREEN

    def test_findings_are_reported_relative_to_the_scan_root(self, tmp_path):
        """A real detection through the target path reports a root-relative path."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "creds.py").write_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n")
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])

        result = Scanner(config).scan(tmp_path, targets=[src])

        assert {f.file_path for f in result.findings} == {"src/creds.py"}


class TestExplicitTargetDiscoveryPhase:
    """SPEC pipeline-scanning/explicit-target-set-mode — discovery reporting."""

    def test_pure_file_target_list_performs_no_discovery_phase(self, tmp_path, scan_set):
        """Scenario: pure file target list performs no discovery phase.

        Matches single-file and changed-file-set mode, neither of which has a
        ``discovery`` entry either.
        """
        (tmp_path / "a.py").write_text("x")
        messages: list[str] = []

        result = Scanner(_recorder_config()).scan(
            tmp_path,
            targets=[tmp_path / "a.py"],
            progress_callback=messages.append,
        )

        assert "discovery" not in result.phase_timings
        assert "Discovering files..." not in messages

    def test_a_directory_target_does_perform_discovery(self, tmp_path, scan_set):
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("x")
        messages: list[str] = []

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[src], progress_callback=messages.append
        )

        assert "discovery" in result.phase_timings
        assert "Discovering files..." in messages

    def test_one_directory_among_files_performs_discovery(self, tmp_path, scan_set):
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.py").write_text("x")
        (tmp_path / "b.py").write_text("x")
        messages: list[str] = []

        result = Scanner(_recorder_config()).scan(
            tmp_path,
            targets=[tmp_path / "b.py", src],
            progress_callback=messages.append,
        )

        assert "discovery" in result.phase_timings
        assert messages.count("Discovering files...") == 1

    def test_empty_target_list_performs_no_discovery(self, tmp_path, scan_set):
        (tmp_path / "a.py").write_text("x")
        messages: list[str] = []

        result = Scanner(_recorder_config()).scan(
            tmp_path, targets=[], progress_callback=messages.append
        )

        assert "discovery" not in result.phase_timings
        assert "Discovering files..." not in messages


class TestExplicitTargetCacheEviction:
    """SPEC pipeline-cache/eviction (MODIFIED) — an explicit target set never evicts."""

    _STALE_ARGS = ("gone.py", "recorder", "deadbeef", "0.1.0", "cfg_v1")

    def _seed_cache(self, root):
        """Write a cache file holding an entry for a file that no longer exists."""
        from zeppelin.cache import CACHE_FILENAME, ScanCache

        cache = ScanCache()
        cache.store(*self._STALE_ARGS, [])
        cache.save(root / CACHE_FILENAME)

    def _stale_entry_survived(self, root) -> bool:
        from zeppelin.cache import CACHE_FILENAME, ScanCache

        reloaded = ScanCache.load(root / CACHE_FILENAME)
        return reloaded.lookup(*self._STALE_ARGS) is not None

    def test_explicit_targets_do_not_evict_unrelated_entries(self, tmp_path, scan_set):
        """Scenario: explicit targets do not evict unrelated cache entries."""
        (tmp_path / "a.py").write_text("x")
        self._seed_cache(tmp_path)

        Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path / "a.py"])

        assert self._stale_entry_survived(tmp_path)

    def test_a_target_list_naming_the_scan_root_still_does_not_evict(self, tmp_path, scan_set):
        """Scenario: explicit-target scan naming the scan root does not evict.

        The set happens to cover the whole tree, but it was supplied rather
        than discovered — and the cache file is shared with full scans of the
        same root, so eviction driven by a set that is not guaranteed to be
        the repository inventory would discard live entries.
        """
        (tmp_path / "a.py").write_text("x")
        (tmp_path / "b.py").write_text("x")
        self._seed_cache(tmp_path)

        Scanner(_recorder_config()).scan(tmp_path, targets=[tmp_path, tmp_path / "a.py"])

        assert self._stale_entry_survived(tmp_path)

    def test_a_full_walk_of_the_same_root_does_evict(self, tmp_path, scan_set):
        """The contrast case: without ``targets`` the same scan evicts.

        Without this, the two tests above would pass against an
        implementation that never evicts at all.
        """
        (tmp_path / "a.py").write_text("x")
        self._seed_cache(tmp_path)

        Scanner(_recorder_config()).scan(tmp_path)

        assert not self._stale_entry_survived(tmp_path)
