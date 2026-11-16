"""Tests for the context_adjustment module (Phase 3.5.2).

Organised into:
  - TestCoOccurrenceBoosting
  - TestTestContextFlagging
  - TestStructuredContextLowering
  - TestPassOrdering
  - TestConfiguration
  - TestEdgeCases

All values, file paths, and matched text are synthetic.
No real PII, secrets, or internal hostnames are present.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from zeppelin.config import ContextAdjustmentConfig
from zeppelin.context_adjustment import adjust_confidence
from zeppelin.models import Category, Finding, Severity, TrustLevel

# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------


def _make_finding(
    *,
    rule_id: str = "test-rule",
    category: Category = Category.PII,
    severity: Severity = Severity.MEDIUM,
    confidence: float = 0.70,
    file_path: str = "src/app.py",
    line_number: int | None = 10,
    match: str = "fake-match",
    plugin: str = "test_plugin",
    metadata: dict | None = None,
) -> Finding:
    """Build a Finding with only the fields relevant to context adjustment.

    Keeps individual tests focused on the attributes they actually care about.
    """
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        file_path=file_path,
        line_number=line_number,
        match=match,
        plugin=plugin,
        metadata=metadata if metadata is not None else {},
    )


def _default_config(**overrides) -> ContextAdjustmentConfig:
    """Return a ContextAdjustmentConfig with optional field overrides."""
    return ContextAdjustmentConfig(**overrides)


# ---------------------------------------------------------------------------
# TestCoOccurrenceBoosting
# ---------------------------------------------------------------------------


class TestCoOccurrenceBoosting:
    """Co-occurrence boosting: two different findings near each other get a confidence boost."""

    def test_same_line_different_rule_ids_both_boosted(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        same-line different rule_ids boost each other by +0.08.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.78)
        assert f2.confidence == pytest.approx(0.78)

    def test_same_line_same_rule_id_no_boost(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        same (category, rule_id) pair not boosted.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.70)
        assert f2.confidence == pytest.approx(0.70)

    def test_adjacent_line_distance_one_boost(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: adjacent-line boost +0.06."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=6)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.76)
        assert f2.confidence == pytest.approx(0.76)

    def test_nearby_line_distance_two_boost(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: distance-2 boost +0.04."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=7)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.74)
        assert f2.confidence == pytest.approx(0.74)

    def test_distance_zero_and_one_same_pair_counted_once_at_closest(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        same pair at multiple distances counted once at closest.

        f1 at line 5, f2 at line 5 (same, +0.08), f3 at line 6 same rule_id as f2.
        f1 should only be boosted by f2 once at distance 0, not again by f3.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        # Two findings with the same (category, rule_id) pair — f2 same line, f3 adjacent
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        f3 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=6)
        adjust_confidence([f1, f2, f3], _default_config(), Path("/fake/root"))

        # f1 should only get the distance-0 boost from the "phone/PII" pair, not also the
        # distance-1 boost — because the same (category, rule_id) was already seen at distance 0.
        assert f1.confidence == pytest.approx(0.78)

    def test_boost_capped_at_0_95(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: cap at 0.95."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.90, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.90, line_number=5)
        f3 = _make_finding(rule_id="bsn", category=Category.PII, confidence=0.90, line_number=5)
        adjust_confidence([f1, f2, f3], _default_config(), Path("/fake/root"))

        assert f1.confidence <= 0.95
        assert f1.confidence == pytest.approx(0.95)

    def test_none_line_number_not_boosted_and_does_not_boost_others(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        line_number=None excluded from boosting.
        """
        f_no_line = _make_finding(
            rule_id="phone", category=Category.PII, confidence=0.70, line_number=None
        )
        f_with_line = _make_finding(
            rule_id="email", category=Category.PII, confidence=0.70, line_number=5
        )
        adjust_confidence([f_no_line, f_with_line], _default_config(), Path("/fake/root"))

        # Neither should be boosted: f_no_line has no position,
        # f_with_line has no eligible neighbor
        assert f_no_line.confidence == pytest.approx(0.70)
        assert f_with_line.confidence == pytest.approx(0.70)

    def test_cross_plugin_boost(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        cross-plugin boost works across different plugins.
        """
        f_regex = _make_finding(
            rule_id="email",
            category=Category.PII,
            confidence=0.70,
            line_number=10,
            plugin="regex_pii",
        )
        f_presidio = _make_finding(
            rule_id="PERSON",
            category=Category.PII,
            confidence=0.60,
            line_number=10,
            plugin="presidio_pii",
        )
        adjust_confidence([f_regex, f_presidio], _default_config(), Path("/fake/root"))

        assert f_regex.confidence == pytest.approx(0.78)
        assert f_presidio.confidence == pytest.approx(0.68)

    def test_original_confidence_set_on_boosted_finding(self):
        """SPEC pipeline-context-adjustment/original-confidence-preserved:
        boosting sets original_confidence.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.original_confidence == pytest.approx(0.70)

    def test_multiple_boosts_stack_additively(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        multiple neighbors stack additively.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.60, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.60, line_number=5)
        f3 = _make_finding(rule_id="bsn", category=Category.PII, confidence=0.60, line_number=5)
        adjust_confidence([f1, f2, f3], _default_config(), Path("/fake/root"))

        # f1 gets +0.08 from phone and +0.08 from bsn -> 0.76
        assert f1.confidence == pytest.approx(0.76)

    def test_different_categories_same_line_boosts(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: cross-category boost."""
        f_pii = _make_finding(
            rule_id="email",
            category=Category.PII,
            confidence=0.70,
            line_number=3,
        )
        f_secret = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            line_number=3,
        )
        adjust_confidence([f_pii, f_secret], _default_config(), Path("/fake/root"))

        assert f_pii.confidence == pytest.approx(0.78)
        assert f_secret.confidence == pytest.approx(0.78)

    def test_multi_tier_boosts_from_different_distances(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        multi-tier from different distances.

        Finding A (email) at line 5, B (phone) at line 6, C (bsn) at line 7.
        A gets: +0.06 from B (adjacent) + 0.04 from C (nearby) = +0.10.
        B gets: +0.06 from A (adjacent) + 0.06 from C (adjacent) = +0.12.
        """
        f_a = _make_finding(rule_id="email", category=Category.PII, confidence=0.60, line_number=5)
        f_b = _make_finding(rule_id="phone", category=Category.PII, confidence=0.60, line_number=6)
        f_c = _make_finding(rule_id="bsn", category=Category.PII, confidence=0.60, line_number=7)
        adjust_confidence([f_a, f_b, f_c], _default_config(), Path("/fake/root"))

        assert f_a.confidence == pytest.approx(0.70)  # 0.60 + 0.06 + 0.04
        assert f_b.confidence == pytest.approx(0.72)  # 0.60 + 0.06 + 0.06
        assert f_c.confidence == pytest.approx(0.70)  # 0.60 + 0.06 + 0.04

    def test_no_boost_for_finding_three_lines_away(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: distance 3 no boost."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=8)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.70)
        assert f2.confidence == pytest.approx(0.70)

    def test_boost_metadata_recorded(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting: metadata recorded."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert "confidence_boost" in f1.metadata
        assert f1.metadata["confidence_boost"] == pytest.approx(0.08)
        assert "boost_reason" in f1.metadata


# ---------------------------------------------------------------------------
# TestTestContextFlagging
# ---------------------------------------------------------------------------


class TestTestContextFlagging:
    """Test context flagging marks findings from test files in metadata.

    It does NOT affect confidence or TLP — it is purely informational.
    """

    def _flag(self, file_path: str) -> Finding:
        """Run adjust_confidence on a single finding and return it."""
        f = _make_finding(file_path=file_path, confidence=0.80)
        adjust_confidence([f], _default_config(), Path("/fake/root"))
        return f

    # Positive cases — should be flagged

    def test_tests_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: tests/ directory flagged."""
        f = self._flag("tests/helpers.py")
        assert f.metadata.get("test_context") is True

    def test_test_slash_fixtures_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: test/ directory flagged."""
        f = self._flag("test/fixtures/data.csv")
        assert f.metadata.get("test_context") is True

    def test_dunder_tests_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: __tests__/ directory flagged."""
        f = self._flag("__tests__/api.test.ts")
        assert f.metadata.get("test_context") is True

    def test_testing_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: testing/ directory flagged."""
        f = self._flag("testing/data.csv")
        assert f.metadata.get("test_context") is True

    def test_mocking_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: mocking/ directory flagged."""
        f = self._flag("mocking/services.py")
        assert f.metadata.get("test_context") is True

    def test_test_underscore_prefix_file_outside_test_dir_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: test_*.py pattern matched."""
        f = self._flag("src/utils/test_utils.py")
        assert f.metadata.get("test_context") is True

    def test_go_test_file_outside_test_dir_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *_test.go pattern matched."""
        f = self._flag("pkg/auth/auth_test.go")
        assert f.metadata.get("test_context") is True

    def test_fixtures_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: fixtures/ directory flagged."""
        f = self._flag("fixtures/sample_data.json")
        assert f.metadata.get("test_context") is True

    def test_mock_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: mock/ directory flagged."""
        f = self._flag("mock/server.py")
        assert f.metadata.get("test_context") is True

    def test_mocks_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: mocks/ directory flagged."""
        f = self._flag("mocks/api.py")
        assert f.metadata.get("test_context") is True

    def test_testdata_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: testdata/ directory flagged."""
        f = self._flag("testdata/seed.csv")
        assert f.metadata.get("test_context") is True

    def test_nested_tests_directory_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging:
        nested test directory matched anywhere in path.
        """
        f = self._flag("src/tests/test_models.py")
        assert f.metadata.get("test_context") is True

    def test_windows_backslash_path_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging:
        Windows backslash paths normalized.
        """
        f = self._flag("tests\\helpers.py")
        assert f.metadata.get("test_context") is True

    def test_tsx_test_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *.test.tsx pattern matched."""
        f = self._flag("src/components/Button.test.tsx")
        assert f.metadata.get("test_context") is True

    def test_tsx_spec_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *.spec.tsx pattern matched."""
        f = self._flag("src/components/Button.spec.tsx")
        assert f.metadata.get("test_context") is True

    # Negative cases — should NOT be flagged

    def test_src_directory_not_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: source directory not flagged."""
        f = self._flag("src/app.py")
        assert f.metadata.get("test_context") is None

    def test_testing_framework_py_in_src_not_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging:
        testing_framework.py not matched by test patterns.
        """
        f = self._flag("src/testing_framework.py")
        assert f.metadata.get("test_context") is None

    def test_plain_file_at_root_not_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: plain file not flagged."""
        f = self._flag("config.py")
        assert f.metadata.get("test_context") is None

    def test_docs_directory_not_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: docs directory not flagged."""
        f = self._flag("docs/QUICKSTART.md")
        assert f.metadata.get("test_context") is None

    # test_context does not alter confidence or TLP

    def test_test_context_does_not_change_confidence(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: no confidence change."""
        f = _make_finding(file_path="tests/helpers.py", confidence=0.80)
        adjust_confidence([f], _default_config(), Path("/fake/root"))
        assert f.confidence == pytest.approx(0.80)

    def test_test_context_does_not_change_original_confidence(self):
        """SPEC pipeline-context-adjustment/test-context-flagging:
        original_confidence remains None.
        """
        f = _make_finding(file_path="tests/helpers.py", confidence=0.80, line_number=None)
        adjust_confidence([f], _default_config(), Path("/fake/root"))
        # No boost (line_number=None) and no lowering (not hardcoded-secret)
        assert f.original_confidence is None


# ---------------------------------------------------------------------------
# TestStructuredContextLowering
# ---------------------------------------------------------------------------


class TestStructuredContextLowering:
    """Structured context lowering halves confidence for hardcoded-secret findings
    on lines that contain an AWS ARN.
    """

    def _make_hardcoded_secret(
        self,
        *,
        confidence: float = 0.65,
        line_number: int = 1,
        file_path: str | None = None,
        match: str = "secret:o365/stub",
    ) -> Finding:
        return _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=confidence,
            file_path=file_path or "src/config.py",
            line_number=line_number,
            match=match,
            plugin="secrets_regex",
        )

    def test_hardcoded_secret_on_arn_line_confidence_halved(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        hardcoded-secret on standard ARN line halved.
        """
        # Line 1: the ARN that triggered the false positive
        src = tmp_path / "src"
        src.mkdir()
        config_file = src / "config.py"
        config_file.write_text(
            'ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/stub"\n'
        )

        f = self._make_hardcoded_secret(confidence=0.65, line_number=1, file_path="src/config.py")
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.325)

    def test_hardcoded_secret_on_arn_cn_partition_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering: aws-cn partition recognized."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "arn_cn.py").write_text(
            'RESOURCE = "arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:prod/key"\n'
        )

        f = self._make_hardcoded_secret(
            confidence=0.65, line_number=1, file_path="src/arn_cn.py", match="secret:prod/key"
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.325)

    def test_hardcoded_secret_on_normal_password_line_not_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering: non-ARN line not lowered."""
        (tmp_path / "settings.py").write_text('DB_PASSWORD = "h8KqzXp9!vR3"\n')

        f = self._make_hardcoded_secret(confidence=0.80, line_number=1, file_path="settings.py")
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_non_hardcoded_secret_rule_on_arn_line_not_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        non-hardcoded-secret rule_id not lowered.

        An infrastructure 'aws-arn' finding on the same line should not be lowered.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "arn_file.py").write_text('ARN = "arn:aws:s3:::my-bucket/object"\n')

        f = _make_finding(
            rule_id="aws-arn",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="src/arn_file.py",
            line_number=1,
            plugin="infrastructure",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.95)

    def test_original_confidence_preserved_when_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/original-confidence-preserved:
        lowering sets original_confidence.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "settings.py").write_text(
            'SECRET = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:svc/key"\n'
        )

        f = self._make_hardcoded_secret(
            confidence=0.65, line_number=1, file_path="src/settings.py", match="secret:svc/key"
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.original_confidence == pytest.approx(0.65)

    def test_lowering_metadata_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering: metadata recorded."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:test/x"\n'
        )

        f = self._make_hardcoded_secret(
            confidence=0.65, line_number=1, file_path="src/config.py", match="secret:test/x"
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("confidence_lowered") is True
        assert "lowering_reason" in f.metadata

    def test_file_read_failure_finding_keeps_original_confidence(self):
        """SPEC pipeline-context-adjustment/structured-lowering:
        unreadable file gracefully skipped.
        """
        f = self._make_hardcoded_secret(
            confidence=0.65,
            line_number=1,
            file_path="nonexistent/file.py",
        )
        # /fake/root/nonexistent/file.py does not exist
        adjust_confidence([f], _default_config(), Path("/fake/root"))

        assert f.confidence == pytest.approx(0.65)
        assert f.original_confidence is None

    def test_none_line_number_not_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        finding with no line number skipped.
        """
        (tmp_path / "env.py").write_text(
            'ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:key"\n'
        )

        f = self._make_hardcoded_secret(confidence=0.65, line_number=None, file_path="env.py")
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.65)

    def test_lowering_disabled_via_config(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering: disableable via config."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/stub"\n'
        )

        f = self._make_hardcoded_secret(confidence=0.65, line_number=1, file_path="src/config.py")
        config = _default_config(structured_lowering_enabled=False)
        adjust_confidence([f], config, tmp_path)

        assert f.confidence == pytest.approx(0.65)

    def test_custom_lowering_factor_respected(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/configuration: custom lowering factor respected."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:o365/stub"\n'
        )

        f = self._make_hardcoded_secret(confidence=0.80, line_number=1, file_path="src/config.py")
        config = _default_config(structured_lowering_factor=0.25)
        adjust_confidence([f], config, tmp_path)

        assert f.confidence == pytest.approx(0.20)

    def test_real_secret_on_same_line_as_arn_not_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        real secret on same line as ARN not lowered.

        The overlap check ensures only the finding whose match text appears
        within the ARN span is lowered, not unrelated findings on the same line.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/stub"'
            ' password = "R3alS3cret!x9z"\n'
        )

        f_arn = self._make_hardcoded_secret(
            confidence=0.65, line_number=1, file_path="src/config.py", match="secret:o365/stub"
        )
        f_real = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="src/config.py",
            line_number=1,
            match='password:"R3alS3cret!x9z"',
            plugin="secrets_regex",
        )
        adjust_confidence([f_arn, f_real], _default_config(), tmp_path)

        # The ARN finding should be lowered
        assert f_arn.confidence == pytest.approx(0.325)
        # The real password finding must NOT be lowered — its match is not
        # in the ARN span. No boost: same (category, rule_id) pair.
        assert f_real.confidence == pytest.approx(0.80)

    def test_hardcoded_secret_on_template_arn_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering: template ARN recognized.

        This is the most common form in IaC templates (Terraform, CloudFormation).
        """
        src = tmp_path / "infra"
        src.mkdir()
        (src / "policy.json").write_text(
            '        "arn:aws:secretsmanager:${region_name}:${account_id}:secret:o365/*",\n'
        )

        f = self._make_hardcoded_secret(
            confidence=0.65,
            line_number=1,
            file_path="infra/policy.json",
            match='secret:o365/*",',
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.325)
        assert f.original_confidence == pytest.approx(0.65)

    def test_hardcoded_secret_on_arn_us_gov_partition_lowered(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        aws-us-gov partition recognized.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "gov.py").write_text(
            'R = "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:gov/key"\n'
        )

        f = self._make_hardcoded_secret(
            confidence=0.65, line_number=1, file_path="src/gov.py", match="secret:gov/key"
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.325)

    def test_finding_at_0_80_lowered_to_exactly_0_40(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        boundary at 0.80 x 0.5 = 0.40 (LOW threshold).

        Verifies the finding lands at LOW (active), not SUPPRESSED.
        The scanner uses >= for the LOW check so exactly 0.40 is LOW.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:o365/stub"\n'
        )

        f = self._make_hardcoded_secret(confidence=0.80, line_number=1, file_path="src/config.py")
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.40)


# ---------------------------------------------------------------------------
# TestPassOrdering
# ---------------------------------------------------------------------------


class TestPassOrdering:
    """Verify that lowering runs before boosting, so boosts are computed from lowered values."""

    def test_lowering_runs_before_boosting(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pass-ordering:
        lowering runs before co-occurrence boosting.

        Start: hardcoded-secret at 0.65 on an ARN line.
        After lowering: 0.325.
        A co-occurring phone finding on the same line adds +0.08.
        Final: 0.405, not 0.73 (which would be wrong if boost used original).
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:o365/stub"\n'
        )

        f_secret = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.65,
            file_path="src/config.py",
            line_number=1,
            match="secret:o365/stub",
            plugin="secrets_regex",
        )
        f_phone = _make_finding(
            rule_id="phone",
            category=Category.PII,
            confidence=0.70,
            file_path="src/config.py",
            line_number=1,
        )
        adjust_confidence([f_secret, f_phone], _default_config(), tmp_path)

        # Lowered: 0.65 * 0.5 = 0.325; boosted: 0.325 + 0.08 = 0.405
        assert f_secret.confidence == pytest.approx(0.405)

    def test_original_confidence_reflects_plugin_value_not_intermediate(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/original-confidence-preserved:
        both lowering and boosting fire, original preserved.

        When lowering fires first and sets original_confidence = 0.65, and then
        boosting also fires, the boost pass must not overwrite original_confidence.
        """
        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:o365/stub"\n'
        )

        f_secret = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.65,
            file_path="src/config.py",
            line_number=1,
            match="secret:o365/stub",
            plugin="secrets_regex",
        )
        f_phone = _make_finding(
            rule_id="phone",
            category=Category.PII,
            confidence=0.70,
            file_path="src/config.py",
            line_number=1,
        )
        adjust_confidence([f_secret, f_phone], _default_config(), tmp_path)

        # original_confidence must be the plugin value (0.65), not the lowered intermediate (0.325)
        assert f_secret.original_confidence == pytest.approx(0.65)


# ---------------------------------------------------------------------------
# TestConfiguration
# ---------------------------------------------------------------------------


class TestConfiguration:
    """Default config values and that custom values are respected."""

    def test_default_boost_same_line(self):
        """SPEC pipeline-context-adjustment/configuration: default boost_same_line is 0.08."""
        config = ContextAdjustmentConfig()
        assert config.boost_same_line == pytest.approx(0.08)

    def test_default_boost_adjacent(self):
        """SPEC pipeline-context-adjustment/configuration: default boost_adjacent is 0.06."""
        config = ContextAdjustmentConfig()
        assert config.boost_adjacent == pytest.approx(0.06)

    def test_default_boost_nearby(self):
        """SPEC pipeline-context-adjustment/configuration: default boost_nearby is 0.04."""
        config = ContextAdjustmentConfig()
        assert config.boost_nearby == pytest.approx(0.04)

    def test_default_boost_cap(self):
        """SPEC pipeline-context-adjustment/configuration: default boost_cap is 0.95."""
        config = ContextAdjustmentConfig()
        assert config.boost_cap == pytest.approx(0.95)

    def test_default_lowering_factor(self):
        """SPEC pipeline-context-adjustment/configuration: default lowering factor is 0.5."""
        config = ContextAdjustmentConfig()
        assert config.structured_lowering_factor == pytest.approx(0.5)

    def test_default_structured_lowering_enabled(self):
        """SPEC pipeline-context-adjustment/configuration:
        structured lowering enabled by default.
        """
        config = ContextAdjustmentConfig()
        assert config.structured_lowering_enabled is True

    def test_default_test_context_enabled(self):
        """SPEC pipeline-context-adjustment/configuration: test context enabled by default."""
        config = ContextAdjustmentConfig()
        assert config.test_context_enabled is True

    def test_custom_same_line_boost_respected(self):
        """SPEC pipeline-context-adjustment/configuration: custom co-occurrence boost respected."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        config = _default_config(boost_same_line=0.10)
        adjust_confidence([f1, f2], config, Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.80)

    def test_custom_adjacent_boost_respected(self):
        """SPEC pipeline-context-adjustment/configuration: custom adjacent boost respected."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.70, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=6)
        config = _default_config(boost_adjacent=0.10)
        adjust_confidence([f1, f2], config, Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.80)

    def test_custom_cap_respected(self):
        """SPEC pipeline-context-adjustment/configuration: custom boost cap respected."""
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.84, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.70, line_number=5)
        config = _default_config(boost_cap=0.85)
        adjust_confidence([f1, f2], config, Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.85)

    def test_test_context_disabled_via_config(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: disableable via config."""
        f = _make_finding(file_path="tests/helpers.py", confidence=0.80, line_number=None)
        config = _default_config(test_context_enabled=False)
        adjust_confidence([f], config, Path("/fake/root"))

        assert f.metadata.get("test_context") is None


# ---------------------------------------------------------------------------
# TestEdgeCases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Boundary conditions and unusual inputs."""

    def test_empty_findings_list_no_crash(self):
        """SPEC pipeline-context-adjustment/pipeline-safety: empty list handled."""
        result = adjust_confidence([], _default_config(), Path("/fake/root"))
        assert result == []

    def test_returns_same_list_object(self):
        """SPEC pipeline-context-adjustment/pipeline-safety: returns same list object."""
        findings = [_make_finding()]
        result = adjust_confidence(findings, _default_config(), Path("/fake/root"))
        assert result is findings

    def test_finding_at_0_80_in_arn_context_lands_at_low_not_suppressed(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/structured-lowering:
        boundary 0.80 x 0.5 = 0.40 lands at LOW trust.

        This verifies the design decision: the worst hardcoded-secret signal in an
        ARN context is still reported (LOW, no TLP impact) rather than suppressed.
        """
        from zeppelin.config import ZeppelinConfig
        from zeppelin.models import TrustLevel
        from zeppelin.scanner import Scanner

        src = tmp_path / "src"
        src.mkdir()
        (src / "config.py").write_text(
            'R = "arn:aws:secretsmanager:us-east-1:000000000000:secret:o365/stub"\n'
        )

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="src/config.py",
            line_number=1,
            match="secret:o365/stub",
            plugin="secrets_regex",
        )
        adjust_confidence([f], _default_config(), tmp_path)
        assert f.confidence == pytest.approx(0.40)

        # Run through the scanner's confidence filter to verify trust level assignment
        scanner = Scanner(ZeppelinConfig())
        active, suppressed = scanner._filter_by_confidence([f])
        assert len(suppressed) == 0
        assert len(active) == 1
        assert active[0].trust_level == TrustLevel.LOW

    def test_finding_at_0_40_boosted_to_0_48(self):
        """SPEC pipeline-context-adjustment/co-occurrence-boosting:
        low-confidence finding boosted correctly.
        """
        f1 = _make_finding(rule_id="email", category=Category.PII, confidence=0.40, line_number=5)
        f2 = _make_finding(rule_id="phone", category=Category.PII, confidence=0.40, line_number=5)
        adjust_confidence([f1, f2], _default_config(), Path("/fake/root"))

        assert f1.confidence == pytest.approx(0.48)
        assert f1.original_confidence == pytest.approx(0.40)

    def test_single_finding_no_neighbors_unchanged(self):
        """SPEC pipeline-context-adjustment/original-confidence-preserved:
        no adjustment leaves original_confidence None.
        """
        f = _make_finding(confidence=0.70, line_number=5)
        adjust_confidence([f], _default_config(), Path("/fake/root"))

        assert f.confidence == pytest.approx(0.70)
        assert f.original_confidence is None

    def test_large_finding_set_no_crash(self):
        """SPEC pipeline-context-adjustment/pipeline-safety: large finding set handled."""
        findings = [
            _make_finding(
                rule_id="email" if i % 2 == 0 else "phone",
                line_number=i + 1,
            )
            for i in range(500)
        ]
        result = adjust_confidence(findings, _default_config(), Path("/fake/root"))
        assert len(result) == 500


# ---------------------------------------------------------------------------
# TestFileTypeAdjustment
# ---------------------------------------------------------------------------


class TestFileTypeAdjustment:
    """Pass 1.5: file-type-aware confidence adjustment.

    Tests call adjust_confidence() with real temporary files so that the
    full adjustment pass runs end-to-end. Each test creates the file it
    needs in tmp_path.
    """

    # ---- .env file integration ----

    def test_env_secret_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DATABASE_URL boosts SECRET finding.
        """
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_env_infrastructure_key_boosts_infrastructure_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DB_HOST boosts INFRASTRUCTURE finding.
        """
        env_file = tmp_path / ".env"
        env_file.write_text("DB_HOST=10.0.0.1\n")

        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.78)

    def test_env_mismatched_category_no_boost(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment: category mismatch no boost."""
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.70)

    def test_env_multiple_lines_only_matching_line_boosted(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment: only matching line boosted."""
        env_file = tmp_path / ".env"
        env_file.write_text("APP_NAME=myapp\nDATABASE_URL=postgres://user:pass@host/db\n")

        f_line1 = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        f_line2 = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=2,
        )
        adjust_confidence([f_line1, f_line2], _default_config(), tmp_path)

        assert f_line1.confidence == pytest.approx(0.70)
        assert f_line2.confidence == pytest.approx(0.80)

    def test_env_boost_capped_at_0_95(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment: boost capped at 0.95."""
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.92,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.95)

    def test_env_metadata_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment: metadata recorded."""
        env_file = tmp_path / ".env"
        env_file.write_text("API_KEY=abc123\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type_adjustment") is True
        assert f.metadata.get("file_type") == "env"
        assert f.metadata.get("file_type_context") is not None

    # ---- Credential file integration ----

    def test_credentials_file_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        credentials file boosts SECRET finding.
        """
        cred_file = tmp_path / "credentials"
        cred_file.write_text("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")

        f = _make_finding(
            rule_id="aws-access-key",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="credentials",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.85)

    def test_pgpass_boosts_infrastructure_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        .pgpass boosts INFRASTRUCTURE finding.
        """
        pgpass = tmp_path / ".pgpass"
        pgpass.write_text("db.internal:5432:mydb:myuser:mypass\n")

        f = _make_finding(
            rule_id="private-hostname",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path=".pgpass",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.78)

    def test_non_credential_file_no_boost(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        non-credential file no boost.
        """
        readme = tmp_path / "readme.md"
        readme.write_text("# Project readme\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="readme.md",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.70)

    # ---- CSV integration ----

    def test_csv_pii_column_boosts_pii_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment: BSN in PII column boosted."""
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("bsn,name,order_id\n123456782,Jan de Vries,1001\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.83)

    def test_csv_business_column_lowers_numeric_pii_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        BSN in business column lowered.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("order_id,amount\n123456782,99.99\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.57)

    def test_csv_business_column_does_not_lower_iban(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        IBAN not lowered in business column.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("amount,description\nNL91ABNA0417164300,payment\n")

        f = _make_finding(
            rule_id="iban",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="NL91ABNA0417164300",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.95)

    def test_csv_business_column_does_not_lower_email(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        email not lowered in business column.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("status,contact\nactive,jan@example.com\n")

        f = _make_finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.90,
            file_path="data.csv",
            line_number=2,
            match="jan@example.com",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.90)

    def test_csv_unclassified_column_no_adjustment(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        unclassified column no adjustment.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("misc,order_id\n123456782,1001\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_csv_headerless_no_adjustment(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        all-numeric first row no adjustment.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("1001,2002,3003\n123456782,9876,5432\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_csv_match_in_both_pii_and_business_column_pii_wins(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        match in both PII and business column, PII wins.
        """
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("bsn,order_id\n123456782,123456782\n")

        # Finding for the value that appears in both columns.
        # find_csv_column_for_match returns the first match (column 0, bsn = PII).
        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        config = _default_config()
        adjust_confidence([f], config, tmp_path)

        # PII column (first match) should win — boost, not lower.
        assert f.confidence >= 0.95  # boosted or unchanged, NOT lowered

    def test_csv_metadata_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/csv-column-adjustment: metadata recorded."""
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("order_id,amount\n123456782,99.99\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type") == "csv"
        assert "column=order_id" in f.metadata.get("file_type_context", "")

    # ---- JSON/YAML integration ----

    def test_json_secret_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        JSON password key boosts SECRET finding.
        """
        json_file = tmp_path / "config.json"
        json_file.write_text('{\n  "password": "mySecret123"\n}\n')

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.json",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_yaml_infrastructure_key_boosts_infrastructure_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        YAML host key boosts INFRASTRUCTURE finding.
        """
        yaml_file = tmp_path / "config.yaml"
        yaml_file.write_text("database:\n  host: 10.0.0.1\n  port: 5432\n")

        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.75,
            file_path="config.yaml",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.83)

    def test_json_no_key_on_value_line_no_boost(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: JSON value-only line no boost."""
        json_file = tmp_path / "config.json"
        json_file.write_text('[\n  "mySecret123"\n]\n')

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.json",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.70)

    def test_json_metadata_file_type_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: JSON metadata recorded."""
        json_file = tmp_path / "config.json"
        json_file.write_text('{\n  "api_key": "abc123"\n}\n')

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.json",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type") == "json"

    def test_yaml_metadata_file_type_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: YAML metadata recorded."""
        yaml_file = tmp_path / "config.yaml"
        yaml_file.write_text("password: mySecret123\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.yaml",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type") == "yaml"

    # ---- Test context pattern additions ----

    def _flag(self, file_path: str) -> Finding:
        """Run adjust_confidence on a single finding and return it."""
        f = _make_finding(file_path=file_path, confidence=0.80)
        adjust_confidence([f], _default_config(), Path("/fake/root"))
        return f

    def test_junit_test_class_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *Test.java pattern matched."""
        f = self._flag("src/SomeClassTest.java")
        assert f.metadata.get("test_context") is True

    def test_junit_tests_plural_class_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *Tests.java pattern matched."""
        f = self._flag("src/SomeClassTests.java")
        assert f.metadata.get("test_context") is True

    def test_ruby_test_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: test_*.rb pattern matched."""
        f = self._flag("spec/test_helper.rb")
        assert f.metadata.get("test_context") is True

    def test_dart_test_file_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: *_test.dart pattern matched."""
        f = self._flag("lib/widget_test.dart")
        assert f.metadata.get("test_context") is True

    def test_conftest_py_at_root_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging: conftest.py flagged."""
        f = self._flag("conftest.py")
        assert f.metadata.get("test_context") is True

    def test_conftest_py_in_src_flagged(self):
        """SPEC pipeline-context-adjustment/test-context-flagging:
        conftest.py in subdirectory flagged.
        """
        f = self._flag("src/conftest.py")
        assert f.metadata.get("test_context") is True

    # ---- Pass ordering ----

    def test_file_type_adjustment_runs_before_cooccurrence_boosting(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pass-ordering:
        file-type adjustment runs before co-occurrence boosting.

        f1: SECRET on DATABASE_URL line in .env -> boosted from 0.70 to 0.80 by file-type.
        f2: INFRASTRUCTURE on same line.
        After co-occurrence: f1 gets an additional +0.08 from f2, landing at 0.88.
        (If file-type ran after co-occurrence, the co-occurrence would use 0.70 as base.)
        """
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f1 = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        f2 = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f1, f2], _default_config(), tmp_path)

        # f1: 0.70 + 0.10 (env) = 0.80, then + 0.08 (co-occurrence with f2) = 0.88
        assert f1.confidence == pytest.approx(0.88)

    def test_arn_lowering_runs_before_file_type_adjustment(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pass-ordering:
        structured lowering runs before file-type adjustment.

        The finding is in a .py file (not .env), so file-type adjustment does not apply.
        After lowering: 0.65 * 0.5 = 0.325. No file-type boost because it is not a
        recognized file type.
        """
        src = tmp_path / "src"
        src.mkdir()
        config_py = src / "config.py"
        config_py.write_text(
            'R = "arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/stub"\n'
        )

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.65,
            file_path="src/config.py",
            line_number=1,
            match="secret:o365/stub",
            plugin="secrets_regex",
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # Lowered by ARN pass, no file-type boost
        assert f.confidence == pytest.approx(0.325)

    # ---- Configuration ----

    def test_file_type_adjustment_disabled_via_config(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/configuration:
        file_type_adjustment_enabled=False disables pass.
        """
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        config = _default_config(file_type_adjustment_enabled=False)
        adjust_confidence([f], config, tmp_path)

        assert f.confidence == pytest.approx(0.70)

    def test_custom_env_boost_secret_value_respected(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/configuration: custom env_boost_secret respected."""
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        config = _default_config(env_boost_secret=0.05)
        adjust_confidence([f], config, tmp_path)

        assert f.confidence == pytest.approx(0.75)

    def test_custom_csv_lowering_factor_respected(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/configuration: custom csv_lowering_factor respected."""
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("order_id,amount\n123456782,99.99\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        config = _default_config(csv_lowering_factor=0.8)
        adjust_confidence([f], config, tmp_path)

        assert f.confidence == pytest.approx(0.76)

    # ---- Edge cases ----

    def test_finding_with_no_line_number_skipped_gracefully(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pipeline-safety:
        finding with no line number handled.
        """
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=None,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # No crash; confidence is unchanged (or boosted via credential-file path if applicable)
        assert f.confidence is not None

    def test_nonexistent_file_skipped_gracefully(self):
        """SPEC pipeline-context-adjustment/pipeline-safety: nonexistent file handled."""
        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), Path("/nonexistent/root"))

        assert f.confidence == pytest.approx(0.70)

    def test_empty_env_file_no_crash(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pipeline-safety: empty .env file handled."""
        env_file = tmp_path / ".env"
        env_file.write_text("")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence is not None

    def test_non_utf8_file_skipped_gracefully(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/pipeline-safety: non-UTF-8 file handled."""
        env_file = tmp_path / ".env"
        env_file.write_bytes(b"DATABASE_URL=\x80\x81\x82\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env",
            line_number=1,
        )
        # Should not raise
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence is not None

    # ---- Config defaults ----

    def test_default_file_type_adjustment_enabled(self):
        """SPEC pipeline-context-adjustment/configuration:
        file_type_adjustment enabled by default.
        """
        config = _default_config()
        assert config.file_type_adjustment_enabled is True

    def test_default_env_boost_secret(self):
        """SPEC pipeline-context-adjustment/configuration: default env_boost_secret is 0.10."""
        config = _default_config()
        assert config.env_boost_secret == pytest.approx(0.10)

    def test_default_env_boost_other(self):
        """SPEC pipeline-context-adjustment/configuration: default env_boost_other is 0.08."""
        config = _default_config()
        assert config.env_boost_other == pytest.approx(0.08)

    def test_default_csv_boost_pii(self):
        """SPEC pipeline-context-adjustment/configuration: default csv_boost_pii is 0.08."""
        config = _default_config()
        assert config.csv_boost_pii == pytest.approx(0.08)

    def test_default_csv_lowering_factor(self):
        """SPEC pipeline-context-adjustment/configuration: default csv_lowering_factor is 0.6."""
        config = _default_config()
        assert config.csv_lowering_factor == pytest.approx(0.6)

    def test_default_json_yaml_boost_secret(self):
        """SPEC pipeline-context-adjustment/configuration:
        default json_yaml_boost_secret is 0.10.
        """
        config = _default_config()
        assert config.json_yaml_boost_secret == pytest.approx(0.10)

    def test_default_json_yaml_boost_other(self):
        """SPEC pipeline-context-adjustment/configuration:
        default json_yaml_boost_other is 0.08.
        """
        config = _default_config()
        assert config.json_yaml_boost_other == pytest.approx(0.08)

    def test_default_credential_file_boost_secret(self):
        """SPEC pipeline-context-adjustment/configuration:
        default credential_file_boost_secret is 0.10.
        """
        config = _default_config()
        assert config.credential_file_boost_secret == pytest.approx(0.10)

    def test_default_credential_file_boost_other(self):
        """SPEC pipeline-context-adjustment/configuration:
        default credential_file_boost_other is 0.08.
        """
        config = _default_config()
        assert config.credential_file_boost_other == pytest.approx(0.08)

    def test_default_ini_boost_secret(self):
        """SPEC pipeline-context-adjustment/configuration: default ini_boost_secret is 0.10."""
        config = _default_config()
        assert config.ini_boost_secret == pytest.approx(0.10)

    def test_default_ini_boost_other(self):
        """SPEC pipeline-context-adjustment/configuration: default ini_boost_other is 0.08."""
        config = _default_config()
        assert config.ini_boost_other == pytest.approx(0.08)


# ---------------------------------------------------------------------------
# TestIniFileAdjustment
# ---------------------------------------------------------------------------


class TestIniFileAdjustment:
    """Pass 1.5 INI/properties file integration tests.

    Exercises _handle_ini_file through the full adjust_confidence pipeline.
    """

    def test_ini_password_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        password key boosts SECRET finding.
        """
        ini_file = tmp_path / "config.ini"
        ini_file.write_text("[database]\npassword = xK9mP2nL5qR8vW\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.ini",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_ini_dotted_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        dotted key normalized and matched.
        """
        props_file = tmp_path / "application.properties"
        props_file.write_text("spring.datasource.password=xK9mP2nL5qR8vW\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="application.properties",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_ini_hyphenated_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        hyphenated key normalized and matched.
        """
        cfg_file = tmp_path / "app.cfg"
        cfg_file.write_text("smtp-password = xK9mP2nL5qR8vW\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="app.cfg",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)

    def test_ini_host_key_boosts_infrastructure_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        host key boosts INFRASTRUCTURE finding.
        """
        ini_file = tmp_path / "odbc.ini"
        ini_file.write_text("[datasource]\nhost = 10.2.3.4\n")

        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path="odbc.ini",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.78)

    def test_ini_unclassified_key_no_boost(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        unclassified key no boost.
        """
        ini_file = tmp_path / "config.ini"
        ini_file.write_text("timeout = 30\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.ini",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.70)

    def test_ini_metadata_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: metadata recorded."""
        ini_file = tmp_path / "config.ini"
        ini_file.write_text("password = xK9mP2nL5qR8vW\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="config.ini",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type_adjustment") is True
        assert f.metadata.get("file_type") == "ini"
        assert f.metadata.get("file_type_context") is not None

    def test_ini_category_mismatch_no_boost(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        category mismatch no boost.
        """
        ini_file = tmp_path / "config.ini"
        ini_file.write_text("password = xK9mP2nL5qR8vW\n")

        # PASSWORD is SECRET, but the finding is INFRASTRUCTURE
        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path="config.ini",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.70)


# ---------------------------------------------------------------------------
# TestCoOccurrenceAppliedSkip
# ---------------------------------------------------------------------------


class TestCoOccurrenceAppliedSkip:
    """C14: findings with co_occurrence_applied=True in metadata skip file-type adjustment.

    When a plugin (e.g., structured_pii) has already factored co-occurrence into
    the confidence score, the file-type adjustment pass must not double-count.
    """

    def test_json_file_skips_boost_when_co_occurrence_applied(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/file-type-adjustment/co-occurrence-skip:
        JSON finding with co_occurrence_applied=True is not boosted.
        """
        json_file = tmp_path / "config.json"
        json_file.write_text('{\n  "password": "xK9mP2nL5qR8vW"\n}\n')

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="config.json",
            line_number=2,
            metadata={"co_occurrence_applied": True},
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # File-type boost must NOT be applied — confidence stays at 0.75.
        # (Without the skip the boost would push it to 0.85.)
        assert f.confidence == pytest.approx(0.75)
        assert f.metadata.get("file_type_adjustment") is not True

    def test_csv_pii_column_skips_boost_when_co_occurrence_applied(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/file-type-adjustment/co-occurrence-skip:
        CSV finding with co_occurrence_applied=True is not boosted by PII column.
        """
        csv_file = tmp_path / "export.csv"
        csv_file.write_text("bsn,name\n123456782,Fake Name\n")

        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.80,
            file_path="export.csv",
            line_number=2,
            match="123456782",
            metadata={"co_occurrence_applied": True},
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # PII column boost must NOT be applied — confidence stays at 0.80.
        # (Without the skip the boost would push it to 0.88.)
        assert f.confidence == pytest.approx(0.80)
        assert f.metadata.get("file_type_adjustment") is not True

    def test_yaml_file_skips_boost_when_co_occurrence_applied(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/file-type-adjustment/co-occurrence-skip:
        YAML finding with co_occurrence_applied=True is not boosted.
        """
        yaml_file = tmp_path / "secrets.yaml"
        yaml_file.write_text("api_key: xK9mP2nL5qR8vW\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="secrets.yaml",
            line_number=1,
            metadata={"co_occurrence_applied": True},
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # YAML file-type boost must NOT be applied.
        assert f.confidence == pytest.approx(0.75)
        assert f.metadata.get("file_type_adjustment") is not True

    def test_json_finding_without_flag_is_still_boosted(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/file-type-adjustment/co-occurrence-skip:
        JSON finding without co_occurrence_applied flag IS boosted (negative control).
        """
        json_file = tmp_path / "config.json"
        json_file.write_text('{\n  "password": "xK9mP2nL5qR8vW"\n}\n')

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.75,
            file_path="config.json",
            line_number=2,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # Boost of 0.10 should be applied (no co_occurrence_applied flag).
        assert f.confidence == pytest.approx(0.85)
        assert f.metadata.get("file_type_adjustment") is True


# ---------------------------------------------------------------------------
# TestPresidioTier1DoubleCountingFix
#
# These tests verify the false-positive-hints double-counting fix: when
# presidio_pii promotes a PERSON match to Tier 1 via an on-line context
# keyword, it sets metadata["co_occurrence_applied"]=True and the three
# downstream consumers in context_adjustment MUST skip their own boost on
# that finding. See openspec/changes/false-positive-hints/design.md
# (Decision 5).
#
# Findings are constructed with the flag directly rather than via the plugin
# so the tests exercise only the context_adjustment skip behaviour.
# ---------------------------------------------------------------------------


class TestPresidioTier1DoubleCountingFix:
    """Tier 1 presidio findings must not double-count the on-line keyword."""

    def test_tier1_presidio_yaml_name_line_skips_file_type_boost(self, tmp_path: Path):
        """A Tier 1 presidio PERSON finding on a YAML ``name:`` line does NOT
        receive the JSON/YAML file-type boost.

        Emulates: ``presidio_pii`` promoting ``Jan de Vries`` to Tier 1 on
        ``name: Jan de Vries`` — the flag is set on the finding and the
        file-type key-name boost must be skipped.
        """
        yaml_file = tmp_path / "people.yaml"
        yaml_file.write_text("name: Jane Doe\n")

        f = _make_finding(
            rule_id="person",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="people.yaml",
            line_number=1,
            match="Jane Doe",
            plugin="presidio_pii",
            metadata={
                "entity_type": "PERSON",
                "presidio_score": 0.9,
                "co_occurrence_applied": True,
            },
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # File-type boost must NOT be applied — confidence stays at 0.85.
        assert f.confidence == pytest.approx(0.85)
        assert f.metadata.get("file_type_adjustment") is not True

    def test_tier23_presidio_yaml_name_line_still_gets_file_type_boost(self, tmp_path: Path):
        """A Tier 2 or Tier 3 presidio PERSON finding (no flag) on a YAML
        ``name:`` line DOES still receive the file-type boost.

        Tiers 2 and 3 derive from structural evidence (multi-word, connectors)
        rather than the on-line keyword, so the external boost is new
        evidence, not a double-count.
        """
        yaml_file = tmp_path / "people.yaml"
        yaml_file.write_text("name: Jane Doe\n")

        f = _make_finding(
            rule_id="person",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path="people.yaml",
            line_number=1,
            match="Jane Doe",
            plugin="presidio_pii",
            metadata={
                "entity_type": "PERSON",
                "presidio_score": 0.6,
                # No co_occurrence_applied flag — Tier 2/3 behaviour.
            },
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # File-type boost applied (json_yaml_boost_other = 0.08 by default).
        assert f.confidence == pytest.approx(0.78)
        assert f.metadata.get("file_type_adjustment") is True

    def test_tier1_presidio_finding_skips_cooccurrence_boost(self, tmp_path: Path):
        """A Tier 1 presidio finding does NOT receive a co-occurrence boost
        but STILL acts as a neighbour for OTHER findings nearby.

        Verifies the third consumer site (``_apply_cooccurrence_boosting``).
        We place a Tier 1 PERSON finding and an independent email finding on
        the same line: the email boosts (it has no flag), but the PERSON
        stays at its original confidence. The Tier 1 PERSON still functions
        as a neighbour — the email's boost proves it was indexed.
        """
        tier1_person = _make_finding(
            rule_id="person",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="app.py",
            line_number=10,
            match="Jane Doe",
            plugin="presidio_pii",
            metadata={
                "entity_type": "PERSON",
                "presidio_score": 0.9,
                "co_occurrence_applied": True,
            },
        )
        email = _make_finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path="app.py",
            line_number=10,
            match="jane@example.com",
            plugin="regex_pii",
        )

        adjust_confidence([tier1_person, email], _default_config(), tmp_path)

        # Tier 1 person did NOT receive a co-occurrence boost
        assert tier1_person.confidence == pytest.approx(0.85)
        assert "confidence_boost" not in tier1_person.metadata
        # But the email DID receive one — proving the Tier 1 person still
        # acted as a neighbour (different rule_id on the same line → +0.08).
        assert email.confidence == pytest.approx(0.78)
        assert email.metadata.get("confidence_boost") == 0.08

    def test_tier1_presidio_csv_column_skips_pii_boost(self, tmp_path: Path):
        """CSV handler also skips the PII-column boost on Tier 1 presidio
        findings — confirming the fix holds on the third consumer site.
        """
        csv_file = tmp_path / "people.csv"
        csv_file.write_text("name,email\nJane Doe,jane@example.com\n")

        f = _make_finding(
            rule_id="person",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.85,
            file_path="people.csv",
            line_number=2,
            match="Jane Doe",
            plugin="presidio_pii",
            metadata={
                "entity_type": "PERSON",
                "presidio_score": 0.9,
                "co_occurrence_applied": True,
            },
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # CSV PII-column boost must NOT be applied.
        assert f.confidence == pytest.approx(0.85)
        assert f.metadata.get("file_type_adjustment") is not True


# ---------------------------------------------------------------------------
# TestEnvFileVariants
# ---------------------------------------------------------------------------


class TestEnvFileVariants:
    """C15: .env.local and .env.production variants receive the env-file boost.

    detect_file_type() maps any filename starting with ".env." to the "env"
    file type. These tests verify the full adjustment path fires for common
    environment-specific variants.
    """

    def test_env_local_secret_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment/variants:
        .env.local DATABASE_URL boosts SECRET finding.
        """
        env_file = tmp_path / ".env.local"
        env_file.write_text("DATABASE_URL=postgres://user:fakepass@localhost/devdb\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env.local",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # env_boost_secret default is 0.10 -> 0.70 + 0.10 = 0.80
        assert f.confidence == pytest.approx(0.80)
        assert f.metadata.get("file_type") == "env"

    def test_env_production_secret_key_boosts_secret_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment/variants:
        .env.production DATABASE_URL boosts SECRET finding.
        """
        env_file = tmp_path / ".env.production"
        env_file.write_text("DATABASE_URL=postgres://user:fakepass@prod-db.internal/appdb\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env.production",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.confidence == pytest.approx(0.80)
        assert f.metadata.get("file_type") == "env"

    def test_env_local_infrastructure_key_boosts_infrastructure_finding(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment/variants:
        .env.local DB_HOST boosts INFRASTRUCTURE finding.
        """
        env_file = tmp_path / ".env.local"
        env_file.write_text("DB_HOST=10.0.0.1\n")

        f = _make_finding(
            rule_id="private-ip",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
            confidence=0.70,
            file_path=".env.local",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        # env_boost_other default is 0.08 -> 0.70 + 0.08 = 0.78
        assert f.confidence == pytest.approx(0.78)
        assert f.metadata.get("file_type") == "env"

    def test_env_production_metadata_file_type_recorded(self, tmp_path: Path):
        """SPEC pipeline-context-adjustment/env-file-adjustment/variants:
        .env.production adjustment records file_type metadata as "env".
        """
        env_file = tmp_path / ".env.production"
        env_file.write_text("API_KEY=fakeapikey123\n")

        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path=".env.production",
            line_number=1,
        )
        adjust_confidence([f], _default_config(), tmp_path)

        assert f.metadata.get("file_type_adjustment") is True
        assert f.metadata.get("file_type") == "env"
        assert f.metadata.get("file_type_context") is not None


# ---------------------------------------------------------------------------
# Recorded key / column names are names, not content
# ---------------------------------------------------------------------------


class TestRecordedNamesArePrintable:
    """SPEC pipeline-context-adjustment/recorded-names.

    ``file_type_context`` and ``lowering_reason`` are printed in reports and
    in ``-v`` logs. They name the key or column that triggered the adjustment;
    a key "name" that is really content must not be copied there.
    """

    @pytest.mark.parametrize(
        "name",
        [
            "DATABASE_URL",
            "db.password",
            "smtp-password",
            "order_id",
            "First Name",
            "E-mail (work)",
        ],
    )
    def test_ordinary_names_are_recorded_as_written(self, name):
        from zeppelin.context_adjustment import _printable_name

        assert _printable_name(name) == name

    @pytest.mark.parametrize(
        "name",
        [
            "postgres://svc_app:Zq8NameSynthPw3x@db-01.corp.exampleco.internal/app",
            "svc_app:Zq8NameSynthPw3x@db-01.corp.exampleco.internal",
            "jan.devries@exampleco.example",
            "password=Zq8NameSynthPw3x",
            "path/to/Zq8NameSynthPw3x",
            'quoted "Zq8NameSynthPw3x"',
            "x" * 65,
            "",
            None,
        ],
    )
    def test_content_in_a_name_position_is_not_recorded(self, name):
        from zeppelin.context_adjustment import _printable_name

        assert _printable_name(name) is None

    def test_json_key_that_is_a_credentialed_url_is_not_recorded(self, tmp_path: Path, caplog):
        """The JSON key itself is a connection URL carrying a password."""
        key = "postgres://svc_app:Zq8NameSynthPw3x@db-01.corp.exampleco.internal/db_password"
        (tmp_path / "app.json").write_text('{\n  "' + key + '": "Zq8ValueSynthPw3x"\n}\n')
        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.70,
            file_path="app.json",
            line_number=2,
            match="Zq8ValueSynthPw3x",
        )
        with caplog.at_level("INFO", logger="zeppelin.context_adjustment"):
            adjust_confidence([f], _default_config(), tmp_path)

        # The adjustment itself still happens — only the name is withheld.
        assert f.metadata.get("file_type") == "json"
        assert f.metadata["file_type_context"] == "key_match"
        assert "NameSynth" not in repr(f.metadata)
        assert "NameSynth" not in caplog.text

    def test_classified_csv_header_is_always_a_registry_keyword(self, tmp_path: Path):
        """Why the column name needs no reduction: free text never classifies.

        A column gets a category only when its normalised header equals a
        keyword, so a header-less export whose first row is a person's data —
        or a header with anything appended — records no column name at all.
        """
        for header in (
            "order_id jan.devries@exampleco.example",
            "jan.devries@exampleco.example order_id",
            "order_id:Zq8NameSynthPw3x",
            "order_id_Zq8NameSynthPw3x",
        ):
            (tmp_path / "data.csv").write_text(f"{header},amount\n123456782,99.99\n")
            f = _make_finding(
                rule_id="bsn",
                category=Category.PII,
                severity=Severity.HIGH,
                confidence=0.95,
                file_path="data.csv",
                line_number=2,
                match="123456782",
            )
            adjust_confidence([f], _default_config(), tmp_path)
            assert "file_type_context" not in f.metadata, header
            assert "lowering_reason" not in f.metadata, header

    def test_ordinary_csv_header_is_still_recorded_by_name(self, tmp_path: Path):
        (tmp_path / "data.csv").write_text("order_id,amount\n123456782,99.99\n")
        f = _make_finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="data.csv",
            line_number=2,
            match="123456782",
        )
        adjust_confidence([f], _default_config(), tmp_path)
        assert f.metadata["file_type_context"] == "column=order_id"
        assert f.metadata["lowering_reason"] == "numeric pattern in business column 'order_id'"


# ---------------------------------------------------------------------------
# The boost cap never lowers a confidence
# ---------------------------------------------------------------------------


class TestBoostCapNeverLowers:
    """SPEC pipeline-context-adjustment/configuration: the cap limits how far a
    boost raises a confidence and never lowers one."""

    @staticmethod
    def _same_line_pair(confidence: float) -> list[Finding]:
        return [
            _make_finding(
                rule_id="aws-access-key-id", category=Category.SECRET, confidence=confidence
            ),
            _make_finding(rule_id="email", confidence=0.95),
        ]

    @pytest.mark.parametrize("cap", [0.0, 0.3, 0.9, 0.95])
    def test_cooccurrence_keeps_a_confidence_above_the_cap(self, tmp_path: Path, cap):
        secret, _ = findings = self._same_line_pair(0.92)
        adjust_confidence(findings, _default_config(boost_cap=cap), tmp_path)
        assert secret.confidence == (0.92 if cap < 0.92 else cap)

    @pytest.mark.parametrize("cap", [0.0, 0.3, 0.6])
    def test_file_type_boost_keeps_a_confidence_above_the_cap(self, tmp_path: Path, cap):
        (tmp_path / ".env").write_text("DATABASE_URL=postgres://user:pass@host/db\n")
        f = _make_finding(
            rule_id="hardcoded-secret",
            category=Category.SECRET,
            confidence=0.85,
            file_path=".env",
            line_number=1,
        )
        adjust_confidence([f], _default_config(boost_cap=cap), tmp_path)
        assert f.confidence == 0.85

    def test_boost_below_the_cap_is_still_capped(self, tmp_path: Path):
        secret, _ = findings = self._same_line_pair(0.90)
        adjust_confidence(findings, _default_config(boost_cap=0.95), tmp_path)
        assert secret.confidence == 0.95

    def test_float_noise_above_the_cap_is_trimmed_not_reported(self, tmp_path: Path):
        """0.90 + 0.05 is 0.9500000000000001; the cap must not let the noise
        through now that it no longer lowers the value to 0.95."""
        secret, _ = findings = self._same_line_pair(0.90 + 0.05)
        adjust_confidence(findings, _default_config(), tmp_path)
        assert repr(secret.confidence) == "0.95"

    def test_a_confidence_with_more_digits_is_kept_exactly(self, tmp_path: Path):
        secret, _ = findings = self._same_line_pair(0.97777)
        adjust_confidence(findings, _default_config(), tmp_path)
        assert secret.confidence == 0.97777


class TestBoostCapCannotDeclassify:
    """End to end: no boost_cap moves an active finding to LOW or suppressed."""

    @staticmethod
    def _scan(tmp_path: Path, cap: float):
        from zeppelin.config import ZeppelinConfig
        from zeppelin.plugins.base import discover_plugins
        from zeppelin.scanner import Scanner

        discover_plugins()
        config = ZeppelinConfig(plugins_enabled=["secrets_regex", "regex_pii"])
        config.context_adjustment.boost_cap = cap
        return Scanner(config, cache_mode="off").scan(tmp_path)

    @pytest.mark.parametrize("cap", [0.0, 0.3, 1.0])
    def test_no_cap_moves_a_finding_to_low_or_suppressed(self, tmp_path: Path, cap):
        """A low cap may keep a boost from raising a finding (REVIEW stays
        REVIEW), but it never lowers one: same findings, same TLP, nothing
        LOW or suppressed, no confidence below what the plugin reported."""
        (tmp_path / "settings.py").write_text(
            "aws_key=AKIAQWERTY1234567890 contact=alice@test.nl\n"
        )
        (tmp_path / ".env").write_text("DATABASE_URL=postgres://user:pass@host/db\n")

        default = self._scan(tmp_path, 0.95)
        capped = self._scan(tmp_path, cap)

        assert default.findings
        assert capped.tlp_level == default.tlp_level
        assert sorted((f.file_path, f.rule_id) for f in capped.findings) == sorted(
            (f.file_path, f.rule_id) for f in default.findings
        )
        assert not capped.suppressed
        for f in capped.findings:
            assert f.trust_level in (TrustLevel.CONFIRMED, TrustLevel.REVIEW)
            assert f.original_confidence is None or f.confidence >= f.original_confidence
