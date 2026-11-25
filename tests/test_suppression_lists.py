"""Findings a suppression list set aside: the pipeline, staleness and the outputs.

Specs: the rules added to ``confidence-determines-trust`` (pipeline-classification),
``pre-dedup-finding-retention`` and ``pipeline-overview`` (pipeline-scanning),
``show-suppressed-flag`` (cli-interface), and the hint clause of
``cleanup-stale-requires-trustworthy-scan`` (pipeline-allow-cleanup).
"""

import json
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

from zeppelin.allow_entries import load_allow_entries, mark_stale_entries
from zeppelin.cli import main
from zeppelin.config import ZeppelinConfig, load_config, suppressing_option
from zeppelin.models import Category, Finding, ScanResult, Severity, TLPLevel, TrustLevel
from zeppelin.plugins.base import registry
from zeppelin.scanner import Scanner

PLACEHOLDER_OPTION = "plugins.gitleaks.suppress_placeholder_values"
HINT_OPTION = "plugins.structured_pii.false_positive_hints"
JWT = "header.payload.signature"


def _finding(plugin: str, rule_id: str, match: str, confidence: float, **metadata) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=confidence,
        file_path="app.env",
        line_number=1,
        match=match,
        plugin=plugin,
        metadata=dict(metadata),
    )


def _marked(rule_id: str = "generic-api-key", match: str = "CHANGEME", confidence=0.95):
    return _finding("gitleaks", rule_id, match, confidence, suppress_placeholder_values=True)


class _Stub:
    """A plugin that returns fixed findings."""

    version = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False

    def __init__(self, name: str, findings: list[Finding]) -> None:
        self.name = name
        self._findings = findings

    def configure(self, config) -> None:
        pass

    def scan(self, context) -> list[Finding]:
        return list(self._findings)


# The line every stub finding points at; joined so this file holds no assignment itself.
ENV_LINE = "=".join(["API_KEY", "CHANGEME"]) + "\n"


def _scan(monkeypatch, root: Path, *plugins: _Stub, **scanner_kwargs) -> ScanResult:
    (root / "app.env").write_text(ENV_LINE)
    monkeypatch.setattr(Scanner, "_load_plugins", lambda self: (list(plugins), []))
    return Scanner(ZeppelinConfig(), cache_mode="off", **scanner_kwargs).scan(root)


class TestSuppressingOption:
    def test_names_the_option_of_the_owning_plugin(self):
        assert suppressing_option(_marked()) == PLACEHOLDER_OPTION
        hinted = _finding("structured_pii", "key-inferred-name", "Acme", 0.7)
        hinted.metadata["false_positive_hints"] = True
        assert suppressing_option(hinted) == HINT_OPTION

    def test_unmarked_finding(self):
        assert suppressing_option(_finding("gitleaks", "jwt", JWT, 0.85)) is None

    def test_keys_are_declared_public(self):
        """Scenario: suppression-list keys are declared public"""
        assert "suppress_placeholder_values" in registry.public_metadata_keys("gitleaks")
        assert "false_positive_hints" in registry.public_metadata_keys("structured_pii")


class TestPipeline:
    """Requirement: confidence-determines-trust (a finding suppressed by a suppression list)"""

    def test_suppressed_whatever_its_confidence(self, monkeypatch, tmp_path):
        """Scenario: marked finding is suppressed whatever its confidence"""
        result = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [_marked()]))

        assert result.findings == []
        assert [f.match for f in result.suppressed] == ["CHANGEME"]
        assert result.suppressed[0].trust_level is TrustLevel.SUPPRESSED
        assert result.tlp_level is TLPLevel.GREEN
        assert result.counts["suppressed"] == 1

    def test_another_plugins_finding_of_the_same_value_stays_active(self, monkeypatch, tmp_path):
        """Scenario: another plugin's finding of the same value stays active"""
        other = _finding("secrets_regex", "hardcoded-secret", "CHANGEME", 0.80)
        result = _scan(
            monkeypatch,
            tmp_path,
            _Stub("gitleaks", [_marked(confidence=0.95)]),
            _Stub("secrets_regex", [other]),
        )

        assert [(f.plugin, f.rule_id) for f in result.findings] == [
            ("secrets_regex", "hardcoded-secret")
        ]
        assert [f.plugin for f in result.suppressed] == ["gitleaks"]
        assert result.tlp_level is TLPLevel.RED

    def test_same_rule_id_stays_active(self, monkeypatch, tmp_path):
        """Scenario: another plugin's finding with the same rule id stays active"""
        marked = _marked(rule_id="jwt", match=JWT, confidence=0.85)
        other = _finding("secrets_regex", "jwt", JWT, 0.80)
        assert marked.id == other.id
        result = _scan(
            monkeypatch, tmp_path, _Stub("gitleaks", [marked]), _Stub("secrets_regex", [other])
        )

        assert [(f.plugin, f.confidence) for f in result.findings] == [("secrets_regex", 0.80)]
        assert result.tlp_level is TLPLevel.RED
        assert result.suppressed == []

    def test_two_marked_findings_with_one_id(self, monkeypatch, tmp_path):
        """Scenario: two marked findings with the same id"""
        result = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [_marked(), _marked()]))
        assert len(result.suppressed) == 1

    @pytest.mark.parametrize("value", ["yes", "true", 1, False, None])
    def test_a_value_other_than_true_marks_nothing(self, monkeypatch, tmp_path, value):
        """Scenario: a value other than true marks nothing"""
        finding = _finding(
            "gitleaks", "generic-api-key", "CHANGEME", 0.95, suppress_placeholder_values=value
        )
        result = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [finding]))

        assert [f.match for f in result.findings] == ["CHANGEME"]
        assert result.suppressed == []
        assert result.tlp_level is TLPLevel.RED

    def test_the_key_of_another_plugin_marks_nothing(self, monkeypatch, tmp_path):
        """Scenario: the key of another plugin marks nothing"""
        finding = _finding("regex_pii", "email", "jan@devries.nl", 0.95)
        finding.category = Category.PII
        finding.metadata["suppress_placeholder_values"] = True
        result = _scan(monkeypatch, tmp_path, _Stub("regex_pii", [finding]))

        assert [f.match for f in result.findings] == ["jan@devries.nl"]
        assert result.suppressed == []

    def test_an_allow_entry_does_not_move_it(self, monkeypatch, tmp_path):
        """Scenario: an allow entry does not move a marked finding"""
        (tmp_path / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "generic-api-key"\nmatch = "CHANGEME"\nreason = "placeholder"\n'
        )
        result = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [_marked()]))

        assert result.counts == {
            "total": 0,
            "active": 0,
            "active_by_trust": {"confirmed": 0, "review": 0, "low": 0},
            "allowed": 0,
            "suppressed": 1,
        }
        assert result.suppressed[0].allowed is False

    def test_skips_the_later_stages(self, monkeypatch, tmp_path):
        """Scenario: a marked finding skips the later stages"""
        (tmp_path / ".env").write_text(ENV_LINE)
        unmarked = _finding("gitleaks", "generic-api-key", "CHANGEME", 0.5)
        marked = _marked(confidence=0.5)
        unmarked.file_path = marked.file_path = ".env"
        adjusted = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [unmarked]))
        result = _scan(monkeypatch, tmp_path, _Stub("gitleaks", [marked]))

        # The control: an unmarked SECRET on this .env line is boosted by context adjustment.
        (control,) = adjusted.findings
        assert control.original_confidence == 0.5
        assert control.confidence > 0.5
        (finding,) = result.suppressed
        assert finding.confidence == 0.5
        assert finding.original_confidence is None
        assert finding.metadata == {"suppress_placeholder_values": True}

    def test_a_marked_secret_still_masks_its_line(self, monkeypatch, tmp_path):
        """Findings on the line of a marked credential keep the masking of that line."""
        host = _finding("infrastructure", "internal-hostname", "db-01.corp.exampleco", 0.9)
        host.category = Category.INFRASTRUCTURE
        result = _scan(
            monkeypatch, tmp_path, _Stub("gitleaks", [_marked()]), _Stub("infrastructure", [host])
        )

        assert [f.on_secret_line for f in result.findings] == [True]

    def test_not_retained_before_deduplication(self, monkeypatch, tmp_path):
        """Scenario: a finding suppressed by a suppression list is not retained"""
        other = _finding("secrets_regex", "hardcoded-secret", "CHANGEME", 0.80)
        result = _scan(
            monkeypatch,
            tmp_path,
            _Stub("gitleaks", [_marked()]),
            _Stub("secrets_regex", [other]),
            retain_pre_dedup=True,
        )

        assert [f.plugin for f in result.pre_dedup_findings] == ["secrets_regex"]
        assert [f.plugin for f in result.suppressed] == ["gitleaks"]


def _hint_repo(root: Path, layer: Path | None = None) -> Path:
    """A CSV name column with one value the hint ``exampleco`` matches."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "people.csv").write_text("id,full_name\n1,Exampleco Treasury\n2,Jan de Vries\n")
    (root / ".zeppelin.toml").write_text('[plugins]\nenabled = ["structured_pii"]\n')
    (layer or root).mkdir(parents=True, exist_ok=True)
    with (layer or root).joinpath(".zeppelin.toml").open("a") as fh:
        fh.write('[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n')
    return root


class TestRealPlugins:
    def test_hinted_value_is_suppressed_not_active(self, tmp_path):
        """plugins-structured-pii: single-word hint suppresses matching value (scan)"""
        repo = _hint_repo(tmp_path / "repo")
        result = Scanner(load_config(repo), cache_mode="off").scan(repo)

        assert [f.match for f in result.findings] == ["Jan de Vries"]
        assert [(f.match, suppressing_option(f)) for f in result.suppressed] == [
            ("Exampleco Treasury", HINT_OPTION)
        ]

    def test_replayed_from_the_cache(self, tmp_path, monkeypatch):
        """Scenario: marked finding replayed from the cache"""
        repo = _hint_repo(tmp_path / "repo")
        config = load_config(repo)
        first = Scanner(config, cache_mode="auto").scan(repo)

        from zeppelin.plugins.structured_pii import StructuredPiiPlugin

        scanned: list[list[Path]] = []
        real_scan = StructuredPiiPlugin.scan

        def recording_scan(self, context):
            scanned.append(list(context.files))
            return real_scan(self, context)

        monkeypatch.setattr(StructuredPiiPlugin, "scan", recording_scan)
        second = Scanner(config, cache_mode="auto").scan(repo)

        assert scanned == []
        assert [(f.id, suppressing_option(f)) for f in second.suppressed] == [
            (f.id, HINT_OPTION) for f in first.suppressed
        ]
        assert [f.id for f in second.findings] == [f.id for f in first.findings]


class TestStaleness:
    """What an allow entry is judged against does not change."""

    ENTRY = (
        '[[allow]]\nrule_id = "generic-api-key"\nmatch = "CHANGEME"\nreason = "placeholder"\n\n'
        '[[allow]]\nrule_id = "key-inferred-name"\nmatch = "batch-scheduler"\nreason = "a job"\n'
    )

    def test_entry_that_covers_only_a_marked_finding_is_stale(self, tmp_path):
        """Scenario: an allow entry that covers only a marked finding is stale"""
        pytest.importorskip("textual")
        from zeppelin.tui.screens import _below_threshold

        (tmp_path / ".zeppelin-allow").write_text(self.ENTRY)
        low = _finding("structured_pii", "key-inferred-name", "batch-scheduler", 0.35)
        low.trust_level = TrustLevel.SUPPRESSED
        marked = _marked()
        marked.trust_level = TrustLevel.SUPPRESSED
        result = ScanResult(tlp_level=TLPLevel.GREEN, suppressed=[low, marked])

        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, result.findings, _below_threshold(result.suppressed), tmp_path)

        assert {e.rule_id: e.is_stale for e in entries} == {
            "generic-api-key": True,
            "key-inferred-name": False,
        }

    def test_allow_list_screen_marks_it_stale(self, tmp_path):
        pytest.importorskip("textual")
        import asyncio

        from textual.app import App

        from zeppelin.tui.screens import AllowListManagementScreen

        (tmp_path / ".zeppelin-allow").write_text(self.ENTRY)
        low = _finding("structured_pii", "key-inferred-name", "batch-scheduler", 0.35)
        low.trust_level = TrustLevel.SUPPRESSED
        marked = _marked()
        marked.trust_level = TrustLevel.SUPPRESSED
        result = ScanResult(tlp_level=TLPLevel.GREEN, suppressed=[low, marked])

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))

        async def _test() -> dict[str, bool]:
            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                return {e.rule_id: e.is_stale for e in app.screen._entries}

        assert asyncio.run(_test()) == {"generic-api-key": True, "key-inferred-name": False}

    def test_clean_removes_an_entry_for_a_value_the_repository_hint_matches(self, tmp_path):
        repo = _hint_repo(tmp_path / "repo")
        allow = repo / ".zeppelin-allow"
        allow.write_text(
            '[[allow]]\nrule_id = "column-inferred-name"\nmatch = "Exampleco Treasury"\n'
            'reason = "a department"\n\n'
            '[[allow]]\nrule_id = "column-inferred-name"\nmatch = "Jan de Vries"\n'
            'reason = "synthetic"\n'
        )
        result = CliRunner().invoke(main, ["clean", str(repo)])

        assert result.exit_code == 0, result.output
        assert "Exampleco Treasury" not in allow.read_text()
        assert "Jan de Vries" in allow.read_text()

    def test_clean_still_refuses_for_a_hint_of_the_org_layer(self, tmp_path):
        """cleanup-stale-requires-trustworthy-scan: an org-contributed hint blocks stale removal"""
        repo = _hint_repo(tmp_path / "repo", layer=tmp_path / "org")
        allow = repo / ".zeppelin-allow"
        allow.write_text(
            '[[allow]]\nrule_id = "column-inferred-name"\nmatch = "Exampleco Treasury"\n'
            'reason = "a department"\n'
        )
        before = allow.read_bytes()
        result = CliRunner().invoke(
            main, ["clean", str(repo), "--org-config", str(tmp_path / "org")]
        )

        assert result.exit_code == 0, result.output
        assert allow.read_bytes() == before
        assert "Stale removal skipped" in result.output
        assert "exampleco" in result.output


def _low_and_marked() -> ScanResult:
    low = _finding("secrets_regex", "hardcoded-secret", "low-confidence-value", 0.30)
    low.trust_level = TrustLevel.SUPPRESSED
    marked = _marked(confidence=0.70)
    marked.trust_level = TrustLevel.SUPPRESSED
    return ScanResult(tlp_level=TLPLevel.GREEN, suppressed=[low, marked])


@pytest.fixture
def scanned(monkeypatch):
    """The CLI scans to a result with one below-threshold and one marked finding."""
    result = _low_and_marked()
    monkeypatch.setattr(Scanner, "scan", lambda self, *args, **kwargs: result)
    return result


class TestShowSuppressed:
    """Requirement: show-suppressed-flag"""

    def test_plain_names_the_option(self, scanned, tmp_path):
        """Scenario: a finding suppressed by a suppression list names its option (plain)"""
        result = CliRunner().invoke(
            main, ["scan", str(tmp_path), "--non-interactive", "--show-suppressed"]
        )
        lines = [line for line in result.output.splitlines() if "[suppressed]" in line]

        assert lines == [
            "  [suppressed] SECRET hardcoded-secret app.env:1 (30%)",
            "  [suppressed] SECRET generic-api-key app.env:1 (70%)"
            f" suppressed by {PLACEHOLDER_OPTION}",
        ]

    def test_rich_names_the_option(self, scanned, tmp_path, monkeypatch):
        """Scenario: a finding suppressed by a suppression list names its option (rich)"""
        monkeypatch.setenv("COLUMNS", "200")
        result = CliRunner().invoke(main, ["scan", str(tmp_path), "--show-suppressed"])

        assert "Suppressed findings:" in result.output
        assert (
            f"SECRET generic-api-key (70%) in app.env suppressed by {PLACEHOLDER_OPTION}"
            in result.output
        )
        assert "SECRET hardcoded-secret (30%) in app.env\n" in result.output

    def test_json_names_the_option(self, scanned, tmp_path):
        """Scenario: JSON names the option"""
        result = CliRunner().invoke(
            main, ["scan", str(tmp_path), "--format", "json", "--show-suppressed"]
        )
        payload = json.loads(result.stdout)
        low, marked = payload["suppressed"]

        assert "suppressed_by" not in low
        assert marked["suppressed_by"] == PLACEHOLDER_OPTION
        assert marked["trust_level"] == "suppressed"
        assert marked["metadata"] == {"suppress_placeholder_values": True}
        assert payload["counts"]["suppressed"] == 2

    def test_json_group_by_names_the_option(self, scanned, tmp_path):
        result = CliRunner().invoke(
            main, ["scan", str(tmp_path), "--format", "json", "--group-by", "rule"]
        )
        grouped = json.loads(result.stdout)["findings"]["suppressed"]

        assert grouped["generic-api-key"][0]["suppressed_by"] == PLACEHOLDER_OPTION
        assert "suppressed_by" not in grouped["hardcoded-secret"][0]

    def test_hidden_by_default(self, monkeypatch, tmp_path):
        """Scenario: hidden by default like every suppressed finding"""
        marked = _marked()
        marked.trust_level = TrustLevel.SUPPRESSED
        result = ScanResult(tlp_level=TLPLevel.GREEN, suppressed=[marked])
        monkeypatch.setattr(Scanner, "scan", lambda self, *args, **kwargs: result)
        out = CliRunner().invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert "generic-api-key" not in out.output
        assert "0 active, 0 accepted, 1 suppressed" in out.output
        assert out.exit_code == 0

    def test_help_text_names_both_kinds(self):
        """Scenario: help text names both kinds"""
        text = " ".join(CliRunner().invoke(main, ["scan", "--help"]).output.split())

        assert "confidence below thresholds.low" in text
        assert "suppressed by a plugin's suppression list" in text


class TestBaselineNote:
    def test_note_leaves_marked_findings_out(self, tmp_path):
        """Scenario: baseline note leaves marked findings out"""
        repo = _hint_repo(tmp_path / "repo")
        (repo / "job.json").write_text('{"name": "Klaus Mueller"}\n')
        result = CliRunner().invoke(main, ["baseline", str(repo), "--reason", "initial baseline"])

        assert result.exit_code == 0, result.output
        assert "1 low-confidence finding(s) were not baselined" in result.output
