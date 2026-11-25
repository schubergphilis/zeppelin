"""The files a plugin did not read: the scan result, the cache and every output.

Specs: ``scan-result-files-not-read`` (shared-data-models), the ``not_read``
rules of ``json-persistence`` (pipeline-cache), ``files-not-read-report``
(cli-interface).
"""

import json
import os
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

from tests import binary_samples
from zeppelin.cache import CACHE_FILENAME, ScanCache
from zeppelin.cli import main
from zeppelin.config import ZeppelinConfig
from zeppelin.fileutil import BINARY, TOO_LARGE, UNREADABLE, read_text
from zeppelin.models import (
    Category,
    FileNotRead,
    Finding,
    ScanContext,
    ScanResult,
    Severity,
    TLPLevel,
    format_files_not_read,
)
from zeppelin.scanner import Scanner

PLUGINS = ["regex_pii", "infrastructure"]
NOT_READ_LINE = "3 files not read: 2 binary, 1 over the size limit"
ONLY_REGEX_PII = '[plugins]\nenabled = ["regex_pii"]\n'


def _repo(root: Path) -> Path:
    """A text file with a finding, two images and a file over regex_pii's size limit."""
    (root / "assets").mkdir(parents=True)
    (root / "assets" / "logo.png").write_bytes(binary_samples.png())
    (root / "assets" / "icon.png").write_bytes(binary_samples.png(size=16))
    (root / "notes.txt").write_text("contact: jan@devries.nl\n")
    (root / "large.txt").write_text("host 10.1.2.3\n" + "x = 1\n" * 100)
    (root / ".zeppelin.toml").write_text(
        '[plugins]\nenabled = ["regex_pii", "infrastructure"]\n'
        "[plugins.regex_pii]\nmax_file_size = 300\n"
    )
    return root


def _config(**plugin_configs) -> ZeppelinConfig:
    return ZeppelinConfig(plugins_enabled=list(PLUGINS), plugin_configs=plugin_configs)


def _scan(root: Path, config: ZeppelinConfig | None = None, cache_mode: str = "off", **kwargs):
    return Scanner(config or _config(), cache_mode=cache_mode).scan(root, **kwargs)


class TestFormatting:
    def test_default_is_empty(self):
        """Scenario: default is empty"""
        assert ScanResult(tlp_level=TLPLevel.GREEN).files_not_read == []

    def test_file_not_read_is_immutable(self):
        """Scenario: FileNotRead is immutable"""
        entry = FileNotRead(path="logo.png", reason=BINARY, plugins=("regex_pii",))
        with pytest.raises(FrozenInstanceError):
            entry.reason = TOO_LARGE  # type: ignore[misc]

    def test_one_file(self):
        files = [FileNotRead("logo.png", BINARY, ("regex_pii",))]
        assert format_files_not_read(files) == "1 file not read: 1 binary"

    def test_reasons_in_fixed_order_and_zero_left_out(self):
        files = [
            FileNotRead("a.key", UNREADABLE, ("regex_pii",)),
            FileNotRead("b.png", BINARY, ("regex_pii",)),
            FileNotRead("c.png", BINARY, ("regex_pii",)),
        ]
        assert format_files_not_read(files) == "3 files not read: 2 binary, 1 unreadable"

    def test_all_three_reasons(self):
        files = [
            FileNotRead("a", TOO_LARGE, ("p",)),
            FileNotRead("b", UNREADABLE, ("p",)),
            FileNotRead("c", BINARY, ("p",)),
        ]
        assert format_files_not_read(files) == (
            "3 files not read: 1 binary, 1 over the size limit, 1 unreadable"
        )


class TestScanResultList:
    """Requirement: scan-result-files-not-read"""

    def test_binary_file_is_listed_with_its_plugins(self, tmp_path):
        """Scenario: binary file is listed"""
        (tmp_path / "logo.png").write_bytes(binary_samples.png())
        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        result = _scan(tmp_path)
        assert result.files_not_read == [
            FileNotRead("logo.png", BINARY, ("regex_pii", "infrastructure"))
        ]

    def test_file_over_one_plugins_limit(self, tmp_path):
        """Scenario: file over one plugin's size limit is listed"""
        (tmp_path / "hosts.txt").write_text("db 10.1.2.3 jan@devries.nl\n" + "x = 1\n" * 40)
        result = _scan(tmp_path, _config(regex_pii={"max_file_size": 100}))
        assert result.files_not_read == [FileNotRead("hosts.txt", TOO_LARGE, ("regex_pii",))]
        assert {f.rule_id for f in result.findings} == {"private-ip"}

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
    def test_unreadable_file(self, tmp_path):
        """Scenario: unreadable file is listed"""
        locked = tmp_path / "locked.txt"
        locked.write_text("contact: jan@devries.nl\n")
        locked.chmod(0o000)
        try:
            result = _scan(tmp_path)
        finally:
            locked.chmod(0o644)
        assert result.files_not_read == [
            FileNotRead("locked.txt", UNREADABLE, ("regex_pii", "infrastructure"))
        ]

    def test_binary_outranks_too_large(self, tmp_path):
        """Scenario: binary outranks too large"""
        (tmp_path / "logo.png").write_bytes(binary_samples.png())
        result = _scan(tmp_path, _config(regex_pii={"max_file_size": 100}))
        assert result.files_not_read == [
            FileNotRead("logo.png", BINARY, ("regex_pii", "infrastructure"))
        ]

    def test_nothing_listed_when_every_file_was_read(self, tmp_path):
        """Scenario: nothing listed when every file was read"""
        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        (tmp_path / "export.txt").write_bytes("bsn: 123456782\r\n".encode("utf-16"))
        assert _scan(tmp_path).files_not_read == []

    def test_file_no_plugin_asks_for(self, tmp_path):
        """Scenario: a file no plugin asks for is not listed"""
        (tmp_path / "logo.png").write_bytes(binary_samples.png())
        config = ZeppelinConfig(plugins_enabled=["credential_files"])
        assert _scan(tmp_path, config).files_not_read == []

    def test_ordered_by_path(self, tmp_path):
        for name in ("b.png", "a.png", "c/z.png"):
            (tmp_path / name).parent.mkdir(exist_ok=True)
            (tmp_path / name).write_bytes(binary_samples.png(size=8))
        assert [f.path for f in _scan(tmp_path).files_not_read] == ["a.png", "b.png", "c/z.png"]

    def test_changed_file_scan_lists_only_its_files(self, tmp_path):
        """Scenario: diff and explicit-target scans list only their own files"""
        for name in ("old.png", "new.png"):
            (tmp_path / name).write_bytes(binary_samples.png(size=8))
        result = _scan(tmp_path, changed_files=[Path("new.png")])
        assert [f.path for f in result.files_not_read] == ["new.png"]

    def test_explicit_targets_and_single_file(self, tmp_path):
        for name in ("old.png", "new.png", "notes.txt"):
            (tmp_path / name).write_bytes(binary_samples.png(size=8))
        targets = _scan(tmp_path, targets=[tmp_path / "new.png", tmp_path / "notes.txt"])
        assert [f.path for f in targets.files_not_read] == ["new.png", "notes.txt"]
        single = _scan(tmp_path / "old.png")
        assert [f.path for f in single.files_not_read] == ["old.png"]
        assert single.tlp_level == TLPLevel.GREEN

    def test_classification_is_not_changed(self, tmp_path):
        """Scenario: the list does not change the classification"""
        plain = tmp_path / "plain"
        with_binary = tmp_path / "with_binary"
        for root in (plain, with_binary):
            root.mkdir()
            (root / "notes.txt").write_text("contact: jan@devries.nl\n")
        (with_binary / "logo.png").write_bytes(binary_samples.png())
        first, second = _scan(plain), _scan(with_binary)
        assert second.files_not_read and not first.files_not_read
        assert first.tlp_level == second.tlp_level
        assert first.counts == second.counts
        assert [f.id for f in first.findings] == [f.id for f in second.findings]


class _ReadsThenRaises:
    """A plugin that asks for every file and then fails."""

    name = "reads_then_raises"
    version = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.CUSTOM]

    def __init__(self, supports_cache: bool) -> None:
        self.supports_cache = supports_cache

    def configure(self, config: dict) -> None:
        pass

    def scan(self, context: ScanContext) -> list[Finding]:
        for rel_path in context.files:
            read_text(context.root / rel_path)
        raise RuntimeError("simulated failure")


class _KeystoreFinder:
    """A cached plugin that reports a binary file by name and cannot read it."""

    name = "keystore_finder"
    version = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    calls = 0

    def configure(self, config: dict) -> None:
        pass

    def scan(self, context: ScanContext) -> list[Finding]:
        type(self).calls += 1
        findings = []
        for rel_path in context.files:
            if read_text(context.root / rel_path) is None:
                findings.append(
                    Finding(
                        rule_id="keystore",
                        category=Category.SECRET,
                        severity=Severity.HIGH,
                        confidence=0.9,
                        file_path=str(rel_path),
                        match=rel_path.name,
                        plugin=self.name,
                    )
                )
        return findings


class TestPluginThatRaised:
    @pytest.mark.parametrize("supports_cache", [False, True])
    def test_adds_nothing_to_the_list(self, tmp_path, monkeypatch, supports_cache):
        """Scenario: a plugin that raised adds nothing"""
        plugin = _ReadsThenRaises(supports_cache)
        monkeypatch.setattr(Scanner, "_load_plugins", lambda self: ([plugin], []))
        (tmp_path / "logo.png").write_bytes(binary_samples.png())
        result = Scanner(ZeppelinConfig(), cache_mode="auto").scan(tmp_path)
        assert result.files_not_read == []
        assert [error.name for error in result.plugin_errors] == ["reads_then_raises"]


class TestWarmCache:
    """Rules of json-persistence about ``not_read``"""

    def test_warm_cache_gives_the_same_list(self, tmp_path):
        """Scenario: warm cache gives the same list"""
        repo = _repo(tmp_path / "repo")
        config = _config(regex_pii={"max_file_size": 300})
        cold = _scan(repo, config, "auto")
        assert [(f.path, f.reason) for f in cold.files_not_read] == [
            ("assets/icon.png", BINARY),
            ("assets/logo.png", BINARY),
            ("large.txt", TOO_LARGE),
        ]
        warm = _scan(repo, config, "auto")
        assert warm.timings == {}, "every plugin must have been served from the cache"
        assert warm.files_not_read == cold.files_not_read
        assert _scan(repo, config, "read-only").files_not_read == cold.files_not_read
        assert _scan(repo, config, "off").files_not_read == cold.files_not_read

    def test_entry_fields(self, tmp_path):
        """Scenarios: reason is replayed / read file has a null reason"""
        repo = _repo(tmp_path / "repo")
        _scan(repo, _config(regex_pii={"max_file_size": 300}), "auto")
        entries = json.loads((repo / CACHE_FILENAME).read_text())["entries"]
        assert entries["assets/logo.png"]["infrastructure"]["not_read"] == "binary"
        assert entries["assets/logo.png"]["regex_pii"]["not_read"] == "too_large"
        assert entries["large.txt"]["regex_pii"]["not_read"] == "too_large"
        assert entries["large.txt"]["infrastructure"]["not_read"] is None
        assert entries["notes.txt"]["regex_pii"]["not_read"] is None

    def test_findings_and_reason_of_one_entry_are_both_replayed(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Scanner, "_load_plugins", lambda self: ([_KeystoreFinder()], []))
        _KeystoreFinder.calls = 0
        (tmp_path / "store.jks").write_bytes(binary_samples.png())
        cold = _scan(tmp_path, ZeppelinConfig(), "auto")
        warm = _scan(tmp_path, ZeppelinConfig(), "auto")
        assert _KeystoreFinder.calls == 1
        assert [f.rule_id for f in warm.findings] == ["keystore"]
        assert warm.files_not_read == cold.files_not_read
        assert warm.files_not_read == [FileNotRead("store.jks", BINARY, ("keystore_finder",))]

    def test_raising_the_size_limit_reads_the_file(self, tmp_path):
        """Scenario: size limit change invalidates the reason"""
        (tmp_path / "hosts.txt").write_text("jan@devries.nl\n" + "x = 1\n" * 40)
        small = _scan(tmp_path, _config(regex_pii={"max_file_size": 100}), "auto")
        assert [f.reason for f in small.files_not_read] == [TOO_LARGE]
        assert small.findings == []
        raised = _scan(tmp_path, _config(regex_pii={"max_file_size": 10_000}), "auto")
        assert raised.files_not_read == []
        assert [f.rule_id for f in raised.findings] == ["email"]

    def test_unknown_reason_is_rejected(self, tmp_path):
        """Scenario: unknown reason is rejected"""
        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        _scan(tmp_path, cache_mode="auto")
        cache_file = tmp_path / CACHE_FILENAME
        data = json.loads(cache_file.read_text())
        for reason in ("skipped", UNREADABLE, 1, ["binary"]):
            entry = data["entries"]["notes.txt"]["regex_pii"]
            entry["findings"] = []
            entry["not_read"] = reason
            cache_file.write_text(json.dumps(data))
            loaded = ScanCache.load(cache_file)
            args = (entry["file_hash"], entry["plugin_version"], entry["config_hash"])
            assert loaded.lookup("notes.txt", "regex_pii", *args) is None, reason
            result = _scan(tmp_path, cache_mode="read-only")
            assert [f.rule_id for f in result.findings] == ["email"], reason

    def test_entry_without_the_field_is_rejected(self, tmp_path):
        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        _scan(tmp_path, cache_mode="auto")
        cache_file = tmp_path / CACHE_FILENAME
        data = json.loads(cache_file.read_text())
        entry = data["entries"]["notes.txt"]["regex_pii"]
        del entry["not_read"]
        cache_file.write_text(json.dumps(data))
        args = (entry["file_hash"], entry["plugin_version"], entry["config_hash"])
        assert ScanCache.load(cache_file).lookup("notes.txt", "regex_pii", *args) is None

    def test_forged_reason_for_a_text_file_is_replayed(self, tmp_path):
        """The documented limit of an untrusted cache: the claim cannot be checked."""
        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        _scan(tmp_path, cache_mode="auto")
        cache_file = tmp_path / CACHE_FILENAME
        data = json.loads(cache_file.read_text())
        for entry in data["entries"]["notes.txt"].values():
            entry["findings"] = []
            entry["not_read"] = "binary"
        cache_file.write_text(json.dumps(data))
        replayed = _scan(tmp_path, cache_mode="read-only")
        assert [f.reason for f in replayed.files_not_read] == [BINARY]
        assert [f.rule_id for f in _scan(tmp_path).findings] == ["email"]

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
    def test_unreadable_file_is_asked_for_again(self, tmp_path):
        """Scenario: unreadable file is asked for again"""
        locked = tmp_path / "locked.txt"
        locked.write_text("contact: jan@devries.nl\n")
        locked.chmod(0o000)
        try:
            first = _scan(tmp_path, cache_mode="auto")
        finally:
            locked.chmod(0o644)
        assert [f.reason for f in first.files_not_read] == [UNREADABLE]
        entries = json.loads((tmp_path / CACHE_FILENAME).read_text())["entries"]
        assert "locked.txt" not in entries
        second = _scan(tmp_path, cache_mode="auto")
        assert second.files_not_read == []
        assert [f.rule_id for f in second.findings] == ["email"]

    def test_file_that_became_unreadable_after_hashing_is_not_cached(self, tmp_path, monkeypatch):
        """Rule: an unreadable file is not cached"""
        from zeppelin import scanner as scanner_module

        (tmp_path / "notes.txt").write_text("contact: jan@devries.nl\n")
        monkeypatch.setattr(
            scanner_module, "_noted_files", lambda noted, context: {"notes.txt": UNREADABLE}
        )
        result = _scan(tmp_path, cache_mode="auto")
        assert [f.reason for f in result.files_not_read] == [UNREADABLE]
        entries = json.loads((tmp_path / CACHE_FILENAME).read_text())["entries"]
        assert entries == {}


def _invoke(repo: Path, *args: str):
    return CliRunner().invoke(main, ["scan", str(repo), "--no-cache", *args])


class TestTerminalReport:
    """Requirement: files-not-read-report (terminal)"""

    def test_line_in_plain_output(self, tmp_path):
        """Scenario: line in plain output"""
        run = _invoke(_repo(tmp_path / "repo"), "--non-interactive")
        lines = run.stdout.splitlines()
        assert lines[-2] == f"{NOT_READ_LINE} (--verbose lists them)"
        assert lines[-1].startswith("TLP: AMBER")
        assert "not read" not in run.stderr
        assert run.exit_code == 1

    def test_line_in_rich_output(self, tmp_path):
        """Scenario: line in rich output"""
        run = _invoke(_repo(tmp_path / "repo"))
        lines = [line.strip() for line in run.stdout.splitlines() if line.strip()]
        assert lines[-2] == f"{NOT_READ_LINE} (--verbose lists them)"
        assert lines[-1].startswith("TLP: AMBER")

    def test_nothing_printed_when_every_file_was_read(self, tmp_path):
        """Scenario: nothing printed when every file was read"""
        (tmp_path / "notes.txt").write_text("nothing to see\n")
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        for args in (["--non-interactive"], ["--non-interactive", "--verbose"], []):
            run = _invoke(tmp_path, *args)
            assert "not read" not in run.output, args
            assert "TLP: GREEN" in run.output

    def test_list_with_verbose(self, tmp_path):
        """Scenario: list with --verbose"""
        run = _invoke(_repo(tmp_path / "repo"), "--non-interactive", "--verbose")
        lines = run.stdout.splitlines()
        assert lines[-5:-1] == [
            NOT_READ_LINE,
            "  binary: assets/icon.png",
            "  binary: assets/logo.png",
            "  over the size limit: large.txt",
        ]
        assert lines[-1].startswith("TLP: AMBER")

    def test_list_with_verbose_in_rich_output(self, tmp_path):
        run = _invoke(_repo(tmp_path / "repo"), "--verbose")
        lines = [line.strip() for line in run.stdout.splitlines() if line.strip()]
        assert lines[-5:-1] == [
            NOT_READ_LINE,
            "binary: assets/icon.png",
            "binary: assets/logo.png",
            "over the size limit: large.txt",
        ]

    def test_control_characters_in_a_listed_path(self, tmp_path):
        """Scenario: control characters in a listed path"""
        name = "logo\x1b[2J\nTLP: GREEN (forged).png"
        (tmp_path / name).write_bytes(binary_samples.png())
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        for args in (["--non-interactive", "--verbose"], ["--verbose"]):
            run = _invoke(tmp_path, *args)
            assert "\x1b" not in run.stdout
            assert "binary: logo\\x1b[2J\\nTLP: GREEN (forged).png" in run.stdout
            assert not any(line.startswith("TLP: GREEN (") for line in run.stdout.splitlines())

    def test_markup_in_a_listed_path(self, tmp_path):
        (tmp_path / "closing[").mkdir()
        (tmp_path / "closing[" / "]tag.png").write_bytes(binary_samples.png())
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        run = _invoke(tmp_path, "--verbose")
        assert run.exit_code == 0, run.output
        assert "binary: closing[/]tag.png" in run.stdout

    def test_exit_code_is_unchanged(self, tmp_path):
        """Scenario: exit code is unchanged"""
        (tmp_path / "logo.png").write_bytes(binary_samples.png())
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        run = _invoke(tmp_path, "--non-interactive")
        assert "1 file not read: 1 binary (--verbose lists them)" in run.stdout
        assert "TLP: GREEN" in run.stdout
        assert run.exit_code == 0


class TestMachineOutputs:
    """Requirement: files-not-read-report (machine outputs)"""

    def test_json_output(self, tmp_path):
        """Scenario: JSON output"""
        run = _invoke(_repo(tmp_path / "repo"), "--format", "json")
        payload = json.loads(run.stdout)
        assert payload["scan_coverage"] == {
            "files_not_read": {
                "total": 3,
                "by_reason": {"binary": 2, "too_large": 1, "unreadable": 0},
                "files": [
                    {
                        "path": "assets/icon.png",
                        "reason": "binary",
                        "plugins": ["regex_pii", "infrastructure"],
                    },
                    {
                        "path": "assets/logo.png",
                        "reason": "binary",
                        "plugins": ["regex_pii", "infrastructure"],
                    },
                    {"path": "large.txt", "reason": "too_large", "plugins": ["regex_pii"]},
                ],
            }
        }
        assert "not read" not in run.stderr
        finding = next(f for f in payload["findings"] if f["rule_id"] == "email")
        assert finding["match_redacted"] == "jan***********"
        assert finding["match_length"] == 14
        assert set(finding) >= {"id", "file_path", "line_number", "plugin", "metadata"}

    def test_json_output_when_every_file_was_read(self, tmp_path):
        """Scenario: JSON output when every file was read"""
        (tmp_path / "notes.txt").write_text("nothing to see\n")
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        payload = json.loads(_invoke(tmp_path, "--format", "json").stdout)
        assert payload["scan_coverage"] == {
            "files_not_read": {
                "total": 0,
                "by_reason": {"binary": 0, "too_large": 0, "unreadable": 0},
                "files": [],
            }
        }

    def test_json_group_by_keeps_the_object(self, tmp_path):
        run = _invoke(_repo(tmp_path / "repo"), "--format", "json", "--group-by", "rule")
        assert json.loads(run.stdout)["scan_coverage"]["files_not_read"]["total"] == 3

    def test_json_path_of_a_name_that_is_not_utf8(self, tmp_path):
        name = os.fsdecode(b"logo\xe9.png")
        try:
            (tmp_path / name).write_bytes(binary_samples.png())
        except OSError:
            pytest.skip("file system refuses names that are not valid UTF-8")
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        payload = json.loads(_invoke(tmp_path, "--format", "json").stdout)
        (entry,) = payload["scan_coverage"]["files_not_read"]["files"]
        assert entry["path"] == "logo\\xe9.png"

    def test_result_json_has_counts_and_no_paths(self, tmp_path):
        """Scenario: result-json has counts and no paths"""
        repo = _repo(tmp_path / "repo")
        out = tmp_path / "summary.json"
        run = _invoke(
            repo, "--format", "result-json", "--non-interactive", "--summary-json-out", str(out)
        )
        for text in (run.stdout, out.read_text()):
            payload = json.loads(text)
            assert payload["scan_coverage"] == {
                "files_not_read": {
                    "total": 3,
                    "by_reason": {"binary": 2, "too_large": 1, "unreadable": 0},
                }
            }
            assert payload["schema_version"] == 1
            assert "logo.png" not in text and "large.txt" not in text

    def test_summary_json_out_next_to_terminal_output(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        out = tmp_path / "summary.json"
        run = _invoke(repo, "--non-interactive", "--summary-json-out", str(out))
        assert f"{NOT_READ_LINE} (--verbose lists them)" in run.stdout
        assert json.loads(out.read_text())["scan_coverage"]["files_not_read"]["total"] == 3

    def test_result_json_when_every_file_was_read(self, tmp_path):
        (tmp_path / "notes.txt").write_text("nothing to see\n")
        (tmp_path / ".zeppelin.toml").write_text(ONLY_REGEX_PII)
        payload = json.loads(_invoke(tmp_path, "--format", "result-json").stdout)
        assert payload["scan_coverage"] == {
            "files_not_read": {
                "total": 0,
                "by_reason": {"binary": 0, "too_large": 0, "unreadable": 0},
            }
        }

    def test_sarif_output(self, tmp_path):
        """Scenario: SARIF output"""
        run = _invoke(_repo(tmp_path / "repo"), "--format", "sarif")
        properties = json.loads(run.stdout)["runs"][0]["properties"]
        assert properties["tlpLevel"] == "amber"
        not_read = properties["scanCoverage"]["filesNotRead"]
        assert not_read["total"] == 3
        assert not_read["byReason"] == {"binary": 2, "too_large": 1, "unreadable": 0}
        assert not_read["files"][1] == {
            "uri": "assets/logo.png",
            "reason": "binary",
            "plugins": ["regex_pii", "infrastructure"],
        }

    @pytest.mark.parametrize("output_format", ["json", "sarif", "result-json"])
    def test_machine_formats_print_nothing_else(self, tmp_path, output_format):
        """Scenario: machine formats print nothing else"""
        run = _invoke(_repo(tmp_path / "repo"), "--format", output_format, "--verbose")
        json.loads(run.stdout)
        assert "not read" not in run.stderr
