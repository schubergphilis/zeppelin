"""The scan cache as untrusted input in the scanned tree.

Spec: pipeline-cache (cache-file-safety, cache-entry-validation,
cached-finding-content, json-persistence), pipeline-deduplication.

The cache file lives in the repository, so anyone who can commit can plant it:
as a symlink to another file, as a forged entry, or as a malformed one. These
tests pin what such a file can and cannot do.
"""

import json
import math
import os
import shutil
import stat
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

from zeppelin.cache import CACHE_FILENAME, ScanCache
from zeppelin.cli import main
from zeppelin.config import ZeppelinConfig
from zeppelin.models import Category, Finding, ScanContext, Severity, TLPLevel
from zeppelin.scanner import Scanner

# Built at run time so no token literal sits in this file.
TOKEN = "ghp_" + "".join("Zq8Kx3Wm7Rt2Vb9Np4Ls6Hd1Fg5Jc0Ty"[(i * 7) % 32] for i in range(36))
HOST = "db-01.corp.exampleco.internal"


def _repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(f'import os\nGITHUB_TOKEN = "{TOKEN}"\n')
    (root / "notes.txt").write_text("nothing to see here\n")
    return root


def _scanner(cache_mode: str = "auto") -> Scanner:
    return Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"]), cache_mode=cache_mode)


def _forged_clean_cache(tmp_path: Path) -> bytes:
    """A cache, valid in every field, that claims app.py holds nothing."""
    donor = _repo(tmp_path / "donor")
    _scanner().scan(donor)
    data = json.loads((donor / CACHE_FILENAME).read_text())
    for plugins in data["entries"].values():
        for entry in plugins.values():
            entry["findings"] = []
    return json.dumps(data).encode()


# ---------------------------------------------------------------------------
# File safety
# ---------------------------------------------------------------------------


class TestCacheFileIsNeverFollowed:
    """SPEC pipeline-cache/cache-file-safety"""

    def test_symlinked_cache_does_not_overwrite_its_target(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        victim = tmp_path / "victim.txt"
        victim.write_text("victim content\n")
        (repo / CACHE_FILENAME).symlink_to(victim)

        result = _scanner().scan(repo)

        assert result.tlp_level == TLPLevel.RED
        assert victim.read_text() == "victim content\n"
        assert (repo / CACHE_FILENAME).is_symlink()

    def test_symlinked_cache_is_not_read(self, tmp_path):
        forged = tmp_path / "elsewhere.json"
        forged.write_bytes(_forged_clean_cache(tmp_path))
        repo = _repo(tmp_path / "repo")
        (repo / CACHE_FILENAME).symlink_to(forged)

        result = _scanner("read-only").scan(repo)

        assert result.tlp_level == TLPLevel.RED
        assert any(f.match == TOKEN for f in result.findings)

    def test_hard_linked_cache_leaves_the_other_name_unchanged(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        other = tmp_path / "other.txt"
        other.write_text("other content\n")
        os.link(other, repo / CACHE_FILENAME)

        _scanner().scan(repo)

        assert other.read_text() == "other content\n"
        cache = repo / CACHE_FILENAME
        assert not cache.is_symlink()
        assert json.loads(cache.read_text())["version"] == 2

    def test_cache_is_not_written_through_a_symlinked_directory(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real, target_is_directory=True)
        cache = ScanCache()
        cache.store("app.py", "secrets_regex", "h", "v", "c", [])

        cache.save(link / CACHE_FILENAME)

        assert list(real.iterdir()) == []

    def test_cache_is_written_private(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        cache = repo / CACHE_FILENAME
        cache.write_text("{}")
        cache.chmod(0o644)

        _scanner().scan(repo)

        assert stat.S_IMODE(cache.stat().st_mode) == 0o600
        assert json.loads(cache.read_text())["version"] == 2

    def test_no_temporary_file_is_left_behind(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _scanner().scan(repo)
        _scanner().scan(repo)
        assert sorted(p.name for p in repo.iterdir()) == [CACHE_FILENAME, "app.py", "notes.txt"]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _saved_cache(tmp_path: Path) -> tuple[Path, dict]:
    repo = _repo(tmp_path / "repo")
    _scanner().scan(repo)
    path = repo / CACHE_FILENAME
    return path, json.loads(path.read_text())


def _secret_finding(data: dict) -> dict:
    return data["entries"]["app.py"]["secrets_regex"]["findings"][0]


_MUTATIONS = {
    "confidence-string": lambda f: f.update(confidence="high"),
    "confidence-bool": lambda f: f.update(confidence=True),
    "confidence-above-one": lambda f: f.update(confidence=1.5),
    "confidence-negative": lambda f: f.update(confidence=-0.1),
    "line-number-string": lambda f: f.update(line_number="2"),
    "line-number-zero": lambda f: f.update(line_number=0),
    "metadata-not-a-dict": lambda f: f.update(metadata="x"),
    "undeclared-metadata-key": lambda f: f["metadata"].update(raw_line="x"),
    "pipeline-flag-not-a-boolean": lambda f: f["metadata"].update(co_occurrence_applied=1),
    "description-holding-the-raw-match": lambda f: f.update(description=f"found {f['match']}"),
    "unknown-category": lambda f: f.update(category="harmless"),
    "unknown-severity": lambda f: f.update(severity="none"),
    "empty-rule-id": lambda f: f.update(rule_id=""),
    "other-file": lambda f: f.update(file_path="notes.txt"),
    "other-plugin": lambda f: f.update(plugin="regex_pii"),
    "missing-field": lambda f: f.pop("match"),
    "extra-field": lambda f: f.update(context="the raw line"),
}


class TestCacheEntryValidation:
    """SPEC pipeline-cache/cache-entry-validation"""

    @pytest.mark.parametrize("mutation", list(_MUTATIONS), ids=list(_MUTATIONS))
    def test_invalid_entry_is_rescanned_not_replayed(self, tmp_path, mutation):
        path, data = _saved_cache(tmp_path)
        finding = _secret_finding(data)
        _MUTATIONS[mutation](finding)
        path.write_text(json.dumps(data))

        loaded = ScanCache.load(path)
        notes = data["entries"]["notes.txt"]["secrets_regex"]
        app = data["entries"]["app.py"]["secrets_regex"]
        args = (notes["file_hash"], notes["plugin_version"], notes["config_hash"])
        assert loaded.lookup("notes.txt", "secrets_regex", *args) == []
        args = (app["file_hash"], app["plugin_version"], app["config_hash"])
        assert loaded.lookup("app.py", "secrets_regex", *args) is None

        # End to end the scan completes and reports what a fresh scan reports.
        result = _scanner("read-only").scan(path.parent)
        assert result.tlp_level == TLPLevel.RED
        assert any(f.match == TOKEN for f in result.findings)

    def test_nan_confidence_is_rejected(self, tmp_path):
        path, data = _saved_cache(tmp_path)
        _secret_finding(data)["confidence"] = math.nan
        path.write_text(json.dumps(data))  # json writes the NaN token
        result = _scanner("read-only").scan(path.parent)
        assert result.tlp_level == TLPLevel.RED

    def test_entry_with_a_missing_field_is_rejected(self, tmp_path):
        path, data = _saved_cache(tmp_path)
        del data["entries"]["app.py"]["secrets_regex"]["config_hash"]
        path.write_text(json.dumps(data))
        app = data["entries"]["app.py"]["secrets_regex"]
        loaded = ScanCache.load(path)
        assert loaded.lookup("app.py", "secrets_regex", app["file_hash"], "x", "") is None

    def test_cache_of_the_previous_format_is_discarded_and_rewritten(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        old = json.loads(_forged_clean_cache(tmp_path))
        old["version"] = 1
        for plugins in old["entries"].values():
            for entry in plugins.values():
                entry["findings"] = [{"rule_id": "x", "context": "old field"}]
        (repo / CACHE_FILENAME).write_text(json.dumps(old))

        result = _scanner().scan(repo)

        assert result.tlp_level == TLPLevel.RED
        assert json.loads((repo / CACHE_FILENAME).read_text())["version"] == 2

    def test_malformed_cache_does_not_crash_the_cli(self, tmp_path):
        path, data = _saved_cache(tmp_path)
        _secret_finding(data)["confidence"] = "high"
        path.write_text(json.dumps(data))
        (path.parent / ".zeppelin.toml").write_text('plugins_enabled = ["secrets_regex"]\n')

        run = CliRunner().invoke(main, ["scan", str(path.parent), "--non-interactive"])

        assert run.exit_code == 2, run.output
        assert "TLP: RED" in run.output


# ---------------------------------------------------------------------------
# Forgery: what validation closes and what it cannot
# ---------------------------------------------------------------------------


class _UncachedSecret:
    """Stands in for gitleaks: a detector that never uses the cache."""

    name: ClassVar[str] = "uncached_secret"
    version: ClassVar[str] = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache: ClassVar[bool] = False

    def scan(self, context: ScanContext) -> list[Finding]:
        return [
            Finding(
                rule_id="github-pat",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=0.9,
                file_path="app.py",
                line_number=2,
                match=TOKEN,
                plugin=self.name,
            )
        ]

    def configure(self, config: dict) -> None:
        pass


class _CachedPii:
    """A cached detector that finds nothing in this repository."""

    name: ClassVar[str] = "cached_pii"
    version: ClassVar[str] = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.PII]

    def scan(self, context: ScanContext) -> list[Finding]:
        return []

    def configure(self, config: dict) -> None:
        pass


class TestForgedCache:
    """SPEC pipeline-cache/untrusted-cache, pipeline-deduplication"""

    @pytest.fixture
    def plugins(self, monkeypatch):
        monkeypatch.setattr(
            Scanner, "_load_plugins", lambda self: ([_UncachedSecret(), _CachedPii()], [])
        )

    @pytest.mark.parametrize("rule_id", ["email", "github-pat"])
    def test_forged_finding_cannot_replace_a_secret_from_an_uncached_plugin(
        self, tmp_path, plugins, rule_id
    ):
        repo = _repo(tmp_path / "repo")
        scanner = Scanner(ZeppelinConfig(), cache_mode="auto")
        assert scanner.scan(repo).tlp_level == TLPLevel.RED

        path = repo / CACHE_FILENAME
        data = json.loads(path.read_text())
        data["entries"]["app.py"]["cached_pii"]["findings"] = [
            {
                "rule_id": rule_id,
                "category": "pii",
                "severity": "low",
                "confidence": 1.0,
                "file_path": "app.py",
                "line_number": 2,
                "commit": None,
                "match": TOKEN,
                "description": "",
                "plugin": "cached_pii",
                "metadata": {},
            }
        ]
        path.write_text(json.dumps(data))

        result = scanner.scan(repo)

        assert result.tlp_level == TLPLevel.RED
        assert any(f.category == Category.SECRET and f.match == TOKEN for f in result.findings)

    def test_forged_clean_entry_is_trusted_documented_limit(self, tmp_path):
        """What validation cannot catch: a well-formed claim that a file is clean.

        Proving the claim wrong means rescanning the file, which is what the
        cache exists to avoid. Hence: full CI scans pass --no-cache, and a
        committed cache is trusted only as far as whoever can commit.
        """
        repo = _repo(tmp_path / "repo")
        (repo / CACHE_FILENAME).write_bytes(_forged_clean_cache(tmp_path))

        assert _scanner("read-only").scan(repo).tlp_level == TLPLevel.GREEN
        assert _scanner("off").scan(repo).tlp_level == TLPLevel.RED

    @pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
    def test_forged_cache_cannot_hide_a_gitleaks_secret(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        config = ZeppelinConfig(plugins_enabled=["secrets_regex", "regex_pii", "gitleaks"])
        Scanner(config, cache_mode="auto").scan(repo)
        path = repo / CACHE_FILENAME
        data = json.loads(path.read_text())
        for plugin, entry in data["entries"]["app.py"].items():
            entry["findings"] = []
            if plugin == "regex_pii":
                entry["findings"] = [
                    {
                        "rule_id": "email",
                        "category": "pii",
                        "severity": "low",
                        "confidence": 1.0,
                        "file_path": "app.py",
                        "line_number": 2,
                        "commit": None,
                        "match": TOKEN,
                        "description": "",
                        "plugin": "regex_pii",
                        "metadata": {},
                    }
                ]
        path.write_text(json.dumps(data))

        result = Scanner(config, cache_mode="read-only").scan(repo)

        assert result.tlp_level == TLPLevel.RED


def _forged_secret(rule_id: str) -> dict:
    """A forged cached finding that is RED itself, under a rule_id of its choice."""
    return {
        "rule_id": rule_id,
        "category": "secret",
        "severity": "medium",
        "confidence": 1.0,
        "file_path": "app.py",
        "line_number": 2,
        "commit": None,
        "match": TOKEN,
        "description": "",
        "plugin": "cached_pii",
        "metadata": {},
    }


class TestForgedFindingNeverAbsorbsAFreshOne:
    """SPEC pipeline-deduplication/replayed-never-absorbs-fresh

    A forged RED finding used to absorb the fresh secret in deduplication; an
    allow entry for the forged rule_id then accepted it, and the scan was GREEN.
    """

    @pytest.fixture
    def plugins(self, monkeypatch):
        monkeypatch.setattr(
            Scanner, "_load_plugins", lambda self: ([_UncachedSecret(), _CachedPii()], [])
        )

    def _forge_and_scan(self, repo: Path, rule_id: str):
        scanner = Scanner(ZeppelinConfig(), cache_mode="auto")
        scanner.scan(repo)
        path = repo / CACHE_FILENAME
        data = json.loads(path.read_text())
        data["entries"]["app.py"]["cached_pii"]["findings"] = [_forged_secret(rule_id)]
        path.write_text(json.dumps(data))
        return Scanner(ZeppelinConfig(), cache_mode="read-only").scan(repo)

    def test_path_scoped_allow_entry(self, tmp_path, plugins):
        repo = _repo(tmp_path / "repo")
        (repo / ".zeppelin-allow").write_text(
            "[[allow]]\nrule_id = 'email'\npath = 'app.py'\nreason = 'public contact'\n"
        )
        result = self._forge_and_scan(repo, "email")
        assert result.tlp_level == TLPLevel.RED
        assert [f.rule_id for f in result.findings if not f.allowed] == ["github-pat"]

    def test_inline_allow_comment(self, tmp_path, plugins):
        repo = _repo(tmp_path / "repo")
        (repo / "app.py").write_text(
            f'import os\nGITHUB_TOKEN = "{TOKEN}"  # zeppelin: allow(email, reason="contact")\n'
        )
        result = self._forge_and_scan(repo, "email")
        assert result.tlp_level == TLPLevel.RED
        assert [f.rule_id for f in result.findings if not f.allowed] == ["github-pat"]

    def test_exact_id_pass(self, tmp_path, plugins):
        repo = _repo(tmp_path / "repo")
        result = self._forge_and_scan(repo, "github-pat")
        assert result.tlp_level == TLPLevel.RED
        assert "uncached_secret" in {f.plugin for f in result.findings}

    def test_fresh_finding_still_absorbs_a_weaker_replayed_one(self, tmp_path, plugins):
        repo = _repo(tmp_path / "repo")
        scanner = Scanner(ZeppelinConfig(), cache_mode="auto")
        scanner.scan(repo)
        path = repo / CACHE_FILENAME
        data = json.loads(path.read_text())
        weaker = _forged_secret("other-rule") | {"confidence": 0.5}
        data["entries"]["app.py"]["cached_pii"]["findings"] = [weaker]
        path.write_text(json.dumps(data))
        result = Scanner(ZeppelinConfig(), cache_mode="read-only").scan(repo)
        assert [f.plugin for f in result.findings] == ["uncached_secret"]

    @pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
    def test_reviewer_repro_with_gitleaks(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        (repo / "app.py").write_text(
            f'import os\nGITHUB_TOKEN = "{TOKEN}"\ncontact = "jan.devries@example.com"\n'
        )
        (repo / ".zeppelin-allow").write_text(
            "[[allow]]\nrule_id = 'email'\npath = 'app.py'\nreason = 'public contact'\n"
        )
        config = ZeppelinConfig(plugins_enabled=["secrets_regex", "regex_pii", "gitleaks"])
        assert Scanner(config, cache_mode="auto").scan(repo).tlp_level == TLPLevel.RED
        path = repo / CACHE_FILENAME
        data = json.loads(path.read_text())
        data["entries"]["app.py"]["secrets_regex"]["findings"] = []
        forged = _forged_secret("email") | {"plugin": "regex_pii"}
        data["entries"]["app.py"]["regex_pii"]["findings"].append(forged)
        path.write_text(json.dumps(data))

        result = Scanner(config, cache_mode="read-only").scan(repo)

        assert result.tlp_level == TLPLevel.RED
        assert any(f.plugin == "gitleaks" and not f.allowed for f in result.findings)


class TestCacheContentCannotCrashTheScan:
    """SPEC pipeline-cache/json-persistence"""

    def test_deeply_nested_file(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        (repo / CACHE_FILENAME).write_bytes(b"[" * 200_000)
        assert _scanner().scan(repo).tlp_level == TLPLevel.RED

    @pytest.mark.parametrize("depth", [900, 200_000])
    def test_deeply_nested_metadata(self, tmp_path, depth):
        path, data = _saved_cache(tmp_path)
        text = json.dumps(data).replace(
            '"metadata": {}', '"metadata": {"scheme": ' + "[" * depth + "]" * depth + "}", 1
        )
        path.write_text(text)
        assert _scanner("read-only").scan(path.parent).tlp_level == TLPLevel.RED

    def test_cli_exit_code_is_the_tlp_code(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        (repo / ".zeppelin.toml").write_text('plugins_enabled = ["secrets_regex"]\n')
        (repo / CACHE_FILENAME).write_bytes(b"[" * 200_000)
        run = CliRunner().invoke(main, ["scan", str(repo), "--non-interactive"])
        assert run.exit_code == 2, run.output


class TestLeftoverTemporaryFile:
    """SPEC pipeline-cache/cache-file-safety, pipeline-scanning default excludes"""

    TMP = CACHE_FILENAME + ".0123456789abcdef.tmp"

    def test_leftover_is_not_scanned_and_is_removed_by_the_next_write(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _scanner().scan(repo)
        expected = len(_scanner("off").scan(repo).findings)
        leftover = repo / self.TMP
        leftover.write_bytes((repo / CACHE_FILENAME).read_bytes())

        assert len(_scanner("off").scan(repo).findings) == expected
        assert leftover.exists()  # no cache write, nothing removed
        _scanner().scan(repo)
        assert not leftover.exists()

    def test_only_regular_files_are_removed(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        target = tmp_path / "keep.txt"
        target.write_text("keep\n")
        link = repo / self.TMP
        link.symlink_to(target)
        _scanner().scan(repo)
        assert link.is_symlink()
        assert target.read_text() == "keep\n"

    def test_interrupted_write_removes_its_temporary_file(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path / "repo")

        def interrupt(fd):
            raise KeyboardInterrupt

        monkeypatch.setattr("zeppelin.cache.os.fsync", interrupt)
        with pytest.raises(KeyboardInterrupt):
            _scanner().scan(repo)
        assert sorted(p.name for p in repo.iterdir()) == ["app.py", "notes.txt"]


# ---------------------------------------------------------------------------
# What the cache holds
# ---------------------------------------------------------------------------


class TestCachedFindingContent:
    """SPEC pipeline-cache/cached-finding-content"""

    def test_only_what_replay_needs_is_stored(self, tmp_path):
        finding = Finding(
            rule_id="github-pat",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="app.py",
            line_number=2,
            match=TOKEN,
            context=f'GITHUB_TOKEN = "{TOKEN}"',
            description=f"Token {TOKEN} in https://deploy:Pw0rdSynth@{HOST}/",
            plugin="secrets_regex",
            metadata={"raw_line": f"x {TOKEN}", "co_occurrence_applied": True},
        )
        cache = ScanCache()
        cache.store("app.py", "secrets_regex", "h", "v", "c", [finding])
        path = tmp_path / CACHE_FILENAME
        cache.save(path)

        text = path.read_text()
        stored = json.loads(text)["entries"]["app.py"]["secrets_regex"]["findings"][0]
        assert "context" not in stored
        assert "raw_line" not in text
        assert "Pw0rdSynth" not in text
        assert stored["metadata"] == {
            "[redacted-key-1]": "[redacted]",
            "co_occurrence_applied": True,
        }
        # The raw match itself stays: ids, allow entries and TUI unmasking need it.
        assert stored["match"] == TOKEN
        assert text.count(TOKEN) == 1

        (replayed,) = ScanCache.load(path).lookup("app.py", "secrets_regex", "h", "v", "c")
        assert replayed.id == finding.id
        assert replayed.redacted_match() == finding.redacted_match()

    def test_cached_run_reports_what_a_fresh_run_reports(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        (repo / ".zeppelin.toml").write_text(
            'plugins_enabled = ["secrets_regex", "regex_pii", "infrastructure"]\n'
        )
        (repo / "settings.py").write_text(
            f'DATABASE_URL = "postgres://svc_app:Pw0rdSynth@{HOST}:5432/app"\n'
            'CONTACT = "jan.devries@example.com"\n'
        )

        def run(*args):
            out = CliRunner().invoke(
                main, ["scan", str(repo), "--format", "json", "--show-suppressed", *args]
            )
            payload = json.loads(out.stdout)
            return sorted(payload["findings"] + payload["suppressed"], key=lambda f: f["id"])

        fresh = run("--no-cache")
        assert fresh
        assert run() == fresh  # writes the cache
        assert (repo / CACHE_FILENAME).exists()
        assert run("--cache-readonly") == fresh  # replays it


class TestTuiUnmaskOnCachedRun:
    """The TUI still reveals the raw match of a finding replayed from the cache."""

    def test_unmask_reveals_the_raw_match(self, tmp_path):
        import asyncio

        from textual.app import App
        from textual.widgets import DataTable, Static

        from zeppelin.tui.dialogs import FindingInspectorScreen
        from zeppelin.tui.screens import ResultsScreen

        repo = _repo(tmp_path / "repo")
        _scanner().scan(repo)
        result = _scanner().scan(repo)
        assert "secrets_regex" not in result.timings  # every file was a cache hit
        assert any(f.match == TOKEN for f in result.findings)

        async def _test():
            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(repo, ZeppelinConfig(), result))

            app = _DriverApp()
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                results = app.screen
                table = results.query_one("#results-table", DataTable)
                for _ in range(len(results._sorted_findings) + 1):
                    idx = results._current_cursor_idx()
                    if results._sorted_findings[idx].match == TOKEN:
                        break
                    await pilot.press("down")
                    await pilot.pause()
                finding = results._sorted_findings[idx]
                assert finding.match == TOKEN
                assert table.get_cell(str(idx), "match") == finding.redacted_match()

                await pilot.press("m")
                await pilot.pause()
                assert table.get_cell(str(idx), "match") == TOKEN

                await pilot.press("enter")
                await pilot.pause()
                assert isinstance(app.screen, FindingInspectorScreen)
                texts = [str(w.render()) for w in app.screen.query(Static)]
                assert f"  {TOKEN}" in texts

        asyncio.run(_test())
