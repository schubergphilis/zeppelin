"""Symbolic links are never followed when reading the scanned tree.

Spec: openspec/specs/pipeline-scanning/spec.md (symlinks-not-followed)
      openspec/specs/performance/spec.md (pruned-file-discovery)
      openspec/specs/cli-interface/spec.md (symlink-path-arguments)
      openspec/specs/shared-fileutil/spec.md (no-follow-reading)
"""

import dataclasses
import hashlib
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from zeppelin.allowlist import _check_inline_comment
from zeppelin.cache import CACHE_FILENAME, compute_file_hash
from zeppelin.cli import main
from zeppelin.config import ZeppelinConfig, symlink_on_named_path
from zeppelin.models import Category, Finding, Severity, TLPLevel
from zeppelin.scanner import Scanner, SymlinkRefusedError

# Assembled at run time so this file itself holds no scannable key.
_KEY = "AKIA" + "Z7Q3XNPLM4KTRW2B"
_SECRET_LINE = f'aws_access_key_id = "{_KEY}"\n'


class _Recorder:
    """Records the file set each scan hands to the plugins."""

    name = "symlink_scan_set_recorder"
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
    from zeppelin.plugins.base import registry

    _Recorder.seen = []
    registry.register(_Recorder, default_enabled=False)
    try:
        yield _Recorder.seen
    finally:
        registry._plugins.pop(_Recorder.name, None)


def _recorder() -> Scanner:
    return Scanner(ZeppelinConfig(plugins_enabled=[_Recorder.name]), cache_mode="off")


def _secrets() -> Scanner:
    return Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"]), cache_mode="off")


@pytest.fixture
def layout(tmp_path: Path) -> tuple[Path, Path]:
    """A repository next to a directory outside it that holds a secret."""
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "creds.txt").write_text(_SECRET_LINE)
    (outside / "dir" / "more.txt").write_text(_SECRET_LINE)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('hello')\n")
    return repo, outside


class TestDiscovery:
    def test_symlink_to_a_file_outside_the_repository_is_not_read(self, layout):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")

        result = _secrets().scan(repo)

        assert result.findings == []
        assert result.tlp_level == TLPLevel.GREEN

    def test_same_secret_in_a_regular_file_is_still_found(self, layout):
        repo, _ = layout
        (repo / "notes.txt").write_text(_SECRET_LINE)

        result = _secrets().scan(repo)

        assert {f.file_path for f in result.findings} == {"notes.txt"}
        assert result.tlp_level == TLPLevel.RED

    def test_symlink_to_git_config_does_not_bypass_the_git_exclude(self, layout, scan_set):
        repo, _ = layout
        (repo / ".git").mkdir()
        (repo / ".git" / "config").write_text(_SECRET_LINE)
        (repo / "gitcfg").symlink_to(".git/config")

        _recorder().scan(repo)

        assert scan_set[-1] == [Path("src/app.py")]

    def test_symlinked_directory_is_not_walked(self, layout, scan_set):
        repo, outside = layout
        (repo / "linked").symlink_to(outside / "dir", target_is_directory=True)

        _recorder().scan(repo)

        assert scan_set[-1] == [Path("src/app.py")]

    def test_symlink_to_a_file_inside_the_repository_is_scanned_once_by_its_real_path(
        self, layout, scan_set
    ):
        repo, _ = layout
        (repo / "alias.py").symlink_to("src/app.py")

        _recorder().scan(repo)

        assert scan_set[-1] == [Path("src/app.py")]

    def test_broken_looping_and_special_links_do_not_break_the_scan(self, layout, scan_set):
        repo, _ = layout
        (repo / "dangling").symlink_to(repo / "missing")
        (repo / "loop_a").symlink_to("loop_b")
        (repo / "loop_b").symlink_to("loop_a")
        (repo / "self").symlink_to("self")
        if Path("/dev/null").exists():
            (repo / "null").symlink_to("/dev/null")
        if hasattr(os, "mkfifo"):
            os.mkfifo(repo / "pipe")
            (repo / "pipe_link").symlink_to("pipe")
        (repo / "dirloop").symlink_to(repo, target_is_directory=True)

        result = _recorder().scan(repo)

        assert scan_set[-1] == [Path("src/app.py")]
        assert result.tlp_level == TLPLevel.GREEN

    def test_skipped_links_are_logged_at_debug_level_only(self, layout, scan_set, caplog):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        (repo / "linked").symlink_to(outside / "dir", target_is_directory=True)

        with caplog.at_level(logging.DEBUG, logger="zeppelin.scanner"):
            _recorder().scan(repo)

        skipped = [r for r in caplog.records if "Skipping symbolic link" in r.getMessage()]
        assert sorted(r.getMessage() for r in skipped) == [
            "Skipping symbolic link: linked",
            "Skipping symbolic link: notes.txt",
        ]
        assert all(r.levelno == logging.DEBUG for r in skipped)

    def test_link_inside_an_excluded_tree_is_not_logged(self, layout, scan_set, caplog):
        repo, outside = layout
        (repo / "node_modules").mkdir()
        (repo / "node_modules" / "creds.txt").symlink_to(outside / "creds.txt")

        with caplog.at_level(logging.DEBUG, logger="zeppelin.scanner"):
            _recorder().scan(repo)

        assert "Skipping symbolic link" not in caplog.text

    def test_scan_root_that_is_a_symlink_to_a_directory_still_works(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "notes.txt").write_text(_SECRET_LINE)
        root_link = tmp_path / "root_link"
        root_link.symlink_to(repo, target_is_directory=True)

        result = _secrets().scan(root_link)

        assert {f.file_path for f in result.findings} == {"notes.txt"}


class TestDiffMode:
    def test_symlink_to_a_regular_file_is_dropped(self, layout, scan_set):
        repo, outside = layout
        (repo / "other.txt").symlink_to(outside / "creds.txt")

        _recorder().scan(repo, changed_files=[Path("src/app.py"), Path("other.txt")])

        assert scan_set[-1] == [Path("src/app.py")]

    def test_file_behind_a_symlinked_directory_is_dropped(self, layout, scan_set):
        repo, outside = layout
        (repo / "linked").symlink_to(outside / "dir", target_is_directory=True)

        _recorder().scan(repo, changed_files=[Path("src/app.py"), Path("linked/more.txt")])

        assert scan_set[-1] == [Path("src/app.py")]

    def test_secret_behind_a_link_is_not_reported(self, layout):
        repo, outside = layout
        (repo / "other.txt").symlink_to(outside / "creds.txt")

        result = _secrets().scan(repo, changed_files=[Path("other.txt")])

        assert result.findings == []


class TestNamedTargets:
    def test_symlink_named_as_the_scan_root_is_not_followed(self, layout, caplog):
        repo, outside = layout
        link = repo / "notes.txt"
        link.symlink_to(outside / "creds.txt")

        with pytest.raises(SymlinkRefusedError, match=r"notes\.txt: it is or is reached through"):
            Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"])).scan(link)

        assert not (outside / CACHE_FILENAME).exists(), "no cache written next to the target"
        assert not (repo / CACHE_FILENAME).exists()

    def test_every_target_refused_raises_instead_of_reporting_green(self, layout, scan_set):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        (repo / "alias.py").symlink_to("src/app.py")

        with pytest.raises(SymlinkRefusedError, match="every target"):
            _recorder().scan(repo, targets=[repo / "notes.txt", repo / "alias.py"])

        assert scan_set == [], "no plugin ran"

    def test_symlink_in_a_target_list_is_not_followed(self, layout, scan_set, caplog):
        repo, _ = layout
        (repo / "alias.py").symlink_to("src/app.py")
        (repo / "README.md").write_text("readme\n")

        with caplog.at_level(logging.WARNING, logger="zeppelin.scanner"):
            _recorder().scan(repo, targets=[repo / "README.md", repo / "alias.py"])

        assert scan_set[-1] == [Path("README.md")]
        assert "alias.py: it is or is reached through a symbolic link" in caplog.text

    def test_symlink_to_a_directory_in_a_target_list_is_walked(self, layout, scan_set):
        repo, _ = layout
        (repo / "README.md").write_text("readme\n")
        (repo / "code").symlink_to("src", target_is_directory=True)

        _recorder().scan(repo, targets=[repo / "README.md", repo / "code"])

        assert scan_set[-1] == [Path("README.md"), Path("src/app.py")]


class TestRereads:
    def test_inline_allow_check_does_not_read_through_a_symlink(self, tmp_path):
        target = tmp_path / "real.py"
        target.write_text("x = 1  # zeppelin:allow(aws-access-key-id)\n")
        (tmp_path / "link.py").symlink_to(target)
        finding = Finding(
            plugin="secrets_regex",
            rule_id="aws-access-key-id",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="link.py",
            line_number=1,
            match="AKIAEXAMPLE",
        )

        assert _check_inline_comment(finding, tmp_path) is None
        assert _check_inline_comment(dataclasses.replace(finding, file_path="real.py"), tmp_path)

    def test_tui_source_context_does_not_read_through_a_symlink(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        (tmp_path / "real.txt").write_text("line one\nline two\n")
        (tmp_path / "link.txt").symlink_to("real.txt")

        assert _read_source_context(tmp_path, "link.txt", 1) == []
        assert _read_source_context(tmp_path, "real.txt", 1)


class TestCommandLine:
    @pytest.fixture
    def runner(self):
        return CliRunner()

    def _scan(self, runner: CliRunner, *args: str):
        return runner.invoke(
            main,
            [
                "scan",
                *args,
                "--no-cache",
                "--non-interactive",
                "--enable-plugin",
                "secrets_regex",
                "--disable-plugin",
                "gitleaks",
            ],
        )

    def test_full_scan_does_not_report_a_secret_outside_the_repository(self, layout, runner):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")

        result = self._scan(runner, str(repo))

        assert result.exit_code == 0, result.output
        assert "TLP: GREEN" in result.stdout

    def test_symlink_as_the_only_path_exits_255(self, layout, runner):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")

        result = self._scan(runner, str(repo / "notes.txt"))

        assert result.exit_code == 255
        assert "not scanning" in result.stderr
        assert "Error: nothing to scan" in result.stderr
        assert "creds.txt" not in result.stdout

    def test_symlink_among_paths_is_skipped_with_a_warning(self, layout, runner):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        (repo / "plain.txt").write_text(_SECRET_LINE)

        result = self._scan(runner, str(repo / "notes.txt"), str(repo / "plain.txt"))

        assert result.exit_code == 2, result.output
        assert "TLP: RED" in result.stdout
        assert "not scanning" in result.stderr
        assert "plain.txt" in result.stdout
        assert "creds.txt" not in result.stdout

    def test_symlink_to_a_directory_as_the_scan_root_works(self, tmp_path, runner):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "plain.txt").write_text(_SECRET_LINE)
        (tmp_path / "root_link").symlink_to(repo, target_is_directory=True)

        result = self._scan(runner, str(tmp_path / "root_link"))

        assert result.exit_code == 2, result.output
        assert "TLP: RED" in result.stdout
        assert "plain.txt" in result.stdout

    @pytest.mark.skipif(
        subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
        reason="git is not installed",
    )
    def test_changed_since_does_not_read_a_committed_symlink(self, layout, runner, monkeypatch):
        repo, outside = layout

        def git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@e.test")
        git("config", "user.name", "Test")
        git("config", "commit.gpgsign", "false")
        git("add", "-A")
        git("commit", "-q", "-m", "init")
        git("checkout", "-q", "-b", "feature")
        (repo / "other.txt").symlink_to(outside / "creds.txt")
        git("add", "other.txt")
        git("commit", "-q", "-m", "link")
        monkeypatch.chdir(repo)

        result = runner.invoke(
            main,
            [
                "scan",
                ".",
                "--changed-since",
                "main",
                "--non-interactive",
                "--enable-plugin",
                "secrets_regex",
                "--disable-plugin",
                "gitleaks",
            ],
        )

        assert result.exit_code == 0, result.output
        assert "TLP: GREEN" in result.stdout


@pytest.fixture
def marked(layout: tuple[Path, Path]) -> tuple[Path, Path]:
    """The layout with a project marker, so links inside ``repo`` are repository content."""
    repo, outside = layout
    (repo / ".zeppelin.toml").write_text("")
    (repo / "linked").symlink_to(outside / "dir", target_is_directory=True)
    return repo, outside


class TestNamedFileBehindALink:
    def test_file_behind_a_linked_directory_in_a_project_is_refused(self, marked):
        repo, _ = marked
        assert symlink_on_named_path(repo / "linked" / "more.txt") == repo / "linked"

    def test_dotdot_through_a_link_is_judged_where_it_leads(self, marked):
        repo, _ = marked
        assert symlink_on_named_path(repo / "linked" / ".." / "creds.txt") == repo / "linked"

    def test_regular_file_in_a_project_is_accepted(self, marked):
        repo, _ = marked
        assert symlink_on_named_path(repo / "src" / "app.py") is None

    def test_operator_link_to_the_project_outside_any_project_is_followed(self, marked, tmp_path):
        repo, _ = marked
        (tmp_path / "checkout").symlink_to(repo, target_is_directory=True)
        assert symlink_on_named_path(tmp_path / "checkout" / "src" / "app.py") is None

    def test_operator_link_chained_into_a_repository_link_is_refused(self, marked, tmp_path):
        repo, _ = marked
        (tmp_path / "shortcut").symlink_to(repo / "linked", target_is_directory=True)
        assert symlink_on_named_path(tmp_path / "shortcut" / "more.txt") == repo / "linked"

    def test_link_loop_on_the_way_is_refused(self, tmp_path):
        (tmp_path / "a").symlink_to("b")
        (tmp_path / "b").symlink_to("a")
        assert symlink_on_named_path(tmp_path / "a" / "x.txt") is not None

    def test_scanner_does_not_read_a_file_behind_a_linked_directory(self, marked):
        repo, _ = marked
        with pytest.raises(SymlinkRefusedError, match="symbolic link"):
            _secrets().scan(repo / "linked" / "more.txt")

    def test_cli_refuses_a_file_behind_a_linked_directory(self, marked):
        repo, _ = marked
        result = CliRunner().invoke(
            main,
            ["scan", str(repo / "linked" / "more.txt"), "--no-cache", "--non-interactive"],
        )
        assert result.exit_code == 255, result.output
        assert "goes through the symbolic link" in result.stderr
        assert "TLP" not in result.stdout


class TestInteractive:
    @pytest.mark.parametrize("command", ["interactive", "ui"])
    @pytest.mark.parametrize("named", ["notes.txt", "linked/more.txt"])
    def test_named_link_exits_255_before_the_app_starts(self, marked, command, named):
        pytest.importorskip("textual")
        repo, outside = marked
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        with patch("zeppelin.tui.app.ZeppelinApp") as app:
            result = CliRunner().invoke(main, [command, str(repo / named)])
        assert result.exit_code == 255, result.output
        assert "not scanning" in result.stderr
        app.assert_not_called()

    def test_symlinked_directory_still_starts_the_app(self, marked, tmp_path):
        pytest.importorskip("textual")
        repo, _ = marked
        (tmp_path / "checkout").symlink_to(repo, target_is_directory=True)
        with patch("zeppelin.tui.app.ZeppelinApp") as app:
            app.return_value._pending_crash = None
            result = CliRunner().invoke(main, ["interactive", str(tmp_path / "checkout")])
        assert result.exit_code == 0, result.output
        app.assert_called_once()


class TestCacheHash:
    def test_hash_is_not_computed_through_a_link(self, layout):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        assert compute_file_hash(repo, Path("notes.txt")) is None
        assert compute_file_hash(repo, Path("src/app.py")) is not None

    def test_file_swapped_for_a_link_after_discovery_is_not_hashed(self, layout):
        repo, outside = layout
        (repo / "notes.txt").symlink_to(outside / "creds.txt")
        outside_hash = hashlib.sha256((outside / "creds.txt").read_bytes()).hexdigest()

        def discover(self, root, start=None, own_excluded=None):
            return [Path("notes.txt"), Path("src/app.py")]

        with patch.object(Scanner, "_discover_files", discover):
            Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"]), cache_mode="auto").scan(
                repo
            )

        text = (repo / CACHE_FILENAME).read_text()
        assert outside_hash not in text
        assert "notes.txt" not in json.loads(text).get("entries", {})


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


class TestNamedDirectoryLink:
    def test_directory_link_inside_a_project_is_refused(self, marked):
        repo, _ = marked
        assert symlink_on_named_path(repo / "linked") == repo / "linked"

    def test_directory_reached_through_a_project_link_is_refused(self, marked):
        repo, outside = marked
        (outside / "dir" / "sub").mkdir()
        assert symlink_on_named_path(repo / "linked" / "sub") == repo / "linked"

    def test_operator_link_to_a_repository_directory_is_followed(self, marked, tmp_path):
        repo, _ = marked
        (tmp_path / "checkout").symlink_to(repo, target_is_directory=True)
        assert symlink_on_named_path(tmp_path / "checkout") is None
        assert symlink_on_named_path(tmp_path / "checkout" / "src") is None

    def test_scanner_does_not_walk_a_project_directory_link(self, marked):
        repo, _ = marked
        with pytest.raises(SymlinkRefusedError):
            Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"])).scan(repo / "linked")
        assert not (repo / "linked" / CACHE_FILENAME).exists()

    @pytest.mark.parametrize(
        "args",
        [
            ["scan", "{p}", "--no-cache", "--non-interactive"],
            ["baseline", "{p}", "--reason", "example", "--dry-run"],
            ["clean", "{p}", "--dry-run"],
        ],
        ids=["scan", "baseline", "clean"],
    )
    def test_commands_refuse_a_project_directory_link(self, marked, args):
        repo, _ = marked
        argv = [a.format(p=repo / "linked") for a in args]
        result = CliRunner().invoke(main, argv)
        assert result.exit_code == 255, result.output
        assert "not scanning" in result.stderr
        assert "TLP" not in result.stdout

    @pytest.mark.parametrize("command", ["interactive", "ui"])
    def test_tui_refuses_a_project_directory_link(self, marked, command):
        pytest.importorskip("textual")
        repo, _ = marked
        with patch("zeppelin.tui.app.ZeppelinApp") as app:
            result = CliRunner().invoke(main, [command, str(repo / "linked")])
        assert result.exit_code == 255, result.output
        app.assert_not_called()

    def test_scan_dot_from_a_checkout_reached_through_an_operator_link(
        self, tmp_path, monkeypatch
    ):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text("")
        (repo / "plain.txt").write_text(_SECRET_LINE)
        (tmp_path / "checkout").symlink_to(repo, target_is_directory=True)
        monkeypatch.chdir(tmp_path / "checkout")

        result = CliRunner().invoke(
            main,
            ["scan", ".", "--no-cache", "--non-interactive", "--disable-plugin", "gitleaks"],
        )

        assert result.exit_code == 2, result.output
        assert "plain.txt" in result.stdout

    @pytest.mark.skipif(
        subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
        reason="git is not installed",
    )
    def test_committed_link_to_git_named_from_a_diff_list_is_refused(self, layout, monkeypatch):
        repo, _ = layout
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.email", "t@e.test")
        _git(repo, "config", "user.name", "Test")
        _git(repo, "config", "commit.gpgsign", "false")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "init")
        (repo / "g2").symlink_to(".git", target_is_directory=True)
        _git(repo, "add", "g2")
        _git(repo, "commit", "-q", "-m", "link")
        monkeypatch.chdir(repo)
        changed = subprocess.run(
            ["git", "diff", "--name-only", "HEAD~1"], capture_output=True, text=True, check=True
        ).stdout.split()
        assert changed == ["g2"]

        result = CliRunner().invoke(main, ["scan", *changed, "--no-cache", "--format", "json"])

        assert result.exit_code == 255, result.output
        assert "not scanning g2" in result.stderr


class TestCacheFileIsNotAProjectMarker:
    def test_a_scan_does_not_change_how_the_next_is_judged(self, layout, tmp_path, monkeypatch):
        repo, _ = layout
        ops = tmp_path / "ops"
        ops.mkdir()
        (ops / "checkout").symlink_to(repo, target_is_directory=True)
        (ops / "note.txt").write_text("hello\n")
        monkeypatch.chdir(ops)
        runner = CliRunner()

        def scan(path: str):
            return runner.invoke(main, ["scan", path, "--non-interactive"])

        assert scan("checkout/src/app.py").exit_code == 0
        assert scan("note.txt").exit_code == 0
        assert (ops / CACHE_FILENAME).exists()
        second = scan("checkout/src/app.py")
        assert second.exit_code == 0, second.output

    def test_declarative_markers_still_count(self, layout, tmp_path):
        repo, _ = layout
        ops = tmp_path / "ops"
        ops.mkdir()
        (ops / ".zeppelin.toml").write_text("")
        (ops / "checkout").symlink_to(repo, target_is_directory=True)
        assert symlink_on_named_path(ops / "checkout" / "src" / "app.py") == ops / "checkout"


class TestTuiRescanOfARefusedRoot:
    def test_root_swapped_for_a_project_link_shows_an_error_not_green(self, tmp_path):
        pytest.importorskip("textual")
        import asyncio
        import shutil

        from zeppelin.tui.app import ZeppelinApp

        proj = tmp_path / "proj"
        sub = proj / "sub"
        sub.mkdir(parents=True)
        (proj / ".zeppelin.toml").write_text("")
        (sub / "a.txt").write_text("hello\n")
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "k.txt").write_text(_SECRET_LINE)
        app = ZeppelinApp(scan_path=sub, config=ZeppelinConfig(plugins_enabled=["secrets_regex"]))
        seen: list[tuple[str | None, str]] = []
        real_notify = app.notify

        def notify(message, **kwargs):
            seen.append((kwargs.get("severity"), message))
            return real_notify(message, **kwargs)

        app.notify = notify

        async def run() -> None:
            async with app.run_test() as pilot:
                shutil.rmtree(sub)
                sub.symlink_to(elsewhere, target_is_directory=True)
                await pilot.press("1")
                for _ in range(100):
                    await pilot.pause(0.05)
                    if seen or app.last_scan_result is not None:
                        break

        asyncio.run(run())

        assert app.last_scan_result is None
        assert seen and seen[0][0] == "error"
        assert "symbolic link" in seen[0][1]


class TestGitleaksAttributionCheck:
    def test_secret_check_does_not_read_through_a_symlink(self, tmp_path):
        from zeppelin.plugins.gitleaks import _holds_secret

        (tmp_path / "outside.env").write_text("note example-match\n")
        (tmp_path / "conf.env").symlink_to("outside.env")

        assert not _holds_secret(tmp_path / "conf.env", b"example-match", 1).anywhere
        assert _holds_secret(tmp_path / "outside.env", b"example-match", 1).on_line
