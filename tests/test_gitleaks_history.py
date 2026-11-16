"""gitleaks plugin: with scan_history the git history is scanned in addition to
the working tree (SPEC plugins-gitleaks/history-scan, history-deduplication,
history-presentation; pipeline-scanning/history-only-in-full-scans)."""

import hashlib
import logging
import os
import shutil
import subprocess
import sys
from dataclasses import replace as dataclass_replace
from pathlib import Path
from unittest.mock import patch

import pytest

from zeppelin.config import ZeppelinConfig
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import PluginExecutionError
from zeppelin.plugins.gitleaks import GitleaksPlugin
from zeppelin.scanner import Scanner

pytestmark = pytest.mark.real_gitleaks

needs_gitleaks = pytest.mark.skipif(
    shutil.which("gitleaks") is None or shutil.which("git") is None,
    reason="needs the real gitleaks and git binaries",
)

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Setup Alice",
    "GIT_AUTHOR_EMAIL": "alice@example.com",
    "GIT_COMMITTER_NAME": "Setup Alice",
    "GIT_COMMITTER_EMAIL": "alice@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


# Git sees the repository as owned by another user. Global and system config
# are ignored so a runner-wide safe.directory cannot accept it.
_OWNER_ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def _assume_different_owner(monkeypatch) -> None:
    for name, value in {**_OWNER_ENV, "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}.items():
        monkeypatch.setenv(name, value)


def _token(label: str) -> str:
    """A synthetic GitHub-PAT-shaped value, built at run time."""
    return "ghp_" + hashlib.sha256(label.encode()).hexdigest()[:36]


def _env(label: str) -> str:
    """A ``.env`` line assigning the synthetic token for *label*."""
    return f"GITHUB_TOKEN={_token(label)}\n"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **_GIT_ENV},
    ).stdout.strip()


def _repo(path: Path) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q", "-b", "main")
    return path


def _write(repo: Path, name: str, text: str) -> None:
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _files(root: Path) -> list[Path]:
    return sorted(
        p.relative_to(root)
        for p in root.rglob("*")
        if p.is_file() and ".git" not in p.relative_to(root).parts
    )


def _scan(root: Path, *, history: bool = True, exclude: tuple[str, ...] = ()) -> list[Finding]:
    context = ScanContext(
        root=root,
        files=_files(root),
        scan_history=history,
        exclude_patterns=list(exclude),
    )
    return GitleaksPlugin().scan(context)


def _summary(findings: list[Finding]) -> list[tuple[str, str, bool]]:
    return sorted((f.file_path, f.match, f.commit is not None) for f in findings)


@needs_gitleaks
class TestHistoryWithRealGitleaks:
    def test_deleted_file_and_uncommitted_file_are_both_reported(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "old/.env", _env("deleted"))
        _write(repo, "app.py", "print('ok')\n")
        added = _commit(repo, "init")
        _git(repo, "rm", "-q", "old/.env")
        _commit(repo, "remove env")
        _write(repo, "new.env", _env("uncommitted"))

        findings = _scan(repo)

        assert _summary(findings) == [
            ("new.env", _token("uncommitted"), False),
            ("old/.env", _token("deleted"), True),
        ]
        history = next(f for f in findings if f.commit)
        assert history.commit == added
        assert history.line_number == 1
        assert f"found in git history, commit {added[:12]}" in history.description

    def test_without_history_the_deleted_file_is_not_reported(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "old/.env", _env("deleted"))
        _commit(repo, "init")
        _git(repo, "rm", "-q", "old/.env")
        _commit(repo, "remove env")
        _write(repo, "new.env", _env("uncommitted"))

        assert _summary(_scan(repo, history=False)) == [("new.env", _token("uncommitted"), False)]

    def test_secret_in_tree_and_history_is_reported_once(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "config/app.env", _env("kept"))
        _commit(repo, "init")

        assert _summary(_scan(repo)) == [("config/app.env", _token("kept"), False)]

    def test_rotated_secret_keeps_the_old_value_from_history(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "app.env", _env("old"))
        _commit(repo, "init")
        _write(repo, "app.env", _env("new"))
        _commit(repo, "rotate")

        assert _summary(_scan(repo)) == [
            ("app.env", _token("new"), False),
            ("app.env", _token("old"), True),
        ]

    def test_exclude_patterns_apply_to_history_by_pattern(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "fixtures/old.env", _env("fixture"))
        _write(repo, "deploy/old.env", _env("deploy"))
        _commit(repo, "init")
        _git(repo, "rm", "-q", "-r", "fixtures", "deploy")
        _commit(repo, "remove")

        findings = _scan(repo, exclude=("fixtures/**",))

        assert _summary(findings) == [("deploy/old.env", _token("deploy"), True)]

    def test_subdirectory_root_rebases_history_paths(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "service/gone.env", _env("inside"))
        _write(repo, "other/gone.env", _env("outside"))
        _write(repo, "service/app.py", "print('ok')\n")
        _commit(repo, "init")
        _git(repo, "rm", "-q", "service/gone.env", "other/gone.env")
        _commit(repo, "remove")

        findings = _scan(repo / "service")

        assert _summary(findings) == [("gone.env", _token("inside"), True)]

    def test_root_outside_git_scans_the_working_tree_and_warns(self, tmp_path, caplog):
        root = tmp_path / "export"
        _write(root, "config.env", _env("export"))
        if any((parent / ".git").exists() for parent in root.parents):
            pytest.skip("the temporary directory lies inside a git repository")
        with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
            findings = _scan(root)

        assert _summary(findings) == [("config.env", _token("export"), False)]
        assert "no history to scan" in caplog.text


def _secret(path: str, value: str, *, commit: str | None = None, rule: str = "github-pat"):
    return Finding(
        rule_id=rule,
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path=path,
        line_number=1,
        commit=commit,
        match=value,
        description="GitHub token",
        plugin="gitleaks",
    )


def _fake_runs(working: list[Finding], history_findings: list[Finding]):
    """Stand-in for ``_run_gitleaks``: fixed reports for the two runs."""

    def run(self, binary, root, *, history, args=None):
        return list(history_findings if history else working)

    return run


class TestHistoryFiltering:
    """The history filtering on its own, with both gitleaks runs stubbed."""

    def _run(self, root, top, working, history, *, files, exclude=()):
        context = ScanContext(
            root=root,
            files=[Path(f) for f in files],
            scan_history=True,
            exclude_patterns=list(exclude),
        )
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/bin/gitleaks"),
            patch.object(GitleaksPlugin, "_get_version", return_value="8.30.0"),
            patch.object(GitleaksPlugin, "_run_gitleaks", _fake_runs(working, history)),
            patch.object(GitleaksPlugin, "_git_top_level", return_value=str(top)),
            patch.object(GitleaksPlugin, "_verify_history_walk"),
        ):
            return GitleaksPlugin().scan(context)

    def test_paths_rebased_outside_excluded_and_duplicates_dropped(self, tmp_path):
        root = tmp_path / "sub"
        root.mkdir()
        working = [_secret("dup.env", "v-dup")]
        history = [
            _secret("sub/gone.env", "v-gone", commit="c1"),
            _secret("other/gone.env", "v-other", commit="c1"),
            _secret("sub/vendor/lib.env", "v-vendor", commit="c1"),
            _secret("sub/dup.env", "v-dup", commit="c2"),
            _secret("sub/dup.env", "v-dup-other-rule", commit="c2", rule="generic-api-key"),
            _secret("subdir/x.env", "v-prefix-lookalike", commit="c3"),
        ]
        findings = self._run(
            root, tmp_path, working, history, files=["dup.env"], exclude=("vendor/**",)
        )

        assert [(f.file_path, f.match, f.commit) for f in findings] == [
            ("dup.env", "v-dup", None),
            ("gone.env", "v-gone", "c1"),
            ("dup.env", "v-dup-other-rule", "c2"),
        ]

    def test_history_finding_is_not_limited_to_files_on_disk(self, tmp_path):
        findings = self._run(
            tmp_path, tmp_path, [], [_secret("deleted/.env", "v", commit="abc")], files=[]
        )
        assert [(f.file_path, f.commit) for f in findings] == [("deleted/.env", "abc")]
        assert findings[0].description == (
            "GitHub token [found in git history, commit abc; "
            "the file and line are as of that commit]"
        )

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX byte file names")
    def test_root_whose_name_is_not_utf8(self, tmp_path):
        root = tmp_path / os.fsdecode(b"r\xe9po")
        root.mkdir()
        history = [_secret("r�po/conf.env", "v", commit="abc")]
        findings = self._run(root, tmp_path, [], history, files=[])
        assert [f.file_path for f in findings] == ["conf.env"]

    def test_lossy_history_name_kept_as_reported_and_matched_by_pattern(self, tmp_path):
        history = [
            _secret("conf�.env", "v1", commit="abc"),
            _secret("old/conf�.env", "v2", commit="abc"),
        ]
        findings = self._run(tmp_path, tmp_path, [], history, files=[], exclude=("old/**",))
        assert [f.file_path for f in findings] == ["conf�.env"]

    def test_working_tree_duplicate_under_lossy_name_dropped(self, tmp_path):
        name = os.fsdecode(b"conf\xe9.env")
        (tmp_path / name).write_text("x\n")
        working = [_secret("conf�.env", "v")]
        history = [_secret("conf�.env", "v", commit="abc")]
        findings = self._run(tmp_path, tmp_path, working, history, files=[name])
        assert [(f.file_path, f.commit) for f in findings] == [(name, None)]

    def test_root_not_inside_the_reported_top_level_fails_loud(self, tmp_path):
        root = tmp_path / "a"
        root.mkdir()
        (tmp_path / "b").mkdir()
        with pytest.raises(PluginExecutionError, match="git history was not scanned"):
            self._run(root, tmp_path / "b", [], [], files=[])


class TestScannerSetsHistoryForFullWalksOnly:
    """SPEC pipeline-scanning/history-only-in-full-scans."""

    def _contexts(self, tmp_path, **scan_kwargs) -> list[ScanContext]:
        (tmp_path / "a.py").write_text("x = 1\n")
        seen: list[ScanContext] = []

        def record(self, context):
            seen.append(context)
            return []

        config = ZeppelinConfig(
            plugins_enabled=["gitleaks"], scan_history=True, exclude_paths=["vendor/**"]
        )
        with patch.object(GitleaksPlugin, "scan", record):
            Scanner(config, cache_mode="off").scan(tmp_path, **scan_kwargs)
        assert len(seen) == 1
        return seen

    def test_full_walk_scans_history_and_passes_exclude_patterns(self, tmp_path):
        context = self._contexts(tmp_path)[0]
        assert context.scan_history is True
        assert "vendor/**" in context.exclude_patterns
        assert ".git/**" in context.exclude_patterns

    def test_diff_scan_without_a_base_does_not_scan_history(self, tmp_path):
        context = self._contexts(tmp_path, changed_files=[Path("a.py")])[0]
        assert context.scan_history is False

    def test_diff_scan_scans_the_history_of_its_range(self, tmp_path):
        context = self._contexts(
            tmp_path, changed_files=[Path("a.py")], history_base="origin/main"
        )[0]
        assert context.scan_history is True
        assert context.history_range == "origin/main..HEAD"

    def test_full_walk_has_no_history_range(self, tmp_path):
        assert self._contexts(tmp_path)[0].history_range is None

    def test_explicit_targets_do_not_scan_history(self, tmp_path):
        context = self._contexts(tmp_path, targets=[tmp_path / "a.py"])[0]
        assert context.scan_history is False

    def test_single_file_scan_does_not_scan_history(self, tmp_path):
        (tmp_path / "a.py").write_text("x = 1\n")
        seen: list[ScanContext] = []

        def record(self, context):
            seen.append(context)
            return []

        config = ZeppelinConfig(plugins_enabled=["gitleaks"], scan_history=True)
        with patch.object(GitleaksPlugin, "scan", record):
            Scanner(config, cache_mode="off").scan(tmp_path / "a.py")
        assert seen[0].scan_history is False


def _run_cli(repo: Path, *, extra_env: dict[str, str] | None = None):
    """Run a real ``zeppelin scan --non-interactive`` subprocess on *repo*."""
    import zeppelin

    env = {**os.environ, **(extra_env or {})}
    src_dir = str(Path(zeppelin.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src_dir, env.get("PYTHONPATH")) if p)
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "from zeppelin.cli import _cli_entry; _cli_entry()",
            "scan",
            str(repo),
            "--no-cache",
            "--non-interactive",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )


@needs_gitleaks
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_cli_reports_history_finding_with_history_flag(tmp_path):
    """End to end: ``zeppelin scan`` on a repository whose only secret lives in
    a deleted file is RED with ``scan_history = true`` and marks the finding."""
    repo = _repo(tmp_path / "repo")
    _write(repo, "old/.env", _env("deleted"))
    _write(repo, "app.py", "print('ok')\n")
    _commit(repo, "init")
    _git(repo, "rm", "-q", "old/.env")
    _commit(repo, "remove env")
    (repo / ".zeppelin.toml").write_text(
        'scan_history = true\n[plugins]\nenabled = ["gitleaks"]\n'
    )

    proc = _run_cli(repo)

    assert proc.returncode == 2, proc.stderr + proc.stdout
    line = next(line for line in proc.stdout.splitlines() if "old/.env:1" in line)
    assert "github-pat [history]" in line
    assert _token("deleted") not in proc.stdout + proc.stderr


@needs_gitleaks
class TestGitFailuresFailLoud:
    """SPEC plugins-gitleaks/history-scan: only a root with no ``.git`` in it
    or any parent (or a repository without commits) has no history; every
    git failure fails the scan instead of coming out as no findings."""

    def _repo_with_history_secret(self, tmp_path) -> Path:
        repo = _repo(tmp_path / "repo")
        _write(repo, "a.env", _env("a"))
        _commit(repo, "init")
        _git(repo, "rm", "-q", "a.env")
        _commit(repo, "remove")
        _write(repo, "app.py", "print('ok')\n")
        return repo

    def test_repository_without_commits_has_no_history(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "new.env", _env("new"))
        assert _summary(_scan(repo)) == [("new.env", _token("new"), False)]

    def test_dubious_ownership_fails_loud(self, tmp_path, monkeypatch):
        repo = self._repo_with_history_secret(tmp_path)
        _assume_different_owner(monkeypatch)
        with pytest.raises(PluginExecutionError) as exc_info:
            _scan(repo)
        message = str(exc_info.value)
        assert "history was not scanned" in message
        assert "safe.directory" in message

    def test_git_not_installed_fails_loud(self, tmp_path, monkeypatch):
        repo = self._repo_with_history_secret(tmp_path)
        gitleaks = shutil.which("gitleaks")
        empty = tmp_path / "empty-path"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
        plugin = GitleaksPlugin()
        plugin.configure({"binary": gitleaks})
        context = ScanContext(root=repo, files=_files(repo), scan_history=True)
        with pytest.raises(PluginExecutionError, match="git could not be run"):
            plugin.scan(context)

    def test_unreachable_gitdir_fails_loud(self, tmp_path):
        root = tmp_path / "checkout"
        _write(root, "app.py", "print('ok')\n")
        (root / ".git").write_text(f"gitdir: {tmp_path / 'gone' / '.git'}\n")
        with pytest.raises(PluginExecutionError, match="'git rev-parse' failed"):
            _scan(root)

    def test_git_failure_in_the_history_walk_fails_loud(self, tmp_path):
        repo = self._repo_with_history_secret(tmp_path)
        not_a_git_dir = tmp_path / "not-a-git-dir"
        not_a_git_dir.mkdir()
        # Only the history walk fails: the preflights are bypassed. The walk
        # runs with an explicit GIT_DIR, which git does not check for
        # ownership; the preflight does (test_dubious_ownership_fails_loud).
        with (
            patch.object(GitleaksPlugin, "_git_top_level", return_value=str(repo)),
            patch.object(GitleaksPlugin, "_git_dir", return_value=str(not_a_git_dir)),
            pytest.raises(PluginExecutionError) as exc_info,
        ):
            _scan(repo)
        message = str(exc_info.value)
        assert "'git log' could not read all of its history" in message
        assert _token("a") not in message


def _history_secret_repo(path: Path) -> Path:
    repo = _repo(path)
    _write(repo, "s.env", _env(path.name))
    _commit(repo, "add")
    _git(repo, "rm", "-q", "s.env")
    _commit(repo, "remove")
    return repo


def _object_path(repo: Path, rev: str) -> Path:
    sha = _git(repo, "rev-parse", rev)
    return repo / ".git" / "objects" / sha[:2] / sha[2:]


def _break_blob_gone(repo: Path) -> None:
    _object_path(repo, "HEAD~1:s.env").unlink()


def _break_blob_corrupt(repo: Path) -> None:
    target = _object_path(repo, "HEAD~1:s.env")
    target.chmod(0o644)
    target.write_bytes(b"not a zlib stream")


def _break_commit_gone(repo: Path) -> None:
    _object_path(repo, "HEAD~1").unlink()


def _packed(repo: Path) -> Path:
    _git(repo, "gc", "-q")
    return next((repo / ".git" / "objects" / "pack").glob("*.pack"))


def _break_pack_gone(repo: Path) -> None:
    _packed(repo).unlink()


def _break_pack_corrupt(repo: Path) -> None:
    pack = _packed(repo)
    pack.chmod(0o644)
    data = bytearray(pack.read_bytes())
    for index in range(40, len(data) - 30):
        data[index] ^= 0x55
    pack.write_bytes(bytes(data))


@needs_gitleaks
class TestHistoryWalkVerified:
    """SPEC plugins-gitleaks/history-git-failures: a history that git cannot
    read in full fails the scan, whatever gitleaks' log level; gitleaks itself
    exits 0 with an empty report in each of these cases."""

    @pytest.mark.parametrize(
        "extra_args", [[], ["--log-level", "fatal"]], ids=["default-log", "log-level-fatal"]
    )
    @pytest.mark.parametrize(
        "damage",
        [
            _break_blob_gone,
            _break_blob_corrupt,
            _break_commit_gone,
            _break_pack_gone,
            _break_pack_corrupt,
        ],
        ids=["blob-gone", "blob-corrupt", "commit-gone", "pack-gone", "pack-corrupt"],
    )
    def test_damaged_object_store_fails_loud(self, tmp_path, monkeypatch, damage, extra_args):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        repo = _history_secret_repo(tmp_path / "repo")
        damage(repo)
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": extra_args})
        context = ScanContext(root=repo, files=_files(repo), scan_history=True)
        with pytest.raises(PluginExecutionError, match="history was not scanned"):
            plugin.scan(context)

    def test_partial_clone_without_its_remote_fails_loud(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        origin = _history_secret_repo(tmp_path / "origin")
        _git(origin, "config", "uploadpack.allowFilter", "true")
        clone = tmp_path / "clone"
        _git(tmp_path, "clone", "-q", "--filter=blob:none", f"file://{origin}", str(clone))
        shutil.rmtree(origin)
        with pytest.raises(PluginExecutionError, match="'git log' could not read all"):
            _scan(clone)

    def test_walk_uses_the_log_opts_gitleaks_uses(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        repo = _history_secret_repo(tmp_path / "repo")
        _write(repo, "later.txt", "x\n")
        _commit(repo, "later")
        _object_path(repo, "HEAD~2:s.env").unlink()
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": ["--log-opts=HEAD -1"]})
        # Only HEAD is walked, by gitleaks and by the check alike.
        assert plugin.scan(ScanContext(root=repo, files=_files(repo), scan_history=True)) == []
        plugin.configure({"extra_args": []})
        with pytest.raises(PluginExecutionError, match="'git log' could not read all"):
            plugin.scan(ScanContext(root=repo, files=_files(repo), scan_history=True))


class TestHistoryLogOpts:
    @pytest.mark.parametrize(
        ("args", "expected"),
        [
            ([], ["--full-history", "--all", "--diff-filter=tuxdb"]),
            (["--log-opts=--all --since=2020-01-01"], ["--all", "--since=2020-01-01"]),
            (["--log-opts", "HEAD~3..HEAD"], ["HEAD~3..HEAD"]),
            (["--log-opts=--all", "--log-opts", "HEAD"], ["HEAD"]),
            (["--no-banner"], ["--full-history", "--all", "--diff-filter=tuxdb"]),
        ],
    )
    def test_options(self, args, expected):
        from zeppelin.plugins.gitleaks import _history_log_opts

        assert _history_log_opts(args) == expected


def _healthy_single_commit(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    _write(repo, "app.py", "print('ok')\n")
    _commit(repo, "initial commit")
    return repo, []


def _healthy_empty_commit(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "e")
    return repo, []


def _healthy_empty_commits_and_untracked_secret(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "e")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "f")
    _write(repo, "new.env", _env("untracked"))
    return repo, ["new.env"]


def _healthy_binary_only(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    (repo / "b.bin").write_bytes(hashlib.sha256(b"binary").digest() * 64 + b"\0")
    _commit(repo, "binary")
    return repo, []


def _healthy_empty_file(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    (repo / "e.txt").write_text("")
    _commit(repo, "empty file")
    return repo, []


def _healthy_shallow_clone(tmp_path: Path) -> tuple[Path, list[str]]:
    origin = _history_secret_repo(tmp_path / "origin")
    _write(origin, "app.py", "print('ok')\n")
    _commit(origin, "app")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{origin}", str(clone))
    return clone, []


def _healthy_orphan_branch(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _history_secret_repo(tmp_path / "repo")
    _git(repo, "checkout", "-q", "--orphan", "fresh")
    _git(repo, "rm", "-rq", "--cached", "--ignore-unmatch", ".")
    _write(repo, "app.py", "print('ok')\n")
    _commit(repo, "orphan start")
    return repo, ["s.env@history"]


def _healthy_detached_head(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _history_secret_repo(tmp_path / "repo")
    _git(repo, "checkout", "-q", "--detach", "HEAD~1")
    return repo, ["s.env"]


def _healthy_linked_worktree(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _history_secret_repo(tmp_path / "repo")
    linked = tmp_path / "linked"
    _git(repo, "worktree", "add", "-q", str(linked), "HEAD")
    return linked, ["s.env@history"]


def _with_submodule(tmp_path: Path) -> tuple[Path, Path]:
    sub_origin = _history_secret_repo(tmp_path / "sub-origin")
    outer = _repo(tmp_path / "outer")
    _write(outer, "app.py", "print('ok')\n")
    _commit(outer, "outer")
    _git(
        outer,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        f"file://{sub_origin}",
        "sub",
    )
    _commit(outer, "add submodule")
    return outer, outer / "sub"


def _healthy_submodule_as_root(tmp_path: Path) -> tuple[Path, list[str]]:
    _, sub = _with_submodule(tmp_path)
    return sub, ["s.env@history"]


def _healthy_outer_with_submodule(tmp_path: Path) -> tuple[Path, list[str]]:
    outer, _ = _with_submodule(tmp_path)
    return outer, []


_TRUSTED_RULES = "org-gitleaks.toml"


def _healthy_allowlisted_path_only(tmp_path: Path) -> tuple[Path, list[str]]:
    repo = _repo(tmp_path / "repo")
    # A repository's own .gitleaks.toml is not loaded; this one comes from a trusted layer.
    (tmp_path / _TRUSTED_RULES).write_text(
        '[extend]\nuseDefault = true\n[allowlist]\npaths = ["^vendor/"]\n'
    )
    _write(repo, "app.py", "print('ok')\n")
    _commit(repo, "init")
    _write(repo, "vendor/lib.env", _env("vendored"))
    _commit(repo, "vendored only")
    _git(repo, "rm", "-q", "vendor/lib.env")
    _commit(repo, "remove vendored")
    return repo, []


@needs_gitleaks
class TestHealthyRepositoriesScanNormally:
    """Regression guards: repositories whose history is healthy, including
    ones whose commits carry no text gitleaks reads, scan without error."""

    @pytest.mark.parametrize(
        "build",
        [
            _healthy_single_commit,
            _healthy_empty_commit,
            _healthy_empty_commits_and_untracked_secret,
            _healthy_binary_only,
            _healthy_empty_file,
            _healthy_shallow_clone,
            _healthy_orphan_branch,
            _healthy_detached_head,
            _healthy_linked_worktree,
            _healthy_submodule_as_root,
            _healthy_outer_with_submodule,
            _healthy_allowlisted_path_only,
        ],
        ids=lambda build: build.__name__.removeprefix("_healthy_"),
    )
    def test_scans(self, tmp_path, monkeypatch, build):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        root, expected = build(tmp_path)
        if (tmp_path / _TRUSTED_RULES).exists():
            rules = tmp_path / _TRUSTED_RULES
            monkeypatch.setenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", f"--config '{rules}'")
        found = sorted(f"{f.file_path}@history" if f.commit else f.file_path for f in _scan(root))
        assert found == sorted(expected)


def _diff_scan(root: Path, base: str, *, extra_args: list[str] | None = None) -> list[Finding]:
    """A diff scan of *root* since *base* through the scanner, gitleaks only."""
    config = ZeppelinConfig(plugins_enabled=["gitleaks"], scan_history=True)
    if extra_args is not None:
        config.plugin_configs["gitleaks"] = {"extra_args": extra_args}
    from zeppelin import gitutil

    changed = gitutil.changed_files(root, base)
    result = Scanner(config, cache_mode="off").scan(root, changed_files=changed, history_base=base)
    return result.findings + result.suppressed


@needs_gitleaks
class TestDiffScanHistory:
    """SPEC plugins-gitleaks/history-in-diff-scans: a diff scan with
    scan_history scans the history of its own commits, base..HEAD."""

    def _pr(self, tmp_path) -> tuple[Path, str]:
        repo = _repo(tmp_path / "repo")
        _write(repo, "base.env", _env("in-base"))
        _write(repo, "app.py", "print(1)\n")
        _commit(repo, "base")
        _git(repo, "rm", "-q", "base.env")
        base = _commit(repo, "base cleanup")
        _write(repo, "app.py", f"print(1)\nTOKEN = '{_token('in-pr')}'\n")
        _commit(repo, "add a secret")
        _write(repo, "app.py", "print(2)\n")
        _write(repo, "gone.env", _env("added-and-removed"))
        _commit(repo, "remove it, add another")
        _git(repo, "rm", "-q", "gone.env")
        _commit(repo, "remove the other")
        return repo, base

    def test_secrets_added_and_removed_within_the_range_are_reported(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        repo, base = self._pr(tmp_path)
        found = sorted(
            (f.file_path, f.match, f.commit is not None) for f in _diff_scan(repo, base)
        )
        assert found == [
            ("app.py", _token("in-pr"), True),
            ("gone.env", _token("added-and-removed"), True),
        ]

    def test_user_log_opts_cannot_widen_the_range(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        repo, base = self._pr(tmp_path)
        found = {f.match for f in _diff_scan(repo, base, extra_args=["--log-opts=--all"])}
        assert _token("in-base") not in found
        assert _token("in-pr") in found

    def test_full_scan_still_covers_all_history(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
        repo, _ = self._pr(tmp_path)
        assert _token("in-base") in {f.match for f in _scan(repo)}


@needs_gitleaks
def test_shallow_clone_warns_that_history_is_incomplete(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    origin = _history_secret_repo(tmp_path / "origin")
    _write(origin, "app.py", "print('ok')\n")
    _commit(origin, "app")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{origin}", str(clone))
    with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
        assert _scan(clone) == []
    warnings = [r.getMessage() for r in caplog.records if "shallow clone" in r.getMessage()]
    assert len(warnings) == 1
    assert "fetch-depth: 0" in warnings[0]

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"):
        _scan(origin)
    assert "shallow clone" not in caplog.text


@needs_gitleaks
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_cli_diff_scan_reports_history_of_the_range(tmp_path):
    """End to end: `zeppelin scan --changed-since <base>` with scan_history
    reports a secret added and removed within the range, marked [history]."""
    import zeppelin

    repo = _repo(tmp_path / "repo")
    _write(repo, "app.py", "print(1)\n")
    (repo / ".zeppelin.toml").write_text(
        'scan_history = true\n[plugins]\nenabled = ["gitleaks"]\n'
    )
    base = _commit(repo, "base")
    _write(repo, "app.py", f"print(1)\nTOKEN = '{_token('cli-pr')}'\n")
    _commit(repo, "add")
    _write(repo, "app.py", "print(2)\n")
    _commit(repo, "remove")

    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull}
    src_dir = str(Path(zeppelin.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src_dir, env.get("PYTHONPATH")) if p)
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from zeppelin.cli import _cli_entry; _cli_entry()",
            "scan",
            str(repo),
            "--changed-since",
            base,
            "--non-interactive",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 2, proc.stderr + proc.stdout
    assert "github-pat [history] app.py:2" in proc.stdout


class TestHistoryFindingNotJudgedByTodaysFile:
    """SPEC plugins-gitleaks/history-presentation: inline allow comments and
    content-based context adjustment never read today's file for a finding
    from git history."""

    def test_inline_allow_does_not_accept_a_history_finding(self, tmp_path):
        from zeppelin.allowlist import apply_allow_list

        (tmp_path / "inl.py").write_text(
            "import os\n"
            "GITHUB_TOKEN = 'dummy'  # zeppelin: allow(github-pat, reason=\"dummy for docs\")\n"
        )
        history = dataclass_replace(_secret("inl.py", _token("old"), commit="c1"), line_number=2)
        current = dataclass_replace(_secret("inl.py", "dummy"), line_number=2)
        findings, _ = apply_allow_list([history, current], tmp_path)
        assert [(f.commit, f.allowed) for f in findings] == [("c1", False), (None, True)]

    def test_inline_allow_on_the_line_above_does_not_accept_a_history_finding(self, tmp_path):
        from zeppelin.allowlist import apply_allow_list

        (tmp_path / "main.tf").write_text(
            '# zeppelin: allow(github-pat, reason="dummy")\ntoken = "dummy"\n'
        )
        history = dataclass_replace(_secret("main.tf", _token("old"), commit="c1"), line_number=2)
        findings, _ = apply_allow_list([history], tmp_path)
        assert findings[0].allowed is False

    def test_allow_file_entry_accepts_a_history_finding(self, tmp_path):
        from zeppelin.allowlist import apply_allow_list

        (tmp_path / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            "rule_id = 'github-pat'\n"
            "path = 'old/.env'\n"
            "reason = 'rotated; the old token was revoked'\n"
        )
        history = _secret("old/.env", _token("old"), commit="c1")
        findings, errors = apply_allow_list([history], tmp_path)
        assert errors == []
        assert findings[0].allowed is True

    def test_env_key_boost_not_applied_to_a_history_finding(self, tmp_path):
        from zeppelin.config import ContextAdjustmentConfig
        from zeppelin.context_adjustment import adjust_confidence

        (tmp_path / ".env").write_text(f"DB_PASSWORD={_token('today')}\n")
        history = dataclass_replace(_secret(".env", _token("old"), commit="c1"), confidence=0.7)
        current = dataclass_replace(_secret(".env", _token("today")), confidence=0.7)
        adjust_confidence([history, current], ContextAdjustmentConfig(), tmp_path)
        assert history.confidence == 0.7
        assert history.original_confidence is None
        assert current.confidence > 0.7

    def test_co_occurrence_does_not_cross_commits(self, tmp_path):
        from zeppelin.config import ContextAdjustmentConfig
        from zeppelin.context_adjustment import adjust_confidence

        history = dataclass_replace(_secret("app.py", _token("old"), commit="c1"), confidence=0.7)
        current = dataclass_replace(
            _secret("app.py", "other", rule="generic-api-key"), confidence=0.7
        )
        adjust_confidence([history, current], ContextAdjustmentConfig(), tmp_path)
        assert (history.confidence, current.confidence) == (0.7, 0.7)

    def test_csv_column_not_assigned_from_todays_file(self, tmp_path):
        (tmp_path / "data.csv").write_text(f"name,token\nexample,{_token('old')}\n")
        history = dataclass_replace(_secret("data.csv", _token("old"), commit="c1"), line_number=2)
        current = dataclass_replace(_secret("data.csv", _token("old")), line_number=2)
        Scanner(ZeppelinConfig())._assign_csv_columns([history, current], tmp_path)
        assert history.csv_column_index is None
        assert current.csv_column_index == 1


@needs_gitleaks
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_cli_dubious_ownership_exits_255(tmp_path):
    """End to end: git refusing the repository is not a GREEN scan."""
    repo = _repo(tmp_path / "repo")
    _write(repo, "a.env", _env("a"))
    _commit(repo, "init")
    _git(repo, "rm", "-q", "a.env")
    _commit(repo, "remove")
    (repo / ".zeppelin.toml").write_text(
        'scan_history = true\n[plugins]\nenabled = ["gitleaks"]\n'
    )
    proc = _run_cli(repo, extra_env={**_OWNER_ENV, "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"})
    assert proc.returncode == 255, proc.stderr + proc.stdout
    assert "safe.directory" in proc.stderr
    assert "GREEN" not in proc.stdout


@needs_gitleaks
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_cli_inline_allow_does_not_accept_history(tmp_path):
    """End to end: today's inline allow on the same line does not accept the
    secret that line held in an earlier commit."""
    repo = _repo(tmp_path / "repo")
    _write(repo, "inl.py", f"import os\nGITHUB_TOKEN = '{_token('inline')}'\n")
    _commit(repo, "one")
    _write(
        repo,
        "inl.py",
        "import os\nGITHUB_TOKEN = 'dummy'  # zeppelin: allow(github-pat, reason=\"docs\")\n",
    )
    _commit(repo, "two")
    (repo / ".zeppelin.toml").write_text(
        'scan_history = true\n[plugins]\nenabled = ["gitleaks"]\n'
    )
    proc = _run_cli(repo)
    assert proc.returncode == 2, proc.stderr + proc.stdout
    assert "github-pat [history] inl.py:2" in proc.stdout
