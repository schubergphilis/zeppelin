"""gitleaks plugin: with scan_history the git history is scanned in addition to
the working tree (SPEC plugins-gitleaks/history-scan, history-deduplication,
history-presentation; pipeline-scanning/history-only-in-full-scans)."""

import hashlib
import logging
import os
import shutil
import subprocess
import sys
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


def _token(label: str) -> str:
    """A synthetic GitHub-PAT-shaped value, built at run time."""
    return "ghp_" + hashlib.sha256(label.encode()).hexdigest()[:36]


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
        _write(repo, "old/.env", f"GITHUB_TOKEN={_token('deleted')}\n")
        _write(repo, "app.py", "print('ok')\n")
        added = _commit(repo, "init")
        _git(repo, "rm", "-q", "old/.env")
        _commit(repo, "remove env")
        _write(repo, "new.env", f"GITHUB_TOKEN={_token('uncommitted')}\n")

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
        _write(repo, "old/.env", f"GITHUB_TOKEN={_token('deleted')}\n")
        _commit(repo, "init")
        _git(repo, "rm", "-q", "old/.env")
        _commit(repo, "remove env")
        _write(repo, "new.env", f"GITHUB_TOKEN={_token('uncommitted')}\n")

        assert _summary(_scan(repo, history=False)) == [("new.env", _token("uncommitted"), False)]

    def test_secret_in_tree_and_history_is_reported_once(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "config/app.env", f"GITHUB_TOKEN={_token('kept')}\n")
        _commit(repo, "init")

        assert _summary(_scan(repo)) == [("config/app.env", _token("kept"), False)]

    def test_rotated_secret_keeps_the_old_value_from_history(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "app.env", f"GITHUB_TOKEN={_token('old')}\n")
        _commit(repo, "init")
        _write(repo, "app.env", f"GITHUB_TOKEN={_token('new')}\n")
        _commit(repo, "rotate")

        assert _summary(_scan(repo)) == [
            ("app.env", _token("new"), False),
            ("app.env", _token("old"), True),
        ]

    def test_exclude_patterns_apply_to_history_by_pattern(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "fixtures/old.env", f"GITHUB_TOKEN={_token('fixture')}\n")
        _write(repo, "deploy/old.env", f"GITHUB_TOKEN={_token('deploy')}\n")
        _commit(repo, "init")
        _git(repo, "rm", "-q", "-r", "fixtures", "deploy")
        _commit(repo, "remove")

        findings = _scan(repo, exclude=("fixtures/**",))

        assert _summary(findings) == [("deploy/old.env", _token("deploy"), True)]

    def test_subdirectory_root_rebases_history_paths(self, tmp_path):
        repo = _repo(tmp_path / "repo")
        _write(repo, "service/gone.env", f"GITHUB_TOKEN={_token('inside')}\n")
        _write(repo, "other/gone.env", f"GITHUB_TOKEN={_token('outside')}\n")
        _write(repo, "service/app.py", "print('ok')\n")
        _commit(repo, "init")
        _git(repo, "rm", "-q", "service/gone.env", "other/gone.env")
        _commit(repo, "remove")

        findings = _scan(repo / "service")

        assert _summary(findings) == [("gone.env", _token("inside"), True)]

    def test_root_outside_git_scans_the_working_tree_and_warns(self, tmp_path, caplog):
        root = tmp_path / "export"
        _write(root, "config.env", f"GITHUB_TOKEN={_token('export')}\n")
        with (
            patch("zeppelin.plugins.gitleaks.git_toplevel", return_value=None),
            caplog.at_level(logging.WARNING, logger="zeppelin.plugins.gitleaks"),
        ):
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

    def run(self, binary, root, *, history):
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
            patch("zeppelin.plugins.gitleaks.git_toplevel", return_value=str(top)),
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

    def test_diff_scan_does_not_scan_history(self, tmp_path):
        context = self._contexts(tmp_path, changed_files=[Path("a.py")])[0]
        assert context.scan_history is False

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


@needs_gitleaks
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_cli_reports_history_finding_with_history_flag(tmp_path):
    """End to end: ``zeppelin scan`` on a repository whose only secret lives in
    a deleted file is RED with ``scan_history = true`` and marks the finding."""
    import zeppelin

    repo = _repo(tmp_path / "repo")
    _write(repo, "old/.env", f"GITHUB_TOKEN={_token('deleted')}\n")
    _write(repo, "app.py", "print('ok')\n")
    _commit(repo, "init")
    _git(repo, "rm", "-q", "old/.env")
    _commit(repo, "remove env")
    (repo / ".zeppelin.toml").write_text(
        'scan_history = true\n[plugins]\nenabled = ["gitleaks"]\n'
    )

    env = dict(os.environ)
    src_dir = str(Path(zeppelin.__file__).resolve().parent.parent)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src_dir, env.get("PYTHONPATH")) if p)
    proc = subprocess.run(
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

    assert proc.returncode == 2, proc.stderr + proc.stdout
    line = next(line for line in proc.stdout.splitlines() if "old/.env:1" in line)
    assert "github-pat [history]" in line
    assert _token("deleted") not in proc.stdout + proc.stderr
