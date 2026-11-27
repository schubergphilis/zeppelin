"""Unit tests for `zeppelin.gitutil`.

Each helper is exercised against:
- a real git repo created in ``tmp_path`` via ``git init`` + a first commit
  (positive path);
- a plain ``tmp_path`` with no ``.git`` (negative path);
- a monkeypatched ``subprocess.run`` that raises ``OSError`` to simulate a
  missing git binary.

Tests requiring a real git binary are skipped when git is not installed so
the suite stays green on minimal CI images.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from zeppelin import gitutil
from zeppelin.gitutil import (
    GitDiffError,
    GitMetadata,
    changed_files,
    file_at_commit,
    git_head_sha,
    git_repo_slug,
    git_symbolic_ref,
    inspect_git,
    is_git_repo,
    run_git,
)

# ---------------------------------------------------------------------------
# git availability gate
# ---------------------------------------------------------------------------


def _git_available() -> bool:
    try:
        subprocess.run(["git", "--version"], capture_output=True, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


requires_git = pytest.mark.skipif(not _git_available(), reason="git is not installed")


# ---------------------------------------------------------------------------
# Helpers for building an initialized repo
# ---------------------------------------------------------------------------


def _init_repo(path: Path, *, remote: str | None = None, branch: str = "main") -> str:
    """Initialize a git repo with one commit and return the HEAD SHA."""
    subprocess.run(["git", "init", "-q", "-b", branch], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "t@e.test"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=path, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=path, check=True)
    if remote is not None:
        subprocess.run(["git", "remote", "add", "origin", remote], cwd=path, check=True)
    (path / "README.md").write_text("x\n")
    subprocess.run(["git", "add", "README.md"], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=path, check=True)
    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=path,
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


# ---------------------------------------------------------------------------
# run_git
# ---------------------------------------------------------------------------


class TestRunGit:
    @requires_git
    def test_returns_stdout_on_success(self, tmp_path):
        _init_repo(tmp_path)
        out = run_git(tmp_path, ["rev-parse", "--is-inside-work-tree"])
        assert out is not None
        assert out.strip() == "true"

    @requires_git
    def test_returns_none_on_nonzero_exit(self, tmp_path):
        # Running a git query outside a repo returns a nonzero exit code.
        out = run_git(tmp_path, ["rev-parse", "HEAD"])
        assert out is None

    def test_returns_none_when_git_missing(self, tmp_path, monkeypatch):
        """When `git` is not installed, subprocess.run raises OSError."""

        def _raise(*args, **kwargs):
            raise OSError("not found")

        monkeypatch.setattr(gitutil.subprocess, "run", _raise)
        assert run_git(tmp_path, ["rev-parse", "HEAD"]) is None

    def test_filenotfounderror_also_handled(self, tmp_path, monkeypatch):
        """FileNotFoundError is a subclass of OSError — still returns None."""

        def _raise(*args, **kwargs):
            raise FileNotFoundError("git")

        monkeypatch.setattr(gitutil.subprocess, "run", _raise)
        assert run_git(tmp_path, ["rev-parse", "HEAD"]) is None


# ---------------------------------------------------------------------------
# is_git_repo
# ---------------------------------------------------------------------------


class TestIsGitRepo:
    @requires_git
    def test_true_inside_repo(self, tmp_path):
        _init_repo(tmp_path)
        assert is_git_repo(tmp_path) is True

    def test_false_outside_repo(self, tmp_path):
        assert is_git_repo(tmp_path) is False

    def test_false_when_git_missing(self, tmp_path, monkeypatch):
        def _raise(*a, **k):
            raise OSError()

        monkeypatch.setattr(gitutil.subprocess, "run", _raise)
        assert is_git_repo(tmp_path) is False


# ---------------------------------------------------------------------------
# git_head_sha
# ---------------------------------------------------------------------------


class TestGitHeadSha:
    @requires_git
    def test_returns_sha_inside_repo(self, tmp_path):
        expected = _init_repo(tmp_path)
        sha = git_head_sha(tmp_path)
        assert sha == expected
        assert len(sha) == 40  # full SHA-1

    def test_none_outside_repo(self, tmp_path):
        assert git_head_sha(tmp_path) is None

    def test_none_when_git_missing(self, tmp_path, monkeypatch):
        def _raise(*a, **k):
            raise OSError()

        monkeypatch.setattr(gitutil.subprocess, "run", _raise)
        assert git_head_sha(tmp_path) is None


# ---------------------------------------------------------------------------
# git_symbolic_ref
# ---------------------------------------------------------------------------


class TestGitSymbolicRef:
    @requires_git
    def test_returns_branch_name(self, tmp_path):
        _init_repo(tmp_path, branch="main")
        assert git_symbolic_ref(tmp_path) == "main"

    @requires_git
    def test_custom_branch_name(self, tmp_path):
        _init_repo(tmp_path, branch="develop")
        assert git_symbolic_ref(tmp_path) == "develop"

    def test_none_outside_repo(self, tmp_path):
        assert git_symbolic_ref(tmp_path) is None


# ---------------------------------------------------------------------------
# git_repo_slug
# ---------------------------------------------------------------------------


class TestGitRepoSlug:
    @requires_git
    def test_none_when_no_remote(self, tmp_path):
        _init_repo(tmp_path)
        assert git_repo_slug(tmp_path) is None

    @requires_git
    def test_https_origin(self, tmp_path):
        _init_repo(tmp_path, remote="https://github.com/schubergphilis/zeppelin.git")
        assert git_repo_slug(tmp_path) == "schubergphilis/zeppelin"

    @requires_git
    def test_ssh_origin(self, tmp_path):
        _init_repo(tmp_path, remote="git@github.com:schubergphilis/zeppelin.git")
        assert git_repo_slug(tmp_path) == "schubergphilis/zeppelin"

    @requires_git
    def test_https_origin_without_dot_git(self, tmp_path):
        _init_repo(tmp_path, remote="https://github.com/owner/repo")
        assert git_repo_slug(tmp_path) == "owner/repo"

    @requires_git
    def test_https_origin_with_userinfo(self, tmp_path):
        _init_repo(tmp_path, remote="https://user@github.com/owner/repo.git")
        assert git_repo_slug(tmp_path) == "owner/repo"

    @requires_git
    def test_path_with_nested_groups_uses_last_two(self, tmp_path):
        # GitLab-style nested group: owner/subgroup/repo → last two wins.
        _init_repo(tmp_path, remote="https://gitlab.example/owner/subgroup/repo.git")
        assert git_repo_slug(tmp_path) == "subgroup/repo"

    @requires_git
    def test_unparseable_remote_url_returns_none(self, tmp_path):
        _init_repo(tmp_path, remote="weird-no-scheme-or-colon")
        assert git_repo_slug(tmp_path) is None

    def test_none_outside_repo(self, tmp_path):
        assert git_repo_slug(tmp_path) is None


# ---------------------------------------------------------------------------
# inspect_git
# ---------------------------------------------------------------------------


class TestInspectGit:
    def test_all_none_when_path_missing(self, tmp_path):
        missing = tmp_path / "does-not-exist"
        meta = inspect_git(missing)
        assert meta == GitMetadata(None, None, None)

    def test_all_none_outside_repo(self, tmp_path):
        assert inspect_git(tmp_path) == GitMetadata(None, None, None)

    @requires_git
    def test_populated_inside_repo_with_origin(self, tmp_path):
        sha = _init_repo(tmp_path, remote="https://github.com/schubergphilis/zeppelin.git")
        meta = inspect_git(tmp_path)
        assert meta.repo == "schubergphilis/zeppelin"
        assert meta.ref == "main"
        assert meta.sha == sha

    @requires_git
    def test_repo_none_when_no_remote(self, tmp_path):
        _init_repo(tmp_path)
        meta = inspect_git(tmp_path)
        assert meta.repo is None
        assert meta.ref == "main"
        assert meta.sha is not None

    @requires_git
    def test_accepts_file_path_and_uses_parent(self, tmp_path):
        _init_repo(tmp_path, remote="https://github.com/schubergphilis/zeppelin.git")
        file_path = tmp_path / "README.md"
        meta = inspect_git(file_path)
        assert meta.repo == "schubergphilis/zeppelin"

    def test_all_none_when_git_missing(self, tmp_path, monkeypatch):
        def _raise(*a, **k):
            raise OSError()

        monkeypatch.setattr(gitutil.subprocess, "run", _raise)
        # Path exists (tmp_path is a real dir), but git queries all fail.
        assert inspect_git(tmp_path) == GitMetadata(None, None, None)


# ---------------------------------------------------------------------------
# changed_files (Task 1.3 — diff-scan-mode)
# ---------------------------------------------------------------------------


def _make_branch(path: Path, branch: str, *, from_branch: str = "main") -> None:
    """Create and switch to a new branch from the current HEAD."""
    subprocess.run(["git", "checkout", "-q", "-b", branch], cwd=path, check=True)


def _add_commit(path: Path, filename: str, content: str = "x\n", *, message: str = "add") -> None:
    """Write a file, stage it, and commit it inside ``path``."""
    (path / filename).write_text(content)
    subprocess.run(["git", "add", filename], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=path, check=True)


def _delete_commit(path: Path, filename: str, *, message: str = "delete") -> None:
    """Stage a deletion and commit inside ``path``."""
    subprocess.run(["git", "rm", "-q", filename], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=path, check=True)


def _rename_commit(path: Path, src: str, dst: str, *, message: str = "rename") -> None:
    """Rename a file, stage, and commit inside ``path``."""
    (path / dst).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "mv", src, dst], cwd=path, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=path, check=True)


@requires_git
class TestChangedFiles:
    """SPEC shared-gitutil/changed-files-helper (Task 1.3)."""

    def test_added_and_modified_files_returned(self, tmp_path):
        """Added and modified files since base branch are both returned.

        SPEC: shared-gitutil/changed-files-helper — changed files between branch and base
        """
        _init_repo(tmp_path, branch="main")
        _add_commit(tmp_path, "existing.py", "old\n", message="existing")
        # Diverge onto a feature branch
        _make_branch(tmp_path, "feature", from_branch="main")
        _add_commit(tmp_path, "added.py", "new\n", message="add file")
        # Modify the pre-existing file
        (tmp_path / "existing.py").write_text("updated\n")
        subprocess.run(["git", "add", "existing.py"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "modify"], cwd=tmp_path, check=True)

        result = changed_files(tmp_path, "main")
        names = [p.as_posix() for p in result]
        assert "added.py" in names
        assert "existing.py" in names

    def test_non_ascii_filename_returned_unquoted(self, tmp_path):
        """Accented / spaced filenames come back as real paths, not git-quoted.

        Git's default core.quotePath octal-escapes and double-quotes non-ASCII
        names (e.g. `"caf\\303\\251.py"`), which would become a bogus path that
        no longer resolves to the file on disk — a silent false negative on a
        diff scan. The helper must return the real path so (root / rel).is_file()
        still holds.

        SPEC: shared-gitutil/changed-files-helper — repository-relative paths
        """
        _init_repo(tmp_path, branch="main")
        _add_commit(tmp_path, "base.py", "base\n", message="base")
        _make_branch(tmp_path, "feature")
        _add_commit(tmp_path, "café.py", "secret\n", message="add accented")
        _add_commit(tmp_path, "naïve report.py", "x\n", message="add spaced accented")

        result = changed_files(tmp_path, "main")
        names = [p.as_posix() for p in result]
        assert "café.py" in names
        assert "naïve report.py" in names
        # The returned paths must resolve to the real files (the bug made them
        # literal `"caf\303\251.py"` strings that did not exist on disk).
        for p in result:
            assert (tmp_path / p).is_file()

    def test_non_utf8_filename_round_trips(self, tmp_path):
        """A filename whose bytes are not valid UTF-8 still resolves to its file.

        git output is decoded UTF-8 with errors="surrogateescape" (not the
        locale codec), so undecodable path bytes round-trip through
        os.fsencode: the returned path must still satisfy (root / rel).is_file()
        rather than crashing (UnicodeDecodeError) or mis-decoding into a bogus
        path that silently drops a changed file.

        SPEC: shared-gitutil/changed-files-helper — repository-relative paths
        """
        _init_repo(tmp_path, branch="main")
        _add_commit(tmp_path, "base.py", "base\n", message="base")
        _make_branch(tmp_path, "feature")
        # 0xe9 is 'é' in latin-1 and is NOT valid UTF-8 — create it via raw bytes.
        raw_name = b"lat\xe9n1.py"
        (tmp_path / os.fsdecode(raw_name)).write_text("x\n")
        subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "non-utf8"], cwd=tmp_path, check=True)

        result = changed_files(tmp_path, "main")
        # Exactly one file changed, and it must resolve on disk.
        assert len(result) == 1
        assert (tmp_path / result[0]).is_file()

    def test_deleted_file_excluded(self, tmp_path):
        """Deleted files are NOT returned; added files in the same branch are.

        SPEC: shared-gitutil/changed-files-helper — deleted files are excluded
        """
        _init_repo(tmp_path, branch="main")
        _add_commit(tmp_path, "gone.py", "to delete\n", message="add gone")
        _make_branch(tmp_path, "feature")
        _add_commit(tmp_path, "new.py", "hello\n", message="add new")
        _delete_commit(tmp_path, "gone.py")

        result = changed_files(tmp_path, "main")
        names = [p.as_posix() for p in result]
        assert "new.py" in names
        assert "gone.py" not in names

    def test_renamed_file_reports_new_path(self, tmp_path):
        """A renamed file is returned under its new path, not the old one.

        SPEC: shared-gitutil/changed-files-helper — renamed file reports the new path
        """
        _init_repo(tmp_path, branch="main")
        _add_commit(tmp_path, "old_name.py", "content\n", message="add file")
        _make_branch(tmp_path, "feature")
        _rename_commit(tmp_path, "old_name.py", "new_name.py")

        result = changed_files(tmp_path, "main")
        names = [p.as_posix() for p in result]
        assert "new_name.py" in names
        assert "old_name.py" not in names

    def test_unresolvable_ref_raises(self, tmp_path):
        """An unknown base ref raises GitDiffError (fail-loud, not empty list).

        SPEC: shared-gitutil/changed-files-helper — unresolvable base ref fails loud
        """
        _init_repo(tmp_path, branch="main")
        with pytest.raises(GitDiffError, match="does-not-exist"):
            changed_files(tmp_path, "does-not-exist")

    def test_non_git_dir_raises(self, tmp_path):
        """A plain directory that is not a git repo raises GitDiffError.

        SPEC: shared-gitutil/changed-files-helper — not a git repository fails loud
        """
        with pytest.raises(GitDiffError):
            changed_files(tmp_path, "main")

    def test_no_common_history_raises(self, tmp_path):
        """An orphan-branch SHA has no common ancestor with main → GitDiffError.

        Creates an orphan branch (unrelated history, no common ancestor with main)
        and then asks changed_files to diff against that SHA from main.  git
        merge-base exits 1 when no common ancestor exists, which run_git maps to
        None, which changed_files raises as GitDiffError — the fail-loud contract.

        SPEC: shared-gitutil/changed-files-helper — shallow-checkout/no-merge-base fails loud
        """
        _init_repo(tmp_path, branch="main")

        # Create an orphan branch: completely unrelated history, no common ancestor
        subprocess.run(["git", "checkout", "--orphan", "orphan_branch"], cwd=tmp_path, check=True)
        subprocess.run(["git", "rm", "-rf", "."], cwd=tmp_path, check=True, capture_output=True)
        (tmp_path / "orphan.txt").write_text("unrelated history\n")
        subprocess.run(["git", "add", "orphan.txt"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "orphan"], cwd=tmp_path, check=True)
        orphan_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        # Switch back to main, then ask for changed_files relative to the orphan SHA
        subprocess.run(["git", "checkout", "-q", "main"], cwd=tmp_path, check=True)
        with pytest.raises(GitDiffError):
            changed_files(tmp_path, orphan_sha)

    def test_empty_diff_returns_empty_list(self, tmp_path):
        """When HEAD equals merge-base (no changes), returns [] — not an error.

        SPEC: shared-gitutil/changed-files-helper — empty diff returns [], does NOT raise
        """
        _init_repo(tmp_path, branch="main")
        # HEAD IS main; merge-base of main and HEAD is HEAD itself — empty diff.
        result = changed_files(tmp_path, "main")
        assert result == []

    def test_returns_path_objects(self, tmp_path):
        """Each entry in the returned list is a pathlib.Path."""
        _init_repo(tmp_path, branch="main")
        _make_branch(tmp_path, "feature")
        _add_commit(tmp_path, "a.py")

        result = changed_files(tmp_path, "main")
        for item in result:
            assert isinstance(item, Path)


# ---------------------------------------------------------------------------
# file_at_commit
# ---------------------------------------------------------------------------


@requires_git
class TestFileAtCommit:
    """SPEC: shared-gitutil/file-content-at-commit"""

    @pytest.fixture
    def repo(self, tmp_path):
        _init_repo(tmp_path)
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "notes.txt").write_bytes(b"old\r\n\xff")
        subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "old"], cwd=tmp_path, check=True)
        old = gitutil.git_head_sha(tmp_path)
        (tmp_path / "sub" / "notes.txt").write_text("new\n")
        subprocess.run(["git", "commit", "-q", "-am", "new"], cwd=tmp_path, check=True)
        return tmp_path, old

    def test_content_of_a_file_in_an_earlier_commit(self, repo):
        """Scenario: content of a file in an earlier commit — bytes as stored."""
        root, old = repo

        assert file_at_commit(root / "sub", old, "notes.txt") == b"old\r\n\xff"
        assert file_at_commit(root, old, "sub/notes.txt") == b"old\r\n\xff"
        assert file_at_commit(root, gitutil.git_head_sha(root), "sub/notes.txt") == b"new\n"

    def test_no_text_conversion_filter_is_applied(self, repo):
        root, old = repo
        (root / ".gitattributes").write_text("*.txt text eol=lf filter=upper\n")
        subprocess.run(
            ["git", "config", "filter.upper.smudge", "tr a-z A-Z"], cwd=root, check=True
        )

        assert file_at_commit(root, old, "sub/notes.txt") == b"old\r\n\xff"

    @pytest.mark.parametrize(
        ("commit", "path"),
        [
            ("0" * 40, "sub/notes.txt"),
            ("HEAD", "sub/notes.txt"),
            ("--help", "sub/notes.txt"),
            ("", "sub/notes.txt"),
            (None, "missing.txt"),
            (None, "sub/notes.txt\x00"),
        ],
        ids=["unknown-commit", "ref-name", "option", "empty", "missing-path", "nul-in-path"],
    )
    def test_unreadable_content_yields_none(self, repo, commit, path):
        """Scenario: unreadable content yields None."""
        root, old = repo

        assert file_at_commit(root, old if commit is None else commit, path) is None

    def test_outside_a_git_repository_yields_none(self, tmp_path):
        assert file_at_commit(tmp_path, "a" * 40, "notes.txt") is None

    def test_a_commit_that_is_not_an_object_name_does_not_run_git(self, tmp_path, monkeypatch):
        def _no_git(*args, **kwargs):
            raise AssertionError("git must not be started")

        monkeypatch.setattr(gitutil.subprocess, "run", _no_git)

        assert file_at_commit(tmp_path, "main; rm -rf x", "notes.txt") is None

    def test_a_missing_object_is_not_fetched(self, repo, monkeypatch):
        root, old = repo
        seen = {}
        real_run = subprocess.run

        def _spy(command, **kwargs):
            seen.update(kwargs.get("env", {}))
            return real_run(command, **kwargs)

        monkeypatch.setattr(gitutil.subprocess, "run", _spy)
        file_at_commit(root, old, "sub/notes.txt")

        assert seen["GIT_NO_LAZY_FETCH"] == "1"
