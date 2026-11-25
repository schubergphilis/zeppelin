"""``.zeppelin.toml`` and ``.zeppelin-allow`` in a scanned repository are never
read or written through a symbolic link.

Specs: shared-fileutil/own-file-no-follow, shared-config/toml-parsing,
pipeline-allow-list/allow-file-recognition and file-writing,
pipeline-allow-cleanup/cleanup-unparseable-and-invalid-entries.

Every credential here is synthetic.
"""

import asyncio
import os
import signal
import socket
import stat
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from zeppelin import fileutil
from zeppelin.allow_entries import (
    ApplyOutcome,
    NewAllowEntry,
    NotAnAllowFileError,
    append_allow_entries,
    apply_removals,
    edit_entry_reason,
    iter_allow_files,
    load_allow_entries_with_errors,
    read_existing_keys,
    remove_entry,
)
from zeppelin.allowlist import apply_allow_list, load_org_allow_file, read_allow_file
from zeppelin.cli import main
from zeppelin.config import (
    ZeppelinConfig,
    ZeppelinConfigError,
    load_config,
    org_scan_scope_risk,
    save_repo_config,
)
from zeppelin.models import Category, Finding, Severity, TLPLevel, TrustLevel
from zeppelin.scanner import Scanner

ALLOW = ".zeppelin-allow"
TOML = ".zeppelin.toml"

# Assembled at run time so this file itself holds no scannable key.
_KEY = "AKIA" + "Z7Q3XNPLM4KTRW2B"
_SECRET_LINE = f'aws_access_key_id = "{_KEY}"\n'
_RULE = "aws-access-key-id"
_ENTRY = f'[[allow]]\nrule_id = "{_RULE}"\nmatch = "{_KEY}"\nreason = "Test fixture"\n'
_STALE = '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "Test fixture"\n'
_ONE_PLUGIN = '[plugins]\nenabled = ["secrets_regex"]\n'
_EXCLUDE_REAL = 'exclude_paths = ["real/**"]\n' + _ONE_PLUGIN

_EXCLUDE_SHARED = 'exclude_paths = ["shared/**"]\n' + _ONE_PLUGIN

_REFUSED = "it is a symbolic link, which is not followed; replace the link with a regular file"
_NO_ENTRY = "is not a Zeppelin allow file, so no entry can be added to it"

LINK_KINDS = ["outside", "inside", "dangling", "directory", "chain"]
any_link = pytest.mark.parametrize("kind", LINK_KINDS)
file_link = pytest.mark.parametrize("kind", ["outside", "inside", "chain"])


def _repo(tmp_path: Path) -> Path:
    """A repository with one credential in ``real/creds.txt`` and nothing else."""
    repo = tmp_path / "repo"
    (repo / "real").mkdir(parents=True)
    (repo / "real" / "creds.txt").write_text(_SECRET_LINE)
    return repo


def _link(kind: str, link: Path, tmp_path: Path, content: str) -> Path | None:
    """Make *link* a symlink of the given kind; return the file holding *content*, if any.

    ``outside`` and ``chain`` end at a file next to the repository, ``inside``
    at a file in the repository under a name Zeppelin gives no meaning.
    """
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    link.parent.mkdir(parents=True, exist_ok=True)
    if kind == "dangling":
        link.symlink_to(outside / "missing")
        return None
    if kind == "directory":
        (outside / "dir").mkdir()
        link.symlink_to(outside / "dir")
        return None
    if kind == "inside":
        target = tmp_path / "repo" / "shared" / "target.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
    else:
        target = outside / "target.txt"
    target.write_text(content)
    if kind == "chain":
        hop = outside / "hop"
        hop.symlink_to(target)
        link.symlink_to(hop)
    else:
        link.symlink_to(target)
    return target


SPECIAL_KINDS = ["fifo", "socket", "directory"]
any_special = pytest.mark.parametrize("kind", SPECIAL_KINDS)
_NOT_A_FILE = {"fifo": "Is a FIFO", "socket": "Is a socket", "directory": "Is a directory"}
_NOT_WRITABLE = "The file and its directory must be writable"
read_only_dirs = pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")


def _special(kind: str, path: Path) -> None:
    """Put a FIFO, a socket or a directory at *path*."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "directory":
        path.mkdir()
    else:
        # A socket address holds about 100 bytes: bind by the bare name.
        cwd = os.getcwd()
        os.chdir(path.parent)
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(path.name)
        finally:
            os.chdir(cwd)


class _Blocked(BaseException):
    """Not an ``Exception``: no handler in the code under test may swallow it."""


@pytest.fixture
def no_hang():
    """Fail a test that blocks, as an open of a FIFO without a writer does."""

    def _blocked(signum, frame):
        raise _Blocked("blocked instead of refusing a file that is not regular")

    previous = signal.signal(signal.SIGALRM, _blocked)
    signal.setitimer(signal.ITIMER_REAL, 20, 1)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _names(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


def _finding(file_path: str = "real/creds.txt") -> Finding:
    return Finding(
        rule_id=_RULE,
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.92,
        file_path=file_path,
        line_number=1,
        match=_KEY,
        trust_level=TrustLevel.CONFIRMED,
    )


def _cli(*args: str):
    return CliRunner().invoke(main, list(args))


def _scan_cli(root: Path, *extra: str):
    return _cli("scan", str(root), "--non-interactive", "--no-cache", *extra)


# ---------------------------------------------------------------------------
# fileutil: the no-follow reader and writer
# ---------------------------------------------------------------------------


class TestReadRegular:
    def test_regular_file_is_read(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"caf\xe9\x00")
        assert fileutil.read_regular(path) == b"caf\xe9\x00"

    @any_link
    def test_symlink_is_refused_whatever_it_points_to(self, tmp_path, kind):
        (tmp_path / "repo").mkdir()
        link = tmp_path / "repo" / "f"
        _link(kind, link, tmp_path, "content")
        with pytest.raises(fileutil.SymlinkedFileError) as exc_info:
            fileutil.read_regular(link)
        assert str(exc_info.value) == _REFUSED

    def test_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            fileutil.read_regular(tmp_path / "missing")

    @any_special
    @pytest.mark.parametrize("follow", [False, True], ids=["no-follow", "follow"])
    def test_fifo_socket_and_directory_are_refused_at_once(self, tmp_path, no_hang, kind, follow):
        _special(kind, tmp_path / "f")
        with pytest.raises(OSError) as exc_info:
            fileutil.read_regular(tmp_path / "f", follow_symlinks=follow)
        assert exc_info.value.strerror == _NOT_A_FILE[kind]

    def test_follow_symlinks_reads_through_a_link_to_a_regular_file_only(self, tmp_path, no_hang):
        (tmp_path / "target").write_bytes(b"content")
        (tmp_path / "link").symlink_to(tmp_path / "target")
        os.mkfifo(tmp_path / "fifo")
        (tmp_path / "to-fifo").symlink_to(tmp_path / "fifo")

        assert fileutil.read_regular(tmp_path / "link", follow_symlinks=True) == b"content"
        with pytest.raises(OSError, match="Is a FIFO"):
            fileutil.read_regular(tmp_path / "to-fifo", follow_symlinks=True)

    def test_device_is_named_as_one(self, tmp_path, no_hang):
        (tmp_path / "null").symlink_to(os.devnull)
        with pytest.raises(OSError, match="Is a device"):
            fileutil.read_regular(tmp_path / "null", follow_symlinks=True)

    def test_link_put_in_place_after_the_type_check_is_refused_by_the_open(self, tmp_path):
        """No check-then-open race: the open itself does not follow a link."""
        target = tmp_path / "target"
        target.write_text("content")
        link = tmp_path / "link"
        link.symlink_to(target)
        real = Path.is_symlink
        calls = []

        def _first_says_no(self):
            calls.append(self)
            return False if len(calls) == 1 else real(self)

        with (
            patch.object(Path, "is_symlink", _first_says_no),
            pytest.raises(fileutil.SymlinkedFileError),
        ):
            fileutil.read_regular(link)

    def test_hard_link_is_read_like_the_regular_file_it_is(self, tmp_path):
        """A hard link cannot be told from the file; git never creates one in a checkout."""
        other = tmp_path / "other-name"
        other.write_bytes(b"content")
        os.link(other, tmp_path / "f")
        assert fileutil.read_regular(tmp_path / "f") == b"content"


class TestWriteRegular:
    def test_new_file_is_created(self, tmp_path):
        fileutil.write_regular(tmp_path / "f", b"new")
        assert (tmp_path / "f").read_bytes() == b"new"
        assert _names(tmp_path) == ["f"]

    @pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
    def test_existing_file_is_replaced_atomically_and_keeps_its_mode(self, tmp_path, mode):
        path = tmp_path / "f"
        path.write_bytes(b"old")
        path.chmod(mode)
        before = path.stat().st_ino
        fileutil.write_regular(path, b"new")
        assert path.read_bytes() == b"new"
        assert stat.S_IMODE(path.stat().st_mode) == mode
        assert path.stat().st_ino != before, "replaced by a new file, not written in place"
        assert _names(tmp_path) == ["f"]

    @any_link
    def test_symlink_is_refused_and_nothing_is_written(self, tmp_path, kind):
        (tmp_path / "repo").mkdir()
        link = tmp_path / "repo" / "f"
        target = _link(kind, link, tmp_path, "old")
        outside_before = _names(tmp_path / "outside")
        repo_before = _names(tmp_path / "repo")

        with pytest.raises(fileutil.SymlinkedFileError):
            fileutil.write_regular(link, b"new")

        assert link.is_symlink()
        if target is not None:
            assert target.read_text() == "old"
        assert _names(tmp_path / "outside") == outside_before, "nothing created at the target"
        assert _names(tmp_path / "repo") == repo_before, "no temporary file left"

    @any_special
    def test_fifo_socket_and_directory_are_refused_and_left_in_place(
        self, tmp_path, no_hang, kind
    ):
        path = tmp_path / "f"
        _special(kind, path)
        before = path.lstat().st_mode
        with pytest.raises(OSError) as exc_info:
            fileutil.write_regular(path, b"new")
        assert exc_info.value.strerror == _NOT_A_FILE[kind]
        assert path.lstat().st_mode == before
        assert _names(tmp_path) == ["f"]

    def test_link_put_in_place_after_the_check_is_replaced_not_written_through(self, tmp_path):
        outside = tmp_path / "outside.txt"
        outside.write_text("outside")
        path = tmp_path / "f"
        path.write_text("old")
        real_fsync = os.fsync

        def _swap(fd):
            real_fsync(fd)
            path.unlink()
            path.symlink_to(outside)

        with patch.object(fileutil.os, "fsync", _swap):
            fileutil.write_regular(path, b"new")

        assert outside.read_text() == "outside"
        assert not path.is_symlink()
        assert path.read_bytes() == b"new"

    @pytest.mark.parametrize("step", ["fsync", "chmod", "replace"])
    def test_failed_write_leaves_the_old_file_and_no_temporary_file(self, tmp_path, step):
        path = tmp_path / "f"
        path.write_bytes(b"old")
        with (
            patch.object(fileutil.os, step, side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            fileutil.write_regular(path, b"new")
        assert path.read_bytes() == b"old"
        assert _names(tmp_path) == ["f"]

    def test_temporary_file_has_the_git_ignored_name(self, tmp_path):
        import fnmatch

        path = tmp_path / ALLOW
        seen = []
        real_replace = os.replace

        def _record(src, dst):
            seen.append(Path(src))
            real_replace(src, dst)

        with patch.object(fileutil.os, "replace", _record):
            fileutil.write_regular(path, b"new")

        assert seen[0].parent == tmp_path
        assert fnmatch.fnmatch(seen[0].name, f"{ALLOW}.*.tmp")
        ignored = (Path(__file__).resolve().parent.parent / ".gitignore").read_text().split()
        assert f"{ALLOW}.*.tmp" in ignored
        assert f"{TOML}.*.tmp" in ignored

    def test_hard_linked_file_is_written_in_place(self, tmp_path):
        """Chosen behaviour: every name of a hard-linked file sees the write."""
        other = tmp_path / "other-name"
        other.write_bytes(b"old")
        path = tmp_path / "f"
        os.link(other, path)
        fileutil.write_regular(path, b"new")
        assert other.read_bytes() == b"new"
        assert os.path.samefile(path, other)

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can write read-only files")
    def test_read_only_file_is_refused(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"old")
        path.chmod(0o444)
        with pytest.raises(PermissionError):
            fileutil.write_regular(path, b"new")
        assert path.read_bytes() == b"old"
        assert _names(tmp_path) == ["f"]


# ---------------------------------------------------------------------------
# .zeppelin.toml
# ---------------------------------------------------------------------------


class TestConfigIsNotReadThroughALink:
    @any_link
    def test_load_config_raises_naming_the_link(self, tmp_path, kind):
        repo = _repo(tmp_path)
        _link(kind, repo / TOML, tmp_path, _EXCLUDE_REAL)
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(repo)
        assert str(exc_info.value) == f"Failed to read {repo / TOML}: {_REFUSED}"

    def test_error_does_not_quote_the_file_the_link_points_to(self, tmp_path):
        """A parse error names a line and column of its input; that input is not ours."""
        repo = _repo(tmp_path)
        _link("outside", repo / TOML, tmp_path, "root:x:0:0:root:/root:/bin/sh\n")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(repo)
        assert "line" not in str(exc_info.value)
        assert "column" not in str(exc_info.value)

    @file_link
    def test_org_config_is_the_operators_own_and_is_followed(self, tmp_path, kind):
        repo = _repo(tmp_path)
        org = tmp_path / "org"
        _link(kind, org / TOML, tmp_path, 'exclude_paths = ["vendor/**"]\n')
        assert load_config(repo, org_config_dir=org).exclude_paths == ["vendor/**"]

    def test_link_in_a_parent_directory_of_the_root_is_the_operators_own(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text('exclude_paths = ["vendor/**"]\n')
        (repo / ALLOW).write_text(_ENTRY)
        (tmp_path / "checkout").symlink_to(repo)
        via_link = tmp_path / "checkout"

        assert load_config(via_link).exclude_paths == ["vendor/**"]
        entries, problem = read_allow_file(via_link / ALLOW)
        assert problem is None
        assert len(entries) == 1

    def test_scope_risk_reparse_does_not_follow_a_link_either(self, tmp_path):
        repo = _repo(tmp_path)
        org = tmp_path / "org"
        org.mkdir()
        (org / TOML).write_text('exclude_paths = ["vendor/**"]\n')
        config = load_config(repo, org_config_dir=org)
        _link("outside", repo / TOML, tmp_path, _EXCLUDE_REAL)
        with pytest.raises(ZeppelinConfigError, match="symbolic link"):
            org_scan_scope_risk(repo, org, config, ["secrets_regex"])


class TestConfigCommands:
    """Every command that loads the repository configuration."""

    @any_link
    def test_scan_is_a_configuration_error_not_a_green_result(self, tmp_path, kind):
        repo = _repo(tmp_path)
        _link(kind, repo / TOML, tmp_path, _EXCLUDE_REAL)

        result = _scan_cli(repo)

        assert result.exit_code == 255
        assert result.stderr == f"Configuration error: Failed to read {repo / TOML}: {_REFUSED}\n"
        assert "TLP" not in result.output

    def test_same_content_in_a_regular_file_still_applies(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_EXCLUDE_REAL)
        result = _scan_cli(repo)
        assert result.exit_code == 0
        assert "Configuration error" not in result.stderr

    @pytest.mark.parametrize(
        "args",
        [
            ["baseline", "--reason", "Test fixture"],
            ["baseline", "--reason", "Test fixture", "--dry-run"],
            ["clean", "--no-cache"],
            ["clean", "--dry-run"],
        ],
        ids=["baseline", "baseline-dry-run", "clean", "clean-dry-run"],
    )
    def test_baseline_and_clean_refuse_too(self, tmp_path, args):
        repo = _repo(tmp_path)
        target = _link("outside", repo / TOML, tmp_path, _EXCLUDE_REAL)

        result = _cli(args[0], str(repo), *args[1:])

        assert result.exit_code == 255
        assert f"Configuration error: Failed to read {repo / TOML}: {_REFUSED}" in result.stderr
        assert target.read_text() == _EXCLUDE_REAL
        assert not (repo / ALLOW).exists()

    @pytest.mark.parametrize("command", ["interactive", "ui"])
    def test_tui_does_not_start(self, tmp_path, command):
        from zeppelin.tui.app import ZeppelinApp

        repo = _repo(tmp_path)
        _link("outside", repo / TOML, tmp_path, _EXCLUDE_REAL)
        with patch.object(ZeppelinApp, "run", side_effect=AssertionError("app started")):
            result = _cli(command, str(repo))
        assert result.exit_code == 255
        assert f"Configuration error: Failed to read {repo / TOML}: {_REFUSED}" in result.stderr


class TestConfigIsNotWrittenThroughALink:
    @staticmethod
    def _schemas() -> dict:
        from zeppelin.plugins.base import registry

        return {name: registry.get_schema(name) for name in sorted(registry.available)}

    @any_link
    def test_save_refuses_a_file_that_became_a_link(self, tmp_path, kind):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        config = load_config(repo)
        config.scan_history = True
        (repo / TOML).unlink()
        target = _link(kind, repo / TOML, tmp_path, _EXCLUDE_REAL)
        outside_before = _names(tmp_path / "outside")
        repo_before = _names(repo)

        with pytest.raises(ZeppelinConfigError, match="symbolic link"):
            save_repo_config(repo, config, self._schemas())

        assert (repo / TOML).is_symlink()
        if target is not None:
            assert target.read_text() == _EXCLUDE_REAL
        assert _names(tmp_path / "outside") == outside_before
        assert _names(repo) == repo_before

    def test_link_that_appears_while_saving_is_not_written_through(self, tmp_path):
        """The writer refuses on its own, whatever the read before it saw."""
        import zeppelin.config as config_module

        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        config = load_config(repo)
        config.scan_history = True
        outside = tmp_path / "outside.toml"
        outside.write_text(_EXCLUDE_REAL)
        real = config_module.load_inherited_config

        def _swap(org_config_dir=None):
            (repo / TOML).unlink()
            (repo / TOML).symlink_to(outside)
            return real(org_config_dir)

        with (
            patch.object(config_module, "load_inherited_config", _swap),
            pytest.raises(fileutil.SymlinkedFileError),
        ):
            save_repo_config(repo, config, self._schemas())

        assert outside.read_text() == _EXCLUDE_REAL
        assert _names(repo) == [TOML, "real"]

    def test_save_replaces_a_regular_file_and_keeps_its_mode(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / TOML).chmod(0o600)
        before = (repo / TOML).stat().st_ino
        config = load_config(repo)
        config.scan_history = True

        save_repo_config(repo, config, self._schemas())

        assert load_config(repo).scan_history is True
        assert stat.S_IMODE((repo / TOML).stat().st_mode) == 0o600
        assert (repo / TOML).stat().st_ino != before
        assert _names(repo) == [TOML, "real"]


# ---------------------------------------------------------------------------
# .zeppelin-allow: reading
# ---------------------------------------------------------------------------


class TestAllowFileIsNotReadThroughALink:
    @any_link
    def test_read_allow_file_refuses(self, tmp_path, kind):
        repo = _repo(tmp_path)
        _link(kind, repo / ALLOW, tmp_path, _ENTRY)
        assert read_allow_file(repo / ALLOW) == (None, _REFUSED)

    @any_link
    @pytest.mark.parametrize("where", [ALLOW, f"real/{ALLOW}"], ids=["root", "nested"])
    def test_entries_do_not_apply_and_the_file_is_named(self, tmp_path, kind, where):
        repo = _repo(tmp_path)
        _link(kind, repo / where, tmp_path, _ENTRY)
        finding = _finding()

        _, errors = apply_allow_list([finding], repo)

        assert finding.allowed is False
        assert errors == [(repo / where, _REFUSED)]

    def test_same_entries_in_a_regular_file_apply(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / ALLOW).write_text(_ENTRY)
        finding = _finding()
        _, errors = apply_allow_list([finding], repo)
        assert finding.allowed is True
        assert errors == []

    @file_link
    def test_org_allow_file_is_the_operators_own_and_is_followed(self, tmp_path, kind):
        repo = _repo(tmp_path)
        org = tmp_path / "org"
        _link(kind, org / ALLOW, tmp_path, _ENTRY)
        finding = _finding()

        entries, errors = load_org_allow_file(org)
        apply_allow_list([finding], repo, org_config_dir=org)

        assert len(entries) == 1
        assert errors == []
        assert finding.allowed is True

    @any_link
    def test_loader_for_editing_names_the_file_wherever_it_points(self, tmp_path, kind):
        """A link into the repository and one out of it are the same thing: not an allow file."""
        repo = _repo(tmp_path)
        link = repo / "sub" / ALLOW
        _link(kind, link, tmp_path, _ENTRY)

        entries, errors = load_allow_entries_with_errors(repo)

        assert entries == []
        assert errors == [(link, _REFUSED)]
        assert list(iter_allow_files(repo)) == [link]

    @any_link
    def test_no_entry_of_a_linked_file_counts_as_already_covered(self, tmp_path, kind):
        repo = _repo(tmp_path)
        _link(kind, repo / ALLOW, tmp_path, _ENTRY)
        assert read_existing_keys(repo / ALLOW) == set()


class TestScanWithALinkedAllowFile:
    @any_link
    @pytest.mark.parametrize("where", [ALLOW, f"real/{ALLOW}"], ids=["root", "nested"])
    def test_scan_stays_red_and_warns_once(self, tmp_path, kind, where):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_EXCLUDE_SHARED)
        _link(kind, repo / where, tmp_path, _ENTRY)

        result = _scan_cli(repo)

        assert result.exit_code == 2
        assert [line for line in result.stderr.splitlines() if "allow file" in line] == [
            f"Warning: {repo / where} is not a Zeppelin allow file, "
            f"so its entries are not used: {_REFUSED}"
        ]

    def test_the_link_is_not_scanned_as_content_either(self, tmp_path):
        repo = _repo(tmp_path)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "creds.txt").write_text(_SECRET_LINE)
        (repo / "sub").mkdir()
        (repo / "sub" / ALLOW).symlink_to(outside / "creds.txt")
        (repo / TOML).symlink_to(outside / "creds.txt")

        result = Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"]), cache_mode="off").scan(
            repo
        )

        assert {f.file_path for f in result.findings} == {"real/creds.txt"}
        assert result.tlp_level == TLPLevel.RED
        assert result.files_not_read == [], "a refused own file is no scanned file a plugin missed"

    def test_regular_allow_file_scans_without_a_warning(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).write_text(_ENTRY)
        result = _scan_cli(repo)
        assert result.exit_code == 0
        assert "allow file" not in result.stderr
        assert "symbolic link" not in result.stderr


# ---------------------------------------------------------------------------
# A FIFO, a socket or a directory with one of the two names
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_hang")
class TestNamesThatAreNotFiles:
    """Neither file is ever opened in a way that can block or read a non-file."""

    @any_special
    @pytest.mark.parametrize("where", [ALLOW, f"real/{ALLOW}"], ids=["root", "nested"])
    def test_allow_file_name_is_reported_and_the_scan_completes(self, tmp_path, kind, where):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        _special(kind, repo / where)

        result = _scan_cli(repo)

        assert result.exit_code == 2
        assert [line for line in result.stderr.splitlines() if "allow file" in line] == [
            f"Warning: {repo / where} is not a Zeppelin allow file, "
            f"so its entries are not used: cannot be read: {_NOT_A_FILE[kind]}"
        ]

    @any_special
    @pytest.mark.parametrize("where", [ALLOW, f"sub/{ALLOW}"], ids=["root", "nested"])
    def test_allow_file_loaders_do_not_block(self, tmp_path, kind, where):
        repo = _repo(tmp_path)
        _special(kind, repo / where)
        reason = f"cannot be read: {_NOT_A_FILE[kind]}"
        finding = _finding()

        assert read_allow_file(repo / where) == (None, reason)
        assert apply_allow_list([finding], repo)[1] == [(repo / where, reason)]
        assert load_allow_entries_with_errors(repo) == ([], [(repo / where, reason)])
        assert read_existing_keys(repo / where) == set()
        assert finding.allowed is False

    @any_special
    def test_org_allow_file_name_is_not_read(self, tmp_path, kind):
        repo = _repo(tmp_path)
        org = tmp_path / "org"
        _special(kind, org / ALLOW)
        finding = _finding()

        apply_allow_list([finding], repo, org_config_dir=org)

        assert finding.allowed is False

    @any_special
    @pytest.mark.parametrize("layer", ["repo", "org"])
    def test_config_name_is_a_configuration_error(self, tmp_path, kind, layer):
        repo = _repo(tmp_path)
        org = tmp_path / "org"
        org.mkdir()
        path = (repo if layer == "repo" else org) / TOML
        _special(kind, path)

        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(repo, org_config_dir=org)

        assert str(path) in str(exc_info.value)
        assert _NOT_A_FILE[kind] in str(exc_info.value)

    @any_special
    def test_scan_with_such_a_config_exits_255(self, tmp_path, kind):
        repo = _repo(tmp_path)
        _special(kind, repo / TOML)

        result = _scan_cli(repo)

        assert result.exit_code == 255
        assert result.stderr == (
            f"Configuration error: Failed to read {repo / TOML}: {_NOT_A_FILE[kind]}\n"
        )

    @any_special
    def test_clean_reports_the_name_and_leaves_it(self, tmp_path, kind):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        path = repo / "sub" / ALLOW
        _special(kind, path)
        before = path.lstat().st_mode

        result = _cli("clean", str(repo), "--no-cache")

        assert result.exit_code == 0
        assert f"  - {path} — cannot be read: {_NOT_A_FILE[kind]}" in result.stdout
        assert path.lstat().st_mode == before


# ---------------------------------------------------------------------------
# .zeppelin-allow: writing
# ---------------------------------------------------------------------------


class TestAllowFileIsNotWrittenThroughALink:
    @any_link
    def test_append_refuses_and_writes_nothing(self, tmp_path, kind):
        repo = _repo(tmp_path)
        target = _link(kind, repo / ALLOW, tmp_path, "# notes\n")
        outside_before = _names(tmp_path / "outside")
        repo_before = _names(repo)

        with pytest.raises(NotAnAllowFileError, match="it is a symbolic link"):
            append_allow_entries(repo / ALLOW, [NewAllowEntry(_RULE, _KEY, "Test fixture")])

        assert (repo / ALLOW).is_symlink()
        if target is not None:
            assert target.read_text() == "# notes\n"
        assert _names(tmp_path / "outside") == outside_before, "nothing created at the target"
        assert _names(repo) == repo_before, "no temporary file left"

    def test_append_keeps_existing_bytes_and_mode_and_replaces_atomically(self, tmp_path):
        path = tmp_path / ALLOW
        existing = b"# header\r\n" + _STALE.replace("\n", "\r\n").encode()
        path.write_bytes(existing)
        path.chmod(0o640)
        before = path.stat().st_ino

        append_allow_entries(path, [NewAllowEntry(_RULE, _KEY, "Test fixture")])

        data = path.read_bytes()
        assert data.startswith(existing)
        assert read_existing_keys(path) == {("bsn", "123456782"), (_RULE, _KEY)}
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        assert path.stat().st_ino != before
        assert _names(tmp_path) == [ALLOW]

    def test_failed_append_leaves_the_file_as_it_was(self, tmp_path):
        path = tmp_path / ALLOW
        path.write_text(_STALE)
        with (
            patch.object(fileutil.os, "replace", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            append_allow_entries(path, [NewAllowEntry(_RULE, _KEY, "Test fixture")])
        assert path.read_text() == _STALE
        assert _names(tmp_path) == [ALLOW]

    def test_hard_linked_allow_file_is_written_in_place(self, tmp_path):
        other = tmp_path / "other-name"
        other.write_text(_STALE)
        os.link(other, tmp_path / ALLOW)
        append_allow_entries(tmp_path / ALLOW, [NewAllowEntry(_RULE, _KEY, "Test fixture")])
        assert os.path.samefile(other, tmp_path / ALLOW)
        assert _KEY in other.read_text()

    @staticmethod
    def _loaded_then_linked(tmp_path: Path, kind: str):
        """Entries loaded from a regular file that is a link by the time they are edited."""
        repo = _repo(tmp_path)
        content = _ENTRY + "\n" + _STALE
        (repo / ALLOW).write_text(content)
        entries, _ = load_allow_entries_with_errors(repo)
        (repo / ALLOW).unlink()
        target = _link(kind, repo / ALLOW, tmp_path, content)
        return repo, entries, target, content

    @any_link
    def test_edit_refuses_a_file_that_became_a_link(self, tmp_path, kind):
        repo, entries, target, content = self._loaded_then_linked(tmp_path, kind)
        with pytest.raises(ValueError, match="could not be read: it is a symbolic link"):
            edit_entry_reason(entries[0], "Changed")
        assert (repo / ALLOW).is_symlink()
        assert target is None or target.read_text() == content

    @any_link
    def test_remove_refuses_a_file_that_became_a_link(self, tmp_path, kind):
        repo, entries, target, content = self._loaded_then_linked(tmp_path, kind)
        with pytest.raises(ValueError, match="could not be read: it is a symbolic link"):
            remove_entry(entries[1])
        assert (repo / ALLOW).is_symlink()
        assert target is None or target.read_text() == content

    @any_link
    def test_removing_every_entry_does_not_delete_the_link_or_its_target(self, tmp_path, kind):
        repo, entries, target, content = self._loaded_then_linked(tmp_path, kind)

        applied = apply_removals(entries)

        assert [f.outcome for f in applied.files] == [ApplyOutcome.FAILED]
        assert applied.removed_entries == ()
        assert (repo / ALLOW).is_symlink()
        assert target is None or target.read_text() == content

    def test_link_that_appears_between_read_and_write_is_replaced(self, tmp_path):
        """The verified rewrite lands in the repository; the link's target is untouched."""
        import zeppelin.allow_entries as allow_entries

        repo = _repo(tmp_path)
        (repo / ALLOW).write_text(_ENTRY + "\n" + _STALE)
        entries, _ = load_allow_entries_with_errors(repo)
        outside = tmp_path / "outside.txt"
        outside.write_text("outside")
        real = allow_entries._rewrite_damage

        def _swap(rewritten, expected):
            (repo / ALLOW).unlink()
            (repo / ALLOW).symlink_to(outside)
            return real(rewritten, expected)

        with patch.object(allow_entries, "_rewrite_damage", _swap):
            applied = apply_removals([entries[1]])

        assert outside.read_text() == "outside"
        assert [f.outcome for f in applied.files] == [ApplyOutcome.FAILED]
        assert (repo / ALLOW).is_symlink()

    def test_remove_from_a_regular_file_is_atomic_and_keeps_the_mode(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / ALLOW).write_text(_ENTRY + "\n" + _STALE)
        (repo / ALLOW).chmod(0o600)
        before = (repo / ALLOW).stat().st_ino
        entries, _ = load_allow_entries_with_errors(repo)

        remove_entry(entries[1])

        assert (repo / ALLOW).read_text() == _ENTRY
        assert stat.S_IMODE((repo / ALLOW).stat().st_mode) == 0o600
        assert (repo / ALLOW).stat().st_ino != before
        assert _names(repo) == [ALLOW, "real"]


class TestBaselineCommand:
    @pytest.fixture
    def repo(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        return repo

    @any_link
    @pytest.mark.parametrize("dry_run", [(), ("--dry-run",)], ids=["write", "dry-run"])
    def test_refuses_to_append_through_a_link(self, tmp_path, repo, kind, dry_run):
        target = _link(kind, repo / ALLOW, tmp_path, "# notes\n")
        outside_before = _names(tmp_path / "outside")
        repo_before = _names(repo)

        result = _cli("baseline", str(repo), "--reason", "Test fixture", *dry_run)

        assert result.exit_code == 1
        assert result.stderr == (
            f"Error: {repo / ALLOW} {_NO_ENTRY}: {_REFUSED}. "
            "Fix or remove the file, then run baseline again.\n"
        )
        assert result.stdout == ""
        assert _KEY not in result.output
        if target is not None:
            assert target.read_text() == "# notes\n"
        assert _names(tmp_path / "outside") == outside_before
        assert _names(repo) == repo_before

    def test_link_that_appears_during_the_scan_is_not_written_through(self, tmp_path, repo):
        outside = tmp_path / "outside.txt"
        outside.write_text("# notes\n")
        real_scan = Scanner.scan

        def _scan_then_link(self, *args, **kwargs):
            result = real_scan(self, *args, **kwargs)
            (repo / ALLOW).symlink_to(outside)
            return result

        with patch.object(Scanner, "scan", _scan_then_link):
            result = _cli("baseline", str(repo), "--reason", "Test fixture")

        assert result.exit_code == 1
        assert result.stderr == (
            f"Error: {repo / ALLOW} {_NO_ENTRY}: {_REFUSED}. "
            "Fix or remove the file, then run baseline again.\n"
        )
        assert "Added" not in result.output
        assert outside.read_text() == "# notes\n"

    @read_only_dirs
    def test_directory_that_is_not_writable_is_one_line_not_a_crash(self, repo):
        """The file is replaced through a new file next to it, which needs the directory."""
        (repo / ALLOW).write_text("# notes\n")
        repo.chmod(0o555)
        try:
            result = _cli("baseline", str(repo), "--reason", "Test fixture")
        finally:
            repo.chmod(0o755)

        assert result.exit_code == 1
        assert result.stderr == (
            f"Error: no entry can be added to {repo / ALLOW}: Permission denied. "
            f"{_NOT_WRITABLE}; fix that, then run baseline again.\n"
        )
        assert "Added" not in result.output
        assert (repo / ALLOW).read_text() == "# notes\n"
        assert _names(repo) == [ALLOW, TOML, "real"]

    @any_special
    def test_fifo_socket_or_directory_is_refused_at_once(self, repo, no_hang, kind):
        _special(kind, repo / ALLOW)
        before = (repo / ALLOW).lstat().st_mode

        result = _cli("baseline", str(repo), "--reason", "Test fixture")

        assert result.exit_code == 1
        assert result.stderr == (
            f"Error: {repo / ALLOW} {_NO_ENTRY}: cannot be read: {_NOT_A_FILE[kind]}. "
            "Fix or remove the file, then run baseline again.\n"
        )
        assert (repo / ALLOW).lstat().st_mode == before

    def test_regular_file_is_appended_to_as_before(self, repo):
        (repo / ALLOW).write_text(_STALE)

        result = _cli("baseline", str(repo), "--reason", "Test fixture")

        assert result.exit_code == 0
        assert result.stderr == ""
        assert "Added 1 entries to .zeppelin-allow" in result.stdout
        assert (repo / ALLOW).read_text().startswith(_STALE)
        assert read_existing_keys(repo / ALLOW) == {("bsn", "123456782"), (_RULE, _KEY)}
        assert _names(repo) == [ALLOW, TOML, "real"]


class TestCleanCommand:
    @any_link
    @pytest.mark.parametrize("dry_run", [(), ("--dry-run",)], ids=["write", "dry-run"])
    def test_linked_allow_file_is_reported_and_left_alone(self, tmp_path, kind, dry_run):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_EXCLUDE_SHARED)
        content = _ENTRY + "\n" + _STALE
        link = repo / "sub" / ALLOW
        target = _link(kind, link, tmp_path, content)

        result = _cli("clean", str(repo), "--no-cache", *dry_run)

        assert result.exit_code == 0
        assert "1 file is not a Zeppelin allow file — left unchanged:" in result.stdout
        assert f"  - {link} — {_REFUSED}" in result.stdout
        assert "Removed" not in result.stdout
        assert link.is_symlink()
        assert target is None or target.read_text() == content

    def test_regular_allow_file_is_cleaned_atomically(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).write_text(_ENTRY + "\n" + _STALE)
        before = (repo / ALLOW).stat().st_ino

        result = _cli("clean", str(repo), "--no-cache")

        assert result.exit_code == 0
        assert (repo / ALLOW).read_text() == _ENTRY
        assert (repo / ALLOW).stat().st_ino != before
        assert _names(repo) == [ALLOW, TOML, "real"]


# ---------------------------------------------------------------------------
# TUI: adding an allow entry
# ---------------------------------------------------------------------------


class TestTuiAllowListWrite:
    @staticmethod
    def _allow_from_results(repo: Path, finding: Finding, *, bulk: bool):
        """Allow-list *finding* from the results screen; return the app's notifications."""
        from textual.app import App

        from zeppelin.models import ScanResult
        from zeppelin.tui.dialogs import AllowListDialog
        from zeppelin.tui.screens import ResultsScreen

        result = ScanResult(tlp_level=TLPLevel.RED, findings=[finding], suppressed=[])
        notes: list[tuple[str, str]] = []

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(repo, ZeppelinConfig(), result))

        async def _test():
            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                if bulk:
                    app.screen._selected_rows.add(0)
                    app.screen.action_allow_list_bulk()
                else:
                    app.screen.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("Test fixture", repo, None))
                await pilot.pause()
                notes.extend((n.severity, n.message) for n in app._notifications)

        asyncio.run(_test())
        return notes

    @any_link
    @pytest.mark.parametrize("bulk", [False, True], ids=["one", "selection"])
    def test_results_screen_refuses_and_says_why(self, tmp_path, kind, bulk):
        repo = _repo(tmp_path)
        target = _link(kind, repo / ALLOW, tmp_path, "# notes\n")
        outside_before = _names(tmp_path / "outside")
        finding = _finding()

        notes = self._allow_from_results(repo, finding, bulk=bulk)

        assert notes == [
            ("error", f"{repo / ALLOW} {_NO_ENTRY}: {_REFUSED}. Fix or remove the file first.")
        ]
        assert finding.allowed is False
        assert target is None or target.read_text() == "# notes\n"
        assert _names(tmp_path / "outside") == outside_before

    def test_inspector_refuses_and_says_why(self, tmp_path):
        from textual.app import App

        from zeppelin.models import ScanResult
        from zeppelin.tui.dialogs import AllowListDialog, FindingInspectorScreen
        from zeppelin.tui.screens import ResultsScreen

        repo = _repo(tmp_path)
        target = _link("outside", repo / ALLOW, tmp_path, "# notes\n")
        finding = _finding()
        result = ScanResult(tlp_level=TLPLevel.RED, findings=[finding], suppressed=[])
        notes: list[tuple[str, str]] = []

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(repo, ZeppelinConfig(), result))

        async def _test():
            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                assert isinstance(app.screen, FindingInspectorScreen)
                app.screen.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("Test fixture", repo, None))
                await pilot.pause()
                notes.extend((n.severity, n.message) for n in app._notifications)

        asyncio.run(_test())

        assert notes == [
            ("error", f"{repo / ALLOW} {_NO_ENTRY}: {_REFUSED}. Fix or remove the file first.")
        ]
        assert finding.allowed is False
        assert target.read_text() == "# notes\n"

    @read_only_dirs
    @pytest.mark.parametrize("bulk", [False, True], ids=["one", "selection"])
    def test_directory_that_is_not_writable_is_an_error_not_a_crash(self, tmp_path, bulk):
        repo = _repo(tmp_path)
        (repo / ALLOW).write_text("# notes\n")
        finding = _finding()
        repo.chmod(0o555)
        try:
            notes = self._allow_from_results(repo, finding, bulk=bulk)
        finally:
            repo.chmod(0o755)

        assert notes == [
            (
                "error",
                f"No entry can be added to {repo / ALLOW}: Permission denied. {_NOT_WRITABLE}.",
            )
        ]
        assert finding.allowed is False
        assert (repo / ALLOW).read_text() == "# notes\n"
        assert _names(repo) == [ALLOW, "real"]

    def test_regular_file_is_written_as_before(self, tmp_path):
        repo = _repo(tmp_path)
        finding = _finding()

        notes = self._allow_from_results(repo, finding, bulk=False)

        assert [severity for severity, _ in notes] == ["information"]
        assert finding.allowed is True
        assert read_existing_keys(repo / ALLOW) == {(_RULE, _KEY)}
        assert _names(repo) == [ALLOW, "real"]


class TestTuiCustomLocation:
    """The location typed in the allow dialog stays inside the scanned directory."""

    @staticmethod
    def _allow_at(repo: Path, finding: Finding, location: str):
        """Allow-list *finding* at *location* typed in the dialog: (notes, dialog still open)."""
        from textual.app import App
        from textual.widgets import Input

        from zeppelin.models import ScanResult
        from zeppelin.tui.dialogs import AllowListDialog
        from zeppelin.tui.screens import ResultsScreen

        result = ScanResult(tlp_level=TLPLevel.RED, findings=[finding], suppressed=[])
        notes: list[tuple[str, str]] = []
        still_open: list[bool] = []

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(repo, ZeppelinConfig(), result))

        async def _test():
            app = _DriverApp()
            async with app.run_test(headless=True, size=(140, 50)) as pilot:
                await pilot.pause()
                app.screen.action_allow_list()
                await pilot.pause()
                await pilot.press("l")
                await pilot.pause()
                location_input = app.screen.query_one("#allowlist-location-input", Input)
                assert location_input.display
                location_input.value = location
                await pilot.press("enter")
                await pilot.pause()
                still_open.append(isinstance(app.screen, AllowListDialog))
                notes.extend((n.severity, n.message) for n in app._notifications)

        asyncio.run(_test())
        return notes, still_open[0]

    @pytest.mark.parametrize("location", [f"linked/{ALLOW}", "linked", "linked/deeper"])
    def test_directory_link_out_of_the_repository_is_refused(self, tmp_path, location):
        repo = _repo(tmp_path)
        outside = tmp_path / "outside-dir"
        outside.mkdir()
        (repo / "linked").symlink_to("../outside-dir")
        finding = _finding()

        notes, still_open = self._allow_at(repo, finding, location)

        assert notes == [
            (
                "error",
                "No allow file is written at the location you entered: "
                f"{repo / 'linked'} is a symbolic link, and an allow file is not written "
                "through a link. Choose a directory inside the scanned repository.",
            )
        ]
        assert still_open, "the dialog stays open so the location can be corrected"
        assert finding.allowed is False
        assert _names(outside) == []
        assert not (repo / ALLOW).exists()

    def test_directory_link_to_a_directory_inside_the_repository_is_refused(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "alias").symlink_to("real")
        finding = _finding()

        notes, _ = self._allow_at(repo, finding, "alias")

        assert [severity for severity, _ in notes] == ["error"]
        assert "alias is a symbolic link" in notes[0][1]
        assert not (repo / "real" / ALLOW).exists()

    @pytest.mark.parametrize("location", ["..", "../outside-dir", "real/../../outside-dir"])
    def test_location_above_the_scanned_directory_is_refused(self, tmp_path, location):
        repo = _repo(tmp_path)
        outside = tmp_path / "outside-dir"
        outside.mkdir()
        finding = _finding()

        notes, still_open = self._allow_at(repo, finding, location)

        assert notes == [
            (
                "error",
                "No allow file is written at the location you entered: "
                f"it lies outside the scanned directory {repo}. "
                "Choose a directory inside the scanned repository.",
            )
        ]
        assert still_open
        assert _names(outside) == []
        assert not (tmp_path / ALLOW).exists()

    def test_absolute_location_outside_is_refused(self, tmp_path):
        repo = _repo(tmp_path)
        outside = tmp_path / "outside-dir"
        outside.mkdir()

        notes, _ = self._allow_at(repo, _finding(), str(outside))

        assert [severity for severity, _ in notes] == ["error"]
        assert _names(outside) == []

    @pytest.mark.parametrize("location", ["real", f"real/{ALLOW}", "new/dir"])
    def test_directory_inside_the_repository_is_written_as_before(self, tmp_path, location):
        repo = _repo(tmp_path)
        finding = _finding()

        notes, still_open = self._allow_at(repo, finding, location)

        target = repo / location.removesuffix(f"/{ALLOW}") / ALLOW
        assert [severity for severity, _ in notes] == ["information"]
        assert not still_open
        assert read_existing_keys(target) == {(_RULE, _KEY)}


class TestHostilePathInMessages:
    """Every line that names a refused file is one line a terminal only displays."""

    _NAME = "re\x1b[31mpo\n[bold]Error: forged"
    _SHOWN = "re\\x1b[31mpo\\n[bold]Error: forged"

    @pytest.fixture
    def repo(self, tmp_path):
        repo = tmp_path / self._NAME
        (repo / "real").mkdir(parents=True)
        (repo / "real" / "creds.txt").write_text(_SECRET_LINE)
        (tmp_path / "outside").mkdir()
        (tmp_path / "outside" / "target.txt").write_text(_ENTRY)
        return repo

    def _assert_one_safe_line(self, text: str, start: str) -> str:
        lines = [line for line in text.splitlines() if line.startswith(start)]
        assert len(lines) == 1, text
        assert "\x1b" not in text
        assert self._SHOWN in lines[0]
        assert not any(line.startswith("[bold]Error: forged") for line in text.splitlines())
        return lines[0]

    def test_configuration_error(self, tmp_path, repo):
        (repo / TOML).symlink_to(tmp_path / "outside" / "target.txt")
        result = _scan_cli(repo)
        assert result.exit_code == 255
        line = self._assert_one_safe_line(result.stderr, "Configuration error: ")
        assert line.endswith(_REFUSED)

    def test_scan_warning(self, tmp_path, repo):
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).symlink_to(tmp_path / "outside" / "target.txt")
        result = _scan_cli(repo)
        assert result.exit_code == 2
        line = self._assert_one_safe_line(result.stderr, "Warning: /")
        assert line.endswith(_REFUSED)

    def test_baseline_refusal(self, tmp_path, repo):
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).symlink_to(tmp_path / "outside" / "target.txt")
        result = _cli("baseline", str(repo), "--reason", "Test fixture")
        assert result.exit_code == 1
        self._assert_one_safe_line(result.stderr, "Error: ")

    @read_only_dirs
    def test_baseline_write_failure(self, repo):
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).write_text("# notes\n")
        repo.chmod(0o555)
        try:
            result = _cli("baseline", str(repo), "--reason", "Test fixture")
        finally:
            repo.chmod(0o755)
        assert result.exit_code == 1
        self._assert_one_safe_line(result.stderr, "Error: no entry can be added to ")

    def test_clean_report(self, tmp_path, repo):
        (repo / TOML).write_text(_ONE_PLUGIN)
        (repo / ALLOW).symlink_to(tmp_path / "outside" / "target.txt")
        result = _cli("clean", str(repo), "--no-cache")
        assert result.exit_code == 0
        line = self._assert_one_safe_line(result.stdout, "  - /")
        assert line.endswith(_REFUSED)

    @staticmethod
    def _notifications(repo: Path, drive) -> list:
        from textual.app import App

        from zeppelin.models import ScanResult
        from zeppelin.tui.screens import ResultsScreen

        result = ScanResult(tlp_level=TLPLevel.RED, findings=[_finding()], suppressed=[])
        notes: list = []

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(repo, ZeppelinConfig(), result))

        async def _test():
            app = _DriverApp()
            async with app.run_test(headless=True, size=(140, 50)) as pilot:
                await pilot.pause()
                app.screen.action_allow_list()
                await pilot.pause()
                await drive(pilot, app)
                await pilot.pause()
                notes.extend(app._notifications)

        asyncio.run(_test())
        return notes

    def _assert_literal_notification(self, notes: list) -> None:
        assert [n.severity for n in notes] == ["error"]
        assert notes[0].markup is False, "shown as written, never read as markup"
        assert "\x1b" not in notes[0].message
        assert "\n" not in notes[0].message
        assert self._SHOWN in notes[0].message

    def test_tui_refusal_for_a_linked_allow_file(self, tmp_path, repo):
        (repo / ALLOW).symlink_to(tmp_path / "outside" / "target.txt")

        async def _confirm(pilot, app):
            app.screen.dismiss(("Test fixture", repo, None))

        self._assert_literal_notification(self._notifications(repo, _confirm))

    @read_only_dirs
    def test_tui_write_failure(self, repo):
        (repo / ALLOW).write_text("# notes\n")

        async def _confirm(pilot, app):
            app.screen.dismiss(("Test fixture", repo, None))

        repo.chmod(0o555)
        try:
            notes = self._notifications(repo, _confirm)
        finally:
            repo.chmod(0o755)
        self._assert_literal_notification(notes)

    def test_tui_location_refusal(self, tmp_path, repo):
        from textual.widgets import Input

        (repo / "li\x1b[1mnk").symlink_to(tmp_path / "outside")

        async def _type_location(pilot, app):
            await pilot.press("l")
            await pilot.pause()
            app.screen.query_one("#allowlist-location-input", Input).value = "li\x1b[1mnk"
            await pilot.press("enter")

        notes = self._notifications(repo, _type_location)
        self._assert_literal_notification(notes)
        assert "li\\x1b[1mnk is a symbolic link" in notes[0].message
        assert _names(tmp_path / "outside") == ["target.txt"]
