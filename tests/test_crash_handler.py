"""Tests for the crash handler module.

Covers write_crash_file, handle_crash, and CLI integration.
"""

from __future__ import annotations

import os
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import click
import pytest

from zeppelin.crash_handler import handle_crash, write_crash_file

_SRC = Path(__file__).resolve().parents[1] / "src"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_exc_with_tb(msg: str = "something went wrong") -> RuntimeError:
    """Return a RuntimeError that has a real traceback attached."""
    try:
        raise RuntimeError(msg)
    except RuntimeError as exc:
        return exc


# ---------------------------------------------------------------------------
# 4.1 — write_crash_file basics
# ---------------------------------------------------------------------------


class TestWriteCrashFileBasics:
    """Basic contract for write_crash_file."""

    def test_file_is_created(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        assert path.exists(), "crash file must be created at the returned path"

    def test_returned_path_points_to_created_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        assert path.is_file()

    def test_contains_crash_report_header(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        text = path.read_text(encoding="utf-8")
        assert "Zeppelin Crash Report" in text

    def test_contains_context_string(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="my-custom-context")
        text = path.read_text(encoding="utf-8")
        assert "my-custom-context" in text

    def test_contains_exception_type(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb("boom")
        path = write_crash_file(exc, context="scan")
        text = path.read_text(encoding="utf-8")
        assert "RuntimeError" in text

    def test_contains_exception_message(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb("very specific message 9876")
        path = write_crash_file(exc, context="scan")
        text = path.read_text(encoding="utf-8")
        assert "very specific message 9876" in text

    def test_contains_traceback(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        text = path.read_text(encoding="utf-8")
        assert "Traceback" in text

    def test_filename_matches_pattern(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        assert path.name.startswith("crash_")
        assert path.suffix == ".txt"

    @pytest.mark.parametrize("context", ["scan", "tui", "cli", "test-context"])
    def test_context_label_variants(self, tmp_path, monkeypatch, context):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context=context)
        assert context in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 4.2 — fallback to temp dir
# ---------------------------------------------------------------------------


class TestWriteCrashFileFallback:
    """When the primary crash dir is not writable, fall back to tempdir.

    The reliable way to force an OSError from mkdir — regardless of whether the
    test runs as root — is to point _crash_dir() at a path whose *parent is an
    existing regular file*.  mkdir(parents=True) cannot traverse a file, so it
    raises NotADirectoryError (a subclass of OSError) on every platform.
    """

    @pytest.fixture()
    def blocked_crash_dir(self, tmp_path) -> Path:
        """Return a path that cannot be created because its parent is a file."""
        blocker = tmp_path / "not_a_dir"
        blocker.write_text("i am a file, not a directory")
        return blocker / "zeppelin" / "crashes"

    def test_falls_back_to_tempdir(self, monkeypatch, blocked_crash_dir):
        monkeypatch.setattr(
            "zeppelin.crash_handler._crash_dir",
            lambda: blocked_crash_dir,
        )
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        assert str(path).startswith(tempfile.gettempdir()), (
            f"expected path inside {tempfile.gettempdir()!r}, got {path!r}"
        )

    def test_fallback_file_is_actually_created(self, monkeypatch, blocked_crash_dir):
        monkeypatch.setattr(
            "zeppelin.crash_handler._crash_dir",
            lambda: blocked_crash_dir,
        )
        exc = _make_exc_with_tb()
        path = write_crash_file(exc, context="scan")
        assert path.exists()

    def test_fallback_file_contains_report(self, monkeypatch, blocked_crash_dir):
        monkeypatch.setattr(
            "zeppelin.crash_handler._crash_dir",
            lambda: blocked_crash_dir,
        )
        exc = _make_exc_with_tb("fallback test error")
        path = write_crash_file(exc, context="scan")
        text = path.read_text(encoding="utf-8")
        assert "Zeppelin Crash Report" in text
        assert "fallback test error" in text


# ---------------------------------------------------------------------------
# 4.3 — handle_crash behavior
# ---------------------------------------------------------------------------


class TestHandleCrashBehavior:
    """handle_crash must exit 255, emit a user-friendly message, keep traceback out of stderr."""

    def test_raises_system_exit_255(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        with pytest.raises(SystemExit) as exc_info:
            handle_crash(exc, context="scan")
        assert exc_info.value.code == 255

    def test_stderr_contains_crash_file_path(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        with pytest.raises(SystemExit):
            handle_crash(exc, context="scan")
        err = capsys.readouterr().err
        assert str(tmp_path) in err, "crash file path must appear in stderr"

    def test_stderr_contains_unexpected_error(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb()
        with pytest.raises(SystemExit):
            handle_crash(exc, context="scan")
        err = capsys.readouterr().err
        assert "unexpected error" in err

    def test_stderr_does_not_contain_raw_traceback(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb("secret traceback marker 1234")
        with pytest.raises(SystemExit):
            handle_crash(exc, context="scan")
        err = capsys.readouterr().err
        # The raw traceback and exception detail must be in the file, not on stderr
        assert "Traceback (most recent call last)" not in err
        assert "secret traceback marker 1234" not in err

    def test_crash_file_contains_traceback(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = _make_exc_with_tb("traceback in file check")
        with pytest.raises(SystemExit):
            handle_crash(exc, context="scan")
        crash_files = list(tmp_path.rglob("crash_*.txt"))
        assert len(crash_files) == 1
        assert "Traceback" in crash_files[0].read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 4.4 — handle_crash resilience
# ---------------------------------------------------------------------------


class TestHandleCrashResilience:
    """handle_crash must never propagate an error from write_crash_file."""

    def test_still_exits_255_when_write_fails(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        with patch("zeppelin.crash_handler.write_crash_file", side_effect=OSError("disk full")):
            exc = _make_exc_with_tb()
            with pytest.raises(SystemExit) as exc_info:
                handle_crash(exc, context="scan")
        assert exc_info.value.code == 255
        # The original exception's traceback must appear on stderr, not the OSError
        captured = capsys.readouterr()
        assert "RuntimeError" in captured.err
        assert "disk full" not in captured.err

    def test_no_os_error_propagates(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        with patch("zeppelin.crash_handler.write_crash_file", side_effect=OSError("disk full")):
            exc = _make_exc_with_tb()
            # Must not raise OSError — only SystemExit
            with pytest.raises(SystemExit):
                handle_crash(exc, context="scan")


# ---------------------------------------------------------------------------
# 4.5 — CLI integration: unhandled exception triggers crash handler
# ---------------------------------------------------------------------------


class TestHandleCrashIntegration:
    """Integration: handle_crash wires up correctly end-to-end."""

    def test_handle_crash_integration(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        exc = RuntimeError("integration test error")
        try:
            raise exc
        except RuntimeError as caught:
            exc = caught  # give it a real traceback

        with pytest.raises(SystemExit) as exc_info:
            handle_crash(exc, context="scan")

        assert exc_info.value.code == 255

        err = capsys.readouterr().err
        assert "unexpected error" in err
        assert str(tmp_path) in err
        # Raw traceback must NOT appear on stderr
        assert "RuntimeError" not in err

        crash_files = list(tmp_path.rglob("crash_*.txt"))
        assert len(crash_files) == 1
        content = crash_files[0].read_text(encoding="utf-8")
        assert "RuntimeError" in content
        assert "integration test error" in content

    def test_cli_entry_calls_handle_crash_on_unhandled_exception(
        self, tmp_path, monkeypatch, capsys
    ):
        """_cli_entry wraps main() and calls handle_crash on unhandled BaseException."""
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

        def _raise_runtime_error():
            raise RuntimeError("unhandled from main")

        monkeypatch.setattr("zeppelin.cli.main", _raise_runtime_error)

        from zeppelin.cli import _cli_entry

        with pytest.raises(SystemExit) as exc_info:
            _cli_entry()

        assert exc_info.value.code == 255
        crash_files = list(tmp_path.rglob("crash_*.txt"))
        assert len(crash_files) == 1
        err = capsys.readouterr().err
        assert str(tmp_path) in err


class TestNoClassificationIsNotATlpExitCode:
    """A run that produced no TLP classification must not exit 0, 1 (AMBER) or 2 (RED)."""

    @pytest.fixture
    def repo(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "notes.txt").write_text("nothing to see\n")
        return repo

    def _run_cli(self, monkeypatch, *args: str) -> int:
        from zeppelin.cli import _cli_entry

        monkeypatch.setattr("sys.argv", ["zeppelin", *args])
        with pytest.raises(SystemExit) as exc_info:
            _cli_entry()
        return exc_info.value.code

    def test_exception_inside_scan_exits_255(self, repo, tmp_path, monkeypatch, capsys):
        from zeppelin.scanner import Scanner

        crash_home = tmp_path / "xdg"
        monkeypatch.setenv("XDG_DATA_HOME", str(crash_home))

        def _explode(self, *args, **kwargs):
            raise RuntimeError("forced failure inside the scan")

        monkeypatch.setattr(Scanner, "scan", _explode)

        code = self._run_cli(monkeypatch, "scan", str(repo), "--non-interactive", "--no-cache")

        assert code == 255
        err = capsys.readouterr().err
        assert "unexpected error" in err
        assert str(crash_home) in err
        assert "forced failure inside the scan" not in err
        reports = list(crash_home.rglob("crash_*.txt"))
        assert len(reports) == 1
        assert "forced failure inside the scan" in reports[0].read_text(encoding="utf-8")

    def test_ctrl_c_during_scan_exits_130_without_crash_file(
        self, repo, tmp_path, monkeypatch, capsys
    ):
        from zeppelin.scanner import Scanner

        crash_home = tmp_path / "xdg"
        monkeypatch.setenv("XDG_DATA_HOME", str(crash_home))

        def _interrupt(self, *args, **kwargs):
            raise KeyboardInterrupt

        monkeypatch.setattr(Scanner, "scan", _interrupt)

        code = self._run_cli(monkeypatch, "scan", str(repo), "--non-interactive", "--no-cache")

        assert code == 130
        err = capsys.readouterr().err
        assert "Aborted!" in err
        assert "unexpected error" not in err
        assert list(crash_home.rglob("crash_*.txt")) == []

    @pytest.mark.parametrize(
        ("raised", "expected"),
        [
            (click.Abort(), 255),
            (EOFError(), 255),
            (click.ClickException("cannot continue"), 255),
            (click.UsageError("bad flags"), 255),
        ],
    )
    def test_click_exit_1_paths_do_not_exit_1(self, raised, expected, repo, monkeypatch):
        from zeppelin.scanner import Scanner

        def _raise(self, *args, **kwargs):
            raise raised

        monkeypatch.setattr(Scanner, "scan", _raise)

        code = self._run_cli(monkeypatch, "scan", str(repo), "--non-interactive", "--no-cache")

        assert code == expected

    def test_oserror_inside_the_scan_is_still_a_crash(self, repo, tmp_path, monkeypatch, capsys):
        from zeppelin.scanner import Scanner

        crash_home = tmp_path / "xdg"
        monkeypatch.setenv("XDG_DATA_HOME", str(crash_home))

        def _raise(self, *args, **kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(Scanner, "scan", _raise)

        code = self._run_cli(monkeypatch, "scan", str(repo), "--non-interactive", "--no-cache")

        assert code == 255
        assert "unexpected error" in capsys.readouterr().err
        assert len(list(crash_home.rglob("crash_*.txt"))) == 1

    @pytest.mark.parametrize("output_format", ["terminal", "json", "sarif"])
    @pytest.mark.parametrize(
        "sink",
        [
            "closed-pipe",
            pytest.param(
                "dev-full",
                marks=pytest.mark.skipif(
                    not Path("/dev/full").exists(), reason="no /dev/full on this platform"
                ),
            ),
        ],
    )
    @pytest.mark.parametrize(
        "secrets",
        [
            pytest.param(1, id="fails-at-exit-flush"),
            pytest.param(400, id="fails-during-output"),
        ],
    )
    def test_unwritable_stdout_exits_255(self, output_format, sink, secrets, repo, tmp_path):
        rng = random.Random(7)
        alphabet = string.ascii_letters + string.digits
        (repo / "settings.env").write_text(
            "".join(
                f'GITHUB_TOKEN_{i} = "ghp_{"".join(rng.choices(alphabet, k=36))}"\n'
                for i in range(secrets)
            )
        )
        xdg = tmp_path / "xdg"
        env = dict(os.environ, XDG_DATA_HOME=str(xdg), PYTHONPATH=str(_SRC))
        if sink == "closed-pipe":
            read_end, write_end = os.pipe()
            os.close(read_end)
        else:
            write_end = os.open("/dev/full", os.O_WRONLY)
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from zeppelin.cli import _cli_entry; _cli_entry()",
                    *("scan", str(repo), "--non-interactive", "--no-cache"),
                    *("--disable-plugin", "gitleaks", "--disable-plugin", "presidio_pii"),
                    *("--format", output_format),
                ],
                stdout=write_end,
                stderr=subprocess.PIPE,
                env=env,
                timeout=300,
                check=False,
            )
        finally:
            os.close(write_end)

        err = proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 255, err
        assert "could not be written" in err
        assert "Traceback" not in err
        assert "Exception ignored" not in err
        assert not xdg.exists()

    @pytest.mark.parametrize(
        ("closed", "expected"),
        [((1,), 255), ((2,), 2), ((1, 2), 255)],
        ids=["stdout", "stderr", "both"],
    )
    def test_closed_standard_stream_is_not_a_crash(self, closed, expected, repo, tmp_path):
        (repo / "settings.env").write_text(f'GITHUB_TOKEN = "ghp_{"aB3dE6gH9k" * 3}xY7zQ1"\n')
        xdg = tmp_path / "xdg"
        env = dict(os.environ, XDG_DATA_HOME=str(xdg), PYTHONPATH=str(_SRC))
        err_file = tmp_path / "stderr.txt"
        with err_file.open("wb") as err:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from zeppelin.cli import _cli_entry; _cli_entry()",
                    *("scan", str(repo), "--non-interactive", "--no-cache"),
                    *("--disable-plugin", "gitleaks", "--disable-plugin", "presidio_pii"),
                ],
                stdout=subprocess.DEVNULL,
                stderr=err,
                # Closed in the child before exec, so Python starts with that stream None.
                preexec_fn=lambda: [os.close(fd) for fd in closed],
                env=env,
                timeout=300,
                check=False,
            )

        assert proc.returncode == expected
        assert not xdg.exists()
        if closed == (1,):
            assert "the scan output could not be written: stdout is closed" in err_file.read_text()


# ---------------------------------------------------------------------------
# 4.6 — KeyboardInterrupt is NOT treated as a crash
# ---------------------------------------------------------------------------


class TestKeyboardInterruptNotCrash:
    """_cli_entry must re-raise KeyboardInterrupt without writing a crash file."""

    def test_keyboard_interrupt_is_reraised(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        from zeppelin.cli import _cli_entry

        monkeypatch.setattr(
            "zeppelin.cli.main",
            lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
        )
        with pytest.raises(KeyboardInterrupt):
            _cli_entry()

    def test_keyboard_interrupt_does_not_create_crash_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        from zeppelin.cli import _cli_entry

        monkeypatch.setattr(
            "zeppelin.cli.main",
            lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
        )
        with pytest.raises(KeyboardInterrupt):
            _cli_entry()

        assert list(tmp_path.rglob("crash_*.txt")) == [], (
            "KeyboardInterrupt must not produce a crash file"
        )

    def test_keyboard_interrupt_not_converted_to_system_exit(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        from zeppelin.cli import _cli_entry

        monkeypatch.setattr(
            "zeppelin.cli.main",
            lambda: (_ for _ in ()).throw(KeyboardInterrupt()),
        )
        # Must raise KeyboardInterrupt, not SystemExit
        with pytest.raises(KeyboardInterrupt):
            _cli_entry()
