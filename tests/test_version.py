"""Version resolution: the resolved string, and the ``--version`` flag.

``test_version_resolved_from_tag`` guards against hatch-vcs silently
shipping a placeholder version: if the installed distribution's version
looks like a fallback (0.0.0 or similar), something went wrong at build
time — most likely a shallow CI checkout that hid the git tag from
hatch-vcs. That test only inspects ``zeppelin.__version__``; it never runs
the CLI, so it did not notice that ``zeppelin --version`` performed its own
metadata lookup under a stale distribution name and crashed. The remaining
tests run the flag through the real entry points and pin the distribution
name to ``pyproject.toml`` so a future rename cannot leave a lookup behind.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner

import zeppelin
from zeppelin.cli import main

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src" / "zeppelin"
_PYPROJECT = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

# "zeppelin, version 1.2.3" / "zeppelin, version 1.2.4.dev3+g1a2b3c4"
_VERSION_LINE = re.compile(r"zeppelin, version \d+\.\d+\.\d+\S*")


def test_version_resolved_from_tag() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+.*", zeppelin.__version__), (
        f"__version__ does not look like PEP 440: {zeppelin.__version__!r}"
    )
    assert not zeppelin.__version__.startswith("0.0.0"), (
        f"__version__ looks like a hatch-vcs fallback: {zeppelin.__version__!r} — "
        "check that the install had full git history (fetch-depth: 0)."
    )


# ---------------------------------------------------------------------------
# Distribution name stays in sync with pyproject.toml
# ---------------------------------------------------------------------------


def test_distribution_name_matches_pyproject() -> None:
    """The name every metadata lookup uses is the name pyproject.toml publishes."""
    assert _PYPROJECT["project"]["name"] == zeppelin.DISTRIBUTION_NAME


def _string_literals_in_metadata_calls(tree: ast.AST) -> list[tuple[int, str]]:
    """Return (line, literal) for string literals passed to version lookups.

    Catches ``version("x")``, ``pkg_version("x")``,
    ``importlib.metadata.version("x")``, ``metadata("x")``,
    ``distribution("x")`` and ``click.version_option(package_name="x")``.
    """
    lookup_names = {"version", "pkg_version", "metadata", "distribution"}
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        args: list[ast.expr] = []
        if name in lookup_names:
            args.extend(node.args[:1])
        if name == "version_option":
            args.extend(kw.value for kw in node.keywords if kw.arg == "package_name")
        hits.extend(
            (node.lineno, a.value)
            for a in args
            if isinstance(a, ast.Constant) and isinstance(a.value, str)
        )
    return hits


def test_no_hardcoded_distribution_name_in_lookups() -> None:
    """No module passes a hardcoded distribution name to a metadata lookup.

    The version is resolved once, in ``zeppelin/__init__.py``, from
    ``DISTRIBUTION_NAME``. A string literal anywhere else is a second source
    of truth that a rename of ``[project].name`` would silently break —
    exactly how ``--version`` came to look up a distribution that no longer
    existed.
    """
    offenders = []
    for path in sorted(_SRC_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        offenders.extend(
            f"{path.relative_to(_REPO_ROOT)}:{line}: {literal!r}"
            for line, literal in _string_literals_in_metadata_calls(tree)
        )
    assert not offenders, "hardcoded distribution-name lookups:\n" + "\n".join(offenders)


def test_lookup_scanner_detects_the_original_defect() -> None:
    """The AST scan above must flag the exact pattern that caused the crash."""
    tree = ast.parse(
        'import click\n@click.version_option(package_name="zeppelin")\ndef main(): ...\n'
        'v = importlib.metadata.version("zeppelin-scanner")\n'
    )
    assert _string_literals_in_metadata_calls(tree) == [
        (2, "zeppelin"),
        (4, "zeppelin-scanner"),
    ]


# ---------------------------------------------------------------------------
# --version through the real entry points
# ---------------------------------------------------------------------------


def test_version_flag_click_runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    result = CliRunner().invoke(main, ["--version"])
    assert result.exception is None, repr(result.exception)
    assert result.exit_code == 0
    assert result.output.strip() == f"zeppelin, version {zeppelin.__version__}"
    assert not (tmp_path / "zeppelin" / "crashes").exists()


def _console_script_target() -> str:
    """Return the ``module:function`` the ``zeppelin`` console script runs."""
    return _PYPROJECT["project"]["scripts"]["zeppelin"]


def test_version_flag_console_script_subprocess(tmp_path: Path) -> None:
    """Run the console-script target in a fresh interpreter, crash handler included.

    The target is read from ``[project.scripts]`` so the test exercises what
    ``zeppelin`` on PATH would run, with the top-level crash handler that
    turned the original failure into a crash report.
    """
    module, func = _console_script_target().split(":")
    env = {**os.environ, "XDG_DATA_HOME": str(tmp_path), "LOCALAPPDATA": str(tmp_path)}
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys; sys.argv[0] = 'zeppelin'; from {module} import {func}; {func}()",
            "--version",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert _VERSION_LINE.fullmatch(proc.stdout.strip()), proc.stdout
    assert "crash" not in proc.stderr.lower(), proc.stderr
    assert not (tmp_path / "zeppelin" / "crashes").exists()


def test_version_flag_without_distribution_metadata(tmp_path: Path) -> None:
    """A source tree that was never installed reports the fallback, not a crash.

    Distribution metadata is hidden by making every ``importlib.metadata``
    version lookup raise ``PackageNotFoundError`` before ``zeppelin`` is
    imported, which is what Python does when ``src/`` is on ``sys.path`` but
    the distribution was never installed.
    """
    module, func = _console_script_target().split(":")
    script = (
        "import importlib.metadata as md, sys\n"
        "def _missing(name):\n"
        "    raise md.PackageNotFoundError(name)\n"
        "md.version = _missing\n"
        "sys.argv[0] = 'zeppelin'\n"
        f"from {module} import {func}\n"
        f"{func}()\n"
    )
    env = {**os.environ, "XDG_DATA_HOME": str(tmp_path), "LOCALAPPDATA": str(tmp_path)}
    proc = subprocess.run(
        [sys.executable, "-c", script, "--version"],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == f"zeppelin, version {zeppelin.FALLBACK_VERSION}"
    assert not (tmp_path / "zeppelin" / "crashes").exists()


def test_result_json_warns_on_fallback_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Result JSON reuses ``__version__`` and still warns when it is the fallback."""
    from zeppelin.result_json import _zeppelin_version

    assert _zeppelin_version() == zeppelin.__version__
    assert "metadata not found" not in capsys.readouterr().err

    monkeypatch.setattr(zeppelin, "__version__", zeppelin.FALLBACK_VERSION)
    assert _zeppelin_version() == zeppelin.FALLBACK_VERSION
    assert "metadata not found" in capsys.readouterr().err
