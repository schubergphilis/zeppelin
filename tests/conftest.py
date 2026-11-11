"""Shared test configuration."""

import shutil

import pytest

from tests.corpus_paths import CORPUS_ROOT
from zeppelin.plugins.base import discover_plugins

# Discover and register all plugins so they're available in tests.
discover_plugins()


def _gitleaks_binary_absent() -> bool:
    """Return True when the gitleaks binary is not on PATH."""
    return shutil.which("gitleaks") is None


def pytest_configure(config):
    """Warn once when the local suite runs with gitleaks neutralised.

    Without the binary, the autouse fixture below stubs gitleaks for every
    unmarked test, so a new test that genuinely needs the real plugin but
    forgets ``@pytest.mark.real_gitleaks`` will silently pass with ``[]``.
    CI installs the real binary and catches that; this one-time notice makes
    a degraded local run visible to developers.
    """
    if _gitleaks_binary_absent():
        config.issue_config_time_warning(
            pytest.PytestWarning(
                "gitleaks binary not found on PATH — gitleaks is neutralised "
                "for unmarked tests (see tests/conftest.py). Install gitleaks "
                "for a representative local run; CI installs it automatically."
            ),
            stacklevel=2,
        )


@pytest.fixture(autouse=True)
def _stub_gitleaks_when_absent(request, monkeypatch):
    """Neutralise GitleaksPlugin when the binary is not installed.

    When ``shutil.which("gitleaks")`` returns None AND the test is NOT marked
    ``real_gitleaks``, this fixture monkeypatches
    ``zeppelin.plugins.gitleaks.GitleaksPlugin.scan`` to return ``[]``.

    Effect on the pipeline:
    - gitleaks still appears in ``plugins_ran`` (it "ran", it just found nothing).
    - gitleaks does NOT appear in ``plugins_skipped``.
    - No ``PluginInitError`` is raised.

    When the binary IS present (developer machine or CI with gitleaks installed)
    the fixture is a no-op and the real plugin runs — finding nothing in the
    tiny temporary repos used by integration tests, producing ``[]`` anyway.

    Tests that assert the genuine fail-loud raising behaviour must be marked
    ``@pytest.mark.real_gitleaks`` so this fixture skips them.  Those tests
    mock ``shutil.which`` / ``subprocess.run`` themselves and do not need the
    real binary.
    """
    if request.node.get_closest_marker("real_gitleaks"):
        return
    if not _gitleaks_binary_absent():
        return
    from zeppelin.plugins.gitleaks import GitleaksPlugin

    monkeypatch.setattr(GitleaksPlugin, "scan", lambda self, context: [])


# The sample corpus is fixture data: a synthetic codebase that happens to
# contain Python files. Nothing in it may ever be collected or imported, not
# even a file that a future corpus addition names like a test module. The
# second pattern covers everything below the directory, so the corpus stays
# ignored when `tests/corpus` itself is passed on the command line (pytest
# never ignores a path that was named explicitly, only what lies beneath it).
collect_ignore_glob = [str(CORPUS_ROOT), str(CORPUS_ROOT / "*")]


def pytest_addoption(parser):
    """Register the switch that regenerates the corpus expectation.

    See ``tests/test_corpus_regression.py``. It is an explicit command-line
    option, not an environment variable, so it cannot leak into a run through
    a shell profile or a workflow ``env:`` block; the test additionally refuses
    it in CI.
    """
    parser.addoption(
        "--update-corpus-expectation",
        action="store_true",
        default=False,
        help=(
            "Rewrite tests/corpus/expected-findings.tsv from a fresh scan of the "
            "sample corpus instead of comparing against it. Refused in CI."
        ),
    )
