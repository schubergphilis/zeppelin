"""Zeppelin — repository scanner for AI-readiness classification."""

from importlib.metadata import PackageNotFoundError, version

# The distribution name published in pyproject.toml ``[project].name``. It
# differs from the import package and the command name (both ``zeppelin``).
# This is the only place the version is looked up; everything else reads
# ``__version__`` so a rename cannot leave a stale lookup behind.
DISTRIBUTION_NAME = "zeppelin-scanner"

# Reported when the distribution metadata is absent (running from a source
# tree that was never installed). Builds never produce it: hatch-vcs has no
# fallback_version and fails the build instead.
FALLBACK_VERSION = "0.0.0"

try:
    __version__ = version(DISTRIBUTION_NAME)
except PackageNotFoundError:
    __version__ = FALLBACK_VERSION
