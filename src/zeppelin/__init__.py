"""Zeppelin — repository scanner for AI-readiness classification."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("zeppelin-scanner")
except PackageNotFoundError:
    __version__ = "0.0.0"
