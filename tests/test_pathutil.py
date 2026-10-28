"""Tests for segment-aware glob matching in pathutil.match_glob."""

import pytest

from zeppelin.pathutil import match_glob


# ---------------------------------------------------------------------------
# Literal matching
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("a/b.py", "a/b.py", True),
        ("a/b.py", "a/c.py", False),
        ("a/b.py", "b.py", False),  # different depth
    ],
)
def test_literal(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# Single * — must not cross /
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("vendor/lib.py", "vendor/*", True),
        ("vendor/sub/lib.py", "vendor/*", False),  # KEY: the bug this fixes
        ("data.csv", "*.csv", True),
        ("sub/data.csv", "*.csv", False),  # * does not cross /
        ("vendor/lib.py", "*/lib.py", True),
    ],
)
def test_single_star(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# ** at end (recursive suffix)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("vendor/lib.py", "vendor/**", True),
        ("vendor/sub/deep/lib.py", "vendor/**", True),
        (".git/objects/ab/cd1234", ".git/**", True),
    ],
)
def test_double_star_at_end(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# ** at start
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("a/b/c.csv", "**/*.csv", True),
        ("c.csv", "**/*.csv", True),  # ** matches zero segments
        ("sub/.zeppelin-allow", "**/.zeppelin-allow", True),
    ],
)
def test_double_star_at_start(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# ** in middle (zero-or-more segment bridge)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("a/b.py", "a/**/b.py", True),  # ** matches zero segments
        ("a/x/b.py", "a/**/b.py", True),
        ("a/x/y/b.py", "a/**/b.py", True),
    ],
)
def test_double_star_in_middle(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# ** anywhere with prefix (**/vendor/*)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("a/b/vendor/lib.py", "**/vendor/*", True),
        ("vendor/lib.py", "**/vendor/*", True),
        ("vendor/sub/lib.py", "**/vendor/*", False),  # trailing * still doesn't recurse
    ],
)
def test_double_star_with_prefix(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# Multiple ** segments
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("a/b/c/d/e.py", "a/**/c/**/e.py", True),
        ("a/c/e.py", "a/**/c/**/e.py", True),  # both ** match zero segments
    ],
)
def test_multiple_double_star(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# Bare filename (no path separator in pattern)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        (".zeppelin-cache.json", ".zeppelin-cache.json", True),
        ("sub/.zeppelin-cache.json", ".zeppelin-cache.json", False),
    ],
)
def test_bare_filename(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        ("anything", "", False),  # empty pattern always False
        ("vendor/lib.py", "/vendor/**", True),  # leading / stripped from pattern
        ("/vendor/lib.py", "vendor/**", True),  # leading / stripped from path
        ("vendor/lib.py", "vendor/**/", True),  # trailing / stripped from pattern
        ("vendor/lib.py/", "vendor/**", True),  # trailing / stripped from path
        ("a/b/c.py", "**", True),  # bare ** matches any path
        ("file.py", "**", True),  # bare ** matches single segment
        ("", "**", True),  # empty path: "".split("/") -> [""], ** matches
        ("a/b.py", "a/?.py", True),  # ? matches single character
        ("a/bc.py", "a/?.py", False),  # ? does not match two characters
        ("vendor/", "vendor/*", False),  # trailing / stripped, "vendor" has no child
        ("a/b/c.py", "a/**/**/c.py", True),  # consecutive ** segments
    ],
)
def test_edge_cases(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected


# ---------------------------------------------------------------------------
# DEFAULT_EXCLUDES patterns — verify the exact patterns used in production
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path_str, pattern, expected",
    [
        # .git/**
        (".git/HEAD", ".git/**", True),
        (".git/objects/ab/cd1234", ".git/**", True),
        # .venv/**
        (".venv/lib/python3.13/site.py", ".venv/**", True),
        # **/node_modules/**
        ("node_modules/axios/index.js", "**/node_modules/**", True),
        ("packages/foo/node_modules/bar/index.js", "**/node_modules/**", True),
        # **/__pycache__/**
        ("__pycache__/mod.pyc", "**/__pycache__/**", True),
        ("src/zeppelin/__pycache__/mod.pyc", "**/__pycache__/**", True),
    ],
)
def test_default_exclude_patterns(path_str: str, pattern: str, expected: bool) -> None:
    assert match_glob(path_str, pattern) is expected
