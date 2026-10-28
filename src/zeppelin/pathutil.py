"""Segment-aware glob matching for path exclusion patterns."""

from collections.abc import Iterable
from fnmatch import fnmatch as _fnmatch_segment


def match_glob(path_str: str, pattern: str) -> bool:
    """Match a relative path against a glob pattern with segment awareness.

    Unlike ``fnmatch.fnmatch``, ``*`` only matches within a single path
    segment (it does not cross ``/``).  ``**`` matches zero or more
    segments, following ``.gitignore`` conventions.

    Examples::

        match_glob("vendor/lib.py", "vendor/*")       # True
        match_glob("vendor/sub/lib.py", "vendor/*")    # False
        match_glob("vendor/sub/lib.py", "vendor/**")   # True
        match_glob("src/vendor/lib.py", "**/vendor/*")  # True
    """
    path_str = path_str.strip("/")
    pattern = pattern.strip("/")
    if not pattern:
        return False

    path_parts = path_str.split("/")
    pat_parts = pattern.split("/")
    return _match_parts(path_parts, pat_parts)


def excludes_whole_tree(relative_dir: str, patterns: Iterable[str]) -> bool:
    """Whether every path under *relative_dir* is excluded by *patterns*.

    Only a subtree-terminated pattern — one whose last segment is ``**``, such
    as ``.git/**`` or ``**/node_modules/**`` — can say anything about a whole
    tree: trailing ``**`` matches any number of further segments, so a matching
    directory's descendants match too. ``build/*`` excludes a directory's own
    files but not its subdirectories, and a literal file pattern excludes
    nothing beneath itself, so neither answers this question.
    """
    return any(
        pattern.strip("/").split("/")[-1] == "**" and match_glob(relative_dir, pattern)
        for pattern in patterns
    )


def _match_parts(path_parts: list[str], pat_parts: list[str]) -> bool:
    """Recursively match path segments against pattern segments."""
    try:
        idx = pat_parts.index("**")
    except ValueError:
        # No ** -- exact segment count must match
        if len(path_parts) != len(pat_parts):
            return False
        return all(_fnmatch_segment(p, pp) for p, pp in zip(path_parts, pat_parts, strict=True))

    prefix = pat_parts[:idx]
    suffix = pat_parts[idx + 1 :]

    # Prefix must match the start of path
    if len(prefix) > len(path_parts):
        return False
    for i, pp in enumerate(prefix):
        if not _fnmatch_segment(path_parts[i], pp):
            return False

    # ** with no suffix matches everything remaining
    if not suffix:
        return True

    # Try matching suffix against every possible tail of the remaining path
    remaining = path_parts[len(prefix) :]
    for start in range(len(remaining) + 1):
        tail = remaining[start:]
        if _match_parts(tail, suffix):
            return True

    return False
