"""Git metadata helpers.

Small, synchronous wrappers around the `git` CLI used by scan-time code that
needs repository metadata (HEAD sha, current branch, `owner/repo` slug from
the origin remote URL). Keeping these in their own module lets callers be
tested in isolation and makes it obvious where any `subprocess.run(["git", …])`
call lives.

All functions degrade gracefully when git is not installed, when the path is
not a git repository, or when the requested metadata is unavailable. The
returning-None contract is intentional — callers compose these into
best-effort metadata (see `zeppelin.result_json`).

Exception to the fail-soft contract: ``changed_files`` is deliberately
*fail-loud*. A requested diff scope that cannot be computed (no repo, unknown
base ref, too-shallow checkout) raises :class:`GitDiffError` rather than
returning ``None`` — a diff scan that silently found zero files would report a
false GREEN, the exact failure mode the project forbids. Metadata is
best-effort; a requested scan scope is not.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from zeppelin.pathutil import find_executable, printable_path


class GitDiffError(Exception):
    """Raised when a requested git diff scope cannot be computed.

    Unlike the rest of this module (which fails soft, returning ``None``),
    ``changed_files`` raises this typed error when the scan scope it was asked
    to resolve is unobtainable: the path is not a git repo, git is unavailable,
    the base ref is unknown, or the checkout is too shallow to contain the
    merge-base. The CLI maps it to exit 255 (a non-TLP code) so a diff scope
    that cannot be computed is never mistaken for a clean GREEN scan.
    """


@dataclass(frozen=True, slots=True)
class GitMetadata:
    """Git metadata extracted from a scanned repo root."""

    repo: str | None
    ref: str | None
    sha: str | None


def inspect_git(scan_root: Path) -> GitMetadata:
    """Extract repo (owner/name), ref, and HEAD sha for the scanned root.

    Returns all-None when the scan root is not inside a git working tree or
    when git is not available.
    """
    if not scan_root.exists():
        return GitMetadata(None, None, None)

    # Resolve to a directory — git -C requires an existing directory.
    probe_dir = scan_root if scan_root.is_dir() else scan_root.parent
    if not is_git_repo(probe_dir):
        return GitMetadata(None, None, None)

    sha = git_head_sha(probe_dir)
    ref = git_symbolic_ref(probe_dir)
    repo = git_repo_slug(probe_dir)
    return GitMetadata(repo=repo, ref=ref, sha=sha)


def is_git_repo(path: Path) -> bool:
    """Check whether ``path`` is inside a git working tree."""
    result = run_git(path, ["rev-parse", "--is-inside-work-tree"])
    return result is not None and result.strip() == "true"


def git_toplevel(path: Path) -> str | None:
    """Return the absolute path of the git working-tree root, or None.

    Fail-soft (returns None when git is unavailable or ``path`` is not a
    working tree), used by the CLI to verify a diff scan's root is the repo
    root — ``changed_files`` returns repo-root-relative paths, so a
    subdirectory scan root would otherwise double-prefix and silently scan
    nothing.
    """
    result = run_git(path, ["rev-parse", "--show-toplevel"])
    if result is None:
        return None
    top = result.strip()
    return top or None


def git_head_sha(path: Path) -> str | None:
    """Return the HEAD commit SHA, or None when unavailable."""
    result = run_git(path, ["rev-parse", "HEAD"])
    if result is None:
        return None
    sha = result.strip()
    return sha or None


def git_symbolic_ref(path: Path) -> str | None:
    """Return the current branch name, or None when detached/unavailable."""
    result = run_git(path, ["symbolic-ref", "--short", "HEAD"])
    if result is None:
        return None
    ref = result.strip()
    return ref or None


def git_repo_slug(path: Path) -> str | None:
    """Extract ``owner/repo`` from the origin remote URL, when available.

    Supports https and ssh GitHub URLs. Returns None if no origin is
    configured or the URL does not parse into owner/repo form.
    """
    url = run_git(path, ["config", "--get", "remote.origin.url"])
    if url is None:
        return None
    url = url.strip()
    if not url:
        return None
    # Strip trailing .git
    if url.endswith(".git"):
        url = url[: -len(".git")]
    # git@github.com:owner/repo
    if url.startswith("git@") and ":" in url:
        _, _, path_part = url.partition(":")
    elif "://" in url:
        _, _, after_scheme = url.partition("://")
        # Drop userinfo if present (user@host/...)
        host_and_path = after_scheme.split("@", 1)[-1]
        _, _, path_part = host_and_path.partition("/")
    else:
        return None

    parts = [p for p in path_part.split("/") if p]
    if len(parts) < 2:
        return None
    return f"{parts[-2]}/{parts[-1]}"


def changed_files(root: Path, base_ref: str) -> list[Path]:
    """Return repo-relative paths changed since ``base_ref`` (fail-loud).

    Computes the PR-style "changed files" set: the merge-base of ``base_ref``
    and ``HEAD`` is resolved, then ``git diff --name-only --diff-filter=ACMRT``
    is run from that merge-base to ``HEAD``. This is three-dot / merge-base
    semantics — changes introduced on the branch since it diverged from the
    base, not changes the base made afterward.

    ``--diff-filter=ACMRT`` keeps Added, Copied, Modified, Renamed (new path),
    and Type-changed files and drops Deleted files (nothing to scan).

    An empty diff is a legitimate empty list, NOT an error. Only an
    unresolvable scope raises :class:`GitDiffError`:

    - ``root`` is not a git working tree;
    - git is unavailable, ``base_ref`` is unknown, or the checkout is too
      shallow to contain a common ancestor (merge-base unresolvable);
    - the diff itself fails to run.
    """
    if not is_git_repo(root):
        raise GitDiffError(
            f"{printable_path(root)} is not a git repository; --changed-since requires a git "
            "checkout to compute the changed-file set."
        )

    merge_base = run_git(root, ["merge-base", base_ref, "HEAD"])
    if merge_base is None:
        raise GitDiffError(
            f"Could not resolve a merge-base between {base_ref!r} and HEAD. The "
            "base ref may be unknown or the checkout too shallow to contain a "
            "common ancestor. Fetch the base ref (e.g. `git fetch origin "
            f"{base_ref}`) or check out with full history (`fetch-depth: 0`)."
        )
    merge_base = merge_base.strip()
    if not merge_base:
        raise GitDiffError(
            f"Empty merge-base between {base_ref!r} and HEAD; cannot compute the "
            "changed-file set. Fetch the base ref or check out with full history "
            "(`fetch-depth: 0`)."
        )

    # `-c core.quotePath=false` keeps non-ASCII bytes verbatim (git's default
    # octal-escapes and double-quotes them, e.g. `"caf\303\251.py"`, which would
    # become a bogus path that no longer resolves to the real file — a silent
    # false negative on an accented filename). `-z` NUL-separates the records so
    # a filename containing a literal newline cannot split into two phantom
    # paths either. Together they make the parse robust for the international
    # filenames Zeppelin's target users actually have.
    diff = run_git(
        root,
        [
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "-z",
            "--diff-filter=ACMRT",
            merge_base,
            "HEAD",
            # Terminate revisions; with no pathspecs following, this defends
            # against a ref/path ambiguity even though merge_base is a SHA.
            "--",
        ],
    )
    if diff is None:
        raise GitDiffError(
            f"Failed to compute the diff between {merge_base} and HEAD for base ref {base_ref!r}."
        )

    return [Path(name) for name in diff.split("\0") if name]


_OBJECT_NAME = re.compile(r"[0-9a-fA-F]{4,64}")


def file_at_commit(directory: Path, commit: str, path: str) -> bytes | None:
    """Return the bytes of *path* as stored in *commit*, or None when they cannot be read.

    *path* is relative to *directory*, which lies inside the working tree.
    Fail-soft like the metadata helpers: the caller decides what an unreadable
    file means. ``cat-file blob`` returns the object as stored (no filter, no
    text conversion, no hook), and ``GIT_NO_LAZY_FETCH`` keeps a partial clone
    from fetching a missing object from its remote.
    """
    if not _OBJECT_NAME.fullmatch(commit):
        return None
    git = find_executable("git")
    if git is None:
        return None
    try:
        completed = subprocess.run(
            [git, "-C", str(directory), "cat-file", "blob", f"{commit}:./{path}"],
            capture_output=True,
            check=False,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        )
    except (OSError, ValueError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def run_git(path: Path, args: list[str]) -> str | None:
    """Run a git command under ``path`` and return stdout, or None on failure.

    Returns None when git is not in an absolute ``PATH`` entry, when the subprocess cannot be
    launched (any OSError, which includes FileNotFoundError), or when git
    exits with a non-zero status.

    Output is decoded as UTF-8 with ``errors="surrogateescape"`` rather than
    relying on the locale-preferred encoding (what bare ``text=True`` uses).
    ``changed_files`` runs ``git diff`` with ``core.quotePath=false``, so git
    emits raw path bytes; under a non-UTF-8 locale a locale-based decode would
    either raise ``UnicodeDecodeError`` (an *uncaught* crash that escapes the
    fail-loud ``GitDiffError`` path and collides with the TLP exit codes) or
    silently mis-decode a filename into a path that no longer exists on disk (a
    false negative). ``surrogateescape`` round-trips any undecodable bytes so
    ``os.fsencode`` reproduces the original path, which is Python's canonical
    handling for filesystem path bytes.
    """
    git = find_executable("git")
    if git is None:
        return None
    try:
        completed = subprocess.run(
            [git, "-C", str(path), *args],
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout
