"""Where the sample corpus lives, and which files belong to it.

One definition for everything in the test suite that has to find the corpus
(the regression test) or leave it alone (pytest collection, tests that walk
every tracked file). The repository-level exclusions that cannot import this
module (``.zeppelin.toml``, ruff, GitHub secret scanning, ``.gitattributes``)
are checked against it in ``test_corpus_regression.py``, so none of them can
drift.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The corpus directory as a whole: the fixture data, its README, and the
# expected findings. This is the tree every repository-wide check skips.
CORPUS_ROOT = REPO_ROOT / "tests" / "corpus"
CORPUS_ROOT_RELATIVE = CORPUS_ROOT.relative_to(REPO_ROOT)

# The fixture data itself: what the regression test scans.
CORPUS_DIR = CORPUS_ROOT / "synthetic-sensitive-data"
EXPECTATION = CORPUS_ROOT / "expected-findings.tsv"

# The only things CORPUS_ROOT may hold besides CORPUS_DIR.
CORPUS_ROOT_FILES = ("README.md", EXPECTATION.name)


def _git_ls_files(directory: Path, *options: str) -> list[str] | None:
    """``git ls-files`` in ``directory``, as sorted paths relative to it.

    ``None`` when git cannot answer: it is not installed, or the directory is
    not inside a working tree.
    """
    try:
        listing = subprocess.run(
            ["git", "ls-files", "-z", *options],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if listing.returncode != 0:
        return None
    return sorted(name for name in listing.stdout.split("\0") if name)


def tracked_files(directory: Path) -> list[str] | None:
    """The git-tracked files below ``directory``, relative to it.

    ``None`` when the directory is not part of a git checkout: git is missing,
    there is no working tree (an unpacked source distribution), or the
    enclosing working tree tracks nothing here (the same, unpacked inside some
    other repository).
    """
    return _git_ls_files(directory) or None


def untracked_files(directory: Path) -> list[str]:
    """Files below ``directory`` that git neither tracks nor ignores.

    Empty when the directory is not part of a git checkout (see
    :func:`tracked_files`): there, nothing can be called untracked.
    """
    if tracked_files(directory) is None:
        return []
    return _git_ls_files(directory, "--others", "--exclude-standard") or []


def files_on_disk(directory: Path) -> list[str]:
    """Every regular file below ``directory``, relative to it."""
    return sorted(p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file())


def corpus_files() -> list[str]:
    """The files that make up the corpus, relative to :data:`CORPUS_DIR`.

    The corpus is the set of git-**tracked** files in that directory. What a
    working tree accumulates next to them is not part of it: a
    ``.zeppelin-cache.json`` left by a hand scan, ``__pycache__``, an editor
    backup. Ignored files are left out silently; a file that is neither
    tracked nor ignored is reported by :func:`untracked_files`, because it is
    probably a new fixture that still needs ``git add``.

    Outside a git checkout there is nothing to ask, and every file on disk
    counts.
    """
    return tracked_files(CORPUS_DIR) or files_on_disk(CORPUS_DIR)


def corpus_root_files() -> list[str]:
    """Like :func:`corpus_files`, for the whole of :data:`CORPUS_ROOT`."""
    return tracked_files(CORPUS_ROOT) or files_on_disk(CORPUS_ROOT)


def outside_the_dataset(files: list[str]) -> list[str]:
    """Of paths relative to :data:`CORPUS_ROOT`, those not below :data:`CORPUS_DIR`."""
    return sorted(name for name in files if not name.startswith(f"{CORPUS_DIR.name}/"))
