"""Where the sample corpus lives.

One definition for everything in the test suite that has to find the corpus
(the regression test) or leave it alone (pytest collection, tests that walk
every tracked file). The repository-level exclusions that cannot import this
module (``.zeppelin.toml``, ruff, GitHub secret scanning) are checked against
it in ``test_corpus_regression.py``, so none of them can drift.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The corpus directory as a whole: the fixture data, its README, and the
# expected findings. This is the tree every repository-wide check skips.
CORPUS_ROOT = REPO_ROOT / "tests" / "corpus"
CORPUS_ROOT_RELATIVE = CORPUS_ROOT.relative_to(REPO_ROOT)

# The fixture data itself: what the regression test scans.
CORPUS_DIR = CORPUS_ROOT / "synthetic-sensitive-data"
EXPECTATION = CORPUS_ROOT / "expected-findings.tsv"
