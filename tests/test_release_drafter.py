"""The release drafter classifies merged PR titles, which CI validated, not commit subjects.

pr-title.yml checks only the PR title. A merge commit's branch commits and a
squashed commit's subject are never checked, so classifying them can file a
feature under "Other" and skip its version bump. These tests run the workflow's
own script against a throwaway repository, with `gh` stubbed to answer the
commit-to-PR lookup from fixtures (through the script's real jq filter) and to
capture the draft release instead of creating one.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = REPO_ROOT / ".github/workflows/release-drafter.yml"
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not installed")

_GH_STUB = r"""#!/bin/bash
set -euo pipefail
case "$1 ${2:-}" in
  "release list") exit 0 ;;
  "release create"|"release edit")
    printf '%s\n' "$*" > "$STUB_DIR/release-args"
    while [ $# -gt 0 ]; do
      if [ "$1" = "--notes" ]; then printf '%s' "$2" > "$STUB_DIR/notes"; fi
      shift
    done
    exit 0 ;;
esac
if [ "$1" = "api" ] && [ "$3" = "--jq" ]; then
  if [[ "$2" =~ /commits/([0-9a-f]+)/pulls$ ]]; then
    file="$STUB_DIR/pulls/${BASH_REMATCH[1]}.json"
    [ -f "$file" ] || file="$STUB_DIR/empty.json"
    exec jq -r "$4" "$file"
  fi
  if [[ "$2" =~ /pulls/([0-9]+)$ ]]; then
    file="$STUB_DIR/pr/${BASH_REMATCH[1]}.json"
    [ -f "$file" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
    exec jq -r "$4" "$file"
  fi
fi
echo "unexpected gh call: $*" >&2
exit 1
"""


def _script() -> tuple[str, dict[str, Any]]:
    step = yaml.safe_load(WORKFLOW.read_text())["jobs"]["draft-release"]["steps"][-1]
    values = {"github.repository": "example-org/zeppelin", "secrets.GITHUB_TOKEN": "x"}

    def render(text: str) -> str:
        return _EXPR.sub(lambda m: values[m.group(1).strip()], text)

    env = {k: render(str(v)) for k, v in (step.get("env") or {}).items()}
    return render(step["run"]), env


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _commit(repo: Path, subject: str) -> str:
    (repo / "file.txt").write_text(subject)
    _git(repo, "add", "file.txt")
    _git(repo, "commit", "-q", "-m", subject)
    return _git(repo, "rev-parse", "HEAD")


def _pr(number: int, title: str, *, merged: bool = True, base: str = "main") -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "merged_at": "2026-01-01T00:00:00Z" if merged else None,
        "base": {"ref": base},
    }


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, Path]:
    """A main branch after v1.0.0 with a merge, a squash, a rebase and a direct push."""
    repo = tmp_path / "repo"
    stub = tmp_path / "stub"
    (stub / "pulls").mkdir(parents=True)
    (stub / "empty.json").write_text("[]")
    pulls: dict[str, list[dict[str, Any]]] = {}

    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Jan de Vries")
    _commit(repo, "chore: initial")
    _git(repo, "tag", "v1.0.0")

    # Merge commit: the branch commit's subject was never validated.
    _git(repo, "checkout", "-q", "-b", "parser")
    branch_commit = _commit(repo, "Update the parser")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "parser", "-m", "Merge pull request #1 from parser")
    merge = _git(repo, "rev-parse", "HEAD")
    pulls[merge] = [_pr(1, "feat(parser): add a parser")]
    # The branch commit also maps to the PR; first-parent history must skip it.
    pulls[branch_commit] = [_pr(1, "feat(parser): add a parser")]

    # Squash merge of a single-commit PR: the subject is the commit's.
    pulls[_commit(repo, "WIP")] = [_pr(2, "fix: handle empty files")]

    # Rebase merge: two commits of one PR.
    for subject in ("first part", "second part"):
        pulls[_commit(repo, subject)] = [
            _pr(3, "docs: describe the parser"),
            _pr(9, "feat: an unmerged PR that also holds the commit", merged=False),
            _pr(8, "feat: a PR into another branch", base="release"),
        ]

    # Pushed to main without a PR.
    _commit(repo, "chore: direct push")

    for sha, prs in pulls.items():
        (stub / "pulls" / f"{sha}.json").write_text(json.dumps(prs))
    return repo, stub


@pytest.fixture
def merges_without_pr(tmp_path: Path) -> tuple[Path, Path]:
    """Two merge commits the commit-to-PR lookup knows nothing about."""
    repo = tmp_path / "repo"
    stub = tmp_path / "stub"
    (stub / "pulls").mkdir(parents=True)
    (stub / "pr").mkdir()
    (stub / "empty.json").write_text("[]")

    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Jan de Vries")
    _commit(repo, "chore: initial")
    _git(repo, "tag", "v1.0.0")

    # A local branch merged and pushed without a PR.
    _git(repo, "checkout", "-q", "-b", "feature")
    _commit(repo, "feat: add a detector")
    _commit(repo, "fix: correct the detector")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "feature", "-m", "Merge branch 'feature'")

    # A PR merge whose commit lookup lags behind: only the subject names the PR.
    _git(repo, "checkout", "-q", "-b", "tidy")
    _commit(repo, "Tidy up")
    _git(repo, "checkout", "-q", "main")
    _git(
        repo, "merge", "-q", "--no-ff", "tidy", "-m", "Merge pull request #7 from example-org/tidy"
    )
    (stub / "pr" / "7.json").write_text(json.dumps(_pr(7, "refactor: tidy the scanner")))
    return repo, stub


def _draft(repo: Path, stub: Path) -> tuple[subprocess.CompletedProcess[str], str]:
    bin_dir = stub / "bin"
    bin_dir.mkdir()
    (bin_dir / "gh").write_text(_GH_STUB)
    (bin_dir / "gh").chmod(0o755)
    script, env = _script()
    env |= {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(stub), "STUB_DIR": str(stub)}
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        capture_output=True,
        text=True,
        env=env,
        cwd=repo,
        check=False,
    )
    notes = stub / "notes"
    return result, notes.read_text() if notes.exists() else ""


def _section(notes: str, heading: str) -> list[str]:
    match = re.search(rf"### {heading}\n(.*?)(?:\n###|\n\*\*|\Z)", notes, re.DOTALL)
    return [line for line in (match.group(1).splitlines() if match else []) if line]


def test_bump_comes_from_the_pr_title_not_the_commit_subject(history):
    result, _ = _draft(*history)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Next version: 1.1.0 (minor bump)" in result.stdout
    assert (history[1] / "release-args").read_text().startswith("release create v1.1.0 --draft")


def test_each_merged_pr_is_listed_once_under_its_title(history):
    _, notes = _draft(*history)
    assert _section(notes, "Features") == ["- feat(parser): add a parser (#1)"]
    assert _section(notes, "Bug Fixes") == ["- fix: handle empty files (#2)"]
    assert _section(notes, "Documentation") == ["- docs: describe the parser (#3)"]


def test_unvalidated_subjects_and_unmerged_prs_are_not_listed(history):
    _, notes = _draft(*history)
    for text in ("Update the parser", "WIP", "first part", "Merge pull request", "#8", "#9"):
        assert text not in notes
    assert "### Other" not in notes


def test_a_commit_without_a_pr_falls_back_to_its_subject(history):
    _, notes = _draft(*history)
    assert _section(notes, "Maintenance") == ["- chore: direct push"]


def test_a_failing_pr_lookup_fails_the_job(history):
    repo, stub = history
    (stub / "empty.json").write_text("not json")
    result, notes = _draft(repo, stub)
    assert result.returncode != 0
    assert notes == ""


def test_a_merge_without_a_pr_lists_the_commits_it_merged(merges_without_pr):
    result, notes = _draft(*merges_without_pr)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Next version: 1.1.0 (minor bump)" in result.stdout
    assert _section(notes, "Features") == ["- feat: add a detector"]
    assert _section(notes, "Bug Fixes") == ["- fix: correct the detector"]


def test_a_pr_merge_the_lookup_misses_is_found_by_its_number(merges_without_pr):
    _, notes = _draft(*merges_without_pr)
    assert _section(notes, "Refactoring") == ["- refactor: tidy the scanner (#7)"]
    assert "Tidy up" not in notes
    assert "Merge " not in notes
