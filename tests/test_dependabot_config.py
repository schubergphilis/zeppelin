"""Dependabot must watch every place a dependency is pinned, with PR titles CI accepts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPENDABOT = REPO_ROOT / ".github/dependabot.yml"
PR_TITLE = REPO_ROOT / ".github/workflows/pr-title.yml"


def _updates() -> list[dict[str, Any]]:
    assert DEPENDABOT.is_file(), "no .github/dependabot.yml"
    return yaml.safe_load(DEPENDABOT.read_text())["updates"]


def _directories(ecosystem: str) -> set[str]:
    dirs: set[str] = set()
    for update in _updates():
        if update["package-ecosystem"] == ecosystem:
            dirs.update(update.get("directories", []))
            if "directory" in update:
                dirs.add(update["directory"])
    return dirs


def _title_pattern() -> re.Pattern[str]:
    script = yaml.safe_load(PR_TITLE.read_text())["jobs"]["validate"]["steps"][0]["run"]
    match = re.search(r"^PATTERN='([^']+)'", script, re.MULTILINE)
    assert match, "PATTERN not found in pr-title.yml"
    return re.compile(match.group(1))


def test_github_actions_cover_workflows_and_every_composite_action():
    # Dependabot's "/" covers .github/workflows and a root action.yml only.
    expected = {"/"} | {
        "/" + str(path.parent.relative_to(REPO_ROOT))
        for path in REPO_ROOT.glob(".github/actions/*/action.y*ml")
    }
    assert len(expected) > 1, "no composite action found; the glob is broken"
    assert _directories("github-actions") == expected


def test_python_dependencies_are_watched_through_uv_lock():
    assert (REPO_ROOT / "uv.lock").is_file()
    assert _directories("uv") == {"/"}


def test_hash_pinned_ci_tools_are_watched():
    requirement_dirs = {
        "/" + str(path.parent.relative_to(REPO_ROOT))
        for path in REPO_ROOT.glob("ci/requirements-*.txt")
    }
    assert requirement_dirs == {"/ci"}
    assert _directories("pip") == requirement_dirs


def test_every_update_is_weekly_with_cooldown_and_groups():
    for update in _updates():
        name = update["package-ecosystem"]
        assert update["schedule"]["interval"] == "weekly", name
        assert update["cooldown"]["default-days"] > 0, name
        assert update.get("groups"), name


@pytest.mark.parametrize(
    "subject",
    [
        "bump the example group with 3 updates",
        "bump the example group across 2 directories with 3 updates",
        "bump acme-lib from 1.2.3 to 1.2.4 in /ci",
    ],
)
def test_dependabot_pr_titles_pass_the_pr_title_check(subject):
    """Dependabot titles are `<prefix>[(deps|deps-dev)]: <subject>`; each must pass CI."""
    pattern = _title_pattern()
    for update in _updates():
        message = update.get("commit-message", {})
        prefix = message.get("prefix")
        assert prefix, f"{update['package-ecosystem']}: no commit-message prefix"
        scopes = ["deps", "deps-dev"] if message.get("include") == "scope" else [None]
        for scope in scopes:
            title = f"{prefix}({scope}): {subject}" if scope else f"{prefix}: {subject}"
            assert pattern.match(title), title
