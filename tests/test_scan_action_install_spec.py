"""The scan action must find out which Zeppelin to install when used directly.

A workflow in another repository can run
`uses: <owner>/zeppelin/.github/actions/scan@<ref>`. The runner unpacks the
action without `.git` at `_actions/<owner>/<repo>/<ref>`, and in a composite
action's `run` step `GITHUB_ACTION_REPOSITORY` and `GITHUB_ACTION_REF` can be
empty. The step that resolves the install source therefore reads the
repository and ref from that path. These tests run the step's own script against such a
layout.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION = REPO_ROOT / ".github/actions/scan/action.yml"
CI_SHELL = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]
SHA = "0123456789abcdef0123456789abcdef01234567"


def _script() -> str:
    steps: list[dict[str, Any]] = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    step = next(s for s in steps if s.get("id") == "zeppelin")
    return step["run"]


def _resolve(
    root: Path, env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    """Run the step with `root` as the unpacked Zeppelin repository."""
    action_path = root / ".github/actions/scan"
    action_path.mkdir(parents=True)
    (root / "pyproject.toml").write_text("[project]\nname = 'zeppelin-scanner'\n")
    output = root.parent / "github-output"
    output.write_text("")
    script = _script().replace("${{ github.action_path }}", str(action_path))
    assert "${{" not in script, "the step reads an expression this test does not provide"
    result = subprocess.run(
        [*CI_SHELL, "-c", script],
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output), **(env or {})},
        capture_output=True,
        text=True,
        check=False,
    )
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return result, outputs


def _unpacked(tmp_path: Path, ref: str) -> Path:
    return tmp_path / "_actions" / "example-org" / "zeppelin" / ref


@pytest.mark.parametrize(
    "ref, version",
    [("v4.1.0", "4.1.0"), ("v4.2.0-rc.1", "4.2.0-rc.1"), ("v10.0.3+build.7", "10.0.3+build.7")],
)
def test_tag_ref_installs_the_unpacked_source_with_the_tag_version(
    tmp_path: Path, ref: str, version: str
) -> None:
    root = _unpacked(tmp_path, ref)
    result, outputs = _resolve(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["mode"] == "pretend-version"
    assert outputs["pretend-version"] == version
    assert outputs["spec"] == str(root)


@pytest.mark.parametrize("ref", [SHA, "main", "feat/some-branch"])
def test_other_ref_installs_from_the_action_repository_at_that_ref(
    tmp_path: Path, ref: str
) -> None:
    result, outputs = _resolve(_unpacked(tmp_path, ref))
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["mode"] == "git-https"
    assert outputs["spec"] == (
        f"zeppelin-scanner @ git+https://github.com/example-org/zeppelin@{ref}"
    )


def test_unpacked_path_wins_over_the_environment(tmp_path: Path) -> None:
    """A set but different environment value must not redirect the install."""
    env = {"GITHUB_ACTION_REPOSITORY": "acme/other", "GITHUB_ACTION_REF": "v1.0.0"}
    result, outputs = _resolve(_unpacked(tmp_path, SHA), env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        outputs["spec"] == f"zeppelin-scanner @ git+https://github.com/example-org/zeppelin@{SHA}"
    )


def test_checkout_with_a_reachable_tag_installs_from_the_local_path(tmp_path: Path) -> None:
    """The reusable workflow's case: a full checkout outside `_actions`."""
    root = tmp_path / "zeppelin-source"
    root.mkdir()
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    # A developer's own git config (commit signing, for one) must not decide the result.
    git_env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run([*git, "init", "-q"], check=True, env=git_env)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "c"], check=True, env=git_env)
    subprocess.run([*git, "tag", "v1.2.3"], check=True, env=git_env)
    result, outputs = _resolve(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["mode"] == "local-path"
    assert outputs["spec"] == str(root)


def test_environment_is_used_outside_the_unpacked_layout(tmp_path: Path) -> None:
    env = {"GITHUB_ACTION_REPOSITORY": "example-org/zeppelin", "GITHUB_ACTION_REF": "main"}
    result, outputs = _resolve(tmp_path / "elsewhere", env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["spec"] == "zeppelin-scanner @ git+https://github.com/example-org/zeppelin@main"


def test_unresolvable_source_fails_with_an_error(tmp_path: Path) -> None:
    result, outputs = _resolve(tmp_path / "elsewhere")
    assert result.returncode == 1
    assert "::error::Cannot resolve Zeppelin install" in result.stdout
    assert "spec" not in outputs


def test_last_actions_directory_in_the_path_is_the_unpacked_layout(tmp_path: Path) -> None:
    """A runner installed under a directory named `_actions` must not shift the fields."""
    root = (
        tmp_path / "_actions" / "runner" / "_work" / "_actions" / "example-org" / "zeppelin" / SHA
    )
    result, outputs = _resolve(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        outputs["spec"] == f"zeppelin-scanner @ git+https://github.com/example-org/zeppelin@{SHA}"
    )


def test_tag_ref_from_the_environment_outside_the_unpacked_layout(tmp_path: Path) -> None:
    env = {"GITHUB_ACTION_REPOSITORY": "example-org/zeppelin", "GITHUB_ACTION_REF": "v4.1.0"}
    root = tmp_path / "elsewhere"
    result, outputs = _resolve(root, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["mode"] == "pretend-version"
    assert outputs["pretend-version"] == "4.1.0"
    assert outputs["spec"] == str(root)


def test_other_ref_installs_from_the_server_the_job_runs_on(tmp_path: Path) -> None:
    """A mirror on another GitHub server must not install from github.com."""
    env = {"GITHUB_SERVER_URL": "https://github.example.com"}
    result, outputs = _resolve(_unpacked(tmp_path, "main"), env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert outputs["spec"] == (
        "zeppelin-scanner @ git+https://github.example.com/example-org/zeppelin@main"
    )


def test_every_zeppelin_install_step_receives_the_tag_version() -> None:
    """Without it a tag install has no version: the unpacked source has no git history."""
    steps: list[dict[str, Any]] = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    installs = [s for s in steps if "steps.zeppelin.outputs.spec" in str(s.get("run", ""))]
    assert len(installs) == 2, "expected the cache-miss and the cache-hit install step"
    for step in installs:
        assert step.get("env", {}).get("SETUPTOOLS_SCM_PRETEND_VERSION") == (
            "${{ steps.zeppelin.outputs.pretend-version }}"
        ), step.get("name")
