"""Every workflow must declare its GITHUB_TOKEN permissions and grant no more than it needs.

A workflow without a `permissions:` key runs with the repository's or
organization's default token, which is often write-all. That token is handed to
every step, including `pip install` of floating PyPI dependencies and `pytest`,
and `actions/checkout` persists it into `.git/config` by default. A compromised
dependency would then be able to push to the repository.

The rule enforced here, per workflow file under `.github/workflows/`:

1. The file itself declares permissions: a top-level `permissions:` key, or
   one on every job. This applies to callers of reusable workflows too: a
   restriction inside the called workflow is not counted, so the rule can be
   checked one file at a time and a caller stays safe if its callee changes.
2. No `write` scope (and never `write-all`) unless it is listed for that file
   in ``ALLOWED_WRITES`` with the reason it is needed.

This test is offline; it parses the YAML only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

# Write scopes a workflow legitimately needs, keyed by file name. Keep each
# entry justified; anything not listed here must be read-only.
ALLOWED_WRITES: dict[str, frozenset[str]] = {
    # Creates and edits the draft GitHub release (`gh release create/edit`),
    # which needs contents: write.
    "release-drafter.yml": frozenset({"contents"}),
}


def _grant_violations(where: str, permissions: Any, allowed_writes: frozenset[str]) -> list[str]:
    """Return why a `permissions:` value grants more than allowed."""
    if permissions in ("read-all", {}):
        return []
    if permissions == "write-all":
        return [f"{where}: grants write-all"]
    if not isinstance(permissions, dict):
        return [f"{where}: unrecognised permissions value {permissions!r}"]
    return [
        f"{where}: grants {scope}: write without an ALLOWED_WRITES entry"
        for scope, level in permissions.items()
        if level == "write" and scope not in allowed_writes
    ]


def permission_violations(name: str, workflow: dict[str, Any]) -> list[str]:
    """Return every permissions-rule violation in the parsed workflow ``name``."""
    allowed = ALLOWED_WRITES.get(name, frozenset())
    violations: list[str] = []
    has_top_level = "permissions" in workflow
    if has_top_level:
        violations += _grant_violations(name, workflow["permissions"], allowed)

    for job_id, job in (workflow.get("jobs") or {}).items():
        where = f"{name} job {job_id!r}"
        if "permissions" in job:
            violations += _grant_violations(where, job["permissions"], allowed)
            continue
        if not has_top_level:
            violations.append(f"{where}: no permissions declared (top-level or on the job)")
    return violations


def _workflow_files() -> list[Path]:
    return sorted([*WORKFLOWS_DIR.glob("*.yml"), *WORKFLOWS_DIR.glob("*.yaml")])


def test_workflows_found() -> None:
    assert _workflow_files(), f"no workflow files under {WORKFLOWS_DIR}"


@pytest.mark.parametrize("path", _workflow_files(), ids=lambda p: p.name)
def test_workflow_declares_least_privilege_permissions(path: Path) -> None:
    workflow = yaml.safe_load(path.read_text())
    violations = permission_violations(path.name, workflow)
    assert not violations, "\n".join(violations)


def test_allowed_writes_name_existing_workflows() -> None:
    """A stale exemption would silently cover a future file with the same name."""
    existing = {p.name for p in _workflow_files()}
    assert set(ALLOWED_WRITES) <= existing


def test_code_ci_checkouts_do_not_persist_credentials() -> None:
    """Code CI runs third-party code (pip install, pytest); keep the token out of .git/config."""
    workflow = yaml.safe_load((WORKFLOWS_DIR / "code-ci.yml").read_text())
    checkouts = [
        (job_id, step)
        for job_id, job in workflow["jobs"].items()
        for step in job.get("steps", [])
        if step.get("uses", "").startswith("actions/checkout@")
    ]
    assert checkouts, "expected at least one actions/checkout step in code-ci.yml"
    for job_id, step in checkouts:
        assert (step.get("with") or {}).get("persist-credentials") is False, (
            f"code-ci.yml job {job_id!r}: actions/checkout must set persist-credentials: false"
        )


# --- The rule itself, on synthetic workflows ---------------------------------

_STEPS = [{"run": "true"}]


@pytest.mark.parametrize(
    ("name", "workflow"),
    [
        pytest.param(
            "ci.yml",
            {"permissions": {"contents": "read"}, "jobs": {"a": {"steps": _STEPS}}},
            id="top-level-read",
        ),
        pytest.param(
            "ci.yml", {"permissions": {}, "jobs": {"a": {"steps": _STEPS}}}, id="top-level-empty"
        ),
        pytest.param(
            "ci.yml", {"permissions": "read-all", "jobs": {"a": {"steps": _STEPS}}}, id="read-all"
        ),
        pytest.param(
            "ci.yml",
            {
                "jobs": {
                    "a": {"permissions": {"contents": "read"}},
                    "b": {"permissions": {"pull-requests": "read"}},
                }
            },
            id="every-job-declares",
        ),
        pytest.param(
            "release-drafter.yml",
            {"permissions": {"contents": "write"}, "jobs": {"a": {"steps": _STEPS}}},
            id="allowlisted-write",
        ),
        pytest.param(
            "ci.yml",
            {
                "permissions": {"contents": "read"},
                "jobs": {"scan": {"uses": "./.github/workflows/scan.yml"}},
            },
            id="caller-declares-top-level",
        ),
    ],
)
def test_rule_accepts(name: str, workflow: dict[str, Any]) -> None:
    assert permission_violations(name, workflow) == []


@pytest.mark.parametrize(
    ("name", "workflow", "expected"),
    [
        pytest.param(
            "ci.yml",
            {"jobs": {"a": {"steps": _STEPS}}},
            "no permissions declared",
            id="none-declared",
        ),
        pytest.param(
            "ci.yml",
            {"jobs": {"a": {"permissions": {"contents": "read"}}, "b": {"steps": _STEPS}}},
            "job 'b': no permissions declared",
            id="one-job-missing",
        ),
        pytest.param(
            "ci.yml", {"permissions": "write-all", "jobs": {}}, "write-all", id="write-all"
        ),
        pytest.param(
            "ci.yml",
            {"permissions": {"contents": "write"}, "jobs": {}},
            "contents: write",
            id="write-not-allowlisted",
        ),
        pytest.param(
            "release-drafter.yml",
            {"permissions": {"contents": "write", "packages": "write"}, "jobs": {}},
            "packages: write",
            id="allowlist-is-per-scope",
        ),
        pytest.param(
            "ci.yml",
            {
                "permissions": {"contents": "read"},
                "jobs": {"a": {"permissions": {"actions": "write"}}},
            },
            "job 'a': grants actions: write",
            id="job-escalates-above-top-level",
        ),
        pytest.param(
            "ci.yml",
            {"jobs": {"scan": {"uses": "./.github/workflows/scan.yml"}}},
            "job 'scan': no permissions declared",
            id="calls-local-workflow-without-own-permissions",
        ),
        pytest.param(
            "ci.yml",
            {
                "jobs": {
                    "scan": {"uses": "example-org/payments-api/.github/workflows/scan.yml@main"}
                }
            },
            "no permissions declared",
            id="calls-remote-workflow",
        ),
    ],
)
def test_rule_rejects(name: str, workflow: dict[str, Any], expected: str) -> None:
    violations = permission_violations(name, workflow)
    assert any(expected in v for v in violations), violations
