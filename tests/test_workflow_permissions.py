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

A second rule, further down, keeps that token out of `.git/config`: every
`actions/checkout` step sets `persist-credentials: false`.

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


# --- actions/checkout must not persist the token -----------------------------
#
# By default actions/checkout writes the job token into the checked-out
# repository's `.git/config` (an `http.<server>.extraheader`), where every later
# step can read it: `pip install` of floating dependencies, pytest, Zeppelin and
# gitleaks running over the scanned tree. Every checkout therefore sets
# `persist-credentials: false`. A step that must talk to the remote passes the
# token to that one command instead (see the `git push` in the example
# collect.yml).
#
# The rule covers the workflows, the composite action, and the example
# workflows under docs/examples/, because users copy those.

COMPOSITE_ACTIONS = sorted((REPO_ROOT / ".github" / "actions").glob("*/action.y*ml"))
EXAMPLE_WORKFLOWS = sorted((REPO_ROOT / "docs" / "examples").rglob("*.y*ml"))

# Checkouts that must keep the persisted token, as (path relative to the repo
# root, job id, step name). Each entry needs a comment saying which later step
# talks to the remote and why it cannot be given the token explicitly. Empty on
# purpose.
ALLOWED_PERSISTED_CREDENTIALS: frozenset[tuple[str, str, str]] = frozenset()


def _is_checkout(step: dict[str, Any]) -> bool:
    uses = step.get("uses")
    if not isinstance(uses, str):
        return False
    # GitHub resolves owner and repository names case-insensitively, so
    # `Actions/Checkout@<sha>` is the same action.
    action = uses.partition("@")[0].lower()
    return action == "actions/checkout"


def _disables_persisted_credentials(step: dict[str, Any]) -> bool:
    value = (step.get("with") or {}).get("persist-credentials")
    # GitHub passes action inputs as strings, so a quoted 'false' is equivalent.
    return value is False or (isinstance(value, str) and value.lower() == "false")


def checkout_steps(document: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """Return ``(job id, step name, step)`` for every actions/checkout step.

    Handles workflows (``jobs.<id>.steps``) and composite actions
    (``runs.steps``, reported under the job id ``runs``).
    """
    step_lists: list[tuple[str, list[Any]]] = [
        (job_id, job.get("steps") or []) for job_id, job in (document.get("jobs") or {}).items()
    ]
    runs = document.get("runs")
    if isinstance(runs, dict):
        step_lists.append(("runs", runs.get("steps") or []))
    return [
        (job_id, str(step.get("name") or step["uses"]), step)
        for job_id, steps in step_lists
        for step in steps
        if isinstance(step, dict) and _is_checkout(step)
    ]


def persisted_credential_violations(
    rel_path: str,
    document: dict[str, Any],
    allowed: frozenset[tuple[str, str, str]] = ALLOWED_PERSISTED_CREDENTIALS,
) -> list[str]:
    """Return every checkout in ``document`` that leaves the token in .git/config."""
    return [
        f"{rel_path} job {job_id!r} step {name!r}: "
        "actions/checkout must set persist-credentials: false"
        for job_id, name, step in checkout_steps(document)
        if not _disables_persisted_credentials(step) and (rel_path, job_id, name) not in allowed
    ]


def _checked_files() -> list[Path]:
    return [*_workflow_files(), *COMPOSITE_ACTIONS, *EXAMPLE_WORKFLOWS]


def test_checked_files_found() -> None:
    assert COMPOSITE_ACTIONS, "no composite actions under .github/actions/"
    assert EXAMPLE_WORKFLOWS, "no example workflows under docs/examples/"


@pytest.mark.parametrize(
    "path", _checked_files(), ids=lambda p: p.relative_to(REPO_ROOT).as_posix()
)
def test_checkouts_do_not_persist_credentials(path: Path) -> None:
    rel_path = path.relative_to(REPO_ROOT).as_posix()
    violations = persisted_credential_violations(rel_path, yaml.safe_load(path.read_text()) or {})
    assert not violations, "\n".join(violations)


_CHECKOUT = "actions/checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd"


def stale_persisted_credential_entries(
    allowed: frozenset[tuple[str, str, str]], documents: dict[str, dict[str, Any]]
) -> set[tuple[str, str, str]]:
    """Return allow-list entries that no longer match a checkout persisting credentials.

    ``documents`` maps a repo-relative path to its parsed YAML. An entry is stale
    when its checkout is gone or already sets ``persist-credentials: false``:
    left in place, it would silently exempt that step if it regressed.
    """
    live = {
        (rel_path, job_id, name)
        for rel_path, document in documents.items()
        for job_id, name, step in checkout_steps(document)
        if not _disables_persisted_credentials(step)
    }
    return set(allowed) - live


def test_allowed_persisted_credentials_are_not_stale() -> None:
    documents = {
        path.relative_to(REPO_ROOT).as_posix(): yaml.safe_load(path.read_text()) or {}
        for path in _checked_files()
    }
    stale = stale_persisted_credential_entries(ALLOWED_PERSISTED_CREDENTIALS, documents)
    assert not stale, f"remove stale ALLOWED_PERSISTED_CREDENTIALS entries: {sorted(stale)}"


@pytest.mark.parametrize(
    ("with_", "entry", "is_stale"),
    [
        pytest.param({}, ("ci.yml", "a", "Keep"), False, id="live-entry"),
        pytest.param(
            {"persist-credentials": False}, ("ci.yml", "a", "Keep"), True, id="checkout-fixed"
        ),
        pytest.param({}, ("ci.yml", "a", "Renamed"), True, id="checkout-gone"),
        pytest.param({}, ("other.yml", "a", "Keep"), True, id="other-file"),
    ],
)
def test_stale_persisted_credential_entries(
    with_: dict[str, Any], entry: tuple[str, str, str], is_stale: bool
) -> None:
    documents = {
        "ci.yml": {"jobs": {"a": {"steps": [{"name": "Keep", "uses": _CHECKOUT, "with": with_}]}}}
    }
    stale = stale_persisted_credential_entries(frozenset({entry}), documents)
    assert (entry in stale) is is_stale


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            {
                "jobs": {
                    "a": {"steps": [{"uses": _CHECKOUT, "with": {"persist-credentials": False}}]}
                }
            },
            id="bool-false",
        ),
        pytest.param(
            {
                "jobs": {
                    "a": {"steps": [{"uses": _CHECKOUT, "with": {"persist-credentials": "false"}}]}
                }
            },
            id="quoted-false",
        ),
        pytest.param({"jobs": {"a": {"steps": [{"run": "git status"}]}}}, id="no-checkout"),
        pytest.param(
            {"jobs": {"a": {"uses": "./.github/workflows/scan.yml"}}}, id="reusable-call"
        ),
        pytest.param(
            {"jobs": {"a": {"steps": [{"uses": "actions/checkout-extra@v1"}]}}},
            id="other-action-with-checkout-prefix",
        ),
    ],
)
def test_checkout_rule_accepts(document: dict[str, Any]) -> None:
    assert persisted_credential_violations("ci.yml", document) == []


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        pytest.param({"jobs": {"a": {"steps": [{"uses": _CHECKOUT}]}}}, "job 'a'", id="default"),
        pytest.param(
            {"jobs": {"a": {"steps": [{"uses": _CHECKOUT, "with": {"fetch-depth": 0}}]}}},
            "job 'a'",
            id="with-other-inputs-only",
        ),
        pytest.param(
            {
                "jobs": {
                    "a": {"steps": [{"uses": _CHECKOUT, "with": {"persist-credentials": True}}]}
                }
            },
            "job 'a'",
            id="explicit-true",
        ),
        pytest.param(
            {
                "jobs": {
                    "a": {
                        "steps": [
                            {"uses": _CHECKOUT, "with": {"persist-credentials": False}},
                            {"name": "Second", "uses": _CHECKOUT, "with": {"path": "other"}},
                        ]
                    }
                }
            },
            "step 'Second'",
            id="only-first-of-two-disabled",
        ),
        pytest.param(
            {"runs": {"using": "composite", "steps": [{"uses": "actions/checkout"}]}},
            "job 'runs'",
            id="composite-unpinned",
        ),
        pytest.param(
            {
                "jobs": {
                    "a": {
                        "steps": [
                            {"uses": "Actions/Checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd"}
                        ]
                    }
                }
            },
            "job 'a'",
            id="mixed-case-owner-and-repo",
        ),
        pytest.param(
            {"jobs": {"a": {"steps": [{"uses": "ACTIONS/CHECKOUT"}]}}},
            "job 'a'",
            id="upper-case-unpinned",
        ),
    ],
)
def test_checkout_rule_rejects(document: dict[str, Any], expected: str) -> None:
    violations = persisted_credential_violations("ci.yml", document)
    assert any(expected in v for v in violations), violations


def test_checkout_allow_list_is_per_step() -> None:
    document = {
        "jobs": {
            "a": {
                "steps": [
                    {"name": "Keep", "uses": _CHECKOUT},
                    {"name": "Other", "uses": _CHECKOUT},
                ]
            }
        }
    }
    violations = persisted_credential_violations(
        "ci.yml", document, allowed=frozenset({("ci.yml", "a", "Keep")})
    )
    assert len(violations) == 1
    assert "step 'Other'" in violations[0]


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
