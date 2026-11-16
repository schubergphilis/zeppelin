"""Tests for the reusable scan workflow's resolve step.

The step decides diff versus full scan (onboarding detection), which
repository the Zeppelin source is installed from, and whether a result
artifact is requested.

The logic under test is shell embedded in `.github/workflows/scan.yml`, so these
tests extract that step's script from the workflow file and execute it. Nothing
is transcribed: a copy here would keep passing after the workflow changed.

The script runs under the exact shell a `run:` step gets. Under a plain `bash` a
failing `git cat-file -e` merely sets `$?`, so an unguarded probe would pass
these tests and then abort the step in CI.
"""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = REPO_ROOT / ".github/workflows/scan.yml"

# `bash --noprofile --norc -eo pipefail {0}` is the documented default for a
# `run:` step on Linux runners.
CI_SHELL = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]

CALLER_WORKFLOW = ".github/workflows/zeppelin-scan.yml"
PR_REF = "refs/pull/7/merge"
CALLER_WORKFLOW_REF = f"example-org/consumer/{CALLER_WORKFLOW}@{PR_REF}"
UNRESOLVABLE_SHA = "0" * 40
# `job.workflow_ref` names the job's own (reusable) workflow file, unlike
# GITHUB_WORKFLOW_REF, which names the caller's entry point.
HOSTING_REPO = "example-org/zeppelin"
JOB_WORKFLOW_REF = f"{HOSTING_REPO}/.github/workflows/scan.yml@refs/heads/main"


def _resolve_step_script() -> str:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["scan"]["steps"]
    step = next(s for s in steps if s.get("id") == "resolve")
    return step["run"]


def _render(script: str, *, event: str, base_sha: str, org_outcome: str = "skipped") -> str:
    """Substitute the expressions Actions would interpolate before running."""
    values = {
        "github.event_name": event,
        "github.event.pull_request.base.sha": base_sha,
        "steps.org-config-checkout.outcome": org_outcome,
        "inputs.org-config-path": "zeppelin",
    }

    def replace(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        if key not in values:
            # A new expression in the step would otherwise be left as a literal
            # and silently change what these tests exercise.
            raise AssertionError(f"unhandled expression in the resolve step: {key}")
        return values[key]

    return re.sub(r"\$\{\{(.*?)\}\}", replace, script)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def consumer_repo(tmp_path):
    """A repo whose PR adds files, with the caller workflow present or not at the base.

    Returns a factory so a single test can build either shape.
    """

    def build(*, workflow_at_base: bool) -> tuple[Path, str]:
        repo = tmp_path / ("onboarded" if workflow_at_base else "onboarding")
        (repo / ".github/workflows").mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        _git(repo, "config", "user.email", "test@example.invalid")
        _git(repo, "config", "user.name", "test")
        (repo / "app.py").write_text("x = 1\n")
        caller = repo / CALLER_WORKFLOW
        if workflow_at_base:
            caller.write_text("on: [pull_request]\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        base_sha = _git(repo, "rev-parse", "HEAD")

        caller.write_text("on: [pull_request]\n")
        (repo / "app.py").write_text("x = 2\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "pr")
        return repo, base_sha

    return build


def _run_resolve(
    repo: Path,
    tmp_path: Path,
    *,
    event: str = "pull_request",
    base_sha: str,
    workflow_ref: str = CALLER_WORKFLOW_REF,
    github_ref: str = PR_REF,
    job_workflow_ref: str = JOB_WORKFLOW_REF,
    source_repo_input: str = "",
    org_outcome: str = "skipped",
    org_config_path: str = "zeppelin",
    expect_exit: int = 0,
) -> tuple[dict[str, str], str]:
    """Execute the resolve step; return (its step outputs, stdout + stderr)."""
    script = tmp_path / "resolve.sh"
    script.write_text(
        _render(_resolve_step_script(), event=event, base_sha=base_sha, org_outcome=org_outcome)
    )
    output = tmp_path / "github_output"
    output.write_text("")

    proc = subprocess.run(
        [*CI_SHELL, str(script)],
        cwd=str(repo),
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "GITHUB_WORKFLOW_REF": workflow_ref,
            "GITHUB_REF": github_ref,
            "GITHUB_OUTPUT": str(output),
            # The step's `env:` block maps the inputs/contexts onto these names.
            "JOB_WORKFLOW_REF": job_workflow_ref,
            "SOURCE_REPO_INPUT": source_repo_input,
            "ORG_CONFIG_PATH": org_config_path,
            "PR_BASE_SHA": base_sha,
        },
        capture_output=True,
        text=True,
    )
    assert proc.returncode == expect_exit, (
        f"the resolve step exited {proc.returncode}, expected {expect_exit} — an "
        f"unguarded probe returning 128 under `bash -e` aborts the step.\n"
        f"stderr: {proc.stderr}"
    )

    emitted = dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)
    return emitted, proc.stdout + proc.stderr


ONBOARDING_NOTICE = "::notice::Zeppelin onboarding detected"


def test_onboarding_pr_scans_in_full(consumer_repo, tmp_path):
    repo, base_sha = consumer_repo(workflow_at_base=False)

    outputs, stdout = _run_resolve(repo, tmp_path, base_sha=base_sha)

    assert "--changed-since" not in outputs["scan-args"]
    assert ONBOARDING_NOTICE in stdout
    assert CALLER_WORKFLOW in stdout, "the annotation must name the path it probed"


def test_onboarded_repo_scans_the_diff(consumer_repo, tmp_path):
    repo, base_sha = consumer_repo(workflow_at_base=True)

    outputs, stdout = _run_resolve(repo, tmp_path, base_sha=base_sha)

    assert f"--changed-since {base_sha}" in outputs["scan-args"]
    assert ONBOARDING_NOTICE not in stdout


def test_unreachable_base_keeps_diff_mode_so_the_scan_fails_loud(consumer_repo, tmp_path):
    """An unresolvable base must not read as onboarding.

    `git cat-file -e` exits 128 for both an absent path and a bad commit. Losing
    that distinction would turn changed-since's mandated exit 255 into a passing
    full scan whose scope nobody chose.
    """
    repo, _ = consumer_repo(workflow_at_base=False)

    outputs, stdout = _run_resolve(repo, tmp_path, base_sha=UNRESOLVABLE_SHA)

    assert f"--changed-since {UNRESOLVABLE_SHA}" in outputs["scan-args"]
    assert ONBOARDING_NOTICE not in stdout


@pytest.mark.parametrize(
    "workflow_ref,github_ref,reason",
    [
        ("", PR_REF, "empty workflow ref"),
        (
            CALLER_WORKFLOW_REF,
            "refs/heads/unrelated",
            "ref suffix does not match, so `@` survives",
        ),
    ],
)
def test_unresolvable_path_keeps_diff_mode(
    consumer_repo, tmp_path, workflow_ref, github_ref, reason
):
    """Failing toward diff mode is deliberate.

    Reading an unresolvable path as onboarding would replace the diff scan with a
    full one on every PR in every consuming repo, not just one.
    """
    repo, base_sha = consumer_repo(workflow_at_base=False)

    outputs, stdout = _run_resolve(
        repo, tmp_path, base_sha=base_sha, workflow_ref=workflow_ref, github_ref=github_ref
    )

    assert f"--changed-since {base_sha}" in outputs["scan-args"], reason
    assert ONBOARDING_NOTICE not in stdout, reason


def test_push_event_is_untouched(consumer_repo, tmp_path):
    repo, _ = consumer_repo(workflow_at_base=True)

    outputs, stdout = _run_resolve(repo, tmp_path, event="push", base_sha="")

    assert "--changed-since" not in outputs["scan-args"]
    assert ONBOARDING_NOTICE not in stdout


@pytest.mark.parametrize(
    "github_ref",
    ["refs/heads/main", "refs/pull/7/merge", "refs/heads/feat@odd"],
    ids=["branch", "pr-merge-ref", "ref-containing-at"],
)
def test_path_resolution_is_exact_for_any_ref_name(consumer_repo, tmp_path, github_ref):
    """The `@`-containing ref is why the exact suffix is stripped.

    `${REF%@*}` is non-greedy, so on `refs/heads/feat@odd` it removes only
    `@odd` and leaves `@refs/heads/feat` attached to the path.
    """
    repo, base_sha = consumer_repo(workflow_at_base=True)

    _, stdout = _run_resolve(
        repo,
        tmp_path,
        base_sha=base_sha,
        workflow_ref=f"example-org/consumer/{CALLER_WORKFLOW}@{github_ref}",
        github_ref=github_ref,
    )

    assert f"caller workflow '{CALLER_WORKFLOW}'" in stdout


def test_pull_request_never_requests_a_result_artifact(consumer_repo, tmp_path):
    """A pre-merge full scan must not reach the dashboard."""
    repo, base_sha = consumer_repo(workflow_at_base=False)

    outputs, stdout = _run_resolve(repo, tmp_path, base_sha=base_sha)

    assert ONBOARDING_NOTICE in stdout, "guards against passing vacuously on a diff run"
    assert outputs["result-json-path"] == ""


def test_push_event_requests_a_result_artifact(consumer_repo, tmp_path):
    repo, _ = consumer_repo(workflow_at_base=True)

    outputs, _ = _run_resolve(repo, tmp_path, event="push", base_sha="")

    assert outputs["result-json-path"] == "zeppelin-result.json"


@pytest.mark.parametrize(
    "ref",
    ["refs/heads/main", "v4.0.0", "a" * 40, "refs/heads/feat@odd"],
    ids=["branch", "tag", "sha", "ref-containing-at"],
)
def test_source_repo_is_derived_from_the_hosting_workflow(consumer_repo, tmp_path, ref):
    """No hard-coded source repo: a private fork installs its own source unedited."""
    repo, base_sha = consumer_repo(workflow_at_base=True)

    outputs, stdout = _run_resolve(
        repo,
        tmp_path,
        base_sha=base_sha,
        job_workflow_ref=f"{HOSTING_REPO}/.github/workflows/scan.yml@{ref}",
    )

    assert outputs["source-repo"] == HOSTING_REPO
    assert f"Zeppelin source repository: {HOSTING_REPO}" in stdout


def test_source_repo_input_overrides_the_derived_repository(consumer_repo, tmp_path):
    repo, base_sha = consumer_repo(workflow_at_base=True)

    outputs, _ = _run_resolve(
        repo, tmp_path, base_sha=base_sha, source_repo_input="example-org/zeppelin-fork"
    )

    assert outputs["source-repo"] == "example-org/zeppelin-fork"


@pytest.mark.parametrize(
    "job_workflow_ref",
    ["", "scan.yml@refs/heads/main", "no-owner/.github/workflows/scan.yml@main"],
    ids=["empty", "no-repo-prefix", "owner-only"],
)
def test_underivable_source_repo_fails_before_checkout(consumer_repo, tmp_path, job_workflow_ref):
    """Guessing a source repo would install the wrong Zeppelin; fail loud instead."""
    repo, base_sha = consumer_repo(workflow_at_base=True)

    outputs, stdout = _run_resolve(
        repo, tmp_path, base_sha=base_sha, job_workflow_ref=job_workflow_ref, expect_exit=1
    )

    assert "source-repo" not in outputs
    assert "::error::" in stdout
    assert "source-repo" in stdout, "the error must name the input that fixes it"


def test_org_config_path_stays_one_literal_argument(consumer_repo, tmp_path):
    """The scan action evaluates scan-args as shell, so the path must arrive quoted."""
    repo, _ = consumer_repo(workflow_at_base=True)
    marker = tmp_path / "pwned"
    path = f"my configs/zeppelin.toml$(touch {marker})"
    outputs, _ = _run_resolve(
        repo, tmp_path, event="push", base_sha="", org_outcome="success", org_config_path=path
    )
    assert not marker.exists()
    words = subprocess.run(
        [*CI_SHELL, "-c", f'printf "%s\\n" {outputs["scan-args"]}'],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    assert not marker.exists(), "org-config-path was executed when scan-args was evaluated"
    assert words[words.index("--org-config") + 1] == f".zeppelin-org-config/{path}"
