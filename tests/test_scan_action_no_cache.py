"""The scan action runs full scans without the scan cache.

A `.zeppelin-cache.json` in the checkout is written by whoever can commit, so
the scan step adds `--no-cache` to a full scan. A diff scan (`--changed-since`)
never uses the cache and rejects cache flags; a cache flag the caller passes in
`scan-args` is respected, and `--cache-readonly` warns because the only cache
it can read is the committed one.

Spec: ci-scan-action/scan-invocation, ci-scan-action/committed-cache-warning.
These tests run the step's own script, with `scan-args` spliced in the way
GitHub splices it and a stand-in `zeppelin` that prints its arguments.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION = REPO_ROOT / ".github/actions/scan/action.yml"
WARNING = "::warning::scan-args holds --cache-readonly"


def _run_scan_step(scan_args: str, tmp_path: Path) -> subprocess.CompletedProcess:
    steps = yaml.safe_load(ACTION.read_text())["runs"]["steps"]
    step = next(s for s in steps if str(s.get("name", "")).startswith("Run Zeppelin scan"))
    script = step["run"].replace("${{ inputs.scan-args }}", scan_args)
    script = script.replace("${{ inputs.result-json-path }}", "")
    assert "${{" not in script
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "zeppelin"
    fake.write_text('#!/bin/bash\nfor a in "$@"; do printf "ARG:%s\\n" "$a"; done\n')
    fake.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        INPUT_PRESIDIO="true",
        INPUT_GITLEAKS="true",
        INPUT_SCAN_ARGS=scan_args,
        RESULT_JSON_PATH="",
    )
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )


def _args(run: subprocess.CompletedProcess) -> list[str]:
    return [line[4:] for line in run.stdout.splitlines() if line.startswith("ARG:")]


@pytest.mark.parametrize(
    "scan_args",
    [
        "",
        "--verbose --show-allowed",
        "--exclude '.zeppelin-source/**' --exclude '.zeppelin-org-config/**' --hide-low-trust",
        # A commented-out flag is not run, so it must not count.
        "--verbose # --cache-readonly",
        "--verbose\n# --cache-readonly\n",
        "--verbose # --changed-since HEAD~1",
    ],
    ids=["empty", "flags", "reusable-workflow-push", "comment", "comment-line", "comment-diff"],
)
def test_full_scan_gets_no_cache(scan_args, tmp_path):
    run = _run_scan_step(scan_args, tmp_path)
    assert _args(run).count("--no-cache") == 1
    assert WARNING not in run.stdout


@pytest.mark.parametrize(
    "scan_args",
    [
        "--changed-since abc123",
        "--changed-since=abc123",
        "--exclude a \\\n  --changed-since HEAD~1",
        "--exclude a\t--changed-since HEAD~1",
        "--hide-low-trust --changed-since abc123",
    ],
    ids=["separate", "equals", "continuation-line", "tab", "reusable-workflow-pr"],
)
def test_diff_scan_gets_no_cache_flag(scan_args, tmp_path):
    run = _run_scan_step(scan_args, tmp_path)
    args = _args(run)
    assert "--no-cache" not in args
    assert any(a.startswith("--changed-since") for a in args)
    assert WARNING not in run.stdout


@pytest.mark.parametrize(
    ("scan_args", "flag", "warns"),
    [
        ("--no-cache", "--no-cache", False),
        ("--refresh-cache", "--refresh-cache", False),
        ("--cache-readonly", "--cache-readonly", True),
        ('"--cache-readonly"', "--cache-readonly", True),
        ("--verbose \\\n  --cache-readonly", "--cache-readonly", True),
    ],
    ids=["no-cache", "refresh", "readonly", "quoted-readonly", "continued-readonly"],
)
def test_callers_cache_flag_is_respected(scan_args, flag, warns, tmp_path):
    run = _run_scan_step(scan_args, tmp_path)
    args = _args(run)
    assert args.count(flag) == 1
    assert [a for a in args if a in ("--no-cache", "--cache-readonly", "--refresh-cache")] == [
        flag
    ]
    assert (WARNING in run.stdout) is warns
