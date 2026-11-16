"""Downloaded tools are checked against a pinned SHA-256 before they are used.

The scan action and Code CI download the gitleaks release tarball and the spaCy
model wheel from GitHub releases. A replaced release asset must fail the step
instead of being installed. These tests run the real `run:` scripts from the
YAML with the network tools stubbed, so a tampered download is simulated
offline.
"""

from __future__ import annotations

import hashlib
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION = REPO_ROOT / ".github/actions/scan/action.yml"
CODE_CI = REPO_ROOT / ".github/workflows/code-ci.yml"

CI_SHELL = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# Stands in for curl: serves $FAKE_DOWNLOAD to -o, or to stdout without -o.
_CURL_STUB = """#!/bin/bash
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift; fi
  shift
done
if [ -n "$out" ]; then cp "$FAKE_DOWNLOAD" "$out"; else cat "$FAKE_DOWNLOAD"; fi
"""
_LOG_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "{log}"
"""


def _action() -> dict[str, Any]:
    return yaml.safe_load(ACTION.read_text())


def _defaults() -> dict[str, str]:
    return {name: str(spec.get("default", "")) for name, spec in _action()["inputs"].items()}


def _action_step(name: str) -> dict[str, Any]:
    return next(s for s in _action()["runs"]["steps"] if s.get("name") == name)


def _ci_step(name: str) -> dict[str, Any]:
    steps = yaml.safe_load(CODE_CI.read_text())["jobs"]["testing"]["steps"]
    return next(s for s in steps if s.get("name") == name)


def _render(text: str, values: dict[str, str]) -> str:
    def value(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        if expr not in values:
            raise AssertionError(f"unhandled expression: {expr}")
        return values[expr]

    return _EXPR.sub(value, text)


def _run(
    step: dict[str, Any],
    values: dict[str, str],
    tmp: Path,
    *,
    install_dir: Path | None = None,
    download: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run a step with curl, pip and gitleaks stubbed; return (result, pip log)."""
    stubs = tmp / "stubs"
    stubs.mkdir(exist_ok=True)
    log = tmp / "pip.log"
    log.write_text("")
    (stubs / "curl").write_text(_CURL_STUB)
    (stubs / "pip").write_text(_LOG_STUB.format(log=log))
    (stubs / "gitleaks").write_text("#!/bin/sh\n")
    for stub in stubs.iterdir():
        stub.chmod(0o755)
    runner_temp = tmp / "runner-temp"
    runner_temp.mkdir(exist_ok=True)
    script = _render(step["run"], values)
    if install_dir is not None:
        assert "/usr/local/bin" in script
        script = script.replace("/usr/local/bin", str(install_dir))
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "HOME": str(tmp),
        "RUNNER_TEMP": str(runner_temp),
        "FAKE_DOWNLOAD": str(download or "/nonexistent"),
    }
    env.update({k: _render(str(v), values) for k, v in (step.get("env") or {}).items()})
    env.update(extra_env or {})
    result = subprocess.run(
        [*CI_SHELL, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
        check=False,
    )
    return result, log.read_text()


def _tarball(path: Path, content: bytes) -> str:
    """Write a gitleaks-shaped release tarball; return its SHA-256."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("gitleaks")
        info.size = len(content)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(content))
    path.write_bytes(buffer.getvalue())
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- the pinned defaults ------------------------------------------------------


def test_every_downloaded_tool_has_a_pinned_digest():
    defaults = _defaults()
    for tool in ("gitleaks", "spacy-model"):
        assert re.fullmatch(r"[0-9a-f]{64}", defaults[f"{tool}-sha256"]), tool


def test_validation_knows_the_default_version_digest_pairs():
    """The override check compares with constants that must equal the input defaults."""
    env = _action_step("Validate inputs")["env"]
    defaults = _defaults()
    assert env["DEFAULT_GITLEAKS_VERSION"] == defaults["gitleaks-version"]
    assert env["DEFAULT_GITLEAKS_SHA256"] == defaults["gitleaks-sha256"]
    assert env["DEFAULT_SPACY_MODEL_VERSION"] == defaults["spacy-model-version"]
    assert env["DEFAULT_SPACY_MODEL_SHA256"] == defaults["spacy-model-sha256"]


# --- a version override needs its own digest ----------------------------------


def _validate(tmp: Path, **overrides: str) -> subprocess.CompletedProcess[str]:
    inputs = _defaults() | overrides
    values = {f"inputs.{k}": v for k, v in inputs.items()}
    result, _ = _run(_action_step("Validate inputs"), values, tmp)
    return result


OTHER_DIGEST = "a" * 64


def test_defaults_pass_validation(tmp_path):
    result = _validate(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "tool, version",
    [("gitleaks", "8.29.0"), ("spacy-model", "3.7.1")],
)
def test_version_override_without_digest_fails_loud(tool, version, tmp_path):
    result = _validate(tmp_path, **{f"{tool}-version": version})
    assert result.returncode != 0
    assert f"::error::Input {tool}-version is {version}" in result.stdout
    assert f"Set {tool}-sha256" in result.stdout


@pytest.mark.parametrize("tool, version", [("gitleaks", "8.29.0"), ("spacy-model", "3.7.1")])
def test_version_override_with_digest_passes(tool, version, tmp_path):
    result = _validate(tmp_path, **{f"{tool}-version": version, f"{tool}-sha256": OTHER_DIGEST})
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("tool, switch", [("gitleaks", "gitleaks"), ("spacy-model", "presidio")])
def test_digest_is_not_required_for_a_disabled_tool(tool, switch, tmp_path):
    result = _validate(tmp_path, **{switch: "false", f"{tool}-version": "0.0.1"})
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("tool", ["gitleaks", "spacy-model"])
@pytest.mark.parametrize("digest", ["", "abc", "A" * 64, "g" * 64, "a" * 63 + "\n"])
def test_malformed_digest_fails(tool, digest, tmp_path):
    result = _validate(tmp_path, **{f"{tool}-sha256": digest})
    assert result.returncode != 0
    assert f"::error::Input {tool}-sha256 must be" in result.stdout


# --- gitleaks: the tarball is checked before it is extracted ------------------


def _gitleaks_cases() -> list[Any]:
    return [
        pytest.param(
            _action_step("Install gitleaks"),
            lambda digest: {
                "inputs.gitleaks-version": "8.30.0",
                "inputs.gitleaks-sha256": digest,
            },
            id="scan-action",
        ),
        pytest.param(
            _ci_step("Install gitleaks"),
            lambda digest: {
                "steps.pins.outputs.gitleaks-version": "8.30.0",
                "steps.pins.outputs.gitleaks-sha256": digest,
            },
            id="code-ci",
        ),
    ]


@pytest.mark.parametrize("step, values", _gitleaks_cases())
def test_gitleaks_matching_tarball_is_installed(step, values, tmp_path):
    tarball = tmp_path / "release.tar.gz"
    digest = _tarball(tarball, b"#!/bin/sh\necho genuine\n")
    install = tmp_path / "bin"
    install.mkdir()
    result, _ = _run(step, values(digest), tmp_path, install_dir=install, download=tarball)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (install / "gitleaks").read_bytes() == b"#!/bin/sh\necho genuine\n"


@pytest.mark.parametrize("step, values", _gitleaks_cases())
def test_gitleaks_tampered_tarball_is_rejected_before_extraction(step, values, tmp_path):
    genuine = tmp_path / "genuine.tar.gz"
    pinned = _tarball(genuine, b"#!/bin/sh\necho genuine\n")
    tampered = tmp_path / "tampered.tar.gz"
    _tarball(tampered, b"#!/bin/sh\necho tampered\n")
    install = tmp_path / "bin"
    install.mkdir()
    result, _ = _run(step, values(pinned), tmp_path, install_dir=install, download=tampered)
    assert result.returncode != 0
    assert "did NOT match" in result.stderr, "the step failed for another reason"
    assert not (install / "gitleaks").exists(), "a tarball that fails the digest was extracted"


# --- spaCy model: pip is given the digest, the cached wheel is re-checked -----


def test_scan_action_passes_the_model_digest_to_pip(tmp_path):
    values = {f"inputs.{k}": v for k, v in _defaults().items()} | {
        "inputs.spacy-model-sha256": OTHER_DIGEST,
        "steps.zeppelin.outputs.spec": "zeppelin-spec",
        "steps.zeppelin.outputs.pretend-version": "",
    }
    result, log = _run(_action_step("Install heavy dependencies"), values, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    model_installs = [line for line in log.splitlines() if "en_core_web_lg" in line]
    assert len(model_installs) == 1
    assert model_installs[0].endswith(f".whl#sha256={OTHER_DIGEST}")


def test_code_ci_passes_the_model_digest_to_pip(tmp_path):
    values = {
        "steps.pins.outputs.spacy-model-version": "3.8.0",
        "steps.pins.outputs.spacy-model-sha256": OTHER_DIGEST,
    }
    result, log = _run(_ci_step("Download spaCy model"), values, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f".whl#sha256={OTHER_DIGEST} " in log


@pytest.mark.parametrize("matches", [True, False], ids=["genuine", "tampered"])
def test_code_ci_checks_the_cached_wheel_before_installing(matches, tmp_path):
    wheels = tmp_path / "runner-temp" / "spacy-wheels"
    wheels.mkdir(parents=True)
    wheel = wheels / "en_core_web_lg-3.8.0-py3-none-any.whl"
    wheel.write_bytes(b"cached wheel")
    digest = _sha256(wheel) if matches else OTHER_DIGEST
    values = {
        "steps.pins.outputs.spacy-model-version": "3.8.0",
        "steps.pins.outputs.spacy-model-sha256": digest,
    }
    result, log = _run(_ci_step("Install spaCy model"), values, tmp_path)
    assert (result.returncode == 0) is matches, result.stdout + result.stderr
    assert (str(wheel) in log) is matches


def test_code_ci_reads_the_pins_from_the_scan_action(tmp_path):
    output = tmp_path / "github-output"
    output.write_text("")
    step = _ci_step("Read pinned tool versions")
    result = subprocess.run(
        [*CI_SHELL, "-c", step["run"]],
        capture_output=True,
        text=True,
        env={
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
            "GITHUB_OUTPUT": str(output),
        },
        cwd=REPO_ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    pins = dict(line.split("=", 1) for line in output.read_text().splitlines())
    defaults = _defaults()
    assert pins == {
        name: defaults[name]
        for name in (
            "gitleaks-version",
            "gitleaks-sha256",
            "spacy-model-version",
            "spacy-model-sha256",
        )
    }
