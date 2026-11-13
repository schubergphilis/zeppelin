"""The scan action's venv cache must never replay a venv built for different inputs.

`.github/actions/scan/action.yml` caches a virtualenv holding presidio and the
spaCy model. On a cache hit the steps that build that venv are skipped, so
whatever the cached venv contains is what the scan runs with. Three ways that
goes wrong, each covered here:

1. An input that changes what the install steps put into the venv is missing
   from the cache key. A `presidio: "false"` run then saves a venv without the
   spaCy model that a later `presidio: "true"` run restores, and a changed
   `spacy-model-version` is never installed while the entry lives.
2. The restore and save keys drift apart, so a venv is saved under a key no run
   ever looks up, or looked up under a key it was never saved with.
3. The venv is saved after a failed install, so a half-built venv is replayed
   on every later run under the correct key.

A fourth test executes the post-install model check, the guard against a cached
venv that does not hold the pinned model despite the key.

The action is YAML executed by GitHub, so these tests parse it and evaluate the
relevant expressions and shell offline. Nothing is transcribed from the file.
"""

from __future__ import annotations

import re
import subprocess
import sys
import venv
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION = REPO_ROOT / ".github/actions/scan/action.yml"

# `bash --noprofile --norc -eo pipefail {0}` is the documented default for a
# `run:` step with `shell: bash` on Linux runners.
CI_SHELL = ["bash", "--noprofile", "--norc", "-eo", "pipefail"]

_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_INPUT_REF = re.compile(r"\binputs\.([A-Za-z0-9_-]+)")


def _steps() -> list[dict[str, Any]]:
    return yaml.safe_load(ACTION.read_text())["runs"]["steps"]


def _restore_step() -> dict[str, Any]:
    return next(s for s in _steps() if str(s.get("uses", "")).startswith("actions/cache/restore@"))


def _save_step() -> dict[str, Any]:
    return next(s for s in _steps() if str(s.get("uses", "")).startswith("actions/cache/save@"))


def _skipped_on_hit(step: dict[str, Any], restore_id: str) -> bool:
    """True for a step that only runs on a cache miss, i.e. one that builds the venv."""
    condition = str(step.get("if", ""))
    return f"steps.{restore_id}.outputs.cache-hit" in condition and "!= 'true'" in condition


def _venv_build_steps() -> list[dict[str, Any]]:
    restore_id = _restore_step()["id"]
    return [
        s
        for s in _steps()
        if _skipped_on_hit(s, restore_id)
        and not str(s.get("uses", "")).startswith("actions/cache")
    ]


def _inputs_referenced(step: dict[str, Any]) -> set[str]:
    """Every `inputs.<name>` a step reads, in its condition, script, env or with."""
    text = yaml.safe_dump({k: step.get(k) for k in ("if", "run", "env", "with")})
    return set(_INPUT_REF.findall(text))


def _key_inputs(key: str) -> set[str]:
    return {name for expr in _EXPR.findall(key) for name in _INPUT_REF.findall(expr)}


# --- 1. the key covers every input the venv build reads ----------------------


def test_venv_build_steps_are_found():
    """Guards the derivation below: an empty set would make the key test pass vacuously."""
    build = _venv_build_steps()
    assert build, "no step is skipped on a cache hit; the derivation is broken"
    read = set().union(*(_inputs_referenced(s) for s in build))
    # The two inputs known to change the venv must at least be discovered.
    assert {"presidio", "spacy-model-version"} <= read


def test_cache_key_includes_every_input_the_venv_build_reads():
    key = _restore_step()["with"]["key"]
    build_inputs = set().union(*(_inputs_referenced(s) for s in _venv_build_steps()))
    missing = build_inputs - _key_inputs(key)
    assert not missing, (
        f"inputs {sorted(missing)} change what is installed into the cached venv "
        f"but are not part of the cache key {key!r}"
    )


@pytest.mark.parametrize(
    "first, second",
    [
        pytest.param(
            {"presidio": "false", "spacy-model-version": "3.8.0"},
            {"presidio": "true", "spacy-model-version": "3.8.0"},
            id="presidio-off-venv-not-reused-by-presidio-on",
        ),
        pytest.param(
            {"presidio": "true", "spacy-model-version": "3.8.0"},
            {"presidio": "true", "spacy-model-version": "3.9.1"},
            id="model-version-bump-misses",
        ),
        pytest.param(
            {"presidio": "true", "spacy-model-version": "3.8.0", "spacy-model-sha256": "a" * 64},
            {"presidio": "true", "spacy-model-version": "3.8.0", "spacy-model-sha256": "b" * 64},
            id="model-digest-change-misses",
        ),
    ],
)
def test_cache_key_differs_when_installed_content_differs(first, second):
    """Render the key as Actions would; the two runs must not share a cache entry."""
    key = _restore_step()["with"]["key"]

    def render(inputs: dict[str, str]) -> str:
        def value(match: re.Match[str]) -> str:
            expr = match.group(1).strip()
            if expr.startswith("inputs."):
                name = expr.removeprefix("inputs.")
                return inputs.get(name, f"<default {name}>")
            # Runner, Python and pyproject components are equal across both runs.
            return f"<{expr}>"

        return _EXPR.sub(value, key)

    assert render(first) != render(second)


# --- 2. restore and save use the same key ------------------------------------


def test_restore_and_save_keys_are_identical():
    restore, save = _restore_step()["with"], _save_step()["with"]
    assert save["key"] == restore["key"]
    assert save["path"] == restore["path"]


# --- 3. the cache is saved only after a successful install -------------------


def _evaluate(condition: str, *, cache_hit: str, outcomes: dict[str, str]) -> bool:
    """Evaluate a step `if:` the way the Actions runner would, for the expressions used here."""
    expr = condition.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]

    def lookup(match: re.Match[str]) -> str:
        step_id, field = match.group(1), match.group(2)
        if field == "outputs.cache-hit":
            return repr(cache_hit)
        if field == "outcome":
            return repr(outcomes[step_id])
        raise AssertionError(f"unhandled reference in save condition: {match.group(0)}")

    expr = re.sub(r"steps\.([A-Za-z0-9_-]+)\.(outputs\.cache-hit|outcome)", lookup, expr)
    expr = expr.replace("always()", "True")
    expr = expr.replace("&&", " and ").replace("||", " or ")
    expr = re.sub(r"!(?!=)", " not ", expr)
    if re.search(r"[A-Za-z_]+\(", expr):
        raise AssertionError(f"unhandled function in save condition: {condition}")
    return bool(eval(expr, {"__builtins__": {}}, {}))  # our own action file, no builtins


def _save_decision(*, cache_hit: str, install: str) -> bool:
    restore_id = _restore_step()["id"]
    # Every venv-build step gets the same outcome: a failure in any of them
    # leaves the later ones skipped, and either way the venv is incomplete.
    outcomes = {s["id"]: install for s in _venv_build_steps() if "id" in s}
    outcomes[restore_id] = "success"
    return _evaluate(str(_save_step().get("if", "")), cache_hit=cache_hit, outcomes=outcomes)


@pytest.mark.parametrize(
    "cache_hit, install, saved",
    [
        pytest.param("false", "success", True, id="miss-and-install-succeeded-saves"),
        pytest.param("false", "failure", False, id="miss-and-install-failed-does-not-save"),
        pytest.param("false", "skipped", False, id="miss-and-install-never-ran-does-not-save"),
        pytest.param("true", "skipped", False, id="hit-does-not-resave"),
    ],
)
def test_save_condition(cache_hit, install, saved):
    assert _save_decision(cache_hit=cache_hit, install=install) is saved


def test_save_runs_even_when_the_scan_fails():
    """A RED/AMBER scan exits non-zero; without always() the save would be skipped."""
    assert "always()" in str(_save_step().get("if", ""))


# --- 4. the pinned model is verified before the scan -------------------------


def _model_check_step() -> dict[str, Any]:
    steps = _steps()
    scan_index = next(i for i, s in enumerate(steps) if "zeppelin scan" in str(s.get("run", "")))
    candidates = [
        s
        for s in steps[:scan_index]
        if "en_core_web_lg" in str(s.get("run", ""))
        and not _skipped_on_hit(s, _restore_step()["id"])
        and s.get("id") != "validate-inputs"
    ]
    assert len(candidates) == 1, "expected one model check before the scan that also runs on a hit"
    return candidates[0]


def test_model_check_runs_whenever_presidio_is_enabled():
    condition = str(_model_check_step().get("if", ""))
    accepted = ("inputs.presidio=='true'", "${{inputs.presidio=='true'}}")
    assert condition.replace(" ", "") in accepted


def _run_model_check(runner_temp: Path, model_version: str) -> subprocess.CompletedProcess[str]:
    step = _model_check_step()
    script = step["run"]
    values = {"inputs.spacy-model-version": model_version, "runner.temp": str(runner_temp)}

    def value(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        if expr not in values:
            raise AssertionError(f"unhandled expression in the model check: {expr}")
        return values[expr]

    rendered = _EXPR.sub(value, script)
    # A PATH without the venv: the check must name the venv's interpreter itself,
    # or a system python could answer for a broken venv.
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
    env.update({k: _EXPR.sub(value, str(v)) for k, v in (step.get("env") or {}).items()})
    return subprocess.run(
        [*CI_SHELL, "-c", rendered], capture_output=True, text=True, env=env, check=False
    )


def test_model_check_does_not_execute_the_version(tmp_path):
    marker = tmp_path / "pwned"
    result = _run_model_check(tmp_path, f"3.8.0$(touch {marker})")
    assert result.returncode != 0
    assert not marker.exists(), "spacy-model-version was executed as shell"


def _runner_temp_with(tmp: Path, python: Path) -> Path:
    """A runner temp dir whose `zeppelin-venv/bin/python` points at ``python``."""
    bin_dir = tmp / "zeppelin-venv" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "python").symlink_to(python)
    return tmp


@pytest.fixture(scope="module")
def venv_with_model(tmp_path_factory) -> tuple[Path, str]:
    """A runner temp whose venv is the test venv, if that has the spaCy model."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("en_core_web_lg")
    except PackageNotFoundError:
        pytest.skip("en_core_web_lg is not installed in the test interpreter")
    if sys.prefix == sys.base_prefix:
        pytest.skip("the test interpreter is not a venv to stand in for the Zeppelin venv")
    runner_temp = tmp_path_factory.mktemp("with-model")
    # Link the whole venv: its python finds site-packages through pyvenv.cfg,
    # which a lone symlink to the interpreter would leave behind.
    (runner_temp / "zeppelin-venv").symlink_to(sys.prefix, target_is_directory=True)
    return runner_temp, installed


@pytest.fixture(scope="module")
def venv_without_model(tmp_path_factory) -> Path:
    """A runner temp whose venv is bare: no spaCy model, no site-packages."""
    runner_temp = tmp_path_factory.mktemp("bare")
    venv.create(runner_temp / "zeppelin-venv", with_pip=False, symlinks=True)
    return runner_temp


def test_model_check_passes_with_the_pinned_model(venv_with_model):
    runner_temp, installed = venv_with_model
    result = _run_model_check(runner_temp, installed)
    assert result.returncode == 0, result.stdout + result.stderr


def test_model_check_fails_on_a_different_model_version(venv_with_model):
    runner_temp, installed = venv_with_model
    result = _run_model_check(runner_temp, f"{installed}.post999")
    assert result.returncode != 0
    assert "::error::" in result.stdout + result.stderr
    assert installed in result.stdout + result.stderr


def test_model_check_fails_when_the_model_is_missing(venv_without_model):
    result = _run_model_check(venv_without_model, "3.8.0")
    assert result.returncode != 0
    assert "::error::" in result.stdout + result.stderr


def test_model_check_fails_when_the_venv_python_is_dangling(tmp_path):
    """A restored venv whose interpreter symlink dangles must not pass the check."""
    runner_temp = _runner_temp_with(tmp_path, tmp_path / "gone" / "python3.13")
    result = _run_model_check(runner_temp, "3.8.0")
    assert result.returncode != 0


# --- 5. boolean inputs are validated once and read the same way everywhere ---
#
# GitHub expressions compare strings case-insensitively; bash `[ = ]` does not.
# A step gated on `inputs.presidio == 'true'` therefore ran for "True" while the
# bash steps treated it as off, so the action could install a detector and then
# disable it in the scan, or the reverse. Validating the value up front, to
# exactly "true" or "false", makes every comparison agree.

BOOLEAN_INPUTS = ("presidio", "gitleaks")
CANDIDATE_VALUES = ["true", "false", "True", "TRUE", "1", "yes", ""]
ACCEPTED = {"true", "false"}

_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "{log}"
"""


def _render(text: str, inputs: dict[str, str], runner_temp: str = "/nonexistent") -> str:
    values = {
        "runner.temp": runner_temp,
        "steps.zeppelin.outputs.spec": "zeppelin-spec",
        "steps.zeppelin.outputs.pretend-version": "",
    }

    def value(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        if expr.startswith("inputs."):
            return inputs[expr.removeprefix("inputs.")]
        if expr not in values:
            raise AssertionError(f"unhandled expression: {expr}")
        return values[expr]

    return _EXPR.sub(value, text)


def _inputs_with(**overrides: str) -> dict[str, str]:
    action = yaml.safe_load(ACTION.read_text())
    inputs = {name: str(spec.get("default", "")) for name, spec in action["inputs"].items()}
    inputs.update(overrides)
    return inputs


def _run_step(
    step: dict[str, Any], inputs: dict[str, str], tmp: Path
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run a step's script with `pip`, `zeppelin`, `curl` stubbed; return (result, stub log)."""
    bin_dir = tmp / "stubs"
    bin_dir.mkdir(exist_ok=True)
    log = tmp / "calls.log"
    log.write_text("")
    for name in ("pip", "zeppelin", "curl"):
        stub = bin_dir / name
        stub.write_text(_STUB.format(log=log))
        stub.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp)}
    env.update({k: _render(str(v), inputs) for k, v in (step.get("env") or {}).items()})
    result = subprocess.run(
        [*CI_SHELL, "-c", _render(step["run"], inputs)],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp,
        check=False,
    )
    return result, log.read_text()


def _expression_condition(condition: str, inputs: dict[str, str]) -> bool:
    """Evaluate `inputs.<name> == '<literal>'` with GitHub's case-insensitive string compare."""
    match = re.fullmatch(r"\s*inputs\.([A-Za-z0-9_-]+)\s*==\s*'([^']*)'\s*", condition)
    if match is None:
        raise AssertionError(f"unhandled condition: {condition}")
    return inputs[match.group(1)].casefold() == match.group(2).casefold()


def _validation_step() -> dict[str, Any] | None:
    return next((s for s in _steps() if s.get("id") == "validate-inputs"), None)


def _validates(name: str, value: str, tmp: Path) -> bool:
    step = _validation_step()
    if step is None:  # nothing rejects any value
        return True
    result, _ = _run_step(step, _inputs_with(**{name: value}), tmp)
    return result.returncode == 0


# scan-args is a shell fragment by contract: callers pass quoted globs and redirections.
SHELL_FRAGMENT_INPUTS = {"scan-args"}


def test_run_scripts_take_inputs_through_env_only():
    """`${{ inputs.x }}` inside a script is pasted in as shell code before bash runs."""
    for step in _steps():
        script = str(step.get("run", ""))
        named = {name for expr in _EXPR.findall(script) for name in _INPUT_REF.findall(expr)}
        assert named <= SHELL_FRAGMENT_INPUTS, f"{step.get('name')}: {sorted(named)}"


# Caller-controlled values: inputs, event payload fields, and the PR branch name.
_UNTRUSTED_IN_WORKFLOW = re.compile(r"\binputs\.|\bgithub\.event\.|\bgithub\.head_ref\b")


@pytest.mark.parametrize(
    "workflow",
    sorted((REPO_ROOT / ".github/workflows").glob("*.yml")),
    ids=lambda path: path.name,
)
def test_workflow_run_scripts_take_inputs_through_env_only(workflow):
    jobs = yaml.safe_load(workflow.read_text()).get("jobs", {})
    for job_name, job in jobs.items():
        for step in job.get("steps") or []:
            exprs = _EXPR.findall(str(step.get("run", "")))
            bad = [e.strip() for e in exprs if _UNTRUSTED_IN_WORKFLOW.search(e)]
            assert not bad, f"{job_name} / {step.get('name')}: {bad}"


def test_inputs_are_validated_before_anything_reads_them():
    steps = _steps()
    step = _validation_step()
    assert step is not None, "no step with id validate-inputs"
    assert steps.index(step) == 0
    assert "${{" not in step["run"], "inputs reach the script through env:, not interpolation"
    for name in BOOLEAN_INPUTS:
        assert f"inputs.{name}" in yaml.safe_dump(step.get("env"))


@pytest.mark.parametrize("name", BOOLEAN_INPUTS)
@pytest.mark.parametrize("value", CANDIDATE_VALUES)
def test_boolean_input_accepts_only_true_or_false(name, value, tmp_path):
    assert _validation_step() is not None, "no step with id validate-inputs"
    result, _ = _run_step(_validation_step(), _inputs_with(**{name: value}), tmp_path)
    if value in ACCEPTED:
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode != 0
        assert f"::error::Input {name}" in result.stdout
        assert '"true" or "false"' in result.stdout


@pytest.mark.parametrize("name", BOOLEAN_INPUTS)
@pytest.mark.parametrize(
    "payload",
    ['true"; touch {m}; "', "$(touch {m})", "`touch {m}`", "true\n::error::forged"],
)
def test_validation_does_not_execute_the_value(name, payload, tmp_path):
    assert _validation_step() is not None, "no step with id validate-inputs"
    marker = tmp_path / "pwned"
    result, _ = _run_step(
        _validation_step(), _inputs_with(**{name: payload.format(m=marker)}), tmp_path
    )
    assert result.returncode != 0
    assert not marker.exists(), "the input value was executed as shell"
    # A newline in the value must not start a second workflow command.
    assert not any(line.startswith("::error::forged") for line in result.stdout.splitlines())


def _presidio_decisions(inputs: dict[str, str], tmp: Path) -> dict[str, bool]:
    steps = {s.get("name"): s for s in _steps()}
    _, install_log = _run_step(steps["Install heavy dependencies"], inputs, tmp)
    _, scan_log = _run_step(steps["Run Zeppelin scan"], inputs, tmp)
    # An empty log would read as "presidio enabled": prove both scripts ran.
    assert "zeppelin-spec" in install_log
    assert scan_log.startswith("scan . --non-interactive")
    return {
        "heavy install adds the model": "en_core_web_lg" in install_log,
        "model check runs": _expression_condition(str(_model_check_step()["if"]), inputs),
        "scan keeps presidio enabled": "--disable-plugin presidio_pii" not in scan_log,
    }


def _gitleaks_decisions(inputs: dict[str, str], tmp: Path) -> dict[str, bool]:
    steps = {s.get("name"): s for s in _steps()}
    _, scan_log = _run_step(steps["Run Zeppelin scan"], inputs, tmp)
    assert scan_log.startswith("scan . --non-interactive")
    return {
        "gitleaks is installed": _expression_condition(
            str(steps["Install gitleaks"]["if"]), inputs
        ),
        "scan keeps gitleaks enabled": "--disable-plugin gitleaks" not in scan_log,
    }


@pytest.mark.parametrize("value", CANDIDATE_VALUES)
@pytest.mark.parametrize(
    "name, decide", [("presidio", _presidio_decisions), ("gitleaks", _gitleaks_decisions)]
)
def test_every_step_agrees_on_an_accepted_boolean(name, decide, value, tmp_path):
    """For any value the action lets through, each step must read it the same way."""
    if not _validates(name, value, tmp_path):
        return
    decisions = decide(_inputs_with(**{name: value}), tmp_path)
    assert len(set(decisions.values())) == 1, f"{name}={value!r}: {decisions}"
    assert set(decisions.values()) == {value == "true"}
