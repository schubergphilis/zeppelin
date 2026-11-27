"""Tests for the Claude Code hook examples in `docs/examples/claude-code/`.

The shipped shell scripts run as subprocesses, exactly as Claude Code starts
them, with a stub `zeppelin` on PATH. Assertions follow the Claude Code hooks
contract (https://code.claude.com/docs/en/hooks), not the scripts' current
output:

- exit 2 blocks the action and shows stderr;
- exit 0 with JSON on stdout applies the JSON fields;
- any other exit, or a hook that cannot start, is a non-blocking error unless
  the hook entry sets `"onFailure": "block"`.

A `UserPromptSubmit` hook blocks with exit 2 or `{"decision": "block"}`, and
any other stdout on exit 0 is added to Claude's context. A `PreToolUse` hook
returns its decision in `hookSpecificOutput`.
"""

import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "docs/examples/claude-code"
PROMPT_GATE = EXAMPLES / "zeppelin-prompt-gate.sh"
PRE_READ = EXAMPLES / "zeppelin-pre-read.sh"
SETTINGS = EXAMPLES / "settings.json"

RED_MARKER = "STUB-TLP-RED"
AMBER_MARKER = "STUB-TLP-AMBER"
CRASH_MARKER = "STUB-SCAN-CRASH"

# Decides the TLP level from a marker in the scanned file and logs each call.
STUB_ZEPPELIN = f"""#!/bin/sh
for arg in "$@"; do
    [ -f "$arg" ] && target="$arg"
done
printf '%s\\n' "$target" >> "$ZEPPELIN_STUB_LOG"
if grep -q {CRASH_MARKER} "$target"; then
    echo "Traceback: boom" >&2
    exit 255
elif grep -q {RED_MARKER} "$target"; then
    echo '{{"tlp_level": "red", "counts": {{"active": 1}}}}'
    exit 2
elif grep -q {AMBER_MARKER} "$target"; then
    echo '{{"tlp_level": "amber", "counts": {{"active": 1}}}}'
    exit 1
fi
echo '{{"tlp_level": "green", "counts": {{"active": 0}}}}'
exit 0
"""


def _mirror_path(dest: Path, exclude_prefixes: tuple[str, ...]) -> None:
    """Symlink every executable on PATH into `dest`, minus the excluded names.

    `python3` is the interpreter running the tests unless excluded, so the
    scripts run under the project's Python version, not whatever the host has.
    """
    dest.mkdir(parents=True)
    if not "python3".startswith(exclude_prefixes):
        (dest / "python3").symlink_to(sys.executable)
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory or not Path(directory).is_dir():
            continue
        for entry in Path(directory).iterdir():
            name = entry.name
            if name.startswith(exclude_prefixes) or (dest / name).exists():
                continue
            if entry.is_file() and os.access(entry, os.X_OK):
                (dest / name).symlink_to(entry)


@pytest.fixture(scope="module")
def path_dirs(tmp_path_factory) -> dict[str, Path]:
    """PATH directories: full system tools, and the same without python3."""
    root = tmp_path_factory.mktemp("path")
    with_python = root / "with-python"
    without_python = root / "without-python"
    _mirror_path(with_python, ("zeppelin",))
    _mirror_path(without_python, ("zeppelin", "python"))
    assert (with_python / "python3").exists()
    return {"with-python": with_python, "without-python": without_python}


class Hook:
    def __init__(self, tmp_path: Path, path_dirs: dict[str, Path]):
        self.project = tmp_path / "project"
        self.project.mkdir()
        self.stub_dir = tmp_path / "stub"
        self.stub_dir.mkdir()
        self.log = tmp_path / "zeppelin-calls.log"
        self.log.touch()
        self.path_dirs = path_dirs
        self.install_stub(STUB_ZEPPELIN)

    def install_stub(self, source: str) -> None:
        stub = self.stub_dir / "zeppelin"
        stub.write_text(source)
        stub.chmod(0o755)

    def remove_stub(self) -> None:
        (self.stub_dir / "zeppelin").unlink()

    def write(self, name: str, content: str = "nothing to see here\n") -> Path:
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def scanned(self) -> list[Path]:
        return [Path(line) for line in self.log.read_text().splitlines()]

    def run(
        self, script: Path, stdin: str, *, python: bool = True
    ) -> subprocess.CompletedProcess[str]:
        tools = self.path_dirs["with-python" if python else "without-python"]
        env = {
            "PATH": f"{self.stub_dir}{os.pathsep}{tools}",
            "HOME": str(self.project.parent),
            "ZEPPELIN_STUB_LOG": str(self.log),
            "CLAUDE_PROJECT_DIR": str(self.project),
        }
        return subprocess.run(
            [str(script)],
            input=stdin,
            capture_output=True,
            text=True,
            cwd=self.project,
            env=env,
            timeout=60,
        )

    def prompt(self, text: str, **kwargs) -> subprocess.CompletedProcess[str]:
        payload = {
            "session_id": "test",
            "hook_event_name": "UserPromptSubmit",
            "cwd": str(self.project),
            "prompt": text,
        }
        return self.run(PROMPT_GATE, json.dumps(payload), **kwargs)

    def read(self, file_path: Path | str, **kwargs) -> subprocess.CompletedProcess[str]:
        payload = {
            "session_id": "test",
            "hook_event_name": "PreToolUse",
            "cwd": str(self.project),
            "tool_name": "Read",
            "tool_input": {"file_path": str(file_path)},
        }
        return self.run(PRE_READ, json.dumps(payload), **kwargs)


@pytest.fixture
def hook(tmp_path, path_dirs) -> Hook:
    return Hook(tmp_path, path_dirs)


def _prompt_blocked(result: subprocess.CompletedProcess[str]) -> bool:
    """True when Claude Code would block the prompt, False when it lets it through.

    Anything else (a crash, a non-blocking exit code) fails the test: without
    `onFailure` such a hook lets the prompt through.
    """
    if result.returncode == 2:
        assert result.stderr.strip(), "a blocking exit needs a message on stderr"
        return True
    assert result.returncode == 0, f"non-blocking error exit {result.returncode}: {result.stderr}"
    if not result.stdout.strip():
        return False
    output = json.loads(result.stdout)
    assert output.get("decision") == "block", f"unexpected stdout: {result.stdout!r}"
    assert output.get("reason"), "a block decision needs a reason for the user"
    return True


def _block_message(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode == 2:
        return result.stderr
    return json.loads(result.stdout)["reason"]


# --- Prompt gate: what gets scanned -------------------------------------------


def test_prompt_without_references_is_allowed_without_output(hook):
    result = hook.prompt("refactor the parser please")
    assert not _prompt_blocked(result)
    assert result.stdout == ""
    assert hook.scanned() == []


def test_email_address_is_not_a_file_reference(hook):
    hook.write("devries.nl", RED_MARKER)
    assert not _prompt_blocked(hook.prompt("mail jan@devries.nl about it"))
    assert hook.scanned() == []


def test_green_reference_is_scanned_and_allowed(hook):
    path = hook.write("notes.txt")
    result = hook.prompt("summarise @notes.txt")
    assert not _prompt_blocked(result)
    assert result.stdout == ""
    assert hook.scanned() == [path]


@pytest.mark.parametrize("marker", [RED_MARKER, AMBER_MARKER])
def test_red_or_amber_reference_blocks(hook, marker):
    hook.write("secret.env", marker)
    result = hook.prompt("explain @secret.env")
    assert _prompt_blocked(result)
    assert "secret.env" in _block_message(result)


def test_scan_failure_blocks(hook):
    hook.write("secret.env", CRASH_MARKER)
    assert _prompt_blocked(hook.prompt("explain @secret.env"))


def test_allow_list_file_is_not_scanned(hook):
    hook.write(".zeppelin-allow", RED_MARKER)
    assert not _prompt_blocked(hook.prompt("check @.zeppelin-allow"))
    assert hook.scanned() == []


def test_directory_reference_is_not_scanned(hook):
    hook.write("src/app.py", RED_MARKER)
    assert not _prompt_blocked(hook.prompt("what is in @src ?"))
    assert hook.scanned() == []


def test_absolute_reference(hook):
    path = hook.write("secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt(f"explain @{path}"))


def test_home_relative_reference(hook):
    hook.write("secret.env", RED_MARKER)
    # HOME is the project's parent directory in these tests.
    assert _prompt_blocked(hook.prompt("explain @~/project/secret.env"))


@pytest.mark.parametrize(
    "ref",
    [
        "./missing/../secret.env",
        "./" * 3000 + "secret.env",
        "sub/../" * 700 + "secret.env",
    ],
)
def test_reference_is_normalised_before_lookup(hook, ref):
    path = hook.write("secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt(f"explain @{ref}"))
    assert hook.scanned() == [path]


def test_tilde_user_prefix_is_read_literally(hook):
    # Claude Code expands only ~ and ~/, so @~name/... is a path below the cwd.
    user = pwd.getpwuid(os.getuid()).pw_name
    path = hook.write(f"~{user}/secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt(f"explain @~{user}/secret.env"))
    assert hook.scanned() == [path]


def test_any_one_sensitive_reference_blocks(hook):
    hook.write("notes.txt")
    hook.write("secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt("compare @notes.txt with @secret.env"))


# Forms Claude Code's mention parser resolves to a file and attaches.
@pytest.mark.parametrize(
    "prompt",
    [
        "look at @secret.env, then fix it",
        "what is in @secret.env?",
        "explain @secret.env.",
        "explain @secret.env!",
        "(see @secret.env)",
        "explain @secret.env#L1-5",
        "explain @secret.env#L3",
        "explain @secret.env#L1-5, please",
        "explain @secret.env's contents",
        "看看。@secret.env",
    ],
)
def test_reference_with_punctuation_or_line_range_is_scanned(hook, prompt):
    path = hook.write("secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt(prompt))
    assert path in hook.scanned()


@pytest.mark.parametrize(
    "prompt",
    [
        'explain @"my file.txt"',
        'explain @"my file.txt", please',
        'explain @"my file.txt#L2-4"',
        'explain @"config/my file.txt"',
    ],
)
def test_quoted_reference_is_scanned(hook, prompt):
    name = "config/my file.txt" if "config/" in prompt else "my file.txt"
    path = hook.write(name, RED_MARKER)
    assert _prompt_blocked(hook.prompt(prompt))
    assert path in hook.scanned()


def test_longest_existing_reference_wins(hook):
    hook.write("notes.txt")
    path = hook.write("notes.txt.bak", RED_MARKER)
    assert _prompt_blocked(hook.prompt("diff @notes.txt.bak, please"))
    assert hook.scanned() == [path]


def test_overlong_path_component_is_not_a_reference(hook):
    css = "@media(max-width:600px){" + "a" * 300 + "}"
    result = hook.prompt(f"why does {css} not apply?")
    assert not _prompt_blocked(result), result.stderr
    assert hook.scanned() == []


def test_unknown_home_directory_is_not_a_reference(hook):
    result = hook.prompt("see @~nosuchuser-zeppelin/notes.txt")
    assert not _prompt_blocked(result), result.stderr


def test_long_fragment_after_reference_is_dropped(hook):
    path = hook.write("secret.env", RED_MARKER)
    assert _prompt_blocked(hook.prompt("explain @secret.env#" + "x" * 10_000))
    assert hook.scanned() == [path]


def test_huge_tokens_do_not_stall_the_gate(hook):
    path = hook.write("secret.env", RED_MARKER)
    prompt = "@x/" + "a," * 250_000 + ' @"a' * 50_000 + " and @secret.env"
    assert _prompt_blocked(hook.prompt(prompt))
    assert hook.scanned() == [path]


def _gate_module() -> dict:
    """The prompt gate's Python, loaded without running its main()."""
    source = re.search(r"<<'PY'\n(.*?)\nPY\n", PROMPT_GATE.read_text(), re.S).group(1)
    namespace = {"__name__": "prompt_gate"}
    exec(compile(source, str(PROMPT_GATE), "exec"), namespace)
    return namespace


def test_candidate_search_is_bounded():
    gate = _gate_module()
    token = "x/" + "a," * 250_000
    found = list(gate["candidates"](token, False))
    # The client's form and the raw token, then a capped number of shorter forms.
    assert len(found) <= 2 + gate["MAX_TRIMMED"]
    assert all(len(c) <= gate["PATH_MAX"] for c in found[2:])


def test_candidate_search_starts_with_the_client_form():
    gate = _gate_module()
    assert next(gate["candidates"]("secret.env#L1-5,", False)) == "secret.env"
    assert next(gate["candidates"]("secret.env#" + "x" * 10_000, False)) == "secret.env"
    assert next(gate["candidates"]("my file.txt#L2", True)) == "my file.txt"


# --- Prompt gate: failing closed ----------------------------------------------


def test_zeppelin_missing_blocks_reference(hook):
    hook.remove_stub()
    hook.write("notes.txt")
    result = hook.prompt("summarise @notes.txt")
    assert _prompt_blocked(result)
    assert "zeppelin" in _block_message(result).lower()


def test_zeppelin_missing_blocks_plain_prompt(hook):
    hook.remove_stub()
    assert _prompt_blocked(hook.prompt("refactor the parser please"))


def test_python_missing_blocks(hook):
    hook.write("secret.env", RED_MARKER)
    result = hook.prompt("explain @secret.env", python=False)
    assert _prompt_blocked(result)
    assert "python3" in _block_message(result)


def test_python_missing_blocks_plain_prompt(hook):
    assert _prompt_blocked(hook.prompt("refactor the parser please", python=False))


@pytest.mark.parametrize("stdin", ["", "not json", "[]", '{"cwd": "/"}', '{"prompt": 42}'])
def test_malformed_input_blocks(hook, stdin):
    assert _prompt_blocked(hook.run(PROMPT_GATE, stdin))


def test_zeppelin_that_cannot_start_blocks(hook):
    # Executable for the shell's lookup, but exec fails: the interpreter is missing.
    hook.install_stub("#!/nonexistent/interpreter\n")
    hook.write("notes.txt")
    assert _prompt_blocked(hook.prompt("summarise @notes.txt"))


def test_unparseable_scan_output_blocks(hook):
    hook.install_stub("#!/bin/sh\necho 'not json'\nexit 2\n")
    hook.write("notes.txt")
    assert _prompt_blocked(hook.prompt("summarise @notes.txt"))


# --- Pre-read hook --------------------------------------------------------------


def test_pre_read_green_allows_silently(hook):
    path = hook.write("notes.txt")
    result = hook.read(path)
    assert result.returncode == 0
    assert result.stdout == ""
    assert hook.scanned() == [path]


def test_pre_read_red_blocks_with_reason(hook):
    path = hook.write("secret.env", RED_MARKER)
    result = hook.read(path)
    assert result.returncode == 2
    assert "secret.env" in result.stderr


def test_pre_read_amber_asks_in_hook_specific_output(hook):
    path = hook.write("contacts.csv", AMBER_MARKER)
    result = hook.read(path)
    assert result.returncode == 0
    output = json.loads(result.stdout)
    assert "permissionDecision" not in output
    assert "decision" not in output
    specific = output["hookSpecificOutput"]
    assert specific["hookEventName"] == "PreToolUse"
    assert specific["permissionDecision"] == "ask"
    assert "contacts.csv" in specific["permissionDecisionReason"]


def test_pre_read_amber_reason_with_quotes_is_valid_json(hook):
    path = hook.write('say "hi"\\.csv', AMBER_MARKER)
    result = hook.read(path)
    specific = json.loads(result.stdout)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "ask"
    assert path.name in specific["permissionDecisionReason"]


@pytest.mark.parametrize(("marker", "code"), [("", 0), (RED_MARKER, 2)])
def test_pre_read_symlink_scans_the_file_it_points_to(hook, marker, code):
    real = hook.write("real.env", marker or "nothing to see here\n")
    link = hook.project / "link.env"
    link.symlink_to(real.name)
    result = hook.read(link)
    assert result.returncode == code
    assert hook.scanned() == [real.resolve()]


ODD_NAMES = ["trail.txt\n", "trail.txt\n\n\n", "\n", "em\nbed.txt", "-dash.txt", " spaced.txt "]


@pytest.mark.parametrize("name", ODD_NAMES)
def test_pre_read_scans_a_file_with_an_odd_name(hook, name):
    path = hook.write(name, RED_MARKER)
    result = hook.read(path)
    assert result.returncode == 2
    assert hook.log.read_text() == f"{path}\n"


@pytest.mark.parametrize("name", [*ODD_NAMES, "plain.env", 'quo"te.txt', "do$llar `tick`'.txt"])
def test_pre_read_red_message_gives_a_command_that_pastes(hook, name):
    path = hook.write(name, RED_MARKER)
    stderr = hook.read(path).stderr
    prefix = "To review: zeppelin scan "
    (argument,) = [line[len(prefix) :] for line in stderr.splitlines() if line.startswith(prefix)]
    pasted = subprocess.run(
        ["bash", "-c", f"printf %s {argument}"], capture_output=True, text=True, check=True
    )
    assert pasted.stdout == str(path)


def test_pre_read_resolves_a_relative_name_ending_in_a_newline(hook):
    path = hook.write("trail.txt\n", RED_MARKER)
    assert hook.read("trail.txt\n").returncode == 2
    assert hook.log.read_text() == f"{path}\n"


def test_pre_read_amber_reason_keeps_a_trailing_newline(hook):
    path = hook.write("contacts.csv\n", AMBER_MARKER)
    reason = json.loads(hook.read(path).stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason.endswith(" contacts.csv\n. Allow Claude to read it?")


def test_pre_read_scans_an_allow_list_name_with_a_trailing_newline(hook):
    path = hook.write(".zeppelin-allow\n", RED_MARKER)
    assert hook.read(path).returncode == 2
    assert hook.log.read_text() == f"{path}\n"


def test_pre_read_scan_failure_blocks(hook):
    path = hook.write("secret.env", CRASH_MARKER)
    result = hook.read(path)
    assert result.returncode == 2
    assert result.stderr.strip()


def test_pre_read_zeppelin_missing_blocks(hook):
    hook.remove_stub()
    result = hook.read(hook.write("notes.txt"))
    assert result.returncode == 2
    assert "zeppelin" in result.stderr.lower()


def test_pre_read_python_missing_blocks(hook):
    result = hook.read(hook.write("notes.txt"), python=False)
    assert result.returncode == 2
    assert "python3" in result.stderr


@pytest.mark.parametrize("stdin", ["", "not json", '{"tool_input": {}}'])
def test_pre_read_malformed_input_blocks(hook, stdin):
    result = hook.run(PRE_READ, stdin)
    assert result.returncode == 2
    assert result.stderr.strip()


def test_pre_read_skips_allow_list_and_missing_files(hook):
    assert hook.read(hook.write(".zeppelin-allow", RED_MARKER)).returncode == 0
    assert hook.read(hook.project / "does-not-exist").returncode == 0
    assert hook.scanned() == []


# --- settings.json ---------------------------------------------------------------


def _hook_entries(event: str) -> list[dict]:
    settings = json.loads(SETTINGS.read_text())
    groups = settings["hooks"][event]
    return [entry for group in groups for entry in group["hooks"]]


@pytest.mark.parametrize(
    ("event", "script"),
    [("UserPromptSubmit", PROMPT_GATE), ("PreToolUse", PRE_READ)],
)
def test_settings_entry_fails_closed(event, script):
    (entry,) = _hook_entries(event)
    assert entry["type"] == "command"
    assert entry["command"] == f'"${{CLAUDE_PROJECT_DIR}}"/.claude/hooks/{script.name}'
    assert entry["onFailure"] == "block"


def test_settings_prompt_gate_has_timeout():
    (entry,) = _hook_entries("UserPromptSubmit")
    assert isinstance(entry["timeout"], int)
    assert entry["timeout"] > 30


def test_settings_pre_read_matches_read_tool():
    settings = json.loads(SETTINGS.read_text())
    (group,) = settings["hooks"]["PreToolUse"]
    assert group["matcher"] == "Read"


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse"])
def test_settings_command_runs_after_the_working_directory_changes(hook, event):
    """Run each command string as Claude Code does after the session moved below the root."""
    hooks_dir = hook.project / ".claude/hooks"
    hooks_dir.mkdir(parents=True)
    for script in (PROMPT_GATE, PRE_READ):
        shutil.copy2(script, hooks_dir / script.name)
    subdir = hook.project / "src/deep"
    subdir.mkdir(parents=True)
    green = hook.write("notes.txt")
    payload = {
        "cwd": str(subdir),
        "prompt": "summarise the module",
        "tool_name": "Read",
        "tool_input": {"file_path": str(green)},
    }
    (entry,) = _hook_entries(event)
    result = subprocess.run(
        ["sh", "-c", entry["command"]],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        cwd=subdir,
        env={
            "PATH": f"{hook.stub_dir}{os.pathsep}{hook.path_dirs['with-python']}",
            "ZEPPELIN_STUB_LOG": str(hook.log),
            "CLAUDE_PROJECT_DIR": str(hook.project),
        },
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
