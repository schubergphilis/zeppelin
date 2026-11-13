#!/usr/bin/env bash
# Zeppelin prompt gate for Claude Code
#
# Scans files referenced with @file syntax in the user's prompt before
# it is processed. If any referenced file has RED or AMBER findings,
# the prompt is blocked — preventing the file content from being sent
# to the Claude API.
#
# References are resolved the way Claude Code resolves them: trailing
# punctuation, @"quoted paths" and #L10-20 line ranges are handled, and a
# reference that still does not match a file is retried with shorter forms.
#
# Fail-closed: if python3 or zeppelin is not found, the hook input cannot be
# read, or a scan fails, the prompt is blocked (exit 2, reason on stderr).
#
# Install:
#   1. Copy to .claude/hooks/zeppelin-prompt-gate.sh in your project
#   2. chmod +x .claude/hooks/zeppelin-prompt-gate.sh
#   3. Add the UserPromptSubmit hook to .claude/settings.json (see example)

set -uo pipefail

block() {
    printf 'Zeppelin prompt gate: %s\n' "$1" >&2
    exit 2
}

command -v python3 >/dev/null 2>&1 \
    || block "python3 is not on PATH — prompt blocked. Install python3 or check your PATH."
command -v zeppelin >/dev/null 2>&1 \
    || block "zeppelin is not on PATH — prompt blocked. Install zeppelin or check your pyenv/venv setup."

read -r -d '' GATE_PY <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

BARE = re.compile(r'(?<!\w)@([^\s"]\S*)')
LINE_RANGE = re.compile(r"^([^#]+)(?:#L\d+(?:-\d+)?)?(?:#[^#]*)?$")
WORD_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
PATH_MAX = 4096
MAX_TRIMMED = 64


def quoted_refs(prompt):
    # Linear scan: a regex retries every unclosed @" to the end of the prompt.
    refs = []
    pos = 0
    while (at := prompt.find('@"', pos)) != -1:
        close = prompt.find('"', at + 2)
        if close == -1:
            break
        if close > at + 2 and not (at and re.match(r"\w", prompt[at - 1])):
            refs.append(prompt[at + 2 : close])
            pos = close + 1
        else:
            pos = at + 1
    return refs


def strip_line_range(ref):
    match = LINE_RANGE.match(ref)
    return match.group(1) if match else ref


def strip_trailing_non_word(ref):
    end = len(ref)
    while end and ref[end - 1] not in WORD_CHARS:
        end -= 1
    return ref[:end]


def candidates(ref, quoted):
    if quoted:
        yield strip_line_range(ref)
        yield ref
        return
    # Claude Code drops trailing non-word characters, then a #L suffix.
    yield strip_line_range(strip_trailing_non_word(ref))
    yield ref
    # Fallback beyond the client: shorter forms cut at punctuation, bounded
    # because no path is longer than PATH_MAX.
    head = ref[:PATH_MAX]
    trimmed = 0
    for cut in range(len(head) - 1, 0, -1):
        if head[cut] not in WORD_CHARS:
            yield strip_line_range(head[:cut])
            trimmed += 1
            if trimmed == MAX_TRIMMED:
                return


def is_file(path):
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def resolve(ref, quoted, cwd):
    for candidate in candidates(ref, quoted):
        if not candidate or len(candidate.encode(errors="replace")) > PATH_MAX:
            continue
        path = Path(candidate)
        try:
            path = path.expanduser()
        except RuntimeError:
            pass
        for option in (cwd / path, path):
            if is_file(option):
                return option.resolve()
    return None


def main():
    data = json.load(sys.stdin)
    prompt = data["prompt"]
    if not isinstance(prompt, str):
        raise TypeError("prompt is not a string")
    cwd = Path(data.get("cwd") or os.getcwd())

    refs = [(ref, True) for ref in quoted_refs(prompt)]
    refs += [(m.group(1), False) for m in BARE.finditer(prompt)]

    files = []
    for ref, quoted in refs:
        path = resolve(ref, quoted, cwd)
        if path is not None and path.name != ".zeppelin-allow" and path not in files:
            files.append(path)

    blocked = []
    for path in files:
        result = subprocess.run(
            ["zeppelin", "scan", str(path), "--format", "json", "--non-interactive"],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            continue
        try:
            scan = json.loads(result.stdout)
            level = scan["tlp_level"].upper()
            active = scan.get("counts", {}).get("active", 0)
            blocked.append(f"  {path}: {level} ({active} finding(s))")
        except (ValueError, KeyError, TypeError, AttributeError):
            blocked.append(f"  {path}: scan failed (exit {result.returncode}), blocked as a precaution")

    if blocked:
        print(
            "Zeppelin found sensitive data in referenced files:\n"
            + "\n".join(blocked)
            + '\nRun "zeppelin interactive" to review and allow-list findings, '
            "or add entries to .zeppelin-allow before using @file.",
            file=sys.stderr,
        )
        sys.exit(2)


if __name__ == "__main__":
    main()
PY

python3 -c "$GATE_PY"
status=$?
case $status in
    0) exit 0 ;;
    2) exit 2 ;;
    *) block "the hook failed (exit $status) — prompt blocked as a precaution." ;;
esac
