#!/usr/bin/env bash
# Zeppelin pre-read gate for Claude Code
#
# Blocks Claude from reading files that contain RED findings (secrets /
# credentials, payment & cardholder data), preventing sensitive data from being
# sent to the Claude API. AMBER findings prompt the user to decide.
#
# Fail-closed: if python3 or zeppelin is not found, the hook input cannot be
# read, or the scan errors, the read is blocked.
#
# Install:
#   1. Copy to .claude/hooks/zeppelin-pre-read.sh in your project
#   2. chmod +x .claude/hooks/zeppelin-pre-read.sh
#   3. Add the PreToolUse hook to .claude/settings.json (see example)

set -uo pipefail
# Note: -e is intentionally omitted — zeppelin returns non-zero for RED/AMBER,
# which is the case this script needs to handle, not abort on.

block() {
    printf 'Zeppelin: %s\n' "$1" >&2
    exit 2
}

command -v python3 >/dev/null 2>&1 \
    || block "python3 is not on PATH — blocking read. Install python3 or check your PATH."
command -v zeppelin >/dev/null 2>&1 \
    || block "zeppelin is not on PATH — blocking read. Install zeppelin or check your pyenv/venv setup."

# Parse file path from Claude Code's JSON hook input on stdin. Resolved, because
# zeppelin refuses to follow a symlink it is given and the read would then fail.
# The trailing "x" keeps newlines at the end of a file name: $(...) strips them.
FILE_PATH=$(python3 -c "
import json, os, sys
data = json.load(sys.stdin)
path = data.get('tool_input', {}).get('file_path', '')
if path:
    print(os.path.realpath(path), end='x')
")
FILE_PATH=${FILE_PATH%x}

if [ -z "$FILE_PATH" ]; then
    block "failed to parse file path from hook input — blocking read."
fi

FILE_NAME=${FILE_PATH##*/}

# Skip non-files and Zeppelin's own allow-list file
[ ! -f "$FILE_PATH" ] && exit 0
[[ "$FILE_NAME" == ".zeppelin-allow" ]] && exit 0

# Scan the single file
zeppelin scan "$FILE_PATH" --format json --non-interactive >/dev/null 2>&1
EXIT_CODE=$?

case $EXIT_CODE in
    0) exit 0 ;;  # GREEN — allow the read
    1) # AMBER — let the user decide
       ZEPPELIN_FILE="$FILE_NAME" python3 -c '
import json, os
name = os.environ["ZEPPELIN_FILE"]
reason = "Zeppelin: AMBER findings in " + name + ". Allow Claude to read it?"
print(json.dumps({"hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "ask",
    "permissionDecisionReason": reason,
}}))
' || block "could not build the AMBER decision — blocking read."
       exit 0
       ;;
    2) # RED — block the read entirely
       echo "Zeppelin: RED findings in $FILE_NAME — read blocked." >&2
       printf 'To review: zeppelin scan %q\n' "$FILE_PATH" >&2
       echo "To allow-list: zeppelin interactive" >&2
       exit 2
       ;;
    *) # Unexpected error — fail closed
       block "scan failed (exit $EXIT_CODE) for $FILE_NAME — blocking read."
       ;;
esac
