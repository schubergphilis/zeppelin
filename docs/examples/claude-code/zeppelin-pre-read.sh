#!/usr/bin/env bash
# Zeppelin pre-read gate for Claude Code
#
# Blocks Claude from reading files that contain RED findings (secrets /
# credentials, payment & cardholder data), preventing sensitive data from being
# sent to the Claude API. AMBER findings prompt the user to decide.
#
# Fail-closed: if zeppelin is not found or the scan errors, the read is blocked.
#
# Install:
#   1. Copy to .claude/hooks/zeppelin-pre-read.sh in your project
#   2. chmod +x .claude/hooks/zeppelin-pre-read.sh
#   3. Add the PreToolUse hook to .claude/settings.json (see example)

set -uo pipefail
# Note: -e is intentionally omitted — zeppelin returns non-zero for RED/AMBER,
# which is the case this script needs to handle, not abort on.

# Block if zeppelin isn't installed
if ! command -v zeppelin &>/dev/null; then
    echo "Zeppelin is not on PATH — blocking read. Install zeppelin or check your pyenv/venv setup." >&2
    exit 2
fi

# Parse file path from Claude Code's JSON hook input on stdin
FILE_PATH=$(python3 -c "
import json, sys
data = json.load(sys.stdin)
print(data.get('tool_input', {}).get('file_path', ''))
")

if [ -z "$FILE_PATH" ]; then
    echo "Zeppelin hook: failed to parse file path from hook input — blocking read." >&2
    exit 2
fi

# Skip non-files and Zeppelin's own allow-list file
[ ! -f "$FILE_PATH" ] && exit 0
[[ "$(basename "$FILE_PATH")" == ".zeppelin-allow" ]] && exit 0

# Scan the single file
zeppelin scan "$FILE_PATH" --format json --non-interactive >/dev/null 2>&1
EXIT_CODE=$?

case $EXIT_CODE in
    0) exit 0 ;;  # GREEN — allow the read
    1) # AMBER — let the user decide
       echo '{"permissionDecision": "ask"}'
       exit 0
       ;;
    2) # RED — block the read entirely
       echo "Zeppelin: RED findings in $(basename "$FILE_PATH") — read blocked." >&2
       echo "Run 'zeppelin scan \"$FILE_PATH\"' to review, or 'zeppelin interactive' to allow-list." >&2
       exit 2
       ;;
    *) # Unexpected error — fail closed
       echo "Zeppelin: scan failed (exit $EXIT_CODE) for $(basename "$FILE_PATH") — blocking read." >&2
       exit 2
       ;;
esac
