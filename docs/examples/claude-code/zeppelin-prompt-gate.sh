#!/usr/bin/env bash
# Zeppelin prompt gate for Claude Code
#
# Scans files referenced with @file syntax in the user's prompt before
# it is processed. If any referenced file has RED or AMBER findings,
# the prompt is blocked — preventing the file content from being sent
# to the Claude API.
#
# Fail-closed: if zeppelin is not found, prompts with @file references are blocked.
#
# Install:
#   1. Copy to .claude/hooks/zeppelin-prompt-gate.sh in your project
#   2. chmod +x .claude/hooks/zeppelin-prompt-gate.sh
#   3. Add the UserPromptSubmit hook to .claude/settings.json (see example)

set -uo pipefail
# Note: -e is intentionally omitted — zeppelin returns non-zero for RED/AMBER,
# which is the case this script needs to handle, not abort on.

# Capture hook input from stdin
INPUT=$(cat)

# Check for @file references first — if none, allow the prompt regardless
HAS_FILE_REFS=$(echo "$INPUT" | python3 -c "
import json, re, sys
data = json.load(sys.stdin)
prompt = data.get('prompt', '')
cwd = data.get('cwd', '.')
refs = re.findall(r'(?<!\w)@(\S+)', prompt)
# Check if any ref resolves to an actual file
from pathlib import Path
for ref in refs:
    path = (Path(cwd) / ref).resolve()
    if path.is_file() and path.name != '.zeppelin-allow':
        print('yes')
        sys.exit(0)
    path = Path(ref)
    if path.is_file() and path.name != '.zeppelin-allow':
        print('yes')
        sys.exit(0)
print('no')
" 2>/dev/null) || HAS_FILE_REFS="no"

# No @file references — allow the prompt without needing zeppelin
if [ "$HAS_FILE_REFS" = "no" ]; then
    exit 0
fi

# There are @file references — zeppelin must be available
if ! command -v zeppelin &>/dev/null; then
    echo '{"decision": "block", "reason": "Zeppelin is not on PATH — cannot scan @file references. Install zeppelin or check your pyenv/venv setup."}'
    exit 0
fi

echo "$INPUT" | python3 -c "
import json, re, subprocess, sys
from pathlib import Path

data = json.load(sys.stdin)
prompt = data.get('prompt', '')
cwd = Path(data.get('cwd', '.'))

# Extract @file references — skip email-like patterns (word char before @)
refs = re.findall(r'(?<!\w)@(\S+)', prompt)

blocked = []
for ref in refs:
    # Resolve relative to the working directory
    path = (cwd / ref).resolve()
    if not path.is_file():
        # Try as absolute path
        path = Path(ref)
    if not path.is_file():
        continue

    # Skip Zeppelin's own allow-list file
    if path.name == '.zeppelin-allow':
        continue

    result = subprocess.run(
        ['zeppelin', 'scan', str(path), '--format', 'json', '--non-interactive'],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        continue

    try:
        scan = json.loads(result.stdout)
        level = scan.get('tlp_level', 'unknown').upper()
        active = scan.get('counts', {}).get('active', 0)
        blocked.append(f'  {ref}: {level} ({active} finding(s))')
    except (json.JSONDecodeError, KeyError):
        blocked.append(f'  {ref}: scan failed — blocking as a precaution')

if blocked:
    files = chr(10).join(blocked)
    reason = (
        f'Zeppelin found sensitive data in referenced files:\n{files}\n'
        f'Run \"zeppelin interactive\" to review and allow-list findings, or add entries to .zeppelin-allow before using @file.'
    )
    json.dump({'decision': 'block', 'reason': reason}, sys.stdout)
"

exit 0
