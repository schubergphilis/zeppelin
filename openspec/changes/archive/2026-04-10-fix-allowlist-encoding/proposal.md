## Why

Allow-list reasons containing non-ASCII characters (em dashes) cause TOML parsing errors on Windows due to file encoding differences (UTF-8 vs cp1252). The suggested reasons in `suggest_reasons()` use em dashes, so any user who picks a suggested reason on Windows gets a broken `.zeppelin-allow` file. Additionally, parse errors in `.zeppelin-allow` files are silently swallowed - users get no feedback that their allow-list is broken. Reported by a user.

The root cause is two spec gaps in `pipeline/allow-list`:
1. **Missing write contract** — the spec defined the file format and read behavior but said nothing about how the system writes `.zeppelin-allow` files (encoding, character restrictions). The implementation defaulted to platform encoding.
2. **Incomplete error handling** — the spec said "skip files that cannot be parsed" but did not require reporting the error to the user.

## What Changes

- Add a write contract to `pipeline/allow-list`: explicit UTF-8 encoding, ASCII-only reason strings, resilient append to broken files
- Amend the parse-error behavior in `pipeline/allow-list`: skip AND report, not just skip
- Add parse error display requirements: TUI warning banners and CLI stderr warnings
- Replace all em dashes with ASCII dashes in predefined allow-list reason suggestions
- Add ASCII-only input validation on custom reason inputs
- Add tests covering encoding safety, parse error surfacing, and input validation

## Capabilities

### Modified Capabilities

- `pipeline/allow-list`: Added `file-writing` requirement (encoding, ASCII-only reasons, resilient append), `parse-error-reporting` requirement, and `parse-error-display` requirement. Amended `directory-scoped-files` to require error reporting on parse failure.
- `cli/interface`: CLI scan output must include warnings when `.zeppelin-allow` files fail to parse

## Impact

- `src/zeppelin/tui/dialogs.py` - Replace em dashes in `suggest_reasons()`, add ASCII validation to `AllowListDialog` and `EditReasonDialog`, add `encoding="utf-8"` to `append_allow_entry`
- `src/zeppelin/allowlist.py` - `_load_allow_files()` must return parse error information alongside entries
- `src/zeppelin/tui/screens.py` - Display parse error warnings in scan results and manage allow-list screens
- `src/zeppelin/cli.py` - Display parse error warnings in non-interactive CLI output
- `tests/` - New tests for ASCII-only reasons, input validation, and parse error surfacing
