## 1. Fix predefined reasons

- [x] 1.1 Replace all em dashes with ASCII dashes in `suggest_reasons()` in `src/zeppelin/tui/dialogs.py`
- [x] 1.2 Add test that asserts all predefined reasons from `suggest_reasons()` contain only ASCII characters

## 2. ASCII-only input validation

- [x] 2.1 Add ASCII-only validation to `AllowListDialog._confirm()` for custom reason input
- [x] 2.2 Add ASCII-only validation to `EditReasonDialog._confirm()` for reason input
- [x] 2.3 Add tests that ASCII custom reasons are accepted and non-ASCII custom reasons are rejected with an error message

## 3. Parse error reporting from allow-list loading

- [x] 3.1 Change `_load_allow_files()` in `src/zeppelin/allowlist.py` to return `(entries, errors)` tuple where errors is a list of `(Path, str)` tuples
- [x] 3.2 Update `apply_allow_lists()` in `src/zeppelin/allowlist.py` to propagate parse errors to callers
- [x] 3.3 Update all callers of `_load_allow_files()` / `apply_allow_lists()` to handle the new return type
- [x] 3.4 Add tests for parse error collection: single broken file, multiple broken files, mix of valid and broken files

## 4. Surface parse errors in TUI

- [x] 4.1 Display parse error warning banner on scan results screen (Screen 1) when `.zeppelin-allow` files fail to parse
- [x] 4.2 Display parse error warning banner on manage allow-list screen (Screen 2) when `.zeppelin-allow` files fail to parse
- [x] 4.3 Add tests that TUI screens display warnings for parse errors and no warnings when all files are valid

## 5. Surface parse errors in CLI

- [x] 5.1 Print parse error warnings to stderr in non-interactive CLI scan output
- [x] 5.2 Add test that CLI warns on unparseable `.zeppelin-allow` files

## 6. Fix root cause: explicit UTF-8 encoding

- [x] 6.1 Add `encoding="utf-8"` to `append_allow_entry` write calls
- [x] 6.2 Use `errors="replace"` when reading existing files for append
- [x] 6.3 Add ASCII guard in `append_allow_entry` (defense in depth)
- [x] 6.4 Add tests for append resilience: broken file, valid file, new file
