## Context

Allow-list reasons containing non-ASCII characters (specifically em dashes, U+2014) cause `.zeppelin-allow` TOML parse failures on Windows. The root cause is that Python's `open()` uses the system default encoding on Windows (often cp1252), while the file was written as UTF-8. The `tomllib` parser then fails on the encoding mismatch.

Currently, `_load_allow_files()` in `allowlist.py` catches all exceptions and silently logs a warning. Users have no visibility into broken allow-list files - findings that should be suppressed remain active, and users have no idea why.

Six of the predefined reason suggestions in `suggest_reasons()` contain em dashes. Any Windows user who picks one of these gets a broken allow-list file.

This traces to two gaps in the `pipeline/allow-list` spec:
1. **Missing write contract** - the spec defined the file format and read behavior but said nothing about how the system writes `.zeppelin-allow` files (encoding, character restrictions)
2. **Incomplete error handling** - the spec said "skip files that cannot be parsed" but did not require reporting the error to the user

## Goals / Non-Goals

**Goals:**
- Fix the root cause: write `.zeppelin-allow` files with explicit UTF-8 encoding
- Eliminate non-ASCII characters from all predefined allow-list reason suggestions
- Prevent users from entering non-ASCII characters in custom reason inputs
- Surface `.zeppelin-allow` parse errors visibly in the TUI and CLI output
- Add tests verifying encoding safety, ASCII-only constraints, and parse error surfacing

**Non-Goals:**
- Migrating existing `.zeppelin-allow` files that already contain non-ASCII characters
- Changing the TOML format or schema of `.zeppelin-allow` files

## Decisions

### Decision 1: Write with explicit UTF-8 encoding

Add `encoding="utf-8"` to all `open()` and `write_text()` calls in `append_allow_entry`. Use `errors="replace"` when reading existing files so that a file with encoding errors does not prevent appending new entries.

**Rationale:** Fixes the root cause directly. On Windows, this overrides the cp1252 default. On Unix, UTF-8 is already the default so this is a no-op that makes the intent explicit.

### Decision 2: Replace em dashes with ASCII dashes in predefined reasons

Replace all `---` (U+2014) with ` - ` (space-dash-space) in the `suggest_reasons()` return values.

**Rationale:** Simple, non-breaking change. The em dashes are purely cosmetic and the ASCII alternative is equally readable.

### Decision 3: ASCII-only validation on custom reason inputs

Add validation that rejects non-ASCII characters in the custom reason `Input` widgets in both `AllowListDialog` and `EditReasonDialog`. Show an inline error message when non-ASCII characters are detected. Also add an ASCII guard in `append_allow_entry` itself (defense in depth).

**Alternative considered:** Stripping non-ASCII characters silently. Rejected because users should know why their input was changed.

### Decision 4: Return parse errors from `_load_allow_files()`

Change `_load_allow_files()` to return parse error information alongside the successfully loaded entries. The function signature changes from returning `dict[Path, list[dict]]` to returning a tuple of `(entries, errors)` where errors is a list of `(file_path, error_message)` tuples.

Callers (`apply_allow_lists` in `allowlist.py`, TUI screens, CLI) propagate these errors to the user.

**Rationale:** Minimal API change. Callers that don't care about errors can ignore the second element. The errors are simple strings, no new error types needed.

### Decision 5: Surface parse errors in TUI and CLI

- **TUI Screen 1 (scan results):** Show a warning banner at the top when any `.zeppelin-allow` files failed to parse
- **TUI Screen 2 (manage allow-list):** Show a warning banner listing broken files
- **CLI non-interactive:** Print a warning line to stderr for each broken file

**Rationale:** Parse errors affect which findings are shown as allowed. Users must know about them to avoid false confidence in their allow-list coverage.

### Decision 6: Narrow exception handling

Change `except Exception` to `except (TOMLDecodeError, UnicodeDecodeError, OSError)` in `_load_allow_files()`. This prevents masking programming errors while still catching the expected failure modes.

## Risks / Trade-offs

- **Risk: Existing `.zeppelin-allow` files with em dashes remain broken** - This change prevents new broken files and fixes the write path, but doesn't migrate existing files. Mitigation: the parse error surfacing will tell users which files are broken so they can fix them manually.
- **Risk: ASCII-only restriction is too strict for international teams** - Some users may want to write reasons in their native language. Mitigation: this is a pragmatic choice for cross-platform compatibility. Can be revisited if demand arises.
- **Trade-off: Changing `_load_allow_files()` return type** - All callers need updating. The change is small (3-4 call sites) and the benefit of error visibility is worth it.
