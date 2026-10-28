## Why

Unhandled exceptions in Zeppelin — particularly in the TUI — currently produce raw Python tracebacks or silently crash with no user guidance, leaving users with no actionable information and no crash record for support. This is especially disruptive in the TUI where Textual may blank the terminal without explanation.

## What Changes

- **New crash handler module** (`src/zeppelin/crash_handler.py`): writes a timestamped crash file containing the full traceback, Zeppelin version, and platform info to `~/.local/share/zeppelin/crashes/` (XDG-compliant, falling back to the system temp directory if the crash dir is not writable)
- **TUI crash integration**: wraps `app.run()` in a top-level exception handler; on unhandled exception, exits the Textual app cleanly, prints a user-friendly message to stderr with the crash file path, and exits with code 1
- **CLI crash integration**: installs a top-level handler for each CLI command entry point so unhandled exceptions write a crash file and print a brief user-friendly message instead of a raw traceback
- **Textual `on_exception` hook**: uses Textual's built-in `App.on_exception()` to intercept exceptions that bubble up through the event loop inside the TUI, allowing a clean teardown before writing the crash file
- **Worker thread safety**: wraps the `_run_scan()` worker thread body in try/except so TUI worker crashes are captured and reported via the same mechanism

## Capabilities

### New Capabilities
- `crash-handler`: Cross-cutting crash capture module — writes timestamped crash files, exposes a TUI-safe teardown path, and provides a CLI decorator for non-interactive commands

### Modified Capabilities
- `cli/interface`: Exit behavior changes — CLI commands now exit with code 1 and a human-readable message (not a raw traceback) on unhandled exception; crash file path is printed to stderr

## Impact

- **`src/zeppelin/cli.py`**: wrap `app.run()` (line 673) and add top-level handler to `main()` entry point
- **`src/zeppelin/tui/app.py`**: add `on_exception()` override and worker thread safety
- **New file**: `src/zeppelin/crash_handler.py`
- **`pyproject.toml`**: no new dependencies required (uses `platformdirs` if already present, else `pathlib` + `os` fallback)
- No changes to detection logic, plugins, or data models
