## Context

Zeppelin currently has no top-level exception safety net. Raw Python tracebacks leak implementation details, disrupt the TUI terminal state, and leave users with nothing actionable. This design covers the crash handler module and its integration with both the TUI and CLI entry points.

Current state:
- `cli.py:673`: `app.run()` called with no surrounding `try/except`
- `tui/app.py`: `_run_scan()` worker thread has no exception handling
- No crash files, no XDG data directory, no persistent logging

## Goals / Non-Goals

**Goals:**
- Write a timestamped crash file on any unhandled exception (TUI and CLI)
- Display a short, user-friendly message pointing to the crash file
- Exit cleanly from the TUI (restore terminal state) before writing the crash file
- Capture exceptions from Textual's event loop (`on_exception`) and from worker threads
- Require no new runtime dependencies

**Non-Goals:**
- Automated crash reporting / telemetry (never send data externally)
- Replacing the existing per-command `ZeppelinConfigError` handling
- Structured log rotation or crash file retention policy
- Wrapping expected operational errors (plugin failures, config validation) — those are already handled

## Decisions

### 1. Crash file location: XDG user data dir, no new dependency

Use `$XDG_DATA_HOME/zeppelin/crashes/` (default: `~/.local/share/zeppelin/crashes/`) on Linux/macOS, and `%LOCALAPPDATA%\zeppelin\crashes\` on Windows. Implemented with `os.environ` + `pathlib.Path` — no `platformdirs` dependency added.

**Alternative considered**: write crash file to CWD or the scanned repo root.  
**Rejected**: would pollute the scanned repo and might not be writable (e.g., read-only mounts in CI).

**Alternative considered**: add `platformdirs` as a dependency.  
**Rejected**: not worth a new dependency for a 5-line path resolution.

### 2. Central `crash_handler.py` module

A single `src/zeppelin/crash_handler.py` exposes two functions:
- `write_crash_file(exc: BaseException, context: str) -> Path`: serializes the traceback + metadata to a file and returns the path
- `handle_crash(exc: BaseException, context: str) -> None`: calls `write_crash_file`, then prints the user-facing message to stderr, then raises `SystemExit(1)`

The `context` parameter carries a diagnostic label written into the crash file: `"tui"` for TUI crashes, or the Click command name (`"scan"`, `"baseline"`, etc.) for CLI crashes.

Both TUI and CLI call `handle_crash`. The crash file always contains the full traceback; the stderr message is intentionally brief.

**Alternative considered**: inline crash handling at each call site.  
**Rejected**: would duplicate formatting logic and make the message inconsistent.

### 3. TUI integration: deferral via `_pending_crash` + check-after-return

**Chosen approach (deferral):** `ZeppelinApp` declares a `_pending_crash: BaseException | None = None` attribute. `on_exception(self, error)` stores `error` on `self._pending_crash` and calls `self.exit()` — it does NOT call `handle_crash` directly. After `app.run()` returns in `cli.py`, the wrapper checks `if app._pending_crash: handle_crash(app._pending_crash, context="tui")`. This guarantees Textual has fully restored the terminal before any crash output is printed.

The same `_pending_crash` attribute is used by the `_run_scan()` worker thread try/except (defense-in-depth, see decision below).

**Why not call `handle_crash` inside `on_exception`:** `handle_crash` raises `SystemExit(1)`, which is a `BaseException`. Raising `SystemExit` inside Textual's event loop is undocumented behavior — Textual may or may not restore the terminal cleanly before propagating it. The deferral approach eliminates this risk entirely.

**Last-resort outer wrapper:** `app.run()` is also surrounded by a `try/except BaseException` in `cli.py`. This catches exceptions that escape `on_exception` entirely (e.g., errors deep in Textual internals). In this path, Textual may not have restored the terminal; the wrapper emits `\033[?1049l` (leave alternate screen) as a best-effort reset before calling `handle_crash`.

**Worker thread routing:** Textual ≥ 8.2 routes `@work(thread=True)` thread exceptions through `App.handle_exception` → `on_exception`, but only for `Exception` subclasses caught by Textual's `WorkerThread` machinery. `BaseException` subclasses (e.g., `KeyboardInterrupt`) may not be routed. Do NOT rely solely on this routing. The `_run_scan()` try/except is the reliable capture point for worker thread crashes.

**In-TUI notification (deferred):** The `_run_scan()` try/except could post a user-visible Textual notification before calling `self.exit()`. This is intentionally deferred from this change — the crash file + post-exit message is sufficient for now, and an in-TUI notification requires specifying notification copy and layout decisions that are out of scope here.

**Alternative considered**: `sys.excepthook` only.  
**Rejected**: does not fire for exceptions inside the Textual event loop; would not restore the terminal before writing the message.

### 4. User-facing message format

```
Zeppelin encountered an unexpected error and had to exit.
A crash report was saved to: /home/user/.local/share/zeppelin/crashes/crash_2026-05-08T14-32-01.txt

Please report this at https://github.com/schubergphilis/zeppelin/issues
```

One-line summary, crash file path, and issue tracker link. No raw traceback on stderr — that lives in the crash file.

### 5. Crash file format

```
Zeppelin Crash Report
=====================
Time:     2026-05-08T14:32:01.123456
Version:  0.9.1
Platform: Linux 6.8.0 / Python 3.13.2
Context:  tui

Traceback (most recent call last):
  ...
ExceptionType: message
```

Plain text, no JSON. Easy for users to attach to a GitHub issue.

### 6. Exit code

TUI: exits the process with code `1` after writing the crash file.  
CLI: same — `handle_crash` raises `SystemExit(1)` after printing.

## Risks / Trade-offs

- **Crash directory not writable** → `write_crash_file` catches `OSError` and falls back to a temp file; stderr message is updated accordingly. The crash is never silently swallowed.
- **Exception during crash handling** → the resilience wrapper in `handle_crash` uses `except BaseException` (not `except Exception`) so it catches all failure modes, falls back to `traceback.print_exc()`, and never re-raises.
- **`on_exception` may not fire for all Textual internal errors** → the outer `try/except BaseException` around `app.run()` ensures these are still caught; it emits `\033[?1049l` before printing to best-effort restore the terminal in this edge case.
- **Terminal not restored in last-resort path** → mitigated by the `\033[?1049l` escape sequence emit; not guaranteed to be sufficient for all terminal emulators but covers the common case.
- **`KeyboardInterrupt` during scan** → both wrappers exclude `KeyboardInterrupt` explicitly. A user cancelling a scan (Ctrl-C) is normal operation and MUST NOT write a crash file.

## Migration Plan

1. Add `src/zeppelin/crash_handler.py`
2. Wire `handle_crash` into `cli.py` around `app.run()` and into the main `zeppelin` Click group
3. Override `on_exception` in `ZeppelinApp`
4. Add `_run_scan()` worker thread try/except for defense-in-depth
5. No config changes, no schema changes, no migration required

## Open Questions

- Should the crash file path be printed to stdout (so it could be captured in CI) as well as stderr? Current decision: stderr only, consistent with all other Zeppelin error output.
