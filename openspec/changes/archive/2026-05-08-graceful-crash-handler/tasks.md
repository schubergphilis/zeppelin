## 1. Crash Handler Module

- [x] 1.1 [engine] Create `src/zeppelin/crash_handler.py` with `write_crash_file(exc: BaseException, context: str) -> Path` — resolves XDG/Windows crash dir, writes timestamped plain-text crash file (timestamp, version, platform, Python version, context label, full traceback)
- [x] 1.2 [engine] Implement fallback to `tempfile.gettempdir()` in `write_crash_file` when the primary crash dir is not writable; update the returned path accordingly
- [x] 1.3 [engine] Implement `handle_crash(exc: BaseException, context: str) -> None` — calls `write_crash_file`, prints user-friendly 3-line message to stderr (summary, crash file path, issue tracker link), raises `SystemExit(1)`
- [x] 1.4 [engine] Ensure `handle_crash` never itself raises — wrap the entire body in `except BaseException` (not `except Exception`, to cover all failure modes) that falls back to `traceback.print_exc()` on stderr

## 2. CLI Integration

- [x] 2.1 [engine] Wrap `app.run()` in `cli.py` (line ~673): (a) after `app.run()` returns, check `if isinstance(app._pending_crash, BaseException): handle_crash(app._pending_crash, context="tui")`; (b) also wrap in `try/except BaseException` excluding `KeyboardInterrupt` as a last-resort — in this outer path, emit `print("\033[?1049l", end="", file=sys.stderr)` before calling `handle_crash` as a best-effort terminal restore
- [x] 2.2 [engine] Add a `try/except BaseException` (excluding `KeyboardInterrupt`) around the body of the Click `main()` group to catch unhandled CLI command exceptions; use the Click command name as context: `ctx.info_name or "cli"` (available via `click.get_current_context()`)

## 3. TUI Integration

- [x] 3.1 [engine] Add `_pending_crash: BaseException | None = None` to `ZeppelinApp.__init__`; override `on_exception(self, error: Exception)` to set `self._pending_crash = error` and call `self.exit()` — do NOT call `handle_crash` here (calling it inside the Textual event loop risks interfering with terminal teardown)
- [x] 3.2 [engine] Wrap the body of BOTH worker thread implementations in `try/except BaseException` (excluding `KeyboardInterrupt`): `ScanningScreen._run_scan` (`tui/screens.py` line ~345) and `_RescanThenManageScreen._run_scan` (`tui/screens.py` line ~2515) — on exception set `self.app._pending_crash = exc` and call `self.app.exit()`

## 4. Tests

- [x] 4.1 [quality] Unit test `write_crash_file`: verify file is created, contains version/traceback/context, filename matches timestamp pattern
- [x] 4.2 [quality] Unit test fallback: mock primary crash dir as unwritable, assert file lands in temp dir and returned path reflects fallback
- [x] 4.3 [quality] Unit test `handle_crash`: assert `SystemExit(1)` raised, stderr contains crash path and no raw traceback
- [x] 4.4 [quality] Unit test `handle_crash` resilience: if `write_crash_file` raises `OSError`, verify process still exits 1 and does not re-raise the I/O error
- [x] 4.5 [quality] Integration test: invoke a CLI command that raises an unhandled exception using Click's `CliRunner(mix_stderr=False)` with `catch_exceptions=False`; assert `SystemExit(1)` is raised, stderr message present, no traceback on stderr, crash file exists at reported path
- [x] 4.6 [quality] Unit test `KeyboardInterrupt` exclusion: simulate `KeyboardInterrupt` in a wrapped entry point and verify no crash file is written and no `handle_crash` is called

## 5. Verification

- [x] 5.1 [engine] Run `ruff check src/zeppelin/crash_handler.py` and `ruff format --check` — fix any lint/format issues
- [x] 5.2 [engine] Run `pytest tests/` — confirm all existing and new tests pass
- [x] 5.3 [engine] Manual smoke test: introduce a deliberate exception in the TUI scan path, run `zeppelin ui`, verify terminal is restored, friendly message appears, crash file is written
