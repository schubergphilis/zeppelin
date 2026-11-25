# Crash Handler

## Purpose

Defines how Zeppelin responds to unhandled exceptions in any entry point (TUI or CLI). The crash handler ensures that when something unexpected goes wrong, the terminal is left in a usable state, the user receives a clear and actionable message, and a full crash report is written to disk for debugging.

## Requirements

### Requirement: Crash file written on unhandled exception
When an unhandled exception occurs in any Zeppelin entry point (TUI or CLI), the system SHALL write a timestamped crash report file before exiting.

The crash file SHALL contain:
- ISO 8601 timestamp
- Zeppelin version
- Platform and Python version string
- Context label: `"tui"` for TUI crashes, or the Click command name (e.g., `"scan"`, `"baseline"`) for CLI crashes
- Full Python traceback

#### Scenario: Crash file created in XDG data directory
- **WHEN** an unhandled exception occurs
- **THEN** the system SHALL write the crash file to `$XDG_DATA_HOME/zeppelin/crashes/` (defaulting to `~/.local/share/zeppelin/crashes/` on Linux/macOS and `%LOCALAPPDATA%\zeppelin\crashes\` on Windows)

#### Scenario: Crash file fallback when directory is not writable
- **WHEN** an unhandled exception occurs AND the crash directory cannot be created or written to
- **THEN** the system SHALL write the crash file to the system temp directory (`tempfile.gettempdir()`)
- **AND** the user-facing message SHALL reflect the fallback path

#### Scenario: Crash file named with timestamp
- **WHEN** a crash file is written
- **THEN** the filename SHALL follow the pattern `crash_<ISO8601-timestamp-safe>.txt` (colons replaced with hyphens, e.g., `crash_2026-05-08T14-32-01.txt`)

### Requirement: User-facing crash message on stderr
When a crash file is written, the system SHALL print a brief, user-friendly message to stderr.

The message SHALL include:
- A one-line statement that something unexpected happened
- The full path to the crash file
- A link to the Zeppelin issue tracker

The message SHALL NOT include the raw Python traceback.

#### Scenario: Message printed to stderr after TUI crash
- **WHEN** an unhandled exception terminates the TUI
- **THEN** after the TUI exits and the terminal is restored, the system SHALL print the crash message to stderr

#### Scenario: Message printed to stderr after CLI crash
- **WHEN** an unhandled exception terminates a CLI command
- **THEN** the system SHALL print the crash message to stderr before exiting

### Requirement: Exit with code 255 after crash
After writing the crash file and printing the user message, the system SHALL exit with exit code 255, also when the crash file could not be written. 255 is outside the TLP exit codes of `zeppelin scan` (0/1/2): a crash produced no classification, and exit 1 would read as AMBER.

#### Scenario: Exit code on TUI crash
- **WHEN** an unhandled exception terminates the TUI
- **THEN** the process SHALL exit with code 255

#### Scenario: Exit code on CLI crash
- **WHEN** an unhandled exception terminates a CLI command
- **THEN** the process SHALL exit with code 255

### Requirement: TUI terminal restored before crash message
When an unhandled exception occurs inside the TUI, the system SHALL restore the terminal to its normal state before printing the crash message.

#### Scenario: Terminal restored after TUI exception in event loop
- **WHEN** an unhandled exception propagates through Textual's event loop
- **THEN** `ZeppelinApp.on_exception()` SHALL call `self.exit()` to allow Textual to restore the terminal
- **AND** the crash file and user message SHALL be written after the app exits

#### Scenario: Terminal restored after TUI exception escaping app.run()
- **WHEN** an unhandled exception escapes `app.run()` entirely (Textual did not intercept it)
- **THEN** the surrounding `try/except` in the CLI SHALL emit `\033[?1049l` to the terminal as a best-effort alternate-screen exit before printing the crash message
- **AND** the crash file and user message SHALL then be written

### Requirement: Worker thread exceptions captured
When an unhandled exception occurs in a Textual worker thread (`@work(thread=True)`), the system SHALL capture and report it using the same crash mechanism.

#### Scenario: Scan worker exception captured
- **WHEN** an unhandled exception occurs in the `_run_scan()` worker thread
- **THEN** the exception SHALL be caught and forwarded to the crash handler
- **AND** the TUI SHALL exit cleanly

### Requirement: KeyboardInterrupt not treated as a crash
A `KeyboardInterrupt` (e.g., Ctrl-C during a scan) is normal user-initiated cancellation. The crash handler SHALL NOT write a crash file or print a crash message for `KeyboardInterrupt`. An interrupted `zeppelin scan` exits 130, as `cli-interface` requirement `scan-exit-codes` specifies.

#### Scenario: Ctrl-C during scan does not write crash file
- **WHEN** the user presses Ctrl-C during a scan
- **THEN** the process SHALL exit without writing a crash file
- **AND** no crash message SHALL appear on stderr

### Requirement: Crash handler never itself raises
The crash handler SHALL be resilient to its own failures — it MUST NOT raise an exception that would mask the original error or leave the process hanging.

#### Scenario: I/O failure during crash file write
- **WHEN** writing the crash file raises an `OSError`
- **THEN** the system SHALL fall back to the temp directory
- **AND** if the temp directory also fails, the system SHALL print the traceback directly to stderr without re-raising

### Requirement: Crash file encoding
The crash file SHALL be written as UTF-8 with any character UTF-8 cannot encode written as a backslash escape, so a traceback that quotes a file name that is not valid UTF-8 cannot make the crash handler itself fail.

#### Scenario: Traceback quoting a file name that is not valid UTF-8
- **WHEN** the crash handler writes a report for an exception whose message holds the surrogate escape U+DCFC (`schl\udcfcssel.jks`)
- **THEN** the system SHALL write the crash file without raising
- **AND** the file SHALL decode as strict UTF-8 and contain `schl\udcfcssel.jks` as backslash-escaped text

### Requirement: Crash output is terminal-safe
The traceback in the crash file, and the traceback printed to stderr when no crash file can be written, SHALL be terminal-safe (`shared-data-models` / `terminal-safe-spelling`): a control, separator or bidirectional character quoted by an exception message or a stack frame is written as its escape, and every exception message stays on one line. In the crash file a character UTF-8 cannot encode keeps its backslash escape (`Crash file encoding`).

#### Scenario: Exception message with an escape sequence and a newline
- **WHEN** the crash handler writes a report for an exception whose message quotes the file name `conf`, ESC, `[2J`, newline, `TLP: GREEN (forged).env`
- **THEN** the crash file SHALL contain no ESC character
- **AND** the message SHALL be one line that reads `conf\x1b[2J\nTLP: GREEN (forged).env`
- **AND** no line of the crash file SHALL start with `TLP:`

#### Scenario: Traceback printed because no crash file could be written
- **WHEN** both crash directories are unwritable and the exception message contains ESC and a newline
- **THEN** the traceback printed to stderr SHALL show both as escapes, the message on one line
