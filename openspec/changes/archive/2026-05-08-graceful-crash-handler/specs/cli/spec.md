## ADDED Requirements

### Requirement: unhandled-exception-exit
On any unhandled exception in a CLI command, the system SHALL exit with code 1 and print a user-friendly message to stderr. The raw Python traceback SHALL NOT be printed to stderr; it SHALL be written to a crash file instead.

Note: exit code 1 is already used for RED-level scan results (see `scan-exit-codes`). Crash exits also use code 1. Both represent failure states; CI pipelines that distinguish RED findings from crashes MUST inspect stderr for the crash message pattern rather than relying on the exit code alone.

#### Scenario: Unhandled exception in CLI command prints friendly message
- **WHEN** a CLI command raises an unhandled exception
- **THEN** the process SHALL print a one-line error summary and crash file path to stderr
- **AND** the process SHALL exit with code 1
- **AND** no raw Python traceback SHALL appear on stderr

#### Scenario: Unhandled exception in CLI command writes crash file
- **WHEN** a CLI command raises an unhandled exception
- **THEN** the system SHALL write a crash file as defined in the `crash-handler` capability
- **AND** the stderr message SHALL include the full path to that crash file

### Requirement: unhandled-exception-tui-exit
On any unhandled exception in the TUI, the system SHALL restore the terminal, print a user-friendly message to stderr, and exit with code 1.

#### Scenario: TUI crash restores terminal before printing message
- **WHEN** an unhandled exception terminates the TUI
- **THEN** the terminal SHALL be in its normal (non-alternate-screen) state when the crash message is printed
- **AND** the message SHALL be legible to the user without any terminal reset required

#### Scenario: TUI crash exits with code 1
- **WHEN** an unhandled exception terminates the TUI
- **THEN** the process SHALL exit with code 1
