# Delta: plugins-gitleaks

## MODIFIED Requirements

### Requirement: cli-invocation

The system SHALL locate the gitleaks binary via `shutil.which` using the configured binary path (default: "gitleaks").

The system SHALL raise `PluginInitError` (plugin name "gitleaks") with installation guidance when the binary is not found in PATH — the detector cannot start. Under the fatal-plugin-error policy a configured, default-enabled detector that cannot run MUST fail the scan loudly rather than return an empty result that a clean verdict would hide. Operators who do not want secret scanning MUST disable the plugin explicitly (`--disable-plugin gitleaks` or configuration).

The system SHALL invoke `gitleaks detect` with `--source`, `--report-format json`, and `--report-path` pointing to a temporary file.

The system SHALL append `--no-git` when `context.scan_history` is False.

The system SHALL append any user-configured `extra_args` to the command.

The system SHALL treat exit code 0 (no findings) and exit code 1 (findings found) as normal completion. A missing report file after a 0 or 1 exit SHALL yield an empty findings list (some gitleaks versions write no report when there are zero findings) — this is a genuine "ran and found nothing", not a failure.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the exit code is greater than 1 (gitleaks started but errored — the scan did not complete).

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess times out (300-second timeout).

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess raises an unexpected error (e.g., the binary is present but not executable).

The system SHALL query the gitleaks version via `gitleaks version` and log it before scanning. Failure to obtain the version string SHALL NOT be fatal (the version is informational only).

Invokes the gitleaks binary via subprocess. A detector that cannot start (binary absent) raises `PluginInitError`; one that started but could not complete (error exit, timeout, unexpected subprocess error) raises `PluginExecutionError`. Both are `FatalPluginError`, which the scanner re-raises and the CLI/TUI translate into a non-zero exit with a one-line message. Only exit 0 and exit 1 are completions.

#### Scenario: binary not installed raises

- GIVEN gitleaks is not found in PATH
- WHEN scan() is called
- THEN `PluginInitError` is raised with plugin name "gitleaks" and a message that includes installation guidance and the `--disable-plugin gitleaks` opt-out

#### Scenario: normal scan with findings (exit code 1)

- GIVEN gitleaks is installed and the repository contains secrets
- WHEN scan() is called
- THEN gitleaks detect is invoked and findings from the JSON report are returned

#### Scenario: clean scan (exit code 0)

- GIVEN gitleaks is installed and the repository contains no secrets
- WHEN scan() is called
- THEN an empty list is returned

#### Scenario: error exit code raises

- GIVEN gitleaks exits with code 126 (permission error) or any code > 1
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and the exit code in the message

#### Scenario: timeout raises

- GIVEN gitleaks does not complete within 300 seconds
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and a timeout message

#### Scenario: unexpected subprocess error raises

- GIVEN the subprocess raises an OSError (e.g., binary not executable)
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"

#### Scenario: --no-git flag when history disabled

- GIVEN context.scan_history is False
- WHEN gitleaks detect is invoked
- THEN the command includes --no-git

#### Scenario: --no-git flag absent when history enabled

- GIVEN context.scan_history is True
- WHEN gitleaks detect is invoked
- THEN the command does not include --no-git

#### Scenario: extra_args passed to command

- GIVEN extra_args is configured as ["--config", "custom.toml"]
- WHEN gitleaks detect is invoked
- THEN the command includes "--config" and "custom.toml"
