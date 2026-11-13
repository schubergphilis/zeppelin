## MODIFIED Requirements

### Requirement: cli-invocation

The system SHALL locate the gitleaks binary as `binary-lookup` specifies, taking its name from the `ZEPPELIN_GITLEAKS_BINARY` environment variable when set and otherwise from the `binary` option (default: "gitleaks").

The system SHALL raise `PluginInitError` (plugin name "gitleaks") with installation guidance when the binary is not found — the detector cannot start. Under the fatal-plugin-error policy a configured, default-enabled detector that cannot run MUST fail the scan loudly rather than return an empty result that a clean verdict would hide. Operators who do not want secret scanning MUST disable the plugin explicitly (`--disable-plugin gitleaks` or configuration).

The system SHALL invoke `gitleaks detect` with `--source`, `--report-format json`, `--report-path` pointing to a temporary file, and the flags `repository-suppressions-ignored` specifies.

The system SHALL always run gitleaks over the working tree, with `--no-git`. When `context.scan_history` is True the system SHALL run gitleaks a second time, without `--no-git`, over the git history (see `history-scan`). The history run SHALL add to the working-tree run and never replace it, so files that are not committed are scanned in either case.

The system SHALL append the arguments of the `ZEPPELIN_GITLEAKS_EXTRA_ARGS` environment variable, split like a POSIX shell would, when it is set, and otherwise the configured `extra_args`, after its own flags, so that a `--config` there takes precedence over the built-in rules. An `ZEPPELIN_GITLEAKS_EXTRA_ARGS` value that cannot be split SHALL raise `PluginInitError`.

The system SHALL treat exit code 0 (no findings) and exit code 1 (findings found) as normal completion of each run. What a report must hold after each exit code is specified in `report-parsing`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the exit status is anything other than 0 or 1 — positive codes (gitleaks itself errored) and negative statuses (the process was killed by a signal, e.g. OOM-killed on a large repo) alike. In both cases the scan did not complete.

The error message SHALL name the exit code and which run failed (working tree or git history), and SHALL NOT contain any of gitleaks' stderr or stdout: at debug and trace log levels gitleaks writes matched values there (for example `finding=<value>` on a skipped low-entropy match). Instead the message SHALL name the `gitleaks detect --source <root>` command (with `--no-git` for the working-tree run) for the user to re-run by hand with the configured `extra_args`.

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess times out (300-second timeout).

The system SHALL raise `PluginExecutionError` (plugin name "gitleaks") when the subprocess raises an unexpected error (e.g., the binary is present but not executable).

The system SHALL query the gitleaks version via `gitleaks version` and log it before scanning. Failure to obtain the version string SHALL NOT be fatal (the version is informational only).

Invokes the gitleaks binary via subprocess. A detector that cannot start (binary absent) raises `PluginInitError`; one that started but could not complete (error exit, timeout, unexpected subprocess error) raises `PluginExecutionError`. Both are `FatalPluginError`, which the scanner re-raises and the CLI/TUI translate into a non-zero exit with a one-line message. Only exit 0 and exit 1 are completions.

#### Scenario: binary not installed raises

- GIVEN gitleaks is not found in any absolute PATH entry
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

#### Scenario: missing report after exit 0 returns empty

- GIVEN gitleaks exits 0 (no findings) and writes no report file
- WHEN scan() is called
- THEN an empty list is returned (a genuine clean result, not a failure)

#### Scenario: missing report after exit 1 raises

- GIVEN gitleaks exits 1 (findings present) but writes no report file
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"
- AND the scan is NOT reported as clean (the detected findings would otherwise be silently lost)

#### Scenario: error exit code raises

- GIVEN gitleaks exits with code 126 (permission error) or any exit status other than 0 or 1
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks" and the exit code in the message

#### Scenario: gitleaks stderr is not echoed

- GIVEN `extra_args` sets `--log-level trace` and `--exit-code 3`, and a scanned file holds a low-entropy password assignment and a detectable token
- WHEN scan() is called and gitleaks exits 3, its stderr naming the skipped password value
- THEN `PluginExecutionError` names exit code 3 and the command to re-run
- AND neither the password nor the token appears in the message

#### Scenario: signal-killed process raises

- GIVEN the gitleaks process is killed by a signal (e.g. SIGKILL from the OOM killer), yielding a negative exit status such as -9
- WHEN scan() is called
- THEN `PluginExecutionError` is raised with plugin name "gitleaks"
- AND the scan is NOT reported as clean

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
- WHEN scan() is called
- THEN gitleaks detect is invoked once, with --no-git

#### Scenario: --no-git flag absent when history enabled

- GIVEN context.scan_history is True
- WHEN scan() is called
- THEN gitleaks detect is invoked twice: first with --no-git over the working tree, then without --no-git over the git history

#### Scenario: extra_args passed to command

- GIVEN extra_args is configured as ["--config", "/etc/acme/gitleaks.toml"]
- WHEN gitleaks detect is invoked
- THEN the command ends with "--config" and "/etc/acme/gitleaks.toml", after the built-in rules' `--config`

#### Scenario: extra_args from the environment

- GIVEN the org layer sets extra_args and `ZEPPELIN_GITLEAKS_EXTRA_ARGS` is `--config '/etc/acme/gitleaks rules.toml'`
- WHEN gitleaks detect is invoked
- THEN the command ends with "--config" and "/etc/acme/gitleaks rules.toml", and the org layer's extra_args are not used

### Requirement: plugin-configuration

The system SHALL accept a "binary" option (str, default "gitleaks") for the gitleaks executable. It is a trusted-layer-only option (`shared-config` `trusted-layer-only-options`): the org layer may set it, the scanned repository's `.zeppelin.toml` may not, and `ZEPPELIN_GITLEAKS_BINARY` overrides it.

The system SHALL accept a "min_confidence" option (float, default 0.1, range 0.0-1.0) as the confidence floor.

The system SHALL accept the legacy "confidence" key as an alias for "min_confidence" (backward compatibility).

The system SHALL prefer "min_confidence" over "confidence" when both are present.

The system SHALL accept an "extra_args" option (list[str], default []) for additional CLI arguments. It is a trusted-layer-only option like "binary"; `ZEPPELIN_GITLEAKS_EXTRA_ARGS` overrides it.

The system SHALL accept a "suppress_placeholder_values" option (list[str]) that replaces the default blocklist when set.

The system SHALL log a warning and retain defaults when suppress_placeholder_values is not a list.

The system SHALL expose all configurable options via config_schema() as ConfigOption objects.

The plugin is configurable via `[plugins.gitleaks]` in `.zeppelin.toml`, except "binary" and "extra_args", which only the org layer's `.zeppelin.toml` may set. Configuration options are declared via config_schema() for dynamic TUI rendering.

#### Scenario: default configuration

- GIVEN an empty config dict
- WHEN configure() is called
- THEN binary is "gitleaks", min_confidence is 0.1, extra_args is [], and suppress list contains defaults

#### Scenario: custom binary path

- GIVEN config {"binary": "/opt/gitleaks/gitleaks"}
- WHEN configure() is called
- THEN binary is "/opt/gitleaks/gitleaks"

#### Scenario: custom min_confidence

- GIVEN config {"min_confidence": 0.5}
- WHEN configure() is called
- THEN min_confidence is 0.5

#### Scenario: legacy confidence key

- GIVEN config {"confidence": 0.6}
- WHEN configure() is called
- THEN min_confidence is 0.6

#### Scenario: extra_args

- GIVEN config {"extra_args": ["--config", "/etc/acme/gitleaks.toml"]}
- WHEN configure() is called
- THEN extra_args is ["--config", "/etc/acme/gitleaks.toml"]

#### Scenario: custom suppress list

- GIVEN config {"suppress_placeholder_values": ["MY_SENTINEL"]}
- WHEN configure() is called
- THEN suppress list contains only "MY_SENTINEL" (defaults replaced)

#### Scenario: empty suppress list

- GIVEN config {"suppress_placeholder_values": []}
- WHEN configure() is called
- THEN suppress list is empty (suppression disabled)

#### Scenario: non-list suppress value rejected

- GIVEN config {"suppress_placeholder_values": "not-a-list"}
- WHEN configure() is called
- THEN a warning is logged and the default suppress list is retained

### Requirement: lossy-name-never-dropped

Filtering of the working-tree run SHALL never drop a report item whose lossy name has at least one candidate: the item is confirmed in a candidate, or reported against every candidate, flagged. A finding SHALL be unflagged only when its file holds the secret or is the only path with that reported name, so a guess is always flagged. An absolute reported path SHALL also be made relative when the scan root's own name appears in its report spelling.

#### Scenario: every item reaches an in-scope candidate

- GIVEN any set of files sharing the report spelling `conf�.env`, at least one of them in scope, whatever each holds
- AND a report item of the working-tree run under `conf�.env`, on any line
- WHEN excluded-path filtering runs
- THEN at least one finding is returned, only for in-scope files
- AND each returned finding is flagged `ambiguous-file-name` unless its file holds the secret or no other file shares the name

#### Scenario: an excluded twin holding the secret does not hide an encoded in-scope copy

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 3 and excluded `conf\xe8.env` holds it literally on line 1
- AND gitleaks reports the secret under `conf�.env` on lines 1 and 3
- WHEN excluded-path filtering runs
- THEN both items are returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: an excluded twin that gitleaks itself skipped

- GIVEN in-scope `conf\xe9.env` holds the secret base64-encoded on line 1
- AND excluded `conf\xe8.env` holds it literally on line 1 but gitleaks does not report that file (it is or lies behind a symbolic link, or a gitleaks configuration from the org layer mutes it), so gitleaks reports the secret once
- WHEN excluded-path filtering runs
- THEN the item is returned for `conf\xe9.env`, flagged `ambiguous-file-name`

#### Scenario: a value on the line after its key beside a muted excluded twin

- GIVEN in-scope `conf\xe9.env` holds a key name and `=` on line 1 and the quoted value on line 2, and excluded `conf\xe8.env` holds the same value on line 1
- AND an allow-list in a gitleaks configuration from the org layer makes gitleaks skip the excluded file's line, so gitleaks reports the value once under `conf�.env`, on line 1
- WHEN excluded-path filtering runs
- THEN one finding is returned, for `conf\xe9.env`, with no `file_attribution` metadata

#### Scenario: a history finding whose secret is gone from the working tree

- GIVEN an item of the history run reported under `conf�.env`, an in-scope `conf\xe9.env` that no longer holds the secret, and an excluded `conf\xe8.env`
- WHEN the history findings are filtered
- THEN the item is returned under the reported name `conf�.env`, with its commit, and is not attributed to either file (see `history-scan`)

#### Scenario: scan root whose name is not valid UTF-8

- GIVEN a scan root named with the bytes `r\xe9po` and gitleaks reporting the absolute path `r�po/app.env` under its parent
- WHEN the report is parsed and filtered
- THEN the finding is returned for `app.env`

## ADDED Requirements

### Requirement: binary-lookup

The system SHALL accept as the gitleaks binary an absolute path, or a bare command name that it looks up only in the absolute entries of `PATH`, in order. It SHALL NOT search the current directory or relative or empty `PATH` entries, since they resolve against the working directory, usually the scanned repository. A relative path with a directory part SHALL raise `PluginInitError`.

#### Scenario: relative PATH entry is not searched

- GIVEN the scanned repository commits an executable `tools/gitleaks`, `PATH` starts with `tools`, and Zeppelin runs in the repository
- WHEN scan() is called
- THEN the gitleaks found in an absolute `PATH` entry runs and `tools/gitleaks` does not

#### Scenario: relative binary path

- GIVEN `ZEPPELIN_GITLEAKS_BINARY` is `./tools/gitleaks`
- WHEN scan() is called
- THEN `PluginInitError` is raised and nothing is executed

### Requirement: repository-suppressions-ignored

The system SHALL run gitleaks so that no suppression from the scanned repository applies, in the working-tree and the history run: `--ignore-gitleaks-allow`; `--gitleaks-ignore-path` naming an empty directory; `--config` with gitleaks' built-in rules unless `GITLEAKS_CONFIG` or `GITLEAKS_CONFIG_TOML` is set; and for the history run an empty `--source`, with `GIT_DIR` naming the scan root's git directory. Zeppelin's allow-list is the only way to accept a finding.

#### Scenario: inline gitleaks:allow comment

- GIVEN a line holding a token only gitleaks detects ends with `# gitleaks:allow`, in the working tree or in a commit
- WHEN the repository is scanned, with and without `scan_history`
- THEN the token is reported

#### Scenario: repository .gitleaksignore in the history run

- GIVEN `.gitleaksignore` lists the fingerprints of a token in the history, and the token is gone from the working tree
- WHEN the repository is scanned with `scan_history`
- THEN the token is reported

#### Scenario: repository .gitleaks.toml

- GIVEN `.gitleaks.toml` allow-lists the file holding a token
- WHEN the repository is scanned, with and without `scan_history`
- THEN the token is reported

#### Scenario: gitleaks configuration from a trusted layer

- GIVEN the org layer's `extra_args` is `--config` and the absolute path of a gitleaks configuration that allow-lists that file
- WHEN the repository is scanned
- THEN the token is not reported

#### Scenario: committed -diff attribute

- GIVEN a committed `.gitattributes` marks a since-deleted file holding a token `-diff`
- WHEN the repository is scanned with `scan_history`
- THEN the token is reported

### Requirement: working-tree-ignore-file-refused

gitleaks always applies `<source>/.gitleaksignore`. The system SHALL raise `PluginInitError` before the working-tree run when the scan root's `.gitleaksignore` holds a line containing the scan root path (in either slash form), which is the only way an entry can match a working-tree finding. The message SHALL name the file and point to `.zeppelin-allow`. Other entries SHALL NOT fail the scan.

#### Scenario: entry naming the scan root

- GIVEN `.gitleaksignore` holds `<root>/app.py:github-pat:1` and `app.py` holds a token on line 1
- WHEN scan() is called
- THEN `PluginInitError` names `.gitleaksignore`, and gitleaks is not run

#### Scenario: commit fingerprints only

- GIVEN `.gitleaksignore` holds only commit fingerprints and relative paths
- WHEN scan() is called
- THEN the scan runs and every working-tree finding is reported
