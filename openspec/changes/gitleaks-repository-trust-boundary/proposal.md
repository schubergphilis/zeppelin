## Why

The scanned repository is untrusted input, but it could steer the gitleaks plugin. Reproduced with gitleaks 8.30.0:

- **It chose the program that runs.** A repository committing an executable `tools/gitleaks` and `[plugins.gitleaks] binary = "./tools/gitleaks"` in its `.zeppelin.toml` got that script run by `zeppelin scan` with the user's rights; the script wrote an empty report and the scan came out GREEN. `extra_args` from the same file reached the gitleaks command line. A relative `PATH` entry (`PATH=tools:...`) had the same effect with no configuration at all, and on Windows the current directory is searched first.
- **It hid findings from Zeppelin.** gitleaks honours its own suppressions in the repository: a `gitleaks:allow` comment on the line, a `.gitleaksignore` file and a `.gitleaks.toml` (which can allow-list paths or replace the rules). A base64-encoded token that only gitleaks detects went from `RED, 2 active` to `GREEN, 0 active, 0 accepted, 0 suppressed`: not counted, not in `--show-allowed`, invisible to `zeppelin clean`. All three worked in the working-tree run and in the history run.

## What Changes

- `[plugins.gitleaks] binary` and `extra_args` may be set only by the org layer (`--org-config`) or the environment (`ZEPPELIN_GITLEAKS_BINARY`, `ZEPPELIN_GITLEAKS_EXTRA_ARGS`, the latter split like a shell would). Setting either in the repository's `.zeppelin.toml` is a configuration error naming the key and the file. The Settings screen shows them read-only and never saves them.
- `binary` must be an absolute path or a bare command name; a bare name is looked up only in absolute `PATH` entries, never the current directory.
- gitleaks reports everything: `--ignore-gitleaks-allow`; `--gitleaks-ignore-path` names an empty directory; `--config` passes gitleaks' built-in rules (`[extend] useDefault = true`) unless `GITLEAKS_CONFIG` or `GITLEAKS_CONFIG_TOML` is set; the history run uses an empty `--source` and reaches the repository through `GIT_DIR`. gitleaks always reads `<source>/.gitleaksignore`, so the working-tree run fails loud when that file has an entry that could match a working-tree finding.
- Zeppelin's allow-list is the only way to accept a gitleaks finding. The user manual explains how to convert a `gitleaks:allow` and adds a short "Way of working for teams" section.
- gitleaks plugin version 0.3.0 → 0.4.0.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-config`: which layer may set which plugin option.
- `plugins-gitleaks`: binary lookup, trusted-only options, repository suppressions not applied.
- `cli-tui-shell`: trusted-only options are read-only in the Settings screen.

## Impact

`src/zeppelin/config.py`, `src/zeppelin/plugins/gitleaks.py`, `src/zeppelin/gitutil.py`, `src/zeppelin/tui/settings.py`, tests, `docs/USERMANUAL.md`, `docs/QUICKSTART.md`, `docs/design/ARCHITECTURE.md`. Repositories that set `binary` or `extra_args` in their own `.zeppelin.toml` must move them to the org layer or the environment. Findings a repository muted with gitleaks' own mechanisms now appear and need a `.zeppelin-allow` entry or an inline Zeppelin allow comment.
