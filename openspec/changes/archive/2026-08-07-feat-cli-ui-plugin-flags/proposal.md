## Why

The `scan` command supports `--enable-plugin` / `--disable-plugin` flags to control which plugins run, but the `ui` (TUI) command does not. When a default-enabled detector cannot run, its error message directs users to disable it via CLI (`--disable-plugin`) or TUI (Settings screen). Currently, `zeppelin ui --disable-plugin gitleaks` fails with "No such option", creating an inconsistency between the two commands.

This change adds plugin enable/disable flags to the `ui` command for consistency and ergonomics, allowing scripted/aliased TUI launches with scoped plugin sets.

## What Changes

- Add `--enable-plugin` and `--disable-plugin` (repeatable) options to the `ui` command
- Reuse the same override-merge logic that `scan` uses (apply on top of config/defaults)
- Populate `plugins_disabled_via_cli` for proper disabled-plugin surfacing in the TUI
- The Settings screen remains the persistent, in-session way to toggle plugins

## Capabilities

### Modified Capabilities
- `cli-interface`: Adding `--enable-plugin` and `--disable-plugin` options to the `ui` command

## Impact

- `src/zeppelin/cli.py` or CLI command definitions
- TUI initialization code that processes plugin configuration
- User-facing CLI help text for the `ui` command
