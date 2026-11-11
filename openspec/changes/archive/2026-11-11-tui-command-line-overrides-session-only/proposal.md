## Why

`--enable-plugin` and `--disable-plugin` passed to `zeppelin interactive` (or
its alias `zeppelin ui`) were written into the repository's `.zeppelin.toml`
when the user saved from the settings screen. `_launch_tui` in
`src/zeppelin/cli.py` applied the flags to the loaded configuration before the
TUI started, and the settings screen edits and saves that same object, so it
could not tell a flag from a value that came from a file.

Reproduced with the real binary in a pseudo-terminal: a repository whose
`.zeppelin.toml` sets only `exclude_paths = ["build/**"]`, then
`zeppelin interactive repo --disable-plugin presidio_pii --disable-plugin gitleaks`,
`3`, `s`. The file gained

```toml
[plugins]
enabled = [
    "credential_files",
    "infrastructure",
    "regex_pii",
    "secrets_regex",
    "structured_pii",
]
```

and every later scan of that repository, with no flags, ran without the secret
scanner and without name detection. A one-off command-line choice had silently
become permanent configuration that removes two detectors.

The save logic that writes only repository-layer values (the archived change
`tui-settings-save-repo-layer`) compares against defaults plus the org layer.
That cannot catch this: the flags are a layer above the repository file, not
below it, so they look like repository edits.

## What Changes

- **Command-line overrides are a separate object.** New
  `CommandLineOverrides` in `src/zeppelin/config.py` holds the command-line
  layer (`enable_plugins`, `disable_plugins`). `applied(config)` returns a copy
  with the overrides applied; `apply_to(config)` applies them in place for the
  one-shot `zeppelin scan`. It replaces `_apply_plugin_overrides` in `cli.py`,
  with the same semantics (enables before disables, `plugins_disabled_via_cli`
  provenance).
- **The TUI keeps two configurations.** `_launch_tui` passes the loaded
  configuration and the overrides to `ZeppelinApp` separately. The app holds
  `file_config` (defaults, org, repository), which the settings screen opens,
  edits and saves, and `config`, which is `file_config` with the overrides
  applied to a copy and is used by every scan path. After a save,
  `app.set_file_config()` rebuilds `config` from the saved values with the same
  overrides.
- **Session overrides are visible.** The plugin toggles show the file-derived
  state. A plugin a flag switches for the session is marked, for example
  `gitleaks: enabled (default) (disabled this session by --disable-plugin; not saved)`,
  and the plugins list names the session's flags.
- **Editing the plugin list while a flag is active** saves the user's selection
  without the flags, and the flags keep applying on top for the rest of the
  session.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli-tui-shell`: ADDS `settings-command-line-overrides-not-saved`,
  `session-file-and-effective-config`, `settings-marks-session-overrides` and
  `settings-plugin-edit-under-flags`. The existing requirements, including
  `settings-save-propagates-to-session` and the nine `settings-save-*`
  requirements, are unchanged and still hold.
- `cli-interface`: ADDS `plugin-control-per-invocation`. `plugin-control` is
  unchanged.

## Impact

**Affected components**

- `src/zeppelin/config.py`: new `CommandLineOverrides`.
- `src/zeppelin/cli.py`: `_launch_tui` hands the overrides to the app instead of
  applying them; `scan` uses `CommandLineOverrides.apply_to`;
  `_apply_plugin_overrides` is removed.
- `src/zeppelin/tui/app.py`: `ZeppelinApp(..., cli_overrides=...)`,
  `file_config`, `config`, `set_file_config()`.
- `src/zeppelin/tui/screens.py`: the main menu opens Settings on
  `app.file_config`.
- `src/zeppelin/tui/settings.py`: save goes through `set_file_config`; session
  markers and the flags line.
- Docs: `docs/design/SETTINGS_SCREEN.md`, `docs/design/ARCHITECTURE.md`,
  `docs/USERMANUAL.md`, `docs/QUICKSTART.md`.

No plugin, scanner stage, classification rule or output format changes. No
command-line option is added or removed.

**Detection quality and false negatives.** No detector changed, so no plugin
`version` bump is needed and cached findings stay valid. The defect was an
indirect false-negative source: a save after a session with `--disable-plugin`
permanently removed detectors from the repository's scans, with nothing in the
file or the scan output saying a person had decided that. The fix restores the
rule that a repository's detector set changes only when someone changes it in
the screen or in the file. The scan side must not weaken the other way either:
a flag that the TUI silently stopped applying would run detectors the user
asked to skip, or skip an opt-in plugin they asked for, so the session's first
scan is now covered by a test (see `design.md`, Decision 5).

**False positives.** Unchanged.

**Behaviour changes a user will notice**

- Saving in a session started with plugin flags no longer writes them. A
  repository that already received flags from an earlier save keeps that
  `plugins.enabled` list, because it is now an explicit, untouched repository
  value; remove it in the screen or in the file.
- The settings screen shows the saved plugin state, not the session state, and
  marks plugins a flag switches for this session. Before, a flag-disabled
  plugin showed as disabled with nothing indicating why.
- After a save, the flags still apply to the session's scans; a plugin switched
  on in the screen stays off for the session if `--disable-plugin` names it.
- `zeppelin scan` behaves as before.
