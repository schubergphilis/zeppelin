## Context

Current state before this change, verified against the code:

- `src/zeppelin/cli.py`: `_launch_tui` loaded the merged configuration with
  `load_config(path, org_config_dir=...)` and then called
  `_apply_plugin_overrides(config, enable_plugin, disable_plugin)`, which
  replaced `config.plugins_enabled` with the default (or configured) set plus
  enables minus disables, and recorded the names it removed in
  `config.plugins_disabled_via_cli`. That object went to `ZeppelinApp`.
- `src/zeppelin/tui/app.py`, `screens.py`: the app stored it as `app.config`.
  The main menu passed it to every scan path (`ScanningScreen`, the rescan and
  allow-list screens) and to `SettingsScreen`.
- `src/zeppelin/tui/settings.py`: the screen edits a deep copy and saves the
  repository-layer values of it (the archived change
  `tui-settings-save-repo-layer`), comparing against defaults plus the org
  layer and against the repository file on disk. After a save it copied the
  edited object back to `app.config`.

So the object the screen edited already contained the flags, and the save had
no way to tell them apart from repository values.

`zeppelin interactive` and `zeppelin ui` take `PATH`, `--org-config`,
`--enable-plugin` and `--disable-plugin`. `PATH` selects the repository layer
and `--org-config` adds the org layer, which the save already keeps out of the
file. The scan-only options (`--exclude`, `--no-default-excludes`, the cache
options, `--scan-history`) are rejected by the interactive commands, and
`load_config` reads no environment variables. So the two plugin flags are the
whole class of command-line values that could leak.

## Goals / Non-Goals

**Goals**

- A save never writes a command-line override, for the flags that exist today
  and by construction for any configuration-changing flag added later.
- Every scan of the session, including the first one, honours the flags, before
  and after any save.
- The user can see which plugin states are session-only.

**Non-Goals**

- Routing the other `zeppelin scan` options (`--exclude`, cache options)
  through `CommandLineOverrides`. `scan` never saves configuration, so they
  cannot leak, and moving them is a refactor without a behaviour change.
- Session overrides for anything other than the plugin selection; no other
  interactive option changes configuration.

## Decisions

### Decision 1: a separate override object applied to a session copy, not a save-time filter

The flags are held in `CommandLineOverrides` and never applied to the
configuration the screen edits. `applied(config)` deep-copies the configuration
and applies the overrides to the copy.

Rejected: filtering at save time (for example, removing the flag names from
`plugins.enabled` before writing, or comparing against a configuration rebuilt
with the flags). That has to know every override, so a future flag leaks by
default until someone remembers to add another filter. It also cannot recover
the user's intent for `plugins.enabled`, which is a single replaced value: once
the flags are merged into it, "the file said X and the flag removed Y" and "the
user removed Y in the screen" look the same. Keeping the layer separate makes
the question disappear. The screen never sees the flags, so the rules from the
base change (keep an untouched file value, write what differs from the
inherited value) compare file values with file values and work unchanged.

Rejected: marking each value with its layer inside `ZeppelinConfig`. That would
touch every merge path in `config.py` for one layer that only the TUI needs to
separate.

The class docstring states that a new configuration-changing option of the
interactive commands belongs in it. Applying such an option to the loaded
configuration in place would make it saveable again.

### Decision 2: which configuration each part of the app uses

- `ZeppelinApp.file_config`: the configuration loaded from the files (defaults,
  org layer, repository file), without overrides. The main menu opens
  `SettingsScreen` on it, and the screen edits a deep copy and saves it.
- `ZeppelinApp.config`: the effective configuration,
  `cli_overrides.applied(file_config)`. Every scan path (scan, rescan, the
  rescan-then-manage allow-list flow) reads it, as before. The main menu
  re-reads `app.config` when it regains focus, so a save reaches the next scan.
- `ZeppelinApp.set_file_config(config)`: the only way to replace the file
  configuration. It stores it and rebuilds `config` with the same overrides.
  `SettingsScreen.action_save` calls it after a successful write. Hosts other
  than `ZeppelinApp` (test drivers) that have no such method keep the old
  behaviour of assigning `app.config`.

Unsaved edits do not reach the session, as before: the effective configuration
changes only on a save.

`applied()` always copies, even without overrides, so the two attributes never
alias and an in-place edit of one cannot reach the other.

### Decision 3: editing the plugin list while a flag is active

The toggles edit the file-derived selection, and the save writes that
selection without the flags. For the rest of the session the flags apply on
top of it, because the command line is the top layer. Examples, with
`--disable-plugin gitleaks`:

- The user switches `regex_pii` off and saves. The file gets every default
  plugin except `regex_pii`, including gitleaks. The session runs neither.
- The user switches gitleaks on (it shows as enabled, so this means toggling it
  off and on again). Nothing about gitleaks is saved, and it stays off for the
  session.
- The user switches gitleaks off. That is an explicit repository choice and is
  saved. In the session gitleaks is off either way, and the scanner now
  reports it as skipped by `config` rather than `cli_flag`, because the removal
  comes from the configuration.

Rejected: letting a screen edit cancel a flag for the session. It would make
the screen a second command line, and the session would then do something
neither the flags nor the file say.

Rejected: blocking plugin edits while flags are active. The screen is the
normal way to change a repository's plugins, and the flags are often passed
only because a dependency is missing locally.

### Decision 4: markers in the screen

The toggle shows the file-derived state, which is what the saved file does.
When the session state differs from it because of a flag, the plugins list row
and the plugin panel's "Enabled" row add
`(disabled this session by --disable-plugin; not saved)` or
`(enabled this session by --enable-plugin; not saved)`. The plugins list also
gets a line such as `Command-line flags for this session: --disable-plugin
gitleaks. They apply to scans in this session only and are never saved; the
toggles show what the saved file does.`

A flag that changes nothing (disabling a plugin the configuration already
disables) gets no marker, so a marker always means "this session differs from
the file".

Rejected: showing the session state in the toggle. The toggle is what the save
writes; showing the session state there would let the user believe the flag is
part of what they are saving, which is the original confusion.

Known limit: at 80 columns the per-row marker is cut off after a few words. The
flags line above the list wraps and stays complete. Shortening the marker does
not fix this for the longer plugin names, so it was left as is.

### Decision 5: `zeppelin scan` is unchanged; the first-scan guard

`scan` uses `CommandLineOverrides.apply_to(config)`, which runs the same code as
the removed `_apply_plugin_overrides`: enables before disables, on top of the
configured or default set, with `plugins_disabled_via_cli` recording the names
actually removed. A run of the sample corpus with and without plugin flags gave
the same result as the base branch (see `tasks.md`), and the review compared 16
`scan` invocations against the base branch with no difference.

Review found a guard the first version of the tests had lost. The rewritten
`TestUiPluginControl` tests applied the flags themselves to the configuration
handed to the app, and the only TUI test that ran a scan did so after a save.
So if `ZeppelinApp` stopped applying the overrides at start (for example
`self.config = config` in `__init__`), `zeppelin interactive --disable-plugin
gitleaks` would scan with gitleaks and the suite would stay green. The reviewer
showed this with exactly that mutation: 862 tests passed, while the real binary
ran gitleaks and did not run the flag-enabled `test_plugin`. The old tests,
which captured the flag-modified object, caught it.

`TestCommandLinePluginFlagsApplyToSession.test_first_scan_honours_flags` now
launches the real `zeppelin interactive` path with
`--disable-plugin gitleaks --enable-plugin test_plugin`, starts a scan straight
from the menu, and asserts which plugins ran and that the only skip is
`("gitleaks", "cli_flag")`. It fails against the mutation and passes on the
fix. This matters because the session side of the split is the half a
regression would hide: a leak into the file is visible in a diff, but a flag
the session silently ignores only shows up as a scan that ran the wrong
detectors.

## Risks / Trade-offs

- **Lists written by earlier saves stay.** A repository that already received a
  flag-derived `plugins.enabled` list from a save before this change keeps it.
  It is an explicit, untouched repository value, and the base change keeps
  those. The user removes it by switching the plugins back in the screen or by
  editing the file.
- **Two configurations to keep in step.** Code that replaces the configuration
  must go through `set_file_config`; assigning `app.config` directly would be
  lost at the next save. Only the settings screen replaces it today.
- **The copy costs a deep copy per save and at start.** The configuration is
  small; this is not measurable next to a scan.

## Open questions

- Should the other `zeppelin scan` options move into `CommandLineOverrides` for
  consistency, so every command applies its command-line layer in one place?
