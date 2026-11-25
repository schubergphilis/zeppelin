# CLI: TUI Shell

## Purpose

Defines the interactive TUI shell contract: Textual `Footer` as the sole source of keybinding presentation (eliminating hand-typed `Static` bars that drift from `BINDINGS`), an in-app help surface accessible via `?` or `F1`, common screen bindings (`escape`, `q`, `?`, `F1`) provided by a shared `ZeppelinScreen` base class, mask-state and selection-count status bar indicators on the scan-results screen, view-state preservation across rescans, and propagation of settings saved mid-session to subsequently launched scans.

## Requirements

### Requirement: footer-is-source-of-truth

The TUI SHALL render keybindings on the screens listed in the scenario below using Textual's built-in `Footer` widget, fed automatically from the screen's `BINDINGS` list.

The TUI SHALL NOT render hand-typed keybinding strings as `Static` widgets on those screens. Modal screens (subclasses of `ModalScreen`) are exempt — their in-dialog hint strings are part of the dialog frame. `FindingInspectorScreen` is currently exempt and tracked as a follow-up; see Decision 2 in `design.md`.

A binding intended for users to discover SHALL set `show=True` (or omit the `show` argument, which defaults to True). A binding that is a vim alias of another visible binding (e.g. `j` for `down`, `k` for `up`) MAY set `show=False`.

A binding that is visible in the footer SHALL have a `description` value that accurately describes the action it performs. The Scan Review screen (`ResultsScreen`) SHALL use Textual's `check_action` hook to keep the `m` and `M` descriptions in sync with the cursor row's mask state and the global mask state respectively. Other toggle-style bindings on other screens MAY use static descriptions; the Allow-list Management screen's `m`/`M` labels are intentionally static and tracked as a follow-up.

#### Scenario: every non-modal screen in scope renders a Footer

- **GIVEN** the TUI is on `MainMenuScreen`, `ResultsScreen`, `ScanningScreen`, `AllowListManagementScreen`, `SettingsScreen`, or `ComingSoonScreen`
- **WHEN** the screen is composed
- **THEN** the screen contains exactly one `Footer` widget
- **AND** the screen does not contain a `Static` widget acting as a hand-typed keybinding bar

#### Scenario: footer reflects active bindings

- **GIVEN** a screen with `BINDINGS` containing entries with `show=True`
- **WHEN** the footer is rendered
- **THEN** every binding with `show=True` appears in the footer with its `key` and `description`
- **AND** bindings with `show=False` do not appear

#### Scenario: drift between code and footer is impossible

- **WHEN** a developer adds a new binding with `show=True` and a `description` to a screen's `BINDINGS`
- **THEN** the binding appears in the footer without any change to the screen's `compose` method or any hand-typed string

#### Scenario: toggle-style bindings show what the next press will do

- **GIVEN** the Scan Review screen has the `M` (toggle all masks) binding
- **AND** all rows in `_unmasked_rows` are currently revealed
- **WHEN** the footer is rendered
- **THEN** the description for the `M` binding indicates the next press will mask all rows (not "Toggle All Masks")

- **GIVEN** the same screen with no rows revealed
- **WHEN** the footer is rendered
- **THEN** the description for the `M` binding indicates the next press will reveal all rows

#### Scenario: modal dialogs are unaffected

- **GIVEN** a modal screen (`AllowListDialog`, `EditReasonDialog`, `DeleteConfirmDialog`, `ListEditorModal`, `ConfirmDiscardModal`)
- **WHEN** the modal is shown
- **THEN** its in-dialog hint string remains as it was before this change
- **AND** the modal does not render a `Footer`

### Requirement: in-app-help

Every non-modal screen SHALL provide a help binding that opens an in-app help surface listing all keybindings on the active screen.

The help binding SHALL be triggered by either `?` (question mark) or `F1`.

The help surface SHALL display each binding's `key` and `description` exactly as the binding is defined, sourced from the screen's `BINDINGS` and any inherited bindings.

The help surface SHALL be dismissible via the same key that opens it (`?` or `F1`). `escape` is reserved for the screen's existing back-navigation behaviour and is not a help-dismissal key.

Modal screens SHALL NOT bind the help key. The help binding is meaningful only on the underlying non-modal screen.

#### Scenario: help binding present on every non-modal screen

- **GIVEN** any non-modal screen
- **WHEN** the user presses `?` or `F1`
- **THEN** an in-app help surface is displayed showing the screen's keybindings

#### Scenario: help is dismissible

- **GIVEN** the help surface is open
- **WHEN** the user presses `?` (or `F1`)
- **THEN** the help surface is dismissed and the user returns to the underlying screen

#### Scenario: help reflects all active bindings

- **GIVEN** a screen with N bindings that have `show=True`
- **WHEN** the help surface is opened
- **THEN** all N bindings appear in the help surface with their key and description
- **AND** vim-alias bindings (`show=False`) do not appear

#### Scenario: modal does not bind help key

- **GIVEN** a modal screen is open
- **WHEN** the user presses `?`
- **THEN** the help surface does NOT open
- **AND** the `?` keystroke is either consumed by the modal's own input handler (e.g., a text field) or is a no-op

### Requirement: common-screen-bindings

Every non-modal screen SHALL provide a consistent set of common keybindings:

- `escape` — go back (pop the screen). On the root screen (`MainMenuScreen`) this binding is a no-op and MAY be hidden from the footer.
- `q` — quit the application.
- `?` and `F1` — open the in-app help surface (see `in-app-help` requirement).

These common bindings SHALL be sourced from a shared base class (`ZeppelinScreen`) so that adding a new non-modal screen does not require re-declaring them.

A screen MAY override `action_go_back` or `action_quit_app` to add screen-specific behavior such as a dirty-state confirmation dialog (e.g., `SettingsScreen`).

#### Scenario: every non-modal screen has the common bindings

- **GIVEN** any non-modal screen
- **WHEN** the screen's `BINDINGS` are inspected (including inherited bindings)
- **THEN** bindings for `escape`, `q`, `?`, and `F1` are present

#### Scenario: q quits from any non-modal screen

- **GIVEN** the user is on any non-modal screen
- **WHEN** the user presses `q`
- **THEN** the application exits (subject to dirty-state confirmation on `SettingsScreen`)

#### Scenario: escape is a no-op on the root screen

- **GIVEN** the user is on `MainMenuScreen` (the root of the screen stack)
- **WHEN** the user presses `escape`
- **THEN** no screen is popped and the user remains on the menu

#### Scenario: SettingsScreen overrides preserve dirty-state behavior

- **GIVEN** the user is on `SettingsScreen` with unsaved changes
- **WHEN** the user presses `escape` or `q`
- **THEN** the existing dirty-state confirmation dialog is shown

### Requirement: settings-save-propagates-to-session

A configuration change saved via `SettingsScreen` SHALL take effect for the remainder of the current `zeppelin interactive` session, not only on the next invocation. Any scan, rescan, or allow-list operation launched after a successful Save SHALL use the saved configuration values.

`SettingsScreen.action_save` updates the application-level config (`self.app.config`) in addition to writing `.zeppelin.toml`. Screens that launch downstream work SHALL source the configuration they pass on from that application-level config rather than a copy captured at construction time, so that a Save performed during the session is observed.

#### Scenario: scan launched after Save uses saved values

- **GIVEN** the user is on `MainMenuScreen` in an interactive session
- **AND** the user opens `SettingsScreen`, changes a configuration value, and Saves successfully
- **WHEN** the user returns to the menu and launches a scan
- **THEN** the scan is run with the saved configuration value, not the value in effect before the edit

#### Scenario: on-disk and in-session config agree after Save

- **GIVEN** a setting has been changed and Saved during the session
- **WHEN** the saved `.zeppelin.toml` is read back
- **THEN** it contains the new value
- **AND** a scan launched later in the same session applies the same new value

### Requirement: scan-review-mask-state-indicator

The Scan Review status bar SHALL display a mask-state indicator reflecting whether the visible rows are masked, revealed, or a mix.

The indicator SHALL be one of `[masked]` (no rows revealed), `[revealed]` (all rows revealed), or `[mixed]` (some rows revealed and some masked).

The indicator SHALL update immediately when the user toggles masking on any row (`m`) or on all rows (`M`).

When the active findings list is empty, the indicator SHALL be omitted from the status bar.

#### Scenario: indicator shows masked when no rows are revealed

- **GIVEN** the Scan Review screen with at least one finding
- **AND** no rows in `_unmasked_rows`
- **WHEN** the status bar is rendered
- **THEN** the status bar contains the text `[masked]`

#### Scenario: indicator shows revealed when all rows are revealed

- **GIVEN** the Scan Review screen with N findings
- **AND** all N row indices in `_unmasked_rows`
- **WHEN** the status bar is rendered
- **THEN** the status bar contains the text `[revealed]`

#### Scenario: indicator shows mixed when some rows are revealed

- **GIVEN** the Scan Review screen with at least two findings
- **AND** at least one but not all row indices in `_unmasked_rows`
- **WHEN** the status bar is rendered
- **THEN** the status bar contains the text `[mixed]`

#### Scenario: indicator updates after M

- **GIVEN** the Scan Review screen in the masked state
- **WHEN** the user presses `M`
- **THEN** the status bar indicator changes to `[revealed]`
- **AND** the footer description for `M` reflects the next press will mask all rows

#### Scenario: indicator omitted when no findings

- **GIVEN** the Scan Review screen with no active findings
- **WHEN** the status bar is rendered
- **THEN** the status bar does NOT contain a mask-state indicator

### Requirement: scan-review-selection-count

The Scan Review status bar SHALL display a selection count when `_selected_rows` is non-empty.

The count SHALL appear in the format `(N selected)` next to the existing summary content.

When `_selected_rows` is empty, the count SHALL be omitted.

The count SHALL update immediately when the user adds or removes a row from the selection (`space`).

#### Scenario: selection count appears when rows are selected

- **GIVEN** the Scan Review screen
- **AND** three rows in `_selected_rows`
- **WHEN** the status bar is rendered
- **THEN** the status bar contains the text `(3 selected)`

#### Scenario: selection count omitted when nothing is selected

- **GIVEN** the Scan Review screen with empty `_selected_rows`
- **WHEN** the status bar is rendered
- **THEN** the status bar does NOT contain a selection count

#### Scenario: selection count updates on space

- **GIVEN** the Scan Review screen with no rows selected
- **WHEN** the user presses `space` on the cursor row
- **THEN** the status bar shows `(1 selected)`
- **AND** pressing `space` again on the same row removes it and the count returns to absent

### Requirement: rescan-state-preservation

When the user triggers a rescan (`r`) on the Scan Review screen or the Allow-list Management screen, the resulting fresh screen SHALL restore the prior view state where it can be carried across without ambiguity.

The following state SHALL be preserved across rescan:

- **Cursor row index** — restored if the new finding count is at least the prior cursor position; otherwise the cursor lands on the last row.
- **Mask state (`_unmasked_rows`)** — restored. Indices that exceed the new finding count are dropped.
- **Path-truncation flag (`_truncate_paths`)** — restored.

The following state SHALL NOT be preserved across rescan:

- **Selection (`_selected_rows`)** — cleared. Row indices identify findings only by position in the sorted list, and the sort can shift across a rescan.

#### Scenario: cursor preserved across rescan

- **GIVEN** the Scan Review screen with cursor on row 5
- **WHEN** the user presses `r` and the rescan completes with at least 6 findings
- **THEN** the new Scan Review screen restores the cursor to row 5

#### Scenario: mask state preserved across rescan

- **GIVEN** the Scan Review screen with rows 0, 2, 5 in `_unmasked_rows`
- **WHEN** the user presses `r` and the rescan completes with at least 6 findings
- **THEN** the new Scan Review screen has rows 0, 2, 5 in `_unmasked_rows`

#### Scenario: stale mask indices dropped

- **GIVEN** the Scan Review screen with rows 0, 2, 5 in `_unmasked_rows` and 6 findings
- **WHEN** the user presses `r` and the rescan completes with only 3 findings
- **THEN** the new Scan Review screen has rows 0, 2 in `_unmasked_rows` (row 5 is dropped because it no longer exists)

#### Scenario: path truncation flag preserved

- **GIVEN** the Scan Review screen with `_truncate_paths` toggled off
- **WHEN** the user presses `r` and the rescan completes
- **THEN** the new Scan Review screen has `_truncate_paths` set to False

#### Scenario: selection cleared across rescan

- **GIVEN** the Scan Review screen with rows 1, 3 in `_selected_rows`
- **WHEN** the user presses `r` and the rescan completes
- **THEN** the new Scan Review screen has empty `_selected_rows`
- **AND** the status bar does NOT show a selection count

#### Scenario: allow-list management state preserved

- **GIVEN** the Allow-list Management screen with cursor on entry row 3 and one row revealed
- **WHEN** the user presses `r` and the rescan completes
- **THEN** the new Allow-list Management screen restores cursor row and revealed-entry state where the entries still exist

### Requirement: textual-version-floor

The project SHALL pin Textual to a version that exposes `Footer`, `HelpPanel`, `BindingsTable`, `Binding.Group`, and `check_action` returning a `Binding` for live description updates.

The minimum supported Textual version SHALL be `8.2`.

The maximum supported Textual major version SHALL be `<9` until a deliberate upgrade gate is run.

#### Scenario: install fails on too-old Textual

- **GIVEN** a fresh environment with `textual==1.0` installed
- **WHEN** Zeppelin's TUI extra is installed
- **THEN** pip rejects the install due to the version constraint

### Requirement: settings-save-writes-repo-layer-only

`SettingsScreen` edits the merged configuration (built-in defaults, the optional org layer given with `--org-config`, and the repository `.zeppelin.toml`). Saving SHALL write only repository-layer values to the repository `.zeppelin.toml`; values contributed only by the org layer SHALL NOT be written there.

The repository layer SHALL be determined against the inherited configuration (built-in defaults plus the org layer, without the repository file) and the repository file on disk at save time.

#### Scenario: save without changes under an org layer

- **GIVEN** an org `.zeppelin.toml` that sets `exclude_paths`, `false_positive_hints`, `scan_history`, a threshold, a context-adjustment value, `plugins.enabled` and a plugin option
- **AND** a repository `.zeppelin.toml` that sets only `exclude_paths = ["build/**"]`
- **AND** the TUI was launched with `--org-config` pointing at the org directory
- **WHEN** the user opens Settings and saves without changing anything
- **THEN** the repository file contains only `exclude_paths = ["build/**"]`
- **AND** loading the configuration again with the same org layer gives the same effective configuration

#### Scenario: overriding an org value writes only the override

- **GIVEN** the org layer sets `thresholds.low = 0.5`
- **WHEN** the user changes `thresholds.low` to `0.45` and saves
- **THEN** the repository file gains `[thresholds] low = 0.45` and no other org value

### Requirement: settings-save-round-trip

Keys the screen does not manage SHALL be preserved unchanged.

After a save, loading the configuration again with the same org layer SHALL give the same effective configuration as the screen saved, and saving again without changes SHALL leave the file unchanged.

#### Scenario: unmanaged keys are kept and a second save changes nothing

- **GIVEN** a repository `.zeppelin.toml` with a `[tui]` section and a plugin key that no plugin schema declares
- **WHEN** the user saves, and then saves again without changes
- **THEN** both keys are still in the file after the first save
- **AND** the second save leaves the file byte-for-byte unchanged

#### Scenario: a hand-ordered file keeps its order

- **GIVEN** a repository `.zeppelin.toml` whose top-level keys, tables, plugin tables and keys inside tables are not in sorted order, in the layout the TOML writer produces
- **WHEN** the user saves without changes
- **THEN** the file is byte-for-byte unchanged
- **WHEN** the user then adds a threshold, a plugin option and a plugin table and saves
- **THEN** the existing tables and keys keep their order and the new ones follow them

### Requirement: settings-save-keeps-untouched-overrides

For an overriding value (global scalar, threshold, context-adjustment field, `plugins.enabled`, plugin option), a key the repository file sets and that the screen still holds unchanged SHALL be kept, whatever it equals (the inherited value or the built-in default): an explicit repository value can be the only thing keeping an org value out. Otherwise the value SHALL be written when it differs from the inherited value.

#### Scenario: untouched explicit default is kept on a save without the org layer

- **GIVEN** the org layer sets `[context_adjustment] file_type_adjustment_enabled = false`
- **AND** the repository file explicitly sets `file_type_adjustment_enabled = true` (the built-in default)
- **WHEN** the user opens Settings in a session started without `--org-config` and saves without changes
- **THEN** the repository file still contains `file_type_adjustment_enabled = true`
- **AND** a scan with the org layer still applies the repository's value

#### Scenario: explicit repository values equal to org values survive

- **GIVEN** the repository file explicitly sets values that equal the org layer's values
- **WHEN** the user saves without changing them
- **THEN** the repository file still contains them

#### Scenario: overriding an org value with the built-in default

- **GIVEN** the org layer sets a plugin option to a non-default value
- **WHEN** the user sets that option back to its built-in default and saves
- **THEN** the repository file contains the option with the built-in default value, so the org value no longer applies after reload

### Requirement: settings-save-reset-removes-override

A value the user changed in this session to equal the inherited value SHALL remove the repository override, so later org changes reach the repository again.

#### Scenario: changing an override to the org value removes it

- **GIVEN** the org layer sets `thresholds.low = 0.5` and the repository file sets `thresholds.low = 0.45`
- **WHEN** the user changes `thresholds.low` to `0.5` and saves
- **THEN** the repository file no longer sets `thresholds.low`
- **AND** after the org changes `thresholds.low` to `0.55`, the effective value is `0.55`

### Requirement: settings-save-all-detectors-as-list

A detectors option set to "all detectors" that overrides an inherited restriction SHALL be written as the full list of detector IDs. A repository list that contains every detector ID SHALL be treated as equal to "all detectors", so it is kept when the screen holds "all".

#### Scenario: selecting all detectors over an org restriction

- **GIVEN** the org layer restricts a plugin's detectors to a subset
- **WHEN** the user selects all detectors for that plugin and saves
- **THEN** the repository file sets that option to the full list of detector IDs, and every other key in the file is preserved

#### Scenario: saved full detector list survives "all" in a session without the org layer

- **GIVEN** the org layer restricts a plugin's detectors, and the repository file lists every detector ID for that option
- **WHEN** the user opens Settings without `--org-config`, selects all detectors (or unticks and re-ticks one), and saves
- **THEN** the repository file still lists every detector ID, and a scan with the org layer runs all detectors

### Requirement: settings-save-additive-lists

An additive list (`exclude_paths` and the additive plugin list fields) SHALL be written as the entries the inherited layers do not contribute, plus the entries the repository file already lists explicitly. Entries contributed by the repository's own top-level `false_positive_hints` SHALL NOT be repeated in the plugin tables.

#### Scenario: adding to an additive list writes only the repository entry

- **GIVEN** the org layer sets `exclude_paths = ["org-vendor/**"]` and the repository sets `exclude_paths = ["build/**"]`
- **WHEN** the user adds `dist/**` to the exclude paths and saves
- **THEN** the repository file contains `exclude_paths = ["build/**", "dist/**"]`
- **AND** the effective `exclude_paths` after reload is `["org-vendor/**", "build/**", "dist/**"]` without duplicates

### Requirement: settings-save-warns-unremovable-entries

When the user removes an inherited entry from an additive list, the save SHALL warn that the entry still applies, since a repository file cannot remove it. When the removed entry comes only from the repository's own top-level `false_positive_hints`, the save SHALL instead warn that it is still listed under that top-level key in the repository file and can be removed there.

#### Scenario: removing the only inherited entry of a list warns

- **GIVEN** the org layer sets `false_positive_hints = ["exampleco"]`
- **WHEN** the user deletes `exampleco` in a hint list editor, leaving it empty, and saves
- **THEN** the save shows a warning that the entry still applies

#### Scenario: deleted shorthand hint names the top-level key

- **GIVEN** the repository file sets top-level `false_positive_hints = ["acme"]`
- **WHEN** the user deletes `acme` in a plugin's hint editor and saves
- **THEN** the save warns that `acme` is still listed under the top-level `false_positive_hints` key in the repository file

### Requirement: settings-save-refuses-unreadable-file

If the existing repository `.zeppelin.toml` cannot be read or parsed at save time (including content that is not valid UTF-8 or is nested deeper than the parser allows), the save SHALL be refused with the same configuration error the loader reports and the file SHALL be left untouched.

#### Scenario: unparseable repository file is not overwritten

- **GIVEN** the repository `.zeppelin.toml` became unparseable (invalid TOML, invalid UTF-8, or arrays nested 5000 deep) while the settings screen was open
- **WHEN** the user saves
- **THEN** an error is shown, the file content is unchanged, and the screen keeps its unsaved changes

### Requirement: settings-save-atomic-write

The new file content SHALL be fully serialised before the repository file is touched and SHALL replace it atomically, so a failed save never leaves a truncated or partial file. A `.zeppelin.toml` that is a symlink SHALL NOT be written through (see the rule below). An existing file that is not writable SHALL NOT be overwritten; the save SHALL be refused with an error. A file with more than one hard link SHALL be written in place (see the hard-link scenario).

#### Rule: symlinked repository file

When `.zeppelin.toml` is a symlink, the save SHALL be refused with an error that says so, and nothing SHALL be written, neither to the link nor to the file it points to (`own-file-no-follow` in `shared-fileutil`, `repo-config-save` in `shared-config`).

#### Scenario: hard-linked repository file

- **GIVEN** the repository `.zeppelin.toml` has more than one hard link
- **WHEN** the user saves
- **THEN** the file is written in place so every name sees the new content
- **AND** if that write fails part-way, the old bytes SHALL be written back (best effort)

#### Scenario: symlinked repository file

- **GIVEN** the repository `.zeppelin.toml` was replaced by a symlink to a shared file while the settings screen was open
- **WHEN** the user saves
- **THEN** an error is shown that says the file is a symbolic link and to replace the link with a regular file
- **AND** the link is kept, the shared file is unchanged and the screen keeps its unsaved changes

#### Scenario: session on a symlinked repository file

- **GIVEN** the repository `.zeppelin.toml` is a symlink
- **WHEN** the user runs `zeppelin interactive` or `zeppelin ui`
- **THEN** the command exits 255 with the configuration error of `toml-parsing` in `shared-config` and the terminal UI does not start

#### Scenario: read-only repository file

- **GIVEN** the repository `.zeppelin.toml` is read-only
- **WHEN** the user saves
- **THEN** an error is shown and the file is unchanged

### Requirement: settings-save-reports-dropped-values

When a save removes an overriding key the repository file set, it SHALL name each removed key and say its value is now inherited. If the session loaded no org layer, it SHALL also say that an org configuration used elsewhere may set a different value, without stating one. An added list entry not written because an inherited layer provides it SHALL be named, and so SHALL a key whose saved value starts overriding the org file's value. All details of one save SHALL be in one notification.

#### Scenario: reset to the default in a session without the org layer

- **GIVEN** the org layer used in CI sets `thresholds.low = 0.5` and the repository file sets `thresholds.low = 0.3`
- **WHEN** the user, in a session started without `--org-config`, sets `thresholds.low` to the built-in default `0.4` and saves
- **THEN** the repository file no longer sets `thresholds.low`
- **AND** the save notification names `thresholds.low`, says it is now inherited, and says that an org configuration used elsewhere (for example in CI) may set a different value
- **AND** loading the configuration with the org layer gives `thresholds.low = 0.5`

#### Scenario: reset to the org value in a session with the org layer

- **GIVEN** the org layer sets `thresholds.low = 0.5`, the repository file sets `0.3`, and the session was started with `--org-config`
- **WHEN** the user sets `thresholds.low` to `0.5` and saves
- **THEN** the key is removed and the save notification names it as now inherited from the org configuration loaded in this session or the built-in defaults

#### Scenario: a save that removes nothing reports nothing extra

- **WHEN** the user saves without changes, or changes a value that the repository file keeps
- **THEN** the only notification is "Saved to .zeppelin.toml"

#### Scenario: adding an entry the org layer already provides

- **GIVEN** the org layer sets `exclude_paths = ["org-vendor/**"]`
- **WHEN** the user adds `org-vendor/**` to the exclude paths and saves
- **THEN** the repository file does not gain the entry, and the save notification names `exclude_paths: org-vendor/**` as already inherited and still applied

#### Scenario: a save that starts overriding an org value

- **GIVEN** the org layer sets `[plugins.structured_pii] name_confidence = 0.5` and the repository file does not
- **WHEN** the user clears that input (reset to the built-in default 0.7) and saves
- **THEN** the repository file sets `name_confidence = 0.7`
- **AND** the save notification names `plugins.structured_pii.name_confidence = 0.7 (org: 0.5)` as now overriding the org configuration

#### Scenario: several details in one save

- **WHEN** one save removes a key, does not write an inherited entry the user added, and keeps an inherited entry the user deleted
- **THEN** a single notification lists all three, each on its own line, with entries shown literally

### Requirement: settings-command-line-overrides-not-saved

The configuration-changing options of `zeppelin interactive` / `zeppelin ui` (`--enable-plugin`, `--disable-plugin`) form the command-line layer, above the repository file: defaults → org → repository → command line. They SHALL apply only to the session they were given for, and a `SettingsScreen` save SHALL NOT write them to the repository `.zeppelin.toml`.

#### Scenario: plugin flags are not saved

- **GIVEN** a repository `.zeppelin.toml` that sets only `exclude_paths`
- **AND** the TUI was launched with `--disable-plugin presidio_pii --disable-plugin gitleaks` (with or without `--org-config`)
- **WHEN** the user opens Settings and saves without changing the plugin selection
- **THEN** the repository file is byte-for-byte unchanged
- **AND** a later session without flags runs the plugins the configuration layers enable, including `presidio_pii` and `gitleaks`

#### Scenario: enable flag is not saved

- **GIVEN** the TUI was launched with `--enable-plugin test_plugin`
- **WHEN** the user opens Settings and saves without changing the plugin selection
- **THEN** the repository file does not gain a `plugins.enabled` list

#### Scenario: explicit repository plugin list is kept under a flag

- **GIVEN** a repository file that sets `plugins.enabled`
- **AND** the TUI was launched with a flag that removes one of those plugins
- **WHEN** the user saves without changing the plugin selection
- **THEN** the repository file still lists exactly its own plugins

### Requirement: session-file-and-effective-config

The session SHALL keep the file-derived configuration (defaults, org layer, repository file) apart from the effective configuration (the file-derived one with the command-line overrides applied to a copy). `SettingsScreen` SHALL edit and save the file-derived configuration; every scan, rescan and allow-list operation SHALL use the effective one. After a save, the effective configuration SHALL be rebuilt from the saved values with the same overrides.

#### Scenario: the first scan of a session honours the flags

- **GIVEN** the TUI was launched with `--disable-plugin gitleaks --enable-plugin test_plugin`
- **WHEN** the user starts a scan from the menu without opening Settings
- **THEN** `test_plugin` runs and `gitleaks` does not
- **AND** `gitleaks` is reported as skipped by `--disable-plugin`

#### Scenario: scans in the session still honour the flags after a save

- **GIVEN** the TUI was launched with `--disable-plugin presidio_pii`
- **WHEN** the user saves in Settings, returns to the menu and starts a scan
- **THEN** `presidio_pii` does not run and is reported as skipped by `--disable-plugin`

### Requirement: settings-marks-session-overrides

The plugin toggles in `SettingsScreen` SHALL show the file-derived state, which is what the saved file does. A plugin whose state in the session differs from it because of a flag SHALL be marked as a session override that is not saved, on the plugins list and on the plugin's Enabled row. The plugins list SHALL name the session's plugin flags. A flag that changes nothing SHALL NOT be marked.

#### Scenario: session override is shown

- **GIVEN** the TUI was launched with `--disable-plugin gitleaks` and the configuration enables gitleaks
- **WHEN** the user opens the plugins list in Settings
- **THEN** gitleaks is shown as enabled, marked as disabled this session by `--disable-plugin` and not saved
- **AND** the list shows a line naming the session's command-line flags

#### Scenario: flag without effect is not marked

- **GIVEN** the repository file's `plugins.enabled` leaves out gitleaks
- **AND** the TUI was launched with `--disable-plugin gitleaks`
- **WHEN** the user opens the plugins list in Settings
- **THEN** gitleaks is shown as disabled with no session marker

### Requirement: settings-plugin-edit-under-flags

When the user changes the plugin selection while flags are in effect, the save SHALL write the selection the toggles show, without the flags. For the rest of the session the flags SHALL still apply on top of the saved values. A plugin the user switches off in the screen SHALL be saved as off, also when a flag switches it off too.

#### Scenario: editing the plugin selection while a flag is in effect

- **GIVEN** the TUI was launched with `--disable-plugin gitleaks`
- **WHEN** the user switches `regex_pii` off in Settings and saves
- **THEN** the repository file's `plugins.enabled` lists every default plugin except `regex_pii`, including `gitleaks`
- **AND** scans in the rest of the session run neither `regex_pii` nor `gitleaks`

#### Scenario: switching off the flagged plugin is saved

- **GIVEN** the TUI was launched with `--disable-plugin gitleaks`
- **WHEN** the user also switches gitleaks off in Settings and saves
- **THEN** the repository file's `plugins.enabled` leaves out gitleaks

### Requirement: settings-trusted-layer-only-options

The Settings screen SHALL show a trusted-layer-only plugin option (`shared-config` `trusted-layer-only-options`) with its current value, marked as set by the org config or the environment only, and SHALL NOT let it be edited. Saving SHALL never write such an option to the repository `.zeppelin.toml`.

#### Scenario: gitleaks binary set by the org layer

- GIVEN the org layer sets `[plugins.gitleaks] binary`
- WHEN the user opens the gitleaks panel, selects `binary` and saves
- THEN no editor opens and the saved `.zeppelin.toml` has no `binary` key

### Requirement: settings-technical-terms-edit-keeps-effective-list

Editing `presidio_pii.technical_terms` in `SettingsScreen` SHALL change only the repository's own entries. The session's effective list SHALL remain the shipped and org entries plus the repository's entries, as a restart would load it, and the save SHALL keep repository entries that an inherited layer also lists.

#### Scenario: adding a term under an org layer

- **GIVEN** an org layer that adds `orgterm` and an empty repository file
- **WHEN** the user adds `newterm` in the technical-terms editor and saves
- **THEN** the repository file lists only `newterm`
- **AND** scans in the rest of the session use the shipped terms, `orgterm` and `newterm`, the same list a restart loads

#### Scenario: repository term also listed by the org layer survives an edit

- **GIVEN** the org layer lists `orgterm` and the repository file lists `orgterm` and `repoterm`
- **WHEN** the user adds `newterm` in the technical-terms editor and saves
- **THEN** the repository file lists `orgterm`, `repoterm` and `newterm`

### Requirement: settings-empty-input-resets-to-default

Confirming an empty inline input for a threshold or a plugin `int`, `float` or `str` option SHALL reset the value to its built-in default, which the screen SHALL show as the default. A built-in default of `None` has no TOML form; the reset SHALL then take the inherited value, as a reload would. The input SHALL say that an empty value means the default. An empty input SHALL NOT store `None` or an empty string, and a later save SHALL succeed.

#### Scenario: clearing a numeric plugin option

- **GIVEN** the repository file sets `[plugins.structured_pii] pii_dataset_threshold = 5`
- **WHEN** the user clears that input, confirms and saves
- **THEN** the panel shows the built-in default marked as default
- **AND** the save succeeds and the repository file no longer sets `pii_dataset_threshold`
