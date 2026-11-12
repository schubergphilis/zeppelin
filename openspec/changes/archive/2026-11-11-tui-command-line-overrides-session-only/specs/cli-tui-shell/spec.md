## ADDED Requirements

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
