## ADDED Requirements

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

If the existing repository `.zeppelin.toml` cannot be read or parsed at save time (including content that is not valid UTF-8), the save SHALL be refused with an error message and the file SHALL be left untouched.

#### Scenario: unparseable repository file is not overwritten

- **GIVEN** the repository `.zeppelin.toml` became unparseable (invalid TOML or invalid UTF-8) while the settings screen was open
- **WHEN** the user saves
- **THEN** an error is shown, the file content is unchanged, and the screen keeps its unsaved changes

### Requirement: settings-save-atomic-write

The new file content SHALL be fully serialised before the repository file is touched and SHALL replace it atomically, so a failed save never leaves a truncated or partial file. When `.zeppelin.toml` is a symlink, the file it points to SHALL be updated and the link kept. An existing file that is not writable SHALL NOT be overwritten; the save SHALL be refused with an error. A file with more than one hard link SHALL be written in place so every name sees the new content.

#### Scenario: symlinked repository file

- **GIVEN** the repository `.zeppelin.toml` is a symlink to a shared file
- **WHEN** the user saves
- **THEN** the link is kept and the shared file holds the new content

#### Scenario: read-only repository file

- **GIVEN** the repository `.zeppelin.toml` is read-only
- **WHEN** the user saves
- **THEN** an error is shown and the file is unchanged

### Requirement: settings-save-reports-dropped-values

When a save removes an overriding key the repository file set, it SHALL name each removed key and say its value is now inherited. If the session loaded no org layer, it SHALL also say that an org configuration used elsewhere may set a different value, without stating one. An added list entry not written because an inherited layer provides it SHALL be named. All details of one save SHALL be in one notification.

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

#### Scenario: several details in one save

- **WHEN** one save removes a key, does not write an inherited entry the user added, and keeps an inherited entry the user deleted
- **THEN** a single notification lists all three, each on its own line, with entries shown literally
