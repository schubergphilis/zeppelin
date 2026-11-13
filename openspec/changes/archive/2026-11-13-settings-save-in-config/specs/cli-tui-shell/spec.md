## ADDED Requirements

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

Confirming an empty inline input for a threshold or a plugin `int`, `float` or `str` option SHALL reset the value to its built-in default, which the screen SHALL show as the default. The input SHALL say that an empty value means the default. An empty input SHALL NOT store `None` or an empty string, and a later save SHALL succeed.

#### Scenario: clearing a numeric plugin option

- **GIVEN** the repository file sets `[plugins.structured_pii] pii_dataset_threshold = 5`
- **WHEN** the user clears that input, confirms and saves
- **THEN** the panel shows the built-in default marked as default
- **AND** the save succeeds and the repository file no longer sets `pii_dataset_threshold`
