## ADDED Requirements

### Requirement: repo-config-save

`zeppelin.config.save_repo_config` SHALL write the repository-layer values of an edited configuration to `<project root>/.zeppelin.toml` without importing the TUI framework. It SHALL serialise the whole document before touching the file and replace the file atomically. If reading the existing file, loading the org layer, serialising or writing fails, it SHALL raise and leave the existing file and its directory unchanged.

#### Scenario: save without Textual

- **GIVEN** a configuration loaded with `load_config`
- **WHEN** `save_repo_config` is called in a process that never imports `textual`
- **THEN** the file is written and `textual` is still not imported

#### Scenario: a save that fails part-way

- **GIVEN** an existing repository `.zeppelin.toml` with hand-written content
- **WHEN** a save fails while writing the temporary file, at `fsync`, at copying the mode, or at the final replace
- **THEN** the error is raised, the file holds its old bytes, and no temporary file is left in the directory

### Requirement: repo-technical-terms-tracked

`load_config` SHALL record the repository file's own `presidio_pii.technical_terms` entries in `ZeppelinConfig.repo_list_entries`, separately from the merged list in `plugin_configs`, which stays the effective list (shipped, org and repository entries). A term both the org layer and the repository file list SHALL be recorded as a repository entry.

#### Scenario: repository term also listed by the org layer

- **GIVEN** the org layer sets `technical_terms = ["orgterm"]` and the repository file sets `technical_terms = ["orgterm", "repoterm"]`
- **WHEN** the configuration is loaded with both layers
- **THEN** `repo_list_entries` holds `["orgterm", "repoterm"]` for the field
- **AND** the effective list holds the shipped terms, `orgterm` and `repoterm`
