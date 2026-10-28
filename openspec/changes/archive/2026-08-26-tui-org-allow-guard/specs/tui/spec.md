## ADDED Requirements

### Requirement: allow-list-mgmt-org-file-exclusion

When the `ui`/`interactive` commands are launched with `--org-config <path>`, the `AllowListManagementScreen`'s repo-level entry load SHALL exclude the org config directory's own `.zeppelin-allow` file, identified by resolved file path, from the entries it treats as local (editable) rows — whether that directory lies inside the scanned path or coincides with it exactly.

This exclusion identifies the org directory's own top-level allow file, not its subtree: a `.zeppelin-allow` nested elsewhere inside the org config directory is still an ordinary repo-level file, loaded and treated as a local row.

Without this exclusion, the org allow file's entries could be discovered twice: once correctly, contributing to the read-only org-level-allow-entries section (per `allow-list-mgmt-readonly-protection`), and once incorrectly, as local rows the screen treats as editable — letting `action_delete_entry` / `action_delete_selected` write a deletion straight through to the org file, which is read-only from the TUI's perspective.

When `--org-config` is not supplied, this requirement does not apply: no org directory is known, so no file is excluded on this basis.

#### Scenario: a nested org config directory's allow file is excluded from the local rows

- **GIVEN** an org config directory located inside the scanned path, containing a `.zeppelin-allow` with an entry that matches a finding
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the entry appears only in the read-only org-level-allow-entries section
- **AND** no local row in the screen has that file as its source

#### Scenario: an org config directory that coincides with the scanned path is excluded the same way

- **GIVEN** `--org-config` points at the same directory as the scanned path, which holds a `.zeppelin-allow` with an entry that matches a finding
- **WHEN** the user opens the allow-list management screen
- **THEN** the entry appears only in the read-only org-level-allow-entries section
- **AND** no local row in the screen has that file as its source

#### Scenario: an unrelated allow file nested inside the org config directory is still a local row

- **GIVEN** an org config directory containing its own `.zeppelin-allow`, and a separate `.zeppelin-allow` nested in a subdirectory of that org config directory
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the nested, unrelated allow file's entries appear as ordinary local rows, editable as usual

#### Scenario: without --org-config, no exclusion applies

- **GIVEN** a `.zeppelin-allow` file anywhere under the scanned path
- **WHEN** the user opens the allow-list management screen without `--org-config`
- **THEN** the file's entries are loaded as local rows exactly as before this requirement existed

#### Scenario: an org entry that matches no finding this scan is absent from both sections when nested

- **GIVEN** a nested or root-coincident org config directory whose `.zeppelin-allow` contains an entry that matches no finding in the current scan
- **WHEN** the user opens the allow-list management screen with `--org-config` pointing at that directory
- **THEN** the entry does not appear as a local row (excluded by this requirement)
- **AND** the entry does not appear in the org-level-allow-entries section either, because that section is populated from findings the current scan matched to an org entry, not from the org file's contents directly — the same visibility rule that already applies to a non-matching org entry when the org config directory is not nested or coincident at all
