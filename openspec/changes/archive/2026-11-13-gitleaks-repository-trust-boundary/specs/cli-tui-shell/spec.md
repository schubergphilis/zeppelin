## ADDED Requirements

### Requirement: settings-trusted-layer-only-options

The Settings screen SHALL show a trusted-layer-only plugin option (`shared-config` `trusted-layer-only-options`) with its current value, marked as set by the org config or the environment only, and SHALL NOT let it be edited. Saving SHALL never write such an option to the repository `.zeppelin.toml`.

#### Scenario: gitleaks binary set by the org layer

- GIVEN the org layer sets `[plugins.gitleaks] binary`
- WHEN the user opens the gitleaks panel, selects `binary` and saves
- THEN no editor opens and the saved `.zeppelin.toml` has no `binary` key
