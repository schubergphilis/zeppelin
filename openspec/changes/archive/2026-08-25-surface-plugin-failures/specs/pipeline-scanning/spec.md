## MODIFIED Requirements

### Requirement: plugin-run-metadata

The system SHALL record in `ScanResult.plugins_ran` the name of every plugin that executed, in execution order.

The system SHALL record in `ScanResult.plugins_skipped` every **default-enabled** plugin that is absent from the effective enabled set, with reason `"cli_flag"` when the name appears in `config.plugins_disabled_via_cli`, otherwise `"config"`.

The system SHALL record in `ScanResult.plugins_skipped` every name present in the effective enabled set but not found in the registry, with reason `"unknown"`. The existing warning log for unknown names is unchanged.

The system SHALL record in `ScanResult.plugins_skipped`, with reason `"unknown"`, every plugin module that failed to import — regardless of whether `plugins_enabled` is set, and regardless of whether that module's name appears in `plugins_enabled` at all. The recorded `name` is the module's filename. A module that fails to import never runs the code that would tell the registry its intended `default_enabled` value, so it cannot be treated as a normal opt-in absence and is reported unconditionally instead. A name already recorded by the two rules above SHALL NOT be recorded a second time.

The system SHALL NOT record opt-in plugins (`default_enabled=False`) that were simply never enabled — absence of an opt-in is not a degradation signal. This exclusion does not extend to a failed-import module: an opt-in plugin whose module fails to import is still recorded as `"unknown"`, because import failure is a broken state, not a normal opt-in absence.

`config.plugins_disabled_via_cli` is a programmatic-only `ZeppelinConfig` field (default empty list): it SHALL NOT be loadable from configuration files; the CLI populates it while applying `--disable-plugin` overrides, giving the scanner disable provenance without an API change.

#### Scenario: disabled default plugin is recorded with config reason

- GIVEN configuration with `plugins_enabled` set to a list that omits default-enabled plugin "presidio_pii"
- AND `plugins_disabled_via_cli` is empty
- WHEN the scan completes
- THEN `plugins_skipped` contains `("presidio_pii", "config")`
- AND "presidio_pii" is not in `plugins_ran`

#### Scenario: CLI-disabled plugin is recorded with cli_flag reason

- GIVEN configuration where "gitleaks" was removed from the enabled set and `plugins_disabled_via_cli` contains "gitleaks"
- WHEN the scan completes
- THEN `plugins_skipped` contains `("gitleaks", "cli_flag")`

#### Scenario: unknown plugin name is recorded

- GIVEN configuration with `plugins_enabled=["presidio-pii"]` (a typo for "presidio_pii")
- WHEN the scan completes
- THEN `plugins_skipped` contains `("presidio-pii", "unknown")`
- AND `plugins_skipped` also contains every default-enabled plugin absent from the enabled set, each with reason `"config"`

#### Scenario: nothing skipped on a default scan

- GIVEN configuration with `plugins_enabled` not set
- AND every plugin module imports successfully
- WHEN the scan completes
- THEN `plugins_skipped` is empty
- AND `plugins_ran` lists all default-enabled plugins in execution order

#### Scenario: a module that fails to import is recorded on the default path

- GIVEN configuration with `plugins_enabled` not set
- AND a default-enabled plugin's module raises an exception on import
- WHEN the scan completes
- THEN `plugins_skipped` contains an entry naming that module with reason `"unknown"`

#### Scenario: a module that fails to import is recorded even when not named in the enabled set

- GIVEN configuration with `plugins_enabled` set to a list that does not mention a plugin whose module fails to import
- WHEN the scan completes
- THEN `plugins_skipped` contains an entry naming that module with reason `"unknown"`

#### Scenario: a failed-import module named in the enabled set is recorded only once

- GIVEN configuration with `plugins_enabled` naming a plugin whose module fails to import
- WHEN the scan completes
- THEN `plugins_skipped` contains exactly one entry for that name, with reason `"unknown"`
