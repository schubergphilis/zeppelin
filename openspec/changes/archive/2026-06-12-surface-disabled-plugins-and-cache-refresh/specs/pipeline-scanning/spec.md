# Delta: pipeline-scanning

## ADDED Requirements

### Requirement: plugin-run-metadata

The system SHALL record in `ScanResult.plugins_ran` the name of every plugin that executed, in execution order.

The system SHALL record in `ScanResult.plugins_skipped` every **default-enabled** plugin that is absent from the effective enabled set, with reason `"cli_flag"` when the name appears in `config.plugins_disabled_via_cli`, otherwise `"config"`.

The system SHALL record in `ScanResult.plugins_skipped` every name present in the effective enabled set but not found in the registry, with reason `"unknown"`. The existing warning log for unknown names is unchanged.

The system SHALL NOT record opt-in plugins (`default_enabled=False`) that were simply never enabled — absence of an opt-in is not a degradation signal.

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
- WHEN the scan completes
- THEN `plugins_skipped` is empty
- AND `plugins_ran` lists all default-enabled plugins in execution order

## MODIFIED Requirements

### Requirement: sequential-execution

The system SHALL execute each loaded plugin in order against the scan context.

The system SHALL aggregate findings from all plugins into a single result.

The system SHALL catch and log exceptions from individual plugins without aborting the scan, with one exception: the system SHALL re-raise `FatalPluginError` (its subclasses `PluginInitError` and `PluginExecutionError`) so that it propagates out of `Scanner.scan()`. Under the fatal-plugin-error contract a configured plugin that cannot start or cannot complete must fail the scan loudly — swallowing the error in the per-plugin handler would silently degrade detection coverage.

Plugins execute sequentially and their findings are aggregated. Per-file runtime scan errors degrade quietly; a `FatalPluginError` (cannot-start or failed-to-complete) is fatal.

#### Scenario: full pipeline produces findings from plugins

- GIVEN a scan root with files containing detectable content
- AND configuration with `plugins_enabled=["test_plugin"]`
- WHEN the scan completes
- THEN the result contains findings from the test_plugin
- AND deduplication has been applied (duplicate findings removed)

#### Scenario: runtime plugin exception does not abort the scan

- GIVEN a plugin whose `scan()` raises a runtime exception
- AND another plugin that runs normally
- WHEN the scan completes
- THEN the result contains the healthy plugin's findings
- AND the failure is logged

#### Scenario: PluginInitError aborts the scan

- GIVEN a plugin whose `scan()` raises `PluginInitError`
- WHEN `Scanner.scan()` is called
- THEN `PluginInitError` propagates to the caller
- AND no scan result is produced

#### Scenario: PluginExecutionError aborts the scan

- GIVEN a plugin whose `scan()` raises `PluginExecutionError`
- WHEN `Scanner.scan()` is called
- THEN `PluginExecutionError` propagates to the caller
- AND no scan result is produced
