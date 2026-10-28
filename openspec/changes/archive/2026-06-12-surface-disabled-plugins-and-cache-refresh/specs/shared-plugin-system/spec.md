# Delta: shared-plugin-system

## ADDED Requirements

### Requirement: fatal-plugin-error-contract

The system SHALL define a fatal plugin-error family in the plugin base module (`plugins/base.py`), each carrying the failing plugin's name and a human-readable message:

- `FatalPluginError` — the base class for any plugin failure that MUST abort the scan.
- `PluginInitError(FatalPluginError)` — the plugin cannot **start**: a missing model, missing/unimportable dependency, missing external binary, or any other condition that prevents the detector from beginning work.
- `PluginExecutionError(FatalPluginError)` — the plugin **started but could not complete**: an external process timed out, exited with an error status, or crashed, so the detector produced no valid result.

The scanner module SHALL re-export all three so existing `from zeppelin.scanner import PluginInitError` imports keep working, alongside `FatalPluginError` and `PluginExecutionError`.

A plugin that cannot start MUST raise `PluginInitError` from `scan()`; a plugin that started but cannot complete MUST raise `PluginExecutionError`. Returning an empty findings list from a plugin that did not actually run (either case) is a contract violation: the scanner cannot distinguish "failed and returned nothing" from "ran and found nothing", so the empty result would be cached as valid (cache poisoning) and the user would see a clean result with a detection layer silently missing — the highest-cost failure mode for a tool that gates AI-readiness.

Runtime errors on individual files are not fatal: they SHALL NOT use the fatal-error family and remain subject to the scanner's per-plugin exception handling (caught and logged, scan continues).

#### Scenario: fatal error family importable from the plugin base module

- GIVEN the zeppelin package is installed
- WHEN `FatalPluginError`, `PluginInitError`, and `PluginExecutionError` are imported from the plugins base module
- THEN the import succeeds
- AND `PluginInitError` and `PluginExecutionError` are subclasses of `FatalPluginError`
- AND `from zeppelin.scanner import PluginInitError` resolves to the same class

#### Scenario: fatal error carries the plugin name

- GIVEN a `PluginInitError` raised by plugin "presidio_pii"
- WHEN the exception is inspected
- THEN it identifies "presidio_pii" as the failing plugin
- AND its message is suitable for direct display to an end user

#### Scenario: cannot-start failure raises PluginInitError, not an empty result

- GIVEN a plugin whose initialization fails on first `scan()` call
- WHEN `scan()` is invoked
- THEN it raises `PluginInitError`
- AND it does not return an empty findings list

#### Scenario: failed-to-complete failure raises PluginExecutionError

- GIVEN a plugin that started an external process which timed out or exited with an error status
- WHEN `scan()` is invoked
- THEN it raises `PluginExecutionError` (a `FatalPluginError`)
- AND it does not return an empty findings list
