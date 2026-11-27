# Plugin System

## Purpose

Provides the plugin interface, registry, and auto-discovery mechanism that allows scanner plugins to be developed independently and composed into the scanning pipeline. The plugin protocol defines the contract every scanner must satisfy. The registry manages plugin lifecycle (registration, instantiation, default selection). Auto-discovery imports plugin modules at startup so they self-register.

## Requirements

### Requirement: scanner-plugin-protocol

The system SHALL define a runtime-checkable protocol for scanner plugins requiring the following attributes and methods:

- **name** (str): unique plugin identifier
- **version** (str): semver string
- **categories** (list of Category): what the plugin detects
- **scan(context) -> list of Finding**: perform scanning against the given context
- **configure(config) -> None**: apply plugin-specific configuration

Any object satisfying this structural interface SHALL be recognized as a valid plugin, regardless of inheritance.

#### Scenario: conforming class is recognized as a plugin

- GIVEN a class with name, version, categories attributes and scan, configure methods matching the protocol signatures
- WHEN checked against the plugin protocol using isinstance
- THEN it is recognized as a valid plugin

#### Scenario: class missing scan method is not a plugin

- GIVEN a class with name, version, categories, and configure but no scan method
- WHEN checked against the plugin protocol using isinstance
- THEN it is NOT recognized as a valid plugin

#### Scenario: class missing configure method is not a plugin

- GIVEN a class with name, version, categories, and scan but no configure method
- WHEN checked against the plugin protocol using isinstance
- THEN it is NOT recognized as a valid plugin

#### Scenario: class missing name attribute is not a plugin

- GIVEN a class with version, categories, scan, and configure but no name attribute
- WHEN checked against the plugin protocol using isinstance
- THEN it is NOT recognized as a valid plugin

### Requirement: plugin-registry-register

The system SHALL provide a registry that accepts plugin classes for registration. Registration SHALL use the class-level name attribute as the registry key (not an instance attribute). Registration SHALL support both direct invocation and decorator syntax. Registration SHALL accept a default_enabled flag (defaulting to True) controlling whether the plugin is included in the default set.

#### Scenario: register reads name from class attribute

- GIVEN a plugin class with name="my_plugin"
- WHEN registered with the registry
- THEN "my_plugin" appears in the registry's available list

#### Scenario: register as decorator returns class unchanged

- GIVEN a class decorated with the registry's register method
- WHEN the decorated class is inspected
- THEN it is the same class object (not wrapped)

#### Scenario: register with default_enabled=False

- GIVEN a plugin class registered with default_enabled=False
- WHEN the default plugin list is queried
- THEN that plugin is NOT included

#### Scenario: register with default_enabled=True (default)

- GIVEN a plugin class registered without specifying default_enabled
- WHEN the default plugin list is queried
- THEN that plugin IS included

### Requirement: plugin-registry-get

The system SHALL instantiate a registered plugin by name, returning a new instance on each call. The system SHALL return None for unregistered names.

#### Scenario: get returns a new instance

- GIVEN a plugin "alpha" is registered
- WHEN get("alpha") is called
- THEN a new instance of the alpha plugin class is returned with name "alpha"

#### Scenario: get returns None for unknown plugin

- GIVEN no plugin named "nonexistent" is registered
- WHEN get("nonexistent") is called
- THEN None is returned

#### Scenario: get returns distinct instances on repeated calls

- GIVEN a plugin "alpha" is registered
- WHEN get("alpha") is called twice
- THEN the two returned instances are distinct objects (not the same reference)

### Requirement: plugin-registry-get-all

The system SHALL provide a method to instantiate all registered plugins regardless of their default_enabled status.

#### Scenario: get_all includes both default and non-default plugins

- GIVEN plugins "alpha" (default) and "beta" (non-default) are registered
- WHEN get_all is called
- THEN instances of both "alpha" and "beta" are returned

#### Scenario: get_all on empty registry returns empty list

- GIVEN an empty registry
- WHEN get_all is called
- THEN an empty list is returned

### Requirement: plugin-registry-get-default

The system SHALL provide a method to instantiate only plugins registered with default_enabled=True.

#### Scenario: get_default excludes non-default plugins

- GIVEN plugins "alpha" (default) and "beta" (non-default) are registered
- WHEN get_default is called
- THEN only an instance of "alpha" is returned

#### Scenario: get_default on registry with no default plugins returns empty list

- GIVEN only non-default plugins are registered
- WHEN get_default is called
- THEN an empty list is returned

### Requirement: plugin-registry-available

The system SHALL expose a list of all registered plugin names.

#### Scenario: available lists all registered names

- GIVEN plugins "alpha" and "beta" are registered
- WHEN available is queried
- THEN both "alpha" and "beta" appear in the list

#### Scenario: available on empty registry returns empty list

- GIVEN an empty registry
- WHEN available is queried
- THEN the result is an empty list

### Requirement: plugin-registry-default-names

The system SHALL expose a list of names for only the default-enabled plugins.

#### Scenario: default_names excludes non-default plugins

- GIVEN plugins "alpha" (default) and "beta" (non-default) are registered
- WHEN default_names is queried
- THEN only "alpha" appears

#### Scenario: default_names on empty registry returns empty list

- GIVEN an empty registry
- WHEN default_names is queried
- THEN the result is an empty list

### Requirement: plugin-registry-unregistered-modules

The system SHALL expose the set of module names in the plugins package that did not result in a registered plugin — including a module that raised an error on import (see `auto-discovery`) — so callers can distinguish "no plugin module exists by this name" from "a plugin module exists but failed to register." The base module SHALL be excluded, matching auto-discovery's own exclusion.

#### Scenario: empty when every module registers

- GIVEN every module in the plugins package registers at least one plugin
- WHEN unregistered modules are queried
- THEN the result is empty

#### Scenario: a module that failed to import is reported

- GIVEN one plugin module raised an error on import and never registered
- WHEN unregistered modules are queried
- THEN that module's name appears in the result

#### Scenario: the base module is never reported

- GIVEN the plugins package contains the "base" module
- WHEN unregistered modules are queried
- THEN "base" does not appear in the result

### Requirement: plugin-registry-metadata

The system SHALL provide a method to retrieve plugin metadata (name, version, categories) without instantiating the plugin. The system SHALL return None for unregistered names.

#### Scenario: get_metadata returns class-level attributes

- GIVEN a plugin "alpha" with version "1.0.0" and categories [PII] is registered
- WHEN get_metadata("alpha") is called
- THEN a dictionary with name="alpha", version="1.0.0", and categories=[PII] is returned

#### Scenario: get_metadata for unknown plugin returns None

- GIVEN no plugin named "nonexistent" is registered
- WHEN get_metadata("nonexistent") is called
- THEN None is returned

### Requirement: plugin-registry-schema

The system SHALL provide a method to retrieve the config schema for a plugin. If the plugin class implements a config_schema classmethod, its return value SHALL be used. If the plugin has no config_schema, an empty list SHALL be returned. For unregistered names, an empty list SHALL be returned.

#### Scenario: get_schema returns config options for plugin with schema

- GIVEN a plugin "alpha" whose class implements config_schema returning a list of config options
- WHEN get_schema("alpha") is called
- THEN the list of config options is returned

#### Scenario: get_schema returns empty list for plugin without schema

- GIVEN a plugin "beta" whose class does NOT implement config_schema
- WHEN get_schema("beta") is called
- THEN an empty list is returned

#### Scenario: get_schema returns empty list for unknown plugin

- GIVEN no plugin named "nonexistent" is registered
- WHEN get_schema("nonexistent") is called
- THEN an empty list is returned

### Requirement: plugin-registry-is-default-enabled

The system SHALL provide a method to check whether a specific plugin is default-enabled. For unregistered names, the result SHALL be False.

#### Scenario: is_default_enabled for default plugin

- GIVEN a plugin "alpha" registered with default_enabled=True
- WHEN is_default_enabled("alpha") is called
- THEN True is returned

#### Scenario: is_default_enabled for non-default plugin

- GIVEN a plugin "beta" registered with default_enabled=False
- WHEN is_default_enabled("beta") is called
- THEN False is returned

#### Scenario: is_default_enabled for unknown plugin

- GIVEN no plugin named "nonexistent" is registered
- WHEN is_default_enabled("nonexistent") is called
- THEN False is returned

### Requirement: auto-discovery

The system SHALL automatically discover and import plugin modules from the plugins package. Discovery SHALL skip the base module. Discovery SHALL be safe to call multiple times (re-import is a no-op). A broken plugin module SHALL NOT prevent other plugins from loading. A broken plugin module SHALL produce a warning log with exception details.

#### Scenario: discovery registers known plugins

- GIVEN the plugins package contains valid plugin modules
- WHEN discover_plugins is called
- THEN the plugins from those modules appear in the global registry

#### Scenario: discovery skips base module

- GIVEN the plugins package contains a "base" module
- WHEN discover_plugins is called
- THEN "base" is not treated as a plugin module

#### Scenario: broken plugin does not prevent others from loading

- GIVEN one plugin module raises an error on import
- AND other plugin modules are valid
- WHEN discover_plugins is called
- THEN the valid plugins are still registered

#### Scenario: broken plugin logs a warning

- GIVEN one plugin module raises an error on import
- WHEN discover_plugins is called
- THEN a warning is logged mentioning the broken module name with exception details

### Requirement: config-option-dataclass

The system SHALL define an immutable dataclass for plugin configuration metadata with the following fields: key (str), type (literal set of allowed type names), default (any), description (str), min (optional numeric), max (optional numeric), choices (optional list of str), section (optional str defaulting to empty). The dataclass SHALL be immutable (frozen).

#### Scenario: config option with all fields

- GIVEN a config option created with key, type, default, description, min, max, choices, and section
- WHEN its fields are inspected
- THEN all fields match the provided values

#### Scenario: config option with defaults

- GIVEN a config option created with only key, type, default, and description
- WHEN min, max, choices, and section are inspected
- THEN min is None, max is None, choices is None, and section is empty string

#### Scenario: config option is immutable

- GIVEN a config option instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

### Requirement: supports-cache-opt-out

The system SHALL support an optional supports_cache attribute on plugin classes (not part of the protocol). When absent, the attribute SHALL default to True when checked via getattr. Plugins that set supports_cache=False indicate they cannot be cached per-file.

#### Scenario: plugin without supports_cache defaults to True

- GIVEN a plugin instance without a supports_cache attribute
- WHEN getattr(plugin, "supports_cache", True) is evaluated
- THEN the result is True

#### Scenario: plugin with supports_cache=False

- GIVEN a plugin instance with supports_cache=False
- WHEN getattr(plugin, "supports_cache", True) is evaluated
- THEN the result is False

### Requirement: global-registry

The system SHALL provide a single global registry instance that plugins register with on import. This global registry is the same instance used by auto-discovery and the scanning pipeline.

#### Scenario: plugins register with the global registry on import

- GIVEN a plugin module that calls registry.register at module level
- WHEN the module is imported
- THEN the plugin appears in the global registry's available list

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

### Requirement: plugin-public-metadata-keys

The system SHALL support an optional `public_metadata_keys` attribute on plugin classes (not part of the protocol): the set of `Finding.metadata` keys whose values the plugin allows reports to print. When absent, it SHALL be treated as empty, so that every value the plugin stores in `metadata` is withheld from every output (see `shared-data-models` / `finding-report-projection`).

#### Rule: registry accessor

The registry SHALL expose the declared set for a plugin by name without instantiating the plugin, and SHALL return an empty set for an unregistered name.

#### Rule: what a declared value may be

A plugin SHALL declare a key public only when its value can never be, or contain, a credential or personal data taken from the scanned content. The raw match, the text around it, and any string the match was parsed from SHALL NOT be stored under a declared key.

For every declared key, the value SHALL be one of: a boolean or a number computed by the plugin; a word from a fixed vocabulary; or text from the scanned content that has been *reduced at the source* to a form that cannot contain a credential. Text copied from the scanned content as written SHALL NOT be stored under a declared key, whatever it is expected to contain.

#### Boundary: built-in declarations

The declarations of the built-in plugins, and what each value is:

| Plugin | Key | Value |
|---|---|---|
| `credential_files` | `format` | constant (`pgpass`, `docker-config`, `netrc`) |
| | `host_class` | classifier vocabulary |
| `gitleaks` | `gitleaks_rule` | the rule id from the gitleaks rule set (the finding's `rule_id`) |
| | `entropy` | number |
| | `fingerprint` | gitleaks' `[commit:]file:rule:line` — the finding's location, which every report prints anyway |
| | `file_attribution` | constant (`ambiguous-file-name`); only on a finding reported under a file name that several files share (`plugins-gitleaks` / `lossy-name-ambiguous-flag`) |
| | `file_attribution_candidates` | on the same finding: the printable names of the in-scope files it is reported against — locations, each printed as the file path of one of those findings |
| | `suppress_placeholder_values` | boolean `true`; only on a finding the placeholder list suppressed (`plugins-gitleaks` / `placeholder-suppression`) |
| `presidio_pii` | `entity_type`, `recognizer` | names from the Presidio configuration |
| | `presidio_score`, `hint_fired_count`, `hint_penalty_applied` | numbers |
| | `co_occurrence_applied` | boolean |
| `secrets_regex` | `scheme` | one of the detector's URI schemes |
| | `host_class` | on the host (INFRASTRUCTURE) finding only: classifier vocabulary; only for a certain host |
| | `alg`, `typ` | a known JOSE name, else the word `other` |
| | `has_exp`, `has_sub`, `has_iss`, `claim_count` | booleans and a count |
| `structured_pii` | `co_occurrence_applied`, `pii_dataset` | booleans |
| | `false_positive_hints` | boolean `true`; only on a finding a false-positive hint suppressed (`plugins-structured-pii` / `false-positive-hints-suppression`) |
| `infrastructure`, `regex_pii`, `test_plugin` | — | none (they store nothing in `metadata`) |

#### Rule: suppression-list flags

A suppression list is a plugin option whose entries make the plugin set a finding aside because of its value. The suppression lists of the built-in plugins are `gitleaks` `suppress_placeholder_values` and `structured_pii` `false_positive_hints`. A plugin SHALL return a finding that such a list matches instead of discarding it, with the boolean `true` in its metadata under the option's key, and SHALL declare that key public. The key SHALL NOT be set on any other finding. The pipeline reports a finding marked this way as suppressed (`confidence-determines-trust` in `pipeline-classification`).

#### Rule: a host is the match of an INFRASTRUCTURE finding, and nothing else

A host is reported as the match of an INFRASTRUCTURE finding and stored nowhere else. A plugin that reports a credential together with the host it belongs to SHALL emit the host as a separate INFRASTRUCTURE finding, with the host as its match. It SHALL NOT store the host, or anything derived from it, in the metadata of the `Category.SECRET` finding, and it SHALL NOT store anything positional — the host, a port, a source URL, a connection string, a registry key — in the metadata of the INFRASTRUCTURE finding either. The only host-derived key is `host_class`, a word from a fixed vocabulary, on INFRASTRUCTURE findings.

#### Scenario: plugin without the attribute declares nothing

- GIVEN a registered plugin class without a public_metadata_keys attribute
- WHEN the registry is asked for its public metadata keys
- THEN the result is an empty set

#### Scenario: declared keys are returned without instantiating

- GIVEN a registered plugin class with public_metadata_keys = {"note", "score"}
- WHEN the registry is asked for its public metadata keys
- THEN the result is {"note", "score"} and the plugin class was not instantiated

#### Scenario: unknown plugin declares nothing

- GIVEN no plugin registered under the name "nonexistent"
- WHEN the registry is asked for the public metadata keys of "nonexistent"
- THEN the result is an empty set

#### Scenario: suppression-list keys are declared public

- GIVEN the built-in plugins `gitleaks` and `structured_pii`
- WHEN the registry is asked for their public metadata keys
- THEN the result for `gitleaks` holds `suppress_placeholder_values` and the result for `structured_pii` holds `false_positive_hints`
