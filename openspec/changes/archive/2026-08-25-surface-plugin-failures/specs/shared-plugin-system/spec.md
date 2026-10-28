## ADDED Requirements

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
