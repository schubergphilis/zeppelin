## ADDED Requirements

### Requirement: plugin-public-metadata-keys

The system SHALL support an optional `public_metadata_keys` attribute on plugin classes (not part of the protocol): the set of `Finding.metadata` keys whose values the plugin allows reports to print. When absent, it SHALL be treated as empty, so that every value the plugin stores in `metadata` is withheld from every output (see `shared-data-models` / `finding-report-projection`).

#### Rule: registry accessor

The registry SHALL expose the declared set for a plugin by name without instantiating the plugin, and SHALL return an empty set for an unregistered name.

#### Rule: what a declared value may be

A plugin SHALL declare a key public only when its value can never be, or contain, a credential or personal data taken from the scanned content. The raw match, the text around it, and any string the match was parsed from SHALL NOT be stored under a declared key.

For every declared key, the value SHALL be one of: a boolean or a number computed by the plugin; a word from a fixed vocabulary; or text from the scanned content that has been *reduced at the source* to a form that cannot contain a credential — for a host, `is_plain_host` / `credential_free_host` (`shared-data-models` / `finding-report-projection`). Text copied from the scanned content as written SHALL NOT be stored under a declared key, whatever it is expected to contain.

#### Boundary: built-in declarations

The declarations of the built-in plugins, and what each value is:

| Plugin | Key | Value |
|---|---|---|
| `credential_files` | `format` | constant (`pgpass`, `docker-config`) |
| | `host_class` | classifier vocabulary |
| | `registry_key` | on the registry (INFRASTRUCTURE) finding only: `host[:port]` of the Docker `auths` key via `credential_free_host`; omitted when not certain |
| `gitleaks` | `gitleaks_rule` | the rule id from the gitleaks rule set (the finding's `rule_id`) |
| | `entropy` | number |
| | `fingerprint` | gitleaks' `[commit:]file:rule:line` — the finding's location, which every report prints anyway |
| `presidio_pii` | `entity_type`, `recognizer` | names from the Presidio configuration |
| | `presidio_score`, `hint_fired_count`, `hint_penalty_applied` | numbers |
| | `co_occurrence_applied` | boolean |
| `secrets_regex` | `scheme` | one of the detector's URI schemes |
| | `host_class` | on the host (INFRASTRUCTURE) finding only: classifier vocabulary |
| | `source_url` | on the host finding only: `scheme://host[:port]`, the host being that finding's match |
| | `source_connection_string` | on the host finding only: `Server=<plain host>` |
| | `alg`, `typ` | a known JOSE name, else the word `other` |
| | `has_exp`, `has_sub`, `has_iss`, `claim_count` | booleans and a count |
| `structured_pii` | `co_occurrence_applied`, `pii_dataset` | booleans |
| `infrastructure`, `regex_pii`, `test_plugin` | — | none (they store nothing in `metadata`) |

#### Rule: a credential finding carries no host

A credential finding carries no host. A plugin that reports a credential together with the host it belongs to SHALL emit the host as a separate INFRASTRUCTURE finding, with the host as its match, and SHALL NOT store the host, or anything derived from it, in the metadata of the `Category.SECRET` finding. Host-derived keys (`host_class`, `source_url`, `source_connection_string`, `registry_key`) appear on INFRASTRUCTURE findings only, where the host is the finding's own match and is therefore masked by the projection.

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
