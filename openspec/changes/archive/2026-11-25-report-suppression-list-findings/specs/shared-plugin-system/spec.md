## MODIFIED Requirements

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
