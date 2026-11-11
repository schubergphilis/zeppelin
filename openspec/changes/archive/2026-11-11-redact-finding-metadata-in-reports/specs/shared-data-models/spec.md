## ADDED Requirements

### Requirement: finding-report-projection

A Finding carries three pieces of plugin-supplied text: `match`, `description` and `metadata`. `match` is printed only in its redacted form (see `redacted-match-display`). The system SHALL provide a report projection for the other two, and every surface that prints a finding SHALL print the projection, never the raw field. `Finding.metadata` itself SHALL be left unchanged by the projection: the pipeline reads flags from it and the scan cache stores it.

#### Rule: default-deny by key

The metadata projection SHALL be default-deny:

- A metadata key SHALL be printed with its value only when the key is declared public, either by the plugin that produced the finding (see `shared-plugin-system` / `plugin-public-metadata-keys`) or by the pipeline for the keys the pipeline itself writes during context adjustment (`boost_reason`, `co_occurrence_applied`, `confidence_boost`, `confidence_lowered`, `file_type`, `file_type_adjustment`, `file_type_context`, `lowering_reason`, `pii_dataset`, `test_context`).
- Any other entry SHALL be printed as `"[redacted-key-N]": "[redacted]"`, whatever its type: neither its value nor its name, because an undeclared name is as untrusted as its value. `N` counts the withheld keys of the finding from 1, in insertion order, so each withheld key remains visible as one entry.
- A finding whose plugin is not registered, or declares no public keys, SHALL expose pipeline keys only.
- `co_occurrence_applied` and `pii_dataset` are flags that plugins and the pipeline both write. They SHALL be printed only while their value is a boolean; any other value SHALL be withheld like an undeclared key.
- The other pipeline keys are reserved for the pipeline. The scanner SHALL discard whatever a plugin stored under them — on fresh findings and on findings replayed from the cache — before any pipeline pass writes them, so that a value printed under a reserved key was written by the pipeline.

#### Rule: scrub of declared values and descriptions

The value of a declared key, and the description, SHALL additionally be scrubbed before printing:

- every occurrence of the finding's own raw match SHALL be replaced by the redacted match, for a match of any length and a finding of any category;
- in every URL-shaped token (`scheme://...`), the userinfo — everything between `://` and the last `@` of the token — and everything from the first `?` or `#` SHALL be replaced by `***`.

Scrubbing SHALL recurse into lists and mappings (including mapping keys). Booleans, numbers and null under a declared key SHALL be emitted unchanged. A value that is not a JSON scalar or container SHALL be converted to text and scrubbed as a string.

#### Known limits: the scrub is a safety net

The projection exists because a value derived from the raw match — the connection URL a host was parsed from, for instance — printed next to a masked match defeats the masking. Declaring a key public states what a plugin intends to store there; the scrub covers the two ways that intent is most easily broken (copying the match, keeping a credentialed URL).

The scrub is a safety net with known limits, not a secret detector. Under a declared key, and in the description, the following ARE printed: a credential that is neither the finding's own match nor in a URL credential position (another secret, a `key=value` pair, a scheme-less `user:password@host`, a token in a URL path); a transformed copy of the match (different letter case, percent- or base64-encoded, split across values); a URL whose password contains whitespace or a quote; and the keys of a mapping stored as a value. The first line of defence is therefore that a plugin stores no scanned text under a declared key without first reducing it to something that cannot contain a credential (see `shared-plugin-system` / `plugin-public-metadata-keys`), which is why the set of declared keys is small and reviewed.

#### Rule: host-certainty helpers

The system SHALL provide two helpers for deciding whether a host taken from scanned text is certain. `is_plain_host(text)` SHALL be true only for a bare host name (letters, digits, `_`, `-`, `.`) or an IP literal. `credential_free_host(location)` SHALL reduce a URL, or a scheme-less `[user[:password]@]host[:port][/path]` string, to `host[:port]`, taking the host after the last `@` of the authority, and SHALL return nothing when the host is not certain: when an `@` follows the authority (in the path, query or fragment), when the host is not a plain host or a bracketed IPv6 literal (an IPv6 literal without brackets cannot be told from `host:port`; a zone id is free text), or when the port is not a number between 0 and 65535. The helpers answer one question — is the host of this location certain? — and their result is not for storing: a host is reported as the match of an INFRASTRUCTURE finding and stored nowhere else (`shared-plugin-system` / `plugin-public-metadata-keys`). `credential_free_host` sees only the string it is given; a caller that cut that string out of a larger text SHALL also make sure the cut did not fall inside the userinfo (`plugins-secrets-regex` / `connection-string-metadata`).

#### Scenario: undeclared key is withheld

- GIVEN a finding from a plugin that declares no public metadata keys, with metadata {"raw_line": "PASSWORD=An0therSyntheticPw9"}
- WHEN the metadata projection is built
- THEN the result is {"[redacted-key-1]": "[redacted]"}

#### Scenario: undeclared key name is not printed

- GIVEN a finding with metadata {"note": "ok", "An0therSyntheticPw9": true, "raw": "x"} whose plugin declares only "note"
- WHEN the metadata projection is built
- THEN the result is {"note": "ok", "[redacted-key-1]": "[redacted]", "[redacted-key-2]": "[redacted]"}

#### Scenario: pipeline flag carrying a string is withheld

- GIVEN a finding with metadata {"pii_dataset": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN the result is {"[redacted-key-1]": "[redacted]"}

#### Scenario: plugin value under a reserved pipeline key is discarded

- GIVEN a plugin that returns a finding with metadata {"boost_reason": "plugin wrote Zq8SyntheticPw3x", "note": "kept"}
- WHEN the scanner takes the finding into the pipeline
- THEN the finding's metadata no longer contains the plugin's `boost_reason`
- AND "note" is unchanged

#### Scenario: host cannot be determined from an ambiguous location

- GIVEN the location "mongodb://svc_app:Zq8Synthetic@MidSynthFragment/Pw3x@db-01.corp.exampleco.internal:27017/app", or the same with "#" or "?" in place of the "/"
- WHEN it is reduced with credential_free_host
- THEN the result is nothing (not "midsynthfragment", which is a piece of the password)

#### Scenario: IPv6 literal without brackets is not a certain host

- GIVEN a location whose host is an IPv6 literal written without brackets, with or without a trailing port-like group
- WHEN it is reduced with credential_free_host
- THEN the result is nothing
- AND for the same literal in brackets, followed by ":5432", the result is the bracketed literal and the port

#### Scenario: scheme-less location with credentials is reduced to its host

- GIVEN the location "svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5000"
- WHEN it is reduced with credential_free_host
- THEN the result is "db-01.corp.exampleco.internal:5000"

#### Scenario: declared key holding the raw match is masked

- GIVEN a finding with match "Zq8SyntheticPw3x" whose plugin declares the key "note" public, with metadata {"note": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN the result is {"note": "Zq8S************"}

#### Scenario: credentialed URL under a declared key is scrubbed

- GIVEN an INFRASTRUCTURE finding whose match is a different host, and a declared key holding "postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal/app?sslmode=require"
- WHEN the metadata projection is built
- THEN the value is "postgres://***@db-01.corp.exampleco.internal/app?***"

#### Scenario: password containing reserved characters leaves no fragment

- GIVEN a declared key holding "mongodb://svc_app:Zq8Synthetic@MidSynthFragment/Pw3x@db-01.corp.exampleco.internal:27017/app"
- WHEN the metadata projection is built
- THEN the value is "mongodb://***@db-01.corp.exampleco.internal:27017/app"

#### Scenario: pipeline keys are public for every plugin

- GIVEN a finding from an unregistered plugin with metadata {"test_context": true, "confidence_boost": 0.24, "internal": "x"}
- WHEN the metadata projection is built
- THEN the result is {"test_context": true, "confidence_boost": 0.24, "[redacted-key-1]": "[redacted]"}

#### Scenario: description embedding the match is masked

- GIVEN a finding with match "Zq8SyntheticPw3x" and description "Found password Zq8SyntheticPw3x in config"
- WHEN the description projection is built
- THEN the result is "Found password Zq8S************ in config"

#### Scenario: nested values are scrubbed

- GIVEN a declared key holding {"values": ["Zq8SyntheticPw3x", 3, true]} on a finding with match "Zq8SyntheticPw3x"
- WHEN the metadata projection is built
- THEN the value is {"values": ["Zq8S************", 3, true]}

#### Scenario: the finding's own metadata is not modified

- GIVEN a finding with metadata {"raw": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN Finding.metadata still equals {"raw": "Zq8SyntheticPw3x"}
