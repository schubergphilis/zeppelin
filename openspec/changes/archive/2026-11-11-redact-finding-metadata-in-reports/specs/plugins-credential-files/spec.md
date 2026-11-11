## MODIFIED Requirements

### Requirement: pgpass-detection

The system SHALL parse .pgpass lines with exactly 5 colon-delimited fields, respecting `\:` escape sequences as literal colons.

The system SHALL emit a SECRET finding with rule_id "pgpass-password", category SECRET, severity CRITICAL, confidence 0.95 for the password field.

The system SHALL emit an INFRASTRUCTURE finding with rule_id "pgpass-host", category INFRASTRUCTURE, severity LOW for the host field, with confidence determined by the host classification tier.

The system SHALL set line_number on findings to the 1-based line number of the source line.

The system SHALL include `format` and nothing else in the SECRET finding metadata, and `host_class` and `format` in the INFRASTRUCTURE finding metadata. A credential finding carries no host: the host field is reported by the pgpass-host finding, as its match, which every report masks.

The system SHALL skip comment lines (starting with `#`) and blank lines without producing findings.

The system SHALL skip lines with fewer or more than 5 logical fields without error.

The system SHALL set the plugin name to "credential_files" on all findings.

Parses .pgpass files line by line. Each non-comment, non-blank line must have exactly 5 colon-delimited fields (host:port:database:user:password). Field splitting respects `\:` escape sequences, which produce a literal colon in the parsed field value. Lines with fewer or more than 5 logical fields are silently skipped. Comment lines (starting with `#`) and blank/whitespace-only lines are skipped.

Field 5 (password) produces a SECRET finding at confidence 0.95. The format is unambiguous: the filename and 5-field colon-delimited structure are specific to PostgreSQL, so the only uncertainty is whether the file is actively used, which is not the tool's concern.

Field 1 (host) produces an INFRASTRUCTURE finding with confidence delegated to `net_classify.classify_host()` and mapped through host classification tiers: PRIVATE 0.95, INTERNAL 0.90, PUBLIC 0.70. Hosts classified as LOCALHOST or UNKNOWN produce no infrastructure finding. Wildcard host (`*`) is suppressed.

#### Scenario: standard .pgpass entry produces dual findings

- GIVEN a .pgpass file containing "db-prod.internal:5432:appdb:appuser:Str0ng!Pass#1"
- WHEN the plugin scans the file
- THEN a SECRET finding with rule_id "pgpass-password", match "Str0ng!Pass#1", confidence 0.95 is produced
- AND an INFRASTRUCTURE finding with rule_id "pgpass-host", match "db-prod.internal" is produced

#### Scenario: escaped colon in host field

- GIVEN a .pgpass line "host\:alias:5432:mydb:appuser:Str0ng!Pass#1"
- WHEN the plugin scans the file
- THEN the host field is parsed as "host:alias"
- AND a SECRET finding with match "Str0ng!Pass#1" is produced

#### Scenario: escaped colon in password field

- GIVEN a .pgpass line "10.2.3.4:5432:mydb:appuser:p4ss\:w0rd"
- WHEN the plugin scans the file
- THEN a SECRET finding with match "p4ss:w0rd" is produced (literal colon in password)

#### Scenario: comment and blank lines skipped

- GIVEN a .pgpass file with "# comment", blank lines, and one data line
- WHEN the plugin scans the file
- THEN only findings from the data line are produced
- AND line_number reflects the actual line position (not a count of data lines)

#### Scenario: malformed lines skipped

- GIVEN a .pgpass file with lines having 3, 4, and 6 fields
- WHEN the plugin scans the file
- THEN no findings are produced and no errors are raised

#### Scenario: host confidence tiers

- GIVEN a .pgpass entry with host "10.2.3.4" (RFC 1918 private)
- WHEN the plugin scans the file
- THEN the pgpass-host finding has confidence 0.95
- GIVEN a .pgpass entry with host "db-prod.internal" (internal suffix)
- WHEN the plugin scans the file
- THEN the pgpass-host finding has confidence 0.90
- GIVEN a .pgpass entry with host "93.184.216.34" (public IP)
- WHEN the plugin scans the file
- THEN the pgpass-host finding has confidence 0.70

#### Scenario: localhost host produces no infrastructure finding

- GIVEN a .pgpass entry with host "localhost"
- WHEN the plugin scans the file
- THEN no pgpass-host finding is produced (LOCALHOST class has no confidence mapping)
- AND the pgpass-password SECRET finding is still produced

#### Boundary: field count validation

- True positive: exactly 5 fields (host:port:db:user:pass)
- True negative: 3 fields, 4 fields, 6 fields -- all silently skipped

### Requirement: docker-config-detection

The system SHALL decode the base64 "auth" value and split on the first colon to extract user and password.

The system SHALL emit a SECRET finding with rule_id "docker-auth-password", category SECRET, severity CRITICAL, confidence 0.90 for the decoded password.

The system SHALL emit an INFRASTRUCTURE finding with rule_id "docker-auth-registry", category INFRASTRUCTURE, severity LOW for the registry hostname, with confidence from the Docker host tier mapping.

The system SHALL set line_number to None on all Docker config findings (JSON has no meaningful line number).

The system SHALL include `format` and nothing else in the SECRET finding metadata, and `host_class`, `registry_key` and `format` in the INFRASTRUCTURE finding metadata. A credential finding carries no host: the registry is reported by the docker-auth-registry finding, as its match, which every report masks. Metadata is printed in reports and the `auths` key is scanned text that can carry credentials (`user:password@host`, with or without a scheme, or a token in its path or query), so `registry_key` SHALL be the key's `host[:port]` as reduced by `credential_free_host` (`shared-data-models` / `finding-report-projection`), never the key as written, and SHALL be omitted when the host is not certain. Which findings are emitted, their match and their confidence do not depend on this.

The system SHALL strip protocol prefixes ("https://", "http://"), path components, and port suffixes from the registry key before classifying the hostname.

The system SHALL set the plugin name to "credential_files" on all findings.

Parses .docker/config.json files. Expects a JSON object with an "auths" key whose value is a dict mapping registry hostnames to objects containing an "auth" key with a base64-encoded "user:password" string. Decodes the base64 auth value, splits on the first colon to extract user and password.

The password produces a SECRET finding at confidence 0.90. Slightly lower than .pgpass because we must verify the base64 decodes and contains a colon; a malformed value could indicate a non-Docker config.json.

The registry hostname produces an INFRASTRUCTURE finding with confidence from the Docker host tiers: PRIVATE 0.85, INTERNAL 0.85, PUBLIC 0.65. Public registries (docker.io, ghcr.io) are common defaults with low information value, hence 0.65. The plugin strips protocol prefixes (e.g., "https://index.docker.io/v1/" becomes "index.docker.io"), path components, and port suffixes from the registry key before classification.

#### Scenario: single registry with valid auth produces dual findings

- GIVEN a .docker/config.json with auths containing "ghcr.io" with base64-encoded "user:Str0ng!Pass#1"
- WHEN the plugin scans the file
- THEN a SECRET finding with rule_id "docker-auth-password", match "Str0ng!Pass#1", confidence 0.90 is produced
- AND an INFRASTRUCTURE finding with rule_id "docker-auth-registry", match "ghcr.io" is produced

#### Scenario: multiple registries produce findings for each

- GIVEN a .docker/config.json with two registry entries, each with valid base64 auth
- WHEN the plugin scans the file
- THEN two SECRET findings and two INFRASTRUCTURE findings are produced

#### Scenario: URL-style registry key is stripped to hostname

- GIVEN a .docker/config.json with registry key "https://index.docker.io/v1/"
- WHEN the plugin scans the file
- THEN the INFRASTRUCTURE finding match is "index.docker.io" (not the full URL)

#### Scenario: registry key with port is stripped

- GIVEN a .docker/config.json with registry key "registry.internal.corp:5000"
- WHEN the plugin scans the file
- THEN the INFRASTRUCTURE finding match is "registry.internal.corp" (port stripped)

#### Scenario: Docker host confidence tiers

- GIVEN a .docker/config.json with registry "registry.internal.corp" (internal suffix)
- WHEN the plugin scans the file
- THEN the docker-auth-registry finding has confidence 0.85
- GIVEN a .docker/config.json with registry "ghcr.io" (public)
- WHEN the plugin scans the file
- THEN the docker-auth-registry finding has confidence 0.65

#### Boundary: metadata completeness

- SECRET finding metadata: format ("docker-config") and nothing else
- INFRASTRUCTURE finding metadata: host_class (string classification), registry_key (host[:port] of the registry key), format ("docker-config")

#### Scenario: credential findings carry no host

- GIVEN a .pgpass line "registry.corp.exampleco.internal:5432:app:svc_app:<password>" and a .docker/config.json with an `auths` key "registry.corp.exampleco.internal:5000"
- WHEN the plugin scans the files
- THEN the pgpass-password finding's metadata is {"format": "pgpass"} and the docker-auth-password finding's metadata is {"format": "docker-config"}
- AND the pgpass-host and docker-auth-registry findings are emitted with "registry.corp.exampleco.internal" as their match

#### Scenario: registry key with a token in its path or query

- GIVEN `auths` keys "https://registry.corp.exampleco.internal:5000/v2/Zq8SyntheticPw3x/" and "registry.corp.exampleco.internal/?token=Zq8SyntheticPw3x"
- WHEN the plugin scans the file
- THEN the docker-auth-registry findings' `registry_key` is "registry.corp.exampleco.internal:5000" and "registry.corp.exampleco.internal" respectively
- AND "Zq8SyntheticPw3x" does not occur in any metadata value

#### Scenario: registry key whose host is not certain

- GIVEN an `auths` key "registry.corp.exampleco.internal:5000/v2/svc@exampleco/" (an "@" after the authority)
- WHEN the plugin scans the file
- THEN the docker-auth-registry finding is still produced with "registry.corp.exampleco.internal" as its match, and its metadata is {"host_class": "internal", "format": "docker-config"}

#### Scenario: registry key written with credentials

- GIVEN a .docker/config.json whose `auths` key is "deploy:Zq8SyntheticPw3x@registry.corp.exampleco.internal"
- WHEN the plugin scans the file
- THEN the docker-auth-password finding is produced with metadata {"format": "docker-config"}
- AND "Zq8SyntheticPw3x" does not occur in any metadata value of any finding
