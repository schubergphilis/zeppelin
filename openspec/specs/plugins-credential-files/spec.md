# Plugins: Credential Files

## Purpose

Parses well-defined credential file formats where the password or secret occupies a known field position in a structured line or JSON key. Currently supports .pgpass (PostgreSQL password file, colon-delimited with field 5 as password) and .docker/config.json (Docker registry auth with base64-encoded user:password). Both formats produce dual findings: SECRET for the password and INFRASTRUCTURE for the associated host. Suppresses wildcards, variable references, empty passwords, invalid base64, and decoded auth values that lack a colon separator.

## Requirements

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

### Requirement: dual-finding-behavior

The system SHALL produce a SECRET finding and an INFRASTRUCTURE finding independently from a single credential entry.

The system SHALL emit the INFRASTRUCTURE finding for the host even when the password is suppressed (wildcard, variable reference, empty).

The system SHALL emit the SECRET finding for the password even when the host is suppressed (wildcard host in .pgpass).

Both .pgpass and .docker/config.json parsers produce a SECRET finding for the password and an INFRASTRUCTURE finding for the host from a single entry. These are independent: suppression of the password does not suppress the host finding, and vice versa.

#### Scenario: wildcard password still produces host finding

- GIVEN a .pgpass entry "db-prod.internal:5432:mydb:appuser:*"
- WHEN the plugin scans the file
- THEN no pgpass-password finding is produced (wildcard suppressed)
- AND a pgpass-host finding IS produced for "db-prod.internal"

#### Scenario: wildcard host still produces password finding

- GIVEN a .pgpass entry "*:5432:mydb:appuser:Str0ng!Pass#1"
- WHEN the plugin scans the file
- THEN a pgpass-password finding IS produced for "Str0ng!Pass#1"
- AND no pgpass-host finding is produced (wildcard suppressed)

#### Scenario: Docker variable password still produces registry finding

- GIVEN a .docker/config.json with auth encoding "user:${DOCKER_PASSWORD}" for "registry.internal.corp"
- WHEN the plugin scans the file
- THEN no docker-auth-password finding is produced (variable reference suppressed)
- AND a docker-auth-registry finding IS produced for "registry.internal.corp"

### Requirement: suppression-rules

The system SHALL suppress SECRET findings when the password is empty.

The system SHALL suppress SECRET findings when the password is the wildcard `*`.

The system SHALL suppress SECRET findings when the password contains `${...}` (dollar-brace variable reference).

The system SHALL suppress SECRET findings when the entire password matches `$[A-Z_][A-Z0-9_]*` (bare dollar variable reference).

The system SHALL suppress all findings for a Docker auth entry when the base64 value does not decode.

The system SHALL suppress all findings for a Docker auth entry when the decoded value contains no colon.

The system SHALL NOT suppress real password values that happen to contain a `$` character (e.g., "xK9#mP2$vL5nQ@7wR").

The plugin suppresses findings for values that are not real credentials. Suppression applies to the password field only (host suppression is limited to wildcard `*` in .pgpass and empty strings).

Password suppression rules:
- Empty string: no credential value present
- Wildcard `*`: .pgpass "match any" syntax, not a real password
- Variable references `${VAR}`: template placeholder, resolved at runtime
- Variable references `$VAR` (where VAR matches `^[A-Z_][A-Z0-9_]*$`): shell-style environment variable reference

Docker-specific suppression:
- Invalid base64: the "auth" value does not decode as base64
- No colon in decoded value: the decoded string is not a valid "user:password" pair

#### Scenario: empty password suppressed in .pgpass

- GIVEN a .pgpass line "db.example.com:5432:mydb:appuser:"
- WHEN the plugin scans the file
- THEN no pgpass-password finding is produced

#### Scenario: wildcard password suppressed in .pgpass

- GIVEN a .pgpass line "db.example.com:5432:mydb:appuser:*"
- WHEN the plugin scans the file
- THEN no pgpass-password finding is produced

#### Scenario: dollar-brace variable suppressed

- GIVEN a .pgpass line with password "${DB_PASSWORD}"
- WHEN the plugin scans the file
- THEN no pgpass-password finding is produced
- GIVEN a .docker/config.json with auth encoding "user:${DOCKER_PASSWORD}"
- WHEN the plugin scans the file
- THEN no docker-auth-password finding is produced

#### Scenario: bare dollar variable suppressed

- GIVEN a .pgpass line with password "$DB_PASSWORD"
- WHEN the plugin scans the file
- THEN no pgpass-password finding is produced

#### Scenario: invalid base64 in Docker config suppressed

- GIVEN a .docker/config.json with auth value "!!!notbase64!!!"
- WHEN the plugin scans the file
- THEN no findings are produced for that registry entry

#### Scenario: no colon in decoded Docker auth suppressed

- GIVEN a .docker/config.json where the auth decodes to "justaplainvalue" (no colon)
- WHEN the plugin scans the file
- THEN no findings are produced for that registry entry

#### Scenario: real password with dollar sign not suppressed

- GIVEN a .pgpass line with password "xK9#mP2$vL5nQ@7wR"
- WHEN the plugin scans the file
- THEN a pgpass-password finding IS produced (the `$v` does not match `$[A-Z_]...` pattern)

#### Scenario: Docker config with empty auths

- GIVEN a .docker/config.json with `{"auths": {}}`
- WHEN the plugin scans the file
- THEN no findings are produced

#### Scenario: Docker config with missing auths key

- GIVEN a .docker/config.json with `{"foo": "bar"}`
- WHEN the plugin scans the file
- THEN no findings are produced

#### Scenario: Docker config with invalid JSON

- GIVEN a .docker/config.json containing "this is not json at all"
- WHEN the plugin scans the file
- THEN no findings are produced and no error is raised

#### Scenario: Docker config with empty file

- GIVEN an empty .docker/config.json
- WHEN the plugin scans the file
- THEN no findings are produced and no error is raised

#### Boundary: suppression vs. real credentials

- Suppressed: "", "*", "${DB_PASSWORD}", "$SECRET_KEY", invalid base64, decoded-without-colon
- Not suppressed: "hunter2", "xK9#mP2$vL5nQ@7wR", "p4ss:w0rd" (colon in password is fine)

### Requirement: plugin-configuration

The system SHALL accept `max_file_size` (integer, bytes, default 1,000,000) to skip files exceeding the limit.

The system SHALL coerce string config values to integers for `max_file_size`.

The system SHALL match `.pgpass` files by basename.

The system SHALL match `.docker/config.json` files by path suffix (compound path).

The system SHALL normalize backslash path separators to forward slashes for matching (Windows compatibility).

The system SHALL NOT match `config.json` without the `.docker/` prefix.

The system SHALL satisfy the ScannerPlugin protocol with name "credential_files", a semver version, and categories [SECRET, INFRASTRUCTURE].

The system SHALL produce no findings and no errors when given an empty file list.

The system SHALL expose a `config_schema()` classmethod returning a ConfigOption for max_file_size (type "int", default 1000000, min 0).

The plugin exposes one configuration option and supports filename-based dispatch to select the appropriate parser.

#### Scenario: default configuration

- GIVEN configure({}) is called
- WHEN the plugin is used
- THEN max_file_size defaults to 1,000,000

#### Scenario: max_file_size as string coerced

- GIVEN configure({"max_file_size": "2048"}) is called
- WHEN the plugin is used
- THEN max_file_size is set to 2048 (integer)

#### Scenario: filename dispatch -- .pgpass matched

- GIVEN a file named ".pgpass"
- WHEN _match_parser is called
- THEN the pgpass parser is returned

#### Scenario: filename dispatch -- .docker/config.json matched

- GIVEN a file named ".docker/config.json" (or with a path prefix)
- WHEN _match_parser is called
- THEN the docker config parser is returned

#### Scenario: filename dispatch -- config.json without .docker prefix not matched

- GIVEN a file named "config.json"
- WHEN _match_parser is called
- THEN None is returned

#### Scenario: filename dispatch -- Windows-style backslash paths

- GIVEN a file path "C:\Users\alice\.pgpass"
- WHEN _match_parser is called
- THEN the pgpass parser is returned (backslashes normalized)

#### Scenario: empty file list

- GIVEN a ScanContext with an empty file list
- WHEN the plugin scans
- THEN an empty list is returned with no errors

#### Scenario: mixed files only matching files scanned

- GIVEN a ScanContext with .pgpass, .docker/config.json, and readme.txt
- WHEN the plugin scans
- THEN findings are produced only from .pgpass and .docker/config.json

#### Boundary: protocol compliance

- name: "credential_files"
- version: semver string (3 dot-separated integers)
- categories: [Category.SECRET, Category.INFRASTRUCTURE]
- Satisfies ScannerPlugin protocol (isinstance check)
