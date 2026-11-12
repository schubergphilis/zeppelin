## ADDED Requirements

### Requirement: no-unmasked-finding-data-in-output

No output of the `scan` command SHALL carry a finding's own raw match, or plugin-supplied finding data that has not passed the report projection (`shared-data-models` / `finding-report-projection`). This holds for every format and every flag combination, for stdout, for stderr, and for the file written by `--summary-json-out`.

#### Rule: what each output prints

- `--format json` SHALL emit each finding's `description` and `metadata` as their report projection. A metadata entry the producing plugin has not declared public SHALL be emitted as `"[redacted-key-N]": "[redacted]"` — one entry per withheld key, carrying neither its value nor its name.
- `--format sarif` SHALL emit the description projection in `results[].message.text` and `tool.driver.rules[].shortDescription.text`.
- The terminal table and the plain text output print neither `description` nor `metadata`; they SHALL continue to print only the redacted match.
- `--format result-json` and `--summary-json-out` carry no finding-level detail (see `output-formats`).
- Log messages at every level, including the DEBUG messages enabled by `--verbose`, SHALL NOT contain the text a plugin matched or considered: a candidate that is logged (accepted, rejected or suppressed) SHALL be logged in its redacted form. A record received from an external tool that cannot be converted is covered by the plugin's own requirement (`plugins-gitleaks` / `report-parsing`: the warning contains no value taken from the record).

#### Rule: a credential finding carries no host

This requirement is about a finding's *own* match, and one value is the match of two findings: the host of a credentialed connection is reported as an INFRASTRUCTURE finding of its own. For that case the rule is: **a credential finding carries no host; the host is reported by its INFRASTRUCTURE sibling.** No `Category.SECRET` finding SHALL carry a host, or a value derived from one, in its metadata, in any output. Nor SHALL an INFRASTRUCTURE finding carry anything positional in its metadata — no copy of the host, no port, no source. A host name therefore appears in output only as the `match_redacted` of the INFRASTRUCTURE finding whose match it is.

#### Rule: TUI finding inspector

The interactive finding inspector of the TUI SHALL use the same projection for the description and the metadata. It shows the full match by design (it is the review surface, on the operator's own terminal); it SHALL NOT show a second copy of it, or another finding's credential, through metadata.

#### Boundary: out of scope

Out of scope for this requirement, each with its own contract: the scan cache file, which stores raw matches so that they can be replayed (`pipeline-cache`); `.zeppelin-allow` entries, which identify a finding by its match (`pipeline-allow-list`); and the text of an exception raised by a plugin, which is free-form and reaches the log and the crash report as written (`crash-handler`).

#### Scenario: credentialed URL does not reach JSON output

- GIVEN a file containing "DATABASE_URL=postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app"
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in stdout or stderr
- AND the `connection-string` finding's metadata still contains `scheme`

#### Scenario: credential finding carries no host

- GIVEN a file containing "DATABASE_URL=postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app"
- WHEN the user runs `zeppelin scan --format json`
- THEN the `connection-string` finding's metadata contains no `hostname`, `host`, `host_class`, `registry` or source key, and "db-01.corp.exampleco.internal" does not occur in anything printed for that finding
- AND the `connection-string-host` finding, whose match is that host, shows it only as "db-0*************************" in `match_redacted`, and its metadata is the scheme and the host class

#### Scenario: characters of a password split across lines are not printed as a port

- GIVEN a credentialed URL literal split across two lines inside its password, after an "@", where the first line ends in a host-shaped fragment followed by ":" and digits
- WHEN the user runs `zeppelin scan` with any format
- THEN the fragment is reported as an INFRASTRUCTURE finding whose match is masked
- AND no run of five consecutive characters of the password, and no "port" made of its digits, occurs anywhere in stdout, stderr or the summary file

#### Scenario: match fields are unaffected by what metadata a finding carries

- GIVEN any scan
- WHEN the user runs `zeppelin scan --format json`
- THEN every finding's `match_redacted` is the first four characters of its raw match followed by asterisks (all asterisks for a match of four characters or fewer) and its `match_length` is the length of the raw match

#### Scenario: no format prints the credential

- GIVEN a repository with credentialed connection URLs (passwords containing `@`, `:`, `/`, `#`, `?`, brackets, percent-encoding, and `@` followed by a quote, a backtick, `<`, `>` or a space; a password in the query string; an IPv6 host without brackets; URLs inside JSON and YAML values), ODBC connection strings, a `.pgpass` file and a Docker `config.json` whose registry keys carry credentials
- WHEN the user runs `zeppelin scan` with each of `--format json` (flat, `--group-by rule`, `--group-by category`, `--show-suppressed`), `--format sarif`, `--format result-json`, the plain output and the rich output, each with `--summary-json-out`
- THEN none of the passwords, nor any fragment of one on either side of a reserved character, occurs in stdout, in stderr, or in the summary file

#### Scenario: plugin that copies the match into metadata

- GIVEN a plugin that stores the raw match under an undeclared metadata key, under a declared key, and in the description
- WHEN the user runs `zeppelin scan --format json`
- THEN the undeclared entry is emitted as "[redacted-key-1]": "[redacted]"
- AND the declared key's value and the description show the redacted match
- AND the raw match does not occur anywhere in the output

#### Scenario: plugin whose metadata key name is itself secret-like

- GIVEN a plugin that stores a value under an undeclared key whose name is "Zq8SyntheticPw3x"
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in the output, not even masked

#### Scenario: plugin that writes under a key name the pipeline owns

- GIVEN a plugin that stores "plugin wrote Zq8SyntheticPw3x" under `boost_reason` and "key=Zq8SyntheticPw3x" under `file_type_context`
- WHEN the user runs `zeppelin scan --format json`
- THEN "Zq8SyntheticPw3x" does not occur anywhere in the output
- AND `boost_reason` and `file_type_context`, if present on the finding, hold what the pipeline wrote

#### Scenario: plugin that stores a different secret than its match

- GIVEN a plugin whose finding has the host as its match and stores the full credentialed URL in metadata
- WHEN the user runs `zeppelin scan --format json` or `--format sarif`
- THEN the URL's password does not occur anywhere in the output

#### Scenario: verbose logging does not print matched text

- GIVEN a file in which a person name is detected and reported as "Klau*********"
- WHEN the user runs `zeppelin scan --verbose`
- THEN the DEBUG lines on stderr name the candidate as "Klau*********"
- AND the full name does not occur anywhere on stderr

#### Scenario: cache written by an older plugin version is not replayed

- GIVEN a scan cache whose `secrets_regex` and `credential_files` entries were written by an earlier version (0.1.7 / 0.1.0, or 0.1.8 / 0.1.1), with the matched URL under `source_url`, the Docker registry key as written (`deploy:<password>@<host>`) under `registry`, and a host under `hostname` / `host` on the credential findings
- WHEN the user runs `zeppelin scan --format json` with the cache enabled
- THEN those files are rescanned by the current plugin versions
- AND none of the cached credentials or hosts occurs anywhere in the output, no credential finding carries a host key, and the cache is rewritten without them

#### Scenario: a replayed finding with a key that is no longer declared

- GIVEN a `connection-string-host` finding replayed from a cache whose metadata still holds a `source_url` (the matched URL, or `scheme://host:port`)
- WHEN the finding is rendered with `--format json`
- THEN the entry is printed as "[redacted-key-1]": "[redacted]" and nothing of its value occurs in the output
