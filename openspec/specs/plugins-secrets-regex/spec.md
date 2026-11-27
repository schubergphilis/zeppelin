# Plugins: Secrets Regex

## Purpose

Detects secrets, credentials, and authentication tokens in scanned files using regex patterns combined with structural validation, entropy analysis, and context-aware suppression. Produces dual findings for connection strings and credentialed URLs: SECRET for embedded passwords and INFRASTRUCTURE for private/internal/public hosts. Applies a three-layer placeholder suppression system shared across detectors to reduce false positives from documentation, example files, and template variables.

## Requirements

### Requirement: connection-string-detection

The system SHALL detect a URI with an embedded password as a SECRET finding with rule_id "connection-string", category SECRET and severity CRITICAL, whatever its scheme. Which `@` ends the userinfo, and which URIs have none, is specified in `url-userinfo-parsing`.

The system SHALL suppress the SECRET finding when the password is a variable reference (${VAR}, {{ template }}, $VAR, etc.).

For a database/service scheme, the system SHALL suppress the SECRET finding when the host is localhost and the password matches the full placeholder blocklist (exact words like "changeme", "password", structural patterns, and variable references).

For a database/service scheme, the system SHALL suppress the SECRET finding when the host is non-localhost and the password matches only structural placeholders (angle brackets, repeated characters, ALL_CAPS, variable references) -- common weak passwords like "password" and "admin" are NOT suppressed on remote hosts.

For any other scheme, the system SHALL suppress the SECRET finding on every host when the password matches the full placeholder blocklist, is a format template (`%s`, `{}`, `{0}`, a lower-case `$var`, `$(VAR)`, `%VAR%`), or is a lower-case word for a credential (`token`, `pwd`, `api_key`, `github_token`, `secret_access_key`, `your-password-here`).

The system SHALL assign confidence 0.90 for non-localhost hosts with real passwords on a database/service scheme, and 0.85 on any other scheme.

The system SHALL assign confidence 0.75 for localhost with a real password.

The system SHALL produce an INFRASTRUCTURE finding (category INFRASTRUCTURE, severity LOW) when the hostname is classified as PRIVATE, INTERNAL, or PUBLIC. For a database/service scheme it is produced with or without a password; for any other scheme only together with the SECRET finding.

The system SHALL assign INFRASTRUCTURE confidence 0.90 for PRIVATE and INTERNAL hosts and 0.70 for PUBLIC hosts.

The system SHALL NOT produce an INFRASTRUCTURE finding for LOCALHOST or UNKNOWN hosts.

The system SHALL strip a jdbc: prefix before parsing the URI.

The system SHALL handle URL-encoded passwords (e.g., %40 for @).

Detects credentials in URIs. Two classes of scheme are told apart by what the scheme says about a login:

- **Database/service schemes**: postgres, postgresql, mongodb, mongodb+srv, mysql, redis, rediss, amqp, amqps, mssql, ldap, ldaps, smtp, ftp, sftp, recognized wherever the name directly precedes `://` (so also behind a `jdbc:` prefix and in `mysql+pymysql://`), and as the dialect of a `dialect+driver` scheme (`postgresql+asyncpg://`, `mssql+pyodbc://`). Such a URI exists to carry a login.
- **Every other scheme**: the userinfo syntax is the same for all schemes, and real repositories hold passwords in git remotes, package registries, webhook and proxy URLs (`http`, `https`), `ssh`, `svn`, `ftps`, `smb`, `imap(s)`, `socks5`, `s3a` (access key and secret), `rtsp` (cameras), `mqtt`, `nats`, and in database URLs outside the service list (`mariadb`, `clickhouse`, `oracle`, ...). A list would always be one scheme short, so there is none: any run of two or more scheme characters that starts with a letter counts.

Produces up to two independent findings per match: a SECRET finding for the embedded password and an INFRASTRUCTURE finding for the host.

#### Rule: confidence

- 0.90 -- database/service scheme, userinfo found, password present, not a placeholder. The scheme narrows false positives dramatically.
- 0.85 -- any other scheme. The structural evidence is the same, but the scheme says nothing about a login being expected, and `https://user:password@host` is how documentation spells the syntax. Hence one notch lower and a stricter placeholder test, on every host.
- 0.75 -- localhost with a real password, any scheme: the password is real, but localhost reduces leak severity.

#### Rule: the scheme in metadata is a vocabulary

`scheme` is printed in reports, so it SHALL NOT be text from the scanned line. It is the database/service scheme, or one of: http, https, ws, wss, socks, socks4, socks4a, socks5, socks5h, git, ssh, svn, ftps, scp, rsync, smb, cifs, dav, davs, s3, s3a, s3n, smtps, imap, imaps, pop3, pop3s, mqtt, mqtts, nats, stomp, kafka, rtsp, rtsps, rtmp, mariadb, oracle, sqlserver, cockroachdb, clickhouse, cassandra, couchbase, neo4j, bolt, snowflake, redshift, db2, influxdb, memcached. A compound scheme outside the service class is named by its last or first component (`git+https` is `https`). Anything else is stored as `other`.

#### Scenario: standard postgres URI with password detected

- GIVEN text containing "postgres://admin:s3cr3t@db.internal:5432/mydb"
- WHEN the connection-string detector runs
- THEN a SECRET finding with rule_id "connection-string" and confidence 0.90 is produced

#### Scenario: variable reference password suppressed

- GIVEN text containing "postgres://${DB_USER}:${DB_PASS}@${DB_HOST}/db"
- WHEN the connection-string detector runs
- THEN no SECRET finding is produced

#### Scenario: placeholder password on localhost suppressed

- GIVEN text containing "postgres://user:changeme@localhost/db"
- WHEN the connection-string detector runs
- THEN no SECRET finding is produced

#### Scenario: weak password on remote host detected

- GIVEN text containing "postgres://root:password@prod-db.corp:5432/app"
- WHEN the connection-string detector runs
- THEN a SECRET finding with confidence 0.90 is produced (word "password" is a real credential on remote hosts)

#### Scenario: internal host produces dual findings

- GIVEN text containing "postgres://admin:s3cr3t@db.internal.corp:5432/mydb"
- WHEN the connection-string detector runs
- THEN both a SECRET finding (rule_id "connection-string") and an INFRASTRUCTURE finding (rule_id "connection-string-host") are produced

#### Scenario: public host INFRASTRUCTURE at reduced confidence

- GIVEN text containing "postgresql://appuser:Str0ngP@ss@13.84.33.231/mydb"
- WHEN the connection-string detector runs
- THEN an INFRASTRUCTURE finding with confidence 0.70 is produced

#### Scenario: localhost host produces no INFRASTRUCTURE finding

- GIVEN text containing "postgres://admin:s3cr3t@localhost:5432/mydb"
- WHEN the connection-string detector runs
- THEN no INFRASTRUCTURE finding is produced

#### Scenario: jdbc prefix handled

- GIVEN text containing "jdbc:postgresql://admin:s3cr3t@db.internal:5432/app"
- WHEN the connection-string detector runs
- THEN a SECRET finding is produced

#### Scenario: no password in URI produces no SECRET finding

- GIVEN text containing "postgres://localhost/mydb"
- WHEN the connection-string detector runs
- THEN no SECRET finding is produced

#### Scenario: password in an https git remote

- GIVEN a shell script containing "git clone https://deploy:Zr7HttpsHeadSynthHttpsTailSynth7x@git.exampleco.nl/example-org/payments-api.git"
- WHEN the connection-string detector runs
- THEN a SECRET finding with rule_id "connection-string", confidence 0.85 and metadata {"scheme": "https"} is produced
- AND an INFRASTRUCTURE finding whose match is "git.exampleco.nl" is produced

#### Scenario: placeholder password in an https URL

- GIVEN text containing "https://user:password@git.exampleco.nl/repo.git", or the same with "user:token", "oauth2:TOKEN", "x-access-token:$GITHUB_TOKEN", "deploy:${TOKEN}", "deploy:$token", "deploy:<password>", "deploy:***" or "%s:%s" as its userinfo
- WHEN the connection-string detector runs
- THEN no finding is produced

#### Scenario: user without a password

- GIVEN text containing "ssh://git@git.exampleco.nl/example-org/payments-api.git" or "https://deploy@git.exampleco.nl/repo.git"
- WHEN the connection-string detector runs
- THEN no finding is produced

#### Scenario: a link is not a host finding

- GIVEN text containing "https://build.corp.exampleco.internal/job/42"
- WHEN the connection-string detector runs
- THEN no finding is produced

#### Scenario: service dialect with a driver

- GIVEN text containing "postgresql+asyncpg://app:postgres@db.prod.internal/app" or "mssql+pyodbc://app:admin@db.prod.internal/app"
- WHEN the connection-string detector runs
- THEN a SECRET finding with confidence 0.90 is produced whose match is the whole URI and whose metadata is {"scheme": "postgresql"} (respectively "mssql")
- AND an INFRASTRUCTURE finding whose match is "db.prod.internal" is produced

#### Scenario: scheme outside the vocabulary

- GIVEN text containing "exampleproto://deploy:Zr7SchemeSynth7x@git.exampleco.nl/path"
- WHEN the connection-string detector runs
- THEN a SECRET finding with confidence 0.85 and metadata {"scheme": "other"} is produced

#### Boundary: scheme coverage

- True positive: each of postgres, postgresql, mongodb, mongodb+srv, mysql, redis, rediss, amqp, amqps, mssql, ldap, ldaps, smtp, ftp, sftp with embedded password, at 0.90
- True positive: postgresql+asyncpg, postgresql+psycopg2, mssql+pyodbc, redis+sentinel with embedded password, at 0.90, with the service placeholder rule
- True positive: http, https, ssh, git+https, ftps, smb, imaps, socks5, rtsp, s3a, clickhouse and an unknown scheme with embedded password, at 0.85
- True negative: sqlite+aiosqlite://db.prod.internal/app -- the dialect is not a service scheme, and there is no password
- True negative: any URI without a password (http://example.com/page, file:///srv/data)

#### Known tradeoff: no password validation beyond placeholder suppression

The detector cannot verify whether a password is active or valid. It relies on placeholder suppression and entropy is not used (connection string passwords are often low-entropy but real). A false positive on a password like "admin" on a remote host is preferable to a false negative.

#### Known tradeoff: weak passwords outside the database/service schemes

On any other scheme a password from the placeholder blocklist or a word for a credential is not reported: `http://admin:admin@10.20.30.40/` and `https://deploy:deploy-key@host/` are missed, where `postgres://root:password@prod-db.corp/` is reported. Without a scheme that expects a login, these cannot be told from `https://user:password@host` in documentation, which is far more common. A password that consists of `$` and an identifier (`$ummer2024`) is read as a shell variable.

#### Known tradeoff: documentation examples with an invented password

`https://alice:Zq8Invented7x@docs.exampleco.nl/` in a README is reported: nothing in the text says the password is invented. The host being an IETF documentation name (example.com) is not used as evidence, as for the database/service schemes.

#### Known gap: a token in the user position

`https://<token>@host/` carries a credential and no password. It is not reported by this detector (a token with a known prefix is reported by its own detector or by gitleaks); `https://<token>:x-oauth-basic@host/` is.

### Requirement: url-userinfo-parsing

The system SHALL take as the userinfo of a URI the text between `://` and the last `@` that is followed by a host, and SHALL NOT end a password at the first `/`, `?`, `#`, quote, backtick, `<`, `>` or blank. The system SHALL NOT read an `@` behind a plain `host[:port]` authority as the end of a userinfo. A failure while parsing a URI SHALL NOT suppress its finding.

The e-mail detector follows the outcome (`plugins-regex-pii` / `email-detection`): it skips `password@host` up to the password that is reported here, or up to the userinfo when none is.

#### Rule: which `@` ends the userinfo

- A candidate is an `@` followed by `host[:port]` (a host name, an IPv4 literal, a bracketed IPv6 literal, a port of 1-5 digits) and then by `/`, `?`, `#`, the end of the URI, a blank, a quote, a backtick, `<`, `>` or one of `, ; ) ] } | \ & *`. An `@` followed by `host:word`, `host@` or `host!` is not one.
- The userinfo ends at the last candidate whose host is an IP literal, `localhost` or ends in a top-level name of two or more letters; only when there is none, at the last candidate of any kind.
- The password is what follows the first `:` of the userinfo. A userinfo without `:` has no password.
- When the URI token ends at a quote, a backtick, `<` or `>`, the text after it is searched as well, up to the end of the line -- or up to the closing quote when a quote directly precedes the scheme -- while the next word holds a candidate and no `://`. This happens only while the token is still inside the userinfo: it ends at its last candidate (`...@frag.internal`), or holds no candidate and no `@host` followed by a path. Once a host has been followed by `/`, `?` or `#`, the URI ends at the end of its token, whatever follows. A single blank is crossed only when that word is the last on the line (or in the string) and the token does not end in `,` or `;`. `</` is never crossed. The search goes at most 512 characters past the token.
- When no `@` is followed by a host (a templated host, a non-numeric port, a bare IPv6 address), the authority is split at its last `@`, as a URL parser does. A password with `/`, `?` or `#` in front of a templated host (`@${MQ_HOST}`) is found the same way.
- A URI ends where the next scheme in the same token begins: two URIs in a comma-separated list are two URIs.

#### Rule: every reading is judged

The `@` chosen above decides the host. Whether the URI holds a real password is asked of every reading: the one up to the chosen `@`, and the one up to each earlier candidate (the first eight). A URI is reported when any reading holds a real password under the rules of `connection-string-detection`, because the chosen `@` may lie in the path, where a variable or a placeholder-shaped word says nothing about the password in front of it. The SECRET finding's match is the URI as the reading that holds the password delimits it: for readings inside one token that is the whole token; a reading that ends before a stop character ends there.

#### Rule: what is not a userinfo

- An authority that is a plain `host[:port]`, or a comma-separated list of them, however many `@` follow in the path, query or fragment.
- A userinfo that would run past the first `/`, `?` or `#` when what precedes that character is not `user:<start of a password>`: no colon, or behind the colon a port number or a port placeholder (`PORT`, `${PORT}`, `{port}`, `%d`).
- After a host has been found, an `@` in the value of a query parameter (`?from=noreply@exampleco.nl`).
- A candidate after a named host that is directly followed by `,` (a host list).
- `name:tag@sha256:<hex>` (an image digest) and `...@[^/]+`, `...@(.*)` (the source of a regular expression).

#### Scenario: slash in the password

- GIVEN a line "BROKER_URL=amqp://svc_app:Zq8Synth/Pw3xLongEnough@mq-01.corp.exampleco.internal:5672/vhost"
- WHEN the connection-string detector runs
- THEN a SECRET finding with confidence 0.90 is produced whose match is the whole URI
- AND the INFRASTRUCTURE finding's match is "mq-01.corp.exampleco.internal"

#### Scenario: any delimiter in the password

- GIVEN a URI "postgres://svc_app:<password>@mq-01.corp.exampleco.internal:5672/vhost" whose password is "Zq8Head@Tail7x", "Zq8Head:Tail7x", "Zq8Head?Tail7x", "Zq8Head#Tail7x", "Zq8Head[Tail7x", "Zq8Head]Tail7x", "Zq8Head%2FMid%40Tail7x", "Zq8Head@Mid/Tail7x", or "Zq8Head", U+FF20, "Mid", U+FF0F, "Tail7x"
- WHEN the connection-string detector runs
- THEN a SECRET finding is produced whose match is the whole URI
- AND the INFRASTRUCTURE finding's match is "mq-01.corp.exampleco.internal"

#### Scenario: password with a character a URI token ends at

- GIVEN a line 'BROKER_URL = "amqp://svc_app:Zq8Synth@corp.acmecorp.internal>Pw3xLong@mq-01.corp.exampleco.internal:5672/vhost"', or the same with an apostrophe, a backtick, "<" or a blank in place of the ">"
- WHEN the connection-string detector runs
- THEN the SECRET finding's match runs from "amqp://" to "/vhost"
- AND the only INFRASTRUCTURE finding has the match "mq-01.corp.exampleco.internal"

#### Scenario: `@` in a path or a query is not a userinfo

- GIVEN text containing "https://docs.exampleco.nl/path@something", "https://docs.exampleco.nl:8443/users/jan.devries@exampleco.nl", "https://docs.exampleco.nl/search?email=jan.devries@exampleco.nl" or "http://HOST:PORT/users/jan.devries@exampleco.nl"
- WHEN the connection-string detector runs
- THEN no finding is produced

#### Scenario: text after a credentialed URI is not its password

- GIVEN a line '{"url":"postgres://svc:Zq8Json7x@db-01.corp.exampleco.internal/app","owner":"ops@exampleco.nl"}', or the URI followed by "  # owner: ops@exampleco.nl", " or mail ops@exampleco.nl" or ", ops@exampleco.nl"
- WHEN the connection-string detector runs
- THEN the SECRET finding's match ends with "/app" (or "/app,")
- AND the INFRASTRUCTURE finding's match is "db-01.corp.exampleco.internal"

#### Scenario: address one blank after a credentialed URI

- GIVEN a line "git clone https://deploy:Zq8SynthPw3x@git.exampleco.nl/x.git jan@exampleco.nl", or the same with a tab or with "<jan@exampleco.nl>"
- WHEN the connection-string detector runs
- THEN the SECRET finding's match is "https://deploy:Zq8SynthPw3x@git.exampleco.nl/x.git"
- AND the INFRASTRUCTURE finding's match is "git.exampleco.nl"

#### Scenario: variable or placeholder-shaped word in the path

- GIVEN a line "curl https://deploy:Zq8SynthPw3x@api.exampleco.nl/v1/users/$USER@exampleco.nl/keys", or the same URI ending in "/users/${USER_ID}@exampleco.nl" or "/users/feature-test@exampleco.nl"
- WHEN the connection-string detector runs
- THEN a SECRET finding is produced whose match is the whole URI

#### Scenario: the reading that holds the password ends before a stop character

- GIVEN a line "BROKER_URL=amqp://svc_app:Zq8Head@frag.corp.exampleco.internal>x-test@mq-01.corp.exampleco.internal:5672/vhost"
- WHEN the connection-string detector runs
- THEN the SECRET finding's match is "amqp://svc_app:Zq8Head@frag.corp.exampleco.internal"
- AND the INFRASTRUCTURE finding's match is "mq-01.corp.exampleco.internal"

#### Scenario: two URIs on one line

- GIVEN a line "URLS=postgres://svc_a:Zq8FirstSynth7x@db-01.corp.exampleco.internal/app,redis://:Zq8SecondSynth7x@cache-01.corp.exampleco.internal:6379/0"
- WHEN the connection-string detector runs
- THEN two SECRET findings and two INFRASTRUCTURE findings are produced, one pair per URI

#### Scenario: reference or scoped package after a credentialed URI

- GIVEN text containing "git+https://deploy:Zr7RefSynth7x@git.exampleco.nl/example-org/lib.git@v1.2.3" or "https://deploy:Zr7ScopeSynth7x@npm.exampleco.nl/@exampleco/pkg/-/pkg-1.0.0.tgz"
- WHEN the connection-string detector runs
- THEN the INFRASTRUCTURE finding's match is "git.exampleco.nl" (respectively "npm.exampleco.nl")

#### Scenario: e-mail address in the query of a credentialed URI

- GIVEN text containing "smtp://mailer:Zr7DsnSynth7x@smtp.exampleco.nl:587?from=noreply@exampleco.nl"
- WHEN the connection-string detector runs
- THEN the INFRASTRUCTURE finding's match is "smtp.exampleco.nl"

#### Scenario: the parser fails

- GIVEN a URI with a password, and a parser that raises on it
- WHEN the connection-string detector runs
- THEN a SECRET finding is produced from the URI token, split at its last "@"

#### Boundary: running time

- A 100 kB line of "a:@", of "@", of "ab://" or of "jdbc:oracle:thin:u/p@" is scanned in well under a second: URIs are located by their "://", each is cut at the next one, and every search past a token is capped.
- A 1 MB line of "jdbc:oracle:thin:u/p@(" costs one pass: an Oracle connect string and its descriptor are read no further than the next Oracle prefix.

#### Known tradeoff: a password that starts like a port

`postgres://admin:8080/x@db-01.corp.exampleco.internal/app` is read as host `admin`, port 8080 and a path with an `@`: no SECRET finding. A password that starts with one to five digits directly followed by `/`, `?` or `#`, behind a user name that could be a host name, cannot be told from a URI without userinfo, and URIs with an `@` in their path are far more common.

#### Known tradeoff: an e-mail address in the path of a credentialed URI

`sftp://deploy:<password>@files.exampleco.nl/home/jan.devries@exampleco.nl/in` has the shape of a password containing `@files.exampleco.nl/home/jan.devries`. The SECRET finding is produced either way, also when the address or the path in front of it holds a variable; the host reported is the last one (`exampleco.nl`). The e-mail address is not reported when it is the tail of the reading that is reported, as here; it is reported when the reported password ends at an earlier `@`, or when no password is reported.

#### Known tradeoff: a placeholder password in front of an `@` in the path

`https://user:password@api.exampleco.nl/u/jan@exampleco.nl` is reported as a SECRET finding, with `exampleco.nl` as its host, and the address is not reported as an e-mail address. The reading up to the last `@` is `password@api.exampleco.nl/u/jan`, which is not a placeholder word, so it counts as a password. It takes a password that is a placeholder only as a whole (a blocklist word, `***`, an ALL_CAPS name) and an `@` followed by a named host in the path; a variable (`${TOKEN}`) is found in every reading and is not affected.

#### Known tradeoff: a templated host behind a host-shaped password fragment

In `postgres://svc:Zq8Head@frag.corp.exampleco.internal/Pw3xTail@${DB_HOST}:5432/app` the real host is a template, which is not a candidate, so the only host-shaped text is the fragment: the SECRET finding is produced and the INFRASTRUCTURE finding's match is `frag.corp.exampleco.internal`, without a class.

#### Known limits

A password containing `://`; a password with two or more blanks, with a blank followed by further words, or with `</`; a URI literal split across lines inside its password. A password with `@`, a host-shaped piece, a `/`, `?` or `#` and then a stop character (`...@frag.internal/x>y@host`) is cut at the stop character: the SECRET finding is produced and the host reported is the fragment. A URI without a path that is followed by one blank and an address at the end of the line (`https://u:<pw>@git.exampleco.nl jan@exampleco.nl`) is read as one URI: nothing tells it from a password with a blank in it.

### Requirement: oracle-jdbc-detection

The system SHALL detect `jdbc:oracle:thin:<user>/<password>@<target>` (also `oci` and `oci8`, without regard to letter case) as a SECRET finding with rule_id "connection-string" and metadata {"scheme": "oracle"}, with the confidence and placeholder rules of a database/service URI. Each host of the target SHALL be reported as an INFRASTRUCTURE finding with rule_id "connection-string-host".

#### Rule: target forms

- `host[:port]/service` and `host:port:SID`
- `//host[:port]/service`
- a connect descriptor `(DESCRIPTION=...(HOST=h)...)`, read up to its closing parenthesis on the same line, blanks allowed; every `HOST` value is a host
- a bare TNS alias (`@ORCLPROD`): a SECRET finding and no host

#### Rule: credentials

A password in double quotes (`user/"p@ss/word"@host`, also with the quotes escaped as in a string literal) is everything between the quotes, and the `@` behind the closing quote ends the credentials. Otherwise the password runs from the first `/` after the prefix to the last `@` that is followed by a target, chosen and judged as in `url-userinfo-parsing` (named host or descriptor before bare word; every reading is judged). A connect string that starts with `@` after the prefix carries no credentials and produces no finding; neither does one with nothing behind its `@`. A password that is a format template (`%s`, a lower-case `$var`, `{}`) is a placeholder. The rule is enabled and disabled with the "connection-string" detector.

Confidence rationale: 0.90 (0.75 on localhost), as for a database/service URI. The prefix is unique to Oracle JDBC, and `user/password@` before a host, `//host` or a descriptor is its login syntax.

#### Scenario: host, port and service

- GIVEN an application.properties file containing "spring.datasource.url=jdbc:oracle:thin:svc_app/Zr7OraHeadSynthOraTailSynth7x@ora-01.exampleco.nl:1521/ORCL"
- WHEN the connection-string detector runs
- THEN a SECRET finding with rule_id "connection-string", confidence 0.90 and metadata {"scheme": "oracle"} is produced whose match runs from "jdbc:" to "ORCL"
- AND an INFRASTRUCTURE finding whose match is "ora-01.exampleco.nl" is produced

#### Scenario: double-slash form and SID form

- GIVEN text containing "jdbc:oracle:thin:svc_app/Zr7OraSynth7x@//ora-01.corp.exampleco.internal:1521/ORCL" or "jdbc:oracle:thin:svc_app/Zr7OraSynth7x@ora-01.corp.exampleco.internal:1521:ORCL"
- WHEN the connection-string detector runs
- THEN a SECRET finding is produced
- AND the INFRASTRUCTURE finding's match is "ora-01.corp.exampleco.internal" and its metadata is {"scheme": "oracle", "host_class": "internal"}

#### Scenario: connect descriptor with two addresses

- GIVEN text containing "jdbc:oracle:thin:svc_app/Zr7OraSynth7x@(DESCRIPTION=(ADDRESS_LIST=(ADDRESS=(PROTOCOL=TCP)(HOST=ora-01.corp.exampleco.internal)(PORT=1521))(ADDRESS=(PROTOCOL=TCP)(HOST=ora-02.corp.exampleco.internal)(PORT=1521)))(CONNECT_DATA=(SERVICE_NAME=ORCL)))"
- WHEN the connection-string detector runs
- THEN one SECRET finding is produced whose match ends at the last ")"
- AND two INFRASTRUCTURE findings are produced, for "ora-01.corp.exampleco.internal" and "ora-02.corp.exampleco.internal"

#### Scenario: quoted password

- GIVEN text containing 'url=jdbc:oracle:thin:svc_app/"Zr7OraHeadSynth7x"@ora-01.exampleco.nl:1521/ORCL', or the same with "Zr7Ora@Head/Synth7x" or "Zr7 Ora'Tail7x" between the quotes
- WHEN the connection-string detector runs
- THEN a SECRET finding with confidence 0.90 is produced whose match runs from "jdbc:" to "ORCL"
- AND the INFRASTRUCTURE finding's match is "ora-01.exampleco.nl"

#### Scenario: variable as password

- GIVEN text containing "jdbc:oracle:thin:svc_app/${ORA_PASSWORD}@ora-01.corp.exampleco.internal:1521/ORCL"
- WHEN the connection-string detector runs
- THEN no SECRET finding is produced
- AND the INFRASTRUCTURE finding for "ora-01.corp.exampleco.internal" is produced

#### Scenario: no credentials

- GIVEN text containing "jdbc:oracle:thin:@//ora-01.corp.exampleco.internal:1521/ORCL"
- WHEN the connection-string detector runs
- THEN no finding is produced

#### Known tradeoff: connect strings without credentials are not reported

Unlike a database/service URI, `jdbc:oracle:thin:@host:1521:SID` produces no INFRASTRUCTURE finding: the detector is anchored on the `user/password@` part. An internal host in it is still reported by the `infrastructure` plugin.

#### Known gaps

An unquoted password containing a quote, a backtick, `<`, `>` or a blank ends the connect string before its `@` and is not detected; neither is a quoted password that itself contains a double quote. Easy-connect strings outside JDBC (`sqlplus user/password@host:1521/service`) are not covered; inside an ODBC/ADO.NET `Data Source=` value the ODBC detector reports the `Password=` key.

### Requirement: odbc-connection-string-detection

The system SHALL detect a connection string containing both a server key (Server, Data Source, Host, Addr, Address) and a password key (Password, Pwd) with a non-empty, non-suppressed password.

The system SHALL suppress when Windows Integrated Authentication is used (Trusted_Connection=True or Integrated Security=SSPI).

The system SHALL apply the same placeholder suppression logic as URI connection strings (variable references always suppressed; full blocklist on localhost; structural-only on remote hosts).

The system SHALL assign confidence 0.85 for non-localhost hosts with real passwords and 0.75 for localhost with real passwords.

The system SHALL produce an INFRASTRUCTURE finding for the Server value when classified as PRIVATE, INTERNAL, or PUBLIC, with confidence 0.85 for PRIVATE/INTERNAL and 0.70 for PUBLIC.

The system SHALL strip port suffixes from the server value before host classification (e.g., "myserver,1433" or "myserver:1433").

The system SHALL match connection strings regardless of whether Server= or Password= appears first.

Detects ODBC and ADO.NET connection strings in key-value format (Server=...;Password=...;). Parses key-value pairs to extract password and hostname. Produces dual findings like the URI connection string detector. Recognizes both Server-first and Password-first key ordering.

#### Scenario: standard SQL Server ODBC format

- GIVEN text containing "Server=prod-db.corp;Database=main;User Id=sa;Password=Str0ngP@ss;"
- WHEN the ODBC detector runs
- THEN a SECRET finding with rule_id "odbc-connection-string" is produced

#### Scenario: Windows integrated auth suppressed

- GIVEN text containing "Server=mydb;Database=app;Trusted_Connection=True;"
- WHEN the ODBC detector runs
- THEN no findings are produced

#### Scenario: ODBC internal host produces INFRASTRUCTURE finding

- GIVEN text containing "Server=prod-db.corp;Database=main;User Id=sa;Password=Str0ngP@ss;"
- WHEN the ODBC detector runs
- THEN both a SECRET finding and an INFRASTRUCTURE finding (rule_id "odbc-connection-string-host") are produced

#### Scenario: ODBC public host produces INFRASTRUCTURE finding

- GIVEN text containing "Server=13.84.33.231;Database=main;User Id=sa;Password=Str0ngP@ss;"
- WHEN the ODBC detector runs
- THEN an INFRASTRUCTURE finding with category INFRASTRUCTURE is produced

#### Scenario: no password key produces no finding

- GIVEN text containing "Server=mydb;Database=app;"
- WHEN the ODBC detector runs
- THEN no SECRET finding is produced

#### Boundary: key aliases

- True positive: Password=, Pwd= as password keys
- True positive: Server=, Data Source=, Host=, Addr=, Address= as server keys
- True negative: connection string with only a server key and no password key

#### Known tradeoff: regex-based matching of key-value format

The ODBC regex requires both a server key and a password key to match. Connection strings that use non-standard key names or unusual formatting may be missed.

### Requirement: hardcoded-secret-detection

The system SHALL detect a HIGH keyword with a value having entropy >= 4.0 at confidence 0.80.

The system SHALL detect a HIGH keyword with a value having entropy 3.0-4.0 at confidence 0.65.

The system SHALL detect a MEDIUM keyword with a value having entropy >= 4.0 at confidence 0.70.

The system SHALL detect a MEDIUM keyword with a value having entropy 3.0-4.0 at confidence 0.60.

The system SHALL suppress values with Shannon entropy below 3.0.

The system SHALL suppress values that match the placeholder system (all three layers).

The system SHALL suppress values that look like function calls or attribute access (e.g., get_password(), os.environ["KEY"]).

The system SHALL suppress values shorter than 4 characters or longer than 120 characters.

The system SHALL suppress well-known example values from vendor documentation (e.g., the AWS docs example secret key).

The system SHALL recognize assignment operators: =, :, :=, =>.

The system SHALL recognize quoted values (double, single, backtick) and unquoted values.

The system SHALL produce findings with category SECRET.

Detects hardcoded secrets by matching context keywords (password, secret_key, api_key, token, etc.) followed by an assignment operator and a value, then validating the value using Shannon entropy. Keywords are classified into HIGH tier (unambiguous: password, secret, api_key, etc.) and MEDIUM tier (slightly ambiguous: token, credential, auth). Compound keywords with prefixes are recognized by stripping prefix segments (e.g., admin_password matches via "password", db.secret_key matches via "secret_key").

#### Scenario: high keyword with high entropy

- GIVEN text containing 'password = "xK9#mP2$vL5nQ@7wR"'
- WHEN the hardcoded-secret detector runs
- THEN a finding with rule_id "hardcoded-secret" and confidence 0.80 is produced

#### Scenario: medium keyword with high entropy

- GIVEN text containing 'token = "xK9#mP2$vL5nQ@7wRbTj3"'
- WHEN the hardcoded-secret detector runs
- THEN a finding with confidence 0.70 is produced

#### Scenario: placeholder value suppressed

- GIVEN text containing 'password = "changeme"'
- WHEN the hardcoded-secret detector runs
- THEN no finding is produced

#### Scenario: function call value suppressed

- GIVEN text containing "password = get_password()"
- WHEN the hardcoded-secret detector runs
- THEN no finding is produced

#### Scenario: low entropy value suppressed

- GIVEN text containing 'password = "abc"'
- WHEN the hardcoded-secret detector runs
- THEN no finding is produced (entropy below 3.0 and length below 4)

#### Scenario: prefixed keyword recognized

- GIVEN text containing 'admin_password = "xK9#mP2$vL5nQ@7wR"'
- WHEN the hardcoded-secret detector runs
- THEN a finding is produced (keyword "password" recognized after stripping "admin_" prefix)

#### Scenario: YAML colon syntax recognized

- GIVEN text containing 'api_key: "a8f2k9x3m5p7r1t4w2y6"'
- WHEN the hardcoded-secret detector runs
- THEN a finding is produced

#### Scenario: ruby hash rocket recognized

- GIVEN text containing 'password => "xK9#mP2$vL5nQ@7wR"'
- WHEN the hardcoded-secret detector runs
- THEN a finding is produced

#### Scenario: vendor example value suppressed

- GIVEN text containing 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
- WHEN the hardcoded-secret detector runs
- THEN no finding is produced

#### Boundary: keyword classification

- HIGH keywords: password, passwd, pwd, secret, secret_key, api_key, apikey, private_key, access_token, auth_token, client_secret, encryption_key, signing_key, database_url, database_password, db_password, db_pass, master_key, aws_secret_access_key
- MEDIUM keywords: token, credential, credentials, auth, authorization, connection_string, passphrase
- Not a keyword: "key" alone, "type", "count" -- too ambiguous

#### Known tradeoff: entropy threshold misses low-entropy real secrets

A real password like "Welcome1!" has entropy below 3.0 and would be suppressed. This is acceptable because low-entropy values generate overwhelming false positives on configuration files. The connection string detector handles the most common case (database passwords) separately without entropy requirements.

### Requirement: private-key-detection

The system SHALL detect PEM blocks with valid BEGIN/END markers for: RSA PRIVATE KEY, PRIVATE KEY, ENCRYPTED PRIVATE KEY, OPENSSH PRIVATE KEY, DSA PRIVATE KEY, EC PRIVATE KEY.

The system SHALL validate that the body between markers contains at least 40 characters of valid base64 content (standard base64 alphabet + padding).

The system SHALL suppress PEM blocks with fewer than 3 lines (BEGIN + body + END minimum).

The system SHALL produce findings with confidence 0.95, category SECRET, severity CRITICAL.

The system SHALL NOT match public keys (BEGIN PUBLIC KEY), certificates (BEGIN CERTIFICATE), or certificate requests (BEGIN CERTIFICATE REQUEST).

Detects PEM-encoded private keys using structural validation. Matches BEGIN/END markers for 6 key types and validates that the body between markers contains sufficient base64 content.

#### Scenario: RSA PKCS#1 private key detected

- GIVEN text containing a PEM block with "-----BEGIN RSA PRIVATE KEY-----" header and valid base64 body
- WHEN the private-key detector runs
- THEN a finding with rule_id "private-key" and confidence 0.95 is produced

#### Scenario: all six key types detected

- GIVEN a PEM block for each of RSA PRIVATE KEY, PRIVATE KEY, ENCRYPTED PRIVATE KEY, OPENSSH PRIVATE KEY, DSA PRIVATE KEY, EC PRIVATE KEY
- WHEN the private-key detector runs
- THEN a finding is produced for each

#### Scenario: empty PEM block suppressed

- GIVEN text containing "-----BEGIN PRIVATE KEY-----" immediately followed by "-----END PRIVATE KEY-----"
- WHEN the private-key detector runs
- THEN no finding is produced

#### Scenario: public key not matched

- GIVEN a PEM block with "-----BEGIN PUBLIC KEY-----"
- WHEN the private-key detector runs
- THEN no finding is produced

#### Boundary: body content validation

- True positive: PEM block with 40+ characters of valid base64 in the body
- True negative: PEM block with < 40 characters body (truncated or placeholder)
- True negative: PEM block with non-base64 characters in body

#### Known tradeoff: no verification of key integrity

The detector validates structure (markers + base64 body) but cannot verify that the key is mathematically valid or active. Confidence 0.95 reflects the extremely low false positive rate of the PEM format -- the BEGIN/END markers with a valid key type label are essentially unique to private keys.

### Requirement: binary-keystore-detection

The system SHALL detect files with extensions: .jks, .keystore, .p12, .pfx.

The system SHALL match extensions case-insensitively.

The system SHALL produce findings with confidence 0.85, category SECRET, severity CRITICAL, and rule_id "binary-keystore".

The system SHALL NOT match files where the extension is followed by additional suffix (e.g., "config.p12.bak").

Detects binary keystore files by file extension. No content reading required.

#### Scenario: keystore file detected

- GIVEN a file named "server.p12"
- WHEN the binary-keystore detector runs
- THEN a finding with rule_id "binary-keystore" is produced

#### Scenario: non-keystore extension ignored

- GIVEN a file named "data.json"
- WHEN the binary-keystore detector runs
- THEN no finding is produced

#### Scenario: extension with trailing suffix not matched

- GIVEN a file named "config.p12.bak"
- WHEN the binary-keystore detector runs
- THEN no finding is produced

#### Boundary: all recognized extensions

- True positive: .jks, .keystore, .p12, .pfx
- True negative: .pem (handled by private-key-detection via content scanning, not extension)
- True negative: .json, .txt, .env

#### Known tradeoff: extension-only detection

Cannot confirm file contents are actually a keystore. A file renamed to .p12 that is not a keystore would be a false positive. Confidence 0.85 (not 0.95) reflects this limitation.

### Requirement: jwt-detection

The system SHALL match tokens starting with "eyJ" in both header and payload segments, with each segment at least 10 characters, separated by dots with three total segments.

The system SHALL decode the header as base64url JSON and require an "alg" field. Tokens whose header does not decode or lacks "alg" are suppressed.

The system SHALL assign confidence 0.80 when both header and payload decode to valid JSON and the header contains both "alg" and "typ".

The system SHALL assign confidence 0.75 when both header and payload decode to valid JSON and the header contains "alg" but not "typ".

The system SHALL assign confidence 0.70 when only the header decodes to valid JSON with "alg" (payload decode fails).

The system SHALL produce findings with category SECRET and severity HIGH.

The system SHALL extract metadata: alg, typ (if present), and from the payload: has_exp, has_sub, has_iss, claim_count. The header is decoded from the token, so its values are scanned content: `alg` and `typ` SHALL be stored only when they are a known JOSE algorithm or type name (compared without letter case, and for `typ` without an `application/` prefix); any other value, of any JSON type, SHALL be stored as the word `other`. No claim value SHALL be stored.

Detects JSON Web Tokens by matching the three-part base64url-encoded structure (header.payload.signature), then decoding and validating the header and payload as JSON. Confidence is tiered based on how much of the token successfully decodes.

#### Scenario: standard HS256 JWT with typ detected

- GIVEN text containing a JWT with header {"alg":"HS256","typ":"JWT"} and valid payload
- WHEN the JWT detector runs
- THEN a finding with rule_id "jwt" and confidence 0.80 is produced

#### Scenario: JWT without typ field at reduced confidence

- GIVEN text containing a JWT with header {"alg":"HS256"} (no "typ" field) and valid payload
- WHEN the JWT detector runs
- THEN a finding with confidence 0.75 is produced

#### Scenario: random eyJ string without alg suppressed

- GIVEN text containing a three-part dot-separated string starting with "eyJ" but header JSON has no "alg" field
- WHEN the JWT detector runs
- THEN no finding is produced

#### Scenario: two-segment token not matched

- GIVEN text containing "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0" (only two parts)
- WHEN the JWT detector runs
- THEN no finding is produced

#### Boundary: segment length

- True negative: segments shorter than 10 characters each -- regex does not match

#### Known tradeoff: cannot verify signature

The detector decodes structure but cannot verify the cryptographic signature (that would require the signing key). Confidence 0.80 reflects high structural certainty without cryptographic proof.

### Requirement: aws-access-key-detection

The system SHALL detect tokens matching the pattern AKIA[0-9A-Z]{16} at word boundaries with confidence 0.92 and category SECRET.

The system SHALL suppress known AWS example keys from documentation (AKIAIOSFODNN7EXAMPLE, AKIAI44QH8DHBEXAMPLE).

The system SHALL NOT match tokens with lowercase characters after the AKIA prefix.

The system SHALL NOT match tokens with fewer or more than 16 characters after AKIA.

Detects AWS access key IDs by matching the AKIA prefix followed by exactly 16 uppercase alphanumeric characters at a word boundary.

#### Scenario: valid AKIA key detected

- GIVEN text containing "AKIAZ3MLJBWOFAKEKEY1"
- WHEN the AWS access key detector runs
- THEN a finding with rule_id "aws-access-key-id" and confidence 0.92 is produced

#### Scenario: AWS documentation example suppressed

- GIVEN text containing "AKIAIOSFODNN7EXAMPLE"
- WHEN the AWS access key detector runs
- THEN no finding is produced

#### Scenario: lowercase suffix not matched

- GIVEN text containing "AKIAIOSFODnn7exampl"
- WHEN the AWS access key detector runs
- THEN no finding is produced

#### Scenario: too short after prefix not matched

- GIVEN text containing "AKIAEXAMPLE"
- WHEN the AWS access key detector runs
- THEN no finding is produced

#### Boundary: format strictness

- True positive: exactly 20 characters total (AKIA + 16 uppercase alphanumeric)
- True negative: AKIA + 15 characters, AKIA + 17 characters, AKIA + lowercase

#### Known tradeoff: cannot verify key is active

The AKIA prefix format is structurally unique to AWS (no known collisions with other systems), but the detector cannot confirm the key is active or has any permissions. Confidence 0.92 reflects strong structural evidence without live verification.

### Requirement: github-pat-detection

The system SHALL detect tokens matching gh[pousr]_[A-Za-z0-9]{36} at word boundaries with confidence 0.92 and category SECRET.

The system SHALL suppress tokens whose 36-character body (after the 4-character prefix) consists of a single repeated character (e.g., ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX) as documentation placeholders.

The system SHALL NOT suppress tokens with two or more unique characters in the body.

The system SHALL NOT match tokens with an unrecognized prefix letter (e.g., ghx_).

Detects GitHub Personal Access Tokens by matching the documented prefix patterns followed by 36 alphanumeric characters at a word boundary. Recognized prefixes: ghp_ (classic PAT), gho_ (OAuth), ghs_ (server-to-server), ghr_ (refresh), ghu_ (user-to-server).

#### Scenario: classic PAT detected

- GIVEN text containing "ghp_ABCDEFghijklmnop1234567890ABCDEF1234"
- WHEN the GitHub PAT detector runs
- THEN a finding with rule_id "github-pat" and confidence 0.92 is produced

#### Scenario: all prefix variants detected

- GIVEN tokens with prefixes ghp_, gho_, ghs_, ghr_, ghu_ followed by 36 mixed alphanumeric characters
- WHEN the GitHub PAT detector runs
- THEN a finding is produced for each prefix

#### Scenario: all-same-character placeholder suppressed

- GIVEN text containing "ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
- WHEN the GitHub PAT detector runs
- THEN no finding is produced

#### Scenario: two-unique-char token not suppressed

- GIVEN text containing "ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX12345"
- WHEN the GitHub PAT detector runs
- THEN a finding is produced (only all-same is suppressed)

#### Scenario: invalid prefix letter not matched

- GIVEN text containing "ghx_ABCDEFghijklmnop1234567890ABCDEF1234"
- WHEN the GitHub PAT detector runs
- THEN no finding is produced

#### Boundary: body length

- True negative: "ghp_short" -- body too short (not 36 characters)

#### Known tradeoff: does not cover github_pat_ fine-grained tokens

GitHub fine-grained personal access tokens use a different prefix format (github_pat_) with a longer body. The current detector does not match this format. This is a known gap for future work.

### Requirement: placeholder-suppression

The system SHALL suppress values matching the exact blocklist (Layer 1): case-insensitive match against common placeholder words including changeme, todo, fixme, xxx, placeholder, replace_me, password, admin, test, dummy, example, sample, demo, and others.

The system SHALL suppress values matching structural patterns (Layer 2): angle bracket wrappers (<...>), curly brace wrappers ({...} but not ${...}), square bracket wrappers ([...]), repeated characters (xxx, ***, ###, ...), ALL_CAPS_WITH_UNDERSCORES, prefixes (your-, my-, the-), and suffixes (-here, -placeholder, -example, -test).

The system SHALL suppress values matching variable reference patterns (Layer 3): ${VAR}, $VAR, {{ template }}, %(name)s, #{ruby}, @{ARM}, and runtime environment lookups (os.environ, process.env, ENV).

The system SHALL provide a structural-only variant (Layers 2+3, excluding the exact blocklist) for use by connection string detectors on remote hosts, where common weak passwords like "password" and "admin" are real credentials.

The system SHALL provide a variable-reference-only variant (Layer 3 only) for use by connection string detectors to suppress SECRET findings for template passwords while still emitting INFRASTRUCTURE findings for the host.

The system SHALL treat empty strings as placeholders.

A three-layer system for detecting placeholder values, shared across multiple detectors. Prevents false positives from documentation files, .env.example templates, and configuration scaffolds.

#### Scenario: exact blocklist match

- GIVEN the value "changeme"
- WHEN placeholder detection runs
- THEN the value is identified as a placeholder

#### Scenario: structural pattern match

- GIVEN the value "<your-api-key>"
- WHEN placeholder detection runs
- THEN the value is identified as a placeholder

#### Scenario: variable reference match

- GIVEN the value "${DB_PASSWORD}"
- WHEN placeholder detection runs
- THEN the value is identified as a placeholder

#### Scenario: real high-entropy value not suppressed

- GIVEN the value "xK9#mP2$vL5n"
- WHEN placeholder detection runs
- THEN the value is NOT identified as a placeholder

#### Scenario: structural-only variant allows weak passwords

- GIVEN the value "password" checked against the structural-only variant
- WHEN structural placeholder detection runs
- THEN the value is NOT identified as a placeholder (it is not in Layers 2 or 3)

#### Boundary: edge cases

- True positive (placeholder): empty string, "TODO", "REPLACE_ME", "****", "{{ api_key }}", "os.environ['DB_PASS']"
- True negative (real value): "sk-ant-api03-1234567890", "dGhpcyBpcyBhIHRlc3Q=", "a8f2k9x3m5p7r1t4w2y6"

#### Known tradeoff: blocklist completeness

The exact blocklist cannot cover every possible placeholder word. New placeholder conventions (e.g., from a specific framework) may slip through. The structural and variable reference layers provide defense in depth.

### Requirement: connection-string-metadata

Finding metadata is printed in reports, where the match is masked. The connection-string detectors (URI and ODBC/ADO.NET) SHALL therefore never store the matched connection string, its user name, its password, its host, its port, its path or its query string in `Finding.metadata`.

#### Rule: a host is the match of the INFRASTRUCTURE finding, and nothing else

**A credential finding carries no host; the host is reported by its INFRASTRUCTURE sibling.** The SECRET finding SHALL NOT store the host or anything derived from it — no `hostname`, no `host_class`, no source. The INFRASTRUCTURE finding reports the host as its match, which every report masks, and SHALL NOT store anything positional either — no source URL, no connection string, no port, no copy of the host. Its metadata holds words from fixed vocabularies only, so that whatever its match turns out to be, no text from the scanned line is printed with it.

#### Rule: URI connection string

For a URI connection string:

- The SECRET finding's metadata SHALL be `scheme` and nothing else. `scheme` is a word from the vocabulary of `connection-string-detection` (or `oracle`), never text from the line.
- The INFRASTRUCTURE finding's metadata SHALL be `scheme`, and — when the host is certain — `host_class`.
- The INFRASTRUCTURE finding SHALL be emitted whether or not the host is certain. When it is not, the finding's match may not be the host the credential belongs to, and its metadata SHALL be `scheme` only: no class for a guessed host.
- The host is certain only if a single `@` can end the userinfo: it SHALL be treated as uncertain whenever more than one `@` of the URL is followed by a host (`url-userinfo-parsing`), and whenever an `@` occurs anywhere after the host — in the path, query or fragment, or in the rest of the line after the URL (searched for 4096 characters). The first covers a password with `@`, a host-shaped piece and then a character that ends an authority or a URL token: the host reported is the one behind the last such `@`, never the piece of the password. The second is conservative on purpose: an e-mail address or a second URL later on the line also makes the host uncertain.
- The host SHALL also be treated as uncertain when it is not a plain host name or a bracketed IPv6 literal, or when the port is not a valid port number (`credential_free_host`, `shared-data-models` / `finding-report-projection`).

#### Rule: ODBC/ADO.NET connection string

For an ODBC/ADO.NET connection string:

- The SECRET finding's metadata SHALL be empty.
- The INFRASTRUCTURE finding's metadata SHALL be `host_class`, stored only when the server value is a plain host, optionally followed by `\INSTANCE`, and contains no `@`. A server value such as `svc_app/<password>@host:1521/ORCL` (Oracle easy connect) carries credentials; the INFRASTRUCTURE finding's metadata SHALL then be empty.

#### Rule: detection does not depend on metadata

Detection — which findings are emitted, their match and their confidence — does not depend on any of this.

#### Scenario: credential finding carries the scheme and no host

- GIVEN text containing "postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app?sslmode=require"
- WHEN the connection-string detector runs
- THEN the SECRET finding's metadata is {"scheme": "postgres"}
- AND the INFRASTRUCTURE finding's match is "db-01.corp.exampleco.internal" and its metadata is {"scheme": "postgres", "host_class": "internal"}

#### Scenario: password in the query string is not stored

- GIVEN text containing "postgresql://svc_ro@db-01.corp.exampleco.internal:5432/app?password=Zq8SyntheticPw3x"
- WHEN the connection-string detector runs
- THEN no metadata value of any finding contains "Zq8SyntheticPw3x"

#### Scenario: user name is not stored

- GIVEN text containing "sftp://Zq8SyntheticPw3x:x-oauth-basic@db-01.corp.exampleco.internal/drop"
- WHEN the connection-string detector runs
- THEN no metadata value of any finding contains "Zq8SyntheticPw3x"

#### Scenario: host behind a host-shaped password fragment

- GIVEN text containing "mongodb://svc_app:Zq8Synthetic@midsynth.corp.exampleco.internal/Pw3x@db-01.corp.exampleco.internal:27017/app", or the same with "#", "?", an apostrophe, a double quote, a backtick, "<", ">" or a space in place of the "/"
- WHEN the connection-string detector runs
- THEN the SECRET finding's metadata is {"scheme": "mongodb"}
- AND one INFRASTRUCTURE finding is emitted, whose match is "db-01.corp.exampleco.internal" and whose metadata is {"scheme": "mongodb"}

#### Scenario: URL literal split across lines after a host-shaped fragment and digits

- GIVEN a string literal split across two lines inside its password: a first line ending in "postgres://svc_app:Zq8Synthetic@midsynth.corp.exampleco.internal:6543" and a second line starting with "21Pw3x@db-01.corp.exampleco.internal:5432/app"
- WHEN the connection-string detector runs
- THEN the SECRET finding's metadata is {"scheme": "postgres"}
- AND an INFRASTRUCTURE finding is emitted whose match is "midsynth.corp.exampleco.internal" and whose metadata is {"scheme": "postgres", "host_class": "internal"}
- AND "6543" occurs in no metadata value of any finding

#### Scenario: an "@" later on the line withholds the host finding's class, and nothing else

- GIVEN the line "postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5432/app?sslmode=require  # owner: jan.devries@exampleco.example"
- WHEN the connection-string detector runs
- THEN the same findings are produced as for the line without the comment, with the same match and confidence — the SECRET finding and the INFRASTRUCTURE finding for the host
- AND the INFRASTRUCTURE finding's metadata is {"scheme": "postgres"}

#### Scenario: an "@" on another line does not matter

- GIVEN the same URL on a line of its own, with an e-mail address on the line before and on the line after
- WHEN the connection-string detector runs
- THEN the INFRASTRUCTURE finding's metadata is {"scheme": "postgres", "host_class": "internal"}

#### Scenario: unencoded "@" inside the password alone keeps the class

- GIVEN text containing "mysql://svc_app:Zq8Synthetic@Pw3x@db-01.corp.exampleco.internal:3306/app"
- WHEN the connection-string detector runs
- THEN the INFRASTRUCTURE finding's match is "db-01.corp.exampleco.internal" and its metadata is {"scheme": "mysql", "host_class": "internal"}

#### Scenario: IPv6 host without brackets

- GIVEN text containing "postgres://svc_app:Zq8SyntheticPw3x@fd00:10::5/app"
- WHEN the connection-string detector runs
- THEN the SECRET finding's metadata is {"scheme": "postgres"} and no finding stores "fd00" as a host

#### Scenario: ODBC findings carry no host and no source

- GIVEN text containing "Server=db-01.corp.exampleco.internal,1433;Database=app;User Id=svc_app;Password=Zq8SyntheticPw3x;"
- WHEN the ODBC detector runs
- THEN the SECRET finding's metadata is empty
- AND the INFRASTRUCTURE finding's match is "db-01.corp.exampleco.internal" and its metadata is {"host_class": "internal"}

#### Scenario: credentials inside an ODBC server value

- GIVEN text containing "Data Source=svc_app/Zq8SyntheticPw3x@db-01.corp.exampleco.internal:1521/ORCL;Password=Zq8SyntheticPw3x;"
- WHEN the ODBC detector runs
- THEN a SECRET finding is produced and the metadata of every finding is empty

#### Known tradeoff: an `@` in a path drops the host finding's class

A URL with an `@` in its path — a pip requirement with `@v1.2.3` behind a credentialed git URL, say — has an unambiguous host, but is indistinguishable from the ambiguous case without guessing. Its INFRASTRUCTURE finding loses `host_class`. When what follows that `@` is itself a named host (a home directory named after an e-mail address), the finding's match is that name: see `url-userinfo-parsing`.

#### Known limit: a URL literal split across lines inside its password

The userinfo is searched on one line. When a credentialed URL literal is split across lines inside its password after an `@`, the first line is a complete URL on its own, so a host-shaped fragment of the password can be reported as a host finding, with a host class. Its match is masked completely when the first line is reported as a credential (`pipeline-classification` / `secret-line-masking`) and like any other host otherwise, and no other part of the password is stored: there is no source URL and no port in which the characters after the fragment could appear.
