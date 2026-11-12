## ADDED Requirements

### Requirement: connection-string-metadata

Finding metadata is printed in reports, where the match is masked. The connection-string detectors (URI and ODBC/ADO.NET) SHALL therefore never store the matched connection string, its user name, its password, its host, its port, its path or its query string in `Finding.metadata`.

#### Rule: a host is the match of the INFRASTRUCTURE finding, and nothing else

**A credential finding carries no host; the host is reported by its INFRASTRUCTURE sibling.** The SECRET finding SHALL NOT store the host or anything derived from it — no `hostname`, no `host_class`, no source. The INFRASTRUCTURE finding reports the host as its match, which every report masks, and SHALL NOT store anything positional either — no source URL, no connection string, no port, no copy of the host. Its metadata holds words from fixed vocabularies only, so that whatever its match turns out to be, no text from the scanned line is printed with it.

#### Rule: URI connection string

For a URI connection string:

- The SECRET finding's metadata SHALL be `scheme` and nothing else.
- The INFRASTRUCTURE finding's metadata SHALL be `scheme`, and — when the host is certain — `host_class`.
- The INFRASTRUCTURE finding SHALL be emitted whether or not the host is certain. When it is not, the finding's match may be a piece of a password, and its metadata SHALL be `scheme` only: no class for a guessed host.
- The host is certain only if nothing could be a continuation of the userinfo: it SHALL be treated as uncertain whenever an `@` occurs anywhere after the authority — inside the match (path, query or fragment) or in the rest of the line after the match. The first half covers a password with an unencoded `/`, `?` or `#`, which ends the authority early. The second covers a password containing a character the detector's pattern stops at (a quote, a backtick, `<`, `>`, whitespace): the match is then cut off inside the password and looks like a complete URL. The rule does not depend on which character ended the match, and is conservative on purpose: an e-mail address or a second URL later on the line also makes the host uncertain.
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

#### Scenario: password fragment taken for the host

- GIVEN text containing "mongodb://svc_app:Zq8Synthetic@midsynth.corp.exampleco.internal/Pw3x@db-01.corp.exampleco.internal:27017/app", or the same with "#", "?", an apostrophe, a double quote, a backtick, "<", ">" or a space in place of the "/"
- WHEN the connection-string detector runs
- THEN the SECRET finding's metadata is {"scheme": "mongodb"}
- AND an INFRASTRUCTURE finding is emitted whose match is "midsynth.corp.exampleco.internal" and whose metadata is {"scheme": "mongodb"}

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

A URL with an `@` in its path — an SFTP URL into a home directory named after an e-mail address, say — has an unambiguous host, but is indistinguishable from the ambiguous case without guessing. Its INFRASTRUCTURE finding loses `host_class`; the finding itself, with the host as its (masked) match, is unaffected.

#### Known limit: a URL literal split across lines inside its password

The certainty rule looks at one line. When a credentialed URL literal is split across lines inside its password after an `@`, the first line is a complete URL on its own, so a host-shaped fragment of the password can be reported as a host finding, with a host class. Its match is masked like any other, and no other part of the password is stored: there is no source URL and no port in which the characters after the fragment could appear. The misidentification itself belongs to the detection problem of passwords that contain URL delimiters.

## MODIFIED Requirements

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
