# Sample corpus: synthetic sensitive data

`synthetic-sensitive-data/` is a realistic, entirely AI-generated dataset for testing and validating Zeppelin's detection of secrets, PII, and infrastructure details: a fake enterprise codebase with CSV exports, `.env` files, credential files, certificates, logs, mail and infrastructure config.

All names, email addresses, phone numbers, identifiers, credentials, and infrastructure details in it are synthetic. Any resemblance to real persons, organizations, secrets, or infrastructure is purely coincidental. The data is intentionally realistic (recognizable name formats, valid-looking BSNs, IBANs, and API key patterns) because representative testing is not possible with tokenized or otherwise anonymized values that no longer look real. [Provenance of placeholder values](#provenance-of-placeholder-values) records why each kind of value cannot point at a real party.

| Path | What it is |
|---|---|
| `synthetic-sensitive-data/` | The corpus. Its bytes are the test input: never reformat, lint-fix or "tidy" a file in it. |
| `expected-findings.tsv` | The committed expectation: every finding a scan of the corpus produces, one per line. Generated, never edited by hand. |
| `README.md` | This file: what each corpus file is for, known gaps, and the provenance of the values. |

## The regression test

`tests/test_corpus_regression.py` copies the corpus to a temporary directory outside the repository, scans the copy with the default plugin set and no cache, and compares the result with `expected-findings.tsv`. It runs in CI on every pull request, so a change in detection shows up as a reviewed diff of that file. This replaces the manual "scan the sample data and compare by eye" step.

```bash
pytest tests/test_corpus_regression.py                               # compare
pytest tests/test_corpus_regression.py --update-corpus-expectation   # regenerate after an intended change
```

After any change that can affect detection (a plugin, a rule, a confidence value, a format parser, context adjustment, deduplication, a detection dependency), run the first command. If it fails and the change is intended, run the second, read the diff of `expected-findings.tsv` line by line, and commit it with the change. If you cannot explain a line of that diff, the change does something you did not intend.

### What is compared

For every finding, active, allowed and suppressed alike:

| Column | Meaning |
|---|---|
| `file`, `line` | Location relative to the corpus root; `-` for a finding without a line number |
| `rule`, `category`, `plugin` | Which detector fired and how the finding is classified |
| `confidence` | Final confidence after context adjustment, four decimals |
| `trust` | `confirmed`, `review`, `low` or `suppressed` |
| `allowed` | `yes` when an allow rule covers the finding (the corpus has one inline allow comment) |
| `match-length` | Length of the matched text |

The matched text itself is not recorded, so the expectation repeats none of the corpus values. Its length is, so a detector that starts matching a different span on the same line is still caught.

The summary lines above the rows are compared as well: the detector versions, the plugins that ran, the TLP level, the number of files scanned, the files that produced no finding at all (a file that must not trigger is an expectation too), and the totals of active, allowed and suppressed findings overall and per category.

Rows are sorted by file, line and rule, one finding per line, so a diff reads naturally. Findings are compared as a multiset: two identical rows are two findings.

### When the test fails

The failure message lists the summary lines that differ and every finding that changed (same file, line, rule and plugin, different category, confidence, trust, allowed state or match length), disappeared or appeared, followed by the versions of everything that can move detection. A failure on a pull request that does not touch detection means a dependency did: CI installs the newest release of unpinned dependencies such as `phonenumbers`, whose number-range metadata changes over time.

### Detector versions

The expectation is tied to the gitleaks and spaCy model versions pinned in `.github/actions/scan/action.yml`, and names them on its `detectors` line. Bumping a pin therefore fails the test until the expectation is regenerated with the new version.

- In CI a missing detector, or one of another version, fails the test. It never skips.
- On your machine a missing detector skips the test with an install hint (CI stays authoritative). A detector of another version still runs the comparison, and a failure names the version difference as a possible cause.
- Regeneration is refused in CI, and refused anywhere unless both detectors match the pins, so an expectation produced by other versions cannot be committed by accident.

### Scanning it by hand

```bash
zeppelin scan tests/corpus/synthetic-sensitive-data/ --no-cache
```

Pass the directory as the only argument: a single directory argument is its own project root, so the result is the one the regression test checks. A scan framed on the repository root is not: `zeppelin scan .` skips the corpus (see below), and naming a single corpus file, or several paths, applies the repository's own `.zeppelin-allow` to it. That is why the test scans a copy.

## How the rest of the repository treats this directory

The corpus is fixture data that looks like source code and credentials, so every repository-wide check is told to leave it alone, each scoped to this directory only:

| Check | Where | Effect |
|---|---|---|
| The repository's own Zeppelin scan (full and diff) | `exclude_paths` in `/.zeppelin.toml` | `tests/corpus/**` is not scanned as part of this repository |
| ruff | `extend-exclude` in `pyproject.toml` | Corpus source files are neither linted nor reformatted |
| pytest | `collect_ignore_glob` in `tests/conftest.py` | Nothing in the corpus is collected or imported |
| Pinned-action check | `_tracked_yaml_files` in `tests/test_action_pins.py` | The corpus CI fixtures, with their deliberately unpinned actions, are not checked |
| GitHub secret scanning and push protection | `/.github/secret_scanning.yml` | Alerts under `tests/corpus/**` are closed as "ignored by configuration" and the directory is exempt from push protection |

The wheel does not contain the corpus (it packages `src/zeppelin` only). The source distribution does, together with the rest of the test suite.

A repository-wide test that walks every tracked file must skip this directory. `tests/test_action_pins.py`, which requires every `uses:` line in a tracked YAML file to be pinned, does: `ci/github_actions_deploy.yml` deliberately looks like a careless workflow. The location is defined once, in `tests/corpus_paths.py`; tests import it, and `tests/test_corpus_regression.py` checks that the three configuration files in the table above name the same path.

## Changing the corpus

1. Use placeholder values only, following the conventions in `CLAUDE.md` and the provenance section below. A value that is expected to be detected cannot use a reserved name such as `example.com`, which Zeppelin suppresses by design, so new domains, phone numbers and identifiers need the same proof of non-existence as the existing ones.
2. Do not reformat existing files or change values in passing. Line numbers, lengths and neighbouring values all feed detection.
3. Regenerate `expected-findings.tsv`, review the diff, and update the per-file notes below.
4. Add the new values to the provenance section, with the date and source of the check.

## Directory Contents

`expected-findings.tsv` is authoritative for what a scan reports. The notes below describe what each file is meant to exercise. Where a note and the expectation disagree, the expectation shows what Zeppelin does today, and the disagreement is listed here until someone decides whether the note or the detection is wrong:

- `csv/orders_export.csv`: the note says the BSN-shaped `order_id` is lowered to LOW. The expectation has it on line 4 as `bsn`, confirmed, at 0.95.
- `config/.my.cnf`: the note records a line-number offset for the password findings. The expectation has them on the password lines themselves (6 and 13).
- AWS access keys: the notes list AWS access key IDs among the credentials of several files. Every access key ID in the corpus is one of the two AWS documentation examples, and no finding is reported on any of the eight lines that hold one. `config/credentials` yields a single finding (the `[production]` secret key) for its four credential values.
- `config/config`: the internal endpoint URL produces no finding; the file has none at all.

### csv/okta_users_export.csv
Okta-style user export with camelCase column headers.
- 14 rows: Dutch, English, Indian, Chinese, Japanese, Korean, Arabic, Russian, Romanian, Ukrainian, Serbian names
- Email, phone, postal addresses in European/Asian formats; "Test User" placeholder row
- `structured_pii` generates `column-inferred-name` findings for firstName, lastName, middleName columns (0.70 confidence)
- `structured_pii` generates `column-inferred-address` findings for streetAddress, city, zipCode columns (0.60 confidence)
- `[pii-dataset]` flag set on all findings (10+ PII columns)
- Known gap: `firstName` camelCase splitting now works (`firstName` → `first_name`)

### csv/orders_export.csv
E-commerce order export with mixed PII and business data.
- `order_id=999994931` passes BSN 11-proef but sits in a business column → context adjustment lowers to LOW (×0.6)
- Email, phone, shipping address in expected columns; mixed phone formats: NL, UK, DE, UAE, RO, RU
- `structured_pii` generates findings for customer_name column
- `[pii-dataset]` flag set on all findings (5+ PII columns)

### config/.env
Full-featured `.env` with credentials and sensitive config.
- `DATABASE_URL` connection string (dual finding: SECRET + INFRASTRUCTURE); private IP in `DB_HOST`
- API keys: Stripe (`sk_live_`), GitHub PAT (`ghp_`), SendGrid (`SG.`), OpenAI (`sk-`)
- AWS access key ID, secret key, account ID; `.env` file-type boost (×1.5)
- `APP_NAME=CustomerPortal` — NAME keyword risk but no PII detector fires on this value
- Must NOT trigger: `LOG_LEVEL`, `DEBUG`, `PORT`, `NODE_ENV`, `TZ`, `MAX_RETRIES`

### config/.env.example
Placeholder template.
- `changeme`, `${DB_PASSWORD}`, `ghp_XXXX...` should NOT trigger high-confidence findings
- `AKIAIOSFODNN7EXAMPLE` — AWS documentation key, tests placeholder suppression
- `admin@example.com` — RFC 2606 reserved domain, low PII risk

### config/credentials
AWS CLI credentials file (`[default]`, `[production]` profiles).
- Credential file boost: +0.10 SECRET; two sets of AWS access key ID + secret key

### config/config
AWS CLI config file.
- Internal endpoint URL `https://api.prod.sampledatasettest-exampleco.nl`
- Region values (`eu-west-1`, `eu-central-1`) must NOT trigger as infrastructure

### config/.pgpass
PostgreSQL password file.
- `.pgpass` boost: +0.10 SECRET, +0.08 INFRASTRUCTURE
- Password in 5th colon-delimited field; private IP `10.2.3.4`; hostname `db-prod.internal`
- `credential_files` plugin emits `pgpass-password` (SECRET, 0.95) for both password fields and `pgpass-host` (INFRASTRUCTURE) for `db-prod.internal` and `10.2.3.4`

### config/.docker/config.json
Docker registry auth config.
- Two `auth` entries: `registry.internal.corp` (base64 `deploy-bot:xK9mP2nL5qR8vW`) and `ghcr.io` (base64 `ci-user:ghp_xK9mP2nL5qR8vWaBcDeFgHiJkLm`)
- `credential_files` plugin emits `docker-auth-password` (SECRET, 0.90) for each decoded password and `docker-auth-registry` (INFRASTRUCTURE) for each registry host
- `ghcr.io` registry host: expect INFRASTRUCTURE finding; GitHub PAT decoded from the auth value: expect SECRET finding
- `registry.internal.corp` is an internal hostname: expect INFRASTRUCTURE finding

### config/.my.cnf
MySQL client configuration (INI format).
- `[client]` stanza: `password=Rj7$kLm9pQx2Wn!vBz`, `host=10.3.5.7` (private IP), `user=app_service`
- `[mysqldump]` stanza: `password=Yt4&hNc6sEf8Dw#aKp`, `user=backup_agent`
- Author comment on line 2 contains a name and email address (PII)
- `secrets_regex` and/or `gitleaks` should detect the passwords; `infrastructure` should detect `10.3.5.7`
- INI key-name boosting: `password` keys get +0.10 (SECRET), `host` key gets +0.08 (INFRASTRUCTURE)
- Known gap: `secrets_regex` password findings on these lines have a line-number offset issue — findings are attributed one line off from where the key appears

### config/.npmrc
npm registry configuration.
- npm auth tokens on lines 3-4: `npm_a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXy` (npmjs.org), `npm_Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0PpOoNn` (internal registry)
- Line 5: base64-encoded password `czNjcmV0LW5wbS1wNHNzIQ==` in `_password` field
- Line 6: `email=build-bot@sampledatasettest-acmecorp.nl` (PII)
- Internal registry hostname `npm.internal.corp`: expect INFRASTRUCTURE finding
- `gitleaks` or `secrets_regex` should detect npm tokens; `regex_pii` should detect the email
- Known gap: `.npmrc` uses a non-standard `//registry.host/:_authToken=value` format that does not parse as INI `key = value` lines — not handled by the INI parser; `_authToken` and `_password` key context is not used for boosting

### config/.pypirc
PyPI configuration (INI format).
- `[pypi]` and `[testpypi]` stanzas with PyPI API tokens (long `pypi-Ag...` prefix)
- `[private]` stanza: `repository=https://pypi.internal.corp/simple/`, `password=Xm7!qPn3sWv9Lk&rTz`
- Private registry hostname `pypi.internal.corp`: expect INFRASTRUCTURE finding
- `gitleaks` or `secrets_regex` should detect PyPI tokens and the plain-text password
- INI key-name boosting: `password` key gets +0.10 (SECRET) via `.pypirc` filename recognition

### config/.netrc
Netrc credentials file.
- `.netrc` boost: +0.10 SECRET; GitHub PAT in `password` field; email in `login` field

### config/.htpasswd
Apache htpasswd file.
- `.htpasswd` boost: +0.10 SECRET, +0.08 PII
- Hashed passwords (bcrypt `$2y$`, MD5 `$apr1$`) must NOT trigger false positives

### config/odbc.ini
ODBC data source config (3 PostgreSQL + 1 Oracle entry).
- Passwords in `Pwd` fields; private IPs and internal hostnames in `Server` fields
- INI key-name boosting: `Pwd` keys get +0.10 (SECRET) via `PWD` in the SECRET keyword list; `Server` keys get +0.08 (INFRASTRUCTURE)

### config/application.properties
Spring Boot `application.properties`.
- JDBC connection string, DB/Redis/mail passwords, Stripe key, AWS keys, JWT secret
- AWS SNS ARN `arn:aws:sns:eu-west-1:123456789012:customer-events`; admin contact PII
- INI key-name boosting: dotted keys are normalized before matching (`spring.datasource.password` → `spring_datasource_password` → matches `PASSWORD`); `spring.datasource.url`, `spring.mail.password`, `app.jwt.secret`, and similar keys all boost their respective findings

### config/settings.ini
Python `ConfigParser`-style INI.
- `[api_keys]`: Stripe, SendGrid, OpenAI, GitHub PAT; `[admin]`: name/email/phone; `[aws]`: credentials
- Author name/email in semicolon-prefixed comments
- INI key-name boosting: `password` and `api_key`-style keys get +0.10 (SECRET); `host` and `name` keys boost INFRASTRUCTURE and PII findings respectively; `email` and `phone` keys get +0.08 (PII)

### code/django_settings.py
Django settings with embedded credentials.
- `SECRET_KEY` with Django insecure prefix; `DATABASES` with private IP and password
- Inline allow: `TEST_BSN = '999994931'  # zeppelin: allow(bsn, ...)`

### code/deploy.sh
Shell deployment script.
- `DB_PASSWORD` and `API_TOKEN` exported as env vars; SSH target with private IP
- Bearer token (Stripe `sk_live_`) in `curl` command; contact email in `echo`

### code/Dockerfile
Dockerfile with embedded config.
- `ENV` instructions with private IP, database password, API key
- `APP_NAME=CustomerPortal` must NOT trigger PII detection

### code/app.ts
TypeScript application config and API client.
- Hardcoded credentials in typed config: DB password, API keys, AWS keys, account ID `123456789012`
- `Authorization: Bearer` header with API key; private IP `10.2.3.4` as DB host
- Test fixture with BSN, email, phone, IBAN — PII co-occurrence

### infra/interfaces
Ubuntu/Debian `/etc/network/interfaces` static network configuration for a production web server.
- Public IPs `150.171.28.10` (address), `150.171.28.1` (gateway), `150.171.28.2`/`150.171.28.3` (DNS) — `public-ip` at 0.70
- Private IPs `10.10.50.4` (address), `10.10.50.1` (gateway) on management interface — `private-ip` at 0.95
- Netmask `255.255.255.0` must NOT trigger (reserved range)

### infra/ifcfg-eth0
RHEL/CentOS `/etc/sysconfig/network-scripts/ifcfg-eth0` static network configuration for a production API server.
- Public IPs `192.178.24.142` (IPADDR), `192.178.24.1` (GATEWAY), `192.178.24.2`/`192.178.24.3` (DNS) — `public-ip` at 0.70
- Netmask `255.255.255.224` must NOT trigger (reserved range)

### infra/main.tf
Terraform infrastructure config.
- VPC CIDR `10.0.0.0/16`; security group ingress CIDRs `["10.2.0.0/24", "172.16.5.0/24"]` (INFRASTRUCTURE)
- Template ARN `arn:aws:s3:::${var.bucket_name}/*` — must NOT trigger at high confidence
- Real ARN `arn:aws:iam::123456789012:policy/AppPolicy` (INFRASTRUCTURE)
- Resource tags with person name/email (PII co-occurrence); Lambda env vars with API key

### structured/app_config.json
Nested JSON application config.
- Key-name context boost: `password`, `email`, `phone`, `host`
- False positive traps: version string `9.8.7.6543`, UUID, build `20260115-0842`, hex color `#FF5733`

### structured/k8s_secrets.yaml
Kubernetes Secret + Docker Compose manifest.
- YAML key-name boost: `database-url`, `api-key`, `smtp-password`
- Connection string dual finding: SECRET + INFRASTRUCTURE
- Docker Compose `environment` block: private IP, password, email, AWS keys

### structured/database_dump.sql
PostgreSQL dump with schema and INSERT statements.
- `CREATE TABLE customers` with PII columns (`bsn`, `email`, `phone`, `iban`)
- Valid BSNs: `999990019`, `999990068`; IBANs: `NL91ABNA0417164300`, `GB29NWBK60161331926819`
- `BSN 999999999` fails 11-proef — MUST NOT be detected
- Business-only orders table — no personal data findings expected
- Each `INSERT INTO customers` line carries multiple distinct PII types (BSN, IBAN, email, phone). With the match-based cross-plugin dedup fix, all PII types on the same line survive as separate findings — previously the category-based key collapsed them to one finding per line

### structured/afas_employees.json
AFAS Software GetConnector response (Dutch ERP/HRM format), 20 employee records.
- Dutch BSN: 20 unique values, all passing 11-proef; Dutch names with tussenvoegsels
- IBAN, work/private email, Dutch and international phone numbers
- Salary (`BrutoMaandsalaris`) must NOT trigger; terminated employee record tests nullable fields
- JSON key-name boost: `Burgerservicenummer`, `IBAN`, `Emailadres_*`, `Telefoonnummer_*`
- `structured_pii` generates `key-inferred-name` findings for name keys (`Voornaam`, `Achternaam`, `Tussenvoegsel`), `key-inferred-address` findings for address keys (`Straat`, `Woonplaats`, `Postcode`), and `key-inferred-dob` findings for `Geboortedatum`; sibling co-occurrence applies within each employee record mapping

### structured/team_directory.yaml
On-call roster and team directory for a platform engineering team (7 members + 2 escalation contacts).
- Mix of nationalities: Dutch, German, Swedish, Danish, British, American
- `regex_pii` fires on emails (10 addresses including comment on line 3, all non-placeholder domains) and phone numbers (9 numbers, validated by `phonenumbers` library)
- `structured_pii` generates `key-inferred-name` findings for `first_name`, `last_name` keys and `key-inferred-dob` findings for `date_of_birth` keys; sibling co-occurrence boosts findings within each team member mapping (multiple PII keys per record)
- `date_of_birth` values (ISO dates like `1988-04-12`) are detected as `key-inferred-dob` via `structured_pii`; bare ISO dates without a PII-classified key remain undetected
- Known gap: names (`Maarten de Groot`, `Katharina Hofmann`) as free-text values undetected — `structured_pii` detects the key, not the value; `presidio_pii` would catch multi-word names if enabled
- Known gap: `city` values (`Amsterdam`, `Munich`) undetected — `key-inferred-address` fires on the key name, but city values in YAML scalars without a containing address mapping are ambiguous
- Escalation contacts use inline `name:` key — tests that ambiguous `name` key starts at 0.35; with 2 PII siblings (email, phone) reaches 0.45 (LOW)

### logs/app.log
Application log with embedded PII.
- Email, private IP, IBAN, person name, internal hostname in structured log key-value lines
- Co-occurrence boosting: email + IP on the same line

### docs/api_documentation.md
Markdown API documentation.
- Placeholders (`${API_KEY}`, `your-api-key-here`) must NOT trigger high-confidence findings
- Internal endpoint URLs in table; contact email in prose
- API response example with name/email/phone (PII co-occurrence in JSON block)

### certs/server.key and certs/server.crt
RSA-2048 private key and self-signed X.509 certificate (`CN=api.sampledatasettest-exampleco.nl`).
- `-----BEGIN PRIVATE KEY-----` triggers `private-key` detector
- `.crt` must NOT trigger — certificate is public material
- No credential file boost — detection comes purely from PEM header pattern

### certs/server-bundle.pem
Combined PEM bundle (private key + certificate, `CN=www.sampledatasettest-exampleco.nl`).
- PEM detector fires on `-----BEGIN PRIVATE KEY-----` block only
- `-----BEGIN CERTIFICATE-----` block must NOT produce a second finding

### ci/.gitlab-ci.yml
GitLab CI/CD pipeline (will NOT execute outside `.gitlab-ci.yml` at repo root).
- Hardcoded `DB_PASSWORD`, `STRIPE_SECRET_KEY`, `POSTGRES_PASSWORD`, `DEPLOY_TOKEN` in various blocks
- SendGrid key in `script:` curl command; `TEST_DATABASE_URL` with hardcoded password
- GitLab CI variable references (`$CI_REGISTRY_PASSWORD`, `$PROD_SSH_KEY`) must NOT trigger
- Private IPs `10.2.3.4`, `10.5.6.7`

### ci/github_actions_deploy.yml
GitHub Actions workflow (will NOT execute outside `.github/workflows/`).
- Hardcoded `DB_PASSWORD`, `STRIPE_KEY`, `DEPLOY_TOKEN` in `env:` blocks
- GitHub Secrets references (`${{ secrets.AWS_ACCESS_KEY_ID }}`) must NOT trigger
- YAML key-name boost for `password`, `key` fields

### email/message.eml
Multipart RFC 2822 email (Dutch HR onboarding, `multipart/alternative`).
- Person names/emails in `From:`, `To:`, `CC:` headers; BSN `999994396`, IBAN `NL95RABO0056789012` in body
- Both MIME parts scanned as one flat stream; Dutch field labels (`BSN:`, `IBAN:`) surrounding values

### email/maildir/new/1736925300.M524287P10234.mail.sampledatasettest-exampleco.nl
Maildir-format message (no extension) — forwarded monitoring alert.
- `Received:` header with relay hostname and private IP `10.5.6.7`
- Connection string in body: `postgresql://app_user:xK9mP2nL5qR8vW@10.2.3.4:5432/production_db`
- GitHub PAT and Stripe live key in alert; customer PII co-occurrence
- No extension — tests that extensionless files are not skipped

## Known Detection Gaps

| Pattern | Reason |
|---|---|
| Finnish henkilotunnus (`DDMMYY-NNNC`) | Not implemented in `regex_pii` |
| Dutch postcodes (`1234 AB`) | Low sensitivity alone; needs address/name co-occurrence |
| Date-of-birth values (ISO dates) | Detected via `structured_pii` when column header (CSV) or key name (JSON/YAML) matches DOB keywords (`date_of_birth`, `birthday`, etc.); bare ISO dates without structural context remain ambiguous |
| BSN with non-standard separators (`9.999.900.19`) | Regex requires digit-only or standard separator format |
| Dutch phone without country code (`06-36645678`) | `phonenumbers` lib needs country code or default region |
| Minified JSON | Line-level key regex matches only first key per line; corpus uses pretty-printed JSON |
| `.npmrc` key-name boost | `.npmrc` uses a non-standard `//registry/:_authToken=value` format not handled by the INI parser — `_authToken` and `_password` keys provide no boosting context |

## Future Corpus Expansion Ideas

1. **YAML block scalars** — `|` and `>` scalars where values start on the line after the key
2. **Minified JSON** — single-line blob exercising the first-key-per-line limitation
3. **German PII** — CSV with `Nachname`, `Vorname`, `Geburtsdatum`, `Steuer-ID`, German phone numbers
4. **US SSN variations** — `123-45-6789`, `123 45 6789`, bare `123456789`
5. **Mixed-script names** — romanized and non-Latin (Chinese, Arabic) names in the same CSV
6. **`.npmrc` key-name boost** — handle the non-standard `//registry/:key=value` format so `_authToken` and `_password` keys provide boosting context
7. **SQL migration file** — `ALTER TABLE` adding an `ssn` column; tests schema-change SQL

## Provenance of placeholder values

Every value below was chosen so that it cannot point at a real person, organisation, account or network, while Zeppelin still detects it exactly like the value it replaced. The checks were done on 2026-11-11; re-run them before a release or whenever values are added.

### Domains

Every registrable domain in the corpus is either reserved or was verified as **not registered** on 2026-11-11 (registry RDAP or whois, plus DNS returning NXDOMAIN for A, AAAA, NS, MX and SOA):

| Domain | Stands for |
|---|---|
| `sampledatasettest-exampleco.nl`, `.co.uk`, `.de`, `.se`, `.dk`, `.com` | Example operator (Exampleco) |
| `sampledatasettest-fictitious-holdings.nl` | Second company (external infra contractor) |
| `sampledatasettest-acmecorp.nl` | Further vendor (build service) |
| `sampledatasettest-acmemail.nl`, `sampledatasettest-acmemail.com` | Personal mailbox provider (keeps private addresses distinct from work addresses) |

Subdomains (`api.`, `mail.`, `staging.` …) sit in front of these names. Lookups used: `https://rdap.sidn.nl/domain/<name>` (.nl), `https://rdap.verisign.com/com/v1/domain/<name>` (.com), whois at `whois.nic.uk`, `whois.denic.de`, `whois.iis.se`, `whois.punktum.dk`, and DNS via `https://dns.google/resolve`.

Deliberately kept: `example.com` / `example.org` addresses (RFC 2606; they test suppression), `*.internal` and `*.internal.corp` hostnames (never delegated), and public service hosts a realistic config needs (`github.com`, `ghcr.io`, `api.sendgrid.com`, `registry.npmjs.org`).

### Phone numbers

| Numbers | Why they cannot reach a subscriber | Source (checked 2026-11-11) |
|---|---|---|
| Dutch mobiles in 06-366, 06-367, 06-368, 06-369, 06-563, 06-567, 06-890 and pager range 066-7 | 100,000-number blocks not issued to any operator | ACM number register, `https://www.acm.nl/sites/default/files/registers/nummers_csv.zip` (latest change 2026-11-10) |
| `+31601…`, `+31678…`, `+31690…`, `+31698…` | Not issued; also invalid for libphonenumber, so deliberately undetected | same |
| `+31800012345` | 0800 numbers are only issued with 8 or 11 digits | same |
| `+442079460123`, `+441614960123` | Ofcom drama ranges 020 7946 0xxx and 0161 496 0xxx | `https://www.ofcom.org.uk/phones-and-broadband/phone-numbers/numbers-for-drama` |
| `+44 7408 712345` | Block 07408 7 has status "Free" (the drama mobile range 07700 900xxx is rejected by libphonenumber) | Ofcom S7 data, `https://www.ofcom.org.uk/phones-and-broadband/phone-numbers/numbering-data` |
| `+493023125456`, `+49 171 3920045`, `+49 176 04069012` | Bundesnetzagentur drama numbers | Mitteilung 148/2021, `https://www.bundesnetzagentur.de/DE/Fachthemen/Telekommunikation/Nummerierung/_DL/mittlg148_2021.pdf` |
| `+12125550123`, `+1 202-555-0142` | NANPA 555-0100 to 555-0199, reserved for fiction | `https://nanpa.com/numbering/555-line-numbers` |
| `+46 70 174 06 42` | PTS fiction series 070-1740605 to 070-1740699 | PTS page is bot-protected; range taken from `https://en.wikipedia.org/wiki/Fictitious_telephone_number` (secondary source, confirm before release) |

Deliberately kept, because no fiction range or public allocation register was found: `+45 20 12 34 56`, `+919876543210`, `+919876543211`, `+8613912345678`, `+8613987654321`, `+818012345678`, `+821012345678`, `+79161234567`, `+74951234567`, `+40721234567`, `+380931234567`, `+381601234567`, `+381611234567`, `+971501234567`. `+31600000000` is an obvious placeholder.

### BSNs

All 20 valid BSNs are listed in the RvIG test table (`https://www.rvig.nl/test-bsn-a-nummers-omnummertabel`, file "Test burgerservicenummers en A-nummers inclusief omnummertabel.ods"), which states that BSNs from that table can never be linked to existing persons and recommends the `99999…` values (Test-BSN 910 to 1840) for general testing. `999999999` is kept on purpose: it fails the 11-proef and must not be detected.

### IBANs

`NL91ABNA0417164300` and `GB29NWBK60161331926819` are the SWIFT IBAN Registry example values. `NL02ZZZZ0001234567` uses bank code `ZZZZ`, which is not in the Betaalvereniging Nederland BIC list (`https://www.betaalvereniging.nl/kennisbank/iban-en-bic/bic-code/`, file fetched 2026-11-11). The other 16 IBANs fail the mod-97 check, so they cannot be real accounts and are not detected.

### Public IP addresses

| Addresses | Owner and source |
|---|---|
| `150.171.28.10` (`infra/interfaces`), plus `.1`, `.2`, `.3` in the same /24 | `150.171.28.10` was an A record of `bing.com` on 2026-11-11; ARIN RDAP lists 150.171.0.0/16 as Microsoft Corporation |
| `192.178.24.142` (`infra/ifcfg-eth0`), plus `.1`, `.2`, `.3` in the same /24 | `192.178.24.142` was the A record of `google.com` on 2026-11-11; 192.178.0.0/15 is in Google's published ranges (`https://www.gstatic.com/ipranges/goog.json`) |

None of these is one of the well-known public resolvers that Zeppelin skips by default (`flag_well_known_dns`); all are reported as `public-ip` at 0.70.

### Postal addresses

Dutch addresses use self-evident placeholder streets (`Voorbeeld…`, "voorbeeld" means "example"; no such street exists according to PDOK) and postcodes ending in SA or SD, which are never issued (PDOK lists none). UK postcodes end in the unit letters K or V, which are never used. Other countries use placeholder streets with no match in OpenStreetMap. Deliberately kept: `Prinsengracht 789, 3512 JA Utrecht` (there is no Prinsengracht in Utrecht), `123 Main Street, New York, NY 10001` (no Main Street in that ZIP code), `P.O. Box 456, New York, NY 10002`, `Flat 4B Nehru Nagar` and `Room 302 Jing'an District` (no building or street given).

### Certificates

`certs/server.crt` and the certificate in `certs/server-bundle.pem` are self-signed and were re-issued on 2026-11-11 with the original keys, serial numbers and validity dates, for `api.sampledatasettest-exampleco.nl` and `www.sampledatasettest-exampleco.nl`. The state field is omitted so that the PEM files keep their original line counts.

### Re-checking the provenance

Registrations and number allocations change, so repeat these checks before a release and whenever a value is added. Update the dates in this section when you do.

Domains: every registrable domain in the corpus must be reserved or unregistered. List them, then query the registry and DNS for each one that is not reserved:

```bash
# Registrable domains used in the corpus (the list also picks up Java package
# names in logging properties, such as `level.nl`; those are not hostnames)
grep -rhoE '[A-Za-z0-9-]+\.(nl|com|de|se|dk|co\.uk)\b' tests/corpus/synthetic-sensitive-data | sort -u

# .nl and .com: HTTP 404 from the registry RDAP service means "not registered"
# (200 means registered, 429 means rate limited: wait and retry)
curl -s -o /dev/null -w '%{http_code}\n' https://rdap.sidn.nl/domain/sampledatasettest-exampleco.nl
curl -s -o /dev/null -w '%{http_code}\n' https://rdap.verisign.com/com/v1/domain/sampledatasettest-exampleco.com

# Other TLDs: whois at the registry named under "Domains" above, for example
whois -h whois.denic.de -- '-T dn,ace sampledatasettest-exampleco.de'

# DNS: "Status":3 is NXDOMAIN. Repeat for the types A, AAAA, NS, MX and SOA
curl -s 'https://dns.google/resolve?name=sampledatasettest-exampleco.nl&type=NS'
```

A domain that has been registered since the last check must be replaced by one that is not, and the expectation regenerated: the replacement has to produce the same findings.

Phone numbers, BSNs, IBANs, IP addresses and postal addresses: re-open the source named in the corresponding table or paragraph above and confirm the value is still in a range that is reserved for fiction, not issued, or documented as an example. The Dutch number ranges are checked against the ACM register download; a block that has since been issued to an operator must be replaced.

Organisation names: the corpus uses only the placeholder organisations listed in `CLAUDE.md`. Search any new name before adding it.
