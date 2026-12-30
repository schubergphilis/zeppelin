# Sample corpus: synthetic sensitive data

`synthetic-sensitive-data/` is a realistic, entirely AI-generated dataset for testing and validating Zeppelin's detection of secrets, PII, and infrastructure details: a fake enterprise codebase with CSV exports, `.env` files, credential files, certificates, logs, mail and infrastructure config.

All names, email addresses, phone numbers, identifiers, credentials, and infrastructure details in it are synthetic. Any resemblance to real persons, organizations, secrets, or infrastructure is purely coincidental. The data is intentionally realistic (recognizable name formats, valid-looking BSNs, IBANs, and API key patterns) because representative testing is not possible with tokenized or otherwise anonymized values that no longer look real. [Provenance of placeholder values](#provenance-of-placeholder-values) records why each kind of value cannot point at a real party.

| Path | What it is |
|---|---|
| `synthetic-sensitive-data/` | The corpus: the git-tracked files in this directory. Their bytes are the test input: never reformat, lint-fix or "tidy" one. |
| `expected-findings.tsv` | The committed expectation: every finding a scan of the corpus produces, one per line. Generated, never edited by hand. |
| `README.md` | This file: what each corpus file is for, known gaps, and the provenance of the values. |

Nothing else may be added to `tests/corpus/`: every repository-wide check skips this directory, and only `synthetic-sensitive-data/` is scanned by the regression test, so a file placed next to it would be checked by nothing. A test fails on any other tracked file here. New fixtures go into `synthetic-sensitive-data/`.

## The regression test

`tests/test_corpus_regression.py` copies the tracked corpus files to a temporary directory outside the repository, scans the copy with the default plugin set and no cache, and compares the result with `expected-findings.tsv`. It runs in CI on every pull request, so a change in detection shows up as a reviewed diff of that file. This replaces the manual "scan the sample data and compare by eye" step.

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

The summary lines above the rows are compared as well: the detector and library versions, the plugins that ran, the TLP level, the number of files scanned, the files that produced no finding at all (a file that must not trigger is an expectation too), and the totals of active, allowed and suppressed findings overall and per category.

Rows are sorted by file, line and rule, one finding per line, so a diff reads naturally. Findings are compared as a multiset: two identical rows are two findings.

### When the test fails

The failure message lists the summary lines that differ and every finding that changed (same file, line, rule and plugin, different category, confidence, trust, allowed state or match length), disappeared or appeared, followed by the versions of everything that can move detection. CI installs exactly the dependency versions in `uv.lock`, so a failure on a pull request means the pull request moved detection: its code, or a dependency it bumped in `uv.lock`.

### Detector and library versions

The expectation is tied to the versions of everything whose release can move a finding, and names them:

- the `detectors` line: gitleaks and the spaCy model, pinned in `.github/actions/scan/action.yml`;
- the `libraries` line: the Python libraries detection depends on, pinned in `uv.lock` and read from it. These are `phonenumbers` (every release updates the numbering-plan metadata, and the corpus uses unissued ranges on purpose), `email-validator`, `presidio-analyzer`, `spacy` and `pyyaml`. `DETECTION_LIBRARIES` in `tests/test_corpus_regression.py` says why each is there and why others are not.

Bumping a pin therefore fails the test until the expectation is regenerated with the new version. A library bump is a change to `uv.lock` (`uv lock --upgrade-package phonenumbers`), committed together with the regenerated expectation, so its effect on detection is reviewed in the same pull request.

- In CI a missing detector or library, or one of another version, fails the test with a message naming it and both versions. It never skips.
- On your machine a missing one skips the test with an install hint (CI stays authoritative). One of another version still runs the comparison, and a failure names the version difference as a possible cause.
- Regeneration is refused in CI, and refused anywhere unless every detector and library matches its pin, so an expectation produced by other versions cannot be committed by accident.

To match the pins locally, install from the lock (`uv sync --frozen --extra test --extra tui`, see `CONTRIBUTING.md`); `pip install -e ".[test,tui]"` takes the newest releases instead.

### Scanning it by hand

```bash
zeppelin scan tests/corpus/synthetic-sensitive-data/ --no-cache
```

Pass the directory as the only argument: a single directory argument is its own project root, so the result is the one the regression test checks. Without `--no-cache` the scan leaves a `.zeppelin-cache.json` in the corpus directory; it is git-ignored and the test does not look at ignored files, so it does no harm. A scan framed on the repository root is not: `zeppelin scan .` skips the corpus (see below), and naming a single corpus file, or several paths, applies the repository's own `.zeppelin-allow` to it. That is why the test scans a copy.

## How the rest of the repository treats this directory

The corpus is fixture data that looks like source code and credentials, so every repository-wide check is told to leave it alone, each scoped to this directory only:

| Check | Where | Effect |
|---|---|---|
| The repository's own Zeppelin scan (full and diff) | `exclude_paths` in `/.zeppelin.toml` | `tests/corpus/**` is not scanned as part of this repository |
| ruff | `extend-exclude` in `pyproject.toml` | Corpus source files are neither linted nor reformatted |
| pytest | `collect_ignore_glob` in `tests/conftest.py` | Nothing in the corpus is collected or imported |
| Pinned-action check | `_tracked_yaml_files` in `tests/test_action_pins.py` | The corpus CI fixtures, with their deliberately unpinned actions, are not checked |
| GitHub secret scanning and push protection | `/.github/secret_scanning.yml` | Alerts under `tests/corpus/**` are closed as "ignored by configuration" and the directory is exempt from push protection |
| git line-ending conversion | `/.gitattributes` | `tests/corpus/** -text`: files are checked out byte for byte, also with `core.autocrlf=true`, the Git for Windows default. With CRLF line endings the scan gives different findings. |

The wheel does not contain the corpus (it packages `src/zeppelin` only). The source distribution does, together with the rest of the test suite.

A repository-wide test that walks every tracked file must skip this directory. `tests/test_action_pins.py`, which requires every `uses:` line in a tracked YAML file to be pinned, does: `ci/github_actions_deploy.yml` deliberately looks like a careless workflow. The location is defined once, in `tests/corpus_paths.py`; tests import it, and `tests/test_corpus_regression.py` checks that the three configuration files in the table above name the same path.

## Changing the corpus

1. Add fixture files to `synthetic-sensitive-data/` only, and `git add` them: the corpus is the set of tracked files, and the test names any file there that is neither tracked nor ignored.
2. Use placeholder values only, following the conventions in `CLAUDE.md` and the provenance section below. A value that is expected to be detected cannot use a reserved name such as `example.com`, which Zeppelin suppresses by design, so new domains, phone numbers and identifiers need the same proof of non-existence as the existing ones.
3. Do not reformat existing files or change values in passing. Line numbers, lengths, line endings and neighbouring values all feed detection.
4. Regenerate `expected-findings.tsv` and review the diff. The same command rewrites the generated **Expected findings** line of each per-file section below; give a new file its own `### <path>` section with such a line, and bring the hand-written notes of every file whose findings moved up to date.
5. Add the new values to the provenance section, with the date and source of the check.

## Directory Contents

One section per corpus file. `expected-findings.tsv` is authoritative for what a scan reports; these notes say what each file is there to exercise and point at the lines that matter, so that a diff of the expectation can be judged.

The **Expected findings** line of each section is generated from the expectation (the regeneration command rewrites it, and a test fails when it is out of step): the number of findings per rule, with every state other than plain "confirmed" spelled out. Everything else is written by hand and was checked against the expectation line by line. "Not reported" means the expectation has no finding for that value, not even a suppressed one. Where a file was meant to show a behaviour that today's detection does not show, the note says what is observed and the intent is kept under [Open questions](#open-questions).

Three things recur and are not repeated in every section:

- Addresses at `example.org` and `example.com` are never reported (reserved domains, suppressed by design).
- The provider keys in the corpus are placeholder-patterned values and are never reported as such: Stripe (`sk_live_XXXX…`, 10 lines), SendGrid (`SG.ABCDEFGH…`), OpenAI (`sk-ABCDEFGH…`), and the AWS documentation key pair (`AKIAIOSFODNN7EXAMPLE` with its secret, and `AKIAI44QH8DHBEXAMPLE`). The only credentials that a provider-specific rule reports are the GitHub PAT, the npm token and the PyPI token.
- `[pii-dataset]` and `[test]` in the terminal output are metadata flags. They are not part of the expectation.

### csv/idp_users_export.csv
Identity-provider user export with camelCase column headers: 13 people and a "Test User" placeholder row.

**Expected findings (98):** 39 `column-inferred-address`, 26 `column-inferred-name`, 17 `email`, 4 `person-name`, 12 `phone`.
- Dutch, English, Indian, Chinese, Japanese, Korean, Russian, Romanian, Ukrainian and Serbian names; postal addresses in European and Asian formats.
- Cells under `firstName`, `lastName` and `middleName` are reported as `column-inferred-name`, cells under `streetAddress`, `city` and `zipCode` as `column-inferred-address`, all between 0.92 and 0.95. The camelCase headers are recognised (`firstName` is read as `first_name`).
- Three multi-word name cells (`van der Berg` on line 3, `Bakker-de Groot` on line 4, `Rajesh Kumar` on line 7) are reported as `person-name` by `presidio_pii` instead of as `column-inferred-name`. The model tags `Bakker-de Groot` together with the cells that follow it on the row; the name is recovered from that entity.
- `Nehru Nagar` on line 7 is reported as `person-name` as well. It is part of the street address `Flat 4B Nehru Nagar` and not a person's name: the model tags it together with the cells that follow it, and the two words are recovered from that entity. The cell is also reported as `column-inferred-address`. See [Open questions](#open-questions).
- Rows 8 to 14 use `example.org` addresses; the `email` finding on those rows is the manager's address in the last column.
- Two phone numbers are not reported: `+31698765432` on line 3 (an unissued range that `phonenumbers` rejects) and the placeholder `+31600000000` on line 15.
- The "Test User" row (line 15) yields one `column-inferred-name` and nothing else.
- All findings carry `[pii-dataset]`.

### csv/orders_export.csv
E-commerce order export with mixed PII and business data, 9 orders.

**Expected findings (33):** 1 `bsn`, 10 `column-inferred-address`, 9 `column-inferred-name`, 3 `email`, 1 `person-name`, 9 `phone`.
- `customer_name` cells are reported as `column-inferred-name` and the address cells as `column-inferred-address` (one per row; two on line 6, where the billing address differs from the shipping address). Rows 7 to 10 end slightly lower (0.94 and 0.84) than rows 2 to 6 (0.95).
- All nine phone numbers are reported: NL, UK, DE, US, UAE, IN, RO and RU formats.
- Three `email` findings (rows 2 to 4); the other six rows use `example.org`.
- Line 4: the `order_id` is `999994931`, which passes the BSN 11-proef. It is reported as `bsn`, confirmed, at 0.95. See [Open questions](#open-questions).
- Line 4 also has a `person-name` finding at 0.95 on `JA Utrecht` (the postcode letters and the city). See [Open questions](#open-questions).
- All findings carry `[pii-dataset]`.

### config/.env
Full-featured `.env` with credentials and sensitive config.

**Expected findings (12):** 1 `connection-string`, 1 `connection-string-host`, 1 `email`, 1 `generic-api-key`, 1 `github-pat`, 3 `hardcoded-secret`, 2 `internal-hostname`, 1 `phone`, 1 `private-ip`.
- `DATABASE_URL` (line 2) gives three findings: `connection-string` (SECRET), `connection-string-host` (INFRASTRUCTURE) and `hardcoded-secret`. The password and host of the URL are not read as an e-mail address.
- `DB_HOST` private IP (line 3), `DB_PASSWORD` (line 5, `generic-api-key` and `hardcoded-secret`), GitHub PAT (line 11, `github-pat` and `hardcoded-secret`), admin email and phone (lines 31, 32), two internal hostnames (lines 35, 36).
- Not reported: the Stripe, SendGrid and OpenAI keys (lines 10, 12, 13), the AWS key pair (lines 16, 17), and `AWS_ACCOUNT_ID=123456789012` (line 19; the same account ID is reported in other files, see [Open questions](#open-questions)).
- Not reported, as intended: `APP_NAME=CustomerPortal`, `LOG_LEVEL`, `DEBUG`, `PORT`, `NODE_ENV`, `TZ`, `MAX_RETRIES`, and the non-secret database fields.

### config/.env.example
Placeholder template.

**Expected findings:** none.
- Nothing is reported: `changeme`, `${DB_PASSWORD}`, `ghp_XXXX…`, `sk_live_XXXX…`, the AWS documentation key pair, `admin@example.com`, `+31600000000`.

### config/credentials
AWS CLI credentials file with a `[default]` and a `[production]` profile.

**Expected findings (1):** 1 `hardcoded-secret`.
- The only finding is the `[production]` secret access key (line 7), as `hardcoded-secret`.
- Both access key IDs and the `[default]` secret are AWS documentation examples and are not reported. The corpus has no true positive for an AWS access key ID.

### config/config
AWS CLI config file.

**Expected findings:** none.
- Region values (`eu-west-1`, `eu-central-1`) are not reported, as intended.
- `endpoint_url = https://api.prod.sampledatasettest-exampleco.nl` (line 7) is not reported either. See [Open questions](#open-questions).

### config/.pgpass
PostgreSQL password file, two lines.

**Expected findings (4):** 2 `pgpass-host`, 2 `pgpass-password`.
- The `credential_files` plugin reports the password in the fifth colon-delimited field of both lines (`pgpass-password`) and both hosts (`pgpass-host`): `db-prod.internal` and the private IP `10.2.3.4`.

### config/.docker/config.json
Docker registry auth config with two `auth` entries: `registry.internal.corp` (base64 of `deploy-bot:xK9mP2nL5qR8vW`) and `ghcr.io` (base64 of `ci-user:ghp_xK9mP2nL5qR8vWaBcDeFgHiJkLm`).

**Expected findings (9):** 2 `docker-auth-password`, 2 `docker-auth-registry` (1 review), 2 `generic-api-key`, 2 `hardcoded-secret` (1 review), 1 `internal-hostname`.
- `credential_files` decodes both entries: `docker-auth-password` for each password at 0.90, and `docker-auth-registry` for each host, `registry.internal.corp` at 0.85 and the public `ghcr.io` at 0.65 (review). These four findings have no line number.
- The base64 `auth` values themselves (lines 4, 7) are also reported as `generic-api-key` and `hardcoded-secret`.
- `registry.internal.corp` as a JSON key (line 3) is reported as `internal-hostname`.

### config/.my.cnf
MySQL client configuration (INI format).

**Expected findings (5):** 1 `email`, 2 `hardcoded-secret`, 1 `person-name`, 1 `private-ip`.
- The two passwords are reported as `hardcoded-secret` on their own lines (6 and 13); `host=10.3.5.7` (line 7) as `private-ip`.
- The author comment on line 2 gives a `person-name` and an `email`.
- `user=` values are not reported.

### config/.npmrc
npm registry configuration.

**Expected findings (7):** 1 `email`, 2 `generic-api-key`, 1 `hardcoded-secret`, 2 `internal-hostname`, 1 `npm-access-token`.
- Line 3: the npmjs.org token is 39 characters and is reported as `generic-api-key`. Line 4: the 40-character token of the internal registry is reported as `npm-access-token`.
- Line 5: the base64 `_password` is reported as `generic-api-key` and `hardcoded-secret`.
- `npm.internal.corp` (lines 4, 5) is reported as `internal-hostname`; the `email=` value on line 6 as `email`.
- Known gap: `.npmrc` uses a `//registry.host/:_authToken=value` form that the INI parser does not read as `key = value`, so the `_authToken` and `_password` key names give no context.

### config/.pypirc
PyPI configuration (INI format).

**Expected findings (6):** 1 `generic-api-key`, 3 `hardcoded-secret`, 1 `internal-hostname`, 1 `pypi-upload-token`.
- Line 9: the PyPI token is reported as `pypi-upload-token` and `hardcoded-secret`. Line 13: the TestPyPI token as `generic-api-key` and `hardcoded-secret`.
- Line 18: the plain-text password of the private index as `hardcoded-secret`; line 16: `pypi.internal.corp` as `internal-hostname`.

### config/.netrc
Netrc credentials file with two machines.

**Expected findings (5):** 1 `email`, 1 `github-pat`, 2 `netrc-host`, 1 `netrc-password`.
- First machine: `github.com` (line 1) as `netrc-host`, the `login` address (line 2) as `email`, the GitHub PAT in the `password` field (line 3) as `github-pat`.
- Second machine: `nexus.internal.corp` (line 5) as `netrc-host`, its plain password (line 7) as `netrc-password`. Both come from the `credential_files` plugin, which reads the file as a token stream.

### config/.htpasswd
Apache htpasswd file.

**Expected findings:** none.
- Nothing is reported, as intended: neither the hashed passwords (bcrypt `$2y$`, MD5 `$apr1$`) nor the user names.

### config/odbc.ini
ODBC data source config (three PostgreSQL entries and one Oracle entry).

**Expected findings (8):** 4 `hardcoded-secret` (4 review), 2 `internal-hostname`, 2 `private-ip`.
- The four `Pwd` values are reported as `hardcoded-secret` at 0.75 (review).
- The four `Server` values are reported: two private IPs and two internal hostnames.

### config/application.properties
Spring Boot `application.properties`.

**Expected findings (18):** 1 `aws-account-id`, 1 `aws-arn`, 4 `email`, 1 `generic-api-key`, 5 `hardcoded-secret` (1 review), 2 `internal-hostname`, 2 `person-name` (1 review), 1 `phone`, 1 `private-ip`.
- Passwords under dotted keys are reported as `hardcoded-secret`: datasource (line 13, also `generic-api-key`), Redis (line 27, review), mail (line 37); so are the Stripe webhook secret (line 45) and the JWT secret (line 68).
- The JDBC URL on line 11 carries no credentials and gives only a `private-ip`.
- The SNS ARN `arn:aws:sns:eu-west-1:123456789012:customer-events` (line 55) gives `aws-arn` and `aws-account-id`.
- Two internal hostnames (lines 25, 34); admin name, email and phone (lines 60 to 62); mail user and support address.
- Line 2 names the author as `Jan de Vries <…>`: the address is reported, the name is not. The reviewer's name on line 3 is. See [Open questions](#open-questions).
- Not reported: the Stripe key (line 44), the AWS key pair (lines 51, 52), the bucket name, the CORS origins.

### config/settings.ini
Python `ConfigParser`-style INI.

**Expected findings (19):** 1 `aws-account-id`, 5 `email`, 1 `generic-api-key`, 1 `github-pat`, 4 `hardcoded-secret` (1 review), 2 `internal-hostname`, 2 `person-name`, 2 `phone`, 1 `private-ip`.
- `[database]`, `[redis]`, `[smtp]`: host values (one private IP, two internal hostnames) and the three passwords (`hardcoded-secret`; the database password also `generic-api-key`).
- `[api_keys]`: only the GitHub PAT (line 40) is reported.
- `[aws]`: only `account_id` (line 46, `aws-account-id` at 0.85).
- `[admin]` and `[support]`: name, two email addresses, two phone numbers (including `+31800012345`). The SMTP user and sender addresses (lines 30, 33) are reported as well.
- `[security]`: the JWT secret (line 59).
- The author's name and address in the `;` comment on line 2.
- Not reported: `from_name = Exampleco Nederland BV` (an organisation, not a person).

### code/django_settings.py
Django settings with embedded credentials.

**Expected findings (9):** 1 `bsn` (1 allowed), 1 `connection-string-host`, 1 `email`, 1 `hardcoded-secret`, 2 `internal-hostname`, 2 `person-name` (1 review), 1 `private-ip`.
- `SECRET_KEY` with the `django-insecure-` prefix (line 14) as `hardcoded-secret`.
- `DATABASES`: the private IP in `HOST` (line 51). The fallback password in `os.environ.get('DB_PASSWORD', 'fallback_pass_xyz')` (line 55) is not reported. See [Open questions](#open-questions).
- The Redis URL (line 62) as `connection-string-host`; `ALLOWED_HOSTS` and `EMAIL_HOST` as `internal-hostname`.
- Maintainer name and address, reviewer name (lines 4, 5).
- Inline allow: `TEST_BSN = '999994931'  # zeppelin: allow(bsn, ...)` on line 77 is the corpus's one allowed finding.

### code/deploy.sh
Shell deployment script.

**Expected findings (8):** 2 `email`, 1 `generic-api-key`, 1 `github-pat`, 2 `hardcoded-secret` (1 review), 1 `person-name` (1 review), 1 `private-ip`.
- `DB_PASSWORD` (line 6) as `generic-api-key` and `hardcoded-secret`; `API_TOKEN` (line 7) as `github-pat` and `hardcoded-secret`.
- The SSH target's private IP (line 10); the maintainer's name and address (line 2); the contact address in `echo` (line 16).
- Not reported: the `Authorization: Bearer sk_live_XXXX…` header of the `curl` command (line 13) and the URL it posts to.

### code/Dockerfile
Dockerfile with embedded config.

**Expected findings (5):** 1 `email`, 1 `generic-api-key`, 1 `hardcoded-secret`, 1 `person-name`, 1 `private-ip`.
- `ENV DB_HOST` (private IP) and `ENV DB_PASSWORD` (`generic-api-key` and `hardcoded-secret`); the maintainer's name and address in the comment on line 3.
- Not reported: `ENV API_KEY` (the Stripe placeholder) and, as intended, `APP_NAME=CustomerPortal`.

### code/app.ts
TypeScript application config and API client.

**Expected findings (14):** 1 `aws-account-id`, 1 `bsn`, 4 `email`, 1 `generic-api-key` (1 review), 1 `hardcoded-secret` (1 review), 1 `iban`, 2 `person-name` (2 review), 2 `phone`, 1 `private-ip`.
- Typed config: the database password (line 58, `generic-api-key` and `hardcoded-secret`, both review), the private IP `10.2.3.4` as database host, the admin email and phone, the AWS account ID `123456789012` (line 74, at 0.85).
- Test fixture at the end: BSN (line 131), phone and IBAN (lines 135, 136). Its `example.org` address is not reported.
- Author and last-modified names and addresses in the header comment (lines 4, 5).
- Not reported: the Stripe, SendGrid and OpenAI keys (lines 61 to 63), the AWS key pair (lines 71, 72), and the `Authorization: Bearer ${…}` template lines, which hold no literal.

### infra/interfaces
Ubuntu/Debian `/etc/network/interfaces` static network configuration for a production web server.

**Expected findings (6):** 2 `private-ip`, 4 `public-ip` (4 review).
- Public IPs `150.171.28.10` (address), `150.171.28.1` (gateway), `150.171.28.2` and `150.171.28.3` (DNS, both on line 12): `public-ip` at 0.70 (review).
- Private IPs `10.10.50.4` and `10.10.50.1` on the management interface: `private-ip` at 0.95.
- The netmask `255.255.255.0` is not reported, as intended.

### infra/ifcfg-eth0
RHEL/CentOS `/etc/sysconfig/network-scripts/ifcfg-eth0` static network configuration for a production API server.

**Expected findings (4):** 4 `public-ip` (4 review).
- Public IPs `192.178.24.142` (IPADDR), `192.178.24.1` (GATEWAY), `192.178.24.2` and `192.178.24.3` (DNS): `public-ip` at 0.70 (review).
- The netmask `255.255.255.224` is not reported, as intended.

### infra/main.tf
Terraform infrastructure config.

**Expected findings (24):** 3 `aws-account-id`, 3 `aws-arn`, 6 `cidr-range`, 1 `cloud-resource-id`, 3 `email`, 1 `hardcoded-secret` (1 low), 1 `internal-hostname`, 2 `person-name`, 4 `private-ip`.
- CIDR ranges: the VPC (`10.0.0.0/16`, lines 16 and 67), two subnets (lines 30, 40) and the two ingress ranges `10.2.0.0/24` and `172.16.5.0/24` (line 59) are reported as `cidr-range`; the subnets and ingress ranges also as `private-ip`. `0.0.0.0/0` (line 74) is not reported.
- The template ARN `arn:aws:s3:::${var.bucket_name}/*` (line 98) is not reported, as intended.
- The three literal ARNs (lines 86, 105, 129) give `aws-arn` and `aws-account-id` each.
- Line 105, a Secrets Manager ARN ending in `secret:app-db-password-*`, also gives a `hardcoded-secret` at 0.485: the corpus's one LOW finding, which does not affect the TLP level.
- The AMI ID (line 113) as `cloud-resource-id`.
- Resource tags with a person's name and address (lines 23, 24 and 119, 120).
- Lambda environment: `DB_HOST` as `internal-hostname` and `ADMIN_EMAIL`. The SendGrid key on line 135 is not reported.

### structured/app_config.json
Nested JSON application config.

**Expected findings (10):** 1 `email`, 1 `generic-api-key`, 1 `hardcoded-secret`, 2 `internal-hostname`, 2 `key-inferred-name` (2 suppressed), 1 `person-name`, 1 `phone`, 1 `private-ip`.
- The database password (line 12), two internal hostnames (lines 8, 24), the monitoring IP (line 26), and the admin's name, email and phone (lines 19 to 21).
- The two `name` keys that hold no person (`"CustomerPortal"`, `"production_db"`) are `key-inferred-name` at 0.35: suppressed.
- The false-positive traps are not reported, as intended: version string `9.8.7.6543`, UUID, build `20260115-0842`, hex colour `#FF5733`.
- Not reported: both entries under `api_keys`, and `cdn_endpoint`.

### structured/k8s_secrets.yaml
Kubernetes Secret followed by a Docker Compose document.

**Expected findings (8):** 1 `connection-string`, 1 `connection-string-host`, 1 `email`, 1 `generic-api-key`, 2 `hardcoded-secret` (1 review), 1 `key-inferred-name` (1 suppressed), 1 `private-ip`.
- `database-url` (line 9): `connection-string` (SECRET) and `connection-string-host` (INFRASTRUCTURE).
- `smtp-password` (line 11) as `hardcoded-secret` at 0.73 (review). `metadata.name: app-secrets` is `key-inferred-name` at 0.35: suppressed.
- Docker Compose `environment` block: private IP, database password, admin address.
- Not reported: `api-key` (the Stripe placeholder, line 10) and the AWS key pair (lines 22, 23).

### structured/database_dump.sql
PostgreSQL dump with schema and INSERT statements.

**Expected findings (10):** 2 `bsn`, 2 `email`, 2 `iban`, 4 `phone`.
- The two complete `INSERT INTO customers` rows (lines 29, 30) each give four distinct findings on one line: `bsn`, `email`, `iban`, `phone`. BSNs `999990019` and `999990068`; IBANs `NL91ABNA0417164300` and `GB29NWBK60161331926819`.
- `999999999` (line 31) fails the 11-proef and is not reported, as intended; neither is anything else on that "Test User" row.
- Lines 32 and 33 give only a `phone`: their addresses are at `example.org`.
- The names in the INSERT rows and the whole business-only `orders` table are not reported.

### structured/hrm_employees.json
HRM system API response with Dutch field names (a paged `skip`/`take`/`rows` envelope), 20 employee records.

**Expected findings (237):** 20 `bsn`, 36 `email`, 4 `iban`, 62 `key-inferred-address`, 20 `key-inferred-dob`, 65 `key-inferred-name`, 30 `phone`.
- `Burgerservicenummer`: 20 unique BSNs, all passing the 11-proef, all reported.
- `structured_pii` reports name keys (`Voornaam`, `Roepnaam`, `Achternaam` in every record, `Tussenvoegsel` in the 5 that have one) as `key-inferred-name`, address keys (`Straatnaam`, `Postcode`, `Woonplaats` in every record, `Huisnummertoevoeging` in the 2 that have one) as `key-inferred-address`, and `Geboortedatum` as `key-inferred-dob`.
- 36 of the 40 email addresses are reported; the other 4 are at `example.org`.
- 30 of the 40 phone numbers are reported; the other 10 are in unissued ranges that `phonenumbers` rejects (see the provenance section).
- 4 of the 20 IBANs are reported; the other 16 fail the mod-97 check by design.
- `BrutoMaandsalaris`, `Initialen`, `Huisnummer` and the null fields of the terminated employee are not reported.
- 147 of the 237 findings carry `[pii-dataset]`.

### structured/team_directory.yaml
On-call roster and team directory for a platform engineering team: 7 members and 2 escalation contacts (Dutch, German, Swedish, Danish, British, American).

**Expected findings (48):** 10 `email`, 7 `key-inferred-address`, 7 `key-inferred-dob`, 14 `key-inferred-name`, 2 `person-name`, 8 `phone`.
- All 10 email addresses are reported, including the owner address in the comment on line 3.
- 8 of the 9 phone numbers are reported. `+31 6 98765432` (line 65) is in an unissued range that `phonenumbers` rejects.
- For each member, `first_name` and `last_name` are reported as `key-inferred-name` at 0.95, `city` as `key-inferred-address` at 0.85 and `date_of_birth` as `key-inferred-dob` at 0.90.
- The escalation contacts use a bare `name:` key. Both names are reported as `person-name` by `presidio_pii` at 0.85 (lines 99, 103). See [Open questions](#open-questions).

### logs/app.log
Application log with embedded PII, 9 lines.

**Expected findings (11):** 3 `email`, 1 `iban`, 1 `internal-hostname`, 1 `person-name`, 5 `private-ip`.
- Email addresses, private IPs, an IBAN, a person's name and an internal hostname in `key=value` log lines.
- The two `example.org` addresses (lines 8, 9) are not reported; the private IPs on those lines are.

### logs/deploy_transcript.txt
Output of a deployment script as Windows PowerShell 5.1 writes it with `>`: UTF-16, little-endian, with a byte order mark and CR LF line ends, 6 lines. Every second byte of the file is NUL. It is there so that a text file in this encoding is read like any other; its values all occur elsewhere in the corpus.

**Expected findings (8):** 1 `email`, 1 `github-pat`, 2 `hardcoded-secret`, 1 `odbc-connection-string`, 1 `person-name`, 2 `private-ip`.
- Line 2 and line 3: the private IP of the database server; line 3 also holds the ODBC-style connection string with its password.
- Line 4: the GitHub PAT of `config/settings.ini`.
- Line 5: a person's name and e-mail address.
- gitleaks matches raw bytes and reports nothing in this file, so the PAT on line 4 comes from `secrets_regex` alone; in `config/settings.ini` gitleaks reports the same value.

### docs/api_documentation.md
Markdown API documentation.

**Expected findings (14):** 5 `email`, 2 `env-url` (2 review), 6 `person-name` (6 review), 1 `phone`.
- The placeholders (`${API_KEY}`, `your-api-key-here`) are not reported, as intended.
- The staging URL is reported as `env-url` at 0.75 (review), in the `curl` example (line 22) and in the environments table (line 32). The production URL in the same table (line 33) is not reported. See [Open questions](#open-questions).
- Six names in prose and in the JSON response example, all `person-name` between 0.74 and 0.78 (review); five email addresses; the phone number of the JSON example (line 48).

### certs/server.key
RSA-2048 private key.

**Expected findings (1):** 1 `private-key`.
- The whole PEM block is one `private-key` finding, attributed to line 1.

### certs/server.crt
Self-signed X.509 certificate (`CN=api.sampledatasettest-exampleco.nl`).

**Expected findings:** none.
- Not reported, as intended: a certificate is public material.

### certs/server-bundle.pem
Combined PEM bundle: private key followed by certificate (`CN=www.sampledatasettest-exampleco.nl`).

**Expected findings (1):** 1 `private-key`.
- One `private-key` finding for the key block. The certificate block gives no second finding.

### ci/.gitlab-ci.yml
GitLab CI/CD pipeline (it does not execute: it is not at a repository root).

**Expected findings (18):** 1 `connection-string`, 1 `curl-auth-header`, 4 `email`, 1 `env-url`, 1 `generic-api-key`, 2 `hardcoded-secret`, 4 `key-inferred-name` (4 suppressed), 1 `person-name` (1 review), 3 `private-ip`.
- Hardcoded `DB_PASSWORD` (line 16, `generic-api-key` and `hardcoded-secret`), `POSTGRES_PASSWORD` (line 54), and `TEST_DATABASE_URL` with a password (line 58, `connection-string`).
- The SendGrid key in the `Authorization: Bearer` header of a `curl` command is reported as `curl-auth-header`, attributed to line 126, where the command starts.
- The staging URL (line 90) as `env-url`; private IPs `10.2.3.4` and `10.5.6.7`; the maintainer's name and address; three more addresses.
- The four `name:` keys of services and environments are `key-inferred-name` at 0.35: suppressed.
- Not reported: `STRIPE_SECRET_KEY` (line 17), `DEPLOY_TOKEN` (line 93, whose value is the AWS documentation secret), and, as intended, the CI variable references (`$CI_REGISTRY_PASSWORD`, `$PROD_SSH_KEY`, …).

### ci/github_actions_deploy.yml
GitHub Actions workflow (it does not execute: it is not under `.github/workflows/`). Its actions are deliberately pinned to tags, not SHAs.

**Expected findings (19):** 1 `curl-auth-header`, 4 `email`, 1 `generic-api-key`, 1 `hardcoded-secret`, 9 `key-inferred-name` (9 suppressed), 1 `person-name`, 2 `private-ip`.
- Hardcoded `DB_PASSWORD` (line 18, `generic-api-key` and `hardcoded-secret`).
- The SendGrid key in the `curl` command is reported as `curl-auth-header`, attributed to line 91.
- Private IP `10.2.3.4` (lines 79, 84); four email addresses; `Jan de Vries` in an `echo` (line 85) as `person-name`. The same name in the author comment on line 2 is not reported.
- The nine workflow and step `name:` keys are `key-inferred-name` at 0.35: suppressed.
- Not reported: `STRIPE_KEY` (line 19), `DEPLOY_TOKEN` (line 82), and, as intended, the `${{ secrets.* }}` references.

### email/message.eml
Multipart RFC 2822 email (Dutch HR onboarding, `multipart/alternative`).

**Expected findings (25):** 2 `bsn`, 12 `email`, 7 `person-name` (6 review), 4 `phone`.
- Both MIME parts are scanned as one stream, so the body values appear twice: BSN `999994396` (lines 22 and 68), the employee's work and private addresses, her phone number.
- Header addresses in `From:`, `To:` and `CC:`; the display names of `From:` and `CC:` as `person-name` (review). The `To:` display name is not reported. The `Message-ID` (line 6) is reported as an `email`.
- `Naam: Priya Patel` (line 21) as `person-name`; the Dutch labels (`BSN:`, `E-mail werk:`, `Telefoon mobiel:`) precede the values.
- The manager's name in the HTML part (line 81) as `person-name` (review). The model tags it together with the HTML-escaped address and the closing tags that follow; the name is recovered from that entity. The same name in the plain-text part (line 39) is tagged cleanly.
- IBAN `NL95RABO0056789012` (lines 30, 75) fails the mod-97 check by design and is not reported.

### email/maildir/new/1736925300.M524287P10234.mail.sampledatasettest-exampleco.nl
Maildir-format message without a file extension: a forwarded monitoring alert. It shows that extensionless files are scanned.

**Expected findings (26):** 1 `aws-account-id`, 1 `connection-string`, 12 `email`, 1 `github-pat`, 2 `internal-hostname`, 4 `person-name` (2 review), 1 `phone`, 4 `private-ip`.
- `Received:` header (line 3): relay hostname and private IP `10.5.6.7`.
- In the alert: host and IP (line 33), the AWS account ID (line 34), the connection string `postgresql://app_user:…@10.2.3.4:5432/production_db` (line 40, `connection-string` and `private-ip`), the GitHub PAT (line 43), a session IP (line 53).
- Customer name, address and phone (lines 49 to 51); header and signature addresses; the `Message-ID` (line 10) is reported as an `email`.
- Not reported: the Stripe key on line 46.

## Open questions

Behaviour that a corpus file was written to show, or that a reader would expect, and that the expectation does not show. Nothing here is fixed by editing the corpus or the expectation; each needs a decision about detection.

| Where | Intended or expected | Observed |
|---|---|---|
| `csv/orders_export.csv` line 4 | The BSN-shaped `order_id` sits in a business column and should end LOW. | `bsn`, confirmed, 0.95. The business-column lowering does happen (0.57, LOW, with the cell in isolation) and is then undone by co-occurrence boosting from the other PII columns, up to the 0.95 cap. Should boosting be able to cancel that lowering? |
| `config/config` line 7; `docs/api_documentation.md` line 33 | An internal production endpoint URL is infrastructure detail. | Not reported. No detector covers production host names: the `env-url` keywords exclude `prod` and `production`, while staging URLs are reported. |
| Stripe, SendGrid and OpenAI keys, in twelve files | The files list them among their hardcoded credentials. | Never reported by a provider rule: the values are placeholder-patterned. A random-looking `sk_live_` value in the same position is reported as `stripe-access-token`. The SendGrid key is caught twice, generically, as the bearer token of a `curl` command. The corpus has no true positive for these three providers. |
| AWS access keys, on eight lines | The files list AWS key pairs among their credentials. | Never reported, correctly: every key is an AWS documentation example on the suppression list. The corpus has no true positive for an AWS access key ID. |
| `config/.env` line 19 | `AWS_ACCOUNT_ID=123456789012` is the same account ID as elsewhere. | Not reported here, while `account_id = 123456789012` in `config/settings.ini` and the same value in `code/app.ts` are reported as `aws-account-id` at 0.85. |
| `code/django_settings.py` line 55 | The `DATABASES` password. | The literal fallback in `os.environ.get('DB_PASSWORD', 'fallback_pass_xyz')` is not reported. |
| `structured/team_directory.yaml` lines 99, 103 | An ambiguous bare `name:` key starts at 0.35 and reaches 0.45 (LOW) with two PII siblings. | `person-name` at 0.85, confirmed: `presidio_pii` reports the value itself, and that finding replaces the key-inferred one. |
| `csv/orders_export.csv` line 4 | Postcode and city are part of an address. | `JA Utrecht` (from `3512 JA Utrecht`) is reported as a `person-name` at 0.95. |
| `csv/idp_users_export.csv` line 7 | A street name is part of an address. | `Nehru Nagar` (from `Flat 4B Nehru Nagar`) is reported as a `person-name` at 0.95, next to the `column-inferred-address` finding for the cell. |
| `config/application.properties` line 2; `ci/github_actions_deploy.yml` line 2 | An author named in a comment. | `Jan de Vries` is not reported on these two lines, and is reported as `person-name` on comparable lines of other files. |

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
