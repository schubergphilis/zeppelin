# Plugins: Regex PII

## Purpose

Detects nationally-issued identity numbers, financial identifiers, email addresses, and phone numbers in scanned files using regex patterns and validation algorithms (checksums, date rules, library-based parsing). Each detector produces findings with a confidence score reflecting the strength of evidence.

## Requirements

### Requirement: bsn-detection

The system SHALL detect a 9-digit number at a word boundary that passes the 11-proef checksum as a BSN with confidence 0.95.

The system SHALL suppress a 9-digit number that fails the 11-proef checksum.

The system SHALL suppress BSN value 000000000 even though it passes the checksum (not a real BSN).

The system SHALL not match digits embedded in a longer number (word boundary enforcement).

Detects Dutch burgerservicenummers (BSN). A BSN is exactly 9 digits. Validation uses the 11-proef checksum: weights 9,8,7,6,5,4,3,2,-1 applied to each digit, sum divisible by 11. Confidence 0.95 because the 11-proef checksum is strong (1-in-11 false positive rate on random 9-digit numbers, further reduced by word-boundary matching).

#### Scenario: valid BSN detected

- GIVEN text containing "bsn: 123456782"
- WHEN the BSN detector runs
- THEN a finding with rule_id "bsn" and confidence 0.95 is produced

#### Scenario: invalid checksum suppressed

- GIVEN text containing "bsn: 123456789"
- WHEN the BSN detector runs
- THEN no finding is produced

#### Scenario: all-zeros suppressed

- GIVEN the value "000000000"
- WHEN BSN validation runs
- THEN the result is suppressed (None)

#### Scenario: digits inside longer number not matched

- GIVEN text containing "id=12345678901" (11 digits, no word boundary for any 9-digit substring)
- WHEN the BSN detector runs
- THEN no BSN finding is produced

#### Boundary: input length

- True negative: "12345678" (8 digits) -- too short
- True negative: "12345678X" -- non-digit character

#### Known tradeoff: collision with other 9-digit numbers

Random 9-digit numbers have a ~1/11 chance of passing the 11-proef. In files containing many numeric identifiers (database dumps, log files), false positives are possible. Word-boundary matching and the checksum together keep the rate acceptable.
### Requirement: steuer-id-detection

The system SHALL detect an 11-digit number at a word boundary with first digit 1-9, valid digit frequency, and passing Mod-11,10 check digit as a Steuer-ID with confidence 0.95.

The system SHALL suppress numbers with a leading zero.

The system SHALL suppress numbers failing the digit frequency constraint.

The system SHALL suppress numbers failing the Mod-11,10 check digit.

Detects German Steuerliche Identifikationsnummers (Steuer-ID). An 11-digit number where the first digit is 1-9. Positions 1-10 must have exactly one digit appearing 2 or 3 times (no digit more than 3 times). The 11th digit is a check digit computed via the iterative Mod-11,10 algorithm. Confidence 0.95 because the combination of frequency constraint and Mod-11,10 checksum is highly selective.

#### Scenario: valid Steuer-ID detected

- GIVEN text containing "tax_id = '86095742719'"
- WHEN the Steuer-ID detector runs
- THEN a finding with rule_id "steuer_id" and confidence 0.95 is produced

#### Scenario: wrong check digit suppressed

- GIVEN the value "86095742710"
- WHEN Steuer-ID validation runs
- THEN the result is suppressed

#### Scenario: leading zero suppressed

- GIVEN the value "06095742719"
- WHEN Steuer-ID validation runs
- THEN the result is suppressed

#### Scenario: digit appearing 4+ times suppressed

- GIVEN the value "11111742719" (digit 1 appears 5 times in positions 1-10)
- WHEN Steuer-ID validation runs
- THEN the result is suppressed

#### Boundary: input length

- True negative: "1234567890" (10 digits) -- too short
### Requirement: personnummer-detection

The system SHALL detect YYMMDD-NNNN format numbers passing Luhn validation with confidence 0.95.

The system SHALL accept "+" as separator (born 100+ years ago).

The system SHALL accept YYYYMMDD-NNNN 12-digit century form, stripping the century prefix before Luhn validation.

The system SHALL suppress numbers failing the Luhn check digit.

Detects Swedish personnummers. Format YYMMDD-NNNN (10 digits with separator) or YYYYMMDD-NNNN (12 digits with separator). The separator may be "-" (standard) or "+" (indicates person is 100+ years old). Validation uses Luhn algorithm over the 9-digit base (after stripping century prefix if present). Confidence 0.95 because Luhn over a date-prefixed number is highly discriminating.

#### Scenario: valid personnummer detected

- GIVEN text containing "personnr: 811228-9874"
- WHEN the personnummer detector runs
- THEN a finding with rule_id "personnummer" and confidence 0.95 is produced

#### Scenario: plus separator accepted

- GIVEN the value "811228+9874"
- WHEN personnummer validation runs
- THEN confidence 0.95 is returned

#### Scenario: century form accepted

- GIVEN the value "19811228-9874"
- WHEN personnummer validation runs
- THEN confidence 0.95 is returned (century digits stripped, Luhn over last 10)

#### Scenario: invalid check digit suppressed

- GIVEN the value "811228-9875"
- WHEN personnummer validation runs
- THEN the result is suppressed
### Requirement: foedselsnummer-detection

The system SHALL detect an 11-digit number at a word boundary passing both check digit validations as a fodselsnummer with confidence 0.95.

The system SHALL suppress numbers where K1 does not match.

The system SHALL suppress numbers where K2 does not match.

Detects Norwegian fodselsnummers. An 11-digit number DDMMYYXXXK1K2 with two iterative check digits. K1 uses weights (3,7,6,1,8,9,4,5,2) on the first 9 digits. K2 uses weights (5,4,3,2,7,6,5,4,3,2) on the first 10 digits (including K1). If either remainder yields 10, the number is invalid. Confidence 0.95 because double check digits are highly selective.

#### Scenario: valid fodselsnummer detected

- GIVEN text containing "fnr = 01019112310"
- WHEN the fodselsnummer detector runs
- THEN a finding with rule_id "foedselsnummer" and confidence 0.95 is produced

#### Scenario: wrong K1 suppressed

- GIVEN the value "01019112300" (K1 digit changed)
- WHEN fodselsnummer validation runs
- THEN the result is suppressed

#### Scenario: wrong K2 suppressed

- GIVEN the value "01019112314" (K2 digit changed)
- WHEN fodselsnummer validation runs
- THEN the result is suppressed

#### Boundary: input length

- True negative: "0101019998" (10 digits) -- too short
### Requirement: cpr-detection

The system SHALL detect DDMMYY-XXXX format numbers with valid date (day 1-31, month 1-12) as CPR findings.

The system SHALL assign confidence 0.92 when modulus-11 passes.

The system SHALL assign confidence 0.75 when modulus-11 fails but date is valid.

The system SHALL suppress numbers with invalid date (day 0/month 0/month >12).

Detects Danish CPR numbers. Format DDMMYY-XXXX (separator required to reduce false positives). Two-tier confidence: date validation + modulus-11 yields 0.92; date validation alone yields 0.75. Modulus-11 was retired for numbers issued after ~2007, so a failing mod-11 is not treated as invalid -- it lowers confidence. Confidence rationale: 0.92 because mod-11 is a strong additional signal; 0.75 because date-only validation on a 10-digit number has meaningful false positive risk.

#### Scenario: CPR with passing mod-11

- GIVEN the value "211062-5629"
- WHEN CPR validation runs
- THEN confidence 0.92 is returned

#### Scenario: CPR with failing mod-11

- GIVEN the value "010199-1234"
- WHEN CPR validation runs
- THEN confidence 0.75 is returned

#### Scenario: invalid month suppressed

- GIVEN the value "011399-1234" (month 13)
- WHEN CPR validation runs
- THEN the result is suppressed

#### Scenario: invalid day suppressed

- GIVEN the value "001099-1234" (day 0)
- WHEN CPR validation runs
- THEN the result is suppressed

#### Boundary: input length

- True negative: "01019-1234" (9 digits) -- too short

#### Known tradeoff: post-2007 CPR numbers lack mod-11

Danish CPR numbers issued after ~2007 do not satisfy modulus-11. These are detected at confidence 0.75 (REVIEW trust level at default thresholds), which means they still participate in TLP classification but are flagged for human review. This is by design: a possible CPR that a human can dismiss is better than a missed one.
### Requirement: ssn-detection

The system SHALL detect NNN-NN-NNNN format numbers passing range validation as SSN findings with confidence 0.85.

The system SHALL suppress area 000, 666, and 900-999.

The system SHALL suppress group 00.

The system SHALL suppress serial 0000.

The system SHALL require dashes (bare 9-digit numbers do not match the SSN pattern).

Detects US Social Security Numbers. Format NNN-NN-NNNN (dashes required to distinguish from other 9-digit identifiers). Range validation: area cannot be 000, 666, or 900-999; group cannot be 00; serial cannot be 0000. Confidence 0.85 because no checksum exists for SSN -- range validation alone is the only structural signal. The dash requirement adds pattern specificity.

#### Scenario: valid SSN detected

- GIVEN text containing "ssn = '078-05-1120'"
- WHEN the SSN detector runs
- THEN a finding with rule_id "ssn" and confidence 0.85 is produced

#### Scenario: area 000 suppressed

- GIVEN the value "000-05-1120"
- WHEN SSN validation runs
- THEN the result is suppressed

#### Scenario: area 666 suppressed

- GIVEN the value "666-05-1120"
- WHEN SSN validation runs
- THEN the result is suppressed

#### Scenario: area 900+ suppressed

- GIVEN the value "900-05-1120"
- WHEN SSN validation runs
- THEN the result is suppressed

#### Scenario: group 00 suppressed

- GIVEN the value "078-00-1120"
- WHEN SSN validation runs
- THEN the result is suppressed

#### Scenario: serial 0000 suppressed

- GIVEN the value "078-05-0000"
- WHEN SSN validation runs
- THEN the result is suppressed

#### Scenario: no dashes not matched

- GIVEN text containing "078051120" (no dashes)
- WHEN the SSN detector runs
- THEN no SSN finding is produced
### Requirement: iban-detection

The system SHALL detect IBAN-formatted strings from supported country codes that pass mod-97 validation with confidence 0.95.

The system SHALL suppress IBANs failing mod-97 validation.

The system SHALL handle spaces within the IBAN (e.g., "NL91 ABNA 0417 1643 00").

The system SHALL handle lowercase input.

The system SHALL suppress IBANs shorter than 15 characters.

Detects International Bank Account Numbers. Pattern matches country code (from a defined set) + 2 check digits + BBAN. Validation uses ISO 13616 modulus-97: rearrange first 4 chars to end, replace letters with ordinal values (A=10...Z=35), check result mod 97 == 1. Handles spaces and lowercase input. Minimum length 15 characters (Norway). Confidence 0.95 because mod-97 is a strong checksum (1-in-97 false positive rate on random alphanumeric strings).

#### Scenario: valid Dutch IBAN detected

- GIVEN text containing "iban = 'NL91ABNA0417164300'"
- WHEN the IBAN detector runs
- THEN a finding with rule_id "iban" and confidence 0.95 is produced

#### Scenario: valid German IBAN detected

- GIVEN the value "DE89370400440532013000"
- WHEN IBAN validation runs
- THEN confidence 0.95 is returned

#### Scenario: invalid check digits suppressed

- GIVEN the value "NL91ABNA0417164301" (last digit changed)
- WHEN IBAN validation runs
- THEN the result is suppressed

#### Scenario: spaced IBAN accepted

- GIVEN text containing "NL91 ABNA 0417 1643 00"
- WHEN the IBAN detector runs
- THEN a finding with rule_id "iban" is produced

#### Scenario: lowercase IBAN accepted

- GIVEN text containing "nl91abna0417164300"
- WHEN the IBAN detector runs
- THEN a finding with rule_id "iban" is produced

#### Boundary: minimum length

- True negative: "NL91ABNA" (8 characters) -- too short
### Requirement: email-detection

The system SHALL detect email addresses matching the broad pattern.

The system SHALL assign confidence 0.95 to RFC 5321 compliant emails.

The system SHALL assign confidence 0.85 to emails matching the broad pattern but failing RFC 5321 validation.

The system SHALL suppress emails whose domain ends in an IETF-reserved TLD — `.test`, `.example`, `.invalid`, `.localhost` (RFC 2606 / RFC 6761), or `.local` (RFC 6762, mDNS).

The system SHALL suppress emails at the RFC 2606 second-level reserved domains `example.com`, `example.net`, `example.org`, and at bare `localhost`.

The system SHALL NOT suppress emails at real registered domains (e.g., `test.com`, `email.com`, `foo.com`) — only IETF-reserved names are excluded. Users who need to suppress project-specific placeholder domains can do so via the email allow-list.

The system SHALL NOT report a match whose `@` lies in, or ends, the password of a URI or of an Oracle JDBC connect string: `password@host` is not an e-mail address. Which `@` ends the password follows the connection-string detector (`plugins-secrets-regex` / `url-userinfo-parsing`, `oracle-jdbc-detection`), whether or not that plugin is enabled:

- for a URI it reports, the `@` that ends the reading reported as the SECRET finding: the text in front of it is what the line reports as a password;
- for a URI with a password it does not report (a placeholder, a variable), the first `@` that can end the userinfo.

An `@` further on in the URI is not skipped. An e-mail address used as the user name, in the path or query of a URI without credentials, in the path of a URI behind its password, or next to a URI is still reported.

Detects email addresses with two-tier confidence. Tier 1: RFC 5321 compliant (validated by email-validator library) yields confidence 0.95. Tier 2: broad regex match that fails RFC 5321 yields confidence 0.85. Emails at RFC 2606 / RFC 6761 / RFC 6762 reserved domains are suppressed entirely regardless of tier — those domains are guaranteed by the IETF to never resolve to real hosts. Confidence rationale: 0.95 for RFC-valid because structural + library validation is strong; 0.85 for broad match because the pattern is less selective but still identifies something that looks like an email.

#### Scenario: RFC-valid email at real domain

- GIVEN text containing "contact: jane.doe@company.nl"
- WHEN the email detector runs
- THEN a finding with rule_id "email" and confidence 0.95 is produced

#### Scenario: RFC-invalid email gets lower confidence

- GIVEN the value "trailing.@company.nl" (trailing dot in local part)
- WHEN email validation runs
- THEN confidence 0.85 is returned

#### Scenario: password and host of a URI are not an e-mail address

- GIVEN text containing "BROKER_URL=amqp://svc_app:Zq8Synth/Pw3xLongEnough@mq-01.exampleco.nl:5672/vhost", "git clone https://user:password@git.exampleco.nl/repo.git" or "jdbc:oracle:thin:svc_app/Zr7OraSynth7x@ora-01.exampleco.nl:1521/ORCL"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: e-mail address in the path of a URI with a placeholder password

- GIVEN text containing "curl https://user:${TOKEN}@api.exampleco.nl/u/jan@exampleco.nl" or "curl https://user:${TOKEN}@api.exampleco.nl/v1/a:b/users/jan@exampleco.nl"
- WHEN the email detector runs
- THEN one finding is produced, with the match "jan@exampleco.nl"

#### Scenario: e-mail address behind the password that is reported

- GIVEN text containing "curl https://deploy:Zq8SynthPw3x@api.exampleco.nl/v1/users/feature-test@exampleco.nl"
- WHEN the email detector runs
- THEN one finding is produced, with the match "feature-test@exampleco.nl" (the SECRET finding's password ends at the first "@": "feature-test" before the last one is a placeholder-shaped word, not a password)

#### Scenario: e-mail address as the user name of a URI

- GIVEN text containing "smtp://jan.devries@exampleco.nl:Zr7Mail7x@smtp.exampleco.nl:587"
- WHEN the email detector runs
- THEN one finding is produced, with the match "jan.devries@exampleco.nl"

#### Scenario: e-mail address in a URI without credentials, or after a URI

- GIVEN text containing "https://docs.exampleco.nl/users/jan.devries@exampleco.nl", "https://docs.exampleco.nl/?email=jan.devries@exampleco.nl", "postgres://svc:Zq8Pw7x@db.exampleco.nl/app  # jan.devries@exampleco.nl" or "git clone https://deploy:Zq8SynthPw3x@git.exampleco.nl/x.git jan.devries@exampleco.nl"
- WHEN the email detector runs
- THEN one finding is produced, with the match "jan.devries@exampleco.nl"

#### Scenario: example.com suppressed (RFC 2606)

- GIVEN text containing "user@example.com"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: .test TLD suppressed (RFC 2606)

- GIVEN text containing "contact: test@example.test"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: .invalid TLD suppressed (RFC 2606)

- GIVEN text containing "ops@anything.invalid"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: .localhost TLD suppressed (RFC 6761)

- GIVEN text containing "user@host.localhost"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: .local mDNS TLD suppressed (RFC 6762)

- GIVEN text containing "printer@office.local"
- WHEN the email detector runs
- THEN no finding is produced

#### Scenario: real domain emitted even if name looks like a placeholder

- GIVEN text containing "contact: real@email.com" (email.com is an active registered mail provider)
- WHEN the email detector runs
- THEN a finding with rule_id "email" and confidence 0.95 is produced

#### Scenario: test.com is a real domain, not RFC-reserved

- GIVEN text containing "contact: real@test.com"
- WHEN the email detector runs
- THEN a finding with rule_id "email" and confidence 0.95 is produced

#### Scenario: subdomain of real domain not suppressed

- GIVEN text containing "user@mail.company.nl"
- WHEN the email detector runs
- THEN a finding is produced (mail.company.nl is not RFC-reserved)

#### Known tradeoff: `user@host` in a URI without a password

`ssh://deploy@git.exampleco.nl/repo.git` still produces an email finding for "deploy@git.exampleco.nl", as does the scheme-less `git@host:path`. Only the password position is excluded: a user name may be a person's, and nothing else reports it.

#### Known tradeoff: an e-mail address in the path of a credentialed URI

In `sftp://deploy:<password>@files.exampleco.nl/home/jan.devries@exampleco.nl/in`, with a real password, the reading up to the last `@` is the one reported as the SECRET finding (`plugins-secrets-regex` / `url-userinfo-parsing`), and the address is its tail: it is not reported as an e-mail address, and the host reported is `exampleco.nl`. An address is skipped only as part of a reading that is reported, so the line then carries that SECRET finding. When the password is a placeholder or a variable, or the reported password ends at an earlier `@`, the address is reported. One exception is stated in `plugins-secrets-regex` / `url-userinfo-parsing`: a placeholder word as password in front of a named `@` in the path is reported as a SECRET, and the address with it is not reported. The same holds for the one shape in which an address after a URI is read as part of it: a URI without a path, one blank, and an address at the end of the line (`plugins-secrets-regex` / `url-userinfo-parsing`, known limits).

### Requirement: phone-detection

The system SHALL detect phone numbers validated by the phonenumbers library with confidence 0.95.

The system SHALL normalize detected numbers to E.164 format in the finding match.

The system SHALL suppress numbers the library does not recognize as valid.

Detects international phone numbers using the phonenumbers library. Only numbers validated as genuine by the library are reported. Match value is normalized to E.164 format. Confidence 0.95 because the phonenumbers library performs comprehensive validation (country code, subscriber range, number length).

#### Scenario: Dutch mobile detected

- GIVEN text containing "call +31612345678"
- WHEN the phone detector runs
- THEN a finding with rule_id "phone" and confidence 0.95 is produced

#### Scenario: US number detected

- GIVEN text containing "call +12125551234"
- WHEN the phone detector runs
- THEN a finding with rule_id "phone" is produced

#### Scenario: German number detected

- GIVEN text containing "tel: +4930123456"
- WHEN the phone detector runs
- THEN a finding with rule_id "phone" is produced

#### Scenario: invalid number suppressed

- GIVEN text containing "code: 99999999999"
- WHEN the phone detector runs
- THEN no finding is produced

#### Scenario: E.164 normalization

- GIVEN text containing "+31612345678"
- WHEN the phone detector runs
- THEN the finding match value starts with "+"
### Requirement: configurable-detectors

The system SHALL run all detectors by default when no configuration is provided.

The system SHALL run only the specified detectors when an explicit list is configured.

The system SHALL support the phone detector in the configurable list alongside regex-based detectors.

Which detectors are active is configurable per project. When a subset of detectors is specified, only those detectors run.

#### Scenario: filtering limits active detectors

- GIVEN a file containing both a valid BSN and a valid IBAN
- AND configuration sets enabled_detectors to ["bsn"]
- WHEN the plugin scans
- THEN only BSN findings are produced (IBAN is not detected)
### Requirement: max-file-size

The system SHALL skip files larger than the configured max_file_size.

The system SHALL use 16 MB as the default max_file_size.

The system SHALL skip binary files.

Files exceeding the configured maximum size are skipped entirely. Default is 16 MB.

#### Scenario: oversized file skipped

- GIVEN a file larger than the configured max_file_size containing valid PII
- WHEN the plugin scans
- THEN no findings are produced from that file

#### Scenario: binary file skipped

- GIVEN a binary file containing bytes that resemble a BSN
- WHEN the plugin scans
- THEN no findings are produced from that file
