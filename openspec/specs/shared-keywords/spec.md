# Keywords

## Purpose

Provides a single source of truth for classifying structured data keys and tabular column headers as SECRET, INFRASTRUCTURE, PII (with subtype), or business data. Consumed by format parsers, the structured PII plugin, and context adjustment logic to make consistent classification decisions across the scanning pipeline.

## Requirements

### Requirement: header-normalization

The system SHALL normalize raw header strings before matching by applying these steps in order: strip leading/trailing whitespace, insert underscores before uppercase letters that follow a lowercase letter (camelCase splitting), replace spaces with underscores, and lowercase the result.

#### Scenario: camelCase is split into snake_case

- GIVEN a raw header `firstName`
- WHEN the header is normalized
- THEN the result is `first_name`

#### Scenario: multi-word camelCase is split

- GIVEN a raw header `streetAddress`
- WHEN the header is normalized
- THEN the result is `street_address`

#### Scenario: all-uppercase with underscores is lowercased

- GIVEN a raw header `LAST_NAME`
- WHEN the header is normalized
- THEN the result is `last_name`

#### Scenario: all-uppercase without underscores is lowercased only

- GIVEN a raw header `LASTNAME`
- WHEN the header is normalized
- THEN the result is `lastname`

#### Scenario: spaces become underscores

- GIVEN a raw header `Email Address`
- WHEN the header is normalized
- THEN the result is `email_address`

#### Scenario: leading and trailing whitespace is stripped

- GIVEN a raw header `  firstName  `
- WHEN the header is normalized
- THEN the result is `first_name`

#### Scenario: already normalized input passes through unchanged

- GIVEN a raw header `last_name`
- WHEN the header is normalized
- THEN the result is `last_name`

#### Scenario: empty string normalizes to empty string

- GIVEN a raw header (empty string)
- WHEN the header is normalized
- THEN the result is an empty string

#### Scenario: short all-uppercase tokens are lowercased

- GIVEN a raw header `ID`
- WHEN the header is normalized
- THEN the result is `id`

#### Scenario: single lowercase word passes through

- GIVEN a raw header `email`
- WHEN the header is normalized
- THEN the result is `email`

#### Scenario: hyphens are preserved

- GIVEN a raw header `e-mail`
- WHEN the header is normalized
- THEN the result is `e-mail`

#### Scenario: multiple consecutive spaces become multiple underscores

- GIVEN a raw header `First  Name`
- WHEN the header is normalized
- THEN the result is `first__name`

### Requirement: segment-matching

The system SHALL classify structured data keys (e.g., .env, JSON, YAML) by splitting the key on underscores into segments, then checking whether any registered keyword's segment sequence appears as a contiguous subsequence of the key's segments.

The system SHALL perform segment comparison case-insensitively by uppercasing both the key segments and the keyword segments.

The system SHALL return the set of all matching categories (which may be empty or contain multiple categories if different keywords match).

#### Scenario: exact keyword match

- GIVEN a key `DATABASE_URL`
- WHEN the key is segment-matched
- THEN the result contains SECRET

#### Scenario: keyword as contiguous subsequence with prefix

- GIVEN a key `MY_APP_DATABASE_URL`
- WHEN the key is segment-matched
- THEN the result contains SECRET

#### Scenario: multi-segment keyword at end of key

- GIVEN a key `MY_SECRET_KEY`
- WHEN the key is segment-matched
- THEN the result contains SECRET

#### Scenario: keyword substring inside a segment does not match

- GIVEN a key `PASSPORT_NUMBER`
- WHEN the key is segment-matched
- THEN the result does NOT contain SECRET

#### Scenario: HOST keyword does not match inside GHOST segment

- GIVEN a key `GHOST_CONFIG`
- WHEN the key is segment-matched
- THEN the result does NOT contain INFRASTRUCTURE

#### Scenario: single-segment key matches single-segment keyword

- GIVEN a key `HOST`
- WHEN the key is segment-matched
- THEN the result contains INFRASTRUCTURE

#### Scenario: multi-segment keyword matches exactly

- GIVEN a key `HOSTNAME`
- WHEN the key is segment-matched
- THEN the result contains INFRASTRUCTURE

#### Scenario: PII keyword matches via segment

- GIVEN a key `USER_EMAIL`
- WHEN the key is segment-matched
- THEN the result contains PII

#### Scenario: case-insensitive matching

- GIVEN a key `my_app_database_url`
- WHEN the key is segment-matched
- THEN the result contains SECRET

#### Scenario: key matches multiple categories

- GIVEN a key `DB_PASSWORD_HOST`
- WHEN the key is segment-matched
- THEN the result contains both SECRET and INFRASTRUCTURE

#### Scenario: unrecognized key returns empty set

- GIVEN a key `LOG_LEVEL`
- WHEN the key is segment-matched
- THEN the result is empty

#### Scenario: empty string returns empty set

- GIVEN a key (empty string)
- WHEN the key is segment-matched
- THEN the result is empty

#### Scenario: BOTH-mode PII keyword matches via segment

- GIVEN a key `MY_FIRST_NAME`
- WHEN the key is segment-matched
- THEN the result contains PII

#### Scenario: NAME keyword matches as segment

- GIVEN a key `APP_NAME`
- WHEN the key is segment-matched
- THEN the result contains PII

### Requirement: exact-matching

The system SHALL classify normalized headers by looking up the full normalized string against registered exact-match keywords and business headers.

The system SHALL return `"pii"` if the header matches a PII keyword, `"business"` if it matches a business header, or null if it matches neither.

PII SHALL take precedence over business if both happen to match.

#### Scenario: PII header recognized

- GIVEN a normalized header `first_name`
- WHEN the header is exact-matched
- THEN the result is `"pii"`

#### Scenario: BOTH-mode keyword accessible via exact match

- GIVEN a normalized header `email`
- WHEN the header is exact-matched
- THEN the result is `"pii"`

#### Scenario: business header recognized

- GIVEN a normalized header `order_id`
- WHEN the header is exact-matched
- THEN the result is `"business"`

#### Scenario: unknown header returns null

- GIVEN a normalized header `foobar`
- WHEN the header is exact-matched
- THEN the result is null

#### Scenario: empty string returns null

- GIVEN a normalized header (empty string)
- WHEN the header is exact-matched
- THEN the result is null

#### Scenario: state is classified as business, not PII

- GIVEN a normalized header `state`
- WHEN the header is exact-matched
- THEN the result is `"business"`

#### Scenario: Dutch PII headers recognized

- GIVEN normalized headers `geboortedatum`, `achternaam`, `voornaam`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: German PII headers recognized

- GIVEN normalized headers `vorname`, `nachname`, `geburtsdatum`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: Nordic PII headers recognized

- GIVEN normalized headers `fornavn`, `etternavn`, `efternamn`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: financial PII headers recognized

- GIVEN normalized headers `iban`, `credit_card`, `bank_account`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: address PII headers recognized

- GIVEN normalized headers `street`, `postal_code`, `city`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: general PII headers recognized

- GIVEN normalized headers `gender`, `nationality`, `initials`
- WHEN each is exact-matched
- THEN the result is `"pii"` for all three

#### Scenario: multiple business headers recognized

- GIVEN normalized headers `transaction_id`, `amount`, `status`, `timestamp`
- WHEN each is exact-matched
- THEN the result is `"business"` for all four

### Requirement: exact-match-detail

The system SHALL provide detailed keyword lookup that returns the full keyword entry (including PII subtype) for PII headers, or null for business and unknown headers.

#### Scenario: name subtype returned for name keywords

- GIVEN a normalized header `first_name`
- WHEN the detail is looked up
- THEN the PII subtype is `name`

#### Scenario: email subtype returned

- GIVEN a normalized header `email`
- WHEN the detail is looked up
- THEN the PII subtype is `email`

#### Scenario: phone subtype returned

- GIVEN a normalized header `phone_number`
- WHEN the detail is looked up
- THEN the PII subtype is `phone`

#### Scenario: national_id subtype returned

- GIVEN a normalized header `ssn`
- WHEN the detail is looked up
- THEN the PII subtype is `national_id`

#### Scenario: financial subtype returned

- GIVEN a normalized header `iban`
- WHEN the detail is looked up
- THEN the PII subtype is `financial`

#### Scenario: dob subtype returned

- GIVEN a normalized header `date_of_birth`
- WHEN the detail is looked up
- THEN the PII subtype is `dob`

#### Scenario: address subtype returned

- GIVEN a normalized header `city`
- WHEN the detail is looked up
- THEN the PII subtype is `address`

#### Scenario: address_ambiguous subtype returned

- GIVEN a normalized header `address`
- WHEN the detail is looked up
- THEN the PII subtype is `address_ambiguous`

#### Scenario: address_postal subtype returned

- GIVEN a normalized header `postal_code`
- WHEN the detail is looked up
- THEN the PII subtype is `address_postal`

#### Scenario: name_ambiguous subtype returned

- GIVEN a normalized header `name`
- WHEN the detail is looked up
- THEN the PII subtype is `name_ambiguous`

#### Scenario: general subtype returned

- GIVEN a normalized header `gender`
- WHEN the detail is looked up
- THEN the PII subtype is `general`

#### Scenario: business header returns null

- GIVEN a normalized header `order_id`
- WHEN the detail is looked up
- THEN the result is null

#### Scenario: unknown header returns null

- GIVEN a normalized header `foobar`
- WHEN the detail is looked up
- THEN the result is null

### Requirement: pii-subtype-classification

The system SHALL assign every PII keyword a subtype from the set: `name`, `name_ambiguous`, `email`, `phone`, `national_id`, `financial`, `address`, `address_ambiguous`, `address_postal`, `dob`, `general`.

The subtype SHALL indicate what kind of PII finding the keyword represents, enabling downstream consumers to generate appropriately typed findings.

#### Scenario: all PII subtypes are represented

- GIVEN the default keyword registry
- WHEN all PII keyword subtypes are collected
- THEN every subtype in the canonical set is present at least once

### Requirement: business-header-classification

The system SHALL classify a defined set of common non-PII column headers (identifiers, financial aggregates, timestamps, statuses, metadata) as business data.

Business headers SHALL NOT be returned by detailed PII lookup.

#### Scenario: identifier headers are business

- GIVEN normalized headers `order_id`, `transaction_id`, `invoice_id`, `product_id`
- WHEN each is exact-matched
- THEN the result is `"business"` for all

#### Scenario: temporal headers are business

- GIVEN normalized headers `timestamp`, `created_at`, `updated_at`, `date`
- WHEN each is exact-matched
- THEN the result is `"business"` for all

#### Scenario: metadata headers are business

- GIVEN normalized headers `status`, `type`, `category`, `description`
- WHEN each is exact-matched
- THEN the result is `"business"` for all

### Requirement: pii-header-counting

The system SHALL count how many headers in a list classify as PII.

#### Scenario: mixed PII and business columns

- GIVEN headers `first_name`, `last_name`, `email`, `order_id`, `amount`
- WHEN the PII count is computed
- THEN the count is 3

#### Scenario: no PII columns

- GIVEN headers `order_id`, `amount`, `status`
- WHEN the PII count is computed
- THEN the count is 0

#### Scenario: empty list

- GIVEN an empty header list
- WHEN the PII count is computed
- THEN the count is 0

### Requirement: helper-predicates

The system SHALL provide convenience predicates `is_pii_header` and `is_business_header` that delegate to exact matching.

#### Scenario: PII header predicate returns true

- GIVEN a normalized header `email`
- WHEN checked with the PII predicate
- THEN the result is true

#### Scenario: business header predicate returns true

- GIVEN a normalized header `order_id`
- WHEN checked with the business predicate
- THEN the result is true

#### Scenario: unknown header returns false for both predicates

- GIVEN a normalized header `foobar`
- WHEN checked with both predicates
- THEN both results are false

### Requirement: normalization-then-match-roundtrip

The system SHALL produce correct classification when a raw header is first normalized and then matched, regardless of the original casing or formatting convention.

#### Scenario: camelCase header round-trips to PII

- GIVEN a raw header `firstName`
- WHEN normalized and then exact-matched
- THEN the result is `"pii"`

#### Scenario: space-separated header round-trips to PII

- GIVEN a raw header `Last Name`
- WHEN normalized and then exact-matched
- THEN the result is `"pii"`

#### Scenario: uppercase-underscore header round-trips to PII

- GIVEN a raw header `LAST_NAME`
- WHEN normalized and then exact-matched
- THEN the result is `"pii"`

#### Scenario: camelCase header round-trips to business

- GIVEN a raw header `orderId`
- WHEN normalized and then exact-matched
- THEN the result is `"business"`

### Requirement: registry-singleton

The system SHALL provide a module-level singleton registry instance constructed from all built-in keywords and business headers.

The system SHALL also provide a factory function that constructs a fresh registry with the same keyword data.

#### Scenario: singleton and factory produce equivalent results

- GIVEN the module-level singleton and a fresh factory-built registry
- WHEN the same header is looked up on both
- THEN both return the same classification

#### Scenario: custom registry can be constructed with a subset of keywords

- GIVEN a custom registry constructed with only one keyword
- WHEN a key matching that keyword is looked up
- THEN it matches; and a key from the default set that was not included does not match
