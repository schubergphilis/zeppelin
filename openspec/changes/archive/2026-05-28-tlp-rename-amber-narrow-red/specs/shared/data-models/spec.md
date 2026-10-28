## MODIFIED Requirements

### Requirement: enum-definitions

The system SHALL define the following string enumerations with the specified members:

- **Category**: SECRET, PII, INFRASTRUCTURE, CUSTOM
- **Severity**: CRITICAL, HIGH, MEDIUM, LOW
- **TrustLevel**: CONFIRMED, REVIEW, LOW, SUPPRESSED
- **TLPLevel**: GREEN, AMBER, RED
- **AllowSource**: FILE, ORG_FILE, INLINE

Each enum value SHALL serialize to its lowercase string representation (e.g., `str(Category.SECRET)` produces `"secret"`, `str(AllowSource.ORG_FILE)` produces `"org_file"`, `str(TLPLevel.AMBER)` produces `"amber"`).

#### Scenario: Category has exactly four members

- GIVEN the Category enumeration
- WHEN all members are listed
- THEN the members are SECRET, PII, INFRASTRUCTURE, and CUSTOM

#### Scenario: Severity has exactly four members

- GIVEN the Severity enumeration
- WHEN all members are listed
- THEN the members are CRITICAL, HIGH, MEDIUM, and LOW

#### Scenario: TrustLevel has exactly four members

- GIVEN the TrustLevel enumeration
- WHEN all members are listed
- THEN the members are CONFIRMED, REVIEW, LOW, and SUPPRESSED

#### Scenario: TLPLevel has exactly three members

- GIVEN the TLPLevel enumeration
- WHEN all members are listed
- THEN the members are GREEN, AMBER, and RED

#### Scenario: AllowSource has exactly three members

- GIVEN the AllowSource enumeration
- WHEN all members are listed
- THEN the members are FILE, ORG_FILE, and INLINE

#### Scenario: enum values serialize to lowercase strings

- GIVEN any enum member (e.g., Category.SECRET, TLPLevel.RED, TLPLevel.AMBER)
- WHEN converted to a string
- THEN the result is the lowercase value (e.g., "secret", "red", "amber")

#### Scenario: enum members are usable as dictionary keys and in f-strings

- GIVEN an enum member such as TLPLevel.RED
- WHEN used in an f-string interpolation
- THEN it renders as its string value ("red")
