# Pipeline: Context Adjustment

## Purpose

Adjusts finding confidence after all plugins have run and after deduplication, using contextual signals that no single plugin can see. Four passes run in a fixed order: structured lowering, file-type adjustment, co-occurrence boosting, and test context flagging. The adjusted confidence values feed into allow-list resolution and TLP classification.

## Requirements

### Requirement: pass-ordering

The system SHALL execute passes in this order: (1) structured lowering, (1.5) file-type adjustment, (2) co-occurrence boosting, (3) test context flagging.

The four passes run in a fixed, load-bearing order. Lowering before boosting prevents inflated confidence from surviving into classification. File-type adjustment before co-occurrence ensures boosting operates on already-adjusted values.

#### Scenario: lowering runs before co-occurrence boosting

- GIVEN a hardcoded-secret finding at confidence 0.65 on a line containing an AWS ARN
- AND a different finding on the same line
- WHEN context adjustment runs
- THEN the hardcoded-secret is first lowered to 0.325 (x0.5), then boosted from 0.325 by +0.08, landing at 0.405

#### Scenario: file-type adjustment runs before co-occurrence boosting

- GIVEN a SECRET finding at confidence 0.70 on a DATABASE_URL line in a .env file
- AND an INFRASTRUCTURE finding on the same line
- WHEN context adjustment runs
- THEN the SECRET finding is first boosted by +0.10 (env) to 0.80, then boosted by +0.08 (co-occurrence) to 0.88

#### Scenario: structured lowering runs before file-type adjustment

- GIVEN a hardcoded-secret finding at confidence 0.65 on a line containing an AWS ARN in a .py file
- WHEN context adjustment runs
- THEN the finding is lowered to 0.325 by structured lowering
- AND file-type adjustment does not apply (unrecognized file type)

### Requirement: original-confidence-preserved

The system SHALL store the plugin-assigned confidence in original_confidence when any pass first modifies confidence.

The system SHALL NOT overwrite original_confidence if it has already been set by an earlier pass.

The system SHALL leave original_confidence as None for unadjusted findings.

When any adjustment changes a finding's confidence, the pre-adjustment (plugin-assigned) value is stored once and never overwritten by subsequent passes.

#### Scenario: lowering sets original_confidence

- GIVEN a hardcoded-secret finding at confidence 0.65 on an ARN line
- WHEN structured lowering halves confidence to 0.325
- THEN original_confidence is 0.65

#### Scenario: both lowering and boosting fire

- GIVEN a hardcoded-secret finding at confidence 0.65 on an ARN line
- AND a different finding on the same line triggering co-occurrence boosting
- WHEN lowering sets original_confidence to 0.65 and then boosting fires
- THEN original_confidence remains 0.65, not the intermediate 0.325

#### Scenario: boosting alone sets original_confidence

- GIVEN two findings with different rule_ids on the same line at confidence 0.70
- WHEN co-occurrence boosting fires
- THEN original_confidence on each is 0.70

#### Scenario: no adjustment leaves original_confidence None

- GIVEN a single finding with no neighbors and not on an ARN line
- WHEN context adjustment runs
- THEN original_confidence is None

### Requirement: structured-lowering

The system SHALL multiply confidence by the configured lowering factor (default 0.5) when a hardcoded-secret finding's match text appears within an ARN pattern on the same line.

The system SHALL NOT lower findings with rule_ids other than "hardcoded-secret", even if they appear on an ARN line.

The system SHALL NOT lower a hardcoded-secret finding whose match text does not appear within the ARN span on the line.

The system SHALL recognize ARN patterns with standard partitions (aws), China (aws-cn), and US Gov (aws-us-gov).

The system SHALL recognize ARN patterns containing template variables (e.g., ${region_name}, ${account_id}).

The system SHALL record metadata: confidence_lowered=True and lowering_reason describing the ARN context.

The system SHALL be disableable via configuration (structured_lowering_enabled=False).

Reduces confidence for hardcoded-secret findings inside AWS ARN structures where the keyword "secret" is an ARN field separator, not a key-value indicator. Only applies to rule_id "hardcoded-secret".

#### Scenario: hardcoded-secret on standard ARN line

- GIVEN a hardcoded-secret finding at confidence 0.65 on a line containing `arn:aws:secretsmanager:us-east-1:123456789012:secret:o365/stub`
- AND the finding's match text appears within the ARN span
- WHEN structured lowering runs
- THEN confidence becomes 0.325 (0.65 x 0.5)

#### Scenario: hardcoded-secret on template ARN line

- GIVEN a hardcoded-secret finding on a line containing `arn:aws:secretsmanager:${region_name}:${account_id}:secret:o365/*`
- WHEN structured lowering runs
- THEN confidence is halved

#### Scenario: non-hardcoded-secret on ARN line unchanged

- GIVEN a finding with rule_id "aws-arn" on a line containing an ARN
- WHEN structured lowering runs
- THEN confidence is unchanged

#### Scenario: real secret on same line as ARN not lowered

- GIVEN two hardcoded-secret findings on the same line: one whose match is inside the ARN span and one whose match is outside
- WHEN structured lowering runs
- THEN only the finding whose match appears within the ARN span is lowered

#### Scenario: unreadable file gracefully skipped

- GIVEN a hardcoded-secret finding referencing a file that cannot be read
- WHEN structured lowering runs
- THEN confidence is unchanged and no error is raised

#### Scenario: finding with no line number skipped

- GIVEN a hardcoded-secret finding with line_number=None
- WHEN structured lowering runs
- THEN confidence is unchanged

#### Boundary: lowering factor boundary at 0.80

- true positive: confidence 0.80 x 0.5 = 0.40, which is exactly the LOW trust threshold (reported, not suppressed)
- known tradeoff: findings starting below 0.80 are lowered below 0.40 and may be suppressed entirely

### Requirement: env-file-adjustment

The system SHALL treat files named exactly `.env` or matching `.env.*` (e.g., `.env.local`, `.env.production`) as .env files.

The system SHALL parse KEY=value lines (with optional `export` prefix) and classify keys using segment-based keyword matching.

The system SHALL boost SECRET findings on SECRET-classified key lines by +0.10 (configurable).

The system SHALL boost INFRASTRUCTURE or PII findings on matching key lines by +0.08 (configurable).

The system SHALL NOT boost a finding when its category does not match the key's category.

The system SHALL cap all boosts at the configured boost cap (default 0.95).

The system SHALL record metadata: file_type_adjustment=True, file_type="env", file_type_context with the key name.

Boosts findings in .env files when the KEY name on the same line matches the finding's category through segment-based keyword matching.

#### Scenario: DATABASE_URL boosts SECRET finding

- GIVEN a SECRET finding at confidence 0.70 on a line with key DATABASE_URL in a .env file
- WHEN file-type adjustment runs
- THEN confidence becomes 0.80 (0.70 + 0.10)

#### Scenario: DB_HOST boosts INFRASTRUCTURE finding

- GIVEN an INFRASTRUCTURE finding at confidence 0.70 on a line with key DB_HOST in a .env file
- WHEN file-type adjustment runs
- THEN confidence becomes 0.78 (0.70 + 0.08)

#### Scenario: category mismatch no boost

- GIVEN an INFRASTRUCTURE finding on a line with key DATABASE_URL (SECRET keyword) in a .env file
- WHEN file-type adjustment runs
- THEN confidence is unchanged

#### Scenario: only matching line boosted

- GIVEN two SECRET findings on different lines in a .env file, one on a classified key line and one on an unclassified key line
- WHEN file-type adjustment runs
- THEN only the finding on the classified key line is boosted

#### Scenario: boost capped at 0.95

- GIVEN a SECRET finding at confidence 0.92 on a DATABASE_URL line in a .env file
- WHEN file-type adjustment runs
- THEN confidence becomes 0.95, not 1.02

#### Boundary: segment-based matching prevents false positives

- true positive: DB_PASSWORD matches PASSWORD keyword (contiguous segment)
- true positive: MY_APP_DATABASE_URL matches DATABASE_URL keyword (contiguous segment slice)
- true negative: PASSPORT_NUMBER does not match PASS (PASSPORT is a single segment)
- true negative: GHOST_CONFIG does not match HOST (GHOST is a single segment)
- true negative: FILENAME does not match NAME (FILENAME is a single segment)

### Requirement: csv-column-adjustment

The system SHALL parse the first row as headers using dialect detection, normalizing headers (lowercase, strip whitespace, spaces to underscores).

The system SHALL return no adjustment when the first row is all-numeric (no real header row) or the file is empty.

The system SHALL skip findings on the header row itself (line 1).

The system SHALL boost PII findings in PII-classified columns by +0.08 (configurable).

The system SHALL lower findings with numeric-pattern rule_ids (bsn, steuer_id, personnummer, foedselsnummer, cpr, ssn, phone, aws-account-id) in business-classified columns by the configured lowering factor (default x0.6).

The system SHALL NOT lower findings with structural validation (iban, email) in business columns.

The system SHALL prefer the highest-impact column when a match appears in multiple columns (PII > business > unclassified).

The system SHALL set pii_dataset=True metadata on all findings when a file has 3 or more PII-classified columns.

Adjusts confidence for findings in CSV files based on column header classification. PII columns boost PII findings; business columns lower numeric-pattern findings.

#### Scenario: co_occurrence_applied skips CSV PII column boost

- GIVEN a PII finding in a PII-classified CSV column with metadata co_occurrence_applied=True
- WHEN CSV column adjustment runs
- THEN the finding is skipped (no boost applied) to prevent double-counting with the structured_pii plugin

#### Scenario: co_occurrence_applied skips JSON/YAML key boost

- GIVEN a finding in a JSON file on a line with a PII-classified key, with metadata co_occurrence_applied=True
- WHEN JSON/YAML file-type adjustment runs
- THEN the finding is skipped (no boost applied)

#### Scenario: BSN in PII column boosted

- GIVEN a BSN finding at confidence 0.75 in a column with header "bsn"
- WHEN CSV column adjustment runs
- THEN confidence becomes 0.83 (0.75 + 0.08)

#### Scenario: BSN in business column lowered

- GIVEN a BSN finding at confidence 0.95 in a column with header "order_id"
- WHEN CSV column adjustment runs
- THEN confidence becomes 0.57 (0.95 x 0.6)

#### Scenario: IBAN in business column not lowered

- GIVEN an IBAN finding at confidence 0.95 in a business column
- WHEN CSV column adjustment runs
- THEN confidence remains 0.95

#### Scenario: email in business column not lowered

- GIVEN an email finding at confidence 0.90 in a business column
- WHEN CSV column adjustment runs
- THEN confidence remains 0.90

#### Scenario: unclassified column no adjustment

- GIVEN a finding in a column with an unclassified header
- WHEN CSV column adjustment runs
- THEN confidence is unchanged

#### Scenario: all-numeric first row no adjustment

- GIVEN a CSV file where the first row contains only numeric values
- WHEN CSV column adjustment runs
- THEN no adjustment is applied

#### Scenario: match in both PII and business column

- GIVEN a value that appears in both a PII column and a business column
- WHEN CSV column adjustment runs
- THEN the PII column takes priority (boost, not lower)

#### Boundary: lowering factor x0.6 design rationale

- true positive: BSN at 0.95 lowered to 0.57 (LOW trust) -- reported for review, not blocking pipeline
- true positive: CPR date-only at 0.75 lowered to 0.45 (LOW trust) -- stays above suppression threshold
- known tradeoff: findings starting below ~0.67 in business columns may be suppressed after lowering

### Requirement: json-yaml-adjustment

The system SHALL detect JSON files by .json extension and YAML files by .yaml or .yml extension.

The system SHALL extract key names from lines using regex patterns (JSON: `"key":`, YAML: `key:` with optional quoting and list prefix).

The system SHALL classify extracted keys using segment-based keyword matching.

The system SHALL boost SECRET findings on SECRET-classified key lines by +0.10 (configurable).

The system SHALL boost INFRASTRUCTURE or PII findings on matching key lines by +0.08 (configurable).

The system SHALL NOT boost findings whose category does not match the key's category.

The system SHALL NOT apply lowering in JSON/YAML (unlike CSV).

The system SHALL record metadata: file_type_adjustment=True, file_type="json" or "yaml", file_type_context with the key name, or the generic label "key_match" when the key is not printable as a name (see `recorded-names`).

Boosts findings in JSON and YAML files when the line-level key name matches the finding's category.

#### Scenario: JSON password key boosts SECRET finding

- GIVEN a SECRET finding at confidence 0.70 on a line with key "password" in a JSON file
- WHEN file-type adjustment runs
- THEN confidence becomes 0.80 (0.70 + 0.10)

#### Scenario: YAML host key boosts INFRASTRUCTURE finding

- GIVEN an INFRASTRUCTURE finding at confidence 0.75 on a line with key "host" in a YAML file
- WHEN file-type adjustment runs
- THEN confidence becomes 0.83 (0.75 + 0.08)

#### Scenario: JSON value-only line no boost

- GIVEN a SECRET finding on a JSON line containing only a value (no key)
- WHEN file-type adjustment runs
- THEN confidence is unchanged

#### Boundary: false positive prevention in JSON key extraction

- true positive: `"password": "mySecret123"` -- "password" is the key
- true negative: `"description": "Set password: abc123"` -- "password" appears in a value after a colon, not as the key

### Requirement: ini-properties-adjustment

The system SHALL detect INI files by extensions .ini, .properties, .cfg, .conf, and by filenames .my.cnf and .pypirc.

The system SHALL parse key=value and key:value lines, skipping comments (#, ;), section headers ([...]), and blank lines.

The system SHALL normalize keys by replacing dots and hyphens with underscores before segment-based keyword matching (e.g., `spring.datasource.password` matches PASSWORD, `smtp-password` matches PASSWORD).

The system SHALL boost SECRET findings on SECRET-classified key lines by +0.10 (configurable).

The system SHALL boost INFRASTRUCTURE or PII findings on matching key lines by +0.08 (configurable).

Boosts findings in INI, properties, and config files based on key-name classification with dot/hyphen normalization.

#### Scenario: dotted key matches keyword

- GIVEN a SECRET finding on a line with key `spring.datasource.password` in a .properties file
- WHEN file-type adjustment runs
- THEN the key normalizes to `spring_datasource_password`, matches PASSWORD, and confidence is boosted by +0.10

#### Scenario: hyphenated key matches keyword

- GIVEN a SECRET finding on a line with key `smtp-password` in a .cfg file
- WHEN file-type adjustment runs
- THEN the key normalizes to `smtp_password`, matches PASSWORD, and confidence is boosted by +0.10

#### Scenario: INI host key boosts infrastructure

- GIVEN an INFRASTRUCTURE finding on a line with key `host` in an .ini file
- WHEN file-type adjustment runs
- THEN confidence is boosted by +0.08

#### Boundary: parser robustness

- true positive: `Pwd = value` matches PWD keyword (ODBC convention)
- true negative: comments (`# password = old`), section headers (`[database]`), and blank lines are skipped
- true negative: garbage/binary content does not crash the parser

### Requirement: credential-file-adjustment

The system SHALL recognize exact filenames: credentials, .credentials, .htpasswd, .netrc, _netrc, .pgpass.

The system SHALL boost findings whose category matches the file's configured category boost.

The system SHALL use configurable boost amounts (default: +0.10 for SECRET, +0.08 for other categories).

The system SHALL record metadata: file_type_adjustment=True, file_type="credential", file_type_context with the filename.

Blanket boost for findings in files whose filename alone is sufficient evidence of credential content.

#### Scenario: credentials file boosts SECRET finding

- GIVEN a SECRET finding at confidence 0.75 in a file named "credentials"
- WHEN file-type adjustment runs
- THEN confidence becomes 0.85 (0.75 + 0.10)

#### Scenario: .pgpass boosts INFRASTRUCTURE finding

- GIVEN an INFRASTRUCTURE finding at confidence 0.70 in a file named ".pgpass"
- WHEN file-type adjustment runs
- THEN confidence becomes 0.78 (0.70 + 0.08)

#### Scenario: non-credential file no boost

- GIVEN a finding in a file named "readme.md"
- WHEN file-type adjustment runs
- THEN confidence is unchanged

#### Boundary: exact filename matching

- true positive: `credentials`, `.credentials`, `.htpasswd`, `.netrc`, `_netrc`, `.pgpass`
- true negative: `credentials.bak` (not exact match)
- true negative: `my_credentials` (prefix, not exact match)

### Requirement: co-occurrence-boosting

The system SHALL boost by +0.08 for same-line co-occurrence (distance 0).

The system SHALL boost by +0.06 for adjacent-line co-occurrence (distance 1).

The system SHALL boost by +0.04 for nearby co-occurrence (distance 2).

The system SHALL NOT boost for distance 3 or greater.

The system SHALL count each unique (category, rule_id) neighbor at most once per finding, at its closest distance tier.

The system SHALL make boosts additive across multiple distinct neighbors.

The system SHALL cap the boosted confidence at the configured cap (default 0.95).

The system SHALL NOT boost findings with the same (category, rule_id) pair (same detection type is not corroborating evidence).

The system SHALL exclude findings with line_number=None from both receiving and contributing boosts.

The system SHALL skip findings with co_occurrence_applied metadata (already factored in by plugin). This applies in both co-occurrence boosting and file-type adjustment (CSV PII column boost and JSON/YAML key boost) to prevent double-counting with plugins like structured_pii that already use structural context as primary evidence.

The system SHALL work across plugins: findings from different plugins with different rule_ids boost each other.

The system SHALL record metadata: confidence_boost (amount) and boost_reason.

Increases confidence when findings with different (category, rule_id) pairs appear close together on nearby lines in the same file.

#### Scenario: same-line different rule_ids

- GIVEN an email finding and a phone finding on the same line, both at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both are boosted to 0.78 (0.70 + 0.08)

#### Scenario: same-line same rule_id no boost

- GIVEN two email findings on the same line at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both remain at 0.70

#### Scenario: adjacent lines

- GIVEN an email finding on line 5 and a phone finding on line 6, both at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both are boosted to 0.76 (0.70 + 0.06)

#### Scenario: distance 2 nearby

- GIVEN an email finding on line 5 and a phone finding on line 7, both at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both are boosted to 0.74 (0.70 + 0.04)

#### Scenario: distance 3 no boost

- GIVEN an email finding on line 5 and a phone finding on line 8, both at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both remain at 0.70

#### Scenario: multiple neighbors stack additively

- GIVEN email, phone, and bsn findings all on the same line at confidence 0.60
- WHEN co-occurrence boosting runs
- THEN the email finding gets +0.08 (phone) + 0.08 (bsn) = 0.76

#### Scenario: multi-tier from different distances

- GIVEN email at line 5, phone at line 6, bsn at line 7, all at confidence 0.60
- WHEN co-occurrence boosting runs
- THEN email gets +0.06 (phone at distance 1) + 0.04 (bsn at distance 2) = 0.70

#### Scenario: same pair at multiple distances counted once at closest

- GIVEN email at line 5, phone at line 5 (distance 0), phone at line 6 (distance 1)
- WHEN co-occurrence boosting runs for the email finding
- THEN the (PII, phone) pair contributes only the distance-0 boost (+0.08), not both

#### Scenario: cap at 0.95

- GIVEN email, phone, and bsn findings all on the same line at confidence 0.90
- WHEN co-occurrence boosting runs
- THEN confidence is capped at 0.95

#### Scenario: cross-category boost

- GIVEN a PII email finding and a SECRET hardcoded-secret finding on the same line
- WHEN co-occurrence boosting runs
- THEN both are boosted (different (category, rule_id) pairs)

#### Scenario: findings of different commits do not co-occur

- GIVEN a finding from git history (commit set) and a working-tree finding with a different rule on the same line of the same file
- WHEN co-occurrence boosting runs
- THEN neither is boosted: only findings of the same commit, or both from the working tree, are neighbours


### Requirement: test-context-flagging

The system SHALL set metadata test_context=True for findings in recognized test directories or test files.

The system SHALL NOT change confidence or original_confidence for test context flagging.

The system SHALL recognize directory patterns as path segments: test/, tests/, testing/, fixtures/, mock/, mocks/, mocking/, testdata/, __tests__/.

The system SHALL recognize file patterns: test_*.py, *_test.py, *_test.go, *.test.js, *.test.ts, *.test.tsx, *.spec.js, *.spec.ts, *.spec.tsx, *Test.java, *Tests.java, test_*.rb, *_test.dart, conftest.py.

The system SHALL normalize Windows backslash paths to forward slashes before matching.

The system SHALL match test directory patterns anywhere in the path (not just at the root).

The system SHALL be disableable via configuration (test_context_enabled=False).

Sets metadata to identify findings in test files. This is purely informational and does not change confidence or TLP classification.

#### Scenario: tests directory flagged

- GIVEN a finding with file_path "tests/helpers.py"
- WHEN test context flagging runs
- THEN metadata test_context is True

#### Scenario: nested test directory flagged

- GIVEN a finding with file_path "src/tests/test_models.py"
- WHEN test context flagging runs
- THEN metadata test_context is True

#### Scenario: test file pattern outside test directory flagged

- GIVEN a finding with file_path "src/utils/test_utils.py"
- WHEN test context flagging runs
- THEN metadata test_context is True

#### Scenario: conftest.py flagged

- GIVEN a finding with file_path "conftest.py"
- WHEN test context flagging runs
- THEN metadata test_context is True

#### Scenario: source file not flagged

- GIVEN a finding with file_path "src/app.py"
- WHEN test context flagging runs
- THEN metadata test_context is not set

#### Scenario: no confidence change

- GIVEN a finding at confidence 0.80 in a test file
- WHEN test context flagging runs
- THEN confidence remains 0.80 and original_confidence is None

#### Known tradeoff: real PII in test files still flagged

Test context flagging does not suppress findings. Real PII in test files is still reported at its full confidence. The allow-list is the mechanism for handling known test data -- test_context is informational only.

### Requirement: configuration

The system SHALL provide configurable boost amounts for each co-occurrence distance tier (default: 0.08, 0.06, 0.04).

The system SHALL provide a configurable boost cap (default: 0.95). The cap limits how far a boost (file-type or co-occurrence) can raise a confidence; it SHALL never lower one. A finding whose confidence is already at or above the cap keeps it, apart from removing float noise below 1e-9 (0.9500000000000001 becomes 0.95). A raised confidence is rounded to 4 decimals.

The system SHALL provide a configurable structured lowering factor (default: 0.5).

The system SHALL provide enable/disable toggles for structured lowering, file-type adjustment, and test context flagging.

The system SHALL provide configurable boost amounts for each file type (env, CSV, JSON/YAML, INI, credential).

The system SHALL provide a configurable CSV lowering factor (default: 0.6).

All pass behaviors are configurable with sensible defaults. Configuration is provided through a single config object.

#### Scenario: custom co-occurrence boost respected

- GIVEN boost_same_line configured as 0.10 (instead of default 0.08)
- AND two findings with different rule_ids on the same line at confidence 0.70
- WHEN co-occurrence boosting runs
- THEN both are boosted to 0.80

#### Scenario: custom boost cap respected

- GIVEN boost_cap configured as 0.85
- AND a finding at confidence 0.84 with a same-line neighbor
- WHEN co-occurrence boosting runs
- THEN confidence is capped at 0.85

#### Scenario: boost never lowers a confidence above the cap

- GIVEN boost_cap configured as 0.3
- AND a SECRET finding at confidence 0.92 with a same-line neighbor of a different rule
- WHEN co-occurrence boosting runs
- THEN the finding keeps confidence 0.92 and its trust level

### Requirement: pipeline-safety

The system SHALL return the same list object it was given (in-place modification for pipeline chaining).

The system SHALL handle an empty findings list without error.

The system SHALL handle findings referencing nonexistent files without error.

The system SHALL handle non-UTF-8 files without error.

The system SHALL handle empty .env / CSV files without error.

The adjustment pass never crashes the pipeline, even on malformed input.

#### Scenario: empty list

- GIVEN an empty findings list
- WHEN context adjustment runs
- THEN an empty list is returned without error

#### Scenario: nonexistent file

- GIVEN a finding referencing a file that does not exist on disk
- WHEN context adjustment runs
- THEN the finding's confidence is unchanged and no error is raised

#### Scenario: large finding set

- GIVEN 500 findings alternating between two rule_ids on consecutive lines
- WHEN context adjustment runs
- THEN all findings are processed without error

### Requirement: recorded-names

`file_type_context` and `lowering_reason` name the key, column or file that triggered an adjustment. They are printed in reports and in `--verbose` logs, so they SHALL hold a *name*, never content.

#### Rule: key names

A key name (`.env`, INI/properties, JSON, YAML) SHALL be recorded as written only when it is at most 64 characters long and contains none of the characters that structure a URL, a path, a key-value pair or a quoted string: `:` `/` `@` `=` `?` `&` `;` `|` `\` `"` `'` `<` `>` or a control character. Otherwise the adjustment SHALL still be applied, and `file_type_context` SHALL be the generic label for the file type (`env_key_match`, `ini_key_match`, `key_match`) — in the metadata and in the log line alike. Key classification looks for a keyword within the key, so the rest of a classified key is free text; a JSON key that is itself a connection URL is the case this rule exists for.

#### Rule: column and file names

A CSV column name needs no such rule: a column is classified only when its normalised header equals a registry keyword, so the name of a classified column is one of a fixed vocabulary. A credential file name is the finding's own file name.

#### Known tradeoff: identifier-like key names

A key name that is an ordinary identifier is recorded as written even if a secret-like string is part of it (`db_password_<token>`): names are locations, like file paths, and are not masked.

#### Scenario: ordinary key name is recorded

- GIVEN a SECRET finding on the `.env` line "DATABASE_URL=..."
- WHEN context adjustment runs
- THEN `file_type_context` is "key=DATABASE_URL"

#### Scenario: JSON key that is a credentialed URL is not recorded

- GIVEN a SECRET finding on a JSON line whose key is "postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal/db_password"
- WHEN context adjustment runs
- THEN the JSON boost is applied and `file_type_context` is "key_match"
- AND "Zq8SyntheticPw3x" occurs neither in the finding's metadata nor in the log

#### Scenario: free text in a CSV header position never becomes a column name

- GIVEN a CSV file whose first row is "order_id jan.devries@exampleco.example,amount" and a PII finding in its first column
- WHEN context adjustment runs
- THEN no `file_type_context` and no `lowering_reason` is recorded for that finding
