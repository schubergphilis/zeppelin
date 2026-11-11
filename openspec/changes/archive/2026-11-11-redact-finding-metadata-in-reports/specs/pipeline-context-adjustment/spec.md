## ADDED Requirements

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

## MODIFIED Requirements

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
