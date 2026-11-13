## ADDED Requirements

### Requirement: trusted-layer-only-options

The scanned repository's `.zeppelin.toml` is untrusted: whoever can commit writes it. Plugin options that choose a program Zeppelin runs or its arguments SHALL be settable only by trusted layers: the org layer and the environment variable `ZEPPELIN_<PLUGIN>_<OPTION>`. They are `[plugins.gitleaks] binary` and `extra_args`. A repository file setting one SHALL raise a configuration error naming the key and the file.

#### Scenario: repository sets binary

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] binary`
- WHEN configuration is loaded
- THEN a configuration error names `binary`, the file path and `ZEPPELIN_GITLEAKS_BINARY`, and nothing is scanned

#### Scenario: repository sets extra_args

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] extra_args`
- WHEN configuration is loaded
- THEN a configuration error names `extra_args` and the file path

#### Scenario: org layer sets both

- GIVEN the org layer's `.zeppelin.toml` sets `binary` and `extra_args` and the repository's does not
- WHEN configuration is loaded
- THEN both apply

#### Scenario: other repository plugin options

- GIVEN the repository's `.zeppelin.toml` sets `[plugins.gitleaks] min_confidence`
- WHEN configuration is loaded
- THEN it applies
