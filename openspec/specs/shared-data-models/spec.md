# Data Models

## Purpose

Defines the core data structures shared across the scanning pipeline: enumerations for classification (Category, Severity, TrustLevel, TLPLevel, AllowSource), the Finding dataclass that every plugin produces, and the ScanResult that aggregates pipeline output. These models are the contract between plugins, the classification engine, and reporting.

## Requirements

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

### Requirement: finding-id-computation

The system SHALL compute a Finding's ID as the first 16 hex characters of the SHA-256 hash of the string `"{file_path}:{line_number}:{commit}:{match}:{rule_id}"`.

The ID SHALL be a derived property, never set directly by plugins or external code.

The ID SHALL be stable: two Findings with the same identity fields SHALL produce the same ID regardless of differences in non-identity fields (confidence, severity, category, description, metadata, allowed status).

The ID SHALL differ when any single identity field differs (file_path, line_number, commit, match, or rule_id).

#### Scenario: ID is deterministic across confidence changes

- GIVEN two Findings with identical file_path, line_number, commit, match, and rule_id
- AND they differ only in confidence (e.g., 0.95 vs. 0.80)
- WHEN their IDs are computed
- THEN the IDs are equal

#### Scenario: ID is deterministic across severity and category changes

- GIVEN two Findings with identical identity fields
- AND they differ in severity and category
- WHEN their IDs are computed
- THEN the IDs are equal

#### Scenario: ID differs when line_number differs

- GIVEN two Findings identical except line_number (10 vs. 20)
- WHEN their IDs are computed
- THEN the IDs differ

#### Scenario: ID differs when commit differs

- GIVEN two Findings identical except commit (None vs. "abc123")
- WHEN their IDs are computed
- THEN the IDs differ

#### Scenario: ID differs when rule_id differs

- GIVEN two Findings identical except rule_id ("bsn" vs. "ssn")
- WHEN their IDs are computed
- THEN the IDs differ

#### Scenario: ID differs when file_path differs

- GIVEN two Findings identical except file_path ("src/a.py" vs. "src/b.py")
- WHEN their IDs are computed
- THEN the IDs differ

#### Scenario: ID differs when match differs

- GIVEN two Findings identical except match ("secret1" vs. "secret2")
- WHEN their IDs are computed
- THEN the IDs differ

#### Scenario: ID is exactly 16 hex characters

- GIVEN any valid Finding
- WHEN the ID is computed
- THEN it is a string of exactly 16 hexadecimal characters

#### Scenario: ID matches expected SHA-256 prefix

- GIVEN a Finding with known identity field values
- WHEN the SHA-256 of `"{file_path}:{line_number}:{commit}:{match}:{rule_id}"` is computed externally
- THEN the Finding's ID equals the first 16 hex characters of that hash

### Requirement: redacted-match-display

The system SHALL provide one function that returns matched text as reports print it: one asterisk per hidden character, after a visible prefix whose length is set by the rules below. `Finding.redacted_match`, the masking of log lines and the masking of allow entries SHALL all use that function. No caller SHALL be able to ask for more visible characters.

#### Rule: a credential or a card number shows no character

A finding whose natural TLP level is RED (`Category.SECRET`, or a cardholder-PAN rule id; see `pipeline-classification` / `category-determines-tlp`) SHALL be masked completely, whatever its length. So SHALL:

- a finding the pipeline has flagged as a possible piece of a RED finding (`pipeline-classification` / `secret-line-masking`);
- text that is not a finding's match: the match of an allow entry, which names a rule and not a category, and a candidate a plugin names in a log line, which is logged before the pipeline knows what else is on its line.

Rationale: the masked form is published where the value itself must never be (a CI log, a dashboard). A prefix of a credential is part of the value it protects: four characters are most of a short password and shorten the search for a long one. A card number is RED for the same reason a credential is, and its first digits identify the issuer rather than the card, so they do not help to recognise it either. What identifies a RED finding to a reader is its rule, file, line and length.

#### Rule: any other match shows a quarter of itself, at most four characters

For any other finding the visible prefix SHALL be a quarter of the match length, rounded down, at most four characters, and no character where that is fewer than two:

| Match length | 1-7 | 8-11 | 12-15 | 16 and longer |
|---|---|---|---|---|
| Characters shown | 0 | 2 | 3 | 4 |

Rationale: the prefix has one purpose, which is that a person reading a report can tell which value a line is about without opening the file. Every character shown is also handed to everyone who can read that report, so the share is bounded as well as the count. Four is what was always shown of a long value; a quarter is the share four characters are of the shortest match that still shows four. One character recognises nothing and is a large part of a short value (the initial of a first name, the first digit of a four-digit code), so it is not shown.

#### Rule: length of the masked text

The masked text SHALL have exactly the length of the match in its printable spelling (`redacted-match-printable`): it is not capped or padded. The length is published in its own right (`match_length`). An empty match gives an empty string.

#### Scenario: credential of any length

- GIVEN Findings with category SECRET and matches "abc", "abcde" and "AKIA1234567890EXAMPLE"
- WHEN redacted_match is called
- THEN the results are "***", "*****" and "*********************"

#### Scenario: card number

- GIVEN a Finding with category PII, rule id "credit_card" and match "4111111111111111"
- WHEN redacted_match is called
- THEN the result is sixteen asterisks

#### Scenario: short match of another category

- GIVEN a Finding with category PII and match "abcdefg"
- WHEN redacted_match is called
- THEN the result is "*******" (a quarter of seven is one character, which is not shown)

#### Scenario: prefix grows with the match

- GIVEN Findings with category PII and matches "abcdefgh", "abcdefghijkl" and "abcdefghijklmnop"
- WHEN redacted_match is called
- THEN the results are "ab******", "abc*********" and "abcd************"

#### Scenario: long match of another category

- GIVEN a Finding with category INFRASTRUCTURE and match "db-01.corp.exampleco.internal"
- WHEN redacted_match is called
- THEN the result is "db-0*************************"

#### Scenario: finding reported where a credential is

- GIVEN a Finding with category INFRASTRUCTURE and match "db-01.corp.exampleco.internal" that the pipeline has flagged as reported on the line of a SECRET finding
- WHEN redacted_match is called
- THEN the result is twenty-nine asterisks

#### Scenario: empty match

- GIVEN a Finding with an empty match string
- WHEN redacted_match is called
- THEN the result is an empty string

#### Scenario: text without a category

- GIVEN the text "jan.devries@exampleco.nl" from an allow entry, or named in a log line
- WHEN it is masked
- THEN the result is twenty-four asterisks

### Requirement: finding-required-fields

The system SHALL require the following fields at construction (no default value): `rule_id: str`, `category: Category`, `severity: Severity`, `confidence: float`, `file_path: str`.

The system SHALL raise a TypeError if any of these five fields is omitted from the constructor call.

The Finding dataclass has five required (non-defaulted) fields that every plugin must provide when constructing a Finding. All other fields have defaults and are optional at construction time.

#### Scenario: minimal valid Finding

- GIVEN a Finding created with rule_id="bsn", category=Category.PII, severity=Severity.MEDIUM, confidence=0.85, file_path="src/app.py"
- WHEN the Finding is inspected
- THEN all required fields are set and all defaulted fields have their default values

#### Scenario: omitting required field raises TypeError

- GIVEN an attempt to create a Finding without file_path
- WHEN the constructor runs
- THEN a TypeError is raised

### Requirement: finding-defaults

The system SHALL initialize Finding fields with sensible defaults: metadata as an empty dict, allowed as False, allow_reason as None, allow_source as None, trust_level as None, original_confidence as None, on_secret_line as False, line_number as None, commit as None, csv_column_index as None, match as empty string, context as empty string, description as empty string, and plugin as empty string.

Each Finding instance SHALL have an independent metadata dict (no shared mutable default).

#### Scenario: metadata defaults to empty dict

- GIVEN a Finding created with only required fields
- WHEN metadata is inspected
- THEN it is an empty dict

#### Scenario: metadata is not shared between instances

- GIVEN two Findings created with only required fields
- WHEN a key is added to the first Finding's metadata
- THEN the second Finding's metadata remains empty

#### Scenario: metadata is preserved when explicitly provided

- GIVEN a Finding created with metadata={"entropy": 4.5, "gitleaks_rule": "aws-key"}
- WHEN metadata is inspected
- THEN it contains the provided key-value pairs

#### Scenario: allow-list fields default to not-allowed

- GIVEN a Finding created with only required fields
- WHEN allowed, allow_reason, and allow_source are inspected
- THEN allowed is False, allow_reason is None, and allow_source is None

#### Scenario: trust and confidence adjustment fields default to None

- GIVEN a Finding created with only required fields
- WHEN trust_level and original_confidence are inspected
- THEN both are None

### Requirement: scan-context

The system SHALL define a `ScanContext` dataclass that is passed to each plugin's `scan()` method.

`ScanContext` SHALL have the following fields:

- `root: Path` -- the absolute path to the repository root
- `files: list[Path]` -- relative paths to the files to scan, post-exclusion filtering (default: empty list)
- `scan_history: bool` -- whether to include git history in scanning, in addition to the working tree (default: False)
- `exclude_patterns: list[str]` -- the exclude globs, defaults included, that produced `files`, for plugins that report paths not on disk such as files of past commits (default: empty list)
- `history_range: str | None` -- the git revision range a history scan covers (a diff scan's `<base>..HEAD`); None means all of history (default: None)

Internal plugins iterate over `files` and read content themselves. Wrapper plugins typically invoke an external CLI against `root`.

#### Scenario: ScanContext created with defaults

- GIVEN a ScanContext created with only root specified
- WHEN files, scan_history and exclude_patterns are inspected
- THEN files and exclude_patterns are empty lists and scan_history is False

#### Scenario: ScanContext files are relative paths

- GIVEN a ScanContext with root=/repo and files=[Path("src/app.py")]
- WHEN a plugin accesses context.root / context.files[0]
- THEN the result is the absolute path /repo/src/app.py

### Requirement: scan-result-active-findings

The system SHALL provide a computed property that returns only findings where allowed is False. These are the findings that drive TLP classification.

#### Scenario: mix of active and allowed findings

- GIVEN a ScanResult with two findings, one allowed and one not
- WHEN active_findings is accessed
- THEN it contains only the non-allowed finding

#### Scenario: all findings are allowed

- GIVEN a ScanResult where every finding has allowed=True
- WHEN active_findings is accessed
- THEN it is empty

#### Scenario: no findings at all

- GIVEN a ScanResult with an empty findings list
- WHEN active_findings is accessed
- THEN it is empty

### Requirement: scan-result-allowed-findings

The system SHALL provide a computed property that returns only findings where allowed is True.

#### Scenario: mix of active and allowed findings

- GIVEN a ScanResult with two findings, one allowed and one not
- WHEN allowed_findings is accessed
- THEN it contains only the allowed finding

#### Scenario: no allowed findings

- GIVEN a ScanResult where no finding has allowed=True
- WHEN allowed_findings is accessed
- THEN it is empty

### Requirement: scan-result-constructor

The system SHALL require `tlp_level: TLPLevel` as a mandatory constructor argument for `ScanResult`. It has no default value -- callers must always provide the classification result.

The system SHALL default `findings` and `suppressed` to empty lists.

#### Scenario: ScanResult requires tlp_level

- GIVEN an attempt to create a ScanResult without tlp_level
- WHEN the constructor runs
- THEN a TypeError is raised

#### Scenario: ScanResult with only tlp_level

- GIVEN a ScanResult created with only `tlp_level=TLPLevel.GREEN`
- WHEN findings and suppressed are inspected
- THEN both are empty lists

### Requirement: scan-result-counts

The system SHALL provide a computed property returning a dictionary with keys "total", "active", "active_by_trust", "allowed", and "suppressed", where:
- "total" is the count of all findings (both active and allowed)
- "active" is the count of non-allowed findings
- "active_by_trust" is a nested object with integer sub-keys "confirmed", "review", and "low" — the count of active findings at each trust level. SUPPRESSED findings are not active and SHALL NOT be counted here. The sub-keys SHALL always be present, even when zero.
- "allowed" is the count of allowed findings
- "suppressed" is the count of suppressed findings (separate list)

The invariant `active == active_by_trust["confirmed"] + active_by_trust["review"] + active_by_trust["low"]` SHALL always hold. "active_by_trust" SHALL be ordered immediately after "active" so the parent→child relationship is evident in serialized (insertion-ordered) output.

#### Scenario: mixed counts

- GIVEN a ScanResult with 1 active CONFIRMED finding, 1 allowed finding, and 1 suppressed finding
- WHEN counts is accessed
- THEN the result is {"total": 2, "active": 1, "active_by_trust": {"confirmed": 1, "review": 0, "low": 0}, "allowed": 1, "suppressed": 1}

#### Scenario: empty result

- GIVEN a ScanResult with no findings and no suppressed
- WHEN counts is accessed
- THEN the result is {"total": 0, "active": 0, "active_by_trust": {"confirmed": 0, "review": 0, "low": 0}, "allowed": 0, "suppressed": 0}

#### Scenario: only suppressed findings

- GIVEN a ScanResult with no findings but 3 suppressed findings
- WHEN counts is accessed
- THEN the result is {"total": 0, "active": 0, "active_by_trust": {"confirmed": 0, "review": 0, "low": 0}, "allowed": 0, "suppressed": 3}

#### Scenario: active findings broken down by trust level

- GIVEN a ScanResult with 2 active CONFIRMED findings, 1 active REVIEW finding, and 1 active LOW finding
- WHEN counts is accessed
- THEN "active" is 4
- AND "active_by_trust" is {"confirmed": 2, "review": 1, "low": 1}
- AND "active" equals the sum of the "active_by_trust" sub-key values

### Requirement: scan-result-timings

The system SHALL provide three optional diagnostic timing fields on `ScanResult`:

- `timings: dict[str, float]` — maps plugin name to the wall-clock seconds that plugin's `scan()` took during the scan. Defaults to an empty dict.
- `total_seconds: float` — the grand-total wall-clock seconds for the whole scan pipeline (discovery through classification), the denominator that makes the per-plugin `timings` interpretable. Defaults to `0.0`.
- `phase_timings: dict[str, float]` — maps pipeline phase name to the wall-clock seconds that phase took during the scan. Defaults to an empty dict. Phase names are drawn from the pipeline's stage taxonomy (e.g. `discovery`, `plugins`, `deduplication`, `confidence_adjustment`, `allow_list`, `classification`). Per-plugin `timings` are nested within the `plugins` phase. A phase that did not execute (e.g. `discovery` in single-file mode) has no entry.

All three fields default such that constructing a `ScanResult` without timing data remains valid and backward-compatible. They carry diagnostic measurement only and MUST NOT influence classification, `active_findings`, `allowed_findings`, the overall TLP level, or the process exit code.

#### Scenario: timings populated from a scan

- GIVEN a scan that executed two plugins
- WHEN the resulting ScanResult.timings is inspected
- THEN it contains one entry per executed plugin, keyed by plugin name, each value a non-negative float of elapsed seconds

#### Scenario: total_seconds populated from a scan

- GIVEN a completed scan
- WHEN ScanResult.total_seconds is inspected
- THEN it is a non-negative float covering the whole pipeline, not merely the sum of per-plugin timings

#### Scenario: phase_timings populated from a scan

- GIVEN a completed multi-file scan
- WHEN ScanResult.phase_timings is inspected
- THEN it contains an entry per executed pipeline phase, keyed by phase name, each value a non-negative float of elapsed seconds, and their sum does not exceed total_seconds

#### Scenario: timing fields default to empty

- GIVEN a ScanResult constructed without timing arguments
- WHEN timings, total_seconds, and phase_timings are accessed
- THEN timings is an empty dict, total_seconds is 0.0, and phase_timings is an empty dict

#### Scenario: timing does not affect classification

- GIVEN two ScanResults with identical findings but different timings and total_seconds values
- WHEN their TLP level, active_findings, and allowed_findings are compared
- THEN they are equal — timing data has no effect on classification or exit code

### Requirement: scan-result-pre-dedup-findings

The system SHALL include on `ScanResult` the field:

- `pre_dedup_findings: list[Finding]` — the findings as produced by the plugins, before cross-plugin deduplication and before confidence filtering.

This field SHALL default to an empty list and SHALL be populated only when the caller explicitly requests it. Every other consumer — the `scan` command, the TUI, the CI surfaces — leaves it empty and carries no second copy of the finding set. The TUI in particular holds a `ScanResult` for the lifetime of a session.

`pre_dedup_findings` is diagnostic only and carries the same contract as `timings`, `plugins_ran`, and `plugins_skipped`: it MUST NOT affect the TLP level, `active_findings`, `allowed_findings`, `counts`, or the process exit code.

#### Scenario: field defaults to empty

- GIVEN a `ScanResult` constructed without `pre_dedup_findings`
- WHEN the field is inspected
- THEN it is an empty list

#### Scenario: not populated unless requested

- GIVEN a scan run without requesting pre-deduplication findings
- WHEN the result is inspected
- THEN `pre_dedup_findings` is empty
- AND `findings` is unaffected

#### Scenario: does not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `pre_dedup_findings`
- WHEN the TLP level, counts, and active findings are compared
- THEN they are identical

### Requirement: scan-result-plugin-run-metadata

`ScanResult` SHALL carry three diagnostic plugin-run metadata fields, all defaulting to empty lists:

- `plugins_ran: list[str]` — the names of the plugins that executed, in execution order.
- `plugins_skipped: list[PluginSkip]` — plugins that were configured off or could not be resolved.
- `plugin_errors: list[PluginError]` — plugins that raised a non-fatal exception during the scan and were skipped over while the scan continued.

The system SHALL define `PluginSkip` as a frozen dataclass with fields `name: str` and `reason: str`, where `reason` is one of the machine-readable codes `"cli_flag"` (removed via `--disable-plugin`), `"config"` (absent from `plugins_enabled` in configuration), or `"unknown"` (a plugin expected to register but missing from the registry — either named in the enabled set without a match, or a module that failed to import, in which case `name` is the module's filename).

The system SHALL define `PluginError` as a frozen dataclass with fields `name: str` (the plugin that raised) and `message: str` (the exception rendered as text).

Plugin-run metadata SHALL be diagnostic only: it MUST NOT affect the TLP level, `active_findings`, `allowed_findings`, or the process exit code (the same contract as `timings`).

An entry in `plugin_errors` is distinct from an entry in `plugins_skipped`. A plugin that raised appears in `plugins_ran` because it was invoked, whereas a skipped plugin was never started. A raised plugin contributes no findings for that run — including any cache hits already resolved for it, which are discarded along with its fresh results — so `plugins_ran` alone overstates what was scanned. A consumer that needs to know whether a scan's findings are complete SHALL consult both fields.

#### Scenario: defaults are empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `plugins_ran`, `plugins_skipped`, and `plugin_errors` are inspected
- THEN all three are empty lists

#### Scenario: PluginSkip is immutable

- GIVEN a `PluginSkip` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: PluginError is immutable

- GIVEN a `PluginError` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: metadata does not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `plugins_skipped`
- WHEN `tlp_level`, `active_findings`, and `allowed_findings` are compared
- THEN they are identical

#### Scenario: plugin errors do not affect classification

- GIVEN two `ScanResult` objects identical except one has a non-empty `plugin_errors`
- WHEN `tlp_level`, `active_findings`, and `allowed_findings` are compared
- THEN they are identical

#### Scenario: unknown reason covers a failed-import module, not only a typo'd name

- GIVEN a `PluginSkip` with `reason="unknown"` where `name` is a plugin module's filename
- WHEN the reason is interpreted
- THEN it denotes "expected to register but did not" — a typo'd config name and a failed module import both use this same reason

### Requirement: finding-report-projection

A Finding carries three pieces of plugin-supplied text: `match`, `description` and `metadata`. `match` is printed only in its redacted form (see `redacted-match-display`). The system SHALL provide a report projection for the other two, and every surface that prints a finding SHALL print the projection, never the raw field. `Finding.metadata` itself SHALL be left unchanged by the projection: the pipeline reads flags from it and the scan cache stores it.

#### Rule: default-deny by key

The metadata projection SHALL be default-deny:

- A metadata key SHALL be printed with its value only when the key is declared public, either by the plugin that produced the finding (see `shared-plugin-system` / `plugin-public-metadata-keys`) or by the pipeline for the keys the pipeline itself writes during context adjustment (`boost_reason`, `co_occurrence_applied`, `confidence_boost`, `confidence_lowered`, `file_type`, `file_type_adjustment`, `file_type_context`, `lowering_reason`, `pii_dataset`, `test_context`).
- Any other entry SHALL be printed as `"[redacted-key-N]": "[redacted]"`, whatever its type: neither its value nor its name, because an undeclared name is as untrusted as its value. `N` counts the withheld keys of the finding from 1, in insertion order, so each withheld key remains visible as one entry.
- A finding whose plugin is not registered, or declares no public keys, SHALL expose pipeline keys only.
- `co_occurrence_applied` and `pii_dataset` are flags that plugins and the pipeline both write. They SHALL be printed only while their value is a boolean; any other value SHALL be withheld like an undeclared key.
- The other pipeline keys are reserved for the pipeline. The scanner SHALL discard whatever a plugin stored under them — on fresh findings and on findings replayed from the cache — before any pipeline pass writes them, so that a value printed under a reserved key was written by the pipeline.

#### Rule: scrub of declared values and descriptions

The value of a declared key, and the description, SHALL additionally be scrubbed before printing:

- every occurrence of the finding's own raw match SHALL be replaced by asterisks, one per character and no visible prefix, for a match of any length and a finding of any category. The prefix of a match is printed once, as the redacted match. The projection therefore depends on the finding alone, which the scan cache relies on: it stores the projection before the pipeline knows what else was found in the file (`pipeline-classification` / `secret-line-masking`);
- in every URL-shaped token (`scheme://...`), the userinfo — everything between `://` and the last `@` of the token — and everything from the first `?` or `#` SHALL be replaced by `***`.

Scrubbing SHALL recurse into lists and mappings (including mapping keys). Booleans, numbers and null under a declared key SHALL be emitted unchanged. A value that is not a JSON scalar or container SHALL be converted to text and scrubbed as a string.

#### Known limits: the scrub is a safety net

The projection exists because a value derived from the raw match — the connection URL a host was parsed from, for instance — printed next to a masked match defeats the masking. Declaring a key public states what a plugin intends to store there; the scrub covers the two ways that intent is most easily broken (copying the match, keeping a credentialed URL).

The scrub is a safety net with known limits, not a secret detector. Under a declared key, and in the description, the following ARE printed: a credential that is neither the finding's own match nor in a URL credential position (another secret, a `key=value` pair, a scheme-less `user:password@host`, a token in a URL path); a transformed copy of the match (different letter case, percent- or base64-encoded, split across values); a URL whose password contains whitespace or a quote; and the keys of a mapping stored as a value. The first line of defence is therefore that a plugin stores no scanned text under a declared key without first reducing it to something that cannot contain a credential (see `shared-plugin-system` / `plugin-public-metadata-keys`), which is why the set of declared keys is small and reviewed.

#### Rule: host-certainty helpers

The system SHALL provide two helpers for deciding whether a host taken from scanned text is certain. `is_plain_host(text)` SHALL be true only for a bare host name (letters, digits, `_`, `-`, `.`) or an IP literal. `credential_free_host(location)` SHALL reduce a URL, or a scheme-less `[user[:password]@]host[:port][/path]` string, to `host[:port]`, taking the host after the last `@` of the authority, and SHALL return nothing when the host is not certain: when an `@` follows the authority (in the path, query or fragment), when the host is not a plain host or a bracketed IPv6 literal (an IPv6 literal without brackets cannot be told from `host:port`; a zone id is free text), or when the port is not a number between 0 and 65535. The helpers answer one question — is the host of this location certain? — and their result is not for storing: a host is reported as the match of an INFRASTRUCTURE finding and stored nowhere else (`shared-plugin-system` / `plugin-public-metadata-keys`). `credential_free_host` sees only the string it is given; a caller that cut that string out of a larger text SHALL also make sure the cut did not fall inside the userinfo (`plugins-secrets-regex` / `connection-string-metadata`).

#### Scenario: undeclared key is withheld

- GIVEN a finding from a plugin that declares no public metadata keys, with metadata {"raw_line": "PASSWORD=An0therSyntheticPw9"}
- WHEN the metadata projection is built
- THEN the result is {"[redacted-key-1]": "[redacted]"}

#### Scenario: undeclared key name is not printed

- GIVEN a finding with metadata {"note": "ok", "An0therSyntheticPw9": true, "raw": "x"} whose plugin declares only "note"
- WHEN the metadata projection is built
- THEN the result is {"note": "ok", "[redacted-key-1]": "[redacted]", "[redacted-key-2]": "[redacted]"}

#### Scenario: pipeline flag carrying a string is withheld

- GIVEN a finding with metadata {"pii_dataset": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN the result is {"[redacted-key-1]": "[redacted]"}

#### Scenario: plugin value under a reserved pipeline key is discarded

- GIVEN a plugin that returns a finding with metadata {"boost_reason": "plugin wrote Zq8SyntheticPw3x", "note": "kept"}
- WHEN the scanner takes the finding into the pipeline
- THEN the finding's metadata no longer contains the plugin's `boost_reason`
- AND "note" is unchanged

#### Scenario: host cannot be determined from an ambiguous location

- GIVEN the location "mongodb://svc_app:Zq8Synthetic@MidSynthFragment/Pw3x@db-01.corp.exampleco.internal:27017/app", or the same with "#" or "?" in place of the "/"
- WHEN it is reduced with credential_free_host
- THEN the result is nothing (not "midsynthfragment", which is a piece of the password)

#### Scenario: IPv6 literal without brackets is not a certain host

- GIVEN a location whose host is an IPv6 literal written without brackets, with or without a trailing port-like group
- WHEN it is reduced with credential_free_host
- THEN the result is nothing
- AND for the same literal in brackets, followed by ":5432", the result is the bracketed literal and the port

#### Scenario: scheme-less location with credentials is reduced to its host

- GIVEN the location "svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal:5000"
- WHEN it is reduced with credential_free_host
- THEN the result is "db-01.corp.exampleco.internal:5000"

#### Scenario: declared key holding the raw match is masked

- GIVEN a finding with match "Zq8SyntheticPw3x" whose plugin declares the key "note" public, with metadata {"note": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN the result is {"note": "****************"}

#### Scenario: credentialed URL under a declared key is scrubbed

- GIVEN an INFRASTRUCTURE finding whose match is a different host, and a declared key holding "postgres://svc_app:Zq8SyntheticPw3x@db-01.corp.exampleco.internal/app?sslmode=require"
- WHEN the metadata projection is built
- THEN the value is "postgres://***@db-01.corp.exampleco.internal/app?***"

#### Scenario: password containing reserved characters leaves no fragment

- GIVEN a declared key holding "mongodb://svc_app:Zq8Synthetic@MidSynthFragment/Pw3x@db-01.corp.exampleco.internal:27017/app"
- WHEN the metadata projection is built
- THEN the value is "mongodb://***@db-01.corp.exampleco.internal:27017/app"

#### Scenario: pipeline keys are public for every plugin

- GIVEN a finding from an unregistered plugin with metadata {"test_context": true, "confidence_boost": 0.24, "internal": "x"}
- WHEN the metadata projection is built
- THEN the result is {"test_context": true, "confidence_boost": 0.24, "[redacted-key-1]": "[redacted]"}

#### Scenario: description embedding the match is masked

- GIVEN a finding with match "Zq8SyntheticPw3x" and description "Found password Zq8SyntheticPw3x in config"
- WHEN the description projection is built
- THEN the result is "Found password **************** in config"

#### Scenario: nested values are scrubbed

- GIVEN a declared key holding {"values": ["Zq8SyntheticPw3x", 3, true]} on a finding with match "Zq8SyntheticPw3x"
- WHEN the metadata projection is built
- THEN the value is {"values": ["****************", 3, true]}

#### Scenario: the finding's own metadata is not modified

- GIVEN a finding with metadata {"raw": "Zq8SyntheticPw3x"}
- WHEN the metadata projection is built
- THEN Finding.metadata still equals {"raw": "Zq8SyntheticPw3x"}

### Requirement: finding-id-encoding

The string SHALL be hashed as its UTF-8 bytes, except that a code point UTF-8 cannot encode (a surrogate, which is how Python holds a file-name byte that is not valid UTF-8) SHALL be encoded as Python's `surrogatepass` error handler does. Computing an ID SHALL never raise.

#### Scenario: ID of a file name that is not valid UTF-8

- GIVEN a Finding whose file_path holds the byte `0xfc` as the surrogate escape U+DCFC (`schl\udcfcssel.jks`)
- WHEN its ID is computed
- THEN no exception is raised and the ID is 16 hexadecimal characters
- AND it differs from the ID of an otherwise identical Finding whose file_path is the printable spelling `schl\xfcssel.jks`

### Requirement: finding-id-stable-for-valid-text

For every string that is valid Unicode the hashed bytes SHALL be exactly the plain UTF-8 encoding, so the ID of every finding in a validly named file is unchanged; and the encoding is lossless, so a file name that is not valid UTF-8 never shares an ID with a file literally named by its printable spelling (see `undecodable-file-names`).

#### Scenario: ID of a validly named finding is the plain UTF-8 hash

- GIVEN a Finding with file_path `docs/caf\u00e9/notes.md`, line_number 3, commit `abc123`, match `example-match` and rule_id `person_name`
- WHEN its ID is computed
- THEN it equals the first 16 hex characters of the SHA-256 of the plain UTF-8 encoding of `"{file_path}:{line_number}:{commit}:{match}:{rule_id}"`

### Requirement: redacted-match-printable

The redaction SHALL be applied to the printable spelling of the match (see `undecodable-file-names`), so the redacted text is always valid UTF-8 even when a plugin reports a file name that is not valid UTF-8 as the match. For any other match the printable spelling is the match itself.

#### Scenario: match holding a surrogate escape

- GIVEN a Finding with category INFRASTRUCTURE whose match is the surrogate escape U+DCFC followed by twelve letters
- WHEN the redacted match is computed
- THEN it is `\xfc` followed by twelve asterisks, and is valid UTF-8

### Requirement: undecodable-file-names

On POSIX a file name is a byte string, and Python presents a name whose bytes are not valid UTF-8 as a `str` in which each undecodable byte `0xNN` is the surrogate escape U+DCNN. Such a string opens the file but cannot be written as UTF-8.

`Finding.file_path` SHALL hold the operating-system name unchanged (with surrogate escapes), so that the pipeline can reopen, cache and deduplicate the file losslessly.

#### Scenario: file_path keeps the operating-system name

- GIVEN a file whose name is the bytes `schl\xfcssel.jks`
- WHEN a plugin reports a finding in it
- THEN the finding's file_path is `schl\udcfcssel.jks` and the file opens under that name

### Requirement: printable-spelling

The system SHALL define one printable spelling of any text (`zeppelin.pathutil.escape_undecodable`): each surrogate escape U+DC80..U+DCFF becomes `\xNN` (the original byte, two lowercase hex digits), any other surrogate becomes `\uNNNN`, and every other character is kept. `Finding.display_path` SHALL be the printable spelling of `file_path`.

#### Scenario: lone surrogate from another source

- GIVEN text containing U+D800, which no file-name byte decodes to
- WHEN its printable spelling is computed
- THEN U+D800 is written as `\ud800` and the result is valid UTF-8

### Requirement: printable-spelling-keeps-valid-text

Text that is valid Unicode SHALL be returned unchanged by the printable spelling — a literal backslash is not escaped and a name is never Unicode-normalised (an NFD name stays NFD) — so nothing changes for a validly named file.

#### Scenario: valid names are never altered

- GIVEN file names `docs/caf\u00e9/notes.md`, its NFD form, `data\\export.csv` and a name containing a literal U+FFFD
- WHEN their printable spelling is computed
- THEN each is returned unchanged

### Requirement: printable-spelling-everywhere

Every place a person reads a file name or writes one into a UTF-8 file SHALL use the printable spelling, so the name shown in a report can be copied verbatim into configuration: terminal and non-interactive output, `--format json` (`file_path`), SARIF (`artifactLocation.uri`), baseline output and the entries it writes, `clean` output, warnings and error messages, the TUI (labels, scope options and the entries it writes), allow-list matching of `path` and `match`, and `exclude_paths` matching.

#### Scenario: undecodable byte is printed as a hex escape

- GIVEN a file whose name is the bytes `schl\xfcssel.jks`
- WHEN it is scanned and reported in any output format
- THEN the scan completes and the file is reported as `schl\xfcssel.jks` (a backslash, `x`, `fc`)
- AND every output is valid UTF-8

### Requirement: no-invalid-utf8-written

Nothing SHALL write invalid UTF-8 to a report, allow file or cache file.

#### Scenario: files written for an undecodable name stay valid UTF-8

- GIVEN a repository with a finding in a file whose name is the bytes `schl\xfcssel.jks`
- WHEN it is scanned with the cache enabled and `zeppelin baseline` writes its allow entry
- THEN the cache file and the `.zeppelin-allow` file decode as strict UTF-8 and the allow file parses as TOML

### Requirement: cli-stream-error-handler

The CLI entry point SHALL also install the printable spelling as the encoding error handler of stdout and stderr, so that text reaching them without passing through it first — log messages and exception text quoting a path — is written in the same spelling and the CLI's output streams are always valid UTF-8.

#### Scenario: a log line quoting an undecodable path

- GIVEN an allow file that does not parse inside a directory named with the bytes `b\xe8d`
- WHEN `zeppelin scan` logs the parse failure on stderr
- THEN the path reads `b\xe8d/.zeppelin-allow` and stderr decodes as strict UTF-8

### Requirement: undecodable-files-reported

A file whose name is not valid UTF-8 SHALL be scanned and reported, never skipped.

#### Scenario: keystore with an undecodable name

- GIVEN a keystore file whose name is the bytes `schl\xfcssel.jks`
- WHEN the repository is scanned
- THEN a `binary-keystore` finding is reported for `schl\xfcssel.jks` and the TLP is RED

### Requirement: printable-spelling-collision

Two different names can share a printable spelling only when one of them literally contains the escape text (a file named `a\xfc` with a backslash, beside a file named `a` plus byte `0xfc`). They SHALL remain two files with two IDs; only an allow entry or exclude pattern written in that spelling applies to both.

#### Scenario: literal escape text beside an undecodable byte

- GIVEN a file named `a\xfc` (with a backslash) and a file named `a` plus the byte `0xfc`, each with the same finding
- WHEN both are scanned
- THEN both are reported, as `a\xfc`, with two different IDs

### Requirement: terminal-safe-spelling

The system SHALL define one terminal-safe spelling of any text (`zeppelin.pathutil.terminal_safe`), a superset of the printable spelling, in which nothing is left that a terminal or log viewer acts on instead of showing. The result is one line.

#### Rule: what is escaped

- tab, newline and carriage return become `\t`, `\n` and `\r`;
- every other C0 control (U+0000..U+001F), DEL (U+007F) and every C1 control (U+0080..U+009F, which includes NEL, U+0085) becomes `\xNN`;
- the line and paragraph separators U+2028 and U+2029 and the bidirectional controls U+061C, U+200E, U+200F, U+202A..U+202E and U+2066..U+206F become `\uNNNN`;
- a surrogate is spelled as in the printable spelling.

#### Rule: what is kept

Every other character SHALL be kept: letters of any script, emoji and the joiners inside them, and a literal backslash. For text without one of the characters above, the terminal-safe spelling and the printable spelling are the same text.

#### Scenario: escape sequence and newline in a file name

- GIVEN a file named `conf`, ESC, `[2J`, newline, `TLP: GREEN (forged).env`
- WHEN its terminal-safe spelling is computed
- THEN it reads `conf\x1b[2J\nTLP: GREEN (forged).env`, on one line, in printable ASCII

#### Scenario: bidirectional override

- GIVEN a rule id containing U+202E (right-to-left override)
- WHEN its terminal-safe spelling is computed
- THEN the character reads `\u202e` and the text after it is not reordered

#### Scenario: ordinary text is kept

- GIVEN `docs/caf\u00e9/notes.md`, a CJK file name, an emoji built with zero-width joiners and `data\\export.csv`
- WHEN their terminal-safe spelling is computed
- THEN each is returned unchanged

### Requirement: terminal-safe-spelling-is-display-only

The terminal-safe spelling SHALL be used only where a person reads text on a terminal (`cli-interface` / `terminal-safe-output`, `tui` / `repository-text-shown-as-written`, `crash-handler`). It SHALL NOT change `Finding.file_path`, `Finding.display_path`, the finding ID, allow-list or exclude matching, or any machine-readable output: those keep the printable spelling.

#### Known tradeoff: not reversible

Like the printable spelling it is not reversible: a name that literally contains `\x1b` and a name that contains ESC read the same.

#### Scenario: a name with a control character in JSON and on the terminal

- GIVEN a finding in a file whose name contains ESC and a newline
- WHEN it is reported with `--format json` and in the terminal format
- THEN the JSON `file_path` decodes to the exact file name
- AND the terminal shows the terminal-safe spelling
- AND an allow entry or exclude pattern for the file is written with the exact name, for which the JSON string can be copied into a TOML basic string

### Requirement: scan-result-files-not-read

`ScanResult` SHALL carry `files_not_read`, a list of `FileNotRead` that defaults to empty and is ordered by path: every scanned file whose content at least one plugin that ran asked the shared reader for and did not get. It is diagnostic only: it MUST NOT affect the TLP level, the findings, `counts` or the exit code. It tells a consumer which files the findings do not cover, next to `plugins_skipped` and `plugin_errors`, which tell it which detectors they do not cover.

#### Rule: FileNotRead

`FileNotRead` is a frozen dataclass with `path` (relative path, in the operating-system spelling of `Finding.file_path`), `reason` (one of the codes below) and `plugins` (the names of the plugins that did not read the file, in execution order).

#### Rule: reasons

- `binary`: the content is binary (`binary-detection` in `shared-fileutil`).
- `too_large`: the file is larger than the size limit of the plugin that asked.
- `unreadable`: the file could not be opened or read (no permission, an I/O error, no longer a regular file).

When plugins have different reasons for one file, the file gets the first of `binary`, `too_large`, `unreadable`.

#### Rule: only what a plugin asked for

A file that no plugin asked for is not listed: a plugin that reads only files with certain names does not ask for the others. A tool that reads files itself (gitleaks) is not covered. The pipeline's later re-reads of a file that plugins did read (CSV column assignment, context adjustment) are not covered either.

#### Rule: every scan mode

The list covers the files of the scan at hand: a full scan, a `changed_files` scan, an explicit-target scan and a single-file scan.

#### Rule: same list from the cache

A scan served from the cache SHALL give the same list as a scan without the cache (see `json-persistence` in `pipeline-cache`).

#### Rule: a plugin that raised

A plugin that raised a non-fatal exception contributes nothing to the list, as it contributes no findings; `plugin_errors` reports it.

#### Scenario: default is empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `files_not_read` is inspected
- THEN it is an empty list

#### Scenario: FileNotRead is immutable

- GIVEN a `FileNotRead` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: binary file is listed

- GIVEN a repository with a text file and a PNG image, scanned with the default plugins
- WHEN the scan completes
- THEN the list holds the PNG with reason `binary` and the plugins that asked for it
- AND the text file is not listed

#### Scenario: file over one plugin's size limit is listed

- GIVEN a text file of 200 bytes with an e-mail address and `max_file_size = 100` set for `regex_pii` only
- WHEN the scan completes
- THEN the file is listed with reason `too_large` and plugins `["regex_pii"]`
- AND findings of the other plugins in that file are still reported

#### Scenario: unreadable file is listed

- GIVEN a file the scanning user has no permission to read
- WHEN the scan completes
- THEN the file is listed with reason `unreadable`

#### Scenario: binary outranks too large

- GIVEN a binary file that is over one plugin's size limit and within another's
- WHEN the scan completes
- THEN the file is listed once, with reason `binary`, and both plugins

#### Scenario: nothing listed when every file was read

- GIVEN a repository of text files within every size limit
- WHEN the scan completes
- THEN the list is empty

#### Scenario: a file no plugin asks for is not listed

- GIVEN a scan with only `credential_files` enabled and a repository holding a PNG image
- WHEN the scan completes
- THEN the list is empty

#### Scenario: warm cache gives the same list

- GIVEN a repository with a binary file and a file over a plugin's size limit, scanned once so that the cache is written
- WHEN it is scanned again and every cached plugin is served from the cache
- THEN the list is equal to the list of the first scan

#### Scenario: diff and explicit-target scans list only their own files

- GIVEN a repository with two binary files, of which one is in the changed-file set
- WHEN a `changed_files` scan runs
- THEN the list holds that one file

#### Scenario: a plugin that raised adds nothing

- GIVEN a plugin that asks for a binary file and then raises a non-fatal exception, and no other plugin that asks for the file
- WHEN the scan completes
- THEN the list is empty and `plugin_errors` names the plugin

#### Scenario: the list does not change the classification

- GIVEN two scans of the same text files, one with an added binary file
- WHEN the TLP level, the findings and the counts are compared
- THEN they are identical

### Requirement: scan-result-narrowing

`ScanResult` SHALL carry `narrowing`, a `ScanNarrowing` that defaults to empty: what the repository's own configuration layer did to this scan (`repo-scan-narrowing` in `shared-config`). It is diagnostic only: it MUST NOT affect the TLP level, the findings, `counts` or the exit code. It tells a consumer what the repository's configuration kept out of the result, next to `files_not_read` and `plugins_skipped`.

#### Rule: ScanNarrowing

`ScanNarrowing` is a frozen dataclass with:

- `files_excluded`: the number of files the repository's own exclude patterns left out;
- `plugins_disabled`: the names of the plugins the repository's configuration switched off, ordered by name;
- `detectors_disabled`: per plugin name, the names of the detectors it switched off, in the order of the configuration's record;
- `findings_suppressed`: the number of findings suppressed by a suppression list it extended;
- `options`: the narrowing options in effect for this scan, each a frozen `NarrowedOption` with `option` (the TOML path) and `change` (a change code of `repo-scan-narrowing`), with `exclude_paths` first and the others in the order of the configuration's record.

Every narrowing has an entry in `options`: a scan was narrowed exactly when `options` is not empty, and a `ScanNarrowing` is true in a boolean context exactly then.

#### Rule: files excluded

A file counts when it is a regular file (not a symbolic link) that an own exclude pattern of the repository matches and no other exclude pattern in effect matches: not a default exclude, not a pattern of the org layer, not a pattern given with `--exclude`. It is the number of files the scan would have scanned without the repository's patterns. A pattern the repository lists that another source gives too, in the same spelling, stays in effect from that source, so the files it covers do not count. A file that is a Zeppelin allow file or cache (`zeppelin-named-files` in `pipeline-scanning`) is left out of a scan for what it is and does not count either; only a file with one of those two names is read to tell. No other file is opened for the count.

`options` holds `exclude_paths` with `added` when at least one file counts, or when the repository has an own pattern that no other source gives and a plugin scanned git history in this scan: history paths are filtered by the same patterns and are not counted.

#### Rule: every scan mode

- full scan: the files under the scan root;
- `changed_files` scan: the changed files the own patterns dropped;
- explicit-target scan: the files under the named directories, each once; a file named as a target is scanned as named and does not count;
- single-file scan: none.

#### Rule: plugins, detectors and options of this scan

A plugin is in `plugins_disabled` when the repository's configuration switched it off and it did not run, so a plugin switched back on with `--enable-plugin` is not listed. `options` holds `plugins.enabled` exactly when `plugins_disabled` is not empty. The options and the switched-off detectors of a plugin that did not run are left out, and so is `cache` when the scan ran without the cache: they changed nothing in this scan. Every other recorded option is in `options`.

#### Rule: findings suppressed

`findings_suppressed` is the number of suppressed findings that a suppression list suppressed (`confidence-determines-trust` in `pipeline-classification`) and whose option is in `options`. It counts every finding that option suppressed, also one that an inherited entry of the list matched: the result cannot tell the entries apart.

#### Rule: same record from the cache

A scan served from the cache SHALL give the same record as a scan without the cache.

#### Scenario: default is empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `narrowing` is inspected
- THEN every count is zero, every collection is empty, and it is false in a boolean context

#### Scenario: ScanNarrowing is immutable

- GIVEN a `ScanNarrowing` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: nothing recorded without repository configuration

- GIVEN a repository without a `.zeppelin.toml`, with a `.git` directory and a `node_modules` directory
- WHEN it is scanned
- THEN `narrowing` is empty

#### Scenario: files excluded by the repository's patterns

- GIVEN a repository with `app.py`, `vendor/a.py`, `vendor/b/c.py`, `vendor/node_modules/x.js` and `.git/config`, whose file sets `exclude_paths = ["vendor/**"]`
- WHEN it is scanned
- THEN `files_excluded` is 2 and `options` holds `exclude_paths` with `added`

#### Scenario: a symbolic link does not count

- GIVEN the same repository with a symbolic link `vendor/link.py`
- WHEN it is scanned
- THEN `files_excluded` is still 2

#### Scenario: files excluded by another layer do not count

- GIVEN a repository with `dist/a.js` and `docs/b.md`, an org layer with `exclude_paths = ["dist/**"]` and a repository file without `exclude_paths`
- WHEN it is scanned with `--exclude 'docs/**'`
- THEN `narrowing` is empty

#### Scenario: an own pattern that another source also gives

- GIVEN a repository with `node_modules/a.js` and `vendor/b.py`, whose file sets `exclude_paths = ["**/node_modules/**", "vendor/**"]`
- WHEN it is scanned with `--exclude 'vendor/**'`
- THEN `narrowing` is empty, and `node_modules` is not walked

#### Scenario: a real allow file under an own pattern

- GIVEN a repository whose file sets `exclude_paths = ["vendor/**"]`, with `vendor/a.py`, a real allow file `vendor/.zeppelin-allow`, and a file `vendor/sub/.zeppelin-allow` that is not an allow file
- WHEN it is scanned
- THEN `files_excluded` is 2: the real allow file does not count

#### Scenario: a pattern that matches no file

- GIVEN a repository file with `exclude_paths = ["build/**"]` and no `build` directory
- WHEN it is scanned without git history
- THEN `narrowing` is empty

#### Scenario: own patterns and a history scan

- GIVEN the same repository scanned with `scan_history = true`
- WHEN gitleaks runs and scans git history
- THEN `files_excluded` is 0 and `options` holds `exclude_paths` with `added`
- AND when no plugin that scans history runs, `narrowing` is empty

#### Scenario: changed-files scan

- GIVEN a repository file with `exclude_paths = ["vendor/**"]` and a changed-file set of `app.py`, `vendor/a.py` and the deleted `vendor/gone.py`
- WHEN a `changed_files` scan runs
- THEN `files_excluded` is 1

#### Scenario: explicit targets

- GIVEN a repository file with `exclude_paths = ["vendor/**"]` and the files `vendor/a.py` and `vendor/b/c.py`
- WHEN the targets are the directories `vendor` and `vendor/b` and the file `vendor/a.py`
- THEN `vendor/a.py` is scanned and `files_excluded` is 1

#### Scenario: single-file scan

- GIVEN a repository file with `exclude_paths = ["vendor/**"]`
- WHEN the scan root is the file `vendor/a.py`
- THEN the file is scanned and `files_excluded` is 0

#### Scenario: plugin switched off and detectors switched off

- GIVEN a repository file with `[plugins] enabled = ["regex_pii", "infrastructure"]` and `[plugins.regex_pii] enabled_detectors = ["email"]`
- WHEN it is scanned
- THEN `plugins_disabled` names the other default-enabled plugins, `detectors_disabled` names the eight other detectors of `regex_pii`, and `options` holds `plugins.enabled` and `plugins.regex_pii.enabled_detectors`

#### Scenario: plugin switched back on for one invocation

- GIVEN a repository file with `[plugins] enabled = ["regex_pii"]`
- WHEN it is scanned with `--enable-plugin secrets_regex`
- THEN `plugins_disabled` names the five other default-enabled plugins and not `secrets_regex`

#### Scenario: options of a plugin that did not run

- GIVEN a repository file that leaves `regex_pii` out of `[plugins] enabled` and sets `[plugins.regex_pii] max_file_size = 1`
- WHEN it is scanned
- THEN `options` holds `plugins.enabled` and not `plugins.regex_pii.max_file_size`

#### Scenario: cache option in a scan without the cache

- GIVEN an org layer with `cache = "off"` and a repository file with `cache = "auto"`
- WHEN it is scanned with `--no-cache`
- THEN `options` does not hold `cache`
- AND scanned without a cache flag, `options` holds `cache` with `enabled`

#### Scenario: every plugin switched off

- GIVEN a repository file with `[plugins] enabled = []`
- WHEN it is scanned
- THEN the TLP level is GREEN and `plugins_disabled` names every default-enabled plugin

#### Scenario: findings suppressed by an extended list

- GIVEN a repository file that adds a word to `[plugins.structured_pii] false_positive_hints`, and a CSV file with two values in a name column that hold the word
- WHEN it is scanned
- THEN `findings_suppressed` is 2 and `options` holds `plugins.structured_pii.false_positive_hints` with `added`

#### Scenario: findings suppressed by an inherited list only

- GIVEN a repository without a `.zeppelin.toml` and a file with a value of the built-in gitleaks placeholder list that gitleaks reports
- WHEN it is scanned
- THEN the finding is in the suppressed list and `narrowing` is empty

#### Scenario: warm cache gives the same record

- GIVEN a repository whose file excludes a directory, lowers a size limit and adds a `structured_pii` hint that matches a value, scanned once so that the cache is written
- WHEN it is scanned again and every cached plugin is served from the cache
- THEN `narrowing` is equal to that of the first scan

#### Scenario: the record does not change the classification

- GIVEN a repository file that raises `thresholds.medium`, and the same values given as a configuration built in code
- WHEN both are scanned
- THEN the TLP level, the findings and the counts are identical, and only the first has a non-empty `narrowing`
