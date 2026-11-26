# Spec Delta

## MODIFIED Requirements

### Requirement: cache-file-excluded

The system SHALL leave the `.zeppelin-cache.json` in the scan root out of the scan only when it is a **valid cache**: a file the scanner could have written in the current format. Any other file with that name, in the scan root or in any other directory, SHALL be scanned as ordinary content (`zeppelin-named-files` in `pipeline-scanning`).

#### Rule: skipped only in the scan root

A valid cache holds raw matched text, so scanning the cache a scan reads and writes would report every finding a second time. A scan uses only the cache in its scan root. A cache in another directory, such as one an earlier scan of a subdirectory left there, is not used, so it is scanned like any other file and reported with the advice to delete it if it is a leftover of an earlier scan.

#### Rule: valid cache

A file is a valid cache only when ALL of the following hold:

- it is UTF-8 JSON, with no object key repeated at any level;
- its top level is an object with exactly the keys `version` and `entries`;
- `version` is the integer of the current format;
- `entries` maps each file path to a non-empty object that maps each plugin name to an entry (the scanner never writes a file without an entry, and an empty object would leave its key as text nothing validates);
- every entry passes `cache-entry-validation`. One rejected entry makes the whole file not a valid cache. Entry validation depends on the registered plugins, so a cache written with a plugin that is not registered now is not a valid cache.

No content SHALL make the decision raise: a file the parser cannot handle (nesting that exhausts the recursion limit, a file too large for memory) is not a valid cache, as `json-persistence` already requires of the loader.

#### Rule: one definition for the scan and the loader

The scan's decision and the cache loader SHALL use one definition of a cache in the current format and of a valid entry. The loader SHALL start with an empty cache for a file that is not a cache in the current format (unparseable, repeated key, other top-level keys, another version), and SHALL still load the valid entries of a file whose only defect is rejected entries (`json-persistence`); such a file is scanned as ordinary content in the same run. In both cases the loader SHALL report the file at informational level only, so that the scan's warning (`zeppelin-named-files`) is the one line a user sees for it.

#### Rule: what a valid cache can still hold

A valid cache is not proof that the scanner wrote it (`untrusted-cache`). Its file paths, plugin names, hashes, plugin versions and each finding's `rule_id`, `commit`, `match`, description and declared metadata values are strings the format does not constrain further, so a file built to pass this check can carry text that is not scanned. Documentation SHALL say so.

#### Scenario: cache file at root not scanned

- GIVEN a cache file exists at the repository root containing serialized finding data
- WHEN a scan runs
- THEN no findings reference the cache file

#### Scenario: valid cache in a subdirectory is scanned

- GIVEN a valid `.zeppelin-cache.json` in a subdirectory, holding a raw match a detector reports
- WHEN a scan of the parent directory runs
- THEN the match is reported in that cache file

#### Scenario: file that is not JSON is scanned

- GIVEN a root `.zeppelin-cache.json` holding a credential in text that is not JSON
- WHEN a scan runs
- THEN the credential is reported in `.zeppelin-cache.json`

#### Scenario: deeply nested file named like a cache does not crash discovery

- GIVEN `sub/.zeppelin-cache.json` holding `[` repeated 200000 times
- WHEN a scan runs
- THEN the scan completes with its TLP exit code and the file is in the scanned file set

#### Scenario: JSON that is not a cache is scanned

- GIVEN `sub/.zeppelin-cache.json` holding `{"db_password": "<credential>"}`
- WHEN a scan runs
- THEN the credential is reported in `sub/.zeppelin-cache.json`

#### Scenario: cache in an old format is scanned until it is rewritten

- GIVEN a root `.zeppelin-cache.json` with `"version": 1` holding a raw match a detector reports
- WHEN a scan runs in `auto` mode, and then a second time
- THEN the first scan reports the match in `.zeppelin-cache.json`, warns that the file is in an older cache format and that this scan rewrites it, and writes a cache in the current format
- AND the second scan reports nothing in that file and prints no warning

#### Scenario: cache in an old format is reported until deleted when nothing rewrites it

- GIVEN a root `.zeppelin-cache.json` that is a cache of the previous format version
- WHEN `zeppelin scan --no-cache` or `zeppelin scan --cache-readonly` runs twice
- THEN both runs report its stored matches and print one warning that says to delete it
- AND a run after the file is deleted reports nothing for it and prints no warning

#### Scenario: extra content next to a valid cache makes it not a cache

- GIVEN a file that is a valid cache except for one of: a third top-level key, a repeated `entries` key whose first value holds a credential, a file path that maps to an empty object, an entry with an extra field, or a finding whose confidence is a string
- WHEN a scan runs
- THEN the file is scanned as ordinary content

#### Scenario: well-formed cache with a forged entry is the documented limit

- GIVEN a root `.zeppelin-cache.json` that is a valid cache whose one finding has a credential as its `match`
- WHEN a scan runs
- THEN the file is not scanned

#### Scenario: one line for a root cache that is not valid

- GIVEN a root `.zeppelin-cache.json` that is not JSON, or one in the current format with one rejected entry
- WHEN a scan runs in `auto` mode
- THEN exactly one warning names the file

#### Scenario: loader and scan agree on the format

- GIVEN a root `.zeppelin-cache.json` with a third top-level key and an otherwise valid entry for `app.py`
- WHEN a scan runs in `read-only` mode
- THEN the file is scanned as ordinary content and the entry for `app.py` is not replayed
