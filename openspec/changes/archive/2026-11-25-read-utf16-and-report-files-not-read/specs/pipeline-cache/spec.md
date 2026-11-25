## MODIFIED Requirements

### Requirement: json-persistence

The system SHALL persist the cache as a JSON file named `.zeppelin-cache.json`.

The system SHALL include a `version` field at the top level of the JSON structure. The current version is 4.

The system SHALL reject cache files with a mismatched version and start fresh. That includes version 1, written before `cached-finding-content`, version 2, whose stored descriptions and metadata show the first four characters of a match where they repeat it, and version 3, whose entries have no `not_read` field.

The system SHALL start with an empty cache when the cache file does not exist.

The system SHALL start with an empty cache when the cache file contains invalid JSON.

The system SHALL skip individual invalid entries (see `cache-entry-validation`) without discarding the entire cache.

The system SHALL not raise exceptions on save failure (log a warning instead).

No content of the cache file SHALL crash a scan: a file that cannot be parsed (including nesting that exhausts the recursion limit, or one too large for memory) is discarded whole, and an entry whose validation fails for any reason is discarded alone.

The cache is persisted as a JSON file with a version field for forward compatibility. The file is written to the repository root, as described in `cache-file-safety`.

#### Rule: an entry records a file its plugin could not read

Each cache entry SHALL have the field `not_read`: `null`, `"binary"` or `"too_large"`. A cache hit SHALL replay it together with the findings, so the scan result's list of files that were not read (`scan-result-files-not-read` in `shared-data-models`) is the same with and without the cache. An entry with any other value SHALL be rejected like any other entry the scanner could not have written (`cache-entry-validation`).

#### Rule: an unreadable file is not cached

The system SHALL NOT store an entry for a (file, plugin) pair when the plugin found the file unreadable: that state belongs to the moment of the scan, not to the file content the entry is validated against.

#### Rule: within the limits of an untrusted cache

A forged entry can claim that a file was read; this is the same limit as a forged clean entry (`untrusted-cache`).

#### Scenario: roundtrip persistence

- GIVEN a cache with a Finding containing line_number, commit and metadata
- WHEN the cache is saved to disk and loaded back
- THEN every stored field (see `cached-finding-content`) is preserved exactly

#### Scenario: nonexistent file returns empty cache

- GIVEN no cache file exists at the expected path
- WHEN load is called
- THEN an empty cache is returned

#### Scenario: corrupt JSON returns empty cache

- GIVEN a cache file containing invalid JSON
- WHEN load is called
- THEN an empty cache is returned (no crash)

#### Scenario: version mismatch returns empty cache

- GIVEN a cache file with `"version": 99`, or a version 1, version 2 or version 3 cache file
- WHEN load is called
- THEN an empty cache is returned, and the next `auto` scan writes a version 4 file

#### Scenario: deeply nested cache does not crash the scan

- GIVEN a cache file holding `[` repeated 200000 times, or a finding whose metadata is nested that deep
- WHEN a scan runs
- THEN the cache is discarded, every file is rescanned, and the scan exits with its TLP code

#### Scenario: one corrupt entry does not discard others

- GIVEN a cache file with a valid entry for "good.py" and a corrupt entry for "bad.py"
- WHEN load is called
- THEN the entry for "good.py" is loaded successfully

#### Scenario: reason is replayed

- GIVEN a cache entry for `logo.png` and plugin `regex_pii` with `not_read` `"binary"` whose file hash, plugin version and config hash match
- WHEN a scan is served from the cache
- THEN `logo.png` is in the list of files that were not read, with reason `binary` and plugin `regex_pii`

#### Scenario: read file has a null reason

- GIVEN a text file that a cached plugin read
- WHEN the cache is saved
- THEN the entry's `not_read` is `null`

#### Scenario: size limit change invalidates the reason

- GIVEN a cache entry with `not_read` `"too_large"` written with `max_file_size = 100`
- WHEN the plugin's `max_file_size` is raised above the file's size and the repository is scanned again
- THEN the entry is a miss, the file is read, and it is no longer listed

#### Scenario: unreadable file is asked for again

- GIVEN a file that a plugin found unreadable during a scan that wrote the cache
- WHEN the file is made readable and the repository is scanned again
- THEN the plugin reads the file and reports its findings

#### Scenario: unknown reason is rejected

- GIVEN a cache entry whose `not_read` is `"skipped"`
- WHEN the cache is loaded
- THEN the entry is a miss and the file is rescanned

#### Scenario: cache of the previous format is rebuilt

- GIVEN a version 3 cache file that holds an entry, without a `not_read` field, with no findings for a UTF-16 file with a secret
- WHEN the repository is scanned in `auto` mode
- THEN the secret is reported and a version 4 cache file is written
