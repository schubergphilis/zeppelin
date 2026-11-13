## ADDED Requirements

### Requirement: cache-file-safety

The system SHALL read and write the cache file only relative to a descriptor of its directory opened without following a symlink, and SHALL neither read nor write a cache path that is not a regular file. A write SHALL create a new mode-0600 temporary file in the same directory and rename it over the cache path, so a link at that path is replaced and never written through.

#### Scenario: symlinked cache is not written through

- GIVEN a `.zeppelin-cache.json` that is a symlink to a file outside the repository
- WHEN a scan runs in `auto` mode
- THEN the symlink's target is unchanged and the symlink is left in place

#### Scenario: symlinked cache is not read

- GIVEN a `.zeppelin-cache.json` that is a symlink to a valid cache claiming no findings
- WHEN a scan runs in `read-only` mode
- THEN the scan reports the findings a scan without cache reports

#### Scenario: hard link is replaced

- GIVEN a `.zeppelin-cache.json` that is a hard link to another file
- WHEN a scan writes the cache
- THEN the other file is unchanged and the cache path holds a new file

#### Scenario: symlinked directory is not written

- GIVEN a cache path whose directory is a symlink
- WHEN the cache is saved
- THEN nothing is written to the symlink's target directory

#### Scenario: cache file is private

- GIVEN an existing cache file with mode 0644
- WHEN a scan writes the cache
- THEN the cache file has mode 0600 and no temporary file remains

### Requirement: cache-entry-validation

The system SHALL reject, and rescan the file of, any cache entry it could not have written: a missing or extra field, a wrong type, an unknown category or severity, a confidence not finite or outside 0–1, a line number below 1, a finding whose `file_path` or `plugin` differs from its entry's key, or a description or metadata that is not exactly what a report prints. A rejected entry SHALL NOT be replayed in part.

#### Scenario: malformed entry is rescanned

- GIVEN a cache whose entry for `app.py` has a finding with confidence `"high"`
- WHEN a scan runs
- THEN the scan completes, the entry is not replayed, and `app.py` is rescanned

#### Scenario: finding placed on another file is rejected

- GIVEN a cache entry for `app.py` holding a finding whose `file_path` is `notes.txt`
- WHEN the cache is loaded
- THEN the entry for `app.py` is a miss and other entries still load

#### Scenario: undeclared metadata is rejected

- GIVEN a cached finding whose metadata holds a key its plugin does not declare public
- WHEN the cache is loaded
- THEN the entry is a miss

### Requirement: cached-finding-content

The system SHALL store a finding's raw `match`, and SHALL store its description and metadata only as every report prints them (`public_description`, `public_metadata`). The system SHALL NOT store `context`. A replayed finding SHALL produce the same report output, finding id and TUI unmasked match as a fresh one.

#### Scenario: only what replay needs is stored

- GIVEN a finding whose context, description and an undeclared metadata key hold raw values
- WHEN the cache is saved
- THEN the file holds the raw match once, no context, a masked description and a `[redacted-key-1]` placeholder

#### Scenario: cached run reports what a fresh run reports

- GIVEN a repository scanned once with `--no-cache` and once writing the cache
- WHEN it is scanned again with `--cache-readonly`
- THEN the JSON findings of all three runs are identical

#### Scenario: TUI unmasks a replayed finding

- GIVEN a scan result whose findings were all replayed from the cache
- WHEN the user unmasks a secret's row in the TUI
- THEN the raw match is shown

### Requirement: untrusted-cache

The cache SHALL be treated as untrusted input: validation cannot detect a well-formed entry that claims a file has fewer or no findings. The system SHALL keep a RED finding from a plugin that does not use the cache even when a cached finding at the same place has a higher confidence. Documentation SHALL describe committing the cache as possible but not recommended.

#### Scenario: forged non-secret finding cannot replace a secret at the same place

- GIVEN an uncached plugin that reports a secret at `app.py:2`
- AND a cache entry of another plugin reporting the same match there as PII with confidence 1.0
- WHEN a scan runs
- THEN the result is RED and the secret is reported

#### Scenario: forged clean entry is the documented limit

- GIVEN a well-formed cache claiming `app.py` has no findings for every cached plugin
- WHEN a scan runs in `read-only` mode with only cached plugins
- THEN the claim is replayed, and a scan with `--no-cache` reports the findings

## MODIFIED Requirements

### Requirement: cache-key

The system SHALL compute a SHA-256 hash of the file content for cache validation.

The system SHALL compute a SHA-256 hash of the plugin's effective configuration dict (stable JSON encoding, sorted keys) for cache validation.

The system SHALL treat a cache entry as a hit only when the stored file hash, plugin version, and config hash all match the current values.

The system SHALL treat a cache entry as a miss when the file hash differs (file content changed).

The system SHALL treat a cache entry as a miss when the plugin version differs (detection logic changed).

The system SHALL treat a cache entry as a miss when the plugin config hash differs (configuration changed).

The system SHALL treat a cache entry as a miss when no entry exists for the (file, plugin) pair.

The system SHALL treat a cache entry with no stored config hash as a miss.

The system SHALL support multiple plugins per file, each with an independent cache entry.

Each cache entry is keyed by the tuple (file_path, plugin_name) and validated against the file's SHA-256 content hash, the plugin's version string, and a SHA-256 hash of the plugin's effective configuration. A cache hit requires all three to match exactly.

The plugin configuration hash is derived by serializing the user-supplied plugin config layer (the value of `plugin_configs[plugin_name]` after org → repo → CLI merging, before plugin defaults are applied) with sorted keys (stable JSON) and computing its SHA-256 hex digest. This ensures that any change to plugin configuration — whether made in a repo `.zeppelin.toml`, an org-level config, or on the CLI — invalidates affected cache entries automatically.

An entry without a `config_hash` field fails `cache-entry-validation` and is therefore never a hit; the file is rescanned and the entry rebuilt.

#### Scenario: exact match is a cache hit

- GIVEN a cache entry for file "app.py" with plugin "regex_pii", hash "abc123", version "0.1.0", and config hash "cfg1"
- WHEN lookup is called with the same file, plugin, hash, version, and config hash
- THEN the cached findings are returned

#### Scenario: file content change invalidates entry

- GIVEN a cache entry for file "app.py" with hash "abc123"
- WHEN lookup is called with hash "def456" (file was modified)
- THEN the cache returns a miss

#### Scenario: plugin version change invalidates entry

- GIVEN a cache entry for file "app.py" with plugin version "0.1.0"
- WHEN lookup is called with version "0.2.0" (plugin was updated)
- THEN the cache returns a miss

#### Scenario: plugin config change invalidates entry

- GIVEN a cache entry for file "app.py" with config hash "cfg1"
- WHEN the plugin configuration changes and lookup is called with config hash "cfg2"
- THEN the cache returns a miss

#### Scenario: legacy entry without config hash is a miss

- GIVEN a cache file whose entry has no config_hash field
- WHEN lookup is called with any real config hash
- THEN the cache returns a miss (the entry is rebuilt on the next scan)

#### Scenario: no entry for file

- GIVEN an empty cache
- WHEN lookup is called for any file
- THEN the cache returns a miss

#### Scenario: no entry for plugin

- GIVEN a cache entry for file "app.py" with plugin "regex_pii"
- WHEN lookup is called for file "app.py" with plugin "infrastructure"
- THEN the cache returns a miss

#### Scenario: multiple plugins per file

- GIVEN cache entries for file "app.py" with plugins "regex_pii" and "infra"
- WHEN lookup is called for each plugin independently
- THEN each returns its own cached findings

### Requirement: json-persistence

The system SHALL persist the cache as a JSON file named `.zeppelin-cache.json`.

The system SHALL include a `version` field at the top level of the JSON structure. The current version is 2.

The system SHALL reject cache files with a mismatched version (including version 1, written before `cached-finding-content`) and start fresh.

The system SHALL start with an empty cache when the cache file does not exist.

The system SHALL start with an empty cache when the cache file contains invalid JSON.

The system SHALL skip individual invalid entries (see `cache-entry-validation`) without discarding the entire cache.

The system SHALL not raise exceptions on save failure (log a warning instead).

The cache is persisted as a JSON file with a version field for forward compatibility. The file is written to the repository root, as described in `cache-file-safety`.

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

- GIVEN a cache file with `"version": 99`, or a version 1 cache file
- WHEN load is called
- THEN an empty cache is returned, and the next `auto` scan writes a version 2 file

#### Scenario: one corrupt entry does not discard others

- GIVEN a cache file with a valid entry for "good.py" and a corrupt entry for "bad.py"
- WHEN load is called
- THEN the entry for "good.py" is loaded successfully
