# Pipeline: Cache

## Purpose

Avoids redundant plugin execution by caching per-file per-plugin scan results. When a file's content, the plugin's detection logic, and the plugin's configuration have not changed since the last scan, the cached findings are replayed instead of re-running the plugin. This makes incremental scans fast while preserving correctness: cache entries are invalidated whenever the file content hash, the plugin version, or the plugin configuration changes.

## Requirements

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

### Requirement: empty-findings-cached

The system SHALL store an empty findings list as a valid cache entry.

The system SHALL return an empty list (not None) on a cache hit for a file with no findings.

An empty findings list is a valid cache entry. When a file was scanned and produced no findings, subsequent scans must replay the empty result without re-running the plugin.

#### Scenario: file with no findings is cached

- GIVEN a file was scanned by a plugin and produced zero findings
- AND the result was stored in the cache
- WHEN lookup is called with the same hash and version
- THEN the cache returns an empty list (a hit, not a miss)

### Requirement: store-overwrites

The system SHALL overwrite the previous cache entry when store is called for an existing (file, plugin) pair.

Storing a new entry for an existing (file, plugin) pair replaces the previous entry entirely.

#### Scenario: updated entry replaces old

- GIVEN a cache entry for "app.py"/"regex_pii" with hash "abc123"
- WHEN a new entry is stored with hash "def456"
- THEN lookup with hash "def456" returns the new findings
- AND lookup with hash "abc123" returns a miss

### Requirement: cache-modes

The system SHALL support mode "auto" that loads the cache, uses hits, and writes the updated cache after the scan.

The system SHALL support mode "read-only" that loads the cache and uses hits but never writes the cache file.

The system SHALL support mode "off" that ignores the cache entirely and performs a full scan.

The system SHALL support mode "refresh" that loads the cache, bypasses every lookup (all files are treated as misses and rescanned), stores fresh results, and writes the updated cache after the scan. Loading before bypassing is required so that a single-file refresh preserves the cache entries of files outside the scan scope; rescanned files overwrite their stale entries via store-overwrites, and eviction (full-directory scans only) removes entries for deleted files. This mode is the recovery path for poisoned or stale cache entries — unlike "off", which never writes and therefore can never repair the cache file.

The system SHALL default to "auto" mode when no mode is specified.

Four operational modes control cache behavior. The mode is set per scan invocation. The "refresh" mode is invocation-only (CLI flag); it is not a valid value for the `cache` configuration file setting, which remains limited to "auto", "off", and "read-only" — persisting refresh would permanently defeat the cache.

#### Scenario: auto mode creates cache file

- GIVEN a repository with scannable files and cache mode "auto"
- WHEN a scan completes
- THEN a cache file is written to the repository root

#### Scenario: auto mode serves cached results on second scan

- GIVEN a repository that was scanned in "auto" mode
- AND no files have changed since the first scan
- WHEN the repository is scanned again in "auto" mode
- THEN the findings match the first scan (served from cache)

#### Scenario: off mode does not create cache file

- GIVEN a repository with scannable files and cache mode "off"
- WHEN a scan completes
- THEN no cache file is written

#### Scenario: read-only mode does not modify cache file

- GIVEN a cache file exists from a previous "auto" scan
- AND a new file is added to the repository
- WHEN the repository is scanned in "read-only" mode
- THEN the cache file content is unchanged from before the scan

#### Scenario: refresh mode rescans everything and overwrites stale entries

- GIVEN a cache file containing a stale (poisoned) empty-findings entry for "app.py" whose hash, plugin version, and config hash all still match
- AND "app.py" currently contains detectable content
- WHEN the repository is scanned in "refresh" mode
- THEN the plugin rescans "app.py" (the stale entry is not served)
- AND the finding is reported
- AND the cache file afterwards contains the fresh findings for "app.py"

#### Scenario: refresh mode writes the cache file

- GIVEN a repository with scannable files and cache mode "refresh"
- WHEN a scan completes
- THEN the cache file is written
- AND a subsequent "auto" scan serves results from the refreshed cache

#### Scenario: single-file refresh preserves other entries

- GIVEN a cache populated with entries for "a.py" and "b.py"
- WHEN a single-file scan targets only "a.py" in "refresh" mode
- THEN "a.py" is rescanned and its cache entries replaced
- AND the cache entries for "b.py" are preserved in the written cache file

### Requirement: eviction

The system SHALL remove cache entries for files not present in the current file list.

The system SHALL return the count of evicted entries.

The system SHALL not evict any entries when all cached files still exist.

The system SHALL evict all entries when no cached files still exist.

Cache entries for files that no longer exist in the repository are evicted
during a full-directory scan. This prevents unbounded cache growth as files are
deleted.

The system SHALL NOT run eviction whenever the scanned file set was supplied by
the caller rather than produced by full discovery from the scan root — single-file
mode, changed-file-set mode, and explicit-target-set mode. This holds even when
the caller-supplied set happens to cover the whole repository (for example an
explicit target list that names the scan root itself): the cache file is shared
with full scans of the same root, and eviction driven by a set that is not
guaranteed to be the full repository inventory would silently discard entries a
later full scan still needs. Preserving a stale entry is cheap and self-correcting
(the entry is keyed on file content hash and plugin version, so it can never be
served for changed content); discarding a live one costs a full rescan.

#### Scenario: deleted file evicted

- GIVEN cache entries for files "a.py", "b.py", "c.py"
- AND the current file list contains only "a.py" and "c.py"
- WHEN eviction runs
- THEN the entry for "b.py" is removed and the eviction count is 1

#### Scenario: all files still exist

- GIVEN a cache entry for "a.py"
- AND the current file list contains "a.py"
- WHEN eviction runs
- THEN no entries are removed and the eviction count is 0

#### Scenario: all files deleted

- GIVEN cache entries for "a.py" and "b.py"
- AND the current file list is empty
- WHEN eviction runs
- THEN both entries are removed and the eviction count is 2

#### Scenario: single-file scan does not evict other entries

- GIVEN a cache populated with entries for "a.py" and "b.py"
- WHEN a single-file scan targets only "a.py"
- THEN the cache entry for "b.py" is preserved

#### Scenario: explicit-target scan does not evict other entries

- GIVEN a cache populated with entries for "a.py" and "b.py"
- WHEN a scan names the explicit targets "a.py" and "c.py"
- THEN the cache entry for "b.py" is preserved

#### Scenario: explicit-target scan naming the scan root does not evict

- GIVEN a cache populated with an entry for a file that has since been deleted
- WHEN a scan names two explicit targets, one of which is the scan root itself
- THEN the entry for the deleted file is preserved

### Requirement: plugin-opt-out

The system SHALL check each plugin for a `supports_cache` attribute, defaulting to True when absent.

The system SHALL bypass cache lookup and storage for plugins with `supports_cache=False`.

The system SHALL still scan all files with the non-cacheable plugin regardless of cache mode.

Plugins that cannot be cached per-file (e.g., wrapper plugins that invoke an external CLI against the whole repository) can opt out of caching.

#### Scenario: plugin without supports_cache attribute uses cache

- GIVEN a plugin that does not define `supports_cache`
- WHEN the scanner runs with caching enabled
- THEN the plugin's results are cached and served from cache on subsequent runs

#### Scenario: plugin with supports_cache=False bypasses cache

- GIVEN a plugin with `supports_cache = False`
- WHEN the scanner runs with caching enabled
- THEN the plugin scans all files every time, ignoring cache entries

### Requirement: raw-findings-cached

The system SHALL not persist the `allowed`, `allow_reason`, `trust_level`, `allow_source`, `original_confidence`, or `csv_column_index` fields in the cache.

The system SHALL re-apply allow-list resolution to findings served from cache.

The system SHALL re-apply confidence thresholds and trust level assignment to findings served from cache.

The cache stores raw findings as produced by the plugin, before any post-processing by the core engine (allow-list resolution, trust level assignment, confidence adjustment). Post-processing is always re-applied to cached findings on every scan run.

#### Scenario: allow-list applied to cached findings

- GIVEN a file was scanned and findings were cached
- AND an allow-list entry is added after the first scan
- WHEN the file is scanned again (served from cache)
- THEN the cached finding is marked as allowed by the allow-list

#### Scenario: engine fields reset on deserialization

- GIVEN a Finding with `allowed=True`, `allow_reason="test"`, and `trust_level=CONFIRMED` is stored in the cache
- WHEN the cache is loaded from disk
- THEN the deserialized Finding has `allowed=False`, `allow_reason=None`, and `trust_level=None`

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

### Requirement: file-hash-computation

The system SHALL compute SHA-256 over the file's raw bytes.

The system SHALL return None when the file cannot be read (permission error, missing file).

The system SHALL produce different hashes for different file contents.

File content hashing uses SHA-256 over the raw bytes, reading in chunks to handle large files efficiently.

#### Scenario: hash of known content

- GIVEN a file containing "hello world"
- WHEN the hash is computed
- THEN it equals the SHA-256 hex digest of "hello world"

#### Scenario: missing file returns None

- GIVEN a file path that does not exist
- WHEN the hash is computed
- THEN None is returned

#### Scenario: different content produces different hashes

- GIVEN two files with different content
- WHEN their hashes are computed
- THEN the hashes are different

### Requirement: undecodable-name-persistence

The cache file SHALL always be valid UTF-8 and SHALL key a file whose name is not valid UTF-8 losslessly: each surrogate escape in such a name is written as the JSON escape `\udcNN`, which loading restores to the original name. Every other character is written as before, so the cache file of a repository without such names is unchanged.

#### Scenario: file name that is not valid UTF-8 round-trips

- GIVEN a cache entry for a file whose name holds the surrogate escape U+DCFC
- WHEN the cache is saved and loaded back
- THEN the saved file decodes as strict UTF-8
- AND a lookup with the original name is a hit with the finding's file_path unchanged

### Requirement: cache-file-safety

The system SHALL read and write the cache file only relative to a descriptor of its directory opened without following a symlink, and SHALL neither read nor write a cache path that is not a regular file. A write SHALL create a new mode-0600 file in that directory and only then rename it to the cache path, so a link there is replaced, not written through. Where `O_TMPFILE` works, the file SHALL stay unnamed until complete; elsewhere a leftover is scanned like any file.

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

#### Scenario: killed write leaves no file

- GIVEN a file system that supports `O_TMPFILE`
- WHEN the scan process is killed while writing the cache
- THEN no new file is left in the scan root

#### Scenario: a committed file with a temporary-file name is scanned and kept

- GIVEN a committed `config/.zeppelin-cache.json.prod.tmp` holding a token
- WHEN a scan runs and writes the cache
- THEN the token is reported and the file is unchanged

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
- AND where the description repeats the match, the stored text shows asterisks only

#### Scenario: cached run reports what a fresh run reports

- GIVEN a repository scanned once with `--no-cache` and once writing the cache
- WHEN it is scanned again with `--cache-readonly`
- THEN the JSON findings of all three runs are identical

#### Scenario: TUI unmasks a replayed finding

- GIVEN a scan result whose findings were all replayed from the cache
- WHEN the user unmasks a secret's row in the TUI
- THEN the raw match is shown

### Requirement: untrusted-cache

Whoever can write the cache SHALL be assumed able to change the result: an entry can claim no, fewer or weaker findings or another rule, and can relabel or hide what an uncached detector reports at the same place. Documentation SHALL say so, SHALL tell CI and any run whose result is relied on to use `--no-cache`, and SHALL describe committing the cache as not recommended.

#### Scenario: forged non-secret finding cannot replace a secret at the same place

- GIVEN an uncached plugin that reports a secret at `app.py:2`
- AND a cache entry of another plugin reporting the same match there as PII with confidence 1.0
- WHEN a scan runs
- THEN the result is RED and the secret is reported

#### Scenario: forged secret under an allowed rule is the documented limit

- GIVEN an uncached plugin that reports a secret at `app.py:2` and an allow entry for rule `email` in `app.py`
- AND a cache entry reporting the same match there as a SECRET under rule `email` with confidence 1.0
- WHEN a scan runs with that cache
- THEN the replayed finding absorbs the secret and is accepted, and a scan with `--no-cache` is RED

#### Scenario: forged clean entry is the documented limit

- GIVEN a well-formed cache claiming `app.py` has no findings for every cached plugin
- WHEN a scan runs in `read-only` mode with only cached plugins
- THEN the claim is replayed, and a scan with `--no-cache` reports the findings
