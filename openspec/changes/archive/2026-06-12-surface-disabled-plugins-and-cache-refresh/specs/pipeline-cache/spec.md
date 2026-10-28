# Delta: pipeline-cache

## MODIFIED Requirements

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
