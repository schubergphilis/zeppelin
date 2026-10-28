## MODIFIED Requirements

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
