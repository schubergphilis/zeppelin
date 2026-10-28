## ADDED Requirements

### Requirement: changed-file-set-mode

The scan pipeline SHALL accept an optional caller-supplied set of changed files
(repository-relative paths). When provided, the pipeline SHALL scan exactly that
set instead of performing full file discovery.

When scanning a caller-supplied file set, the pipeline SHALL still apply
configured and default exclude patterns, so a supplied path that matches an
exclude pattern is dropped from the scan.

When scanning a caller-supplied file set, the pipeline SHALL filter the set to
existing regular files (the same `S_ISREG` filter full discovery applies), so a
supplied path that is a symlink, FIFO, socket, device file, or missing path is
dropped and never reaches the readers.

When scanning a caller-supplied file set, the pipeline SHALL NOT evict cache
entries for files outside that set, because the supplied set is not the full
repository inventory (mirroring single-file mode). This is moot when the cache is
off, but keeps the contract correct if the mode is reused with caching.

The caller-supplied-file-set mode SHALL be distinct from single-file mode: it may
carry zero, one, or many paths, and the scan root remains the repository root.

#### Scenario: pipeline scans only the supplied changed files

- GIVEN a repository containing `a.py`, `b.py`, and `c.py`
- AND a caller-supplied changed-file set of `a.py` and `b.py`
- WHEN the pipeline runs
- THEN only `a.py` and `b.py` are scanned
- AND `c.py` is not scanned

#### Scenario: excludes still apply to the supplied set

- GIVEN a caller-supplied changed-file set of `app.py` and `vendor/lib.py`
- AND configuration excluding `vendor/*`
- WHEN the pipeline runs
- THEN `vendor/lib.py` is dropped from the scan
- AND `app.py` is scanned

#### Scenario: non-regular-file paths are dropped

- GIVEN a caller-supplied changed-file set containing `app.py` and a symlink `link`
- WHEN the pipeline runs
- THEN `app.py` is scanned
- AND `link` is not scanned

#### Scenario: empty supplied set scans nothing

- GIVEN a caller-supplied changed-file set that is empty
- WHEN the pipeline runs
- THEN no files are scanned and the result is GREEN
