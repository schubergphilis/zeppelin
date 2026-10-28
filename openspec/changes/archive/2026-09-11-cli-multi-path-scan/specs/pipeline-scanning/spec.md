## ADDED Requirements

### Requirement: explicit-target-set-mode

The scan pipeline SHALL accept an optional caller-supplied set of explicit scan
targets, where each target is either a regular file or a directory. When
provided, the pipeline SHALL scan exactly the file set those targets expand to
instead of performing full discovery from the scan root.

Every supplied target SHALL be inside the scan root. A target outside the scan
root is a programming error in the caller and SHALL raise, not be silently
dropped — the caller is responsible for resolving a root that contains all of
its targets.

**Expansion.** The pipeline SHALL build the scan set as the union of:

- every supplied target that is a regular file, added **without** applying
  exclude patterns; and
- for every supplied target that is a directory, the result of full discovery
  starting at that directory, with configured and default exclude patterns and
  subtree pruning applied exactly as `file-discovery` specifies.

A supplied target that is neither a regular file nor a directory (a FIFO,
socket, device file, or dangling symlink) SHALL NOT be scanned.

**No exclude filtering for named files.** A file the caller named explicitly
SHALL be scanned even when it matches a configured or default exclude pattern.
Dropping it would produce a scan of zero files reporting GREEN — a false
negative created purely by scope resolution. This mirrors single-file mode,
which applies no exclude filter either. It is deliberately different from
`changed-file-set-mode`, whose set is derived from git rather than named by a
human and therefore remains subject to excludes.

**Deduplication and ordering.** The scan set SHALL be deduplicated, so a file
that is both named directly and reached by walking a named directory is scanned
exactly once, and SHALL be ordered identically to a full discovery of the same
files. The order in which targets were supplied SHALL NOT affect the scan set or
its order.

**Paths relative to the scan root.** Every path in the resulting scan set SHALL
be relative to the scan root, not to the target it came from, so that findings,
cache keys, and allow-list matching stay in one frame regardless of which target
produced a file.

**Mutual exclusion.** The explicit-target-set mode SHALL be mutually exclusive
with `changed-file-set-mode` and with single-file mode (a scan root that is
itself a file); supplying both SHALL raise rather than silently preferring one.

**Cache and discovery consequences.** Like single-file mode and
`changed-file-set-mode`, the explicit-target-set mode SHALL NOT evict cache
entries for files outside its scan set, because the set is not the full
repository inventory. The discovery progress message and the `discovery` phase
timing entry SHALL be emitted if and only if at least one supplied target is a
directory, so a pure file list produces no discovery phase — consistent with
single-file and changed-file-set mode.

#### Scenario: named files are scanned and nothing else

- GIVEN a repository containing `a.log`, `b.log`, and `c.log`
- AND supplied targets `a.log` and `b.log`
- WHEN the pipeline runs
- THEN `a.log` and `b.log` are scanned
- AND `c.log` is not scanned

#### Scenario: named directory is walked with excludes applied

- GIVEN a repository containing `src/app.py` and `src/vendor/lib.py`
- AND configuration excluding `src/vendor/*`
- AND a supplied target `src/`
- WHEN the pipeline runs
- THEN `src/app.py` is scanned
- AND `src/vendor/lib.py` is not scanned

#### Scenario: named file bypasses an exclude pattern

- GIVEN configuration excluding `vendor/*`
- AND a supplied target `vendor/lib.py`
- WHEN the pipeline runs
- THEN `vendor/lib.py` is scanned
- AND the scanned file count is 1, not 0

#### Scenario: overlapping targets scan each file once

- GIVEN a repository containing `src/a.py`
- AND supplied targets `src/` and `src/a.py`
- WHEN the pipeline runs
- THEN `src/a.py` appears exactly once in the scan set

#### Scenario: target order does not affect the scan set

- GIVEN supplied targets `b/` and `a/` in that order, and a second run with
  `a/` and `b/`
- WHEN the pipeline runs both
- THEN both runs produce the same scan set in the same order

#### Scenario: paths are relative to the scan root, not the target

- GIVEN a scan root that is the repository root
- AND a supplied target `src/sub/`
- WHEN the pipeline runs
- THEN a finding in `src/sub/app.py` reports the path `src/sub/app.py`

#### Scenario: non-regular targets are not scanned

- GIVEN supplied targets `app.py` and a FIFO
- WHEN the pipeline runs
- THEN `app.py` is scanned and the FIFO is not read

#### Scenario: explicit targets do not evict unrelated cache entries

- GIVEN a cache populated with entries for `a.py` and `b.py`
- AND a supplied target `a.py`
- WHEN the pipeline runs with the cache enabled
- THEN the cache entry for `b.py` is preserved

#### Scenario: combining explicit targets with a changed-file set raises

- GIVEN both a supplied target list and a supplied changed-file set
- WHEN the pipeline is invoked
- THEN it raises rather than scanning either set

#### Scenario: pure file target list performs no discovery phase

- GIVEN supplied targets that are all regular files
- WHEN the pipeline runs
- THEN no discovery progress message is emitted
- AND the result carries no `discovery` phase timing entry

## MODIFIED Requirements

### Requirement: file-discovery

The system SHALL recursively discover all files under a discovery start
directory, which is the scan root for a full scan and MAY be a directory below
the scan root when the caller supplied explicit targets
(`explicit-target-set-mode`).

The system SHALL exclude files matching user-configured `exclude_paths` glob patterns.

The system SHALL exclude files matching built-in default patterns (.git/**, .venv/**, venv/**, node_modules/**, __pycache__/**, .zeppelin-cache.json, **/.zeppelin-cache.json, .zeppelin-allow, **/.zeppelin-allow) when `use_default_excludes` is True.

The system SHALL NOT apply default exclude patterns when `use_default_excludes` is False.

The system SHALL return file paths relative to the **scan root**, and SHALL
match exclude patterns against those scan-root-relative paths, even when the
discovery start directory is below the scan root. Exclude patterns are written
against the project frame, so matching them against a path relative to a
subdirectory would silently change which files a pattern covers.

The system SHALL return the discovered paths in sorted order.

The scanner discovers files by recursively walking the discovery start directory, excluding paths that match default and user-configured patterns.

#### Scenario: user exclude pattern filters vendor directory

- GIVEN a scan root containing `app.py` and `vendor/lib.py`
- AND configuration with `exclude_paths=["vendor/*"]`
- WHEN file discovery runs
- THEN `vendor/lib.py` is excluded from the file list

#### Scenario: default excludes filter .git directory

- GIVEN a scan root containing `app.py` and `.git/objects/abc123`
- AND `use_default_excludes=True` (the default)
- WHEN file discovery runs
- THEN files under `.git/` are excluded
- AND `app.py` is included

#### Scenario: default excludes filter .venv directory

- GIVEN a scan root containing `app.py` and `.venv/lib/requests.py`
- AND `use_default_excludes=True`
- WHEN file discovery runs
- THEN files under `.venv/` are excluded

#### Scenario: default excludes filter node_modules directory

- GIVEN a scan root containing `index.js` and `node_modules/axios/index.js`
- AND `use_default_excludes=True`
- WHEN file discovery runs
- THEN files under `node_modules/` are excluded

#### Scenario: disabling default excludes includes .git directory

- GIVEN a scan root containing `app.py` and `.git/objects/abc123`
- AND `use_default_excludes=False`
- WHEN file discovery runs
- THEN files under `.git/` are included

#### Scenario: discovery below the scan root returns scan-root-relative paths

- GIVEN a scan root containing `src/sub/app.py`
- AND a discovery start directory of `src/sub`
- WHEN file discovery runs
- THEN the returned path is `src/sub/app.py`, not `app.py`

#### Scenario: exclude patterns match the scan-root frame below the root

- GIVEN a scan root with configuration excluding `src/vendor/*`
- AND a discovery start directory of `src`
- WHEN file discovery runs
- THEN `src/vendor/lib.py` is excluded
