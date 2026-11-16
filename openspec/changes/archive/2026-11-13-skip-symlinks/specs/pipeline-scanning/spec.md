## ADDED Requirements

### Requirement: symlinks-not-followed

The pipeline SHALL NOT follow or read any symbolic link inside the scanned tree, whether it points to a file or a directory, inside or outside the scan root. A link is skipped in every mode: discovery, `changed-file-set-mode` and `explicit-target-set-mode`. A file reached by a link that lies inside the tree is scanned under its real path only. Broken links, link loops and links to special files SHALL NOT fail the scan.

#### Rule: visibility

Each skipped link SHALL be logged at debug level (shown with `--verbose`) as `Skipping symbolic link: <path>`, the convention for other skipped files; nothing is added to default output. A link inside an excluded tree is not logged.

#### Rule: single-file scan root

A scan root that is a symlink to a directory SHALL be resolved and scanned as that directory. A scan root that is a symlink to anything else SHALL NOT be scanned: the scan covers no files, a warning names the link, and the scan is framed by the link's own directory, not its target's.

#### Scenario: link to a file outside the repository is not read

- GIVEN a repository holding `notes.txt`, a symlink to a file outside the repository that contains a credential
- WHEN the repository is scanned
- THEN no finding is reported for `notes.txt`
- AND the result is GREEN

#### Scenario: link to an excluded file does not bypass the exclude

- GIVEN a repository holding `gitcfg`, a symlink to `.git/config`
- WHEN the repository is scanned
- THEN neither `gitcfg` nor `.git/config` is in the scanned file set

#### Scenario: link to a file inside the repository

- GIVEN a repository holding `src/app.py` and `alias.py`, a symlink to it
- WHEN the repository is scanned
- THEN the scanned file set contains `src/app.py` once and not `alias.py`

#### Scenario: broken links and loops

- GIVEN a repository holding a dangling symlink, two symlinks pointing at each other, a symlink to a FIFO and a symlink to its own root directory
- WHEN the repository is scanned
- THEN the scan completes and none of them is in the scanned file set

#### Scenario: symlinked scan root directory

- GIVEN a symlink to a repository directory
- WHEN the symlink is scanned
- THEN the repository's regular files are scanned and reported

## MODIFIED Requirements

### Requirement: changed-file-set-mode

The scan pipeline SHALL accept an optional caller-supplied set of changed files
(repository-relative paths). When provided, the pipeline SHALL scan exactly that
set instead of performing full file discovery.

When scanning a caller-supplied file set, the pipeline SHALL still apply
configured and default exclude patterns, so a supplied path that matches an
exclude pattern is dropped from the scan.

When scanning a caller-supplied file set, the pipeline SHALL filter the set to
existing regular files, checked without following symlinks (the same `lstat`
`S_ISREG` filter full discovery applies), so a supplied path that is a symlink
(including one to a regular file), FIFO, socket, device file, or missing path
is dropped and never reaches the readers. A supplied path that lies behind a
symlinked directory SHALL be dropped as well.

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

#### Scenario: symlink to a regular file and a path behind a symlinked directory are dropped

- GIVEN a caller-supplied changed-file set containing `app.py`, `other.txt` (a symlink to a regular file outside the repository) and `linked/more.txt` (where `linked` is a symlink to a directory)
- WHEN the pipeline runs
- THEN only `app.py` is scanned

#### Scenario: empty supplied set scans nothing

- GIVEN a caller-supplied changed-file set that is empty
- WHEN the pipeline runs
- THEN no files are scanned and the result is GREEN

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
socket, device file, or dangling symlink) SHALL NOT be scanned. A supplied
target that is itself a symlink SHALL be followed only when it points to a
directory; a symlink to anything else SHALL NOT be scanned and SHALL be
reported as a warning.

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

#### Scenario: a symlink to a file among the targets is not followed

- GIVEN supplied targets `README.md` and `alias.py`, a symlink to `src/app.py`
- WHEN the pipeline runs
- THEN only `README.md` is scanned
- AND a warning names `alias.py`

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
