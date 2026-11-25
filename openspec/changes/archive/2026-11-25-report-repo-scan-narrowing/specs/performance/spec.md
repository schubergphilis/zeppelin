## MODIFIED Requirements

### Requirement: pruned-file-discovery

File discovery SHALL prune wholly-excluded directory subtrees **during** the walk — never descending into them, with the one exception below — while producing a discovered file set and ordering that are byte-identical to a full-walk-then-filter implementation for the same tree and configuration.

`Scanner._discover_files` SHALL walk the repository top-down and, at each directory, remove from further descent every immediate subdirectory that is **provably wholly excluded**, so that no object beneath such a subdirectory is enumerated or stat-ed. Files SHALL continue to be filtered individually against the combined exclude patterns (`exclude_paths` plus `DEFAULT_EXCLUDES` when `use_default_excludes` is set) using the existing matching logic, with unchanged pattern semantics.

**Exception: subtrees excluded only by the repository's own patterns.** A subdirectory that is wholly excluded by an own exclude pattern of the repository and by no other pattern in effect SHALL be walked, so that the regular files beneath it can be counted (`scan-result-narrowing` in `shared-data-models`). Those files are enumerated, never returned, and not opened, except a file named `.zeppelin-allow` or `.zeppelin-cache.json`, which is read to tell whether it is the Zeppelin file its name says. Inside such a subtree a directory that another pattern wholly excludes is still pruned. A configuration without own patterns of the repository — no repository `exclude_paths`, or patterns given only by the org layer, `--exclude` or code — walks exactly as before.

A directory is **provably wholly excluded** — and therefore prunable — only when its own relative POSIX path matches an exclude pattern whose final segment is `**` (a subtree-terminated pattern such as `.git/**` or `**/node_modules/**`). Matching such a pattern guarantees every descendant of that directory also matches it, so pruning cannot drop a file the per-file filter would have kept. A directory MUST NOT be pruned merely because its own path matches a pattern that is not subtree-terminated — specifically:

- a segment-only pattern (e.g. `build/*`), which excludes a directory's direct files but not its nested subtrees;
- a middle-`**` pattern with a concrete suffix (e.g. `a/**/c`), which matches `a/c` but not `a/c/d`;
- a literal file pattern (e.g. `.zeppelin-cache.json`), which matches a same-named path but not paths beneath it.

This optimization MUST NOT change which files plugins ultimately see (`ScanContext.files`), the exclude-pattern semantics, `DEFAULT_EXCLUDES`, `use_default_excludes`, or the deterministic sorted output order. The walk SHALL NOT follow directory symlinks. Discovery SHALL include **regular files only**, determined without following symlinks (`lstat`, `S_ISREG`): non-regular entries (symlinks of any kind, FIFOs, sockets, device files) MUST be excluded. This is a safety requirement: a FIFO admitted into the file set would later block the scan indefinitely when a plugin opens it for reading, and a symlink can lead out of the tree or into an excluded file (see `symlinks-not-followed` in `pipeline-scanning`). A symlink that resolves to a regular file is NOT kept; this reverses the earlier rule that kept it. Single-file scan mode does not invoke discovery and is unaffected.

#### Scenario: excluded subtree is never descended

- **WHEN** discovery runs on a tree containing `.git/`, `node_modules/` (with a deeply nested package path), and `src/__pycache__/`
- **THEN** none of those directories are descended — no object beneath them is enumerated or stat-ed — and none of their contents appear in the discovered file set

#### Scenario: discovered file set is byte-identical to full-walk-then-filter

- **WHEN** discovery runs on a given tree and configuration
- **THEN** the returned list of relative paths equals — same elements in the same order — the result of walking every path and filtering each with the exclude patterns afterward

#### Scenario: custom and default excludes both prune at directory level

- **WHEN** a custom `exclude_paths` subtree pattern (e.g. `vendor/**`) that is not an own pattern of the repository is configured alongside the defaults
- **THEN** both the custom and the default subtree directories are pruned during the walk and absent from the result

#### Scenario: subtree excluded by the repository's own pattern is counted, not read

- **WHEN** the repository's own `exclude_paths` holds `vendor/**` and the tree contains `vendor/a.py`, `vendor/node_modules/x.js` and `.git/config`
- **THEN** `vendor` is walked and `vendor/a.py` is counted as excluded, without being opened and without appearing in the discovered file set
- **AND** `vendor/node_modules` and `.git` are not descended

#### Scenario: segment-only pattern does not over-prune nested subtrees

- **WHEN** a `build/*` exclude is configured and the tree contains both `build/a.txt` and `build/sub/a.txt`
- **THEN** `build/a.txt` is excluded but `build/sub/a.txt` is retained — the `build/` directory is not pruned, because the pattern is not subtree-terminated

#### Scenario: middle-glob pattern does not over-prune

- **WHEN** an `a/**/c` exclude is configured and the tree contains both `a/c` (a file) and `a/c/d` (a file beneath a directory named `c`)
- **THEN** `a/c` is excluded but `a/c/d` is retained — the directory `a/c` is not pruned

#### Scenario: directory named like a literal file exclude is not over-pruned

- **WHEN** the tree contains a directory whose name equals a literal file exclude pattern (e.g. a directory named `.zeppelin-allow`) containing a file
- **THEN** the directory is not pruned and any non-excluded file beneath it is retained, identical to the per-file filter result

#### Scenario: non-regular files are excluded

- **WHEN** the tree contains a regular file, a symlink to a regular file, a dangling symlink, and a FIFO
- **THEN** only the regular file is retained; the symlink to a regular file, the dangling symlink and the FIFO are excluded, avoiding a read through the link and a later read that would block on the FIFO

#### Scenario: output order is deterministic and stable

- **WHEN** discovery runs repeatedly on the same tree and configuration
- **THEN** the returned list is sorted and identical across runs

#### Scenario: empty and fully-excluded trees

- **WHEN** discovery runs on an empty repository, or on a repository whose root contains only excluded subtrees
- **THEN** it returns an empty list without error
