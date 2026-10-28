## ADDED Requirements

### Requirement: pruned-file-discovery

File discovery SHALL prune wholly-excluded directory subtrees **during** the walk — never descending into them — while producing a discovered file set and ordering that are byte-identical to a full-walk-then-filter implementation for the same tree and configuration.

`Scanner._discover_files` SHALL walk the repository top-down and, at each directory, remove from further descent every immediate subdirectory that is **provably wholly excluded**, so that no object beneath such a subdirectory is enumerated or stat-ed. Files SHALL continue to be filtered individually against the combined exclude patterns (`exclude_paths` plus `DEFAULT_EXCLUDES` when `use_default_excludes` is set) using the existing matching logic, with unchanged pattern semantics.

A directory is **provably wholly excluded** — and therefore prunable — only when its own relative POSIX path matches an exclude pattern whose final segment is `**` (a subtree-terminated pattern such as `.git/**` or `**/node_modules/**`). Matching such a pattern guarantees every descendant of that directory also matches it, so pruning cannot drop a file the per-file filter would have kept. A directory MUST NOT be pruned merely because its own path matches a pattern that is not subtree-terminated — specifically:

- a segment-only pattern (e.g. `build/*`), which excludes a directory's direct files but not its nested subtrees;
- a middle-`**` pattern with a concrete suffix (e.g. `a/**/c`), which matches `a/c` but not `a/c/d`;
- a literal file pattern (e.g. `.zeppelin-cache.json`), which matches a same-named path but not paths beneath it.

This optimization MUST NOT change which files plugins ultimately see (`ScanContext.files`), the exclude-pattern semantics, `DEFAULT_EXCLUDES`, `use_default_excludes`, or the deterministic sorted output order. Symlinked directories SHALL be treated as they are today (the walk does not follow directory symlinks). Single-file scan mode does not invoke discovery and is unaffected.

#### Scenario: excluded subtree is never descended

- **WHEN** discovery runs on a tree containing `.git/`, `node_modules/` (with a deeply nested package path), and `src/__pycache__/`
- **THEN** none of those directories are descended — no object beneath them is enumerated or stat-ed — and none of their contents appear in the discovered file set

#### Scenario: discovered file set is byte-identical to full-walk-then-filter

- **WHEN** discovery runs on a given tree and configuration
- **THEN** the returned list of relative paths equals — same elements in the same order — the result of walking every path and filtering each with the exclude patterns afterward

#### Scenario: custom and default excludes both prune at directory level

- **WHEN** a custom `exclude_paths` subtree pattern (e.g. `vendor/**`) is configured alongside the defaults
- **THEN** both the custom and the default subtree directories are pruned during the walk and absent from the result

#### Scenario: segment-only pattern does not over-prune nested subtrees

- **WHEN** a `build/*` exclude is configured and the tree contains both `build/a.txt` and `build/sub/a.txt`
- **THEN** `build/a.txt` is excluded but `build/sub/a.txt` is retained — the `build/` directory is not pruned, because the pattern is not subtree-terminated

#### Scenario: middle-glob pattern does not over-prune

- **WHEN** an `a/**/c` exclude is configured and the tree contains both `a/c` (a file) and `a/c/d` (a file beneath a directory named `c`)
- **THEN** `a/c` is excluded but `a/c/d` is retained — the directory `a/c` is not pruned

#### Scenario: directory named like a literal file exclude is not over-pruned

- **WHEN** the tree contains a directory whose name equals a literal file exclude pattern (e.g. a directory named `.zeppelin-allow`) containing a file
- **THEN** the directory is not pruned and any non-excluded file beneath it is retained, identical to the per-file filter result

#### Scenario: output order is deterministic and stable

- **WHEN** discovery runs repeatedly on the same tree and configuration
- **THEN** the returned list is sorted and identical across runs

#### Scenario: empty and fully-excluded trees

- **WHEN** discovery runs on an empty repository, or on a repository whose root contains only excluded subtrees
- **THEN** it returns an empty list without error
