## Why

`Scanner._discover_files` (`src/zeppelin/scanner.py:132`) walks the **entire** repo tree with `sorted(root.rglob("*"))`, `stat()`-ing (`is_file()`) and sorting every object before discarding excluded paths with `match_glob`. On a real checkout the excluded trees (`.git/`, `.venv/`, `node_modules/`, `__pycache__/`) dominate the inode count — on this repo, 10,486 of 10,773 files (97%) live in excluded trees yet are all enumerated, stat-ed, and sorted before being thrown away. This is structural waste in a tool meant to run on every CI push. This is a follow-up within the broader performance epic (problem #1).

## What Changes

- Replace the unconditional `rglob("*")`-then-filter walk in `_discover_files` with a top-down `os.walk` that **prunes excluded directories in place** (mutating `dirnames`) so excluded trees are never descended.
- A directory is pruned **only when pruning is provably safe** — i.e. when matching the directory's own relative path guarantees every descendant is also excluded. This is true for subtree-terminated patterns (`.git/**`, `**/node_modules/**`) but **not** for middle-`**` patterns with a concrete suffix (`a/**/c` matches `a/c` but not `a/c/d`), so the prune predicate must be narrower than a bare `_is_excluded(dir)` check. Files are still filtered individually with the existing `_is_excluded`.
- No change to `DEFAULT_EXCLUDES`, `match_glob`, `_is_excluded`, `_build_exclude_patterns`, `use_default_excludes`, or single-file scan mode.

This is a performance optimization only. **The discovered file set and its order remain byte-identical** to the current implementation for any tree + config. No detection logic, confidence rationale, TLP classification, dependency, or cache-format change — `os.walk` is stdlib.

## Capabilities

### New Capabilities
<!-- none — the performance capability already exists (created by an earlier change in the epic) -->

### Modified Capabilities
- `performance`: add a `pruned-file-discovery` requirement specifying that file discovery prunes excluded directory subtrees during the walk (never descending them) while returning a file set and order byte-identical to a full-walk-then-filter implementation, and that pruning is restricted to directories whose own path match guarantees whole-subtree exclusion.

## Impact

- **Code**: `src/zeppelin/scanner.py` — `_discover_files` only. New stdlib `os` import (or `Path.walk`).
- **Tests**: new discovery tests (equivalence vs. reference post-filter algorithm, no-descent assertion, order stability, over-prune guard for segment-only and middle-`**` patterns, edge cases).
- **APIs / behavior**: none observable — `ScanContext.files` unchanged for every repo + config.
- **Dependencies**: none added.
- **Cache format**: unchanged.
