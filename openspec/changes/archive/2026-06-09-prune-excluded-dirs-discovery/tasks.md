## 1. Implementation (engine)

- [x] 1.1 Add a private `_dir_prunable(self, rel_dir: str, patterns: list[str]) -> bool` helper to `Scanner` that returns True only when `rel_dir` matches an exclude pattern whose final segment (after `strip("/").split("/")`) is `**` — the subtree-terminated guarantee from design D2. (`src/zeppelin/scanner.py`)
- [x] 1.2 Rewrite `_discover_files` to walk top-down with `os.walk(root)` (`followlinks=False`): compute each entry's relative POSIX path, prune `dirnames[:]` in place using `_dir_prunable`, filter files with the existing `_is_excluded`, and `return sorted(files)`. Preserve relative `Path` outputs and deterministic order (design D1, D3). Add the `import os`. (`src/zeppelin/scanner.py`)
- [x] 1.3 Do not modify `match_glob`, `_is_excluded`, `_build_exclude_patterns`, `DEFAULT_EXCLUDES`, `use_default_excludes`, or single-file scan mode. Confirm `ScanContext.files` construction is untouched.
- [x] 1.4 Run `ruff check` and `ruff format` on touched files until clean.

## 2. Tests (quality)

- [x] 2.1 Build a fixture tree covering: `.git/` with nested objects, `node_modules/` with a deeply nested package path, nested `src/__pycache__/`, ordinary source files at several depths, plus `build/a.txt` + `build/sub/a.txt` (guarded by a `build/*` exclude) and `a/c` (file) + `a/c/d` (file under dir `c`, guarded by an `a/**/c` exclude). (`tests/`)
- [x] 2.2 **Equivalence test**: keep a reference post-filter implementation (`sorted(root.rglob("*"))` → filter with `_is_excluded`) in the test and assert `_discover_files` returns an equal list — same elements, same order — for both default and custom `exclude_paths` configs.
- [x] 2.3 **No-descent test**: assert excluded subtrees are never descended — e.g. monkeypatch/wrap `os.walk` (or plant a deep sentinel file under an excluded dir) and assert the excluded trees produce zero descent / the sentinel is never visited.
- [x] 2.4 **Over-prune guards**: assert `build/sub/a.txt` is retained under a `build/*` exclude, and `a/c/d` is retained under an `a/**/c` exclude (segment-only and middle-`**` cases from design D2).
- [x] 2.5 **Literal-name guard**: a directory named identically to a literal file exclude (e.g. dir `.zeppelin-allow`) is not pruned; a non-excluded file beneath it is retained.
- [x] 2.6 **Order-stability & edge cases**: returned list is sorted and stable across runs; empty repo and root-contains-only-excluded-dirs both return `[]`; symlinked dirs behave as today (`followlinks=False`).

## 3. Review (pii-expert)

- [x] 3.1 Confirm the change is detection-neutral: no plugin, confidence, or TLP behavior is touched, and the discovered file set is byte-identical so no finding is gained or lost.

## 4. Verify

- [x] 4.1 Run `pytest` for the discovery tests and the existing scanner suite — all green.
- [x] 4.2 Run a full no-cache scan on the sample corpus — `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` — and confirm findings are unchanged versus `../sample-datasets/docs/synthetic-sensitive-data.md` (no new findings, no unexpected suppressions).
- [x] 4.3 `openspec validate "prune-excluded-dirs-discovery"` passes; tick all tasks.
