## Context

`Scanner._discover_files` (`src/zeppelin/scanner.py:132`) currently does:

```python
for path in sorted(root.rglob("*")):
    if not path.is_file():
        continue
    relative = path.relative_to(root)
    if self._is_excluded(str(relative), patterns):
        continue
    files.append(relative)
```

`rglob("*")` recurses unconditionally, so every object under `.git/`, `.venv/`,
`node_modules/`, `__pycache__/` is enumerated, `stat()`-ed via `is_file()`, and
included in the sort before `_is_excluded` discards it. Measured on this repo:
10,486 of 10,773 files (97%) are in excluded trees, all walked before being
thrown away. This is a follow-up within the broader perf epic (problem #1).

Exclusion is expressed as glob patterns matched by `match_glob`
(`src/zeppelin/pathutil.py:6`), a segment-aware matcher where `*` does not cross
`/` and `**` matches **zero or more** segments. `DEFAULT_EXCLUDES`
(`scanner.py:24`) holds subtree patterns (`.git/**`, `**/node_modules/**`, …) plus
literal file patterns (`.zeppelin-cache.json`, `.zeppelin-allow`). The
`performance` capability spec already exists (created by an earlier change in the epic); this change adds a
requirement to it.

## Goals / Non-Goals

**Goals:**

- Never descend a directory subtree that is wholly excluded — prune it during the
  walk instead of enumerating and discarding its contents.
- Keep the discovered file set **and its order byte-identical** to the current
  `rglob`-then-filter implementation, for any tree + config.
- Stdlib only; no new dependency.

**Non-Goals:**

- No change to `DEFAULT_EXCLUDES`, `match_glob`, `_is_excluded`,
  `_build_exclude_patterns`, `use_default_excludes`, or exclude-pattern semantics.
- No change to detection, confidence, TLP, cache format, or single-file scan mode
  (`scanner.py:74`, which never calls `_discover_files`).
- Not addressing the other problems in the broader perf epic (redundant reads, parallelism, etc.) —
  those are separate child changes.

## Decisions

### D1: Top-down `os.walk` with in-place `dirnames` pruning

Replace `rglob` with `os.walk(root)` and mutate `dirnames[:]` to drop pruned
directories so `os.walk` does not descend them. Files are still filtered
individually with the existing `_is_excluded` (unchanged semantics). Use
`os.walk` default `followlinks=False`, which matches `rglob`'s default of not
recursing into symlinked directories — symlink behavior is unchanged.

*Alternative — `Path.walk` (3.12+):* equivalent and slightly cleaner (yields
`Path`), but `os.walk` is what the original proposal referenced and is marginally cheaper for the
hot directory-name string work. Either is acceptable; choosing `os.walk` for
parity with the issue.

### D2: Prune a directory ONLY when its match guarantees whole-subtree exclusion

This is the crux. The naive predicate — "prune `dir` if `_is_excluded(dir)`" — is
**unsafe** and would break the byte-identical guarantee for two real pattern
classes (both verified against the live `match_glob`):

| dir | pattern | dir matches? | descendant | desc. matches? | naive prune |
|---|---|---|---|---|---|
| `a/c` | `a/**/c` | True | `a/c/d` | **False** | would wrongly drop `a/c/d` |
| `cache` | `cache` (literal) | True | `cache/x.txt` | **False** | would wrongly drop `cache/x.txt` |

Both are user-reachable via `exclude_paths`. (The original proposal's prose dismissed the literal
case as "consistent with today's filter" — that is incorrect: `cache/x.txt` does
not match the literal `cache`, so today's per-file filter *keeps* it.)

A directory `D` is safe to prune **iff every descendant of `D` is also excluded**.
The sound, simple structural condition: `D` matches a pattern whose **final
segment is `**`**. Trailing `**` (with empty suffix) matches any number of
remaining segments, so once `D` matches such a pattern, every `D/<…>` matches it
too. This covers exactly the subtree defaults (`.git/**`, `.venv/**`, `venv/**`,
`**/node_modules/**`, `**/__pycache__/**`) and any user `…/**` pattern, while
correctly **declining** to prune for `build/*` (ends in `*`), `a/**/c` (ends in a
literal segment), and literal/file patterns.

Prune predicate:

```python
def _dir_prunable(self, rel_dir: str, patterns: list[str]) -> bool:
    return any(
        pattern.strip("/").split("/")[-1] == "**" and match_glob(rel_dir, pattern)
        for pattern in patterns
    )
```

*Alternative — reuse `_is_excluded(dir)` (the original proposal):* rejected, unsafe
per the table above. *Alternative — probe by testing a synthetic child path:*
overkill and pattern-dependent; the structural check is sound and O(1) per
pattern. Being conservative only forgoes pruning for exotic non-`**`-terminated
patterns — those degrade gracefully to today's per-file filtering, never to a
wrong result.

### D3: Preserve sort order via a final `sorted(files)`

Today the result is `sorted(rglob)` relativized in order. Sorting absolute paths
that share a common root prefix yields the same relative ordering as sorting the
relative paths directly (the shared prefix can't change relative order). So
collecting relative paths during the walk and returning `sorted(files)` produces
a byte-identical ordering. Locked in by the equivalence + order-stability tests.

### D4: `_dir_prunable` recomputes the `**`-terminated test per call — deferred

`_dir_prunable` evaluates `pattern.strip("/").split("/")[-1] == "**"` for every
directory × every pattern during the walk, rather than precomputing the
subtree-terminated subset of patterns once. We considered hoisting that subset
into `_build_exclude_patterns` (so the walk matches only against `**`-terminated
patterns), but **deliberately deferred it**: `DEFAULT_EXCLUDES` plus typical
`exclude_paths` is a handful of patterns, the check is cheap string work, and it
runs per surviving *directory* (not per file). Precomputing would change the
`_build_exclude_patterns` contract for a negligible, unmeasured gain. Revisit
only if profiling on a pathologically wide tree with many custom patterns shows
it matters.

## Risks / Trade-offs

- **[Over-pruning breaks byte-identical output]** → The prune predicate is
  restricted to `**`-terminated matches (D2); an equivalence test compares against
  a reference post-filter implementation using adversarial fixtures (segment-only
  `build/*`, middle-`**` `a/**/c`, a directory named identically to a literal file
  exclude). A regression fails the test.
- **[Under-pruning (missed optimization)]** → Acceptable: a non-`**`-terminated
  pattern that happens to exclude a whole subtree still falls back to per-file
  filtering — same correct output, just no speedup. No correctness impact.
- **[Sort-order drift]** → Mitigated by D3 reasoning + an order-stability test and
  the equivalence test asserting same elements *and* same order.
- **[Symlink behavior change]** → `os.walk(followlinks=False)` matches `rglob`'s
  non-following default; covered by an edge-case test.

## Migration Plan

Single in-place change to `_discover_files` plus a private `_dir_prunable` helper;
no data migration, no config change, no API change. Rollback is reverting the
method. Validate with the discovery test suite and a full `--no-cache` run on the
sample-datasets corpus to confirm unchanged findings.

## Open Questions

None.
