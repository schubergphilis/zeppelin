## Why

`zeppelin scan` takes exactly one path. `scan()` declares
`@click.argument("path", default=".", nargs=1)`, so the moment a shell glob
expands to more than one entry Click aborts before any scanning happens:

```
$ zeppelin scan *.log
Error: Got unexpected extra argument (plan-WEBk8E.log)
```

This is a user-reported failure on a natural workflow. Globbing a set of files
(`*.log`, `terraform/*.tfvars`) and naming a handful of directories
(`zeppelin scan src/ tests/ notes.md`) is how developers and CI steps address a
subset of a repository. Today the only workarounds are a loop — N process
starts, N plugin loads, N spaCy model loads, N independent TLP verdicts the
caller has to aggregate by hand — or scanning the whole repo and grepping the
output. Both are bad enough that the realistic outcome is that the scan does
not get run at all, which is the worst possible result for a tool whose job is
to be the gate between a codebase and an LLM.

The pipeline already has the mechanism: `Scanner.scan()` supports an explicit
caller-supplied file set (`changed_files`, used by `--changed-since`) that
bypasses discovery. What is missing is a CLI that can express more than one
target and a rule for what the scan *root* is when there is more than one.

## What Changes

- **`zeppelin scan` accepts one or more PATH arguments** (`nargs=-1`, defaulting
  to `.` when none are given). Each argument may be a file or a directory.
- **New root-resolution rule for multi-path invocations** — the nearest common
  Zeppelin project root of all named paths, falling back to their common
  ancestor directory. Findings, the allow-list, and the cache file therefore sit
  in the same frame as a full-repo scan of that project. Paths belonging to two
  different projects are a usage error, not a silently widened root.
- **New `targets` parameter on `Scanner.scan()`** — keyword-only, default
  `None`, carrying the user-named files and directories. Named files enter the
  scan set unconditionally; named directories are walked with excludes applied.
  `changed_files` keeps its exact current meaning and is mutually exclusive
  with `targets`.
- **`scan_mode` is redefined to mean repository coverage**, and `result-json`
  gains a third value `"partial"` alongside `"full"` and `"diff"`. `"full"` now
  means exactly "this payload is an authoritative inventory of the repository it
  names". This **fixes two pre-existing false claims**: today
  `zeppelin scan one_file.py --format result-json` and
  `zeppelin scan src/ --format result-json` both emit `scan_mode: "full"` with
  fully populated `repo` / `ref` / `sha`, asserting that a whole repository was
  inventoried on the evidence of one file or one directory. Defining `"partial"`
  for multi-path scans while leaving those two shapes claiming `"full"` would
  make the field's value depend on which subset shape the user happened to pick
  — unspecifiable as a contract, so all three are fixed together.
- **Partial-scan banner** in rich and plain terminal output, mirroring the
  existing diff-scan banner, so a GREEN over three named files is never read as
  "this repository is clean". It fires on exactly the same predicate as
  `scan_mode: "partial"`, so the human reading a CI log and the dashboard
  reading the artifact are told the same thing.
- `--changed-since` requires exactly one path argument (the repository root),
  as it already does today.
- **Unchanged:** how anything is scanned. `zeppelin scan` and `zeppelin scan .`
  from a repository root — the overwhelmingly common calls, and the only shape
  CI uses — do not reach any new code path and change in no observable respect.
  A single-file or subdirectory scan also scans identically; only its two scope
  *annotations* (`scan_mode` and the new banner) change, per the bullet above.

Not changing: `baseline`, `clean`, `interactive`, the TUI, the finding format,
the `--format json` / `sarif` schemas, and every detector.

## Capabilities

### New Capabilities

None — this extends four existing capabilities.

### Modified Capabilities

- `cli-interface`: ADDS `multi-path-scan-arguments` (argument arity, root
  resolution, exclude semantics for named files, determinism, flag
  interactions, scope boundary) and `partial-scan-banner`. MODIFIES
  `changed-since-flag` (exactly one path argument) and `result-json-scan-mode`
  (the `"partial"` value and the repository-coverage definition of `"full"`,
  which also re-labels existing single-file and subdirectory scans).
- `pipeline-scanning`: ADDS `explicit-target-set-mode` (the `targets`
  parameter: expansion, union, ordering, mutual exclusion). MODIFIES
  `file-discovery` (a walk may start at a directory below the scan root and
  still return scan-root-relative paths).
- `shared-config`: ADDS `multi-path-root-resolution` (the N-anchor
  generalisation of `find_project_root`, including the cross-project usage
  error).
- `pipeline-cache`: MODIFIES `eviction` to state that an explicit target set
  never evicts, even when one of the named targets is the scan root itself.

## Impact

**Affected components**

- `src/zeppelin/cli.py` — the `scan` command: variadic argument, normalisation
  of the path list, root resolution, the `--changed-since` arity check, the
  partial banner, `scan_mode` selection, and `build_result_json(scan_root=...)`
  now receiving the resolved root rather than the raw argument.
- `src/zeppelin/scanner.py` — `Scanner.scan()` gains `targets`;
  `_discover_files` gains a start directory distinct from the scan root.
- `src/zeppelin/config.py` — a new `resolve_scan_root()` alongside
  `find_project_root()`.
- `src/zeppelin/result_json.py` — no code change; it already passes
  `scan_mode` through unvalidated.
- Docs: `docs/USERMANUAL.md`, `docs/QUICKSTART.md`,
  `docs/design/ARCHITECTURE.md`.

**No detection impact, but a real false-negative surface.** No plugin, rule,
regex, confidence value, checksum, or classification rule is touched, so no
plugin `version` bump is required and the scan cache stays valid — a cached
finding for `src/a.py` is byte-identical whether it was produced by
`zeppelin scan .` or `zeppelin scan src/`. The risk this change introduces is
not misdetection, it is **misscoping**, and every scoping decision here is
resolved in the fail-loud direction:

| Failure mode | Mitigation |
|---|---|
| A file the user named explicitly is silently dropped by an exclude pattern → 0 findings → false GREEN | Named files bypass exclude filtering entirely. Only files reached by walking a named *directory* are filtered. A named file is a stronger statement of intent than a config glob. |
| A subset scan is read as a repository verdict by a human | Partial-scan banner before the findings table in both terminal renderers, using the same "this is NOT a full-repo scan" wording as diff mode. |
| A subset scan is read as a repository verdict by the central dashboard | `scan_mode: "partial"` in `result-json`, on the repository-coverage rule that also corrects single-file and subdirectory scans. Consumers that gate on `scan_mode == "full"` fail closed on an unknown value. No spec or code consumer of the enum exists today (`ci-result-collection` reads only `classification` / `scanned_at`; `ci-dashboard` never references the field and already requires graceful handling of unknown fields; `ci-reusable-workflow` gates emission, not the value), so the third value costs downstream nothing. |
| Paths spanning two repositories collapse into one meaningless TLP verdict, an allow-list frame belonging to neither, and a cache file written above both | Usage error before any scanning, naming both roots. |
| A named directory under a named ancestor double-counts, or argument order changes the finding set | The scan set is the `sorted()` union of two independently computed sets, so duplicates collapse and order is argument-order-independent. |

The one deliberate over-report: naming `.zeppelin-allow` or `.zeppelin-cache.json`
directly scans it, because those paths are only in the default exclude list and
named files bypass excludes. Surfacing the accepted match values a user
explicitly asked to scan is the honest outcome; a carve-out would reintroduce
the silently-skipped-named-file false negative.

**False positives:** unchanged per file. Context-aware confidence is computed
within a single file (co-occurrence uses line distance, CSV column assignment
and file-type adjustment are per-file), and the allow-list is loaded by walking
the resolved scan root — which the root-resolution rule keeps at the project
root. A multi-path scan therefore honours exactly the same allow entries as a
full scan of that repository, so no accepted finding reappears as noise.
