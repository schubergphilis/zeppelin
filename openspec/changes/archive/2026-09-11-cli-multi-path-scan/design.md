## Context

Current state, verified against the code:

- `src/zeppelin/cli.py:127` — `scan` declares
  `@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path), metavar="PATH")`.
  A single `Path` then flows into: the `--changed-since` preflight
  (`path.is_file()` rejection, `git_toplevel(path)` equality check),
  `gitutil.changed_files(path, changed_since)`, `find_project_root(path)` →
  `load_config(config_root, ...)`, `scanner.scan(path, project_root=config_root,
  changed_files=diff_files)`, and `build_result_json(result, scan_root=path, ...)`.
- `src/zeppelin/scanner.py:110` — `Scanner.scan(root, *, project_root=None,
  progress_callback=None, changed_files=None)`. Three scope modes already exist:
  full walk (`_discover_files(root)`), single-file mode (`root.is_file()` → root
  becomes `project_root` or the file's parent, `files = [file.relative_to(root)]`,
  **no exclude filtering**), and `changed_files` mode (root stays the repo root,
  supplied repo-relative paths filtered through excludes and `is_file()`, then
  `sorted()`). `explicit_file_set = single_file_mode or changed_files is not None`
  gates the discovery bypass and the missing-file cache-eviction skip.
- `src/zeppelin/config.py:184` — `find_project_root(target)` returns the target
  unchanged when it is a directory; for a file it walks up from the parent
  looking for `.zeppelin.toml` / `.zeppelin-allow` / `.zeppelin-cache.json` and
  falls back to the file's parent. Git is never consulted.
- The cache file is `root / CACHE_FILENAME`; the allow-list is loaded by walking
  `root`; `ScanContext.root` is one path; `Finding.file_path` is relative to
  `root`. Everything downstream assumes a single root.
- `gitleaks` runs `gitleaks detect --source <root>` over the whole tree and then
  filters its output down to `context.files` (`gitleaks.py:335`), treating an
  empty `context.files` as "nothing in scope". So a constrained file set already
  constrains the one whole-repo plugin correctly — **no plugin changes are
  needed for this feature.**
- `Scanner.scan()` callers: `cli.py:377` (scan), `cli.py:992` (baseline, bare
  `scan(path)`), `cli.py:1190` (clean, bare `scan(root)`),
  `tui/screens.py:399` and `:2738` (bare `scan(self.scan_path,
  progress_callback=...)`).

## Goals / Non-Goals

**Goals**

- `zeppelin scan *.log` and `zeppelin scan src/ tests/ notes.md` work, in one
  process, with one plugin load, one cache, and one TLP verdict.
- The single-argument invocation is untouched — not "equivalent", *unreached*.
- A partial scan can never be mistaken for a full-repo verdict, by a human or
  by a machine consumer.
- One scan = one project. A verdict spanning two repositories is refused, not
  approximated.

**Non-Goals**

- Multi-path `baseline`, `clean`, `interactive`, or TUI (Decision 8).
- Per-path result breakdown, per-path exit codes, or any aggregation of
  multiple verdicts. One invocation still produces exactly one `ScanResult`.
- Intersecting `--changed-since` with a user path list (Decision 7).
- Changing the frame of a single-directory scan below the repo root
  (`zeppelin scan src/` still roots at `src/`) — Decision 4.
- A scope marker in `--format json` / `sarif` (Risks).

## Decisions

### Decision 1: the scan root is the nearest common project root, then the common ancestor

New public helper in `src/zeppelin/config.py`, next to `find_project_root`:

```python
def resolve_scan_root(paths: Sequence[Path]) -> Path: ...
```

Algorithm:

1. **Anchor each path.** `anchor = p.resolve() if p.resolve().is_dir() else p.resolve().parent`.
2. **Walk each anchor up** for the existing `PROJECT_ROOT_MARKERS`
   (`.zeppelin.toml`, `.zeppelin-allow`, `.zeppelin-cache.json`), inclusive of
   the anchor itself, yielding the nearest marker directory or `None`.
3. **Refuse a split frame.** If that set contains more than one distinct value —
   two marker directories, or a marker directory plus a `None` — raise
   `MultiRootError`, which the CLI turns into a usage error naming the
   conflicting roots.
4. **One marker directory `M` → root is `M`.** `M` is an ancestor-or-self of
   every anchor by construction, so it contains every target.
5. **All `None` → root is `os.path.commonpath(anchors)`.** Additionally, if git
   is available and `git_toplevel()` disagrees across the anchors, raise
   `MultiRootError` — this catches two marker-less git repos, which step 3
   cannot see.

**The helper deliberately does not call `find_project_root` per path.**
`find_project_root` short-circuits on directories — `if not
scan_target.is_file(): return scan_target` (`config.py:194`) — so only *file*
targets ever walk up for markers. Reusing it per path, or applying it to the
common ancestor, produces two distinct bugs:

- `resolve(commonpath(...))` → `find_project_root` — for
  `zeppelin scan logs/a.log logs/b.log` the common ancestor is `logs/`, a
  directory, so the walk-up never happens and the root stays `logs/`. Yet
  today's `zeppelin scan logs/a.log` walks up from `logs/` to the repo root.
  Adding a second path to a working invocation would silently re-frame it.
- `find_project_root` per path, then compare — for
  `zeppelin scan src/ notes.md` the directory `src/` yields `src/` (no walk-up)
  while the file `notes.md` yields the repo root. The roots appear to disagree
  and a naive implementation either raises a bogus cross-project error or picks
  one arbitrarily.

Anchoring first and then walking up *inclusive of the anchor* removes the
file/directory asymmetry: `src/` and `notes.md` both resolve to the repo root
and agree. This gives the helper a property worth testing directly:

> **Equivalence property.** For any target in the list, the resolved multi-path
> root is the same directory `find_project_root` would return for a single-file
> scan of that target (or, for a directory target, for a single-file scan of any
> file inside it).

The single-*directory* argument case keeps `find_project_root`'s short-circuit
untouched, because a one-argument invocation never reaches this helper at all
(Decision 4): `zeppelin scan src/` still roots at `src/` exactly as today.

Why the nearest *marker* root and not the bare common ancestor: the common
ancestor of `src/a.py` and `src/b/c.py` is `src/`, and rooting there puts
`.zeppelin-cache.json` inside `src/`, makes `Finding.file_path` relative to
`src/`, and hides the repo-root `.zeppelin-allow` from allow-list resolution.
Every allow entry a user accepted via `zeppelin interactive` would silently stop
applying, and every accepted finding would come back as noise — the exact
trust-erosion this tool cannot afford. Walking up to the marker root keeps
findings, allow entries, cache entries, and `result-json` git provenance in the
same frame as a full-repo scan. The scope stays exactly the named targets; only
the *frame* widens.

Why marker walk-up and not `git rev-parse --show-toplevel` as the root: today
`find_project_root` never consults git, and a marker-less file scan roots at the
file's parent. Using git here would silently move the root (and the cache file)
for one class of repository and not another. Git earns exactly one job — conflict
detection — where its fail-soft `None` is harmless.

### Decision 2: cross-project paths are a usage error, not a widened root

`zeppelin scan /work/repo-a/x.py /work/repo-b/y.py` is refused with exit 2
before any scanning:

```
Error: paths belong to different Zeppelin projects (/work/repo-a, /work/repo-b);
scan them separately.
```

The alternative — root at `/work` and scan both — breaks four contracts at once:

1. **One verdict, two repositories.** `ScanResult.tlp_level` and the process
   exit code are a statement about *a* repository. RED over a two-repo union
   tells a CI gate nothing actionable.
2. **Allow-list frame.** `apply_allow_list` walks the root, so both repos'
   `.zeppelin-allow` files load into one namespace and each repo's accepted
   matches start suppressing the other's findings. That is a false-negative
   mechanism created purely by argument shape.
3. **Cache side effect.** `root / .zeppelin-cache.json` would be written to a
   directory the user never named — potentially `$HOME` or `/`.
4. **Lost provenance.** `build_result_json` calls `inspect_git(scan_root)`; an
   ancestor of two repos is not a working tree, so `repo` / `ref` / `sha` come
   back empty and the artifact becomes unattributable — indistinguishable from
   "not scanned" on the central dashboard.

Exit code 2 via `click.UsageError`, not 255. The split here: Click usage errors
(exit 2) cover malformed *argument combinations*, which is what this is and what
`--changed-since --no-cache` already is; 255 covers environment and IO failures
discovered at runtime (`--summary-json-out` to an unwritable path, an
unresolvable base ref). Exit 2 also means RED, which is a known wart of the
existing convention — accepted here because a usage error prints `Usage:` and no
findings table, so no human misreads it, and any CI gate failing a malformed
invocation is the correct outcome.

### Decision 3: extend the explicit-file-set path with a new `targets` parameter — do not generalise `changed_files`

```python
def scan(
    self,
    root: Path,
    *,
    project_root: Path | None = None,
    progress_callback: Callable[[str], None] | None = None,
    changed_files: list[Path] | None = None,
    targets: list[Path] | None = None,      # NEW
) -> ScanResult: ...
```

`targets` carries user-named files and directories (absolute, or relative to
`root`; every element must be inside `root` — a `ValueError` otherwise, since
the CLI guarantees it by construction). Expansion:

- every target that is a **regular file** → added to the set directly, **no
  exclude filtering**;
- every target that is a **directory** → `_discover_files(root, start=target)`,
  excludes and subtree pruning applied;
- the scan set is `sorted(named_files | walked_files)`.

`targets` is mutually exclusive with `changed_files` and with `root.is_file()`
(`ValueError` for both). It joins `explicit_file_set`, inheriting the discovery
bypass and the eviction skip.

**Rejected: a loop over paths merging N `ScanResult`s.** N plugin loads (the
spaCy model alone is seconds), N cache reads and writes to the same file, N sets
of `plugins_ran` / `plugins_skipped` / `plugin_errors` / `timings` to reconcile,
and a TLP aggregation rule that does not exist anywhere in the specs. Worse, it
breaks cross-plugin dedup and co-occurrence boosting across path boundaries. The
pipeline is built around "one root, one file list" — feeding it a bigger file
list is the change that fits.

**Rejected: renaming/generalising `changed_files` into one caller-supplied file
set.** They differ on exactly the semantics that matters: a machine-derived set
(git diff) must have excludes applied — `changed-since-flag` and
`changed-file-set-mode` both mandate it — while a human-named file must not, or
`zeppelin scan node_modules/vendored.js` silently scans zero files and reports
GREEN. Collapsing them forces a choice between breaking the diff spec and
shipping a false-GREEN path. Two parameters with one shared expansion point and
one shared `explicit_file_set` flag is the honest model. `changed_files` keeps
its name, its signature position, and its spec; no existing caller changes.

**Backwards-compat risk to `Scanner.scan()` callers: none.** `targets` is
keyword-only with a `None` default, and every call site in the tree
(`tui/screens.py:399`, `:2738`, `cli.py:992` in `baseline`, `cli.py:1190` in
`clean`) passes positional `root` plus keywords that are untouched. No rename,
no reordering, no deprecation shim — an external library caller of
`Scanner.scan()` is unaffected too, which is why renaming `changed_files` was
not worth its churn.

### Decision 4: the single-argument case is unreachable from the new code, not merely unchanged

After Click parses `paths`, the CLI normalises: resolve each, drop exact
duplicates keeping first occurrence, and default to `(Path("."),)` when empty
(`nargs=-1` cannot carry a Click `default`). Then:

| Normalised list | Path taken |
|---|---|
| exactly one entry, a directory | `find_project_root(p)`; `scan(p, project_root=config_root)` — **`targets=None`** |
| exactly one entry, a file | `find_project_root(p)`; `scan(p, project_root=config_root)` — existing single-file mode, `targets=None` |
| two or more entries | `resolve_scan_root(paths)`; `scan(root, project_root=root, targets=paths)` |

So `zeppelin scan`, `zeppelin scan .`, and `zeppelin scan repo/` produce the
identical call the code makes today: full `os.walk`, `discovery` phase timing,
`"Discovering files..."` progress message, missing-file cache eviction, and
`--changed-since` eligibility. Duplicate-collapsing before the branch means
`zeppelin scan . .` also lands on the legacy path.

This matters beyond tidiness: routing a single directory through `targets` would
skip cache eviction, so deleted files' entries would accumulate in
`.zeppelin-cache.json` forever on the most common invocation in the product. The
arity branch is the guard against that.

**What the freeze covers, precisely.** It covers the *scan* path: root
resolution, the file set, exclude application, the cache file location and
eviction, discovery, and the phase timings. It does **not** cover the two
CLI-side scope *annotations* — the `scan_mode` value and the terminal banner —
which Decision 10 re-keys to repository coverage. Under that rule a single-file
argument, and a single-directory argument below the repository root, both become
`"partial"` and both gain a banner, because neither ever was a full-repo
inventory. That is a deliberate, narrow behaviour change to existing
invocations, called out here rather than smuggled in; nothing about *how* those
files are scanned changes. `zeppelin scan` and `zeppelin scan .` from a
repository root are untouched on every axis, and that is the invocation CI uses.

Accepted inconsistency: `zeppelin scan src/` roots at `src/` while
`zeppelin scan src/ tests/` roots at the repo root. Re-rooting the one-argument
case would relocate existing cache files and re-frame existing allow entries for
every user who scans a subdirectory — a breaking change that has nothing to do
with globbing. Documented, not fixed. It is a *frame* inconsistency only: both
invocations report their partial nature identically via `scan_mode` and the
banner, so neither can be mistaken for a repository inventory.

### Decision 5: named files bypass excludes; named directories are walked with excludes

A named file is an explicit instruction naming one object. An exclude glob is a
default-scope statement. When they conflict the instruction wins, because the
alternative is a scan that examines nothing and reports GREEN — the single
worst output this tool can produce. This also preserves today's single-file
behaviour exactly: `scan(file)` applies no exclude filter.

A named directory is a request to scan *its contents*, and "contents" has meant
"minus excludes" since the first release — `zeppelin scan .` on a repo with a
`.venv/` has never meant "scan the virtualenv".

Consequence accepted rather than carved out: `zeppelin scan .zeppelin-allow`
scans the allow file and surfaces its accepted match values as findings. Both
`.zeppelin-allow` and `.zeppelin-cache.json` are only in `DEFAULT_EXCLUDES`, so
naming one bypasses that. Any carve-out would be a path that silently skips a
file the user named, which is the failure mode this decision exists to remove.

### Decision 6: the union is a set, then sorted — overlap, duplicates, and order fall out for free

`sorted(named_files | walked_files)` gives:

- **Overlap** — `zeppelin scan . src/a.py`: both anchors resolve to the same
  project root, `walked(.)` already contains `src/a.py`, the set collapses it.
- **Nested directories** — `zeppelin scan . src/`: `walked(src/) ⊆ walked(.)`,
  collapsed.
- **Duplicates** — `zeppelin scan a.py a.py`: collapsed at normalisation, and
  again by the set.
- **Ordering** — `sorted()` is what `_discover_files` already returns, so
  argument order cannot change the file list, the plugin execution order over
  files, dedup outcomes, or output ordering. `zeppelin scan b/ a/` and
  `zeppelin scan a/ b/` produce byte-identical results.

No path-containment arithmetic is needed anywhere. The one case worth naming:
`zeppelin scan dir/ dir/excluded.py` where `excluded.py` matches an exclude
pattern — the named file is in `named_files` and therefore scanned, while the
walk of `dir/` drops it. Decision 5's rule wins at file granularity with no
special case.

### Decision 7: flag interactions

| Flag / surface | Behaviour with N ≥ 2 paths |
|---|---|
| `--changed-since REF` | Usage error (exit 2): requires exactly one path argument, the repository root. The changed-file set *is* the scope; intersecting it with a user path list is a second scope mechanism with no defined semantics, and the existing spec already restricts the target to the repo root. Kept out deliberately. |
| `--exclude PATTERN`, `--no-default-excludes` | Apply to directory walks only (Decision 5). |
| Cache (`auto` / `read-only` / `off` / `refresh`) | All modes work unchanged. The cache file is `resolved_root / .zeppelin-cache.json` — normally the repo-root cache a full scan uses, so a multi-path scan warms and consumes the same entries. Not forced off (unlike diff mode): entries are keyed on `(file_content_sha256, plugin_version)`, so a partial-scope write can never poison a later full scan. Missing-file eviction is skipped (Decision 3 / `pipeline-cache/eviction`). |
| `--format result-json`, `--summary-json-out` | Allowed. `build_result_json(scan_root=resolved_root)` — the frame, not the argument list — so `repo` / `ref` / `sha` provenance is identical to a full scan. `scan_mode` is `"partial"` and `base_ref` is absent. Not refused: `zeppelin scan src/ tests/ --summary-json-out` is a legitimate CI shape, and `scan_mode` is the mechanism the schema already provides for exactly this. |
| `--format json`, `--format sarif` | Unchanged. Finding paths are relative to the resolved root, which for a multi-path scan inside a project is the project root. |
| `scanned_file_count` | The size of the final scan set — files actually examined, after excludes and the `S_ISREG` filter. Same meaning as every other mode. |
| Terminal banner | New partial-scan banner (Decision 9). The summary line itself is unchanged and does not enumerate the named paths — the banner carries the scope, the summary carries the verdict. |
| Progress callback / `discovery` phase timing | `"Discovering files..."` and the `discovery` phase entry are emitted iff at least one target is a directory. A pure file list (`*.log`) does no discovery, matching single-file and diff mode, which have no `discovery` entry either. |

### Decision 8: scope is `scan` only

- **`baseline`** — writes `.zeppelin-allow` at `path.resolve()` and is
  explicitly an onboarding command that suppresses *every current finding* in
  one operation. A subset baseline is a half-onboarded repo with no record of
  which half, and "which allow file" becomes ambiguous the moment the frame is
  an ancestor. Keeps `nargs=1`.
- **`clean`** — decides an allow entry is stale because the scan produced no
  matching finding. Under a subset scan every entry outside the subset looks
  stale, so multi-path turns `clean` into a mechanism for **deleting valid allow
  entries** and silently un-suppressing reviewed findings. It already guards
  this with `cleanup-stale-requires-trustworthy-scan`; multi-path would drive a
  truck through it. Keeps `nargs=1`, `file_okay=False`.
- **`interactive` / TUI** — an interactive review surface anchored on one repo,
  whose rescan and allow-writing flows assume one root and one `scan_path`.
  Nothing about the reported bug (shell globs in a terminal or CI step) applies
  to a TUI. Keeps one path.

If multi-path `clean` is ever wanted it needs its own change with its own
staleness rule, not a shared argument definition.

### Decision 9: one partial-scan banner, keyed on the same predicate as `scan_mode`

Rich and plain output print, before the findings table:

```
Partial scan — 12 files scanned from 3 named paths; this is NOT a full-repo scan.
```

and for an empty set (`zeppelin scan empty/ alsoempty/`):

```
Partial scan — 0 files scanned from 2 named paths; this is NOT a full-repo scan.
```

One shared helper (`_partial_banner_text`) so the two renderers cannot drift,
exactly as `_diff_banner_text` already does. Reporting both numbers lets the
user see "3 paths → 12 files" and immediately notice a glob that matched less
than they thought.

**The banner fires exactly when `scan_mode` would be `"partial"`** (Decision
10) — not on an arity test of its own. Two independent definitions of "partial",
one for the human and one for the machine, is precisely the incoherence this
change exists to remove; a reviewer reading a CI log and a dashboard reading the
artifact must be told the same thing. So it also fires for the two pre-existing
subset shapes: a single-file scan, and a single-directory scan below the
repository root.

Cost, accepted: `zeppelin scan somefile.py` and `zeppelin scan src/` gain one
output line they do not have today, and output-pinning tests will need updating.
The line is true, it is one line, and the alternative is a banner whose absence
means nothing. The banner and the diff banner remain mutually exclusive, since
`--changed-since` requires a repository-root path.

### Decision 10: `scan_mode` means repository coverage — `"partial"` covers every subset shape

**The invariant.** `scan_mode: "full"` means, and only means: *this payload is
an authoritative inventory of the repository named by its own `repo` / `ref` /
`sha` fields.* Anything less is `"partial"` (or `"diff"` when the subset came
from `--changed-since`).

Derivation in the CLI, evaluated only when a payload is actually built:

| Condition | `scan_mode` |
|---|---|
| `--changed-since` | `"diff"` |
| file set supplied explicitly — multi-path `targets`, or a single-file scan | `"partial"` |
| full walk, but the scan root is below the git working-tree root | `"partial"` |
| full walk, and the scan root **is** the git working-tree root | `"full"` |
| full walk, and git identifies no working tree | `"full"` |

The last row is not a loophole: with no git, `inspect_git` leaves `repo` / `ref`
/ `sha` empty, so there is no repository claim to falsify. The check reuses
`gitutil.git_toplevel()`, which `--changed-since` already calls for its own root
validation, and it runs only when `--format result-json` or
`--summary-json-out` is in play.

**Why not keep `"full"` for subset scans.** Today `zeppelin scan src/
--format result-json` and `zeppelin scan one_file.py --format result-json` both
emit `scan_mode: "full"` with fully populated `repo` / `ref` / `sha` — a payload
that states "repository X is GREEN" on the evidence of one directory or one
file. The field's own documented purpose is defense-in-depth so a consumer
"can never mistake a partial result for an authoritative inventory", and on
those two paths it currently does the opposite: it actively asserts the thing
that is false. For a tool whose GREEN is the trigger for feeding a repo to an
LLM, a false inventory claim is the highest-cost defect class in the product,
and it is one predicate away from being correct.

**Why fix the pre-existing single-file and subdirectory cases here rather than
filing them.** Three subset shapes exist — single file, subdirectory,
multi-path — and this change introduces the third. Defining `"partial"` for the
new shape while leaving the two older ones claiming `"full"` would ship a field
whose value depends on which subset shape you happened to use, which is
unspecifiable and untestable as a contract. The spec sentence that makes the
field meaningful ("full means the whole repository") is the same sentence that
fixes the old shapes; there is no version of this change that defines `"partial"`
coherently and defers them. Filing them separately would also mean writing a
requirement I know to be wrong.

**What it costs downstream consumers of the enum: nothing.** Verified against
the specs and the tree:

- `openspec/specs/ci-result-collection/spec.md` — the collection workflow copies
  the artifact to `results/<repo>.json` and reads only `classification` and
  `scanned_at` (it writes `null` for both when a repo has no artifact). It never
  inspects `scan_mode`.
- `openspec/specs/ci-dashboard/spec.md` — no `scan_mode` reference at all, and
  it already requires the generator to "handle missing fields gracefully (for
  backwards compatibility with older `schema_version` values)", which is the
  house precedent for tolerating schema evolution at `schema_version` 1.
- `openspec/specs/ci-reusable-workflow/spec.md` — gates result-json *emission*
  (push and schedule only, never `pull_request`, per `result-json-output`)
  rather than reading `scan_mode`. Nothing in the fleet path can produce a
  non-`"full"` value anyway: CI always scans the checkout root with no path
  argument.
- A grep across `.py` / `.yml` / `.yaml` / `.md` finds no consumer of the value
  outside `result_json.py`, `cli.py`, and `tests/test_result_json.py`.

So the blast radius of the third value is the test suite and the docs. Any
future consumer that gates on `scan_mode == "full"` rejects an unrecognised
value, which is the fail-closed direction — the whole reason to put the
distinction in a field rather than a comment. `schema_version` stays 1,
following the `timing` / `plugins_skipped` / `active_by_trust` precedent, and
`base_ref` remains present only for `"diff"`.

## Risks / Trade-offs

- **A partial `result-json` reaching the central dashboard.** Mitigated by
  `scan_mode: "partial"` plus the existing upload gating. Residual risk: a
  consumer that ignores `scan_mode` entirely. That consumer is already broken
  for diff scans; this change does not make it worse.
- **`--format json` and `sarif` carry no scope marker.** A dashboard built on
  `--format json` cannot tell a partial scan from a full one. Not addressed
  here: those formats are finding-level reports for human and scripted review,
  not repository verdicts for aggregation, and `result-json` is the surface that
  exists for that job. If it becomes a real problem it is a small additive
  change to both schemas.
- **Argument-list limits.** A glob over a huge tree can exceed the OS `ARG_MAX`
  and fail in the shell before Zeppelin starts. Nothing Zeppelin can fix;
  document "name the directory instead" in the user manual. No artificial cap
  is imposed on the path count.
- **A path beginning with `-` is parsed as an option.** Inherent to Click and
  every POSIX CLI; `zeppelin scan -- -weird.log` works. Documentation, not code.
- **Allow-file discovery cost.** `apply_allow_list` walks the whole resolved
  root for `.zeppelin-allow` files even when three files are scanned, so a
  `zeppelin scan *.log` in a huge monorepo pays one tree walk. Correct (the
  allow entries must apply) and cheap relative to plugin execution; measured in
  task 5.2 rather than pre-optimised.
- **The one-argument frame inconsistency** (Decision 4) — accepted and
  documented.
- **Two existing invocation shapes change their reported scope.**
  `zeppelin scan somefile.py` and `zeppelin scan src/` (below the repo root) now
  report `scan_mode: "partial"` instead of `"full"` and print a banner line.
  This is the deliberate fix in Decision 10, but it *is* a behaviour change to
  invocations that work today, so it is recorded as a risk and not just a
  feature: a consumer that hard-asserts `scan_mode == "full"` on a
  subdirectory scan will start failing, and output-pinning tests for
  single-file scans will need updating. The CI path is unaffected, because the
  reusable workflow always scans the checkout root with no path argument.

## Migration Plan

No migration for the scan mechanics: `nargs=-1` only widens the accepted
argument set, so no previously valid invocation changes how it scans, what it
finds, or what it exits with.

Two reported-scope changes ship with it (Decision 10, and listed under Risks): a
single-file scan and a subdirectory scan now report `scan_mode: "partial"` and
print a partial-scan banner. Neither affects TLP, findings, or exit codes. The
release notes should call both out, since a hand-rolled pipeline that asserts
`scan_mode == "full"` on a subdirectory scan is the one plausible break — and
the assertion it makes was previously false, which is why it breaks.

## Open Questions

None blocking. Deferred, each worth its own issue:

1. A scope marker in `--format json` / `sarif` (see Risks).
2. Multi-path `clean`, which needs a scoped staleness rule first.
3. Whether `--format json` / `sarif` should also carry the repository-coverage
   verdict now that `result-json` states it precisely.
