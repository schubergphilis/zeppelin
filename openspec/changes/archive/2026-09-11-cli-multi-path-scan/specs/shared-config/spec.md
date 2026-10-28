## ADDED Requirements

### Requirement: multi-path-root-resolution

The system SHALL provide a scan-root resolution helper that, given two or more
scan target paths, returns the single directory that frames the whole scan —
the directory used for configuration loading, allow-list resolution, the cache
file location, and as the base for every reported finding path.

The helper SHALL resolve each target to an absolute path and derive an **anchor**
for it: the target itself when it is a directory, otherwise the target's parent
directory.

For each anchor, the helper SHALL determine the nearest Zeppelin project root by
walking up from the anchor — inclusive of the anchor itself — looking for the
same markers `project-root-detection` uses (`.zeppelin.toml`,
`.zeppelin-allow`, `.zeppelin-cache.json`), yielding that directory or nothing
when no marker exists in any ancestor.

**The helper SHALL NOT delegate to the single-target root detection of
`project-root-detection` per path, nor apply it to the common ancestor.** That
function returns a directory target unchanged without walking up, so only file
targets ever reach the marker search. Delegating to it would therefore produce
two defects:

- applied to the common ancestor, `logs/a.log` and `logs/b.log` would resolve to
  `logs/` — while a single-target scan of `logs/a.log` resolves to the project
  root, so adding a second path to a working invocation would silently re-frame
  its findings, its cache file, and which allow entries apply;
- applied per path, a directory target and a file target under the same project
  (`src/` and `notes.md`) would yield `src/` and the project root respectively,
  making a single-project invocation look like a cross-project conflict.

Anchoring first and walking up inclusive of the anchor removes the
file/directory asymmetry, giving the helper this property, which SHALL hold:

> For every target in the list, the resolved root is the same directory that
> single-target root detection returns for that target when it is a file, or for
> any file inside it when it is a directory.

Single-target root detection itself is unchanged, including its directory
short-circuit: a one-target invocation does not use this helper.

The helper SHALL then resolve the root as follows:

- When every anchor yields the same project root directory, that directory is
  the scan root. It is an ancestor-or-self of every anchor by construction, so
  it contains every target.
- When no anchor yields a project root, the scan root is the common ancestor
  directory of all anchors. Git SHALL NOT be used to select the root, matching
  `project-root-detection`, which roots a marker-less file scan at the file's
  parent rather than at the git working-tree root.

The helper SHALL raise a distinguishable error — which callers surface as a
usage error, never as a widened root — when the targets do not share one frame:

- two or more distinct project roots; or
- a mix of anchors that yield a project root and anchors that yield none, since
  the latter sit outside that project's tree; or
- no project root anywhere, but git is available and reports more than one
  distinct result across the anchors — **counting "no working tree" as a
  result**. Two distinct working-tree roots split the frame, and so does one
  working-tree root mixed with an anchor outside it: that anchor is no more
  inside the repository than a second repository would be. Git being
  unavailable, or reporting no working tree for *every* anchor, is a single
  distinct result and therefore remains fail-soft.

Widening the root to an ancestor of two projects is specifically prohibited: one
invocation yields one TLP verdict and one exit code, which say nothing useful
about a two-repository union; allow-list resolution walks the scan root, so each
project's accepted matches would start suppressing the other project's findings;
and the cache file would be written into a directory the user never named.

A single target SHALL continue to be resolved by `project-root-detection`
unchanged — this helper governs only invocations with two or more targets.

#### Scenario: files under one project root resolve to that root

- GIVEN a repository root containing `.zeppelin.toml`
- AND targets `src/a.py` and `tests/b.py` inside it
- WHEN the scan root is resolved
- THEN the repository root is returned

#### Scenario: directories under one project root resolve to that root

- GIVEN a repository root containing `.zeppelin-allow`
- AND targets `src/` and `tests/`
- WHEN the scan root is resolved
- THEN the repository root is returned, not `src/` or their common ancestor
  when that differs

#### Scenario: mixed directory and file targets under one project agree

- GIVEN a repository root containing `.zeppelin.toml`
- AND targets `src/` (a directory with no marker of its own) and `notes.md` at
  the repository root
- WHEN the scan root is resolved
- THEN the repository root is returned
- AND no cross-project error is raised, because both anchors walk up to the same
  marker directory

#### Scenario: files in a marker-less subdirectory resolve to the project root

- GIVEN a repository root containing `.zeppelin.toml` and a `logs/`
  subdirectory with no marker
- AND targets `logs/a.log` and `logs/b.log`
- WHEN the scan root is resolved
- THEN the repository root is returned, not `logs/`
- AND the result is the same directory a single-target scan of `logs/a.log`
  would resolve to

#### Scenario: anchor that already holds a marker resolves to itself

- GIVEN a directory containing `.zeppelin.toml`
- AND two file targets directly inside it
- WHEN the scan root is resolved
- THEN that directory is returned

#### Scenario: no markers anywhere falls back to the common ancestor

- GIVEN targets `/tmp/work/a.log` and `/tmp/work/sub/b.log` with no Zeppelin
  markers in any ancestor
- WHEN the scan root is resolved
- THEN `/tmp/work` is returned

#### Scenario: git is not used to widen a marker-less root

- GIVEN a git repository with no Zeppelin markers
- AND targets `sub/a.log` and `sub/b.log`
- WHEN the scan root is resolved
- THEN `sub` is returned, not the git working-tree root

#### Scenario: two project roots raise

- GIVEN targets inside two directories that each contain their own
  `.zeppelin.toml`
- WHEN the scan root is resolved
- THEN the helper raises with both project roots identified

#### Scenario: one target inside a project and one outside raises

- GIVEN one target inside a directory containing `.zeppelin.toml`
- AND one target with no Zeppelin marker in any ancestor
- WHEN the scan root is resolved
- THEN the helper raises rather than returning an ancestor of both

#### Scenario: two marker-less git working trees raise

- GIVEN targets inside two separate git working trees, neither containing a
  Zeppelin marker
- WHEN the scan root is resolved
- THEN the helper raises with both working-tree roots identified

#### Scenario: a marker-less git working tree mixed with a path outside it raises

- GIVEN one target inside a git working tree that contains no Zeppelin marker
- AND one target outside that working tree, with no Zeppelin marker and no
  working tree of its own
- WHEN the scan root is resolved
- THEN the helper raises with the working-tree root and the outside path
  identified
- AND it does not return the common ancestor of the two, which would place one
  TLP verdict, the cache file, and the reported finding paths in a frame that
  is neither the repository nor a working tree at all — leaving the
  `result-json` repository provenance empty

#### Scenario: distinct anchors inside one marker-less git working tree resolve

- GIVEN two targets in different subdirectories of the same git working tree,
  which contains no Zeppelin marker
- WHEN the scan root is resolved
- THEN their common ancestor is returned and no error is raised
