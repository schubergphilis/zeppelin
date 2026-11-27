# Pipeline: Scanning

## Purpose

Orchestrates the full scan pipeline: file discovery, plugin loading, sequential plugin execution, and progress reporting. This is the entry point that connects configuration to detection — it determines which files are scanned, which plugins run, and how progress is communicated to the caller.

## Requirements

### Requirement: pipeline-overview

The system SHALL execute the pipeline in this order:

1. **File discovery** -- walk the scan root, apply exclude patterns (this spec: file-discovery)
2. **Plugin execution** -- load enabled plugins, execute sequentially, collect raw findings (this spec: plugin-loading, sequential-execution; cache: `pipeline-cache/spec.md`)
3. **Suppression-list separation** -- set aside the findings a plugin marked as suppressed by one of its suppression lists; they take part in no later stage and are added to the suppressed findings (`pipeline-classification/spec.md`: confidence-determines-trust)
4. **Exact-ID deduplication** -- collapse identical findings, keep highest confidence (`pipeline-deduplication/spec.md`)
5. **CSV column assignment** -- assign csv_column_index to findings in CSV files (`pipeline-deduplication/spec.md`)
6. **Cross-plugin deduplication** -- collapse same-location same-match findings across plugins (`pipeline-deduplication/spec.md`)
7. **Context confidence adjustment** -- structured lowering, file-type adjustment, co-occurrence boosting, test flagging (`pipeline-context-adjustment/spec.md`)
8. **Allow-list resolution** -- apply .zeppelin-allow entries and inline comments (`pipeline-allow-list/spec.md`)
9. **Confidence filtering** -- assign trust levels, split active vs suppressed (`pipeline-classification/spec.md`)
10. **TLP classification** -- compute repository TLP level from participating findings (`pipeline-classification/spec.md`)

The scanning pipeline executes a fixed sequence of stages. Each stage has a dedicated spec; this requirement documents the end-to-end order and links to those specs.

#### Scenario: full pipeline produces classified result

- GIVEN a scan root with files, plugins, and configuration
- WHEN the scan completes
- THEN the result contains a TLP level, active findings (with trust levels assigned), and suppressed findings

#### Scenario: a marked finding skips the later stages

- GIVEN a plugin returns a finding marked as suppressed by one of its suppression lists
- WHEN the scan completes
- THEN the finding is among the suppressed findings and was not deduplicated against, adjusted, allow-listed or classified

### Requirement: file-discovery

The system SHALL recursively discover all files under a discovery start
directory, which is the scan root for a full scan and MAY be a directory below
the scan root when the caller supplied explicit targets
(`explicit-target-set-mode`).

The system SHALL exclude files matching user-configured `exclude_paths` glob patterns.

The system SHALL exclude files matching built-in default patterns (.git/**, .venv/**, venv/**, node_modules/**, __pycache__/**) when `use_default_excludes` is True.

The default patterns SHALL NOT name `.zeppelin-allow` or `.zeppelin-cache.json`: a file with one of those names is left out by its content, not by its name (see `zeppelin-named-files`).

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

### Requirement: single-file-mode

The system SHALL detect when the scan target is a file (not a directory).

The system SHALL scan only the target file when in single-file mode.

The system SHALL use the provided `project_root` as the root when given, or the file's parent directory otherwise.

The system SHALL compute the file's path relative to the resolved root.

When the scan target is a single file, the scanner bypasses directory discovery and scans only that file.

#### Scenario: single file produces findings

- GIVEN a scan target that is a single file containing detectable content
- AND plugins that can detect the content
- WHEN the scan runs
- THEN findings are produced for that file only

### Requirement: plugin-loading

The system SHALL load only plugins listed in `plugins_enabled` when that configuration is set.

The system SHALL load all default-enabled plugins when `plugins_enabled` is not set.

The system SHALL skip plugins not found in the registry and log a warning.

The system SHALL configure each loaded plugin with its plugin-specific configuration.

The system SHALL produce no findings and return GREEN when no plugins are loaded.

The scanner loads plugins from the registry, respecting explicit selection and default-enabled status.

#### Scenario: explicit plugin list loads only named plugins

- GIVEN configuration with `plugins_enabled=["test_plugin"]`
- WHEN plugin loading runs
- THEN only the `test_plugin` plugin is loaded

#### Scenario: nonexistent plugin is skipped gracefully

- GIVEN configuration with `plugins_enabled=["nonexistent"]`
- WHEN plugin loading runs
- THEN no plugins are loaded
- AND the scan returns GREEN with zero findings

#### Scenario: no plugins loaded returns GREEN

- GIVEN configuration that results in zero loaded plugins
- WHEN the scan completes
- THEN the result TLP level is GREEN
- AND the total finding count is zero

### Requirement: sequential-execution

The system SHALL execute each loaded plugin in order against the scan context.

The system SHALL aggregate findings from all plugins into a single result.

The system SHALL catch and log exceptions from individual plugins without aborting the scan, with one exception: the system SHALL re-raise `FatalPluginError` (its subclasses `PluginInitError` and `PluginExecutionError`) so that it propagates out of `Scanner.scan()`. Under the fatal-plugin-error contract a configured plugin that cannot start or cannot complete must fail the scan loudly — swallowing the error in the per-plugin handler would silently degrade detection coverage.

Plugins execute sequentially and their findings are aggregated. Per-file runtime scan errors degrade quietly; a `FatalPluginError` (cannot-start or failed-to-complete) is fatal.

#### Scenario: full pipeline produces findings from plugins

- GIVEN a scan root with files containing detectable content
- AND configuration with `plugins_enabled=["test_plugin"]`
- WHEN the scan completes
- THEN the result contains findings from the test_plugin
- AND deduplication has been applied (duplicate findings removed)

#### Scenario: runtime plugin exception does not abort the scan

- GIVEN a plugin whose `scan()` raises a runtime exception
- AND another plugin that runs normally
- WHEN the scan completes
- THEN the result contains the healthy plugin's findings
- AND the failure is logged

#### Scenario: PluginInitError aborts the scan

- GIVEN a plugin whose `scan()` raises `PluginInitError`
- WHEN `Scanner.scan()` is called
- THEN `PluginInitError` propagates to the caller
- AND no scan result is produced

#### Scenario: PluginExecutionError aborts the scan

- GIVEN a plugin whose `scan()` raises `PluginExecutionError`
- WHEN `Scanner.scan()` is called
- THEN `PluginExecutionError` propagates to the caller
- AND no scan result is produced

### Requirement: progress-callback

The system SHALL accept an optional `progress_callback` parameter of type `Callable[[str], None]`.

The system SHALL invoke the callback with a string message at each major pipeline stage.

The system SHALL invoke the callback with "Discovering files..." at the start of file discovery, but only in directory scan mode (not single-file mode).

The system SHALL invoke the callback with "Loading plugins..." before plugin loading.

The system SHALL invoke the callback with "Running plugin: {name}" for each plugin execution.

The system SHALL invoke the callback with "Deduplicating..." before deduplication.

The system SHALL invoke the callback with "Adjusting confidence..." before context-aware confidence adjustment.

The system SHALL invoke the callback with "Checking allow-list..." before allow-list resolution.

The system SHALL invoke the callback with "Classifying..." before final classification.

The system SHALL NOT raise an error when `progress_callback` is None.

The system SHALL NOT raise an error when `progress_callback` is omitted.

The system SHALL pass only string arguments to the callback.

The scanner accepts an optional progress callback and invokes it at key pipeline stages.

#### Scenario: callback receives discovery message first

- GIVEN a progress callback function
- WHEN a directory scan runs
- THEN the first callback message is "Discovering files..."

#### Scenario: callback receives plugin name

- GIVEN a progress callback function and `plugins_enabled=["test_plugin"]`
- WHEN the scan runs
- THEN one callback message contains "test_plugin"

#### Scenario: callback receives classifying message

- GIVEN a progress callback function and at least one loaded plugin
- WHEN the scan completes
- THEN one callback message is "Classifying..."

#### Scenario: None callback does not raise

- GIVEN `progress_callback=None`
- WHEN the scan runs
- THEN no exception is raised

#### Scenario: omitted callback does not raise

- GIVEN the scan is called without a `progress_callback` argument
- WHEN the scan runs
- THEN no exception is raised

#### Scenario: all callback arguments are strings

- GIVEN a progress callback that records all arguments
- WHEN the scan runs
- THEN every recorded argument is a string

### Requirement: project-root-detection

The system SHALL return the directory itself when the scan target is a directory.

The system SHALL walk up from the file's parent directory looking for Zeppelin markers (.zeppelin.toml, .zeppelin-allow, .zeppelin-cache.json) when the scan target is a file.

The system SHALL return the first (closest) ancestor directory containing a marker.

The system SHALL fall back to the file's parent directory when no markers are found.

The system SHALL treat non-existent paths as directories.

The system determines the project root directory from the scan target, using marker file walk-up for file targets.

#### Scenario: directory returns itself

- GIVEN an existing directory path
- WHEN project root detection runs
- THEN the directory itself is returned

#### Scenario: file with cache marker finds project root

- GIVEN a file nested inside `project/a/b/file.txt`
- AND `.zeppelin-cache.json` exists in `project/`
- WHEN project root detection runs on the file
- THEN `project/` is returned

#### Scenario: file with allow marker finds project root

- GIVEN a file nested inside `project/a/b/file.txt`
- AND `.zeppelin-allow` exists in `project/`
- WHEN project root detection runs on the file
- THEN `project/` is returned

#### Scenario: closest marker wins

- GIVEN markers in both `project/` and `project/sub/`
- AND a file nested inside `project/sub/deep/file.txt`
- WHEN project root detection runs
- THEN `project/sub/` is returned (closest ancestor with marker)

#### Scenario: no markers falls back to parent

- GIVEN a file at `a/b/file.txt` with no markers in any ancestor
- WHEN project root detection runs
- THEN the file's direct parent `a/b/` is returned

#### Scenario: marker in same directory as file

- GIVEN `.zeppelin-allow` in the same directory as the file
- WHEN project root detection runs
- THEN that directory is returned

#### Scenario: relative file path resolves correctly

- GIVEN a relative file path `infra/main.tf`
- AND a marker in the current working directory
- WHEN project root detection runs
- THEN the current working directory is returned

#### Scenario: absolute file path resolves correctly

- GIVEN an absolute file path
- AND a marker in an ancestor directory
- WHEN project root detection runs
- THEN the ancestor with the marker is returned

#### Scenario: project root enables allow-list for single-file scan

- GIVEN a `.zeppelin-allow` file in `project/`
- AND a file at `project/infra/monitoring.tf`
- WHEN project root detection runs on the file
- THEN the result points to `project/` (where the allow-list lives)

### Requirement: plugin-run-metadata

The system SHALL record in `ScanResult.plugins_ran` the name of every plugin that executed, in execution order.

The system SHALL record in `ScanResult.plugins_skipped` every **default-enabled** plugin that is absent from the effective enabled set, with reason `"cli_flag"` when the name appears in `config.plugins_disabled_via_cli`, otherwise `"config"`.

The system SHALL record in `ScanResult.plugins_skipped` every name present in the effective enabled set but not found in the registry, with reason `"unknown"`. The existing warning log for unknown names is unchanged.

The system SHALL record in `ScanResult.plugins_skipped`, with reason `"unknown"`, every plugin module that failed to import — regardless of whether `plugins_enabled` is set, and regardless of whether that module's name appears in `plugins_enabled` at all. The recorded `name` is the module's filename. A module that fails to import never runs the code that would tell the registry its intended `default_enabled` value, so it cannot be treated as a normal opt-in absence and is reported unconditionally instead. A name already recorded by the two rules above SHALL NOT be recorded a second time.

The system SHALL NOT record opt-in plugins (`default_enabled=False`) that were simply never enabled — absence of an opt-in is not a degradation signal. This exclusion does not extend to a failed-import module: an opt-in plugin whose module fails to import is still recorded as `"unknown"`, because import failure is a broken state, not a normal opt-in absence.

`config.plugins_disabled_via_cli` is a programmatic-only `ZeppelinConfig` field (default empty list): it SHALL NOT be loadable from configuration files; the CLI populates it while applying `--disable-plugin` overrides, giving the scanner disable provenance without an API change.

#### Scenario: disabled default plugin is recorded with config reason

- GIVEN configuration with `plugins_enabled` set to a list that omits default-enabled plugin "presidio_pii"
- AND `plugins_disabled_via_cli` is empty
- WHEN the scan completes
- THEN `plugins_skipped` contains `("presidio_pii", "config")`
- AND "presidio_pii" is not in `plugins_ran`

#### Scenario: CLI-disabled plugin is recorded with cli_flag reason

- GIVEN configuration where "gitleaks" was removed from the enabled set and `plugins_disabled_via_cli` contains "gitleaks"
- WHEN the scan completes
- THEN `plugins_skipped` contains `("gitleaks", "cli_flag")`

#### Scenario: unknown plugin name is recorded

- GIVEN configuration with `plugins_enabled=["presidio-pii"]` (a typo for "presidio_pii")
- WHEN the scan completes
- THEN `plugins_skipped` contains `("presidio-pii", "unknown")`
- AND `plugins_skipped` also contains every default-enabled plugin absent from the enabled set, each with reason `"config"`

#### Scenario: nothing skipped on a default scan

- GIVEN configuration with `plugins_enabled` not set
- AND every plugin module imports successfully
- WHEN the scan completes
- THEN `plugins_skipped` is empty
- AND `plugins_ran` lists all default-enabled plugins in execution order

#### Scenario: a module that fails to import is recorded on the default path

- GIVEN configuration with `plugins_enabled` not set
- AND a default-enabled plugin's module raises an exception on import
- WHEN the scan completes
- THEN `plugins_skipped` contains an entry naming that module with reason `"unknown"`

#### Scenario: a module that fails to import is recorded even when not named in the enabled set

- GIVEN configuration with `plugins_enabled` set to a list that does not mention a plugin whose module fails to import
- WHEN the scan completes
- THEN `plugins_skipped` contains an entry naming that module with reason `"unknown"`

#### Scenario: a failed-import module named in the enabled set is recorded only once

- GIVEN configuration with `plugins_enabled` naming a plugin whose module fails to import
- WHEN the scan completes
- THEN `plugins_skipped` contains exactly one entry for that name, with reason `"unknown"`

### Requirement: plugin-error-recording

When the system catches a non-fatal exception from an individual plugin, it SHALL record a `PluginError` naming that plugin and the exception message in `ScanResult.plugin_errors`, in addition to logging it.

This does not change the catch-and-continue contract in `sequential-execution`: the scan still proceeds with the remaining plugins, and `FatalPluginError` still propagates. It makes an already-tolerated failure visible to callers, because a plugin that raised partway through contributes an unknown subset of its findings, and a caller that treats those findings as complete will draw wrong conclusions from their absence.

A plugin that raised SHALL remain in `plugins_ran` and SHALL NOT be added to `plugins_skipped`.

#### Scenario: non-fatal plugin exception is recorded

- GIVEN a configured plugin whose `scan()` raises a non-fatal exception
- WHEN the scan runs
- THEN `plugin_errors` contains an entry naming that plugin
- AND the scan completes with findings from the remaining plugins

#### Scenario: failing plugin still appears as run

- GIVEN a configured plugin whose `scan()` raises a non-fatal exception
- WHEN the scan runs
- THEN `plugins_ran` contains that plugin
- AND `plugins_skipped` does not contain that plugin

#### Scenario: successful scan records no errors

- GIVEN every configured plugin completes without raising
- WHEN the scan runs
- THEN `plugin_errors` is empty

#### Scenario: fatal plugin errors still propagate

- GIVEN a configured plugin raises `FatalPluginError`
- WHEN the scan runs
- THEN the error propagates out of the scan and is not recorded in `plugin_errors`

### Requirement: pre-dedup-finding-retention

The scan SHALL accept an opt-in request to retain the plugin-produced findings before cross-plugin deduplication, populating `ScanResult.pre_dedup_findings` when requested and leaving it empty otherwise.

Retention is opt-in rather than always-on because the retained list is a second copy of the entire finding set. Only allow-file cleanup needs it, and the TUI holds a `ScanResult` for a whole session.

The retained set SHALL be the findings as the plugins produced them — after the same-plugin deduplication that precedes the cross-plugin pass, and before cross-plugin deduplication, confidence adjustment, allow-list resolution, and confidence filtering.

One kind of plugin-produced finding SHALL NOT be retained: a finding that a suppression list suppressed (`confidence-determines-trust` in `pipeline-classification`). For allow-file cleanup a value such a list matches produces no finding, exactly as when the plugin discarded it, so an allow entry that covers only that value is stale as before.

#### Scenario: retention requested populates the field

- GIVEN two plugins report the same matched value at the same file and line with different rule identifiers
- WHEN a scan runs with pre-deduplication retention requested
- THEN `pre_dedup_findings` contains both findings
- AND `findings` contains only the higher-confidence one

#### Scenario: retention not requested leaves the field empty

- WHEN a scan runs without pre-deduplication retention requested
- THEN `pre_dedup_findings` is empty

#### Scenario: retention does not change the reported findings

- GIVEN any repository
- WHEN a scan runs with and without retention requested
- THEN `findings`, `suppressed`, and the TLP level are identical in both

#### Scenario: a finding suppressed by a suppression list is not retained

- GIVEN a plugin returns one finding marked as suppressed by a suppression list and one unmarked finding
- WHEN a scan runs with pre-deduplication retention requested
- THEN `pre_dedup_findings` contains the unmarked finding only
- AND the marked finding is in `suppressed`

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
target that is a symlink to a file, or is a symlink inside a project or reached
through one (the rule of `symlink-path-arguments` in `cli-interface`), SHALL
NOT be scanned and SHALL be reported as a warning. When targets were supplied
and every one of them is refused this way, the scan SHALL raise
`SymlinkRefusedError` instead of scanning nothing; when only some are refused,
the others are scanned.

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

### Requirement: undecodable-file-discovery

The system SHALL discover and scan a file whose name is not valid UTF-8, never skip it; its path is held as Python decodes it (surrogate escapes), see `undecodable-file-names` in `shared-data-models`. An exclude pattern SHALL exclude such a path when it matches either the path as held or its printable spelling, so a name copied from a report into `exclude_paths` takes effect. For every other path the two are the same string.

#### Scenario: file name that is not valid UTF-8 is scanned and excludable by its printable spelling

- GIVEN a scan root containing a file whose name is the bytes `schl\xfcssel.jks`
- WHEN file discovery runs
- THEN the file is in the file list
- AND with `exclude_paths=["schl\\xfcssel.jks"]` (the name as reports print it) it is excluded

### Requirement: symlinks-not-followed

The pipeline SHALL NOT follow or read any symbolic link inside the scanned tree, whether it points to a file or a directory, inside or outside the scan root. A link is skipped in every mode: discovery, `changed-file-set-mode` and `explicit-target-set-mode`. A file reached by a link that lies inside the tree is scanned under its real path only. Broken links, link loops and links to special files SHALL NOT fail the scan.

#### Rule: visibility

Each skipped link SHALL be logged at debug level (shown with `--verbose`) as `Skipping symbolic link: <path>`, the convention for other skipped files; nothing is added to default output. A link inside an excluded tree is not logged.

#### Rule: single-file scan root

A scan root reached only through symlinks outside every project SHALL be resolved and scanned as its real path. A scan root that is a symlink to a file, or is a symlink inside a project or reached through one (the rule of `symlink-path-arguments` in `cli-interface`), SHALL NOT be scanned: the scan SHALL raise `SymlinkRefusedError` (a `ValueError`) naming it, before any cache read or write or plugin load, and SHALL NOT return a result, because a GREEN result would claim a scan that never ran. The CLI reports it and exits 255; the terminal UI shows an error.

#### Known tradeoff: links created during the scan

The no-follow reader refuses a symlink in the last path component only (`O_NOFOLLOW`). A directory replaced by a symlink after discovery and before a read is not detected.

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

### Requirement: history-only-in-full-scans

The scanner SHALL pass the configured `scan_history` when it walked the scan root itself, and for a diff scan given its base ref, with `ScanContext.history_range` set to `<base>..HEAD`. A single-file or explicit-target scan, or a diff scan without a base, SHALL get `scan_history` False. Every scan SHALL pass its exclude patterns, defaults included, as `ScanContext.exclude_patterns`.

#### Scenario: full walk

- GIVEN `scan_history = true` and `exclude_paths = ["vendor/**"]`
- WHEN a directory is scanned without changed files or targets
- THEN plugins get scan_history True and exclude_patterns holding `vendor/**` and the default excludes

#### Scenario: diff, single-file and explicit-target scans

- GIVEN `scan_history = true`
- WHEN the scan is given a single file, explicit targets, or changed files without a base ref
- THEN plugins get scan_history False

#### Scenario: diff scan with a base ref

- GIVEN `scan_history = true`
- WHEN the scan is given changed files and the base ref `origin/main`
- THEN plugins get scan_history True and history_range `origin/main..HEAD`

### Requirement: zeppelin-named-files

When `use_default_excludes` is True, the system SHALL leave a file named `.zeppelin-allow` in any directory, or the `.zeppelin-cache.json` in the scan root, out of the scanned file set only when it is what its name says: an allow file (`allow-file-recognition` in `pipeline-allow-list`) or a valid cache (`cache-file-excluded` in `pipeline-cache`). A `.zeppelin-cache.json` in any other directory is not used by the scan and SHALL be scanned, valid cache or not. Any other file with one of those names SHALL be scanned as ordinary content. No other file name is treated this way; `.zeppelin.toml` is scanned in every directory.

#### Rule: where the rule applies

The rule SHALL apply to a full scan, to a directory named as a target (`explicit-target-set-mode`), and to the changed-file set of a diff scan (`changed-file-set-mode`). A file named as the scan target or as an explicit target SHALL be scanned whatever it holds, as for an exclude pattern. With `use_default_excludes` False the rule SHALL NOT apply and every such file is scanned. A user-configured `exclude_paths` pattern that matches such a file SHALL exclude it like any other file.

#### Rule: judged by content, only for these names

The decision SHALL be made from the bytes of the file, read without following a symlink, and SHALL be made only for files with one of the two names: no other file is read during discovery. A symlink with one of the names is not a regular file and is never scanned (`symlinks-not-followed`). A file that cannot be read SHALL be kept in the scanned file set.

#### Rule: history findings

A finding from git history (one with a commit) in a file with one of the two names SHALL be dropped only when the content of that file in that commit is what its name says. When that content cannot be read (git fails, the object is missing, the reported name lost bytes), the finding SHALL be kept. A finding in a `.zeppelin-cache.json` outside the scan root SHALL be kept.

#### Rule: cache file that is not a valid cache

When a file named `.zeppelin-cache.json` is scanned as ordinary content, the scan result SHALL carry the file with a reason in a few words (an older or a newer cache format, not a Zeppelin cache, entries this version of Zeppelin did not write, or, for a valid cache in another directory, that it is not at the scan root so this scan does not use it) and what happens next: for the cache at the scan root in a mode that writes the cache, that this scan rewrites it and that the findings in it are gone on the next scan; for the cache at the scan root in any other mode, to delete it; for a file in another directory, to delete it if it is a leftover of an earlier scan. `zeppelin scan` and `zeppelin baseline` SHALL print it as one line on stderr: `Warning: <path> is not a cache this scan uses, so it is scanned as an ordinary file: <reason>; <what happens next>`. No log line repeats it: the cache loader reports the same file at informational level (`cache-file-excluded`). The warning for an allow file is specified in `allow-file-recognition`.

#### Rule: no stale cached result

A file's place in or out of the scanned file set SHALL depend only on its current content, the Zeppelin version and, for a cache file, the plugins registered for the scan (`cache-entry-validation` checks a finding's metadata against what its plugin declares). The decision SHALL be made with the same registered plugins the scan runs with. A skipped file SHALL NOT be looked up in the scan cache, so a result stored while it was scanned is never replayed after it becomes an allow file or a valid cache.

#### Scenario: valid TOML that is not an allow file is scanned

- GIVEN `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines and no `allow` key
- WHEN a full scan runs
- THEN the credentials are reported in `sub/.zeppelin-allow`, exactly as for the same bytes in `sub/creds.toml`

#### Scenario: malformed allow file is scanned

- GIVEN `sub/.zeppelin-allow` that is not valid TOML and holds a credential
- WHEN a full scan runs
- THEN the credential is reported in `sub/.zeppelin-allow`

#### Scenario: allow file is not scanned

- GIVEN a root `.zeppelin-allow` and a `sub/.zeppelin-allow`, each an allow file whose entries hold match values, reasons and comments a detector would report
- WHEN a full scan runs
- THEN neither file is in the scanned file set and no finding references them

#### Scenario: file named like a cache that is not one is scanned

- GIVEN `sub/.zeppelin-cache.json` holding a JSON object with a credential, or text that is not JSON
- WHEN a full scan runs
- THEN the credential is reported in `sub/.zeppelin-cache.json`
- AND one warning names the file and says it is not a valid Zeppelin cache

#### Scenario: valid cache outside the scan root is scanned

- GIVEN `sub/.zeppelin-cache.json` left behind by an earlier `zeppelin scan sub/`, holding raw matches
- WHEN a full scan of the repository runs, with or without `--no-cache`
- THEN the raw matches are reported in `sub/.zeppelin-cache.json`
- AND one warning names the file, says it is not at the scan root so this scan does not use it, and says to delete it if it is a leftover of an earlier scan

#### Scenario: diff scan applies the rule

- GIVEN a diff scan whose changed files are a `.zeppelin-allow` that is an allow file and a `sub/.zeppelin-allow` that is not
- WHEN the scan runs
- THEN only `sub/.zeppelin-allow` is scanned

#### Scenario: named file is scanned whatever it holds

- GIVEN a `.zeppelin-allow` that is an allow file
- WHEN it is named as the scan target or as an explicit target
- THEN it is scanned

#### Scenario: default excludes off scans every such file

- GIVEN `use_default_excludes` False and a `.zeppelin-allow` that is an allow file
- WHEN a full scan runs
- THEN the file is in the scanned file set

#### Scenario: zeppelin.toml is scanned in any directory

- GIVEN a root `.zeppelin.toml` and a `sub/.zeppelin.toml`, each holding a credential
- WHEN a full scan runs
- THEN both credentials are reported

#### Scenario: file that stops being an allow file is scanned on the next run

- GIVEN a scan with the cache in `auto` mode that skipped `sub/.zeppelin-allow` as an allow file
- AND the file is then replaced by content that is not an allow file and holds a credential, and later restored
- WHEN the scan runs after each change
- THEN the credential is reported after the first change and no finding references the file after the second

#### Scenario: history finding judged by the content in its commit

- GIVEN a history finding in `sub/.zeppelin-allow` from a commit in which that file held credentials and no `allow` key
- AND a history finding in `.zeppelin-allow` from a commit in which that file was an allow file
- WHEN the scan runs with `scan_history`
- THEN the first finding is reported and the second is dropped

#### Scenario: history finding kept when the content cannot be read

- GIVEN a history finding in `sub/.zeppelin-cache.json` whose commit object git cannot read
- WHEN the scan runs with `scan_history`
- THEN the finding is reported
