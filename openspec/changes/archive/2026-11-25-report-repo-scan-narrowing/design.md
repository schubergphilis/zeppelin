# Design

## Context

See `proposal.md` for the motivation and the reproduction.

What exists today:

- Configuration is merged in layers: built-in defaults, the org layer (`--org-config`), the repository's `.zeppelin.toml`, command-line options. `load_inherited_config()` builds the first two; `load_config()` adds the repository layer. The merged `ZeppelinConfig` holds values, not which layer supplied them.
- Two places already ask "which layer did this". `org_scan_scope_risk()` tells `zeppelin clean` what the **org** layer narrowed for one invocation, from the raw files. `_config_to_toml_dict(config, schemas, inherited=...)` tells the settings screen which values belong to the **repository** layer, by comparing the merged configuration with the inherited one; it knows every merge kind (overriding values, additive lists, `plugins.enabled`, the "all detectors" `None`).
- A plugin that is switched off is reported: `ScanResult.plugins_skipped`, a warning on stderr, `plugins_skipped` in result-json, a banner in the TUI. The reason code `config` does not say which layer.
- The files-not-read report added `scan_coverage` to the machine outputs as the parent for statements about what a scan covered, a terminal line above the TLP line, and a TUI note.
- File discovery prunes a directory that an exclude pattern wholly covers and never looks inside it.
- The change `report-suppression-list-findings`, which this one builds on, makes a finding that a suppression list matches (gitleaks `suppress_placeholder_values`, `structured_pii` `false_positive_hints`) a suppressed finding, and `config.suppressing_option(finding)` names its option.

Constraints: no new required step and no output for a repository that narrows nothing; the result-json payload carries no repository content; the cache is untrusted input; `match_redacted` and `match_length` do not change.

## Goals / Non-Goals

**Goals:**

- One record per scan of what the repository layer narrowed, shown by every output.
- Every option is decided once, in one table, and a new option cannot slip through unreported.
- The same record with a cold and a warm cache, in every scan mode, and in a TUI session after a settings save.

**Non-Goals:**

- Forbidding, refusing or warning about any setting; changing an exit code or the TLP level.
- Reporting what the org layer or the command line narrowed (decision 1).
- Listing excluded files, exclude patterns, hints or any other configured value (decision 9).
- The dashboard page. `zeppelin clean` and `zeppelin baseline` do not print the report.
- Attributing a suppressed finding to the single list entry that matched it (decision 7).

## Decisions

### 1. The report covers the repository layer only

The issue is about the scanned repository's own file: it is the one layer that the party being scanned controls and the reader of the result does not. The org layer is the policy of whoever operates the fleet and reads the dashboard; result-json already records that it was loaded and at which commit (`org_config_loaded`, `org_config_ref`). A command-line option is the choice of whoever starts the scan, and in the central workflow that is the operator too: the reusable workflow does not pass caller arguments to `zeppelin scan`. `--disable-plugin` already has its warning and its `cli_flag` reason code.

*Alternative: one report with a section per layer.* Rejected for this change: it triples the surface for two layers the issue does not name, and the org analysis for `clean` answers a different question (what is true for this invocation only). `--exclude` on the command line therefore still leaves no trace in the result; that is recorded for the maintainer as a possible follow-up.

### 2. The baseline is what the repository inherits

"Above the defaults" is measured against the inherited configuration: built-in defaults plus the org layer. Without an org layer that is the built-in defaults, as the issue words it. With one, the question the reader has is "what did this repository change compared with what every repository gets", and only this baseline answers it both ways:

- the org raises `medium` to 0.7 and the repository sets nothing: the org's choice, not reported;
- the org sets 0.7 and the repository sets 0.65: the repository widened, not reported;
- the org sets 0.5 and the repository sets 0.6, the built-in default: the repository narrowed the scan the org asked for, reported.

*Alternative: the built-in defaults as a fixed baseline.* Rejected: it reports the second case and misses the third.

### 3. The record is made by `load_config`, from the existing layer comparison

`load_config` is the one place where the layers are apart. It keeps a copy of the inherited configuration before it applies the repository file and afterwards stores `ZeppelinConfig.repo_narrowing`, a frozen `RepoNarrowing`:

- `exclude_paths`: the repository's own patterns;
- `plugins_disabled`, `detectors_disabled`;
- `options`: the narrowing options (everything except `exclude_paths`, which depends on the scan).

`repo_scan_narrowing(config, inherited)` computes it. It calls `_config_to_toml_dict(config, schemas, inherited=inherited)` for the repository-layer values and classifies each against the inherited value with the direction table of decision 4. This reuses the comparison the settings save already depends on, so "the repository's own value" has one definition. It needs no raw TOML: the top-level hint shorthand has already been fanned out into the plugin lists, and a value equal to the inherited one is not a repository value.

The field is programmatic only, like `plugins_disabled_via_cli` and `repo_list_entries`: never read from TOML, empty for a configuration built in code, copied by `CommandLineOverrides.applied()`. Command-line options are applied after `load_config`, so they cannot enter it.

The settings screen edits the merged configuration in memory and hands it to the session after a save without reloading. `save_repo_config` already loads the inherited configuration, so it also returns the record of the saved layer (`RepoConfigSave.repo_narrowing`, next to `repo_list_entries`), and the screen adopts it before handing the configuration over.

The field does not take part in comparing two `ZeppelinConfig` objects: it is derived from the layers, and two configurations with the same values are the same configuration.

*Alternative: compute in the scanner from the files.* Rejected: the scanner gets a configuration, not the path it was loaded from (a single-file scan and a subdirectory scan load it from a project root above), and the TUI's configuration is not on disk in that form.

*Alternative: extend `org_scan_scope_risk`.* It stays as it is: it reads raw files to decide what the org layer set that the repository did not, for one `clean` run. The repository record is the mirror image and is needed on every scan.

### 4. One direction per option, in one table

`config.py` gets a table keyed by `(plugin, option)`, next to `_ADDITIVE_LIST_FIELDS` and `TRUSTED_LAYER_ONLY_OPTIONS`, and one for `[context_adjustment]`. The directions are the change codes of the spec, plus "never".

| Option | Can it reduce the result? | Reported how |
|---|---|---|
| `exclude_paths` | yes: files are not scanned | `files_excluded`; option `exclude_paths` (`added`) when a file counts or history was scanned (decision 6) |
| `[plugins] enabled` | yes, when it leaves out an inherited plugin | `plugins_disabled`; option `plugins.enabled` (`removed`) |
| `scan_history` | yes, when switched off against the inherited value | option, `disabled` |
| `use_default_excludes` | yes, when switched on against the inherited value | option, `enabled` |
| `cache` | yes, when it turns the cache on where the inherited value is `off`: a committed cache file is then replayed, and a cache can leave findings out | option, `enabled`; left out of a scan that ran without the cache |
| top-level `false_positive_hints` | yes | under the two plugin options it fills |
| `[thresholds] high`, `medium`, `low` | yes, when raised: findings become REVIEW, LOW or suppressed | option, `raised` |
| `[context_adjustment]` boosts and `boost_cap` (13 numbers) | yes, when lowered: less confidence added | option, `lowered` |
| `[context_adjustment] structured_lowering_factor`, `csv_lowering_factor` | yes, when lowered: confidence is multiplied by them | option, `lowered` |
| `[context_adjustment] structured_lowering_enabled` | yes, when switched on | option, `enabled` |
| `[context_adjustment] file_type_adjustment_enabled` | both ways: it switches the file-type boosts and the CSV lowering together | option, `changed` |
| `[context_adjustment] test_context_enabled` | no: it sets a display flag | not reported |
| `[tui]` | no: display only | not reported |
| `max_file_size` (six plugins) | yes, when lowered: files are not read | option, `lowered`; the files are in `files_not_read` |
| `enabled_detectors` (`infrastructure`, `regex_pii`, `secrets_regex`) | yes, when a detector is left out | `detectors_disabled`; option, `removed` |
| `gitleaks` `binary`, `extra_args` | not settable by a repository | not reported |
| `gitleaks` `timeout` | no: too short a time fails the scan | not reported |
| `gitleaks` `min_confidence` | yes, when lowered (it is a floor) | option, `lowered` |
| `gitleaks` `suppress_placeholder_values` | yes, when an entry is added | option, `added`; its findings in `findings_suppressed` (decision 7) |
| `infrastructure` `internal_domains` | yes, when an inherited domain is removed (the list replaces) | option, `removed` |
| `infrastructure` `flag_common_defaults`, `flag_well_known_dns` | yes, when switched off against the inherited value | option, `disabled` |
| `presidio_pii` `enabled_entities`, `languages` | yes, when an inherited entry is removed | option, `removed` |
| `presidio_pii` `ner_confidence_factor`, `single_name_penalty` | yes, when lowered (multipliers) | option, `lowered` |
| `presidio_pii` `min_score`, `hint_penalty_single`, `hint_penalty_multiple` | yes, when raised | option, `raised` |
| `presidio_pii` `technical_terms`, `false_positive_hints` | yes, when an entry is added: a confidence penalty | option, `added` |
| `presidio_pii` `technical_terms_exclude`, `false_positive_hints_exclude` | no: they remove penalties | not reported |
| `structured_pii` five `*_confidence` values, `sibling_boost_per_key`, `sibling_boost_cap` | yes, when lowered | option, `lowered` |
| `structured_pii` `pii_dataset_threshold` | no: it sets a display flag | not reported |
| `structured_pii` `false_positive_hints` | yes, when an entry is added | option, `added`; its findings in `findings_suppressed` (decision 7) |
| `test_plugin` `count` | yes, when a limit is set or lowered | option, `lowered` |

An option without an entry is reported as `changed` whenever the repository's value differs from the inherited one: over-reporting is the safe side. That holds for a plugin option, for a `[context_adjustment]` key and for a top-level key alike, so every table is explicit: the context-adjustment table names all of its fields, numbers included. A test walks the `config_schema()` of every built-in plugin, the fields of `ThresholdConfig` and `ContextAdjustmentConfig` and the managed top-level keys, and fails when one has no entry, so adding an option forces the decision.

Order. `plugins_disabled` is sorted by name. The detectors of a plugin keep the order of the `choices` of its schema option, whatever the order of the inherited list. `options` follows the order `plugins.enabled`, top-level keys, thresholds, context adjustment, plugin options by plugin name and schema order; the scan puts `exclude_paths` in front. Nothing is built from a set without sorting, so two runs give the same arrays.

Comparison rules: numbers by `<` and `>`; a limit set where the inherited value is `None` counts as `lowered`; lists as sets of their entries, compared exactly (a differently spelled entry counts as added, the safe side); an `enabled_detectors` of `None` is the plugin's full choice list. The legacy `gitleaks` key `confidence` has the direction of `min_confidence` and is recorded under the key the file uses, `plugins.gitleaks.confidence`, so the path points at a line of the file. Both sides of the comparison are the floor the plugin would read: `min_confidence`, else `confidence`, else the default. So an org layer that writes the legacy key and a repository that writes the new one are compared correctly too.

*Alternative: a `narrows` field on `ConfigOption`.* It would put the direction next to the option, but the direction is a statement about the scan result that the configuration module already makes for additive and trusted-only options, the three tables would then live in two places, and it changes the plugin interface for a classification only the core reads.

*Alternative: report every option the repository sets.* Rejected: a repository that turns on history scanning or adds an internal domain would be told it narrowed its scan.

### 5. Excluded files are counted during discovery, without reading them

The scanner splits the exclude patterns in effect into the repository's own (`config.repo_narrowing.exclude_paths`) and the rest (defaults, org, `--exclude`). The split is by source, not by text: the record keeps an own pattern as often as the repository's file lists it, and the rest is the configured list with each of those taken out once, plus the default excludes. A repository that copies `**/node_modules/**` into its own file, or a run that repeats a repository pattern with `--exclude`, therefore still has that pattern in the rest, and nothing is counted or walked for it. When there are no own patterns the walk is the one of today. Otherwise:

- a directory that the full set wholly excludes is pruned from the main walk as today; when the rest does not wholly exclude it, its subtree is enumerated by a second, counting walk (`os.scandir`, no `stat`, no open) that still prunes what the rest wholly excludes, so a `node_modules` or `.git` inside it is not entered;
- a file that the full set excludes is not returned, as today; when the rest does not exclude it and it is a regular file, its path goes into a set.

"The rest does not exclude this file" is asked once per excluded file, so it has to be cheap. A pattern can only match a path whose last segment matches the pattern's last segment that is not `**`: a trailing `**` that swallowed the file name would have matched the directory above, which the walk has already pruned. One regular expression built from those last segments rejects almost every file name; only a name that passes it gets the full pattern match. The start directory of an explicit-target walk and its parents are tested against the rest once, because the walk did not pass them. A test compares the count with the plain definition (full match against every pattern of the rest) on generated trees.

`files_excluded` is the size of that set, after removing the files the user named as targets and the files that are a real allow file or cache: a scan leaves those out for what they are (`OWN_FILES`), whatever the patterns say, so the repository's pattern changed nothing for them. Only a path with one of those two names is read for that. A set and not a counter because an explicit-target scan can walk overlapping directories. In a `changed_files` scan there is no walk, so the name test does not apply: each changed path that the patterns drop is matched against every pattern of the rest in full. They are few.

Cost. Nothing changes for a repository without own patterns, such as the private sample corpus. This repository has one (`tests/corpus/**`, 40 files), so its own scans now carry the line. For an own-excluded subtree the price is one directory enumeration and one name test per file, no `stat`, no open and no read; a plain enumeration of 33,000 files takes 40 ms on the development machine. Matching every counted file against every pattern of the rest instead costs about 40 µs per file with the current matcher (4 s for 100,000 files), which is why the name test exists. Measured with the implemented walk (best of five runs of `Scanner._discover_files` on the development machine):

| Tree | Walk today | Walk with the count |
|---|---|---|
| this repository: 491 files scanned, 40 under its own `tests/corpus/**` | 21.2 ms | 22.4 ms |
| private sample corpus: 37 files, no own patterns | 0.9 ms | 0.9 ms |
| generated tree: 201 files scanned, 100,000 under an own-excluded directory | 3.3 ms | 80.2 ms |

*Alternative: count pruned directories instead of files.* No walk at all, but "1 directory excluded" does not tell one file from a hundred thousand, and the reader of a dashboard needs the size next to the number of scanned files.

*Alternative: report only that `exclude_paths` is set.* A pattern for a build directory that does not exist in a fresh checkout is common and harmless; reporting it would put the line on every such repository.

### 6. Own patterns and git history

gitleaks filters history findings by the same patterns, and a path in history need not exist any more, so it cannot be counted as a file. When the repository has an own pattern that is not also in the rest and a plugin that scans history ran (`gitleaks`; the flag alone is not enough), `exclude_paths` is listed even with `files_excluded` 0. Otherwise a deleted file with a secret under an own pattern would again be hidden without a trace.

### 7. Findings suppressed by a list the repository extended

`findings_suppressed` counts the suppressed findings for which `suppressing_option()` names an option that is in the record's `options`: the repository added an entry to that list, and the plugin ran. A scan in which only inherited entries exist (the built-in placeholder list, an org hint) counts nothing and stays quiet, although its suppressed findings are listed as such.

The count does not single out the entry that matched: when the repository adds one hint next to five of the org, a finding matched by an org hint is counted too. Telling them apart would need the matching entry on the finding, which is repository content that must not travel with it. The count errs on the side of reporting.

### 8. The cache

Nothing changes in the cache, and no plugin version: no plugin returns anything different. Counts of excluded files come from discovery, options from the configuration, and a finding suppressed by a list is stored and replayed like any finding (first change), so a warm cache gives the same record.

### 9. Output shape

`ScanResult.narrowing` is a frozen `ScanNarrowing` (`files_excluded`, `plugins_disabled`, `detectors_disabled`, `findings_suppressed`, `options` of `NarrowedOption(option, change)`). The scanner builds it from `config.repo_narrowing` and the scan: it leaves out a plugin that ran after all (`--enable-plugin`), the options and detectors of a plugin that did not run, `plugins.enabled` when no plugin is left on the list, and `cache` when the scan ran without the cache (`--no-cache`, `--changed-since`).

`models.narrowing_summary()` turns it into the one object every machine output carries, `scan_coverage.narrowed_by_repo_config`:

```json
{
  "narrowed": true,
  "files_excluded": 12,
  "plugins_disabled": ["gitleaks"],
  "detectors_disabled": {"regex_pii": ["bsn", "iban"]},
  "findings_suppressed": 3,
  "options": [
    {"option": "exclude_paths", "change": "added"},
    {"option": "plugins.enabled", "change": "removed"},
    {"option": "thresholds.medium", "change": "raised"},
    {"option": "plugins.gitleaks.suppress_placeholder_values", "change": "added"},
    {"option": "plugins.regex_pii.enabled_detectors", "change": "removed"}
  ]
}
```

- **Names and counts only.** Plugin names are registry names, detector names are the choices of a schema, option paths are built from schema keys: Zeppelin's vocabulary, never text from the repository. No pattern, hint, placeholder value, number, path or match. A hint can be a customer name and a pattern is a path; the dashboard needs neither to show that and how a scan was narrowed, and whoever wants the values opens the committed file the option path points into.
- **The same object in `--format json` and result-json.** Unlike `files_not_read`, there is no local-only detail worth adding: a list of excluded files can be as large as the tree.
- **`narrowed`** repeats "`options` is not empty" so a consumer can filter without knowing the rule.
- **`options` is a list of objects**, so a later version can add a member without changing the type.
- **Enough for the dashboard:** a boolean to flag a repository, the excluded-file count to set against the scanned files, the names of what was switched off, and the option paths for a detail view.
- **SARIF** gets `scanCoverage.narrowedByRepoConfig` with camelCase members. The issue names the terminal, the two JSON outputs and the TUI; SARIF is added because a result format without the record would be the one place where narrowing still leaves no trace, and `scanCoverage` is already there.
- **`schema_version` stays 1**: the member is additive, as `files_not_read` was.

### 10. Terminal and TUI wording

One line, built by `models.format_narrowing()`, printed by the helper that both renderers share, above the files-not-read line:

`Scan narrowed by 4 settings of .zeppelin.toml: 12 files excluded, 1 plugin off, 2 detectors off, 3 findings suppressed (--verbose lists them)`

The number of settings comes first so that the line also reads when no part has a count (`Scan narrowed by 2 settings of .zeppelin.toml`), which is the case for thresholds and limits. `--verbose` replaces the hint by one line per option. The line is printed with `_print_line` / `Text(terminal_safe(...))` like its neighbour, although it holds only Zeppelin's own names.

Quiet means: no repository file, or a file whose values narrow nothing (a pattern that matches no file, a lowered threshold, `cache = "off"`), prints nothing.

The TUI results screen shows the sentence without the hint in a `Static` with id `scan-narrowing-note`, styled like the files-not-read note (muted, not the orange of a warning), between the skipped-plugins banner and that note.

### 11. Scan modes

The record describes the scan that ran. Full scan: the tree. `--changed-since`: the changed files the own patterns dropped; the other members do not depend on the mode. Two or more paths: files under the named directories, a named file is scanned as named and never counted. Single file: no file count. The no-plugins early return carries the record as well, since "every plugin switched off" is the strongest narrowing there is.

## Risks / Trade-offs

- [A large subtree under an own pattern is walked] → Enumeration only, no `stat` and no read; measured in task 3.4; unchanged for everyone without own patterns.
- [A future option is added without a direction] → It is reported as `changed`, and the schema test fails until it is classified.
- [`findings_suppressed` can include findings an inherited entry matched] → Stated in the spec and the manual; the alternative puts repository content on the finding.
- [The hint shorthand appears under two plugin option paths, not under the key the user wrote] → Documented next to the shorthand.
- [A configuration built in code reports nothing] → Intended: there is no repository layer; library users who load with `load_config` get the record.

## Migration Plan

No migration: the change adds output and reads nothing new. Rolling back removes the added member and the line.
