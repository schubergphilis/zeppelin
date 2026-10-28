# Design: surface-disabled-plugins-and-cache-refresh

## Context

An earlier change established strict-init: a configured plugin that cannot initialize raises `PluginInitError` and the scan aborts loudly. That killed the *silent init failure* root cause behind two previously reported gaps, leaving three gaps here:

1. A plugin disabled via `--disable-plugin` or config leaves no trace in scan output (remaining scope from the disabled-plugin-visibility report).
2. Poisoned/stale cache entries have no recovery path — `--no-cache` sets `cache_mode="off"`, which skips read *and* write, so bad entries are never overwritten (remaining scope from the cache-poisoning report).
3. Strict-init is specced only for `presidio_pii`; the scanner's `PluginInitError` re-raise is implemented but unspecced, and `pipeline-scanning`'s `sequential-execution` requirement still says all plugin exceptions are caught.

Current plumbing relevant to the design:

- `cli.py` merges `--enable-plugin`/`--disable-plugin` into `config.plugins_enabled` *before* constructing `Scanner` — the scanner cannot currently tell CLI-disabled from config-disabled.
- `scanner.py` loads plugins via `config.plugins_enabled` (or `registry.default_names` when unset) and silently skips names not in the registry (warning log only).
- Cache modes are `auto` / `read-only` / `off`, decided in `cli.py` and applied at three points in `scanner.py`: load (`!= "off"`), evict (`!= "off"`), save (`== "auto"`).
- `result_json.py` already receives the `ScanResult` plus a `plugins_enabled` list computed in `cli.py`.

## Goals / Non-Goals

**Goals:**

- A user can always tell, from any output surface, that a detector was configured off or did not run.
- A user can recover from a poisoned cache with one flag, without deleting files manually.
- The strict-init contract is normative for all plugins, not a presidio implementation detail.

**Non-Goals:**

- No detection-logic changes: no confidence, rule, or classification changes. Plugin-run metadata is diagnostic and MUST NOT affect TLP level, `active_findings`, or exit codes (same contract as `timings`).
- No runtime detection of contract-violating plugins (a plugin that fails init and returns `[]` is indistinguishable from one that ran and found nothing). The contract + authoring docs are the mitigation.
- No tracking of opt-in plugins (`default_enabled=False`) that were simply never enabled — absence of an opt-in is not a degradation signal.
- No persistent `refresh` config value — it is a one-shot recovery action; putting it in `.zeppelin.toml` would permanently defeat the cache.

## Decisions

### D1: `ScanResult.plugins_skipped` — name, shape, and what counts as skipped

`ScanResult` gains two diagnostic fields (defaults keep all existing constructors working):

```python
plugins_ran: list[str] = field(default_factory=list)      # execution order
plugins_skipped: list[PluginSkip] = field(default_factory=list)
```

`PluginSkip` is a small frozen dataclass: `name: str`, `reason: str` where reason is one of three machine-readable codes:

- `"cli_flag"` — removed from the effective set by `--disable-plugin`
- `"config"` — absent from `plugins_enabled` in `.zeppelin.toml` (repo or org) or TUI settings
- `"unknown"` — present in the effective enabled set but not found in the registry (typo'd name)

What counts as skipped: (a) every **default-enabled** plugin absent from the effective enabled set, and (b) every name **in** the effective set that the registry does not know. Case (b) goes beyond the disabled-plugin-visibility report's literal ask but is the same trap in disguise: `plugins_enabled = ["presidio-pii"]` (hyphen typo) silently runs zero NER detection today, with only a WARNING-level log nobody sees. Alternatives considered: a single `plugins_disabled` list (rejected — "disabled" doesn't describe the unknown-name case); a full per-plugin status enum like the original report's proposal (rejected — `OK/SKIPPED` was premised on the removed `_unavailable` flag, and "ran" is already expressed by `plugins_ran`).

### D2: Disable provenance flows through `ZeppelinConfig`, not a new Scanner parameter

The scanner cannot distinguish `cli_flag` from `config` because `cli.py` merges CLI overrides into `config.plugins_enabled` before the scanner sees it. Fix: `ZeppelinConfig` gains a programmatic-only field `plugins_disabled_via_cli: list[str]` (default empty, **not** loadable from TOML — `load_config` never sets it). `cli.py` populates it while applying `--disable-plugin`; the scanner labels a skipped plugin `cli_flag` if its name is in that list, else `config`.

Alternatives: passing a `disable_sources` dict to `Scanner.__init__` (rejected — widens the library API for a CLI concern); having `cli.py` mutate `result.plugins_skipped` after the scan to enrich reasons (rejected — two owners for one field, and library users would see different reasons than CLI users).

### D3: Cache mode `refresh` = load for retention, never serve hits, always save

Semantics: the cache file **is loaded**, every lookup is bypassed (treated as a miss), fresh results are stored per file, and the cache is saved after the scan.

Loading-then-ignoring (rather than starting from an empty cache) is deliberate: in single-file mode (`zeppelin scan path/to/file.py --refresh-cache`), starting empty and saving would clobber the cache entries of every *other* file in the repo. Loading first preserves them; `store-overwrites` replaces the scanned file's entries; eviction (full-directory scans only, unchanged) removes entries for deleted files. The three touch points in `scanner.py`:

| point | today | with refresh |
|---|---|---|
| load | `mode != "off"` | unchanged (`refresh` loads) |
| lookup | `mode != "off"` per plugin | also requires `mode != "refresh"` |
| save | `mode == "auto"` | `mode in ("auto", "refresh")` |

Alternative considered: skip the load entirely (pure "write-back" mode) — rejected for the single-file data-loss case above.

### D4: The three cache flags become mutually exclusive (UsageError)

`--no-cache`, `--cache-readonly`, `--refresh-cache`: any two together raise `click.UsageError` (exit 2). Today `--no-cache --cache-readonly` is accepted with silent `--no-cache` precedence; that combination is contradictory (one says "don't read", the other says "do read, don't write"), and extending silent precedence to a third flag makes the ambiguity worse. This is a minor behavior change for an already-meaningless combination — flagged in the spec delta. The `baseline` command keeps its hardcoded `cache_mode="off"` and gains no new flags.

### D5: One stderr warning line covers all non-TUI formats

When `result.plugins_skipped` is non-empty, the `scan` command writes a single line to **stderr** regardless of `--format`:

```
Warning: 1 plugin did not run: presidio_pii (disabled by --disable-plugin)
```

(reason rendered human-readable: `disabled by --disable-plugin` / `disabled by configuration` / `unknown plugin name`). Stderr keeps stdout-JSON parseable and gives one code path instead of per-format variants; it matches the existing precedent of allow-list parse-error warnings. The rich terminal output does not additionally embed the warning in its panel — one consistent channel beats two slightly different renderings.

### D6: result-json gains an additive `plugins_skipped` field; `plugins_ran` replaces the caller-computed list as the source of truth

`build_result_json` reads `result.plugins_ran` and `result.plugins_skipped` from the `ScanResult` it already receives; the payload gains `"plugins_skipped": [{"name": ..., "reason": ...}, ...]` (always present, `[]` when empty). The existing `plugins_enabled` and `plugin_versions` fields keep their names and meaning ("the plugins that actually ran") but are now sourced from `result.plugins_ran` instead of the separately-computed `plugins_enabled` parameter, which is removed — `cli.py` was deriving the same list a second time, and two derivations of "what ran" is exactly the class of drift this change exists to kill. `schema_version` stays 1: additive fields follow the `timing` / `active_by_trust` precedent. The findings-level `--format json` output is unchanged (it has no plugin metadata today; the stderr line from D5 covers it).

### D7: a fatal plugin-error family moves to `plugins/base.py`; scanner re-exports for compatibility

The fatal-error contract becomes part of the plugin system, so the exceptions belong in the plugin contract module, not the scanner. `plugins/base.py` defines a small family — `FatalPluginError` (base), `PluginInitError(FatalPluginError)` (the plugin cannot **start**), and `PluginExecutionError(FatalPluginError)` (the plugin **started but cannot complete** — external-tool timeout, error exit, crash). `scanner.py` imports and re-exports all three so existing `from zeppelin.scanner import PluginInitError` imports (CLI, TUI, presidio, tests) keep working, alongside `FatalPluginError` and `PluginExecutionError`. No circular import: `scanner` already imports from `plugins.base`, and `plugins/*` importing `plugins.base` is the normal direction (today `presidio_pii` importing from `zeppelin.scanner` is the smell this fixes).

Why a family and not just `PluginInitError`: "cannot start" and "failed to complete" are genuinely different failure modes with different operator guidance, and Zeppelin's composability principle means external-tool wrappers (gitleaks today, more later) will routinely hit the timeout/error-exit/crash cases. A shared base lets the scanner re-raise one type while plugins raise the precise one. The scanner re-raises `FatalPluginError`; the CLI/TUI catch `FatalPluginError` and render `e.plugin_name`. The sibling change `gitleaks-fail-loud` is the first consumer of `PluginExecutionError`; defining the family here (rather than there) keeps that change spec-disjoint from the plugin-system surface. Alternative considered — `PluginExecutionError(PluginInitError)` with no shared base (zero scanner change) — rejected: making an execution error a *subtype of* an init error is backwards and would mislead `except PluginInitError` call sites.

Spec-side: `shared-plugin-system` gains `fatal-plugin-error-contract` (cannot-start → `PluginInitError`, failed-to-complete → `PluginExecutionError`; returning `[]` from a plugin that did not actually run is a contract violation), and `pipeline-scanning`'s `sequential-execution` is amended: per-file/runtime exceptions are still caught and logged, any `FatalPluginError` propagates. This closes the gap where the implemented re-raise (since the strict-init change) contradicts the current spec text.

### D8: TUI banner is a single static line on the results screen

`ResultsScreen` already receives the `ScanResult`; when `plugins_skipped` is non-empty it renders one warning-styled line above the findings table: `⚠ 1 plugin did not run: presidio_pii (disabled by configuration)`. No new screen, no interaction — informational only. The TUI scan path sets reasons via `config` (the TUI has no `--disable-plugin` equivalent; settings-screen toggles land in config).

## Risks / Trade-offs

- [Warning fatigue: CI consumers that intentionally pass `--disable-plugin presidio_pii` (the composite scan action's `presidio=false` path) now see the stderr warning on every run] → Intended behavior — reduced coverage *should* be visible in CI logs. The line is single, stable, and on stderr, so it cannot break JSON consumers. Documented in the action's README section.
- [`plugins_disabled_via_cli` on `ZeppelinConfig` is programmatic-only state riding on a user-config object] → Narrow and documented: one field, never read from TOML, ignored by config serialization. The alternative (API change on `Scanner`) costs more.
- [Mutual-exclusion UsageError changes behavior for `--no-cache --cache-readonly`] → That combination was contradictory and silently resolved; failing loudly is strictly more honest. Called out in the spec delta and USERMANUAL.
- [`refresh` mode still loads a possibly-poisoned cache into memory] → Harmless: lookups are bypassed, so poisoned entries are never *served*; they are overwritten on store or evicted. Only entries for files that exist but are excluded from the current scan scope (e.g. new `--exclude`) survive a refresh — acceptable and consistent with `auto` mode's treatment of excluded files.
- [Third-party plugins that predate the strict-init contract can still poison the cache] → Cannot be detected at runtime (Non-Goal). Mitigation is the normative contract, authoring docs, and the `refresh` recovery path — the user is no longer stuck even when poisoning happens.
- [Removing the `plugins_enabled` parameter from `build_result_json` breaks any external caller of that function] → It is an internal helper (`result_json.py` is not documented public API); the CLI is its only caller in-tree.

## Migration Plan

Single PR, no data migration. Cache file format is unchanged (no cache version bump; `refresh` is a mode, not a schema change). `ScanResult` fields have defaults — library consumers constructing it are unaffected. No plugin `version` bumps: detection logic is untouched. Rollback = revert the PR; result-json consumers must tolerate the additive field per the existing schema evolution precedent.

## Open Questions

None — resolved during proposal review: reason codes are a closed set of three (extensible later if plugin-level enable/disable grows new sources), and `baseline` deliberately gets no `--refresh-cache` (it always runs uncached).
