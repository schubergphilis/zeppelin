## Why

`zeppelin clean` removes duplicate, subsumed, invalid, and stale `.zeppelin-allow` entries, but only ever considers repo-level entries — an org-level entry that already covers a repo entry leaves that repo entry in place as dead weight. Org-level subsumption was deferred from the allow-file cleanup work (see `openspec/changes/archive/2026-08-24-allow-file-clean-command/proposal.md`, "Deferred to follow-ups") because deciding it safely needs configuration-layer provenance the config system does not carry.

## What Changes

- **New `--org-config <PATH>` option on `zeppelin clean`**, matching the option already on `scan`/`baseline`/`interactive`: a directory holding `.zeppelin.toml` and `.zeppelin-allow`.
- **Org entries become read-only candidate subsumers of repo entries.** When `--org-config` is supplied, an org-level allow entry can subsume a repo-level entry under the same structural predicate `cleanup-subsumption` already uses (same `rule_id`, org's `match` no narrower, org's effective scope a superset of the repo entry's). Org entries are never loaded as duplicates, never removed, never rewritten — only ever a subsumer source. The report names the covering org entry distinctly from a repo-subsumed removal.
- **Without `--org-config`, `clean` is unchanged** — this is additive; today's `cleanup-repo-scope-only` guarantee ("no repo entry is removed because of an org entry") continues to hold whenever the flag is absent.
- **A scoped stale-removal safety guard**, without building general config-layer provenance: if the org config's `.zeppelin.toml` sets `plugins.enabled` and the repo's own `.zeppelin.toml` does not independently set it, the plugins that setting drops are a property of this invocation, not the repository's committed configuration. `clean` treats those plugins' absence as anomalous (blocking stale removal, same bucket as a plugin that errored or was overridden) rather than as the repository's own steady state. This closes the exact hazard the issue names — deleting entries as stale under `--org-config` that a plain `zeppelin scan` would still need — without adding a general per-layer provenance mechanism to `config.py`.

Not breaking: no change to scan-time allow-list precedence or matching semantics, no new allow-file field, no change to `clean`'s behavior when `--org-config` is omitted.

## Capabilities

### Modified Capabilities
- `pipeline-allow-cleanup`: `cleanup-repo-scope-only` no longer unconditionally forbids org entries from acting as subsumers — that prohibition now holds only when `--org-config` is absent. `cleanup-stale-requires-trustworthy-scan` gains additional anomalous-absence conditions for plugins/paths/hint terms an org-supplied config layer narrows that the repo config does not independently carry. A new requirement covers org-entry subsumption itself: the predicate, read-only guarantee, and distinct reporting.
- `cli-interface`: the `clean` command gains `--org-config`, named alongside its existing `path`/`--dry-run`/cache-control options.
- `shared-config`: corrects `org-config-merge`'s merge-rule table and `layered-merge`'s "exclude paths are replaced not merged" scenario, both discovered while designing the stale-safety guard above — `exclude_paths` actually merges additively (matching `config.py`'s implementation, both across org/repo layers and against its own empty built-in default), not full-replace like `plugins_enabled`; the standing spec stated the wrong rule in two places. A documentation correction, not a behavior change: `config.py` is unmodified by this bullet.

## Impact

**Detection quality.** Org-subsumption removal is structural (same predicate as repo-subsumption), so it carries the same suppression-preservation guarantee: an entry is removed only when a retained entry (now possibly an org entry) already covers it. The only new false-negative surface is the stale-removal interaction with an org-narrowed `plugins.enabled`, which the scoped guard closes by refusing stale removal for the affected plugins' entries rather than silently deleting them.

**Components.** `src/zeppelin/allow_cleanup.py` (subsumption pass, stale-refusal classification), `src/zeppelin/cli.py` (`clean` command's new option), `src/zeppelin/allowlist.py` (reused, unmodified: `_load_org_allow_file`, `entry_covers`). No plugin is modified and no detection rule changes, so no plugin `version` bump is required.
