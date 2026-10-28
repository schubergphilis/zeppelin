## Why

A default-enabled plugin that fails to import is currently invisible: it is absent from `plugins_ran`, `plugins_skipped`, and `plugin_errors` alike, so a scan silently runs fewer detectors than configured. `zeppelin clean`'s evidence floor (`cleanup-stale-requires-trustworthy-scan`) is designed to refuse stale-entry removal for an anomalously absent plugin, but only if that absence is actually recorded as a `PluginSkip(reason="unknown")` — today it is recorded only when `plugins_enabled` is an explicit list naming the plugin, not on the default path (`plugins_enabled is None`, the common case). Separately, `ScanResult.plugin_errors` (a plugin that raised mid-scan) is captured internally but never surfaced by the `scan` command, so a scan with a plugin error is reported to the user as clean.

## What Changes

- Widen unknown-plugin-skip recording in `scanner.py` so a default-enabled plugin missing from the registry is recorded as `PluginSkip(name, reason="unknown")` on both the default path and the explicit `plugins_enabled` path. `registry.default_names` is the source of truth for what should have registered.
- Surface `ScanResult.plugin_errors` from the `scan` CLI command: a stderr warning line analogous to the existing `plugins_skipped` warning, and inclusion in the `result-json` output format.
- No change to `allow_cleanup.py`'s classification logic — it already treats any non-`"config"` skip reason as anomalous and refuses stale removal; it just needs the skip to exist.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `pipeline-scanning`: `plugin-run-metadata` — unknown-reason recording no longer depends on which branch resolved the enabled plugin set; its "nothing skipped on a default scan" scenario needs a guard for this case.
- `shared-data-models`: `scan-result-plugin-run-metadata`'s `PluginSkip` definition — the `"unknown"` reason is currently described as "listed in the enabled set but not found in the registry", which excludes the default-path case.
- `cli-interface`: scan command output — add reporting of `plugin_errors` (stderr warning + `result-json` field), analogous to existing `plugins_skipped` reporting; widen the `"unknown"` reason's human-readable label since it now covers a failed import, not only a typo'd name.
- `pipeline-allow-cleanup`: `cleanup-stale-requires-trustworthy-scan` — the anomalous-absence bullet's phrasing widens to cover a failed-import module explicitly; no change to `allow_cleanup.py` itself, since the classification logic already treats any non-`"config"` skip reason as anomalous.
- `shared-plugin-system`: new `plugin-registry-unregistered-modules` requirement — the registry gains a way to expose module names that never registered, alongside its existing `plugin-registry-available`/`-default-names`/etc. requirements.

## Impact

- `src/zeppelin/scanner.py`: the two plugin-resolution branches (explicit `plugins_enabled` vs. `registry.get_default()`) unify their unknown-skip recording.
- `src/zeppelin/cli.py`: `scan` command gains a `plugin_errors` stderr warning and `result-json` field.
- No change to `src/zeppelin/allow_cleanup.py` or `src/zeppelin/plugins/base.py`'s import-failure warning. The TUI's plugin-skip banner is unchanged in logic, but its rendered text for reason `"unknown"` changes along with the shared label (see `models.py`'s `_SKIP_REASON_LABELS`, used by both the CLI stderr warning and `format_skipped_plugins`, which the TUI banner also calls).
- Detection quality: no detector's rules change. This is a visibility fix — it does not alter what any plugin flags, only whether a scan honestly reports which plugins actually ran. False-negative risk addressed: without this fix, `zeppelin clean` can misjudge a partially-broken scan as trustworthy and remove allow entries that still suppress live findings once the missing plugin is fixed.
