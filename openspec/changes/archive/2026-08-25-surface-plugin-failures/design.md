## Context

`_load_plugins()` in `scanner.py` has two branches: an explicit `plugins_enabled` list, and the default path (`registry.get_default()`) used whenever no list is configured. Only the explicit branch records `PluginSkip(reason="unknown")`, and even there only by comparing user-typed names against the registry — it has no way to see a plugin whose module never imported in the first place, because a class that fails to import never runs `registry.register()` and so never appears anywhere the registry can enumerate (`available`, `default_names`, `get(name)`). See proposal.md - Why.

`discover_plugins()` (`plugins/base.py`) already walks `zeppelin.plugins`' on-disk modules via `pkgutil.iter_modules` and swallows each import failure with a warning. That walk is the only place in the codebase that knows the full set of module names that *should* have registered, independent of whether they did.

Separately, `ScanResult.plugin_errors` exists (added for `zeppelin clean`'s evidence floor) but no CLI output surfaces it — `docs/design/ARCHITECTURE.md` already describes it as living "under the same contract as `timings` and `plugins_skipped`," which today only holds for internal wiring, not user-facing output.

## Goals / Non-Goals

**Goals:**
- A plugin module that fails to import is recorded as `PluginSkip(name=<module>, reason="unknown")` regardless of whether `plugins_enabled` is set.
- `scan` reports `plugin_errors` to the user: a stderr line and a `result-json` field, mirroring the existing `plugins_skipped` treatment.

**Non-Goals:**
- No change to `allow_cleanup.py`'s classification rules — `"unknown"` is already treated as anomalous.
- No change to which plugins load, their execution order, or `FatalPluginError` propagation.
- No attempt to recover the failed plugin's true `name` attribute or its intended `default_enabled` value — both are unreachable once import fails (see D2).

## Decisions

**D1 — Detect failed modules by set difference, not new mutable state.**
Add a `PluginRegistry` method that lists on-disk plugin module names (same `pkgutil.iter_modules` walk `discover_plugins()` already does, minus `base`) and subtracts `registry.available`. The result is exactly the modules that should have self-registered but didn't. This is computed on demand, not tracked as state written during `discover_plugins()`.
*Alternative considered*: have `discover_plugins()` record failures into a list as it goes. Rejected — `discover_plugins()` is documented "safe to call multiple times," and a failed import isn't cached in `sys.modules` the way a successful one is, so repeated calls would need explicit reset semantics to avoid accumulating stale entries. A stateless diff sidesteps that entirely and is cheap (one directory walk).

**D2 — Every unregistered module is reported as `"unknown"`, without trying to infer its intended `default_enabled`.**
Once a module fails to import, its `default_enabled` flag (a keyword argument to `registry.register()`, called from inside the module) is unreachable — there is no signal left to distinguish "would have been default-enabled" from "would have been opt-in." Report all of them as `"unknown"` skips uniformly.
*Alternative considered*: only record modules presumed default-enabled (matching the issue's literal suggestion). Rejected as unimplementable without importing the module, which is the very thing that's failing. The uniform approach is also the conservative one: `cleanup-stale-requires-trustworthy-scan` already treats any non-`"config"` reason as anomalous and refuses stale removal, so at worst an opt-in test/dev plugin's rare import failure makes one `clean` run slightly more cautious than strictly necessary — never less safe, consistent with "when in doubt, flag it."

**D3 — The reported name is the module's filename, which the diff assumes always equals the registered `.name`.**
`unregistered_modules` is `{on-disk module filenames} - {registry.available}` (registered `.name` values) — two different namespaces that only work as one diff because every existing plugin's filename already equals its `.name` (`gitleaks.py` → `"gitleaks"`, etc.). Accepted limitation, more severe than a cosmetic mislabel: if a future plugin's filename and `.name` ever diverged, that plugin would import and register successfully every time, yet its filename would *never* appear in `available` (which holds the `.name`, not the filename) — so it would be reported `PluginSkip(name=<filename>, reason="unknown")` on every single scan, permanently, not just when something else actually fails to import. Because `cleanup-stale-requires-trustworthy-scan` treats any `"unknown"` skip as anomalous, this would permanently block `zeppelin clean`'s stale-entry removal for the whole repository, not merely mislabel one plugin. Nothing in the codebase does this today, and nothing about this change makes a divergence more likely; enforcing the equality (e.g. an assertion in `register()`) is out of scope here — deferred, see the PR body.

**D4 — Both `_load_plugins()` branches merge in the unregistered-module set, deduplicated against names already flagged.**
The explicit-list branch already flags a listed-but-missing name as `"unknown"`; the unregistered-module set can overlap that (same plugin, same reason) when the failed module happens to be named in `plugins_enabled`. Subtract already-flagged names before merging so no plugin gets two `PluginSkip` entries with the same reason.

**D5 — `plugin_errors` reporting mirrors `plugins_skipped` exactly: one stderr warning line, one additive `result-json` field.**
`build_result_json` already has documented precedent for additive fields (`plugins_skipped`, `scan_mode`) that don't bump `SCHEMA_VERSION`; `plugin_errors` follows the same rule; the field is `[]` when empty.
*Alternative considered*: bump `schema_version` to 2. Rejected — the existing schema doc is explicit that additive fields keep `schema_version` at 1, and the dashboard consumer only needs to add handling for an optional key, not branch on version.

**D6 — Neither surface includes `PluginError.message`; both name the plugin only.**
`message` is `str(exc)` on whatever a plugin's `scan()` raised — free-form text that can embed a file path, a config value, or other content the exception happened to interpolate. `cli-interface`'s `output-formats` requirement already guarantees `result-json` carries "no matched text, no file paths, no line numbers" for the central dashboard; emitting `message` there would break that guarantee the first time an ordinary `FileNotFoundError`/`PermissionError` formats a real path into its text. The terminal stderr warning drops it too, for consistency with `skipped-plugins-warning`'s existing style (name plus a short controlled label, never raw text) — full detail remains available via the existing `logger.exception` call, unchanged by this design.
*Alternative considered*: include the exception's type name (e.g. `PermissionError`) without its message, as a bounded, non-free-form middle ground. Rejected for this change — it would mean adding a field to the existing `PluginError` dataclass (`shared-data-models`) beyond what's needed to close the issue; name-only is sufficient to turn "reported as clean" into "reported as not clean," which is the gap in scope.

**D1, addendum — the unregistered-module lookup is now `shared-plugin-system`'s `plugin-registry-unregistered-modules`, not an unspec'd internal helper.**
Every other `PluginRegistry` accessor (`available`, `default_names`, `get`, `get_default`, …) already has its own dedicated requirement in `shared-plugin-system`. The new method follows that precedent instead of being introduced as an implementation detail invisible to the spec tree.

## Risks / Trade-offs

- **[Risk]** Flagging every failed import as `"unknown"` could make `clean` over-cautious if a purely dev-only plugin module (e.g. a local scratch plugin someone is iterating on) fails to import in an unrelated way. → **Mitigation**: this only ever suppresses a *removal*, never a *finding* — the affected entries are simply retained for manual review, same as today's total-failure evidence floor. No detection behavior changes.
- **[Risk]** A plugin's module filename and `.name` attribute diverging in the future would make the reported skip name misleading. → **Mitigation**: documented as D3's accepted limitation; not worth a lookup table for a case that has never occurred.

## Migration Plan

No migration. Both changes are additive and backward compatible:
- `PluginSkip` entries only ever appear where none existed before (a strict information gain).
- `result-json`'s `plugin_errors` field is new and additive; `schema_version` is unchanged.
