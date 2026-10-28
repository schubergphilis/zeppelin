# Proposal: surface-disabled-plugins-and-cache-refresh

## Why

The strict-init change closed the *silent init failure* halves of two previously reported gaps, but each left residue. The first: a plugin explicitly disabled via `--disable-plugin` or config leaves no trace in any output — a user reading a GREEN result cannot tell that a detection layer was off, which for a tool that gates AI-readiness is a false-negative trap. The second: poisoned or stale cache entries have no recovery path: `--no-cache` skips both cache *read and write*, so it can never overwrite bad entries; the only fix is manually deleting `.zeppelin-cache.json`. And the strict-init contract that prevents cache poisoning at the source is currently specced only for `presidio_pii` — any other plugin that swallows an init failure and returns `[]` can still poison the cache.

## What Changes

- **`ScanResult` carries structured plugin-run metadata**: which plugins ran, and which default-enabled plugins were disabled (with the disable source as the reason: CLI flag or config). Trust in a clean result requires knowing every configured detector actually ran.
- **Disabled plugins are surfaced on every output channel**:
  - `--format result-json`: additive `plugins_disabled` array of `{name, reason}` objects (empty list when nothing is disabled).
  - Terminal output (rich and plain/non-interactive): a one-line warning summary when any default-enabled plugin did not run, e.g. `⚠ 1 plugin disabled: presidio_pii (--disable-plugin)`.
  - TUI results screen: a single-line banner with the same content.
- **New cache mode `refresh`** (skip read, write back) and a `--refresh-cache` CLI flag: forces a full rescan *and* overwrites the cache, providing the recovery path for poisoned/stale entries. Mutually exclusive with `--no-cache` and `--cache-readonly`. Config-file `cache` values are unchanged (`refresh` is a one-shot recovery action, not a steady state).
- **Strict-init becomes a plugin-system contract, not a presidio detail**: `shared-plugin-system` gains a requirement that a plugin unable to initialize MUST raise `PluginInitError` rather than degrade to empty results; `pipeline-scanning` codifies that the scanner re-raises `PluginInitError` (closing the spec gap where `sequential-execution` says all plugin exceptions are caught — the implementation already re-raises, unspecced since the strict-init change).
- Plugin-authoring documentation (ARCHITECTURE.md) updated to state the strict-init contract; QUICKSTART/USERMANUAL updated for `--refresh-cache` and the disabled-plugin summary.

Non-goals: no detection-logic changes (no confidence, rule, or classification changes — TLP level is unaffected by plugin status metadata); no runtime detection of plugins that violate the strict-init contract (impossible to distinguish "failed init, returned []" from "ran, found nothing" generically — the contract plus authoring docs are the mitigation); no tracking of opt-in (`default_enabled=False`) plugins that simply were not enabled.

## Capabilities

### New Capabilities

None — all changes extend existing capabilities.

### Modified Capabilities

- `shared-data-models`: `ScanResult` gains plugin-run metadata fields (plugins that ran; disabled plugins with reasons). Diagnostic-only — must not affect classification or exit codes.
- `pipeline-scanning`: scanner populates the new `ScanResult` metadata from the effective plugin selection; `sequential-execution` amended so `PluginInitError` propagates instead of being caught and logged.
- `pipeline-cache`: `cache-modes` requirement gains mode `refresh` — ignore existing entries on read, write the rebuilt cache after the scan.
- `cli-interface`: `cache-control` gains `--refresh-cache` (with mutual-exclusion rules); `output-formats` gains the `plugins_disabled` field in result-json; `summary-output` gains the disabled-plugins warning line for terminal/plain output.
- `shared-plugin-system`: new `strict-init-contract` requirement — init failure MUST raise `PluginInitError`; returning `[]` from a plugin that did not actually run is a contract violation (cache-poisoning source).
- `tui`: results screen renders a banner when any default-enabled plugin was disabled for the scan.

## Impact

- **Code**: `src/zeppelin/models.py` (ScanResult fields), `src/zeppelin/scanner.py` (record effective/disabled plugin sets; `refresh` cache mode in load/save logic), `src/zeppelin/cli.py` (`--refresh-cache` flag, flag conflict handling, terminal summary line, pass disable-source info through), `src/zeppelin/result_json.py` (`plugins_disabled` field), `src/zeppelin/tui/screens.py` (ResultsScreen banner).
- **Specs**: deltas to the six capabilities above.
- **Docs**: ARCHITECTURE.md (plugin contract, ScanResult, result JSON schema), USERMANUAL.md (`--refresh-cache`, disabled-plugin summary), QUICKSTART.md (the `--disable-plugin presidio_pii` fast path now shows the warning it produces — reinforces that it is reduced coverage).
- **Compatibility**: result-json change is additive (`schema_version` stays 1, matching the precedent of `timing` and `active_by_trust`); `ScanResult` fields get defaults so existing constructors are unaffected; no plugin interface changes — `PluginInitError` already exists. The CI composite scan action (`.github/actions/scan/action.yml`) passes `--disable-plugin presidio_pii` when opted out; its scans will now emit the warning line — intended, no action change needed.
- **Closes**: the remaining scope of both previously reported gaps — surfacing disabled plugins, and a recovery path via `refresh` plus generic poisoning coverage via the strict-init contract and docs, with the documented limitation that non-raising third-party plugins cannot be detected at runtime.
