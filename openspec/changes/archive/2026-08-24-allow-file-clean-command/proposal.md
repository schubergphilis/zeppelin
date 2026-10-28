## Why

`.zeppelin-allow` files grow organically. Duplicates appear as different people allow the same finding, narrow path-scoped entries survive after a broader entry is added that already covers them, and entries linger for findings that no longer exist in the codebase. Nobody prunes them, because doing it by hand means reasoning about allow-list matching semantics across every directory-scoped allow file in the repo.

An overgrown allow file is a detection-quality problem, not just untidiness. Every stale or redundant entry is standing suppression that nobody has re-justified, and the larger the file the less likely anyone reads it before adding one more. `zeppelin clean` gives teams a way to keep suppression minimal and accurate.

## What Changes

- **New `zeppelin clean [PATH]` command.** Removes four classes of allow-file noise:
  - **Duplicates** — entries with identical `rule_id`, `match`, and `path` scope that are covered more than once.
  - **Subsumed entries** — a narrower entry whose findings are already fully covered by a broader repo-level entry.
  - **Stale entries** — entries that cover no finding in the current codebase. Requires a scan; uses the cache where valid.
  - **Invalid entries** — entries the allow-list engine already rejects, having no `reason` or neither `match` nor `path`. Beyond the three classes this change lists, added because such entries suppress nothing, so removing them cannot re-expose a finding, and because without a class of their own they would otherwise be swept up under the misleading label "stale".
- **`--dry-run`**: report what would be removed, write nothing.
- **One authoritative definition of entry coverage.** "Which findings does this entry cover?" is currently answered by two implementations that disagree: `allowlist._entry_matches` treats an absent or empty `match` as a wildcard over the entry's path scope, while `tui/allowlist_ops._entry_matches_finding` compares `match` for equality and so never matches a wildcard entry. Coverage becomes a single shared function with the scan-time semantics, used by the scanner, the TUI, and `clean`.
- **Stale detection is refused when the scan behind it cannot be trusted.** A plugin that raised, was unresolvable, or was disabled for this run by a command-line flag makes its entries unverifiable, so stale removal is skipped and reported. A plugin the project's configuration simply does not enable is a steady state, not an anomaly: stale removal proceeds and the report names those plugins. Duplicate, subsumed and invalid removal need no scan and always run.
- **A failed plugin becomes visible in the scan result.** Non-fatal plugin exceptions are currently logged and swallowed — the plugin still counts as having run, so a crash mid-scan is indistinguishable from finding nothing. `ScanResult` gains a diagnostic `plugin_errors` field, without which the safety rule above has a hole exactly where the danger is greatest.
- **A structurally malformed allow file is reported, not fatal.** An `allow` key written `[allow]` rather than `[[allow]]`, or given a scalar, made allow-list resolution raise `AttributeError` — on the scan path, not just cleanup. It is now reported through the existing parse-error channel and suppresses nothing.
- **`clean` anchors to the repository root** resolved from its path argument, because allow entry `path` values are scan-root-relative and scanning a subdirectory would make every root-relative entry look stale.

Not breaking: no change to how the scanner resolves the allow-list at scan time, no new allow-file field, no change to entry precedence.

### Deferred to follow-ups

Both are specified in the original issue but cut from this change after review kept surfacing defects in them rather than in the core removal logic. Each gets its own issue.

- **`--consolidate`** — collapsing path-scoped entries into one repo-wide entry. It is the only part of the original issue that *widens* suppression, and it needs a write path with TOML escaping, a guard against an existing repo-wide entry, and dry-run visibility of the entry it would create.
- **Org subsumption** (`--org-config`) — removing a repo entry an org entry covers. It is the only non-consolidation path that shrinks the repo's own suppression set, making a finding's suppression conditional on a per-invocation flag, and deciding it correctly needs configuration-layer provenance that `plugins_enabled` does not currently record.

### Non-goals

- No change to scan-time allow-list matching semantics or org/repo precedence.
- No new allow-file format or schema field.
- No nested `zeppelin allowfile` subcommand group — `zeppelin clean` is the home.
- `clean` never creates, widens, or relocates an allow entry — it only removes.
- Org-level allow files are neither read for decisions nor modified.
- No rewriting of entry `reason` text, comments, or file formatting beyond removing entries.

## Capabilities

### New Capabilities

- `pipeline-allow-cleanup`: classification of allow entries as invalid, duplicate, subsumed, or stale; the safety rule governing when stale removal may run; and the guarantee that removal never changes which findings are suppressed.

### Modified Capabilities

- `pipeline-allow-list`: adds an authoritative **entry coverage** requirement — when an allow entry covers a finding, including wildcard (`match` absent or empty) entries and directory-of-allow-file scope. Existing scan-time matching behavior is unchanged; this names the semantics it already has so other consumers can share them rather than re-derive them.
- `cli-interface`: adds the `clean` command — its path argument, `--dry-run` and cache flags, report output, and exit codes; and names `clean` in the `verbose-flag`, `cache-control` and `scan-exit-codes` enumerations.
- `tui`: the allow-list management screen's stale indicator and `S` (select-stale) target set are defined by entry coverage. This corrects wildcard entries, which are currently shown as stale and offered for bulk deletion despite actively suppressing findings.
- `shared-data-models`: `ScanResult` gains the diagnostic `plugin_errors` field and the `PluginError` type, and an opt-in `pre_dedup_findings` field.
- `pipeline-scanning`: the existing per-plugin exception handler records the failure in `plugin_errors`, and the scan can retain pre-deduplication findings on request. The catch-and-continue contract is unchanged.

## Impact

**Detection quality.** This change only ever removes suppression, so its false-negative risk is the one that matters: removing an entry that was doing real work re-exposes findings, which is the safe direction for detection but a regression in signal-to-noise the user did not ask for. Removing an entry that was doing nothing is pure gain. The controls are (1) coverage semantics shared with the scanner rather than re-implemented, so `clean` cannot disagree with the engine about what an entry does; (2) stale removal refused when the backing scan cannot be trusted, since absent findings are indistinguishable from resolved ones; (3) subsumption requiring a retained entry to cover a superset of the removed entry's scope, so the suppression set is preserved by construction; and (4) `--dry-run`. With consolidation deferred, no code path in this change widens suppression or creates an entry.

The wildcard-coverage correction is a false-negative fix in its own right: the TUI currently invites users to bulk-delete live wildcard entries.

**Components.** `src/zeppelin/allowlist.py` (coverage extraction), `src/zeppelin/tui/allowlist_ops.py` (shared machinery moved out; `mark_stale_entries` behavior corrected), `src/zeppelin/cli.py` (new command), `src/zeppelin/models.py` and `src/zeppelin/scanner.py` (`plugin_errors`), plus new shared allow-entry and cleanup modules. `src/zeppelin/tui/screens.py` consumes the corrected staleness and inherits comment-aware removal. No plugin is modified and no detection rule changes, so no plugin `version` bump is required.
