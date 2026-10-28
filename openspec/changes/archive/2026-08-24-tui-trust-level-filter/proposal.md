## Why

The scan-results screen has one trust-level control: a binary `l` toggle that hides `TrustLevel.LOW` rows. That covers exactly one of the three triage questions users actually ask (per a user report):

- *"What is driving this TLP classification?"* → hide LOW. Covered today.
- *"Which borderline rows do I still have to adjudicate?"* → show only REVIEW. **Not possible today.**
- *"What did the scanner tell me it is certain about?"* → show only CONFIRMED. **Not possible today.**

Both uncovered cases matter for the way this tool is actually used. A reviewer sweeping REVIEW-band findings is doing the highest-value work on the screen — those are the rows where a human decision changes the outcome — and today they have to read the `Trust` column on every row and skip past the rest by eye. On a repository with hundreds of findings that is where review fatigue starts, and review fatigue is how a real finding gets waved through.

The existing `l` toggle is not the wrong shape so much as an incomplete one: it is a single hard-coded facet of a filter that naturally has three. This change generalises it into a per-trust-level filter with direct number-key toggles (`1` CONFIRMED, `2` REVIEW, `3` LOW), keeps `l` working as an alias for the LOW facet, and keeps `[tui] hide_low_trust` working as the seed for that facet. Nothing a user has configured or memorised breaks.

## What Changes

- Replace the scan-results screen's single `_hide_low_trust` boolean with one piece of filter state: a set of visible trust levels. `[tui] hide_low_trust = true` seeds it without the LOW facet; otherwise all three facets start visible.
- Bind `1`, `2`, `3` on the scan-results screen to toggle the CONFIRMED, REVIEW, and LOW facets respectively. Each press re-renders the table immediately — no sub-mode, no dialog. Footer labels are static (`1 CONFIRMED`, `2 REVIEW`, `3 LOW`); current state is reported by the status bar.
- Keep `l` bound as an alias for the LOW facet. Pressing `l` and pressing `3` do exactly the same thing to exactly the same state. `l` no longer carries its own footer entry — `3 LOW` is the canonical footer representation of that facet (see design.md, Decision 4).
- Replace the `Low-trust: hidden | shown` status-bar indicator with a `Trust:` indicator that names the enabled facets: `Trust: all`, `Trust: CONFIRMED+REVIEW`, `Trust: LOW`, `Trust: none`. Same position (after `Allowed: …`), same `│` separator. Only one of the two indicators is ever rendered.
- Findings whose `trust_level` is `None` or `SUPPRESSED` are never hidden by the trust filter. A row we cannot classify is a row we do not silently drop.
- The trust filter ANDs with `_hide_allowed`, exactly as `_hide_low_trust` does today. Allow-listed findings carry a trust level and are subject to both filters.
- `1`/`2`/`3` are normal-mode-only — filtered off in sort mode alongside the other view-mode bindings. Toggling a facet preserves the active sort column and direction; sort is applied before the filter.
- The three trust-filter bindings stay in the footer and stay live when the filter empties the table, so `Trust: none` is always recoverable — mirroring the existing rule that keeps `l` out of `_EMPTY_TABLE_HIDDEN`.
- The filter survives re-scan (`r`) within the session via a new `restore_view_state` key holding a JSON-safe list of trust-level string values. A missing key, `None`, a non-list, or unrecognised level strings all fall back to the config-seeded default without raising, so a TUI session started before this change keeps working across rescans.
- No new config key. No change to the CLI `--hide-low-trust` flag or to any non-interactive output format (a separate tracked item owns that surface).

## Capabilities

### New Capabilities

- `tui-trust-filter`: Per-trust-level view filter on the TUI scan-results screen — filter state representation and config seeding, the `1`/`2`/`3` toggles and the `l` alias, the `Trust:` status-bar indicator, treatment of unclassified findings, composition with hide-allowed and with sort, empty-table recovery, and rescan persistence with backwards-compatible fallback.

### Modified Capabilities

- `tui`: `scan-results-hide-low-trust-view-mode` is rewritten as the LOW facet of the new filter (behaviour on mount is unchanged; the standalone `Low-trust:` indicator is replaced by `Trust:`). `scan-results-keybinding-l` is rewritten as an alias binding that no longer carries its own footer label pair. `scan-results-keybindings-bar` is updated to list the three trust-filter bindings in both the populated and the empty-table footer. That requirement's binding lists also gain `Sort`, which the original text omitted even though `enter_sort_mode` has been in the live `_EMPTY_TABLE_HIDDEN` set since the sort feature shipped — a pre-existing spec/code gap closed incidentally here rather than left to contradict the rewritten lists.
- `tui-review-sort`: `scan-results-sort-mode-entry-exit` names the three trust-filter toggles in its list of bindings hidden while sort mode is active, and states that the list is illustrative while the governing word is *only*. No behaviour changes — the existing "only the sort-mode bindings" clause already covered bindings added later. This is a clarity fix so a reader skimming the parenthetical is not misled into thinking the trust-filter keys stay live in sort mode.

`shared-config` is deliberately **not** modified. The observable contract of `[tui] hide_low_trust` — "when `true`, the scan-results screen hides `TrustLevel.LOW` findings from the rendered table on initial load" — holds verbatim after this change. Its requirement text describes an outcome, not an implementation, and the outcome is preserved. No key is added, removed, retyped, or given a new default.

## Impact

**Detection quality: zero impact, by construction.** This is a render filter on the scan-results table. It does not touch plugin execution, the scan cache, confidence scoring, the confidence→trust mapping, `_classify`, `result.tlp_level`, `result.active_findings`, the status bar's `total`/`active`/`allowed` counts, or any non-interactive output format. No plugin is modified, so no `plugin.version` bump applies. The sample-data verification task in `tasks.md` exists as a regression guard against accidental coupling — the expectation is *byte-identical* detection output, and any diff is a bug in this change.

**False-negative risk is not zero, and it does not live in the detector.** It lives in the human. A user who turns the CONFIRMED facet off and forgets can look at a filtered table and conclude a repository is clean when it is not. That is a real failure mode for a tool whose entire job is being the gate in front of an LLM, and it is the one thing about this feature worth being careful with. Four properties contain it:

1. **The status bar always says what is hidden.** `Trust: REVIEW+LOW` is on screen, in the same line as the TLP token, for as long as the CONFIRMED facet is off. There is no state in which the filter is active and invisible.
2. **The TLP token and the counts never move.** They are computed from the unfiltered set. A repository classified RED still says `TLP: RED │ 12 active …` with every facet off — the headline verdict is unfilterable.
3. **Recovery is always one keypress away.** `1`/`2`/`3` stay in the footer and stay live even when the filter has emptied the table, so `Trust: none` is never a dead end.
4. **Nothing persists to disk.** The filter resets to the config-seeded default on every new TUI session, so a mis-set filter cannot outlive the session that made it. The default remains "show everything" unless the user opted into `[tui] hide_low_trust = true`.

The residual risk — a user filtering mid-session and misreading the table before the status bar registers — is accepted. It is strictly smaller than the risk this change removes: a reviewer eyeballing hundreds of mixed-trust rows and missing a REVIEW-band SECRET because it was visually buried in LOW-band noise.

**Affected components:**

- `src/zeppelin/tui/screens.py` (`ResultsScreen`) — `_visible_trust` state replacing `_hide_low_trust`; three new bindings plus the reworked `l` alias; `_visible_findings()` predicate; `_build_status_text()` indicator; `check_action` (`_NORMAL_MODE_ONLY` additions, removal of the `l` binding-pair branches); `action_rescan`'s `restore_view_state` dict and the constructor's read-back.
- `src/zeppelin/config.py` — **no change**. `TuiConfig.hide_low_trust` and `_TUI_KNOWN_KEYS` are read as-is.
- `src/zeppelin/tui/settings.py` — **no change**. The settings screen does not currently expose any `[tui]` field (it edits `scan_history`, `thresholds`, and plugin enable/config only), so there is nothing to update there. Verified, not assumed.
- `src/zeppelin/cli.py` — **no change**. The `--hide-low-trust` flag is a separate, independent knob and stays exactly as it is.
- Tests: `tests/test_tui.py` (existing `Low-trust:` status-bar and footer-label assertions must be migrated to the `Trust:` indicator and the static labels), `tests/test_tui_sort.py` (sort-mode filtering and sort-preservation across facet toggles), `tests/test_config.py` (seeding behaviour of the unchanged `hide_low_trust` key).
- Docs: `docs/USERMANUAL.md` (interactive keybindings, the `[tui]` reference table, and the CLI-vs-TUI note that currently names the `l` key and the `Low-trust:` indicator), `docs/QUICKSTART.md` (the quick-flow step that names `Low-trust: hidden / shown`), `docs/design/ARCHITECTURE.md` (the LOW-trust render-filter paragraph).
- Dependencies: none. Uses Textual's existing bindings, `check_action`, and `refresh_bindings()`.
