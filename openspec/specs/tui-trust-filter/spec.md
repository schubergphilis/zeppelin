# tui-trust-filter Specification

## Purpose
Defines the per-trust-level view filter on the interactive TUI scan-results screen: a single set of visible trust levels seeded from `[tui] hide_low_trust`, toggled facet-by-facet with `1` (CONFIRMED), `2` (REVIEW), `3` (LOW) and the legacy `l` alias for the LOW facet; the `Trust:` status-bar indicator; the rule that findings with no classifiable trust level are never hidden; composition with the hide-allowed filter and with the active sort; recoverability when the filter empties the table; and per-session persistence across rescan.
## Requirements
### Requirement: scan-results-trust-filter-state

The scan-results screen SHALL maintain exactly one piece of trust-filter state: a set of *visible* trust levels, drawn from the three reportable levels `TrustLevel.CONFIRMED`, `TrustLevel.REVIEW`, and `TrustLevel.LOW`.

There SHALL NOT be a second, independent representation of the same fact. The screen's prior `_hide_low_trust` boolean is replaced by this set, not kept alongside it, so the `l` keybinding, the `3` keybinding, the status-bar indicator, and the rendered table can never disagree about which trust levels are visible.

The set SHALL be initialised on screen mount from `tui.hide_low_trust` in the merged configuration:

- when `tui.hide_low_trust` is `true`, the set SHALL be seeded to `{CONFIRMED, REVIEW}` — the LOW facet starts hidden
- when `tui.hide_low_trust` is `false` or unset, the set SHALL be seeded to `{CONFIRMED, REVIEW, LOW}` — every facet starts visible

Toggling a facet at runtime SHALL NOT modify any configuration file, SHALL NOT re-execute scanner plugins, and SHALL NOT touch the scan cache.

Each of the three facets SHALL be independently toggleable. Every one of the eight possible states of the set — including the empty set and the full set — SHALL be reachable and SHALL render without raising.

The screen SHALL render the enabled facets in a fixed severity order (CONFIRMED, then REVIEW, then LOW) wherever the set is displayed or serialised, regardless of the order in which the user toggled them. Two sessions that arrive at the same visible set SHALL produce identical output.

#### Scenario: default seeding shows every trust level

- **GIVEN** a scan producing one CONFIRMED, one REVIEW, and one LOW finding
- **AND** the merged configuration does not set `[tui] hide_low_trust`
- **WHEN** the scan-results screen renders
- **THEN** the visible trust set is `{CONFIRMED, REVIEW, LOW}`
- **AND** all three rows are rendered

#### Scenario: hide_low_trust config seeds the LOW facet as hidden

- **GIVEN** the merged configuration has `[tui] hide_low_trust = true`
- **AND** a scan producing one CONFIRMED finding and two LOW findings
- **WHEN** the scan-results screen renders
- **THEN** the visible trust set is `{CONFIRMED, REVIEW}`
- **AND** the table shows exactly one row — the CONFIRMED finding

#### Scenario: toggling a facet off hides only that level

- **GIVEN** the screen renders one CONFIRMED, one REVIEW, and one LOW finding with every facet visible
- **WHEN** the user toggles the REVIEW facet off
- **THEN** the table shows exactly two rows — the CONFIRMED and the LOW finding
- **AND** the CONFIRMED and LOW facets remain visible

#### Scenario: toggling a facet back on restores its rows from memory

- **GIVEN** the user has toggled the LOW facet off and the LOW rows are no longer rendered
- **WHEN** the user toggles the LOW facet on again
- **THEN** the same LOW findings are rendered again
- **AND** no rescan has occurred and no plugin has been re-executed

#### Scenario: exactly one facet visible

- **GIVEN** a scan producing two CONFIRMED, two REVIEW, and two LOW findings
- **WHEN** the user toggles the CONFIRMED and REVIEW facets off, leaving only LOW visible
- **THEN** the table shows exactly the two LOW findings

#### Scenario: runtime toggle writes nothing to disk

- **GIVEN** a project directory containing a `.zeppelin.toml` with a `[tui]` section
- **WHEN** the user toggles any trust facet on the scan-results screen
- **THEN** no file on disk has been modified

#### Scenario: toggle order does not affect the rendered state

- **GIVEN** two sessions over the same scan result
- **WHEN** the first session toggles CONFIRMED off then LOW off, and the second toggles LOW off then CONFIRMED off
- **THEN** both sessions render the same rows in the same order
- **AND** both status bars show the same `Trust:` indicator text

### Requirement: scan-results-trust-filter-keybindings

The scan-results screen SHALL bind the keys `1`, `2`, and `3` with `priority=True` to actions that toggle the CONFIRMED, REVIEW, and LOW facets respectively. Each press SHALL flip exactly one facet and re-render the table synchronously — there SHALL be no sub-mode to enter, no modal dialog, and no separate confirmation step.

The three bindings SHALL carry **static** footer labels — `CONFIRMED` for `1`, `REVIEW` for `2`, `LOW` for `3`. The labels SHALL NOT change with filter state; current state is communicated by the status-bar indicator (see `scan-results-trust-filter-status-indicator`). These bindings SHALL NOT be implemented as dynamic binding pairs filtered by `check_action`.

The screen SHALL retain the key `l` as an alias for the LOW facet. Pressing `l` SHALL have exactly the same effect as pressing `3`, mutating the same state through the same code path. The `l` binding SHALL NOT render its own footer entry — `3 LOW` is the canonical footer representation of the LOW facet — and the prior dynamic `Show low-trust` / `Hide low-trust` binding pair SHALL be removed along with its `check_action` branches.

All four bindings SHALL be scoped to the scan-results screen. The menu, settings, allow-list manager, and finding-inspector screens SHALL be unaffected. In particular, the `1` / `2` / `3` bindings on the main-menu screen (`Scan & Review`, `Manage Allow-list`, `Settings`) SHALL continue to work unchanged, and neither set of bindings SHALL fire on the other's screen.

#### Scenario: number keys toggle their own facet

- **GIVEN** the scan-results screen renders one CONFIRMED, one REVIEW, and one LOW finding with every facet visible
- **WHEN** the user presses `1`
- **THEN** the CONFIRMED row disappears and the REVIEW and LOW rows remain
- **WHEN** the user then presses `2`
- **THEN** only the LOW row remains
- **WHEN** the user then presses `3`
- **THEN** no classified-trust row remains

#### Scenario: footer labels are static across toggles

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the screen renders with every facet visible
- **THEN** the footer contains `CONFIRMED`, `REVIEW`, and `LOW`
- **WHEN** the user presses `3` to hide the LOW facet
- **THEN** the footer still contains `CONFIRMED`, `REVIEW`, and `LOW` — no label has changed

#### Scenario: l is an alias for the LOW facet

- **GIVEN** the scan-results screen renders one CONFIRMED and one LOW finding with every facet visible
- **WHEN** the user presses `l`
- **THEN** the LOW row disappears and the status-bar indicator reads `Trust: CONFIRMED+REVIEW`
- **WHEN** the user presses `3`
- **THEN** the LOW row reappears and the indicator reads `Trust: all`

#### Scenario: l and 3 mutate the same state

- **GIVEN** the user has pressed `l` to hide the LOW facet
- **WHEN** the user presses `3`
- **THEN** the LOW facet becomes visible again (the second press toggles the same facet rather than a second, independent one)
- **AND** the status-bar indicator reflects the single combined state

#### Scenario: l carries no footer entry

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the screen renders in normal mode
- **THEN** the footer does not contain `Show low-trust` or `Hide low-trust`
- **AND** pressing `l` still toggles the LOW facet

#### Scenario: bindings do not fire on the main menu

- **GIVEN** the user is on the main-menu screen
- **WHEN** the user presses `2`
- **THEN** the allow-list management screen opens (the menu binding fires)
- **AND** no trust facet has been toggled

#### Scenario: menu bindings do not fire on the scan-results screen

- **GIVEN** the user is on the scan-results screen
- **WHEN** the user presses `2`
- **THEN** the REVIEW facet is toggled
- **AND** the allow-list management screen is not opened

### Requirement: scan-results-trust-filter-status-indicator

The status bar of the scan-results screen SHALL display a `Trust:` indicator reporting which trust facets are currently visible. The indicator SHALL occupy the position the prior `Low-trust: hidden` / `Low-trust: shown` indicator occupied — on status-bar line 1, immediately after the `Allowed: …` indicator, using the same `│` separator — and SHALL appear before the mask-state token and the selection count.

The prior `Low-trust: …` indicator SHALL be removed. The screen SHALL NOT render both indicators.

The indicator text SHALL be:

| Visible trust set | Indicator |
|---|---|
| all three facets | `Trust: all` |
| no facet | `Trust: none` |
| any other subset | the enabled facet names in severity order joined with `+` |

Facet names SHALL be rendered in upper case (`CONFIRMED`, `REVIEW`, `LOW`) and in severity order (CONFIRMED before REVIEW before LOW), e.g. `Trust: CONFIRMED+REVIEW`, `Trust: CONFIRMED+LOW`, `Trust: REVIEW+LOW`, `Trust: LOW`.

The indicator SHALL update synchronously with every facet toggle, in the same action that re-renders the table.

#### Scenario: all facets visible reads "all"

- **GIVEN** the merged configuration does not set `[tui] hide_low_trust`
- **WHEN** the scan-results screen renders
- **THEN** the status bar contains `Trust: all`
- **AND** the status bar does not contain `Low-trust:`

#### Scenario: no facet visible reads "none"

- **GIVEN** the scan-results screen has every facet visible
- **WHEN** the user presses `1`, `2`, and `3`
- **THEN** the status bar contains `Trust: none`

#### Scenario: two facets visible are joined in severity order

- **GIVEN** the scan-results screen has every facet visible
- **WHEN** the user presses `2` to hide the REVIEW facet
- **THEN** the status bar contains `Trust: CONFIRMED+LOW`

#### Scenario: config-seeded state reads CONFIRMED+REVIEW on mount

- **GIVEN** the merged configuration has `[tui] hide_low_trust = true`
- **WHEN** the scan-results screen renders
- **THEN** the status bar contains `Trust: CONFIRMED+REVIEW`

#### Scenario: single facet visible names only that facet

- **GIVEN** the scan-results screen has every facet visible
- **WHEN** the user presses `1` and then `2`
- **THEN** the status bar contains `Trust: LOW`

#### Scenario: indicator sits between the allowed indicator and the mask state

- **GIVEN** the scan-results screen renders with `_hide_allowed` enabled and at least one finding masked
- **WHEN** the status bar is rendered
- **THEN** status-bar line 1 contains `Allowed: hidden`, then `Trust: …`, then the mask-state token, in that order

#### Scenario: indicator updates on the same keypress that filters the table

- **GIVEN** the status bar reads `Trust: all`
- **WHEN** the user presses `3`
- **THEN** the LOW rows are gone from the table and the status bar reads `Trust: CONFIRMED+REVIEW` — both changes are observable after the single keypress

### Requirement: scan-results-trust-filter-unclassified-always-visible

Findings whose `trust_level` is not one of the three reportable levels — `None`, or `TrustLevel.SUPPRESSED` should one ever reach this screen — SHALL always be rendered. The trust filter SHALL NOT hide them in any filter state, including when no facet is visible.

This is deliberate. Zeppelin is the gate between a codebase and an AI system, and per `CLAUDE.md` a missed finding is a data breach waiting to happen. A finding the scanner could not assign a trust level to is the definition of doubt, and the filter SHALL NOT be capable of hiding a row that the user never chose to hide. Treating unclassified findings as an implicit fourth facet, or bucketing them with LOW, would both make them hideable and are therefore rejected.

Consequently, `Trust: none` SHALL NOT be read as "the table is empty" — it means no *classified* trust level is visible. When the finding set contains unclassified findings, they remain on screen under `Trust: none`.

#### Scenario: finding with no trust level survives every facet being off

- **GIVEN** a scan-results screen whose finding set contains one CONFIRMED finding and one finding whose `trust_level` is `None`
- **WHEN** the user presses `1`, `2`, and `3` so no facet is visible
- **THEN** the table still shows the finding whose `trust_level` is `None`
- **AND** the CONFIRMED finding is hidden
- **AND** the status bar reads `Trust: none`

#### Scenario: unclassified finding is unaffected by individual facet toggles

- **GIVEN** the finding set contains one finding whose `trust_level` is `None`
- **WHEN** the user toggles any facet on or off in any order
- **THEN** that finding is rendered in every one of those states

#### Scenario: SUPPRESSED trust level is never hidden by the filter

- **GIVEN** a finding whose `trust_level` is `TrustLevel.SUPPRESSED` reaches the scan-results screen
- **WHEN** the user hides every facet
- **THEN** that finding is still rendered
- **AND** the screen renders without raising

### Requirement: scan-results-trust-filter-composition

The trust filter SHALL compose with the `hide_allowed` view mode as a logical AND. A finding SHALL be rendered iff it passes both filters:

```
(not hide_allowed or not finding.allowed)
and (
    finding.trust_level not in {CONFIRMED, REVIEW, LOW}   # unclassified → always visible
    or finding.trust_level in visible_trust
)
```

Either filter, both, or neither may be active, and the two SHALL be independent — toggling one SHALL NOT alter the other's state or its status-bar indicator.

Allow-listed findings carry a trust level like any other finding and SHALL be subject to the trust filter. When `hide_allowed` is disabled, an allow-listed finding whose trust level is not in the visible set SHALL be hidden by the trust filter.

The full in-memory finding set SHALL be retained under every filter combination, so toggling any filter back SHALL re-render the previously hidden rows without rescanning.

#### Scenario: both filters active shows only non-allowed rows at visible trust levels

- **GIVEN** a scan producing one CONFIRMED non-allowed, one CONFIRMED allow-listed, one LOW non-allowed, and one LOW allow-listed finding
- **WHEN** `hide_allowed` is enabled and the LOW facet is hidden
- **THEN** the table shows exactly one row — the CONFIRMED non-allowed finding

#### Scenario: allow-listed finding is hidden by the trust filter when allowed rows are shown

- **GIVEN** `hide_allowed` is disabled so allow-listed findings are visible with their `[accepted]` marker
- **AND** the finding set contains one allow-listed LOW finding and one non-allowed CONFIRMED finding
- **WHEN** the user hides the LOW facet
- **THEN** the allow-listed LOW row disappears
- **AND** the CONFIRMED row remains

#### Scenario: the two filters are independent

- **GIVEN** the status bar reads `Allowed: hidden │ Trust: all`
- **WHEN** the user presses `h`
- **THEN** the status bar reads `Allowed: shown │ Trust: all` — the trust indicator is unchanged
- **WHEN** the user then presses `3`
- **THEN** the status bar reads `Allowed: shown │ Trust: CONFIRMED+REVIEW` — the allowed indicator is unchanged

#### Scenario: toggling filters back restores rows without a rescan

- **GIVEN** the user has enabled `hide_allowed` and hidden the REVIEW and LOW facets
- **WHEN** the user restores every facet and disables `hide_allowed`
- **THEN** the table shows the full finding set
- **AND** no rescan has occurred and no plugin has been re-executed

### Requirement: scan-results-trust-filter-render-only

The trust filter SHALL be a pure render concern on the scan-results table. It SHALL NOT affect:

- `result.tlp_level` or the TLP token in the status bar
- the contents of `result.active_findings`
- the summary `total`, `active`, `allowed`, and `suppressed` counts in the status bar, which SHALL continue to be computed from the unfiltered finding set
- the scan cache, plugin execution, or plugin selection
- allow-list resolution or any allow-list file on disk
- the confidence→trust mapping or any classification threshold
- any non-interactive output format (rich terminal, plain, JSON, SARIF, result-json) or the process exit code
- the CLI `--hide-low-trust` flag, which remains a separate and independent knob

#### Scenario: TLP level is unaffected by any filter state

- **GIVEN** a scan whose computed TLP level is AMBER
- **WHEN** the user toggles trust facets in any combination, including hiding all three
- **THEN** `result.tlp_level` remains AMBER
- **AND** the status-bar TLP token still reads `TLP: AMBER`

#### Scenario: counts reflect the unfiltered finding set

- **GIVEN** a scan producing 5 active findings of which 3 are LOW-trust and 1 is allow-listed
- **AND** `hide_allowed` is enabled and the LOW facet is hidden
- **WHEN** the scan-results screen renders
- **THEN** the table shows 1 row
- **AND** the status bar's `active`, `accepted`, and `suppressed` counts are computed from all 5 findings and do not change as facets are toggled

#### Scenario: filter does not reach non-interactive output

- **GIVEN** a user hides the CONFIRMED facet during a TUI session and then exits
- **WHEN** the same path is scanned with `zeppelin scan <path>`
- **THEN** the non-interactive output contains every finding, including the CONFIRMED ones
- **AND** the exit code is what the unfiltered classification produces

#### Scenario: filter never re-runs plugins or invalidates the cache

- **GIVEN** a completed scan whose results are cached
- **WHEN** the user toggles trust facets any number of times
- **THEN** no plugin is executed and no cache entry is written or invalidated

### Requirement: scan-results-trust-filter-sort-interaction

The three trust-facet bindings and the `l` alias SHALL be normal-mode-only: while sort mode is active, `check_action` SHALL filter them off, they SHALL NOT appear in the footer, and pressing the keys SHALL NOT toggle a facet. They belong to the same normal-mode-only group as the hide-allowed toggle.

The active sort SHALL be applied before the trust filter. Sorting determines row order; the filter then removes rows from that order. Filtering SHALL NOT reorder the remaining rows.

Toggling a facet outside sort mode SHALL preserve the active sort column and direction, and SHALL leave the column-header arrow unchanged.

#### Scenario: facet bindings are filtered off in sort mode

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the user presses `s` to enter sort mode
- **THEN** the footer does not contain `CONFIRMED`, `REVIEW`, or `LOW`
- **AND** pressing `2` does not toggle the REVIEW facet

#### Scenario: l is inert in sort mode

- **GIVEN** sort mode is active with the LOW facet visible
- **WHEN** the user presses `l`
- **THEN** the LOW facet is still visible and the table is unchanged

#### Scenario: facet bindings return when sort mode exits

- **GIVEN** sort mode is active
- **WHEN** the user presses `Esc` to exit sort mode
- **THEN** the footer contains `CONFIRMED`, `REVIEW`, and `LOW` again
- **AND** pressing `3` toggles the LOW facet

#### Scenario: toggling a facet preserves the active sort

- **GIVEN** the user has activated Confidence-descending via sort mode and exited sort mode
- **WHEN** the user presses `2` to hide the REVIEW facet
- **THEN** the REVIEW rows disappear
- **AND** the remaining rows are still ordered by Confidence descending
- **AND** the Confidence column header still shows `▼`

#### Scenario: sorting while a facet is hidden does not reveal hidden rows

- **GIVEN** the LOW facet is hidden and the table shows only CONFIRMED and REVIEW rows
- **WHEN** the user enters sort mode and applies a different sort column
- **THEN** the visible rows are re-sorted
- **AND** the LOW rows remain hidden

### Requirement: scan-results-trust-filter-empty-table-recovery

When the trust filter leaves no rows to render, the screen SHALL render the empty table without raising, and the status bar SHALL continue to report the unfiltered counts and the current `Trust:` indicator.

The three trust-facet bindings SHALL remain visible in the footer and SHALL remain live in that state, so the user can always recover the hidden rows. Specifically, the facet-toggle actions SHALL NOT be added to the `_EMPTY_TABLE_HIDDEN` action set used by `check_action` — mirroring the existing rule that keeps the LOW-facet toggle out of that set. The `l` alias SHALL likewise remain live, though it carries no footer entry.

The screen SHALL NOT auto-disable or auto-relax the filter when the table becomes empty. Silently undoing a user's explicit choice is rejected; the status-bar indicator plus the always-live recovery bindings communicate the cause and the remedy.

Row-action bindings SHALL be hidden in this state exactly as the existing empty-state footer rule specifies.

#### Scenario: hiding all three facets empties the table but keeps recovery keys

- **GIVEN** every finding in the scan carries a classified trust level
- **WHEN** the user presses `1`, `2`, and `3` so no facet is visible
- **THEN** the table is empty and the screen renders without raising
- **AND** the status bar reads `Trust: none` and still shows the unfiltered counts
- **AND** the footer still contains `CONFIRMED`, `REVIEW`, `LOW`, `Re-scan`, `Menu`, `Quit`, and `Help`
- **AND** the row-action bindings (`Inspect`, `Select`, `Allow-list row`, mask actions, `Paths`) are hidden

#### Scenario: pressing a facet key from the empty state restores rows

- **GIVEN** the table is empty because no facet is visible
- **WHEN** the user presses `2`
- **THEN** the REVIEW rows are rendered again
- **AND** the status bar reads `Trust: REVIEW`

#### Scenario: single facet emptying the table stays recoverable

- **GIVEN** every finding in the scan is LOW-trust
- **WHEN** the user hides the LOW facet so the table is empty
- **THEN** the footer still contains `LOW`
- **AND** pressing `3` restores the table

#### Scenario: the l alias remains live when the table is empty

- **GIVEN** every finding in the scan is LOW-trust
- **AND** the user has hidden the LOW facet so the visible table is empty
- **WHEN** the user presses `l`
- **THEN** the table is restored
- **AND** the row-action bindings remain hidden until rows are visible again

#### Scenario: filter is not auto-disabled when the table empties

- **GIVEN** the user has hidden every facet and the table is empty
- **WHEN** the screen re-renders (for example after an allow-list re-resolve)
- **THEN** no facet has been silently re-enabled
- **AND** the status bar still reads `Trust: none`

### Requirement: scan-results-trust-filter-cursor-selection-and-mask

After a facet toggle redraws the table, cursor placement SHALL follow the existing `scan-results-cursor-preservation` rules unchanged — the toggle reuses the same `_restore_cursor(previous_index)` strategy that the `h` and `l` toggles already use. No new cursor behaviour is introduced.

A facet toggle SHALL clear the row-selection set, consistent with every other view-mode toggle on this screen (the shared table-rebuild path clears it). A selection that survived a filter change could target rows the user can no longer see, which would let the bulk allow-list action operate on invisible findings.

The per-row unmask set SHALL be unaffected by facet toggles. It is keyed by the finding's original index in the canonical findings list, so a finding that was unmasked before a toggle SHALL still be unmasked when its facet becomes visible again.

#### Scenario: cursor lands per the existing preservation rule

- **GIVEN** the scan-results screen shows 10 rows with the cursor on row 4, which is a LOW-trust finding
- **WHEN** the user presses `3` to hide the LOW facet
- **THEN** the table redraws without the LOW rows
- **AND** the cursor lands on the first remaining visible finding whose original index is `>= 4`, falling back to the last visible row if no such row exists

#### Scenario: empty result of a toggle renders without raising

- **GIVEN** the cursor is on the only visible row
- **WHEN** the user hides that row's facet and the table becomes empty
- **THEN** the screen renders without raising and the status bar updates

#### Scenario: facet toggle clears the selection

- **GIVEN** the user has selected three findings and the status bar reads `… (3 selected)`
- **WHEN** the user presses `2`
- **THEN** the selection set is empty and the status bar no longer shows a selected count

#### Scenario: unmask state survives a facet round-trip

- **GIVEN** the user has unmasked the match on one LOW-trust finding
- **WHEN** the user hides the LOW facet and then shows it again
- **THEN** that finding's match is still displayed in cleartext
- **AND** every other row is still masked

### Requirement: scan-results-trust-filter-rescan-persistence

The trust filter SHALL persist across rescans within the same TUI session. The screen's `restore_view_state` (the dict passed to `ResultsScreen.__init__` after a rescan) SHALL include the key `visible_trust`, whose value is a JSON-safe list of `TrustLevel` string values in severity order — for example `["confirmed", "review", "low"]`, `["confirmed", "review"]`, or `[]` when no facet is visible.

After a rescan, the rebuilt screen SHALL read this key and apply the same filter to the freshly-scanned findings before the first render.

The value SHALL NOT be written to disk or to user configuration. It exists only for the lifetime of the TUI process; a new session SHALL start from the config-seeded default (see `scan-results-trust-filter-state`).

For backwards compatibility with in-memory state produced earlier in the same session, the rebuilt screen SHALL fall back to the config-seeded default — WITHOUT raising — in each of the following cases:

- the `visible_trust` key is absent
- its value is `None`
- its value is not a list (or tuple) — including a `str`, a `set`, a `frozenset`, or any non-iterable scalar such as an `int` or `bool`
- its value is a list containing one or more entries that are not one of the three facet values `"confirmed"`, `"review"`, `"low"`

The list/tuple type check SHALL be evaluated BEFORE the element-membership check. Evaluating membership first is both crash-prone and unsafe: a non-iterable value raises rather than falling back, and the empty string `""` is vacuously element-compatible, so it would seed an empty visible set — the fully-hidden state — from a malformed value. An empty visible set SHALL only ever arise from a user toggling all three facets off, never from a validation failure.

The acceptance criterion SHALL be membership in the three governed facets — NOT constructibility as a `TrustLevel`. `TrustLevel` has a fourth member, `SUPPRESSED`, which the trust filter does not govern (see `scan-results-trust-filter-unclassified-always-visible`). Validating with `TrustLevel(value)` would accept `["confirmed", "suppressed"]` and admit `TrustLevel.SUPPRESSED` into the visible-trust set, violating the invariant in `scan-results-trust-filter-state` that the set is drawn only from the three reportable levels. Such a value SHALL trigger the fallback.

Unrecognised entries SHALL trigger the whole-value fallback rather than a partial parse. A partial parse would silently produce a filter stricter than anything the user chose, hiding rows they never asked to hide; falling back to the config seed errs toward showing more. This follows the precedent set by `scan-results-sort-rescan-persistence` for an unrecognised `sort_column`.

#### Scenario: filter survives rescan within the same session

- **GIVEN** the user has hidden the REVIEW and LOW facets so the status bar reads `Trust: CONFIRMED`
- **WHEN** the user presses `r` to rescan and the screen rebuilds
- **THEN** the rebuilt table shows only CONFIRMED rows (plus any unclassified rows)
- **AND** the status bar reads `Trust: CONFIRMED`

#### Scenario: default filter survives rescan when never changed

- **GIVEN** the user has not toggled any facet and the merged configuration does not set `[tui] hide_low_trust`
- **WHEN** the user presses `r` to rescan
- **THEN** the rebuilt screen shows every trust level and the status bar reads `Trust: all`

#### Scenario: empty visible set survives rescan

- **GIVEN** the user has hidden all three facets so the status bar reads `Trust: none`
- **WHEN** the user presses `r` to rescan
- **THEN** the rebuilt screen renders with no classified-trust rows and the status bar reads `Trust: none`
- **AND** the facet bindings are still live so the user can recover

#### Scenario: missing key falls back to the config-seeded default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with no `visible_trust` key (a legacy dict from earlier in the same session, before this change rolled out)
- **AND** the merged configuration does not set `[tui] hide_low_trust`
- **WHEN** the rebuilt screen renders
- **THEN** every facet is visible and the status bar reads `Trust: all`
- **AND** no exception is raised

#### Scenario: None value falls back to the config-seeded default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = None`
- **AND** the merged configuration has `[tui] hide_low_trust = true`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is `{CONFIRMED, REVIEW}` and the status bar reads `Trust: CONFIRMED+REVIEW`
- **AND** no exception is raised

#### Scenario: non-list value falls back to the config-seeded default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = "confirmed"`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default
- **AND** no exception is raised

#### Scenario: empty string does not seed an empty visible set

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = ""`
- **AND** the merged configuration does not set `[tui] hide_low_trust`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default and the status bar reads `Trust: all`
- **AND** the status bar does NOT read `Trust: none` — a malformed value must never produce the fully-hidden state
- **AND** no exception is raised

#### Scenario: non-iterable scalar falls back without raising

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = 42`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default
- **AND** no exception is raised — in particular no `TypeError` from attempting to iterate the value

#### Scenario: bare set falls back to the config-seeded default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = {"confirmed", "low"}` (a `set`, not a list)
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default
- **AND** no exception is raised

#### Scenario: unrecognised level string falls back to the whole default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = ["confirmed", "not_a_level"]`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default — not the partial parse `{CONFIRMED}`
- **AND** no exception is raised

#### Scenario: a SUPPRESSED entry is rejected, not admitted

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `visible_trust = ["confirmed", "suppressed"]`
- **WHEN** the rebuilt screen renders
- **THEN** the visible trust set is the config-seeded default — `TrustLevel.SUPPRESSED` is NOT admitted into the set even though it is a valid `TrustLevel` member
- **AND** no exception is raised

#### Scenario: filter is not persisted to disk

- **GIVEN** the user has hidden the CONFIRMED facet and the TUI session is running
- **WHEN** the user quits the TUI and starts a new session against the same scan path
- **THEN** the new session's scan-results screen shows the config-seeded default
- **AND** no configuration file on disk has been modified by the previous session's filter state

