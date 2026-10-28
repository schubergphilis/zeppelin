## MODIFIED Requirements

### Requirement: scan-results-hide-low-trust-view-mode

The scan-results screen's LOW-trust view mode is now the LOW facet of the per-trust-level filter defined by the `tui-trust-filter` capability. It is no longer an independent boolean.

The screen SHALL NOT maintain a standalone `hide_low_trust` flag. The single trust-filter state — a set of visible trust levels — is the only representation (see `scan-results-trust-filter-state`).

The mount-time behaviour of `tui.hide_low_trust` in the merged configuration SHALL be preserved exactly: when the key is `true`, findings whose `trust_level` equals `TrustLevel.LOW` SHALL be excluded from the rendered table on initial load; when the key is `false` or unset, LOW-trust findings SHALL be rendered. The key seeds the LOW facet and nothing else.

The LOW facet SHALL be runtime-toggleable via the binding `3` and, equivalently, via the legacy binding `l` (see the modified `scan-results-keybinding-l`). Toggling at runtime SHALL NOT modify any configuration file, SHALL NOT re-execute scanner plugins, and SHALL NOT touch the scan cache.

The LOW facet SHALL compose with the `hide_allowed` filter as a logical AND, alongside the CONFIRMED and REVIEW facets. The full predicate is specified by `scan-results-trust-filter-composition`.

The status bar SHALL NOT display `Low-trust: hidden` or `Low-trust: shown`. That indicator is replaced by the `Trust:` indicator specified in `scan-results-trust-filter-status-indicator`, which occupies the same position after the `Allowed: …` indicator and reports all three facets. The screen SHALL NOT render both indicators.

The full in-memory finding set SHALL be retained when the LOW facet is hidden — toggling it back SHALL re-render the previously hidden LOW-trust findings without rescanning.

The summary `total`, `active`, and `allowed` counts in the status bar SHALL continue to be computed from the unfiltered finding set.

The LOW facet SHALL remain a pure render concern: it SHALL NOT affect `result.tlp_level`, the contents of `result.active_findings`, or any non-interactive output format. The CLI `--hide-low-trust` flag remains a separate, independent knob.

#### Scenario: default mode shows LOW-trust findings

- **GIVEN** a scan completes with one CONFIRMED finding, one REVIEW finding, and one LOW-trust finding
- **AND** the user has not configured `tui.hide_low_trust`
- **WHEN** the scan-results screen renders
- **THEN** the table shows all three rows and the status bar shows `Trust: all`
- **AND** the status bar does not contain `Low-trust:`

#### Scenario: explicit config enables hiding

- **GIVEN** the merged configuration has `[tui] hide_low_trust = true`
- **AND** the scan produced one CONFIRMED finding and two LOW-trust findings
- **WHEN** the scan-results screen renders
- **THEN** the table shows exactly one row (the CONFIRMED finding) and the status bar shows `Trust: CONFIRMED+REVIEW`

#### Scenario: runtime toggle does not write config

- **GIVEN** the screen is rendered with `Trust: all` (the default)
- **WHEN** the user presses `3`
- **THEN** the table redraws without LOW-trust findings, the status bar shows `Trust: CONFIRMED+REVIEW`, and no file on disk is modified

#### Scenario: toggle-back restores LOW-trust rows from memory

- **GIVEN** the user pressed `3` to hide LOW-trust findings, then pressed `3` again to show them
- **WHEN** the user presses `3` a third time
- **THEN** the previously hidden LOW-trust findings are removed from the table again without any rescan
- **AND** the same set of LOW-trust findings reappears when `3` is pressed once more

#### Scenario: filter composes with hide_allowed

- **GIVEN** the scan produced one CONFIRMED non-allowed finding, one CONFIRMED allowed finding, one LOW-trust non-allowed finding, and one LOW-trust allowed finding
- **WHEN** the user enables `hide_allowed` and hides the LOW facet
- **THEN** the table shows exactly one row — the CONFIRMED non-allowed finding

#### Scenario: TLP score unaffected by filter

- **GIVEN** a scan produced findings whose computed TLP level is AMBER
- **WHEN** the user toggles the LOW facet on and off any number of times
- **THEN** `result.tlp_level` remains AMBER and the status-bar TLP token is unchanged

#### Scenario: counts reflect the unfiltered finding set

- **GIVEN** a scan produced 5 active findings of which 3 are LOW-trust and 1 is allow-listed
- **AND** `hide_allowed` is enabled and the LOW facet is hidden
- **WHEN** the scan-results screen renders
- **THEN** the table shows 1 row
- **AND** the status bar's `total`, `active`, and `allowed` counts are computed from all 5 findings (they do not change when filters toggle)

### Requirement: scan-results-keybindings-bar

The scan-results screen's `Footer` widget SHALL display only the keybindings that are meaningful for the current view state, using Textual's `check_action` mechanism to filter them dynamically.

When the visible-findings set is non-empty, the footer SHALL include navigation, inspect, select, allow-list, mask, paths, hide-accepted toggle, the three trust-filter toggles (`1 CONFIRMED`, `2 REVIEW`, `3 LOW`), sort, rescan, back, quit, and help.

The three trust-filter labels SHALL be static — they SHALL NOT flip with filter state. Current filter state is reported by the status-bar `Trust:` indicator. The `l` alias for the LOW facet SHALL NOT occupy a footer entry.

When the visible-findings set is empty (the initial scan was clean, all findings have been allow-listed and the hide-accepted view mode is on, or the trust filter hides every classified row), the footer SHALL hide every binding whose action is a no-op in that state — `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, `Sort` — leaving only the bindings that still do something useful: `h` (toggle hide-accepted), `1` / `2` / `3` (trust-filter toggles), `r` (rescan), `Esc` (back), `q` (quit), and `?` (help).

The trust-filter toggles SHALL remain in the empty-state footer for the same reason `h` does: the empty state is reachable through those controls, so they must be usable from it.

The footer SHALL be re-evaluated on every state change that affects the visible-findings set: initial mount, allow-list re-resolve, hide-accepted toggle, and trust-facet toggle. Implementations call Textual's `refresh_bindings()` after such changes so the `Footer` re-queries `check_action`.

#### Scenario: full footer when findings are visible

- **GIVEN** the scan-results screen has at least one visible finding
- **WHEN** the screen is rendered
- **THEN** the footer contains `Inspect`, `Select`, `Allow-list`, mask actions, `Paths`, `Show accepted` or `Hide accepted`, `CONFIRMED`, `REVIEW`, `LOW`, `Sort`, `Re-scan`, `Menu`, `Quit`, `Help`

#### Scenario: empty-state footer after allow-listing the last finding

- **GIVEN** the scan-results screen has exactly one visible finding and `_hide_allowed=True`
- **WHEN** the user allow-lists that finding and the table becomes empty
- **THEN** the footer no longer contains `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, or `Sort`
- **AND** the footer still contains `Show accepted`, `CONFIRMED`, `REVIEW`, `LOW`, `Re-scan`, `Menu`, `Quit`, and `Help`

#### Scenario: empty-state footer after the trust filter hides everything

- **GIVEN** every finding in the scan carries a classified trust level
- **WHEN** the user hides all three trust facets and the table becomes empty
- **THEN** the footer still contains `CONFIRMED`, `REVIEW`, and `LOW`
- **AND** the row-action bindings and `Sort` are hidden

#### Scenario: footer restores when toggling accepted back into view

- **GIVEN** the table is empty and the footer is in its empty state
- **WHEN** the user presses `h` and previously-hidden accepted findings reappear
- **THEN** the footer reverts to the full set of bindings

#### Scenario: trust-filter labels do not change with state

- **GIVEN** the scan-results screen has at least one visible finding and every facet visible
- **WHEN** the user presses `1`, then `2`, then `3`
- **THEN** after every press the footer still reads `CONFIRMED`, `REVIEW`, and `LOW` for those three keys

## REMOVED Requirements

### Requirement: scan-results-keybinding-l

**Reason**: Superseded by the `tui-trust-filter` capability. This requirement specified `l` as a standalone dynamic binding *pair* (`toggle_hide_low_trust` / `toggle_hide_low_trust_off`) whose footer label flipped between `Show low-trust` and `Hide low-trust` — a shape that no longer exists. `l` is now a single footer-less alias for the LOW facet of the trust filter, sharing one action and one piece of state with `3`, so it is specified alongside the facet it toggles rather than as an independent view mode.

**Migration**: No user-facing migration. The `l` key keeps working and keeps doing the same thing to the same findings; only its footer presentation and internal wiring changed. The behaviour this requirement covered is now specified by, in order: `scan-results-trust-filter-keybindings` (the alias itself, its `priority=True` registration, the absence of a footer entry, and scan-results-only scoping), `scan-results-trust-filter-empty-table-recovery` (the alias stays live when the filter empties the table), `scan-results-trust-filter-sort-interaction` (the alias is inert in sort mode), and `scan-results-trust-filter-cursor-selection-and-mask` (cursor placement after a toggle). The one scenario deliberately dropped — `footer label flips with view state` — described the dynamic label pair, which this change removes on purpose; `scan-results-keybindings-bar` now requires the trust-filter labels to be static instead.
