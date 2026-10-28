# TUI: Review Sort

## Purpose

Defines the interactive sort mode on the scan-results screen. A sort sub-state entered via `s` lets the user move a selection cursor across the six sortable columns with `Left`/`Right`; `Space` confirms the selection (flips direction on the active column, applies ascending on a new column). The active column header carries the only visible sort arrow (`▲`/`▼`). Sort selection persists across rescans within the same TUI session and is never written to disk.
## Requirements
### Requirement: scan-results-sort-mode-entry-exit

The interactive scan-results screen SHALL provide a `sort mode` sub-state that is entered by pressing the binding `s` and exited by pressing `s` again or `Esc`.

While sort mode is active, the screen's `Footer` SHALL display only the sort-mode bindings (`Left`, `Right`, `Space Apply`, `Esc Done`) and SHALL hide every binding that is meaningful only outside sort mode (`Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, `Paths`, `Show accepted` / `Hide accepted`, the three trust-filter toggles `CONFIRMED` / `REVIEW` / `LOW`, `Re-scan`, `Menu`).

The enumerated list above is illustrative, not exhaustive. The governing rule is the word *only*: any binding added to the scan-results screen that is meaningful outside sort mode SHALL be hidden while sort mode is active, whether or not it is named here. The trust-filter bindings are named explicitly because they were added after this requirement was first written (see `scan-results-trust-filter-sort-interaction`).

While sort mode is inactive, the screen's `Footer` SHALL display the sort-mode-entry binding (`Sort`) alongside the existing scan-results bindings, and SHALL hide the sort-mode bindings.

The `s` binding SHALL only be active on the scan-results screen — the menu, settings, allow-list manager, and inspector screens are unaffected.

On entering sort mode, the sort-mode selection cursor (see `scan-results-sort-mode-column-cycling`) SHALL be initialised to the active sort column.

#### Scenario: pressing s enters sort mode

- **GIVEN** the scan-results screen is displayed with at least one visible finding and sort mode is inactive
- **WHEN** the user presses `s`
- **THEN** sort mode becomes active
- **AND** the footer displays the sort-mode bindings (`Left`, `Right`, `Space Apply`, `Esc Done`)
- **AND** the footer no longer displays `Inspect`, `Select`, `Allow-list`, `Unmask`, `Paths`, `Re-scan`, or `Menu`
- **AND** the footer no longer displays the trust-filter labels `CONFIRMED`, `REVIEW`, or `LOW`
- **AND** the selection cursor is on the active sort column

#### Scenario: pressing s while in sort mode exits sort mode

- **GIVEN** sort mode is active on the scan-results screen
- **WHEN** the user presses `s`
- **THEN** sort mode becomes inactive
- **AND** the footer reverts to the normal scan-results bindings, including the `Sort` entry-binding label and the three trust-filter labels

#### Scenario: pressing Esc while in sort mode exits sort mode without leaving the screen

- **GIVEN** sort mode is active on the scan-results screen
- **WHEN** the user presses `Esc`
- **THEN** sort mode becomes inactive
- **AND** the scan-results screen remains displayed (the `Esc`-as-back-to-menu binding does NOT fire)

#### Scenario: s binding is not active on other screens

- **GIVEN** the user is on the main menu screen
- **WHEN** the user presses `s`
- **THEN** no sort mode is entered (the binding is scoped to the scan-results screen)

### Requirement: scan-results-sort-mode-column-cycling

While sort mode is active, the scan-results screen SHALL move a selection cursor with `Right` and `Left` arrow keys across the six sortable columns in the order they appear in the table: Category, Rule, File:Line, Trust, Confidence, Match.

The selection cursor is a sort-mode-only UI concept. Moving the selection cursor SHALL NOT change the active sort column or direction. The actual sort SHALL only change when the user presses `Space` (see `scan-results-sort-explicit-confirm`).

The selection-mark column (`sel`) SHALL NOT participate in cycling.

Cycling SHALL wrap: pressing `Right` while the cursor is on Match moves it to Category; pressing `Left` while the cursor is on Category moves it to Match.

#### Scenario: Right arrow advances the selection cursor

- **GIVEN** sort mode is active, the active sort is Category, and the selection cursor is on Category
- **WHEN** the user presses `Right`
- **THEN** the selection cursor moves to Rule
- **AND** the active sort remains Category (the column header arrow does NOT move)

#### Scenario: Left arrow steps the selection cursor backward

- **GIVEN** sort mode is active and the selection cursor is on Rule
- **WHEN** the user presses `Left`
- **THEN** the selection cursor moves to Category
- **AND** the active sort is unchanged

#### Scenario: cursor wraps from Match back to Category

- **GIVEN** sort mode is active and the selection cursor is on Match
- **WHEN** the user presses `Right`
- **THEN** the selection cursor moves to Category
- **AND** the active sort is unchanged

#### Scenario: cursor wraps from Category back to Match

- **GIVEN** sort mode is active and the selection cursor is on Category
- **WHEN** the user presses `Left`
- **THEN** the selection cursor moves to Match
- **AND** the active sort is unchanged

#### Scenario: arrow movement alone never changes the active sort

- **GIVEN** sort mode is active and the active sort is Category ascending
- **WHEN** the user presses `Right` six times (cursor walks through every sortable column and wraps back)
- **THEN** the active sort is still Category ascending
- **AND** the table has not been re-sorted

### Requirement: scan-results-sort-explicit-confirm

While sort mode is active, pressing `Space` SHALL apply the selection cursor to the active sort:

- If the selection cursor is on the same column as the active sort, the active sort direction SHALL flip between ascending (`▲`) and descending (`▼`).
- If the selection cursor is on a different column, the active sort column SHALL be set to that column with direction ascending. Any prior direction on that column or on the previously-active column SHALL be discarded — there is no per-column direction memory.

In both cases, the table SHALL be re-sorted and re-rendered immediately, and the active column's header arrow SHALL update synchronously.

Exiting sort mode (`s` or `Esc`) without pressing `Space` SHALL leave the active sort unchanged from what it was on entering sort mode. The selection cursor SHALL be discarded — only the active sort column and direction persist outside sort mode.

#### Scenario: Space on the active column flips ascending to descending

- **GIVEN** sort mode is active, the active sort is Confidence ascending (`▲`), and the selection cursor is on Confidence
- **WHEN** the user presses `Space`
- **THEN** the active sort becomes Confidence descending (`▼`)
- **AND** the Confidence column header shows `▼`
- **AND** the table is re-rendered with rows ordered by descending confidence

#### Scenario: Space on the active column flips descending back to ascending

- **GIVEN** sort mode is active, the active sort is Confidence descending (`▼`), and the selection cursor is on Confidence
- **WHEN** the user presses `Space`
- **THEN** the active sort becomes Confidence ascending (`▲`)

#### Scenario: Space on a different column applies that column ascending

- **GIVEN** sort mode is active, the active sort is Category descending (`▼`), and the selection cursor has been moved to Rule
- **WHEN** the user presses `Space`
- **THEN** the active sort becomes Rule ascending (`▲`)
- **AND** the Rule column header shows `▲`
- **AND** the Category column header no longer shows an arrow

#### Scenario: arrow movement without Space does not change the active sort

- **GIVEN** sort mode is active and the active sort is Category ascending
- **WHEN** the user presses `Right` three times (selection cursor moves to File) and then `Esc`
- **THEN** sort mode becomes inactive
- **AND** the active sort is still Category ascending — File was never applied

#### Scenario: Space outside sort mode does not change the active sort

- **GIVEN** sort mode is inactive on the scan-results screen with at least one row
- **WHEN** the user presses `Space`
- **THEN** the existing select/toggle behaviour fires (toggles selection on the current row and advances)
- **AND** no sort direction change occurs

### Requirement: scan-results-sort-selection-indicator

While sort mode is active, the column under the selection cursor SHALL be visually distinguished from the other column headers using inverse-video text styling (Rich `[reverse]` markup). The indicator SHALL be applied in addition to the active-sort arrow when the selection cursor is on the active sort column.

While sort mode is inactive, no column header SHALL show the inverse-video selection highlight regardless of the value of the underlying selection cursor variable. Outside sort mode, only the active-sort arrow communicates sort state.

The four header label states for a sortable column are:

| State | Visual |
|---|---|
| Plain (not active sort, not selected, or sort mode inactive) | bare label, e.g. `Category` |
| Active sort, not selected (sort mode inactive) | `Category ▲` or `Category ▼` |
| Selected, not active sort (sort mode active) | `Category` rendered with inverse video |
| Active and selected (sort mode active) | `Category ▲` or `Category ▼` rendered with inverse video |

#### Scenario: selection indicator follows the cursor

- **GIVEN** sort mode is active, the active sort is Category ascending, and the selection cursor is on Category
- **WHEN** the user presses `Right`
- **THEN** the selection cursor moves to Rule
- **AND** the Rule column header is rendered with inverse video
- **AND** the Category column header still shows `▲` but no inverse video

#### Scenario: selection indicator suppressed outside sort mode

- **GIVEN** sort mode is inactive and the active sort is Category ascending
- **WHEN** the screen renders
- **THEN** the Category column header shows `▲` only — no inverse-video highlight
- **AND** no other column header shows inverse video

#### Scenario: indicator cleared when sort mode exits

- **GIVEN** sort mode is active, the active sort is Category ascending, and the selection cursor has been moved to Rule
- **WHEN** the user presses `Esc`
- **THEN** sort mode becomes inactive
- **AND** the Rule column header no longer shows inverse video
- **AND** the Category column header still shows `▲`

### Requirement: scan-results-sort-default

When the scan-results screen renders without an explicit sort selection from a prior session (initial mount, or after rescan with no carried-over sort), the active sort SHALL be Category ascending. This is rendered with `Category ▲` on the column header from the very first paint.

Category ascending sorts findings by category rank (RED → AMBER → GREEN, broken by file path then by `rule_id`). Allow-listed findings rank as GREEN regardless of their underlying category, so they are pushed to the bottom of the table — a strict improvement over the prior default for users who allow-list findings during triage.

The default sort is reachable from any other sort by entering sort mode, moving the selection cursor (if needed) to Category, and pressing `Space` until the direction is ascending. There is no separate "reset to default" command.

#### Scenario: initial mount shows Category ▲

- **GIVEN** a scan completes and the scan-results screen is opened for the first time
- **WHEN** the screen renders
- **THEN** the active sort is Category ascending
- **AND** the Category column header shows `▲`
- **AND** no other column header shows `▲` or `▼`
- **AND** findings appear in RED-first order broken by file path then `rule_id`

#### Scenario: rescan with no prior sort restores Category ▲

- **GIVEN** the user has not changed the sort in the current session
- **WHEN** the user presses `r` to rescan and the screen rebuilds
- **THEN** the table renders in Category-ascending order with `Category ▲` on the column header

### Requirement: scan-results-sort-semantics-per-column

Each sortable column SHALL define its ascending order as follows; descending SHALL be the reverse of ascending. All columns SHALL break ties stably using `(file_path, rule_id)`, except File (which breaks ties by `rule_id` after `file_path` and `line_number`).

| Column | Ascending order |
|---|---|
| Category | RED → AMBER → GREEN (severity order, defined by the classification rule) |
| Trust | HIGH → MEDIUM → LOW, with `None` last |
| Rule | `rule_id` lexicographic (case-sensitive) |
| File | `file_path` lexicographic, then `line_number` numeric ascending |
| Confidence | `confidence` numeric ascending (0.0 → 1.0) |
| Match | `finding.match` lexicographic (case-insensitive) |

The Category rank for a finding SHALL be derived from the same classification rule used by `_natural_tlp` (SECRET or PCI rule_id → RED; everything else → AMBER; allow-listed findings rank as GREEN). It SHALL NOT use alphabetical order on the enum's string value.

#### Scenario: Category ascending puts RED before AMBER before GREEN

- **GIVEN** the scan contains at least one finding ranking RED (e.g. SECRET), one ranking AMBER (e.g. INFRASTRUCTURE), and one ranking GREEN (e.g. an allow-listed finding)
- **WHEN** the user activates Category-ascending via sort mode
- **THEN** RED-ranked findings appear above AMBER-ranked findings
- **AND** AMBER-ranked findings appear above GREEN-ranked findings

#### Scenario: Category descending reverses severity order

- **WHEN** the user flips Category to descending via `Space`
- **THEN** GREEN findings appear first, then AMBER, then RED

#### Scenario: Trust ascending puts HIGH first and None last

- **GIVEN** the scan contains findings with `trust_level` values HIGH, MEDIUM, LOW, and None
- **WHEN** the user activates Trust-ascending via sort mode
- **THEN** HIGH findings appear first, then MEDIUM, then LOW, with None-trust findings last

#### Scenario: Confidence ascending sorts numerically low-to-high

- **WHEN** the user activates Confidence-ascending via sort mode
- **THEN** the finding with the lowest `confidence` value appears at the top of the table
- **AND** rows with equal `confidence` are ordered by `(file_path, rule_id)` for stability

#### Scenario: File ascending sorts by path then by line number

- **GIVEN** two findings with the same `file_path` but different `line_number` values
- **WHEN** the user activates File-ascending via sort mode
- **THEN** the finding with the lower `line_number` appears above the one with the higher `line_number`

#### Scenario: Match ascending is case-insensitive

- **GIVEN** two findings whose `match` strings differ only in case (e.g. `"AKIA..."` and `"akia..."`)
- **WHEN** the user activates Match-ascending via sort mode
- **THEN** the two findings are ordered as if their match strings were lowercased before comparison

### Requirement: scan-results-sort-cursor-stays-put

After every live re-sort triggered by a sort-mode key press, the row cursor SHALL remain at the same display-row index it occupied before the press. The *finding* under the cursor changes as rows reshuffle.

If the table is empty when sort mode is exited or if `_hide_allowed` filters out the previously-cursored row, the cursor's behaviour SHALL follow the existing `scan-results-cursor-preservation` rules from the prior `tui-hide-allowed-findings` capability.

#### Scenario: cursor stays at row 3 across sort changes

- **GIVEN** the scan-results screen has the cursor on row 3 of a 10-row visible set, sort mode is active, and the current sort is Category
- **WHEN** the user presses `Right` to switch to Rule-ascending
- **THEN** the cursor is still on row 3 of the re-sorted table
- **AND** the finding under the cursor is whatever finding now occupies row 3 in Rule-ascending order

#### Scenario: cursor stays at row 0 when sorting at the top

- **GIVEN** the cursor is on row 0 and the current sort is Category-ascending
- **WHEN** the user presses `Space` to flip to Category-descending
- **THEN** the cursor remains at row 0
- **AND** the highest-row-0 finding under Category-descending is now under the cursor

### Requirement: scan-results-sort-preserves-selection-and-mask

The selection set (`_selected_rows`) and the per-row unmask set (`_unmasked_rows`) SHALL be unaffected by sort changes. Both sets index findings by their position in the canonical, immutable findings list — not by display-row position — so a finding that is selected or unmasked before a sort SHALL remain selected or unmasked after the sort, regardless of which display row it ends up on.

The selection-mark column (`*`) SHALL render on the row currently occupied by each selected finding after the sort. The masked/unmasked match SHALL likewise follow the finding to its new display row.

#### Scenario: selected finding stays selected after sort

- **GIVEN** the user has selected exactly one finding (its row shows `*`) on the scan-results screen
- **WHEN** the user enters sort mode and changes the sort so the selected finding moves to a different display row
- **THEN** the selected finding still shows `*` on its new display row
- **AND** no other rows show `*`

#### Scenario: unmasked finding stays unmasked after sort

- **GIVEN** the user has unmasked the match on exactly one finding
- **WHEN** the sort changes so the unmasked finding moves to a different display row
- **THEN** the unmasked match continues to display in cleartext on the finding's new row
- **AND** all other rows continue to display masked matches

#### Scenario: bulk allow-list still acts on selected findings after sort

- **GIVEN** the user has selected three findings, exits sort mode, then presses `A`
- **WHEN** the bulk allow-list dialog opens
- **THEN** the dialog presents exactly the three originally-selected findings, regardless of whether the sort changed during the selection workflow

### Requirement: scan-results-sort-composes-with-hide-allowed

Sort SHALL be applied before the `_hide_allowed` view-mode filter. When `_hide_allowed = True`, allow-listed findings SHALL be excluded from the rendered table after sorting determines their order; the active sort SHALL NOT change as a consequence of toggling `_hide_allowed`.

Toggling `_hide_allowed` (via `h`) outside sort mode SHALL preserve the active sort selection and re-render with the same column and direction.

#### Scenario: hide-allowed toggle preserves active sort

- **GIVEN** the user has activated Confidence-descending via sort mode, exited sort mode, and `_hide_allowed = False`
- **WHEN** the user presses `h` to enable `_hide_allowed`
- **THEN** allow-listed findings disappear from the table
- **AND** the remaining (active) findings are still ordered by Confidence descending
- **AND** the Confidence column header still shows `▼`

#### Scenario: sorting while hide-allowed is on does not reveal hidden findings

- **GIVEN** `_hide_allowed = True` and the table currently shows only active findings
- **WHEN** the user enters sort mode and presses `Right` to change the active column
- **THEN** the table re-sorts the visible (active) findings
- **AND** allow-listed findings remain hidden

### Requirement: scan-results-sort-rescan-persistence

The active sort selection SHALL persist across rescans within the same TUI session. The screen's `restore_view_state` (the dict passed to `ResultsScreen.__init__` after rescan) SHALL include two additional keys:

- `sort_column`: one of `"category"`, `"rule"`, `"file"`, `"trust"`, `"confidence"`, `"match"`. Under normal operation this is always one of those six values — there is no longer a "no sort selected" state, since the screen now has a visible default sort (`Category ▲`) from open.
- `sort_direction`: `"asc"` or `"desc"`.

After a rescan, the rebuilt scan-results screen SHALL read these keys and reapply the same sort to the freshly-scanned findings before the first render.

For backwards compatibility with legacy in-memory state from earlier in the same session — including `sort_column = None`, an unknown column name, or any other unexpected value — the rebuilt screen SHALL silently fall back to the default sort (Category ascending) rather than failing. This allows a TUI session that started before this change rolled out to keep functioning across rescans without requiring the user to restart it.

The active sort selection SHALL NOT be written to disk or to user configuration. It exists only for the lifetime of the TUI process.

#### Scenario: sort survives rescan within the same session

- **GIVEN** the user has activated Confidence-descending via sort mode and exited sort mode
- **WHEN** the user presses `r` to rescan and the screen rebuilds with new findings
- **THEN** the rebuilt table is ordered by Confidence-descending
- **AND** the Confidence column header shows `▼`
- **AND** the screen behaves as if the user had just exited sort mode (not in sort mode)

#### Scenario: default sort survives rescan when never changed

- **GIVEN** the user has not changed the sort in the current session
- **WHEN** the user presses `r` to rescan
- **THEN** the rebuilt table renders in Category-ascending order with `Category ▲`

#### Scenario: legacy None sort_column falls back to default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `sort_column = None` (a legacy value from an earlier session before this change)
- **WHEN** the rebuilt screen renders
- **THEN** the active sort is Category ascending
- **AND** no exception is raised

#### Scenario: unknown sort_column falls back to default

- **GIVEN** the rebuilt screen receives a `restore_view_state` with `sort_column = "not_a_real_column"`
- **WHEN** the rebuilt screen renders
- **THEN** the active sort is Category ascending
- **AND** no exception is raised

#### Scenario: sort selection is not persisted to disk

- **GIVEN** the user has activated File-ascending via sort mode and the TUI session is running
- **WHEN** the user quits the TUI and starts a new session against the same scan path
- **THEN** the new session's scan-results screen shows the default sort (Category ascending with `Category ▲`)
- **AND** no configuration file on disk has been modified by the previous session's sort selection

### Requirement: scan-results-sort-empty-state-and-q-handling

When the visible-findings set on the scan-results screen is empty (clean scan, or all findings hidden by `_hide_allowed`), the `s` (Sort) binding SHALL be hidden from the footer and pressing `s` SHALL NOT enter sort mode. This mirrors the existing empty-state behaviour for `Inspect`, `Select`, `Allow-list`, `Allow-list bulk`, `Unmask`, `Mask`, `Unmask all`, `Mask all`, and `Paths` defined in `scan-results-keybindings-bar`.

While sort mode is active, the global `q` (Quit) binding SHALL be filtered off and a sort-mode `q` action SHALL exit sort mode instead. After sort mode exits, the next press of `q` SHALL quit as normal.

While sort mode is active, the cursor-navigation bindings `Up`, `Down`, `j`, and `k` SHALL be filtered off (`check_action` returns `False`). They SHALL NOT cycle the sort, scroll the table, or move the cursor in this mode.

#### Scenario: empty table hides Sort binding

- **GIVEN** the scan-results screen has no visible findings (clean scan, or all findings allow-listed and `_hide_allowed = True`)
- **WHEN** the screen renders
- **THEN** the footer does not contain `Sort`
- **AND** pressing `s` does not enter sort mode

#### Scenario: empty table after allow-list hides Sort binding

- **GIVEN** `_hide_allowed = True` and the screen has exactly one visible finding with sort mode inactive
- **WHEN** the user allow-lists that finding and the table becomes empty
- **THEN** the footer no longer contains `Sort`

#### Scenario: q in sort mode swallows once

- **GIVEN** sort mode is active on the scan-results screen
- **WHEN** the user presses `q`
- **THEN** sort mode becomes inactive
- **AND** the application does NOT quit
- **AND** the scan-results screen is still displayed in the normal (non-sort) mode

#### Scenario: q after exiting sort mode quits

- **GIVEN** sort mode has just been exited via the previous `q` press
- **WHEN** the user presses `q` a second time
- **THEN** the application quits as normal

#### Scenario: arrow and j/k keys are ignored in sort mode

- **GIVEN** sort mode is active with the cursor on row 3 of a 10-row visible set
- **WHEN** the user presses `Up`, `Down`, `j`, or `k`
- **THEN** the cursor remains on row 3
- **AND** the active sort column does not change
- **AND** the table does not scroll

### Requirement: scan-results-sort-header-arrow-indicator

The active sort column's header label SHALL be suffixed with `▲` (ascending) or `▼` (descending). All other column headers SHALL show no arrow. Because the screen has a visible default sort (Category ascending), exactly one sortable column SHALL show an arrow at any time.

The arrow SHALL update synchronously with every applied sort change. Selection-cursor movement (`Left`/`Right`) SHALL NOT move the arrow — only `Space` (which applies the selection) does. Direction-toggling (`Space` on the active column) flips the arrow on the active column.

The arrow SHALL persist when sort mode is exited.

#### Scenario: arrow appears on the active column only

- **GIVEN** the user has activated Trust-ascending via sort mode
- **WHEN** the screen renders
- **THEN** the Trust column header reads `Trust ▲`
- **AND** no other column header shows `▲` or `▼`

#### Scenario: arrow stays put while the selection cursor moves

- **GIVEN** sort mode is active and the active sort is Category ascending (Category header shows `▲`)
- **WHEN** the user presses `Right` (selection cursor moves to Rule)
- **THEN** the Category column header still shows `▲`
- **AND** the Rule column header does NOT show `▲`

#### Scenario: arrow moves when Space applies a different column

- **GIVEN** sort mode is active, the active sort is Category ascending, and the selection cursor has been moved to Rule
- **WHEN** the user presses `Space`
- **THEN** the Category column header no longer shows `▲`
- **AND** the Rule column header now shows `▲`

#### Scenario: arrow flips when Space toggles direction on the active column

- **GIVEN** sort mode is active, the active sort is Confidence ascending, and the selection cursor is on Confidence (Confidence header shows `▲`)
- **WHEN** the user presses `Space`
- **THEN** the Confidence column header shows `▼`
- **AND** no other column header shows an arrow

#### Scenario: arrow persists after exiting sort mode

- **GIVEN** the user has activated File-descending and exited sort mode
- **WHEN** the screen continues to be displayed in normal mode
- **THEN** the File:Line column header still shows `▼`
- **AND** the table remains in File-descending order

