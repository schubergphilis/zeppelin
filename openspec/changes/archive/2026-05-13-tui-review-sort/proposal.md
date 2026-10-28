> **UX revision**: This proposal describes the *original* live-preview design. After implementation we revised three UX decisions: (1) the default sort is Category ascending and visible from open; (2) arrows move a *selection cursor* without re-sorting and `Space` confirms (flips direction on the same column, applies asc on a different column); (3) the selection cursor is rendered with a Rich `[reverse]` highlight on its column header. See the updated `design.md` (Decisions 3, 5, 7, 8) and the rewritten requirements in `specs/tui-review-sort/spec.md` for the authoritative current behaviour. The bullets below in **What Changes** still reference the original live-preview model for archive purposes.

## Why

Operators reviewing scan results in the TUI today see findings sorted by a single fixed key (RED-category first, then file path, then rule_id). Real review work — sweeping through low-confidence noise, comparing matches across the same file, scanning all `Trust: LOW` findings before the rest — is hampered by not being able to reorder the table. Adding interactive sort lets reviewers slice the same scan along whichever axis their current task needs, without rescanning or leaving the screen.

## What Changes

- Add a *sort mode* to the TUI scan-results screen, entered with `s` and exited with `s` or `Esc`.
- Within sort mode, `←` / `→` cycle the active sort across all columns except the selection-mark column (Category, Rule, File:Line, Trust, Confidence, Match), and `Space` flips direction (▲ ↔ ▼).
- Sort changes apply live (no separate apply step). The active column's header carries the ▲/▼ arrow as the sole visual indicator.
- Category and Trust sort by severity (RED → ORANGE → GREEN; HIGH → MED → LOW); textual columns sort alphabetically; Confidence sorts numerically. Tiebreaker: file_path, then rule_id, for stable ordering.
- New columns enter sort mode in ascending order (no per-column direction memory).
- The row cursor stays at its current row position across sorts; the *finding* under the cursor changes as rows reshuffle. Selection state and per-row mask state are preserved (they key on finding identity, not display position).
- Sort selection persists across rescans within the same TUI session via `restore_view_state`. It is not written to disk or to user config.
- In sort mode, normal bindings (`a`/`A`, `m`/`M`, `p`, `h`, `r`, `Enter`, `Space-as-select`, `j`/`k`) are filtered off via `check_action`; only the sort-mode bindings show in the footer. `q` swallows once (exits sort mode), then quits on a second press. `↑`/`↓`/`j`/`k` are ignored in sort mode.
- When the visible-findings set is empty, `s` is hidden from the footer, mirroring the existing empty-state pattern for `Inspect`/`Select`/`Allow-list`.

## Capabilities

### New Capabilities

- `tui-review-sort`: Interactive column-based sort for the TUI scan-results screen — entry/exit, column cycling, direction toggle, ordering semantics per column, cursor and selection preservation, footer behaviour, and rescan persistence.

### Modified Capabilities

<!-- None. The existing TUI behaviour described in `tui-hide-allowed-findings` (allow-list refresh, hide-allowed view mode, cursor preservation across rebuilds, keybindings bar) is not changed by this proposal — sort mode layers on top of it. -->

## Impact

- **Code**: `src/zeppelin/tui/screens.py` (`ResultsScreen`) — new `_display_order: list[int]` indirection layer between `_sorted_findings` and the rendered rows; new sort-mode state flag; new sort-mode bindings and `check_action` rules; column-header label updates to render ▲/▼; `restore_view_state` gains `sort_column` and `sort_direction` fields.
- **No changes** to scanner pipeline, plugin interfaces, allow-list logic, cache, configuration schema, or CLI flags. This is a TUI-only change.
- **Tests**: Textual snapshot/integration tests for the new mode, sort orderings per column, cursor-stays-put behaviour, selection/mask preservation under reorder, and rescan persistence.
- **Docs**: TUI section of USERMANUAL needs a short paragraph on sort mode and its bindings; help screen lists the new chord.
- **Dependencies**: none — uses Textual's existing `DataTable`, bindings, and `check_action` mechanisms.
