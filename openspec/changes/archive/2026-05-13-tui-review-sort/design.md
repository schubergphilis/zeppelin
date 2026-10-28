## Context

`ResultsScreen` (`src/zeppelin/tui/screens.py:372`) renders a `DataTable` of seven columns (`sel`, `category`, `rule`, `file`, `trust`, `confidence`, `match`) populated from `self._sorted_findings: list[Finding]`. That list is built once at construction:

```python
self._sorted_findings = sorted(result.active_findings, key=_sort_key)
```

`_sort_key` returns `(priority, file_path, rule_id)` with `priority = 0` for RED-category, `1` otherwise — i.e., RED first, then ORANGE, broken by file then rule. There is no UI control over sort.

A pile of state on the screen indexes into `_sorted_findings` by position:

- **Row keys** in the `DataTable` are `str(idx)` where `idx` is the index into `_sorted_findings`. This is what `_current_cursor_idx`, `on_data_table_row_highlighted`, `_visible_findings`, and `_restore_cursor` rely on for finding identity.
- **`_unmasked_rows: set[int]`** tracks which findings have their match revealed.
- **`_selected_rows: set[int]`** tracks bulk-action selection.
- **`_restore_view_state`** survives rescan and stores `cursor_row` (an index into `_sorted_findings`), `unmasked_rows`, and `truncate_paths`.

The hide-allowed view mode (added by `tui-hide-allowed-findings`) introduces `_visible_findings()`, which yields `(orig_idx, finding)` pairs filtered against `_hide_allowed`. Original indices are preserved across the filter so row keys remain stable. Sort needs to compose with this — sort defines the *order* of the pairs, hide-allowed filters them.

Existing single-letter bindings on the screen: `Esc`, `Enter`, `Space`, `a`, `A`, `m`, `M`, `p`, `h`, `r`, `j`, `k`, `q`. The screen also uses Textual's `check_action` to dynamically filter the footer (e.g., `m` shows `Unmask` vs `Mask` depending on cursor state, `Inspect`/`Select` hide when the table is empty).

## Goals / Non-Goals

**Goals:**

- Let users reorder the scan-results table by any column except `sel`, in either direction, without rescanning.
- Preserve the screen's existing invariants: row-key-as-finding-identity, mask state per finding, selection set per finding, hide-allowed view mode.
- Keep the cursor at its row position across sorts (the *finding* under the cursor changes as rows reshuffle).
- Persist the active sort across rescans within a TUI session.
- Keep the implementation surgical — touch only `ResultsScreen` and the `restore_view_state` shape.

**Non-Goals:**

- Multi-column sort (primary + secondary user-chosen). A stable secondary by `(file_path, rule_id)` is enough for v1.
- Persisting sort selection to disk or to user config. Per-session only.
- Sorting the `sel` column.
- Sorting in the allow-list management screen — out of scope here.
- Mouse / column-header click. The TUI is keyboard-driven.
- A "reset to default sort" command. The default sort is reachable by sorting Category ascending; no extra key needed.

## Decisions

### Decision 1: Indirection via `_display_order`, not in-place mutation of `_sorted_findings`

A `_display_order: list[int]` maps display-row position → original index in `_sorted_findings`. `_sorted_findings` itself is never reordered after construction.

```
_sorted_findings  (canonical list, index = "original index" = finding identity)
        │
        │   indexed by orig_idx (immutable)
        ▼
_display_order : list[int]   ← display-row N points at _sorted_findings[_display_order[N]]
        │
        │   filtered by _hide_allowed
        ▼
visible rows on screen
```

- Row keys (`str(orig_idx)`) stay stable across sorts.
- `_unmasked_rows` and `_selected_rows` stay valid without remapping — they continue to index into `_sorted_findings`.
- `_restore_view_state.cursor_row` and `unmasked_rows` continue to mean what they mean today.
- `_visible_findings()` becomes `[(i, _sorted_findings[i]) for i in _display_order if not (_hide_allowed and _sorted_findings[i].allowed)]`.

**Alternative considered**: re-sort `_sorted_findings` in place and remap every dependent set. Rejected — five fragile remaps, including `_restore_view_state`, with no upside.

### Decision 2: Sort mode is a sub-state of `ResultsScreen`, not a new screen

A boolean `_sort_mode: bool` flag, plus `check_action()` filtering on every binding. Entering sort mode flips the flag and calls `refresh_bindings()`; exiting does the same.

In sort mode, `check_action` returns `False` for all "normal" bindings (`a`, `A`, `m`, `M`, `p`, `h`, `r`, `Enter`, `Space`-as-select, `j`, `k`, `Esc`-as-back) and `True` for the new sort-mode bindings (`Left`, `Right`, `Space`-as-direction-toggle, `Esc`-as-done, `s`-as-toggle, `q`-as-swallow-once). Outside sort mode, the inverse holds. `Space` and `Esc` end up in two binding pairs filtered by mode — same dynamic-label trick the screen already uses for `m`/`M` and `h`.

**Alternative considered**: a separate `SortPickerScreen` pushed via `app.push_screen`. Rejected — the live preview requires the picker to be on top of, and synchronised with, the results table; running them as separate screens duplicates state and forces a callback hand-off when the picker closes.

### Decision 3: Explicit confirm via `Space`, no live preview (revised)

Each `Left`/`Right` press moves a *selection cursor* across the sortable columns; the active sort does not change. Pressing `Space` applies the selection: if the cursor is on the active sort column, direction flips; if on a different column, that column becomes the active sort ascending.

This is a reversal of the original "live preview" decision. After driving the original implementation we found that:

- Live re-sort on every arrow press makes exploratory navigation expensive — every accidental `Right` reorders the table and disrupts what the user was looking at. Predictability beats interactivity for a triage screen.
- A two-step model (move cursor with arrows, confirm with `Space`) lets users browse the column list without committing. The cost of "wrong sort" was small in the original design, but the cost of "no commit step" was that you couldn't browse at all.
- Direction flipping is now a single `Space` from the moment the user enters sort mode, because the selection cursor is seeded on the active sort column on entry. The common case (flip direction on the current sort) is unchanged — still one keystroke.

A `_sort_selection` instance attribute tracks the cursor; it is reset to the active sort column on every entry to sort mode and discarded on exit. Not persisted across rescans — pure UI state.

**Alternative considered**: keep live preview but add a "stop committing" key. Rejected — adds a third mode for what is fundamentally a "commit yes/no" decision the user can express more simply with `Space`.

**Alternative considered**: have `Right`/`Left` move the cursor *and* trigger live preview. Rejected — defeats the predictability goal that motivated the revision.

**Performance**: with the explicit-commit model, sort runs at most once per `Space` press. Even for very large scans this is well within budget.

### Decision 4: Cursor stays at its row position across sorts

After re-sorting, the cursor stays at the same display-row index. The *finding* under the cursor is now whatever ended up at that row — typically a different finding than before the sort.

**Alternative considered**: track the finding under the cursor and move the cursor to follow it ("cursor follows identity"). Rejected on user direction: position-keeping makes sort feel like "bring new content to my cursor", which matches the intent of pressing `→` to scan through different orderings. Identity-following would defeat that.

Practical consequence: `_unmasked_rows` and `_selected_rows` are still keyed by orig_idx, so the *finding's* mask/selection state moves with it visually — only the cursor stays put.

### Decision 5: Sort semantics per column

| Column | asc | tiebreaker |
|---|---|---|
| Category | RED → ORANGE → GREEN | file_path, rule_id |
| Trust | HIGH → MED → LOW (None last) | file_path, rule_id |
| Rule | rule_id alphabetical | file_path, rule_id |
| File | file_path alphabetical, then line_number | rule_id |
| Confidence | numeric ascending (0.0 → 1.0) | file_path, rule_id |
| Match | finding.match alphabetical (case-insensitive) | file_path, rule_id |

Severity ordering for Category and Trust is enum-driven, not alphabetical, because alphabetical (`INFRASTRUCTURE`, `PII`, `SECRET`) buries impact under typography. `None` trust levels sort last in asc to keep them out of the way of triage.

The default sort is **Category ascending** — `_sort_column` is initialised to `"category"` and `_sort_direction` to `"asc"` from the moment `ResultsScreen` is constructed. The Category-asc key (category rank → file → rule_id) reproduces the prior implicit "RED first, then ORANGE, then by file" ordering bit-for-bit on fresh scans, and is a strict improvement after allow-listing because allowed findings rank as GREEN and sink to the bottom.

The default is rendered with a visible `Category ▲` arrow on the column header from the first paint — there is no longer a "no sort selected" mode. The previous nullable design (`sort_column = None` for default) has been retired.

### Decision 6: Newly-applied columns sort ascending, no per-column memory

When the user presses `Space` while the selection cursor is on a column other than the active sort, that column becomes the active sort with direction `asc`, regardless of what direction the previous active sort had or whether the newly-selected column had been the active sort earlier in the same session. Pressing `Space` again (with the cursor still on it) flips it to `desc`.

**Alternative considered**: per-column memory (each column remembers its last direction) or sticky direction (the newly-applied column inherits the previously-active direction). Rejected — both add hidden state the user can't see. "Always asc on a new column" is predictable: `Space` on a column you haven't yet sorted always means "sort that column low-to-high".

### Decision 7: Visual feedback — active-sort arrow and sort-mode selection highlight (revised)

Two independent indicators on the column headers:

1. **Active-sort arrow** — the column currently driving the row order has its label suffixed with `▲` (asc) or `▼` (desc). Every other sortable column shows no arrow. Visible at all times, in and out of sort mode.
2. **Selection-cursor highlight** — *while sort mode is active*, the column under the selection cursor has its label rendered with inverse video (Rich `[reverse]…[/reverse]` markup). Outside sort mode the highlight is suppressed regardless of the underlying selection cursor variable.

When the selection cursor sits on the active sort column (e.g. immediately on entering sort mode, or after applying), the header shows both the arrow and the inverse highlight — they compose visually, e.g. `[reverse]Category ▲[/reverse]`.

The two indicators are independent because, under the explicit-confirm model, the user needs to see *both* "what is the table currently sorted by" (arrow) and "what column will Space act on next" (highlight). With live-preview these were always the same column; under explicit-confirm they can diverge.

**Implementation**: column labels are produced by `_column_label`, which returns a `rich.text.Text` built from a markup string. `add_column` and `_update_column_headers` consume `Text` objects; markup is parsed via `Text.from_markup`.

**Verified**: Textual's `DataTable` renders Rich `Text` column labels with their style spans intact. Inverse video shows up as terminal-reverse-video in the headers. No bracket-style fallback needed.

**Alternative considered**: skip the inverse highlight and rely on the footer changing to "sort mode" for state cues. Rejected — the user still needs to know which column the cursor is on, and there's no other on-screen indicator of cursor position.

### Decision 8: Extend `restore_view_state` for rescan persistence

Two new optional keys:

```python
restore_view_state = {
    "cursor_row": int,
    "unmasked_rows": set[int],
    "truncate_paths": bool,
    "sort_column": str,    # one of "category", "rule", "file", "trust",
                           # "confidence", "match"
    "sort_direction": str, # "asc" | "desc"
}
```

Under normal operation `sort_column` is always one of the six valid column names — there is no longer a "no sort selected" mode (see Decision 5). On screen rebuild after rescan, both keys are read and `_display_order` is recomputed before the first render.

**Legacy compatibility**: a long-running TUI session may have produced a `restore_view_state` with `sort_column = None` (the previous nullable sentinel) before this change rolled out. The constructor treats any non-recognised value (including `None`, an unknown string, or a missing key) as "fall back to the default — Category ascending" rather than raising. This avoids forcing the user to restart the TUI just because the state shape changed. The fallback path is otherwise unreachable in current code.

**Alternative considered**: write the active sort to user config. Rejected — sort is a per-task choice, not a personal preference. Surviving rescan within the same session is enough.

### Decision 9: Empty-state and `q` handling

- `s` is hidden from the footer when `_visible_findings()` is empty (clean scan or all findings hidden by `_hide_allowed`). Mirrors the existing `Inspect`/`Select`/`Allow-list` empty-state filter.
- In sort mode, `q` exits sort mode (no quit). A second `q` in normal mode quits as before. This is implemented as a sort-mode-specific `q` binding that fires `action_exit_sort_mode`, with the global quit binding filtered off via `check_action` while sort mode is on.
- `↑`/`↓`/`j`/`k` are filtered off in sort mode (they don't move the cursor and don't cycle the sort either — explicitly ignored to avoid surprises).

## Risks / Trade-offs

[Live re-sort on every arrow press could feel slow at very large scan sizes (10k+ findings)] → Acceptable for v1 — current scan sizes are well under that. If reports of sluggishness arrive, debounce arrow events or only re-sort on key release.

[Cursor-stays-put surprises users who expect "sort follows my finding"] → Mitigated by the explicit user choice during exploration. The header arrow makes it obvious the sort changed; the row a user was inspecting can be returned to via `Enter` (Inspect) on the new finding under the cursor, or by re-pressing `Enter` after navigating.

[Severity ordering for Category/Trust is non-obvious — users might expect alphabetical] → Mitigated by the header arrow (which flips intuitively when `Space` is pressed) and by the fact that severity-asc lines up with the existing default screen layout (RED first). USERMANUAL must call this out.

[`q` exits sort mode then quits on second press — risks accidental data loss if the user expected single-press quit] → Acceptable. Sort mode is explicit (user pressed `s`); the footer shows `Esc Done` while in sort mode; one-key quit-from-modal is uncommon in TUIs. Mitigation: USERMANUAL describes the two-step quit from sort mode.

[`restore_view_state` schema change could break older serialised state] → Not actually a risk: `restore_view_state` is held in memory for the lifetime of the TUI session and never written to disk. New keys default to `None`/`"asc"` when absent.

[Sort semantics for Trust when `trust_level` is None — putting None last in asc could surprise] → Documented in spec; alternative would be "None first" but that buries unknowns above known values, which is worse for a triage screen.

## Open Questions

None remaining — all decisions resolved during the explore session preceding this proposal.
