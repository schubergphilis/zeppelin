## Why

The Zeppelin TUI has no in-app help and its hand-typed keybinding bars have drifted out of sync with the actual `BINDINGS`. On the Scan Review screen the bar advertises "m Unmask" but omits `M` (toggle all masks), `A` (bulk allow-list), and `space` (select) — all of which work but are invisible to users (`src/zeppelin/tui/screens.py:447-452` vs the `BINDINGS` list at `screens.py:405-418`). There is no `?`, `h`, or `F1` binding anywhere in the codebase, so users have no way to discover the full keymap from inside the app.

This is a usability regression waiting to happen on every new screen we add: each hand-written bar is a manual mirror of the `BINDINGS` list, and the two will keep drifting. The fix is to use the primitives Textual already ships — `Footer` (auto-rendered from `screen.active_bindings`), `HelpPanel` (right-docked help), `Binding.Group` (section headers), and `check_action` (context-sensitive enabling). All of these are present in the installed version (Textual 8.2.3, see `pyproject.toml:24`).

A secondary user complaint that lives in the same screen — bulk-mask toggle (`M`) gives no feedback about what state the table is in — gets fixed in the same change because surfacing the binding without surfacing the state would be half a fix.

## What Changes

This change covers Phase 1 (footer drift), Phase 2 (in-app help), and Phase 3 (visible bulk-mask state and rescan continuity) from the UX review. It deliberately defers all other findings to follow-up changes.

### Phase 1 — Replace hand-typed keybinding bars with Textual's `Footer`

- Every non-modal screen renders Textual's built-in `Footer` widget instead of a hand-written `Static` keybinding string. The footer is fed automatically from each screen's `BINDINGS`.
- Bindings with a user-meaningful description flip to `show=True` (or drop the `show=False` argument). Vim aliases (`j`, `k`) and platform-duplicate keys stay `show=False`.
- Modal dialogs (`AllowListDialog`, `EditReasonDialog`, `DeleteConfirmDialog`, `ListEditorModal`, `ConfirmDiscardModal`) are unchanged. Their in-dialog hint strings are part of the dialog frame, not a global footer.

### Phase 2 — Add in-app help

- New `ZeppelinScreen` base class (a thin subclass of `textual.screen.Screen`) provides the common bindings shared by every non-modal screen: `escape`/back, `q`/quit, `?`/`F1`/help.
- The default help surface is Textual's built-in `HelpPanel` (right-docked split). A centered modal alternative (`HelpModal(ModalScreen)` rendering `BindingsTable(self.screen)`) is evaluated in `design.md` as a fallback for narrow terminals.
- Modal screens (`ModalScreen[T]` subclasses) do NOT inherit `ZeppelinScreen` and do NOT get the help binding — pulling up help on top of an open modal is bad UX.
- All non-modal screens migrate onto the base. `MainMenuScreen` gets a no-op `go_back` (root of the stack). `SettingsScreen` keeps its own dirty-check overrides.

### Phase 3 — Visible bulk-mask state and rescan continuity

- The Scan Review status bar shows a mask-state indicator (`[masked]` / `[revealed]` / `[mixed]`), driven by the existing `_unmasked_rows` set (`screens.py:587-598`, `1386-1399`).
- The footer label for the `m` and `M` bindings reflects what the *next* press will do (live label via `check_action`).
- When the row selection set is non-empty, the status bar shows a "(N selected)" suffix next to the existing summary line.
- `action_rescan` on Scan Review (`screens.py:718-721`) and Allow-list Management (`screens.py:1425-1433`) preserves the relevant view state across the rescan: cursor row, `_unmasked_rows`, `_truncate_paths`, and (with caveats — see `design.md`) `_selected_rows`.

### Out of scope (deferred)

- Reconciling `a` vs `A` semantics (single vs bulk allow-list) — flagged in `design.md`, decision deferred.
- Modals accepting `q` consistently with main screens.
- `ScanningScreen` Esc/Ctrl+C cancellation (touches the worker lifecycle).
- Inspector `n`/`p` next/prev navigation, `o` open-in-editor.
- Sort/filter on results table.
- Diff scans, SARIF export, allow-entry move-between-scopes.
- Empty-state copy improvements.

## Capabilities

### New Capabilities

- `cli/tui-shell`: the chrome and shell of the Textual TUI — keybinding presentation contract (footer is the source of truth, not hand-typed strings), in-app help surface, common screen-level bindings (`escape`, `q`, `?`/`F1`), and the rule that modal screens do not surface help.

### Modified Capabilities

- None. The TUI's chrome has not previously been specified — there is no existing `cli/tui-*` capability in `openspec/specs/`. The only TUI behavior touched in current specs is the allow-list source attribution in `pipeline/allow-list`, which this change does not modify.

## Impact

### Code

- `src/zeppelin/tui/screens.py` — replace `Static` keybinding bars (~155-158, 447-452, 837-843) with `Footer()`; flip `show=False` → `show=True` on user-facing bindings; add `BINDING_GROUP_TITLE` and `Binding.Group` headers where helpful; add a status-bar mask-state indicator on `ResultsScreen`; preserve view state across `action_rescan` (~718-721, 1425-1433).
- `src/zeppelin/tui/settings.py` — replace `Static` keybindings widget (~768-772) with `Footer`; convert `_update_keybindings_bar` (~1811-1833) to `check_action`-driven dynamic labels; preserve dirty-state asterisk via the binding description.
- New file (location per `design.md`) — `ZeppelinScreen` base class with shared bindings and `Footer` mounting.
- Optional new file — `HelpModal(ModalScreen)` if the design recommends it as a narrow-terminal fallback.

### Dependencies

- `pyproject.toml:24` currently pins `textual>=1.0`. `HelpPanel` and `BindingsTable` exist from Textual ~0.79+; `Binding.Group` exists from ~0.85+. Tighten the pin to `textual>=8.2,<9` and document the upgrade gate (see `design.md`).

### Tests

- `tests/test_tui.py` has multiple tests that assert on the hand-typed `Static` keybinding widgets by ID (`#menu-keybindings`, `#keybindings-bar`, `#allowmgmt-keybindings`, `#settings-keybindings`, `#delete-confirm-keybindings`). These need to be rewritten to assert against `Footer` content via `screen.active_bindings` or `Footer` widget children — except for the modal `#delete-confirm-keybindings` test which stays as-is (modals are unchanged).
- New tests for the help binding (`?` / `F1` opens help, `escape` closes it), for the mask-state indicator, and for rescan state preservation.

### Documentation

- `docs/USERMANUAL.md` — document `?` / `F1` for help and `q` / `escape` consistency across non-modal screens.
- `docs/design/ARCHITECTURE.md` — note the TUI shell contract: `Footer` is the source of truth for keybindings; non-modal screens inherit `ZeppelinScreen`.
