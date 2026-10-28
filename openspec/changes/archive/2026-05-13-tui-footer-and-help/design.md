## Context

The Zeppelin TUI is built on Textual (`pyproject.toml:24` pins `textual>=1.0`; the installed version is 8.2.3). The current code suppresses Textual's auto-rendered `Footer` by setting `show=False` on every `Binding` and rendering a hand-typed `Static` keybinding string at the bottom of each screen instead. There is no `?`, `h`, or `F1` binding anywhere in `src/zeppelin/tui/`.

Concrete drift today (verified):

| Screen | Hand-typed bar | Bindings actually present | Drift |
|---|---|---|---|
| `MainMenuScreen` | "↑↓ Navigate │ Enter Select │ q Quit" (`screens.py:155-158`) | bindings live on `ZeppelinApp`, not the screen — list-view inputs handled inline | Minor; bar matches the visible inputs |
| `ResultsScreen` | "↑↓ Navigate │ Enter Inspect │ Space Select │ a Allow-list │ m Unmask │ p Paths │ r Re-scan │ Esc Menu │ q Quit" (`screens.py:447-452`) | adds `M` (toggle all), `A` (bulk allow), `j`, `k` (`screens.py:405-418`) | Significant — `M` and `A` are both reported user pain |
| `AllowListManagementScreen` | "↑↓ Navigate │ e Edit reason │ d Delete │ D Delete all stale │ m Unmask │ M Unmask all │ r Re-scan │ Esc Menu │ q Quit" (`screens.py:837-843`) | matches the visible bindings | Low |
| `SettingsScreen` | dynamic bar updated by `_update_keybindings_bar` (`settings.py:1811-1833`) keyed off `_footer_context` and `_dirty` | bar reflects context | Behavior is correct but logic is hand-rolled |

Modal screens (`AllowListDialog`, `EditReasonDialog`, `DeleteConfirmDialog`, `ListEditorModal`, `ConfirmDiscardModal`) use in-dialog hint strings as part of the dialog frame. They are intentionally out of scope for this change.

Dependency surface used by this change:
- `Footer` — auto-recomposes from `screen.active_bindings`. Honors `show` / `description` / `priority` on `Binding`.
- `HelpPanel` — right-docked split, wired to `app.action_show_help_panel()` in Textual core. Available since ~0.79.
- `Binding.Group` — section headers in the help surface. Available since ~0.85.
- `BINDING_GROUP_TITLE` — Screen-level title for grouped bindings.
- `check_action(action, parameters)` — Screen hook; returning `False` removes the binding from `active_bindings` and the footer; returning a different `Binding` lets you change the description live (which is how the live "m → mask all" / "m → reveal all" label works).

## Goals / Non-Goals

**Goals**
- Footer is the single source of truth for keybindings on non-modal screens. New bindings appear in the footer automatically.
- Every non-modal screen has a discoverable help binding (`?` / `F1`) that shows the full keymap.
- Bulk-mask state is visible in the Scan Review status bar, and the `m` / `M` footer label reflects what the next press will do.
- Scan Review and Allow-list Management preserve cursor row, mask state, and path-truncation state across `action_rescan` so users don't lose triage context.
- The change is incremental: each phase ships independently and is visibly useful on its own.

**Non-Goals**
- Reconciling `a` (single allow-list) vs `A` (bulk allow-list) semantics. This is a model decision (drop one? rename?) and is flagged as Decision 5 below for a follow-up change.
- Modal `q`-to-close consistency. Modals already have working close paths via `escape` and dialog-internal buttons.
- `ScanningScreen` cancellation (Esc / Ctrl+C). This couples to the worker lifecycle and warrants a separate change.
- New navigation features in the inspector (next/prev/open).
- Restructuring the screen-stack architecture itself.

## Decisions

### Decision 1: Help surface — Textual `HelpPanel` (default), with `HelpModal` deferred

**Choice**: Bind `?` and `F1` to `app.action_show_help_panel`. This opens Textual's built-in right-docked help panel showing all bindings on the active screen, grouped via `Binding.Group` headers.

**Alternatives considered**:
- Centered modal (`HelpModal(ModalScreen)` rendering `BindingsTable(self.screen)`, ~30 LOC). Better on narrow terminals (<100 cols) where the right-docked panel eats the entire visible width. Worse for muscle memory because it stacks on the screen stack and changes focus more aggressively.
- Hand-built static help screen. Rejected — drift problem all over again.

**Rationale**: `HelpPanel` is free, already supports `Binding.Group`, and its description text is sourced from each `Binding`'s `description` so it never drifts. The narrow-terminal concern is real but rare for this tool's primary audience (CI/CD operators and security engineers running on modern terminals), and `HelpPanel` degrades to scrolling rather than truncation. If telemetry or user reports show narrow-terminal users in practice, follow up with `HelpModal` as a configurable alternative — that fits in ~30 LOC and can be selected via a `--help-style` Textual setting or a config knob. Document the fallback path in the user manual but do not implement it now.

### Decision 2: Common base class for non-modal screens

**Choice**: Introduce `ZeppelinScreen(textual.screen.Screen)` at `src/zeppelin/tui/base.py`. It provides:

- Shared `BINDINGS`: `escape` → `go_back`, `q` → `quit_app`, `question_mark,f1` → `show_help_panel`.
- Default `compose` mounts `Footer()` after `yield from super().compose()` (or via a child-class hook) — this avoids forcing every screen to remember to include it.
- Default `action_go_back` that pops the screen if `len(self.app.screen_stack) > 1`, otherwise no-ops. This makes `MainMenuScreen` (root of stack) work without a special-case override.
- Default `action_quit_app` that calls `self.app.exit()`.
- Default `action_show_help_panel` that delegates to `self.app.action_show_help_panel`.

`SettingsScreen` overrides `action_go_back` and `action_quit_app` to keep its dirty-check confirmation dialog; nothing else changes.

Modal screens (`ModalScreen[T]` subclasses) do **NOT** inherit `ZeppelinScreen`. They keep their existing escape/dismiss handling. Pulling up help on top of a modal is bad UX; the help binding only makes sense on the underlying screen.

**Alternatives considered**:
- Mixin instead of base class. Rejected — Textual screens already mix in a fair amount; another mixin obscures MRO. A direct base is clearer.
- App-level bindings instead of screen-level. Rejected — app-level bindings show in the footer of every screen including modals, which is exactly the situation we're trying to avoid for help.

### Decision 3: Rescan state preservation — pass-through, not rebuild-in-place

**Choice**: When the user presses `r` on Scan Review or Allow-list Management, capture the relevant view state (cursor row index, `_unmasked_rows`, `_truncate_paths`, optionally `_selected_rows`) and pass it as a kwargs bundle to the new screen the rescan creates.

The `ScanningScreen` constructor stays the same (it doesn't carry view state). The new `ResultsScreen`/`AllowListManagementScreen` it pushes after the worker finishes accepts a new optional `restore_view_state: dict | None = None` parameter. Inside `on_mount`, after the table is populated, the screen restores cursor/mask/path state from that dict if present.

**Alternatives considered**:
- **Rebuild in place**: keep the existing screen, swap out the `_sorted_findings` list and refresh the table after the worker reports completion. Avoids a new constructor parameter and avoids state shuttling, but ties the screen to the worker lifecycle (the screen has to know when the rescan finishes, register a listener, etc.) and forces it to handle "rescan failed" mid-screen. Higher coupling, larger blast radius.
- **App-level state store**: stash view state in an attribute on `ZeppelinApp` and have the new screen read from it. Cleaner constructor signatures but adds a global, and "global mutable state in the app" tends to leak across unrelated screens.

**Rationale**: Pass-through has the smallest blast radius. The screen ctor signature grows by one optional kwarg; the rescan call site (two places: `screens.py:718-721` and `1425-1433`) collects state and passes it through. No new app-level coupling, no new lifecycle entanglements with workers.

### Decision 4: Should row selection survive rescan?

**Choice**: **No** — clear `_selected_rows` after rescan but preserve cursor row, `_unmasked_rows`, and `_truncate_paths`.

**Rationale**: Selection identifies findings by row index in `_sorted_findings`. After a rescan the finding list can change in any direction — additions, removals, reorderings (sort key uses confidence and rule_id, both of which can shift). Carrying integer row indices across a rescan would silently re-target the selection at unrelated findings. Selection by *finding identity* (e.g., (rule_id, file_path, line_number, match_redacted) tuple) would survive cleanly, but that's a larger change than this scope warrants.

`_unmasked_rows` and cursor have the same identity-vs-index issue, but the failure mode is benign: a stale unmask shows a redacted match for one extra row, a stale cursor lands on a nearby finding. Selection's failure mode is action-at-a-distance — the user presses `A` thinking they're allow-listing the three rows they marked, and they end up bulk-allow-listing three completely different findings. Asymmetric blast radius.

If the user feedback signal points at "I lose my selection on rescan", a follow-up change can move all three sets to identity-keyed storage at once.

### Decision 5: Defer `a` vs `A` reconciliation

`a` opens the single-finding allow-list dialog (`screens.py:412`). `A` opens the bulk allow-list dialog (`screens.py:413`). With selection now visible (Phase 3), it is reasonable to ask whether `A` should be removed entirely (use selection + `a`) or whether `a` should auto-detect "selection exists → bulk; otherwise → single".

**Choice**: **Don't decide here**. This change makes both bindings visible in the footer and lets users pick. A follow-up change owns the model decision.

**Rationale**: The Phase 1–3 work is purely chrome (visibility and continuity). Changing key semantics is a behavior change with its own training-cost ledger. Bundling them risks user complaints landing on the wrong fix.

### Decision 6: Tighten the Textual version pin

**Choice**: Update `pyproject.toml:24` from `textual>=1.0` to `textual>=8.2,<9`.

**Rationale**: `HelpPanel` and `BindingsTable` arrived ~0.79; `Binding.Group` arrived ~0.85; `check_action` returning a `Binding` arrived in ~0.50. Pinning `>=1.0` is misleading because that version doesn't actually expose the surface this change relies on. `>=8.2` matches the version installed today and gives a known-good floor. `<9` caps to the current major to avoid being surprised by a breaking change.

The upgrade gate: when Textual 9 lands, run the TUI snapshot suite, validate `HelpPanel` and `Footer` rendering, and bump the cap. Document this in `docs/USERMANUAL.md` under "TUI requirements".

### Decision 7: Live `m` / `M` description via `check_action`

**Choice**: `ResultsScreen.check_action` returns a `Binding` with description `"Mask all"` when `_unmasked_rows` is non-empty, `"Reveal all"` when it's empty (for the `M` key), and the analogous flip for `m` based on whether the cursor row is currently unmasked.

**Alternatives considered**:
- Leave the description static (`"Toggle Mask"`, `"Toggle All Masks"`). Simpler but loses the "what does this key do RIGHT NOW" affordance — exactly the thing the user complained about.
- Custom Footer subclass that renders the state alongside the description. More complex and steps outside of Textual's idiom.

**Rationale**: `check_action` is Textual's intended hook for context-sensitive bindings. Cost is ~5 lines per dynamic binding; behavior is exactly what users expect from modern TUIs.

### Decision 8: Mask-state indicator in the status bar

**Choice**: The Scan Review status bar appends `[masked]`, `[revealed]`, or `[mixed]` after the existing summary line, computed from `len(self._unmasked_rows)` vs `len(self._sorted_findings)`. Empty list → indicator omitted.

The indicator updates on every mask/unmask action via the existing `_refresh_row` / `_refresh_all_rows` paths.

**Rationale**: This addresses the "M gives no feedback" half of the user's reported problem in the same change as the footer fix. Putting it in the status bar (not the footer) keeps the footer focused on actions and the status bar focused on state.

### Decision 9: Selection count in the status bar

**Choice**: When `_selected_rows` is non-empty, the status bar shows `(N selected)` next to the existing summary. The footer's `space` binding description stays static (`"Select"`); the count lives in the status bar.

**Rationale**: Same logic as Decision 8 — actions in the footer, state in the status bar. Selection count is pure state and belongs with the rest of the summary.

## Risks / Trade-offs

- **Snapshot tests will break**. `tests/test_tui.py` has at least eight assertions on hand-typed `#*-keybindings` widget IDs (lines 318-342, 592-602, 781-794, 2162-2179, 3496-3514). They need rewriting to assert against `Footer` content via `screen.active_bindings` and `Footer` widget children, or to assert at the `Binding.description` level. **Mitigation**: rewrite as part of Phase 1; the new tests are stronger because they exercise the binding system itself rather than a hand-typed string.
- **`Footer` height differs from the hand-typed `Static`**. Visual density may change, especially on small terminals. **Mitigation**: set `compact=True` on the `Footer` and use the documented `$footer-*` CSS variables to match current visual weight. If the snapshot still drifts, accept the new baseline (it's a one-time visual change, not a regression).
- **`HelpPanel` consumes width on narrow terminals**. Users on <100-column terminals will see a cramped layout when help is open. **Mitigation**: documented as a known limitation; `escape` closes the panel; follow-up `HelpModal` lined up if the signal is loud enough.
- **`_selected_rows` doesn't survive rescan** (Decision 4). Users with active multi-select workflows will hit this. **Mitigation**: footer description and user manual note that rescan clears selection; selection is short-lived by design.
- **Textual upgrade gate** (Decision 6). Tightening the pin means consumers on older Textual will fail at install. **Mitigation**: 8.2 has been out long enough to be widely available; the existing `>=1.0` pin was effectively fictional anyway given what the code uses.
- **`check_action` runs on every refresh**. Performance is fine for this use case (handful of bindings, runs at footer-update cadence) but custom logic in `check_action` is a footgun if it grows. **Mitigation**: keep `check_action` to constant-time lookups against already-cached state (`_unmasked_rows`, `_selected_rows`); document in code comments.

## Migration Plan

This is internal TUI chrome — there are no external migrations.

- Phase 1, Phase 2, Phase 3 ship as three separate PRs (see `tasks.md`). Each is independently mergeable and visibly useful.
- After each phase: run the TUI snapshot tests, regenerate baselines as needed, validate against the sample-data corpus (`zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache`) — the TUI shell change should not affect detection output, but the corpus run is the project-wide sanity check.
- Documentation updates (`USERMANUAL.md`, `ARCHITECTURE.md`) ship in the same PR as the phase that introduces the change.

## Open Questions

1. **Should the help binding also be available in modals?** Current decision is no (Decision 2). If a user can be on a modal for a long time (e.g., `AllowListDialog` while reading a long reason), they have no way to look up the modal's own keybindings. Possible follow-up: modals get their own `?` binding showing only the modal's keymap, separate from the underlying screen's. Not blocking this change.
2. **`check_action`-driven dirty asterisk for SettingsScreen save**: today the dirty `*` is rendered via `_update_keybindings_bar` rewriting the entire bar string. With the migration to `Footer`, the dirty state goes through the `Save` binding's `description`, which `check_action` returns dynamically. Verify in implementation that `check_action` actually triggers a footer refresh on dirty-flag toggle — if not, fall back to calling `Footer.refresh_bindings` (or equivalent) from `_mark_dirty`.
3. **`MainMenuScreen` as `ZeppelinScreen`**: the menu is the screen-stack root and has no "back" target. The base's `action_go_back` no-ops via the `len(screen_stack) > 1` guard, but should the `escape` binding be visible at all on the menu? Recommendation: hide `escape` on `MainMenuScreen` only via `Binding(..., show=False)` override; keep `q` and `?` visible. Confirm during Phase 2 implementation.
