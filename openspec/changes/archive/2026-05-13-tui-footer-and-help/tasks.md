## 1. Phase 1 — Replace hand-typed keybinding bars with Textual `Footer` (engine)

- [x] 1.1 Tighten Textual pin in `pyproject.toml:24` from `textual>=1.0` to `textual>=8.2,<9` (engine)
- [x] 1.2 In `src/zeppelin/tui/screens.py`, remove the `Static` keybinding bar from `MainMenuScreen.compose` (lines ~155-158) and yield `Footer()` in its place (engine)
- [x] 1.3 In `src/zeppelin/tui/screens.py`, remove the `Static` keybinding bar from `ResultsScreen.compose` (lines ~447-452) and yield `Footer()` in its place (engine)
- [x] 1.4 In `src/zeppelin/tui/screens.py`, remove the `Static` keybinding bar from `AllowListManagementScreen.compose` (lines ~837-843) and yield `Footer()` in its place (engine)
- [x] 1.5 In `src/zeppelin/tui/settings.py`, remove the `Static` keybinding bar from `SettingsScreen.compose` (lines ~768-772) and yield `Footer()` in its place (engine)
- [x] 1.6 In every non-modal screen, audit `BINDINGS` and flip `show=False` → `show=True` (or remove the parameter) for bindings with a user-meaningful description. Keep `show=False` only on vim aliases (`j`, `k`) and platform-duplicate keys (engine)
- [~] 1.7 Add `BINDING_GROUP_TITLE` to non-modal screens where helpful, and use `Binding.Group` to organise sections in the footer/help (engine) — *deferred: optional polish; `compact=True` was preferred for visual parity*
- [x] 1.8 Apply `compact=True` to `Footer` and theme via `$footer-*` CSS variables to match prior visual density (engine)
- [x] 1.9 Convert `SettingsScreen._update_keybindings_bar` (`settings.py:1811-1833`) into a `check_action` implementation. Implemented via the two-binding pattern (`save`/`save_dirty`) because Textual 8.2.3's `check_action` returns only `bool|None`. Context-sensitive `enter`/`space`/`a`/`n` hints dropped — the focused widget owns those keys and screen-level `check_action` cannot override widget bindings cleanly (engine)
- [x] 1.10 Verify `_mark_dirty` triggers a footer refresh via `self.refresh_bindings()` (engine)
- [x] 1.11 Update `tests/test_tui.py` snapshot tests to assert on `screen.active_bindings` (quality)
- [x] 1.12 Leave the modal `#delete-confirm-keybindings` test unchanged (quality)
- [x] 1.13 Update `docs/USERMANUAL.md` to describe the footer-driven keybinding presentation (quality)
- [x] 1.14 Phase 1 verify: `ruff check` and `ruff format` clean; 272 TUI tests passing (quality)

## 2. Phase 2 — Add in-app help and a shared screen base (engine)

- [x] 2.1 Create `src/zeppelin/tui/base.py` containing `ZeppelinScreen` with shared `escape`/`q`/`?`/`F1` bindings and default actions (engine)
- [x] 2.2 Subclasses explicitly yield `Footer()` (chosen over a magic compose hook for "explicit > implicit") (engine)
- [x] 2.3 Migrate `MainMenuScreen`. Override `escape` with `show=False` and add explicit no-op `action_go_back` because Textual's screen stack has a hidden `_default` at index 0 — the inherited `len > 1` guard alone would still pop the menu (engine)
- [x] 2.4 Migrate `ScanningScreen`, `ResultsScreen`, `AllowListManagementScreen`, `_RescanThenManageScreen`, `ComingSoonScreen` (engine)
- [x] 2.5 Migrate `SettingsScreen` keeping its dirty-aware `action_go_back`/`action_quit_app` overrides (engine)
- [x] 2.6 Confirm modals do not inherit `ZeppelinScreen` and do not bind `?`/`F1`. *Note:* `FindingInspectorScreen` (a non-modal Screen) was left out of scope; it retains its hand-typed Static and is a candidate for a follow-up change (engine)
- [x] 2.7 Help-binding tests: `?`/`F1` mount HelpPanel; modals do not have `?` (quality)
- [x] 2.8 Common bindings tests: `escape`, `q`, `?`, `F1` present on every non-modal screen (quality)
- [x] 2.9 Test verifying `escape` is no-op on `MainMenuScreen` (quality)
- [x] 2.10 Update `docs/USERMANUAL.md` for `?`/`F1`/`q`/`escape` consistency (quality)
- [x] 2.11 Update `docs/design/ARCHITECTURE.md` with TUI shell contract (quality)
- [x] 2.12 Phase 2 verify: `ruff` clean; 294 TUI tests passing (quality)

**Deviation from spec wording**: removed the App-level `q` binding entirely (rather than just hiding it) because `App.action_quit` had `priority=True`, shadowing screen-level `q`. `Ctrl+Q` continues to route through the kept `App.action_quit` method for dirty-state handling.

## 3. Phase 3 — Visible bulk-mask state, selection count, and rescan continuity (engine)

- [x] 3.1 Mask-state indicator in `ResultsScreen` status bar — `[masked]` / `[revealed]` / `[mixed]`, omitted when no findings (engine)
- [x] 3.2 Indicator updated on every mask/unmask path via new `_refresh_status_bar` helper (engine)
- [x] 3.3 Live `m`/`M` description via two-binding pattern (`toggle_mask`/`toggle_mask_reveal` and `toggle_mask_all`/`toggle_mask_reveal_all`) gated by `check_action`. Labels: `m` shows "Unmask"→"Mask"; `M` shows "Unmask all"→"Mask all"; `refresh_bindings()` called on every state change (engine)
- [x] 3.4 Selection count `(N selected)` appended to status bar when non-empty (engine)
- [x] 3.5 Rescan refactor on `ResultsScreen`: capture `cursor_row`/`unmasked_rows`/`truncate_paths` into `restore_view_state` dict; selection cleared (engine)
- [x] 3.6 `ResultsScreen.__init__` accepts keyword-only `restore_view_state`; `on_mount` filters and clamps before applying (engine)
- [x] 3.7 Equivalent rescan continuity on `AllowListManagementScreen` for cursor and revealed-entry keys (engine)
- [x] 3.8 Mask-state indicator tests (13 cases) (quality)
- [x] 3.9 Live `m`/`M` description tests (5 cases) (quality)
- [x] 3.10 Selection count tests (5 cases) (quality)
- [x] 3.11 ResultsScreen rescan continuity tests (8 cases including stale-index drop) (quality)
- [x] 3.12 AllowListManagement rescan continuity tests (3 cases) (quality)
- [x] 3.13 Update `docs/USERMANUAL.md` for mask-state indicator, selection count, rescan continuity (quality)
- [x] 3.14 Phase 3 verify: `ruff` clean; 328 TUI tests passing (quality)

## 4. Cross-phase verify

- [x] 4.1 Full pytest suite — 2441 passed, 37 skipped, 3 pre-existing failures in `test_cli.py` confirmed to also fail on `main` (spaCy plugin probes for pip/uv on stdout, garbling JSON output). Unrelated to TUI changes (quality)
- [~] 4.2 `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` — *skipped: sample dataset not present in dev container; this change is TUI-only with no detection logic touched* (quality)
- [x] 4.3 `ruff check` and `ruff format --check` clean across `src/zeppelin/tui/` and `tests/test_tui.py` (quality)
- [~] 4.4 `openspec validate --strict` reports "no deltas found" — same false-positive that affects the merged `central-scan-management` change (verified). Not a real defect with the artifacts; deltas are correctly formatted (architect)
- [x] 4.5 Four open decisions confirmed: HelpPanel chosen (right-docked); rescan state passed via `restore_view_state` dict; selection cleared on rescan; Textual pin tightened to `>=8.2,<9` (architect)
