## Why

In the interactive TUI scan-results screen, allow-listing a finding writes it to a `.zeppelin-allow` file but leaves the row visible until the user manually presses `r` to re-scan. This breaks top-to-bottom triage, forces a full pipeline re-run for an outcome that does not require one (the allow-list is applied after plugins, not as part of cached results), and slows the user down with an unnecessary context switch on every action. A user report captures this pain.

## What Changes

- Add a TUI capability spec covering the scan-results screen behaviour around allow-list actions and view refresh. This is the first TUI-scoped spec — earlier specs cover CLI / pipeline / plugins only.
- After a successful single (`a`) or bulk (`A`) allow-list action, the scan-results screen SHALL re-resolve the allow-list against the in-memory finding set (no plugin re-execution) and refresh the table. The rescan key (`r`) is unaffected.
- Add a `hide_allowed` view mode to the scan-results screen, toggleable with a new keybinding (`h`). When enabled, allow-listed findings are excluded from the table; when disabled, they are shown with their `[accepted]` marker. Default is `hide_allowed = true` so that the natural triage flow "row disappears when handled" works out of the box.
- Add a `[tui]` section to `.zeppelin.toml` with a `hide_allowed_after_action` boolean (default `true`) so the preference can be persisted per project. Runtime toggle (`h`) overrides the config for the session.
- The header of the scan-results screen SHALL display the current view-mode indicator (`Allowed: hidden` / `Allowed: shown`).
- The summary `allowed` count SHALL update live when the allow-list re-resolves, regardless of view mode.
- Cursor position SHALL stay on a sensible row after refresh: the next remaining (un-allowed) finding at or after the previously selected row, falling back to the last row if the selection was the final entry.

## Capabilities

### New Capabilities

- `tui/scan-results`: Behaviour of the interactive `zeppelin interactive` scan-results screen — allow-list action flow, view refresh, hide-allowed view mode, header indicators, and cursor preservation. Covers only the scan-results screen for this change; broader TUI behaviour (menu, settings, allow-list manager) is out of scope.

### Modified Capabilities

- `shared/config`: Add the `[tui]` config section and the `hide_allowed_after_action` field. Default value, merge semantics across config layers (defaults → org → repo → CLI), and validation behaviour are specified as part of the delta. No CLI flag for this setting in this change.

## Impact

- Code: `src/zeppelin/tui/screens.py` (scan-results screen — bindings, refresh logic, cursor preservation), `src/zeppelin/tui/allowlist_ops.py` (post-write hook to trigger re-resolve + redraw), `src/zeppelin/config.py` (parse `[tui]` section, layered merge), `src/zeppelin/allowlist.py` (callable entry point for re-resolving an existing finding set, if not already exposed at module level).
- Tests: New TUI tests (Textual `Pilot`) covering single/bulk allow-list flow, view-mode toggle, header indicator, cursor behaviour. New config tests for the `[tui]` section.
- Docs: USERMANUAL.md (interactive mode keybindings, `[tui]` config section), QUICKSTART.md if it references the interactive screen, ARCHITECTURE.md (mention of post-write allow-list re-resolution as an in-memory operation, distinct from the cache).
- No plugin code changes. No detection-quality impact (this is a UX/view change). No breaking changes to existing CLI flags or output formats.
