## Why

The scan-results screen mixes findings that drive the TLP outcome (`CONFIRMED`, `REVIEW`) with findings that do not (`LOW`). `LOW`-trust findings are deliberately surfaced — they sit above the low confidence threshold but below medium, so the scanner reports them for human review without letting them affect classification (`scanner.py:_classify` skips them at line 428). During triage, a user who wants to focus only on what is actually pulling the repo to ORANGE / RED has to mentally filter out the `LOW` rows. On large reports, that is the bulk of the table.

This change adds a view-mode toggle so the user can hide `LOW`-trust findings on demand and concentrate on the rows that move the TLP outcome, mirroring the recently-added accepted-findings toggle. The full finding set is retained in memory, so the toggle is reversible without a rescan.

## What Changes

- Add a `hide_low_trust` view mode to the scan-results screen, toggleable with a new keybinding (`l`). When enabled, findings whose `trust_level` is `TrustLevel.LOW` are excluded from the table; when disabled, they are rendered as today.
- Extend the `[tui]` section of `.zeppelin.toml` with a `hide_low_trust` boolean (default `false`) so the preference can be persisted per project. Runtime toggle (`l`) overrides the config for the session and does not write to disk.
- The header (status bar) of the scan-results screen SHALL display the current view-mode indicator (`Low-trust: hidden` / `Low-trust: shown`) alongside the existing `Allowed:` indicator.
- The summary `total` / `active` / `allowed` counts SHALL continue to be computed from the unfiltered finding set so the figures always reflect reality regardless of which filters are active.
- Cursor preservation reuses the same strategy as the accepted-findings toggle: land on the first remaining visible finding whose original index is `>= previous_cursor_index`, falling back to the last visible row.
- The `hide_low_trust` filter and the existing `hide_allowed` filter compose as a logical AND — a row is rendered only when it passes both filters. Either, both, or neither may be active.
- The dynamic footer (`check_action`) SHALL filter the `l` binding pair to render exactly one of `Show low-trust` / `Hide low-trust` based on the current state, mirroring the `h` (accepted) and `m` / `M` (mask) patterns.
- The empty-table footer collapse already established for the `Allowed:` filter SHALL extend transparently: when the combined filters leave no visible rows, the existing `_EMPTY_TABLE_HIDDEN` action set keeps no-op bindings out of the footer.

## Capabilities

### Modified Capabilities

- `tui/scan-results`: Add a `hide_low_trust` view mode and its keybinding (`l`) to the scan-results screen, alongside the existing `hide_allowed` toggle. Specify how the two filters compose, the new status-bar indicator, and the empty-table behaviour when both filters hide everything.
- `shared/config`: Add a `hide_low_trust` field to the `[tui]` section. Default value, type checking, unknown-key validation, and layered merge follow the existing rules established by `hide_allowed_after_action`.

## Impact

- Code: `src/zeppelin/tui/screens.py` (new binding pair, action, status-bar text, `_visible_findings()` filter composition, `check_action` filter for the binding pair, `_EMPTY_TABLE_HIDDEN` is unchanged but verified), `src/zeppelin/config.py` (new `TuiConfig.hide_low_trust` field, parsing under `[tui]`, addition to `_TUI_KNOWN_KEYS`).
- Tests: New TUI tests (Textual `Pilot`) covering the `l` toggle, status-bar indicator, cursor preservation, composition with `h`, empty-table state when both filters fire. New config tests for the `hide_low_trust` key — default, explicit `true`/`false`, wrong type, layered merge.
- Docs: USERMANUAL.md (interactive mode keybindings, `[tui]` config section), QUICKSTART.md if it references the interactive screen, ARCHITECTURE.md (one-line note that the TUI can hide non-classifying findings as a view filter, distinct from the `_classify` participation rule).
- No plugin code changes. No detection-quality impact (this is a pure view-filter change). No breaking changes to existing CLI flags, output formats, or scoring logic — the TLP score computation in `scanner._classify` is untouched. The CLI `--show-low-confidence` flag (which controls `SUPPRESSED`, not `LOW`) is independent and unaffected.
