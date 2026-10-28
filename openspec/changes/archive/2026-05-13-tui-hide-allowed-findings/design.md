## Context

The interactive TUI (`src/zeppelin/tui/`) is built with Textual. The scan-results screen (`screens.py:405+`) renders findings in a `DataTable` populated from a list of `Finding` objects held in memory after the initial scan. Allow-list actions (`a`, `A`) are wired to `allowlist_ops.py`, which appends `[[allow]]` entries to a `.zeppelin-allow` file.

The pipeline (per `docs/design/ARCHITECTURE.md`) applies the allow-list **after** plugin execution and after context adjustment. Results from plugins are not affected by allow-list state — the allow-list resolution step takes the in-memory finding set, evaluates each finding against the merged set of `.zeppelin-allow` entries plus inline comments, and sets `finding.allowed` / `finding.allow_reason` / `finding.allow_source`. This step is independent of the scan cache.

Today, after writing to `.zeppelin-allow`, the TUI does nothing further. The user must press `r` (rescan) — which re-runs the entire pipeline including all plugins — to see the allow-listed finding either disappear or pick up its `[accepted]` marker. This is wasteful and disruptive.

The fix is small in scope but introduces three things the codebase does not have today:
1. A first-class TUI capability spec (none of the existing specs cover the TUI).
2. A `[tui]` section in `.zeppelin.toml`.
3. A reusable entry point that re-runs allow-list resolution against an in-memory finding set, separate from the full scan path.

## Goals / Non-Goals

**Goals:**
- After every successful allow-list action, the scan-results screen reflects the new allow state without re-running plugins.
- A `hide_allowed` view mode lets the user choose between "row disappears when handled" and "row stays visible with `[accepted]`". Default behaviour is hide.
- The preference is configurable per project via `.zeppelin.toml [tui]` and toggleable at runtime via a keybinding.
- The summary `allowed` count and the header view-mode indicator update live.
- Cursor lands on a sensible row after the table redraws so triage flow is preserved.

**Non-Goals:**
- Changing the rescan key (`r`) or its behaviour. Disk-level changes still need a real rescan.
- Filtering by trust level (LOW / REVIEW / CONFIRMED) — that is a separate, later change.
- Reworking the allow-list manager screen or the settings screen.
- Persisting view-mode toggles across runs (only the TOML setting persists; runtime toggles are session-scoped).
- Adding a CLI flag for `hide_allowed_after_action`. The setting is TUI-only and lives in TOML; no CLI override in this change.
- Inline comment insertion (the `i` flow in some envisioned TUIs) — out of scope; this change covers the `a` / `A` paths that write to `.zeppelin-allow`.

## Decisions

### Decision: re-resolve allow-list in memory, do not re-run pipeline

After a write to `.zeppelin-allow`, the TUI calls a function that loads the updated allow-list from disk and applies it to the existing in-memory `list[Finding]`. The function is the same allow-list resolution step that `scanner.py` already calls during a full scan — extracted to a callable that takes `(findings, repo_root, org_config_dir)` and returns the same list with `allowed` / `allow_reason` / `allow_source` updated.

**Why:** The allow-list step is already pipeline-stage-independent (it does not depend on cache state, plugin state, or context adjustment). Re-running it on the existing list is `O(findings × allow_entries)` — milliseconds at typical scan sizes. A full rescan is `O(seconds to minutes)` because of `presidio_pii` and `gitleaks` even with the cache.

**Alternative considered:** trigger a full `r`-style rescan but keep the cache hot. Rejected — even with a fully warm cache, a rescan reloads files from disk, re-runs context adjustment, and reconstructs the table; it is observably slower and serves no purpose when the only change was an allow-list edit.

### Decision: `hide_allowed` is a view filter, not a finding mutation

The full finding list is retained in memory. The view-mode toggle adds or removes a filter that excludes findings where `finding.allowed is True` from the rendered table. Counts in the summary panel are computed from the unfiltered list so `allowed` / `active` / `total` always reflect reality.

**Why:** Keeps the data model clean — `allowed` findings are still inspectable when the user toggles the mode back. Avoids any chance of "losing" a finding because the user could not undo a view change.

**Alternative considered:** drop allowed findings from the in-memory list. Rejected — would break the toggle-back path and force a rescan to recover them.

### Decision: default `hide_allowed_after_action = true`

When the user starts the TUI without a `[tui]` config, allowed findings are hidden. The first allow-list action makes the row disappear, which matches the natural triage expectation expressed in the originating user report.

**Why:** The user filed the issue because the current "stays visible" behaviour broke their flow. Defaulting to the new behaviour fixes the reported pain immediately for users who do not customise config. Users who prefer the old behaviour set `hide_allowed_after_action = false`.

**Alternative considered:** default to `false` to minimise behaviour change. Rejected — the issue explicitly asks for "row disappears" as the expected default, and the toggle plus config flag give users a one-keystroke escape hatch if they disagree.

### Decision: keybinding `h` for the runtime toggle

Add a binding `h` (`toggle_hide_allowed`) on the scan-results screen. Pressing `h` flips the in-session view mode and re-renders the table without touching the config file. The header label updates to `Allowed: hidden` or `Allowed: shown`.

**Why:** `h` is unused on this screen (current bindings: `m` `M` `p` `enter` `a` `A` `space` `r` `j` `k`). Mnemonic: "hide". Single keystroke is consistent with the screen's existing one-letter bindings.

**Alternative considered:** put it behind a dialog or a nested menu. Rejected — too many keystrokes for a setting users will toggle frequently while triaging.

### Decision: cursor preservation strategy

After the table redraws, the cursor is placed on the first remaining (un-hidden) finding whose original index is `>= previous_cursor_index`. If no such row exists (all subsequent findings were allow-listed in a bulk action), the cursor falls back to the last visible row. If the table becomes empty, focus moves to the screen's "back to menu" affordance.

**Why:** The user's mental model is "I'm working through this list top to bottom" — landing on the next item to triage matches that model. Falling back to the last row prevents an awkward jump to the top after a bulk action at the bottom.

**Alternative considered:** preserve the absolute row index. Rejected — when the row at that index disappears, the cursor lands on something the user did not select, which feels worse than a deliberate "next item" advance.

### Decision: introduce `[tui]` config section, not a top-level key

The new flag lives at `[tui] hide_allowed_after_action`, not at the root or under `[scan]`. Future TUI-only options (e.g. trust-level filter defaults from a later change) will go in the same section.

**Why:** Keeps TUI-only state isolated and discoverable. Avoids mixing UI preferences with scanning behaviour.

### Decision: reuse layered merge, no special semantics

The `[tui]` section follows the existing nested-section merge rule: field-level merge across defaults → org → repo. No additive list semantics, no provenance tracking. There are no list-valued fields in the section initially, so this is straightforward.

## Risks / Trade-offs

- **Risk:** users running the TUI on a repo that has not been scanned yet — the allow-list re-resolution function is a no-op because no findings exist. → Mitigation: the allow-list action paths in `allowlist_ops.py` only run from the scan-results screen, which is unreachable without an in-memory finding set; the new code path piggybacks on that precondition.
- **Risk:** the bulk allow-list action (`A`) selects multiple findings; if the user selects rows that include both findings that the allow-list will catch and findings that already had different allow rules written, the redraw may move the cursor in surprising ways. → Mitigation: the cursor-preservation rule above is "next index ≥ previous, falling back to last visible" — deterministic and easy to reason about. Document in the user manual.
- **Risk:** users with `hide_allowed_after_action = true` could lose track of whether a row was successfully allow-listed (it just disappears). → Mitigation: the summary panel's `allowed` count increments visibly; the header indicator shows view mode; pressing `h` toggles to "shown" and the row reappears with its `[accepted]` marker. The status bar at the bottom of the screen also flashes a confirmation when an allow-list write succeeds (existing behaviour, retained).
- **Risk:** behaviour change for existing users who rely on findings staying visible after `a`. → Mitigation: documented in the change log; one-keystroke (`h`) toggle restores the old view; one config line (`hide_allowed_after_action = false`) makes it the persistent default for that project.
- **Risk:** allow-list re-resolution race if the user spams `a` faster than the file write returns. → Mitigation: the existing allow-list write path is synchronous; the re-resolve runs after the write returns. Textual's event loop serialises bindings on the same screen.
- **Trade-off:** introducing the `[tui]` section means future deprecations or renames require migration. Acceptable — this is the natural home for TUI options and we expect more (the trust-level filter follow-up).
