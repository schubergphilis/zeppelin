## Context

The Zeppelin scanner assigns each finding a `TrustLevel` based on confidence thresholds (`scanner.py:_filter_by_confidence`):

| TrustLevel | Confidence | Counts toward TLP? | Visible in TUI? |
|---|---|---|---|
| `CONFIRMED` | `>= thresholds.high` | yes | yes |
| `REVIEW`    | `>= thresholds.medium`, `< high` | yes | yes |
| `LOW`       | `>= thresholds.low`, `< medium` | **no** (skipped in `_classify` at line 428) | yes |
| `SUPPRESSED`| `< thresholds.low` | n/a | no (hidden unless `--show-low-confidence` on the CLI) |

The TUI's scan-results screen renders every active finding, including `LOW`-trust rows, sorted into a `DataTable`. On a real-world repo, `LOW`-trust rows can dominate the table because the low-band catches many borderline regex matches that the scanner deliberately reports for human eyes without letting them push the TLP score. During triage, the user wanting to "see only what made this repo ORANGE" has to read the Trust column on every row and skip past the `LOW` ones manually.

The recently-merged `tui-hide-allowed-findings` change established the pattern for view-mode toggles on this screen: a config flag in `[tui]`, a runtime keybinding with a binding pair for dynamic footer labels, a `_visible_findings()` filter that respects the flag, an indicator in the status bar, cursor preservation across rebuilds, and integration with the empty-table footer collapse. This change reuses every piece of that infrastructure for a second filter dimension.

## Goals / Non-Goals

**Goals:**
- The user can hide every `LOW`-trust finding from the scan-results table with a single keystroke and a single config line.
- The hidden findings remain in memory so toggling back is free and does not require a rescan.
- The new filter composes cleanly with the existing `hide_allowed` filter (both can be on, off, or any combination).
- The summary panel's counts (`total`, `active`, `allowed`) continue to reflect the unfiltered reality, so the user can never lose track of how many findings really exist.
- The status bar surfaces the current view-mode state for both filters so the user always knows what is being hidden.

**Non-Goals:**
- Changing how the TLP score is computed. `scanner._classify` already skips `LOW`-trust findings; this change is a view filter on top of an unchanged classification rule.
- Changing the meaning or behaviour of `--show-low-confidence` on the CLI. That flag controls `SUPPRESSED` findings (`< thresholds.low`), not `LOW`-trust findings, and is orthogonal to this change.
- Filtering by `REVIEW`-only or `CONFIRMED`-only. A future change could add a multi-step trust-level filter; this change covers exactly the two-state hide / show toggle for the `LOW` band the user asked for.
- Adding a CLI flag for `hide_low_trust`. The setting is TUI-only and lives in TOML.
- Persisting runtime toggles back to disk. The TOML setting is the persistent layer; `l` is session-scoped, matching `h`.

## Decisions

### Decision: terminology — `low_trust`, not `low_confidence` or `non_counting`

Use `hide_low_trust` as the config key, internal flag (`self._hide_low_trust`), and action / binding name. Status-bar label: `Low-trust: hidden` / `Low-trust: shown`. Footer label pair: `Hide low-trust` / `Show low-trust`.

**Why:** The scanner already names this concept — `TrustLevel.LOW`. Mapping the UI directly to the data model keeps the user's mental model and the code aligned. "Trust level" is documented in `models.py:33` and visible to the user in the existing `Trust` column of the table — so the terminology is already on screen.

**Alternatives considered:**
- `hide_low_confidence` — collides with the existing `--show-low-confidence` CLI flag, which controls `SUPPRESSED` rather than `LOW`. Two settings with overlapping wording but different meanings would mislead users.
- `hide_non_counting` / `hide_non_classifying` — accurate but jargony, and the user would have to learn that "non-counting" is shorthand for "trust level is LOW". The status bar already shows trust level, so leaning on the same term is more discoverable.
- `tlp_only` mode — positive-form name conflicts with the established `hide_*` pattern in `[tui]`, and reads as a stronger guarantee than the toggle actually provides (it does not affect score computation, only display).

### Decision: default `hide_low_trust = false`

When the user starts the TUI without explicit `[tui]` config, `LOW`-trust findings are visible. The user opts in to the tighter view by toggling `l` or by setting `[tui] hide_low_trust = true`.

**Why:** Per `CLAUDE.md`'s "When in doubt, flag it" principle, `LOW`-trust findings are intentionally surfaced — they are the "possible RED" / "possible ORANGE" rows that a human should scan even if the scanner does not auto-elevate the repo. Defaulting to hide would silently make those rows invisible and lower the floor of what the tool catches in interactive review. The `hide_allowed` default of `true` is a different case: the user already acted on those rows and explicitly accepted them. `LOW` findings have not been acted on — they are unresolved noise-or-signal, and hiding them by default biases the user toward false negatives.

**Alternative considered:** default `true` to make the table feel cleaner on first run. Rejected — the cleanliness comes at the cost of detection visibility, which is a worse trade-off for a security tool than for a UX tool. Users who prefer the cleaner default flip one config line; users who do not get the safer behaviour by default.

### Decision: keybinding `l` for the runtime toggle

Add a binding pair `Binding("l", "toggle_hide_low_trust", "Show low-trust", priority=True)` and `Binding("l", "toggle_hide_low_trust_off", "Hide low-trust", priority=True)` to the scan-results screen. Pressing `l` flips the in-session view mode and re-renders the table without writing to disk.

**Why:** `l` is unused on the scan-results screen (current bindings: `escape`, `enter`, `space`, `a`, `A`, `m`, `M`, `p`, `h`, `r`, `j`, `k`, plus `q`, `?`, `F1` from `ZeppelinScreen`). Mnemonic: "low". One letter, consistent with every other toggle on the screen. Lower-case `l` parallels the lower-case `h` for the accepted toggle.

**Alternatives considered:**
- `c` for "counting" — also free, but less intuitive once the user reads "low-trust" labels in the status bar and footer; the mnemonic does not match the surrounding terminology.
- `t` for "trust" — also free, but reads as a broader trust-level filter than the binary toggle this change ships. Reserve it for the multi-state filter a future change might add.
- `L` (shifted) — pairs nicely if we add a "Low-trust only" inverse mode, but for a binary on/off the lower-case key is sufficient and saves the shifted slot for future expansion.

### Decision: filter composition is logical AND

`_visible_findings()` becomes the single point where both filters are applied. A finding is rendered iff `(not hide_allowed or not finding.allowed) and (not hide_low_trust or finding.trust_level != TrustLevel.LOW)`. The two filters are independent dimensions and never short-circuit each other.

**Why:** Predictable, no surprises. Each toggle does exactly what its label says. A user with both filters on sees only `CONFIRMED` and `REVIEW`-trust, non-allow-listed findings — i.e. the rows actually driving the TLP outcome.

**Alternative considered:** make `hide_low_trust` implicitly suppress the `Allowed:` indicator (since allow-listed `LOW` findings are already invisible by virtue of being `LOW`). Rejected — coupling the indicators to filter combinations adds complexity for zero user benefit. Both indicators are always shown, and the user reasons about them independently.

### Decision: status-bar indicator text — `Low-trust: hidden` / `Low-trust: shown`

Extend `_build_status_text()` to append a second view-mode indicator after the existing `Allowed:` indicator: `... | Allowed: hidden | Low-trust: hidden | [masked] (3 selected)`. Order is: summary numbers, `Allowed:`, `Low-trust:`, mask state, selection count.

**Why:** Parallel structure to `Allowed:` makes the status bar self-documenting. Putting the two view-mode flags next to each other lets the user see the entire visibility filter in one glance. Mask state and selection count remain to the right because they describe row-state, not filter-state.

**Alternative considered:** combine both into a single `View: ...` token (e.g. `View: actionable` when both are on). Rejected — composability requires two independent labels, and a single combined label hides which one is active.

### Decision: cursor preservation reuses `_restore_cursor`

The new `action_toggle_hide_low_trust` calls the existing `_restore_cursor(previous_index)` after `_rebuild_table()`, the same way `action_toggle_hide_allowed` already does. No changes to the cursor logic.

**Why:** The cursor strategy ("first visible original-index >= previous, fallback to last visible") works regardless of which filter changed. The `_visible_findings()` output is the only thing the cursor logic reads, and the new filter is applied inside that helper.

### Decision: empty-table footer collapse — no extra work

When both filters hide every row, `_visible_findings()` returns `[]`. The existing `_EMPTY_TABLE_HIDDEN` set in `check_action` already hides every row-action binding (`inspect_finding`, `toggle_selection`, `allow_list`, `allow_list_bulk`, `toggle_mask`, `toggle_mask_reveal`, `toggle_mask_all`, `toggle_mask_reveal_all`, `toggle_paths`) when the visible-findings set is empty.

The new `l` binding pair MUST remain visible in the empty-table footer so the user can toggle the filter back on and recover the hidden rows — exactly like the `h` binding does today. The `check_action` logic stays unchanged on this point: the `toggle_hide_low_trust` / `toggle_hide_low_trust_off` actions are NOT in `_EMPTY_TABLE_HIDDEN`, so they keep filtering on the existing per-state pair logic regardless of whether the table is empty.

**Why:** Keeps the user's escape hatch always available. The empty-table state is reachable through this filter, so the filter must be undoable from that state.

**Alternative considered:** auto-disable the filter when the table becomes empty. Rejected — silently undoing a user choice violates the principle of least surprise. The user explicitly turned the filter on and expects it to stay on; the empty footer plus the indicator in the status bar already communicate why the table is empty.

### Decision: persistence model — config is persistent, runtime toggle is session-scoped

`[tui] hide_low_trust` in `.zeppelin.toml` sets the value the screen mounts with. Pressing `l` flips `self._hide_low_trust` for the session only and never writes to disk. This matches the established pattern for `hide_allowed_after_action`.

**Why:** Low-friction config: the user puts their preference in TOML once. Runtime toggle is a temporary view change, not a preference change. Mixing the two would surprise users whose `git diff` shows a `.zeppelin.toml` mutation after a TUI session.

### Decision: layered merge — reuse existing `[tui]` semantics

The new `hide_low_trust` field follows the same field-level merge across defaults → org → repo as `hide_allowed_after_action`. No additive list semantics, no provenance tracking, no special cases.

**Why:** The `[tui]` section is already established with the right merge semantics (per the `tui-hide-allowed-findings` change). Adding a second boolean to the same section is a one-line addition to the parsing block in `config.py` and the `_TUI_KNOWN_KEYS` frozenset.

## Risks / Trade-offs

- **Risk:** users discover the toggle and assume it changes the TLP score. → Mitigation: status-bar label says `Low-trust: hidden`, not `Low-trust: ignored`. USERMANUAL.md must explicitly state that this filter is display-only and does not affect classification. Footer label `Hide low-trust` is action-style (verb), not status-style, reinforcing the "view change" framing.
- **Risk:** users default the toggle on and miss a `LOW`-trust SECRET that needed manual review. → Mitigation: default is `false`. The behaviour change is opt-in, not opt-out. The summary `total` and `active` counts in the status bar continue to include the hidden rows, so the user always sees the headline number even when the table is filtered.
- **Risk:** keystroke collision with future bindings. → Mitigation: `l` is unused screen-wide today and across all base-class chrome (`escape`, `q`, `?`, `F1`). Documented in design.md so future-change authors know it is taken.
- **Risk:** filter composition produces an empty table that confuses the user. → Mitigation: the empty-table message ("No active findings. Repository is clean.") is already correct only when the unfiltered set is empty. When the unfiltered set is non-empty but every row is filtered out, the table widget renders empty with the status-bar counts showing the real numbers — the user can see immediately that filters, not the scan, are responsible. Footer keeps `l` and `h` available so the user can always restore visibility.
- **Trade-off:** two view-mode toggles (`h` + `l`) increase the cognitive load on the scan-results screen. Acceptable — both are documented in the footer with dynamic labels, both have parallel config fields in `[tui]`, and the status bar always reports the current state of each. Worse alternative: a single super-toggle with multiple states (`actionable` / `all` / ...) which is harder to reason about and harder to extend.
- **Trade-off:** users running the scanner without ever opening the TUI never see this feature. Acceptable — this is by design (the setting is in `[tui]` and reads only by the TUI). Non-interactive output formats (JSON, plain, rich) are unchanged.
