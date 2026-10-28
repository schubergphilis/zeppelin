## Context

`ResultsScreen` (`src/zeppelin/tui/screens.py:417`) already carries two independent view filters that compose in `_visible_findings()`:

```python
pairs = ((orig_idx, self._sorted_findings[orig_idx]) for orig_idx in self._display_order)
if not self._hide_allowed and not self._hide_low_trust:
    return list(pairs)
return [
    (i, f)
    for i, f in pairs
    if (not self._hide_allowed or not f.allowed)
    and (not self._hide_low_trust or f.trust_level != TrustLevel.LOW)
]
```

- `_hide_allowed` — key `h`, seeded from `config.tui.hide_allowed_after_action` (default `true`).
- `_hide_low_trust` — key `l`, seeded from `config.tui.hide_low_trust` (default `false`).

Both are session-scoped booleans; neither is ever written to disk. Both render an indicator on status-bar line 1, which currently reads:

```
TLP: AMBER │ 12 active, 3 accepted, 4 suppressed │ Allowed: hidden │ Low-trust: shown [masked] (2 selected)
```

Both use dynamic footer labels via a binding-pair trick: two `Binding` entries share a key, and `check_action` returns `True` for exactly one of them based on current state (`toggle_hide_low_trust` → `"Show low-trust"` when hidden, `toggle_hide_low_trust_off` → `"Hide low-trust"` when shown). Four `ClassVar` frozensets drive `check_action`: `_FINDING_ACTIONS`, `_EMPTY_TABLE_HIDDEN`, `_SORT_MODE_ONLY`, `_NORMAL_MODE_ONLY`.

`TrustLevel` (`src/zeppelin/models.py:33`) is a `StrEnum` with four members: `CONFIRMED`, `REVIEW`, `LOW`, `SUPPRESSED`. `Finding.trust_level` is `TrustLevel | None` — the scanner sets it during classification, so a finding constructed outside the classification path (or one that reaches the screen through a route the scanner did not classify) can legitimately carry `None`. `SUPPRESSED` findings do not reach `result.active_findings`, so they should not reach this screen — but `models.py:260` already carries a defensive comment about tolerating unclassified trust levels without crashing, and this design follows that precedent rather than assuming.

The `tui-review-sort` capability layers `_display_order` between `_sorted_findings` and the rendered rows. Sort determines order; the view filters then drop rows. Row keys are `str(orig_idx)` into the immutable `_sorted_findings`, which is why `_unmasked_rows` and `_selected_rows` survive both sorting and filtering.

There is also a CLI flag `--hide-low-trust` in `src/zeppelin/cli.py` for non-interactive output. It is a separate knob, not bound to the TUI, and a separate tracked item owns that surface. It is untouched here.

## Goals / Non-Goals

**Goals:**

- Let the user isolate any subset of the three reportable trust levels with a single keypress per facet, no sub-mode and no dialog.
- Keep exactly one piece of trust-filter state on the screen, so `l`, `3`, and the config key can never disagree.
- Preserve every existing user-visible contract that does not have to change: `[tui] hide_low_trust` keeps working, `l` keeps working, `.zeppelin.toml` files keep parsing.
- Make the active filter impossible to miss and always recoverable, including from the state where it hides every row.
- Carry the filter across in-session rescan the way sort already is, and never write it to disk.
- Keep the change confined to `ResultsScreen`. No config, CLI, scanner, or plugin code.

**Non-Goals:**

- Filtering by category (`SECRET` / `PII` / `INFRASTRUCTURE` / `CUSTOM`). The originating report lists it as a possible follow-up.
- Changing the confidence→trust mapping, `_classify`, or TLP classification in any way.
- Cross-run persistence of the filter. Explicitly out of scope per the originating report.
- New config keys. `[tui] hide_low_trust` already seeds the only facet anyone has asked to seed; adding `hide_confirmed` / `hide_review` would invite users to persist a configuration in which the tool hides its own high-confidence findings by default, which is the one state this screen should never boot into.
- Any change to the CLI `--hide-low-trust` flag or to non-interactive output formats (owned by a separate tracked item).
- Filtering `SUPPRESSED` findings. They are excluded upstream of this screen.

## Decisions

### Decision 1: UX mechanism — direct number keys, static footer labels

`1` toggles the CONFIRMED facet, `2` toggles REVIEW, `3` toggles LOW. Each press flips exactly one facet and re-renders immediately. There is no sub-mode to enter and no modal to dismiss. The footer labels are static: `1 CONFIRMED`, `2 REVIEW`, `3 LOW`. Current state lives in the status-bar `Trust:` indicator, not in the footer labels.

**Why (user-approved UX):** Toggling a facet is a one-keystroke thought — "drop the LOW noise", "show me only REVIEW". Wrapping that in a mode (`f` → arrows → confirm → exit) makes a cheap action expensive, and the screen already has one sub-mode (sort) whose cost is justified by six columns and two directions. Three booleans do not justify a second.

**Rejected alternative: dynamic `Show X` / `Hide X` binding pairs, mirroring `h` and `l`.** This is the established pattern on the screen, so it was the obvious candidate. It loses on footer economics. The footer already carries roughly fourteen entries in the populated normal-mode state (`Inspect`, `Select`, `Allow-list row`, `Allow-list selected`, `Unmask`/`Mask`, `Unmask all`/`Mask all`, `Paths`, `Show/Hide accepted`, `Sort`, `Re-scan`, `Menu`, `Quit`, `Help`). Three more dynamic pairs would mean three footer entries whose text changes on every keypress — and because a facet toggle re-renders the whole footer, a user pressing `2` would see the `1` and `3` entries repaint too. Churn on a bar the user reads for orientation is worse than no state information in the footer, *given that the state is already displayed unambiguously two lines up*. Static labels also make the mapping memorable: the label is the trust level, permanently.

**Rejected alternative: a modal filter dialog (`f` opens a checkbox list).** Discoverable, and the originating report floated it. Rejected — it puts a screen between the user and the table for a decision they will make dozens of times per review session, and it cannot show its effect while it is open.

### Decision 2: State representation — one `set[TrustLevel]` of *visible* levels

```python
self._visible_trust: set[TrustLevel] = {TrustLevel.CONFIRMED, TrustLevel.REVIEW}
# or {CONFIRMED, REVIEW, LOW} when config.tui.hide_low_trust is False
```

Seeded on construction from `config.tui.hide_low_trust`: LOW is present iff the config value is falsy. A facet toggle is set membership add/discard.

**Why a set of visible levels rather than a set of hidden levels:** the predicate reads as the question the screen is answering — "is this row's trust level in the visible set?" A hidden-set formulation inverts every read site and makes the `None`/`SUPPRESSED` carve-out (Decision 5) read as a double negative.

**Why a set rather than three booleans:** three booleans need a fourth thing — a canonical ordering — every time they are rendered, serialised, or iterated (status-bar indicator, `restore_view_state`, the `1`/`2`/`3` dispatch). One set plus one module-level `_TRUST_FILTER_ORDER: tuple[TrustLevel, ...] = (CONFIRMED, REVIEW, LOW)` constant gives that ordering once, and the number keys index into it. It also makes "all on" and "all off" single comparisons instead of three-way conjunctions.

**Why not a `frozenset` or an enum-flag bitmask:** a mutable set is toggled in place by the action methods, which is what the other view-mode state on this screen does. A bitmask would serialise more compactly but `restore_view_state` is an in-memory dict where readability beats compactness (Decision 7).

**Single source of truth.** `_hide_low_trust` is removed, not kept alongside. Two representations of one fact is how `l` and `3` would eventually disagree.

### Decision 3: `Trust:` status-bar indicator, replacing `Low-trust:`

Rendered in the slot `Low-trust: …` occupies today — after `Allowed: …`, same `│` separator, before the mask state and selection count. Exactly one of the two indicators exists after this change; `Low-trust:` is gone.

| Visible set | Indicator |
|---|---|
| all three | `Trust: all` |
| none | `Trust: none` |
| any proper non-empty subset | enabled facets in severity order joined by `+` |

So: `Trust: CONFIRMED+REVIEW`, `Trust: CONFIRMED+LOW`, `Trust: REVIEW+LOW`, `Trust: CONFIRMED`, `Trust: REVIEW`, `Trust: LOW`. Uppercase level names, matching how trust levels are spoken about in the docs and in `CLAUDE.md`. Severity order (CONFIRMED → REVIEW → LOW) is fixed regardless of the order the user toggled the facets, so the same visible set always renders identically.

**Why `all` and `none` as words rather than the enumerated forms:** `Trust: CONFIRMED+REVIEW+LOW` is the default state — the longest string on the line would be the one carrying the least information. `Trust: all` reads as "not filtered". `Trust: none` reads as "you have hidden everything", which is the message that state needs to send; the enumerated form of an empty set is the empty string, which would render as a bare `Trust:` and look like a bug.

**Why replace rather than keep both indicators:** they would be two renderings of one fact (Decision 2), and `Low-trust: shown │ Trust: CONFIRMED` is self-contradictory nonsense to read. The status bar is the primary mitigation for the "user misreads a filtered table as clean" risk; it has to be unambiguous.

**Updates synchronously.** Every facet toggle calls `_refresh_status_bar()` in the same action, exactly as `action_toggle_hide_low_trust` does today.

### Decision 4: `l` is an alias for the LOW facet, and drops its footer entry

`l` stays bound. Pressing `l` flips the LOW facet — the same state, through the same code path, as pressing `3`. `[tui] hide_low_trust = true` seeds the LOW facet as hidden on mount. No config key removed, no keybinding removed, no `.zeppelin.toml` breaks, no muscle memory broken.

The binding collapses from a dynamic pair to a single non-footer binding:

```python
Binding("l", "toggle_trust_low", "LOW", priority=True, show=False)
```

The `toggle_hide_low_trust` / `toggle_hide_low_trust_off` pair and their two `check_action` branches are removed. `3 LOW` becomes the canonical footer representation of that facet.

**Why drop the footer entry:** the same argument that made the status-bar indicator a replacement rather than an addition. With the pair retained the footer would carry both `3 LOW` and `l Hide low-trust` — two entries for one facet, in two different presentation styles, one of which repaints on every press of the other. That is precisely the churn Decision 1 rejected, with the added defect of implying the two keys do different things.

**Judgement call, flagged for the reviewer:** the brief locked "no keybinding is removed" but did not rule on the footer entry. This design reads that constraint as being about *behaviour* — `l` continues to work — and treats footer real estate as a presentation decision. The cost is discoverability for the `l` key specifically: after this change, nothing on screen advertises it. That is acceptable because `l` is now redundant with `3`, retained for compatibility rather than as a recommended control, and it stays documented in `docs/USERMANUAL.md`. **Alternative if the reviewer disagrees:** keep the dynamic pair as-is and accept the duplication — a two-line revert of the binding change plus restoring the two `check_action` branches, with the `Trust:` indicator unaffected either way.

**Consequence for existing tests:** `tests/test_tui.py` asserts the `"Show low-trust"` / `"Hide low-trust"` footer labels through `check_action` in at least two places (around lines 7213 and 7221). Those assertions describe behaviour this change deliberately removes and must be migrated, not preserved.

### Decision 5: Unclassifiable findings are never hidden

A finding whose `trust_level` is `None`, or `SUPPRESSED` should one ever reach this screen, is **always visible** regardless of the filter state — including when the visible set is empty.

**Why:** `CLAUDE.md` is explicit — "when in doubt, flag it", and "a missed finding is not a bug — it is a data breach waiting to happen." A row the scanner could not assign a trust level to is the definition of doubt. Silently dropping it because it does not match any facet the user selected would make the filter capable of hiding a finding *nobody chose to hide*, which is a different and worse failure than the one this feature is designed around. The alternative — treating `None` as a fourth implicit facet, or bucketing it with LOW — both make the row hideable, and neither has a user-facing story for what that facet means.

This also means `Trust: none` is not necessarily an empty table: it is "no *classified* trust level is visible". The spec states this explicitly with a scenario so a reviewer does not read the `Trust: none` empty-table scenario as universal.

### Decision 6: Composition — AND with `_hide_allowed`, filter after sort

The full predicate in `_visible_findings()`:

```python
(not self._hide_allowed or not f.allowed)
and (
    f.trust_level not in _TRUST_FILTER_LEVELS   # None / SUPPRESSED → always visible
    or f.trust_level in self._visible_trust
)
```

where `_TRUST_FILTER_LEVELS = frozenset({CONFIRMED, REVIEW, LOW})` is the set of levels the filter governs at all. Rows are drawn from `_display_order`, so sort is applied first and filtering never reorders anything — identical to how `_hide_allowed` and `_hide_low_trust` behave today.

Allow-listed findings carry a trust level like any other finding and are subject to both filters. With `_hide_allowed` on they are gone regardless; with it off, an allow-listed LOW finding is hidden when the LOW facet is off.

**Why AND and not something cleverer:** each control does exactly what its label says, and the two dimensions are genuinely independent — "have I already accepted this?" and "how much does the scanner trust this?" are different questions. The existing `hide_low_trust` design made the same call, for the same reason.

**Sort interaction:** toggling a facet outside sort mode preserves the active sort column and direction. Nothing in the toggle path touches `_sort_column`, `_sort_direction`, or `_display_order` — the same reason `h` preserves the sort today (`scan-results-sort-composes-with-hide-allowed`).

### Decision 7: `restore_view_state` key — `visible_trust`, a list of level strings

```python
restore_view_state = {
    "cursor_row": int,
    "unmasked_rows": set[int],
    "truncate_paths": bool,
    "sort_column": str,
    "sort_direction": str,
    "visible_trust": ["confirmed", "review", "low"],   # NEW
}
```

Serialised as a list of `TrustLevel` string values in severity order — `TrustLevel` is a `StrEnum`, so `[level.value for level in ...]` is a plain list of `str`. On rebuild, the constructor validates and rehydrates:

- key missing, or value is `None` → fall back to the config-seeded default
- value is not a `list` (or tuple) → fall back to the config-seeded default
- value is a list containing one or more entries that are not one of the three governed facet values (`"confirmed"`, `"review"`, `"low"`) → **fall back to the config-seeded default**, not a partial parse

None of these raise. All of them log nothing and produce a working screen.

**Validate against the three facets, not against `TrustLevel`.** The acceptance test must be membership in `_TRUST_FILTER_LEVELS`, not `TrustLevel(value)` construction. `TrustLevel` has a fourth member, `SUPPRESSED`, which this filter does not govern (Decision 5) — so `TrustLevel(value)` would happily accept `["confirmed", "suppressed"]` and put `TrustLevel.SUPPRESSED` into `_visible_trust`, breaking the Decision 2 invariant that the set is drawn only from the three reportable levels. It would not crash — `_trust_indicator()` and the number-key dispatch both iterate `_TRUST_FILTER_ORDER`, so a stray member is inert — which is exactly what makes it a latent hole rather than a visible bug.

**The type guard must come first, and it is not optional.** Concretely:

```python
_FACET_VALUES = frozenset(level.value for level in _TRUST_FILTER_ORDER)

if not isinstance(value, (list, tuple)) or not set(value) <= _FACET_VALUES:
    # keep the config-seeded default
```

The `isinstance` check is load-bearing, not decoration. Without it the subset test alone is both crash-prone and *unsafe in the wrong direction*:

- `value = 42` (or any non-iterable scalar) → `set(42)` raises `TypeError`. The requirement says the fallback SHALL NOT raise.
- `value = ""` → `set("") == set()`, and the empty set is a subset of anything, so the check **passes**. `_visible_trust` would then be seeded empty — the fully-hidden `Trust: none` state — from a malformed value. That is the precise inversion this decision exists to prevent: a corrupt restore value must err toward showing *more* rows, never fewer. An empty visible set is a legitimate state only when the user chose it by toggling all three facets off, never one arrived at by accident.
- `value = {"confirmed", "low"}` (a bare `set`) → passes the subset test but violates the stated list/tuple contract. The `isinstance` guard rejects it and falls back, which is what the requirement specifies.

Note that `set("confirmed")` iterates to individual characters and so fails the subset test by luck rather than by design — which is why the type guard cannot be inferred from the string case passing its test.

**Why a list of strings rather than the live `set[TrustLevel]`:** `restore_view_state` is an in-memory dict today (`unmasked_rows` is a raw `set[int]`), so passing the set directly would work. A JSON-safe list is still the better shape: it is inspectable in a debugger and a test assertion without enum repr noise, it does not alias the screen's mutable state across the rescan boundary (the new screen builds a fresh set from it), and it keeps the door open if this dict ever becomes serialisable. Severity order makes the serialised form canonical for equality assertions in tests.

**Why all-or-nothing on unrecognised values:** a partial parse of `["confirmed", "REVIEW", "lo"]` would silently produce `{CONFIRMED}` — a filter stricter than anything the user chose, hiding rows they never asked to hide. Falling back to the config-seeded default is the conservative direction: it shows *more*, never less. This follows the precedent set by `scan-results-sort-rescan-persistence`, which treats any unrecognised `sort_column` as "use the default" rather than failing.

**Why the fallback matters in practice:** a TUI session that started before this change rolled out holds a `restore_view_state` dict with no `visible_trust` key. Pressing `r` in that session must not crash and must not produce a mystery filter. It falls back to the config seed and behaves exactly like a fresh screen.

**Never written to disk.** Same contract as `sort_column` / `sort_direction`: in-memory, session-scoped, gone when the process exits.

### Decision 8: Empty table stays recoverable; facet bindings are normal-mode-only

`toggle_trust_confirmed`, `toggle_trust_review`, and `toggle_trust_low` are **not** added to `_EMPTY_TABLE_HIDDEN`. They stay in the footer and stay live when the visible-findings set is empty, so `Trust: none` — and any other filter state that empties the table — is always one keypress from recovery. This mirrors the existing rule that keeps `l` out of `_EMPTY_TABLE_HIDDEN`, and the reasoning is identical: the empty state is reachable *through this control*, so the control must be usable *from* the empty state. Auto-disabling the filter when the table empties was rejected in the `hide_low_trust` design and is rejected again here — silently undoing a user's choice is worse than an empty table with an explanatory indicator.

All three actions **are** added to `_NORMAL_MODE_ONLY`, alongside `toggle_hide_allowed` and the LOW alias. In sort mode they are filtered off and inert. `scan-results-sort-mode-entry-exit` already requires the footer to display "only the sort-mode bindings" while sort mode is active, so no *behavioural* delta on `tui-review-sort` is needed — the existing "only" clause covers bindings added later. That requirement does, however, carry an enumerated parenthetical list of the bindings it hides, and leaving the three trust-filter toggles out of it would mislead a reader who skims the list instead of the governing clause. So `tui-review-sort` gets a clarity-only delta: the three labels are added to the parenthetical, and the list is marked illustrative rather than exhaustive. The new capability also states the sort-mode behaviour for its own bindings (`scan-results-trust-filter-sort-interaction`) so a reader does not have to infer it from the other spec.

### Decision 9: `1`/`2`/`3` collide with `MainMenuScreen` — scoping confirmed

`MainMenuScreen` binds `1`, `2`, `3` to `scan`, `manage_allowlist`, and `settings` (`src/zeppelin/tui/screens.py:143-145`). Textual bindings are screen-scoped: only the active screen's `BINDINGS` (plus its base class's, plus the app's) participate in key resolution, so there is no functional conflict — pressing `2` on the results screen cannot open the allow-list manager, and pressing `2` on the menu cannot toggle a trust facet.

Worth noting anyway, because the two meanings are unrelated and a future refactor that promotes either set to app-level bindings would break both. The results-screen bindings use `priority=True` (matching every other view-mode binding on the screen) so the focused `DataTable` cannot swallow the keypress; `MainMenuScreen`'s do not, and neither needs to change.

**Rejected alternative: `Shift`-modified or `Alt`-modified keys to sidestep the collision entirely.** Unnecessary given screen scoping, and worse ergonomically — bare number keys are the reason this UX is one keystroke.

### Decision 10: Selection clears on toggle; mask state does not

`_rebuild_table()` calls `self._selected_rows.clear()` today, and every view-mode toggle goes through it. A facet toggle therefore clears the selection, exactly as `h` and `l` already do. Kept as-is: a selection that survived a filter change could target rows the user can no longer see, and `A` (bulk allow-list) would then act on invisible findings.

`_unmasked_rows` is keyed by original index into the immutable `_sorted_findings` and is untouched by filtering — a finding that was unmasked before a facet toggle is still unmasked when the facet comes back on.

Cursor placement after a toggle reuses `_restore_cursor(previous_index)` unchanged, the same call `action_toggle_hide_allowed` and `action_toggle_hide_low_trust` make. The behaviour is already specified by `scan-results-cursor-preservation`; the new capability references it rather than restating it.

### Decision 11: No settings-screen change

`SettingsScreen` (`src/zeppelin/tui/settings.py`) edits `scan_history`, `thresholds.*`, and plugin enable/config state. It does not expose any `[tui]` field — `hide_allowed_after_action` and `hide_low_trust` are TOML-only today. Since this change adds no config key and changes no existing one, there is nothing to add or update there. Stated explicitly so a reviewer does not have to re-derive it from the source.

## Risks / Trade-offs

**[A user hides the CONFIRMED facet, forgets, and reads a filtered table as a clean repository]** → This is the one risk that matters, and it is a human risk, not a detection risk. Four mitigations, in order of how much work they do: the `Trust:` indicator sits on the same status-bar line as the TLP token and is never absent while the filter is active; the TLP level and the `active`/`accepted`/`suppressed` counts are computed from the unfiltered set and cannot be filtered; `1`/`2`/`3` stay live even when the table is empty, so recovery is always one keypress; nothing persists to disk, so the mistake dies with the session. Residual risk accepted — and smaller than the review-fatigue false negative this feature is built to prevent.

**[Static footer labels mean the footer does not tell you the current filter state]** → Deliberate (Decision 1). The state is displayed unambiguously in the status bar, which is where every other view-mode state on this screen is also displayed. The trade-off buys a footer that does not repaint three entries on every facet toggle.

**[`l` no longer appears in the footer, so an existing user may think it was removed]** → Mitigated by `docs/USERMANUAL.md` documenting it as a retained alias, and by `l` producing an immediately visible effect when pressed. Flagged as a judgement call in Decision 4 with a two-line revert path if the reviewer wants the entry back.

**[`Trust: none` produces an empty table that looks like a broken screen]** → The indicator names the cause, the counts show the real numbers, and the footer keeps the recovery keys. Same reasoning as the existing both-filters-on empty state, which has shipped without incident.

**[Unclassifiable rows stay visible under `Trust: none`, which contradicts a naive reading of "none"]** → Accepted, and specified with its own scenario. The alternative is a filter that can hide a row the user never chose to hide, which is not a trade this tool should make (Decision 5).

**[Number keys are less discoverable than a labelled `f Filter` entry would be]** → The footer carries `1 CONFIRMED`, `2 REVIEW`, `3 LOW` permanently, which is as discoverable as any other binding on the screen and more so than the old `l` (whose label, `Hide low-trust`, never mentioned the key's relationship to the `Trust` column).

**[Three facets today invites "and category next, and rule_id after that"]** → Category filtering is explicitly out of scope (the originating report lists it as a possible follow-up). Number keys `1`-`3` are now spent on trust; a future category filter would need its own mechanism, and at that point a proper filter mode probably becomes the right answer. Noted so that decision is made deliberately rather than by accretion of one more number key.

## Open Questions

None. The UX mechanism, the `l` alias semantics, and the rescan-persistence scope were decided by the user before this design; the footer-entry treatment for `l` (Decision 4) is a judgement call made here and flagged with its revert path.
