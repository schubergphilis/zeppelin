## Context

The standard `--format json` output emits a `counts` block sourced directly from the `ScanResult.counts` computed property (`src/zeppelin/models.py`), currently `{"total", "active", "allowed", "suppressed"}` — all integers. `active` collapses CONFIRMED + REVIEW + LOW into one number, so consumers cannot distinguish the findings that drove the TLP verdict (CONFIRMED + REVIEW) from LOW informational findings that, per `scanner._classify`, never affect classification.

The frozen `result-json` contract (`src/zeppelin/result_json.py`, `_build_summary`) already exposes this split as flat `confirmed` / `review` / `low` keys. This change brings the same information to the standard JSON format while keeping `result-json` byte-for-byte unchanged. The vocabulary decision (reuse `confirmed`/`review`/`low`) and the nested-object shape were settled during proposal discussion.

## Goals / Non-Goals

**Goals:**
- Expose the active-findings trust breakdown in `--format json` as a nested `counts.active_by_trust` object.
- Keep the change purely additive — existing keys and their meanings are untouched.
- Make the parent→child relationship between `active` and its breakdown structurally obvious.
- Single source of truth: the breakdown lives on `ScanResult.counts`, serialized directly.

**Non-Goals:**
- Changing `result-json` output (frozen contract; already has the breakdown).
- Adding a trust breakdown to `counts_by_category` / `counts_by_rule`.
- Restructuring the `findings` body (LOW stays in the single array; consumers filter on per-finding `trust_level`).
- Redefining `active` to mean "drives TLP" — the verdict already lives in the top-level `tlp_level`.

## Decisions

**D1 — Nested object, not flat keys (Option A).** Emit `counts.active_by_trust = {"confirmed", "review", "low"}` rather than hoisting `confirmed`/`review`/`low` to siblings of `active`. With `total` present at the same level, flat keys would invite a reader (human or LLM) to sum siblings; nesting makes `active_by_trust` self-evidently a decomposition *of* `active`. The `_by_<dimension>` naming is the convention signaling "breakdown of the prefix." Sub-key names match `result-json`'s vocabulary exactly, so only the shape differs between formats, never the words.
- *Alternative — flat keys (Option B):* rejected; positional containment is the wrong cue next to `total`.
- *Alternative — `active` becomes an object with a `.total` field:* rejected; creates a second `total` and breaks consumers reading `counts.active` as an integer.
- *Alternative — array of `{level, count}`:* rejected; forces iteration to look up a level. A keyed object is more ergonomic.

**D2 — Compute on the model, not in the serializer.** Add the breakdown to `ScanResult.counts` so the JSON serializer (`_output_json`) keeps emitting `result.counts` verbatim and the shape is specified once in `shared-data-models`. The TUI status bar reads only `active`/`allowed`/`suppressed`, so the added key is inert there.
- *Alternative — inject in `_output_json` only:* rejected; the JSON `counts` block would then diverge from the documented `counts` property contract.

**D3 — `counts` return type widens to `dict[str, int | dict[str, int]]`.** A mild type widening (one nested value among integers). Accepted as the cost of a single source of truth; the alternative (a separate same-name `dict[str, int]` plus a sidecar property) is more surface for no real gain.

**D4 — Ordering via insertion order.** `_output_json` serializes with `json.dumps(..., indent=2)` (no `sort_keys`), and `ScanResult.counts` returns a plain dict, so emitting `active_by_trust` immediately after `active` in the property's literal preserves the adjacency in output.

## Risks / Trade-offs

- **Type widening of `counts`** → A heterogeneous dict (`int | dict`). Mitigation: localized to one property; annotate precisely and cover with a model test asserting the nested shape.
- **Consumer assumes `active > 0` means "not GREEN"** → A repo can be GREEN with `active: 12, active_by_trust: {confirmed: 0, review: 0, low: 12}`. Mitigation: the spec states `active` is a rollup and the verdict lives in `tlp_level`; documented in the JSON-output reference.
- **Vocabulary drift between formats** → Mitigated by reusing `result-json`'s exact sub-key names; only the shape differs.

## Migration Plan

Purely additive — no migration. Existing consumers reading `total`/`active`/`allowed`/`suppressed` are unaffected; new consumers opt into `active_by_trust`. No data-model version bump or cache invalidation (no detection logic changes). Rollback is a straightforward revert with no downstream state.

## Open Questions

None — scope and shape are settled.
