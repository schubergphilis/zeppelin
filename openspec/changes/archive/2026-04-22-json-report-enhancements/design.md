## Context

`--format json` produces a flat `findings` array alongside top-level `counts`. For large scans, reviewers cannot see which rules or categories contributed most without manually aggregating the array. The `result-json` format has `by_category` but omits individual findings entirely — it is not a substitute.

## Goals / Non-Goals

**Goals:** Add `counts_by_rule` and `counts_by_category` aggregation blocks to `--format json`, each broken down by the three finding buckets (active, allowed, suppressed). Add a `--group-by {rule,category}` flag that restructures `findings` into the same three-bucket structure, each bucket grouped by rule ID or category name.

**Non-Goals:** Changes to `result-json`, `sarif`, or `terminal` formats. Per-severity aggregation. Nested grouping (group-by-rule within category). Pagination or streaming output.

## Decisions

### Decision 1: Three explicit finding buckets — active, allowed, suppressed

The report is structured consistently around three buckets everywhere:

- **active** — findings that drive TLP classification (`result.active_findings`)
- **allowed** — findings explicitly acknowledged via `.zeppelin-allow` or inline comment (`result.allowed_findings`)
- **suppressed** — findings below the confidence threshold (`result.suppressed`)

This applies uniformly to `counts`, `counts_by_category`, `counts_by_rule`, and the grouped `findings` structure. Every part of the report speaks the same language.

### Decision 2: `counts` gains an explicit `allowed` sub-key (already present) — no change needed

The existing `counts` block already has `total`, `active`, `allowed`, `suppressed`. No change to this field — it already reflects all three buckets.

### Decision 3: `counts_by_category` and `counts_by_rule` each have three sub-keys

Both aggregation blocks use `active`, `allowed`, and `suppressed` sub-keys — consistent with the three-bucket model.

`counts_by_category`: all four category keys (`SECRET`, `PII`, `INFRASTRUCTURE`, `CUSTOM`) always present in all three sub-objects, even when zero. Key order matches the canonical order in ARCHITECTURE.md.

`counts_by_rule`: only rules with at least one finding per sub-object are included (no zero-count entries). Within each sub-object, sorted by count descending, alphabetical tie-break.

### Decision 4: `--group-by` structures `findings` into three buckets

When `--group-by rule` or `--group-by category` is used, `findings` becomes an object with three top-level keys — `active`, `allowed`, `suppressed` — each containing a dict grouped by rule ID or category name. Allowed findings are no longer mixed into the active group. Suppressed findings are included regardless of `--show-low-confidence` (the flag only controls whether suppressed findings appear in the flat default output).

Key ordering within each bucket for `--group-by rule`: count descending, alphabetical tie-break, derived from `counts_by_rule` for that bucket. Key ordering for `--group-by category`: canonical order (SECRET → PII → INFRASTRUCTURE → CUSTOM), populated categories only.

### Decision 5: Flat `findings` array (default, no `--group-by`) is unchanged

The default flat array continues to contain active + allowed findings. Each finding already carries `"allowed": true/false` so consumers can filter. Suppressed findings continue to appear in a separate top-level `suppressed` array when `--show-low-confidence` is passed. This preserves backwards compatibility.

### Decision 6: `--group-by` outside `--format json` emits a warning, not an error

A warning is written to stderr and the scan proceeds normally.

### Decision 7: Updated JSON schema for `--format json`

```json
{
  "tlp_level": "orange",
  "counts": {
    "total": 49,
    "active": 35,
    "allowed": 7,
    "suppressed": 5
  },
  "counts_by_category": {
    "active":     { "SECRET": 10, "PII": 15, "INFRASTRUCTURE": 10, "CUSTOM": 0 },
    "allowed":    { "SECRET": 5,  "PII": 2,  "INFRASTRUCTURE": 0,  "CUSTOM": 0 },
    "suppressed": { "SECRET": 2,  "PII": 3,  "INFRASTRUCTURE": 0,  "CUSTOM": 0 }
  },
  "counts_by_rule": {
    "active":     { "PASSWORD_IN_ENV": 8, "AWS_ACCESS_KEY": 6, "EMAIL_ADDRESS": 5 },
    "allowed":    { "AWS_ACCOUNT_ID": 5, "INTERNAL_IP": 2 },
    "suppressed": { "POSSIBLE_SECRET": 3, "EMAIL_ADDRESS": 2 }
  },
  "findings": [ ... ]
}
```

With `--group-by rule`:
```json
{
  "findings": {
    "active": {
      "PASSWORD_IN_ENV": [ { ... }, { ... } ],
      "AWS_ACCESS_KEY":  [ { ... } ]
    },
    "allowed": {
      "AWS_ACCOUNT_ID": [ { ... } ]
    },
    "suppressed": {
      "POSSIBLE_SECRET": [ { ... } ]
    }
  }
}
```

With `--group-by category`:
```json
{
  "findings": {
    "active": {
      "SECRET": [ { ... } ],
      "PII":    [ { ... }, { ... } ]
    },
    "allowed": {
      "SECRET": [ { ... } ]
    },
    "suppressed": {
      "PII": [ { ... } ]
    }
  }
}
```

### Decision 8: Keys use uppercase names

Category keys use `.name` (uppercase: `"SECRET"`, `"PII"`) consistent with `result-json`. Rule IDs are emitted as-is. Individual finding objects continue to use `"category": "secret"` (lowercase `.value`) — unchanged.
