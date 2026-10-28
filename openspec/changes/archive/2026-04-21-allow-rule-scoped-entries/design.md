## Context

The `.zeppelin-allow` file format today is strictly "exact match or nothing". `_entry_matches`
(in `src/zeppelin/allowlist.py:209`) evaluates:

```python
if rule_id == finding.rule_id and match == finding.match:
    return reason
```

`match` defaults to `""` when absent (`entry.get("match", "")`, line 190). The empty string
never equals a real finding's matched text, so entries that omit `match` look syntactically
valid but suppress zero findings. Users who want to say "allow all `public-ip` findings in
`terraform/dev/main.tf`" currently have to enumerate every IP — or scope the whole file with
a `path` entry that also lists every IP, which defeats the point.

Three realistic shapes this problem takes in real repos:

1. A Terraform file pinning many static public IPs that the infra team has already reviewed
   and documented.
2. A fixtures directory containing hundreds of synthetic BSNs for a test matrix.
3. A docs directory full of example IBANs / SSNs used in onboarding material.

For all three, the user wants `(rule_id, path)` to be a sufficient key. The current schema
forces them to also carry `match`, which provides no additional safety — the `path` scope
already prevents this rule from silently suppressing findings elsewhere.

## Goals / Non-Goals

**Goals:**

- Make `(rule_id, path)` a valid combination meaning "any match for this rule within this
  path scope".
- Keep the change surgically small: one function (`_entry_matches`), one behavior flip. No
  new fields, no new literals, no new file format.
- Enforce a safety rail so a wildcard entry cannot accidentally suppress a rule repo-wide.
- Preserve full backwards compatibility for every entry that currently works.
- Apply identically to repo-level and org-level allow entries — both use the same matcher.

**Non-Goals:**

- Glob/regex patterns for `match` (`match_pattern`, `"prefix*"`, etc.). Future work if
  demand appears.
- Auto-generating wildcards from the TUI baseline flow. Baseline keeps writing exact matches.
- Wildcards on `rule_id` (i.e. `path`-only entries suppressing every rule for a path). Too
  blunt; users should list which rules they're waiving.
- Migration of existing entries. Nothing to migrate — this widens behavior of entries that
  today match nothing.

## Decisions

### Decision 1: Omission IS the wildcard (no `"*"` literal, no new field)

An entry with `match` absent, or with `match = ""`, is treated as "match any finding whose
`rule_id` equals the entry's `rule_id`, subject to the entry's `path` scope".

**Rationale:** The only entries affected by this change are ones that today silently match
nothing. Every exact-match entry continues to work unchanged, because the existing
`match == finding.match` equality only runs when the entry actually specifies a match. No
user has a working allow-list entry whose behavior flips.

**Alternatives considered:**

- **Explicit `match = "*"` literal.** Discoverable in TOML — a reader sees the wildcard
  intent at a glance. But it's more typing, and it forces the user to remember a new special
  token. It also creates a schema split: "how do I match a literal asterisk?" becomes a real
  question (the answer is `match = "\\*"` or similar escaping), whereas with omission there
  is simply no ambiguity — if you want a literal, you write it; if you omit, you get the
  wildcard.
- **New `match_pattern` field with glob/regex semantics.** Solves more cases but ships
  complexity (engine choice, anchoring rules, TOML escaping, test matrix). YAGNI for v1. If
  we add it later, it sits alongside `match` without breaking this change.

**Trade-off:** Discoverability is weaker than `"*"`. We mitigate this in user-manual docs and
ARCHITECTURE.md with a named example.

### Decision 2: Wildcard entries require `path`

An entry with `match` omitted AND `path` omitted/empty SHALL be skipped with a warning log
line. This mirrors the existing "missing `reason`" handling at
`src/zeppelin/allowlist.py:194-196`.

**Rationale — blast radius.** Without this rail, a single line:

```toml
[[allow]]
rule_id = "public-ip"
reason = "all IPs reviewed"
```

would suppress every `public-ip` finding anywhere in the repo. The directory scope of the
containing `.zeppelin-allow` file narrows this to one subtree, but a root-level file lifts
that narrowing back out to the whole repo — and org-level allow files (which have no
directory scope) make it repo-wide for every repo the org config applies to. One fat-fingered
entry in a shared org config could GREEN-light an entire org for a whole category of
findings. Requiring `path` forces the user to name a concrete scope, which:

1. Makes the suppression's blast radius visible in the entry itself (grep for `path =` and
   you can see what's being waived).
2. Keeps the allow-list useful as an audit artefact — reviewers can read the TOML and know
   what's covered.
3. Matches the user's mental model in every case we've been asked about: people want "this
   file" or "this directory", never "the whole repo".

**Alternative considered:** Allow wildcards without `path` but log a WARN on every scan. Too
easy to ignore; leaves a live footgun in the file.

**Implementation:** The warning-and-skip SHALL happen before any path or rule_id checks, so
the log line fires the first time the loader sees the broken entry, not conditionally on
whether there's a finding nearby.

### Decision 3: No new field for regex/glob wildcards (YAGNI)

Do not introduce `match_pattern`, `match_regex`, or `match_glob` in this change. The
`(rule_id, path)` pair covers every real use case we've been asked for. If a future need
arises — e.g. "allow any IP in the 10.42.0.0/16 range" — we can add `match_pattern` later
without breaking this change: exact `match`, omitted `match`, and pattern `match_pattern`
are mutually exclusive decisions inside `_entry_matches`.

### Decision 4: Interaction with `mandatory-justification`

Unchanged. `reason` is still required. An entry with `match` omitted, `path` present, but
`reason` missing/empty is skipped with the existing missing-reason warning. The wildcard
change only affects the `match` field.

### Decision 5: Interaction with `file-writing`

Unchanged. The TUI allow-list dialog and the `zeppelin baseline` command continue to write
exact-match entries (`rule_id`, `match`, `reason`, optional `path`). Wildcards are a
hand-written optimization users apply after the fact; we do not auto-generate them from the
TUI in v1 because the UX for "would you like to widen this into a wildcard?" is a separate
design question (which wildcard granularity? per-file, per-directory, per-rule?).

This also means the `file-writing` spec requirements on encoding, ASCII-only reasons, and
resilient appends continue to apply to every entry, wildcard or not.

### Decision 6: Precedence when both an exact and a wildcard entry match

When two or more entries match a finding (e.g. a specific `match = "10.0.0.42"` and a
wildcard `rule_id = "public-ip"` scoped to the same file), the **first match in iteration
order wins**. This is the current behavior of `_match_allow_entry` and `_match_org_entry` —
they iterate entries and return on the first hit.

**Rationale:** Keeps the change minimal and the mental model simple ("first match wins, as
before"). The alternative — "exact beats wildcard" — sounds cleaner but requires
multi-pass evaluation or entry sorting, and creates a second decision point where the user
has to reason about which entry supplies the `reason` string (a wildcard may have a
different, more general reason than a specific exact-match entry).

**Observable consequence:** If a user wants a specific reason for a specific value, they
should place that exact-match entry earlier in the file than the wildcard. In practice,
file-based iteration order is the order of TOML `[[allow]]` arrays in the file, so authors
have direct control.

**Nuance on multi-file iteration order.** `_match_allow_entry` iterates `entries`, which is
a `dict[Path, list[dict]]` (per-directory allow files). Dict iteration order in Python 3.7+
is insertion order, and `_load_allow_files` inserts in `sorted(root.rglob(".zeppelin-allow"))`
order. So across multiple allow files, directory iteration is deterministic (lexicographic
by path), and within a file, array-of-tables order controls precedence. This is already the
observable behavior today; we are formalizing the invariant rather than changing it.

### Decision 7: Scope — both repo and org levels get wildcards

`_entry_matches` is shared by `_match_allow_entry` (repo-level) and `_match_org_entry`
(org-level). Both layers get the wildcard behavior for free, which is the right call: org
allow-lists are exactly where "allow `public-ip` in all `terraform/dev/**` files across the
org" becomes most valuable. The safety rail (mandatory `path`) applies uniformly — arguably
it matters more at the org layer, because a broken org entry affects every consuming repo.

**Org-level path resolution stays unchanged:** org entry `path` values continue to resolve
relative to the scanned repo root, not the org config directory. This is already documented
in `docs/design/ARCHITECTURE.md` and in the allow-list spec; wildcards do not change it.

## Risks / Trade-offs

- **Risk: users paste a wildcard into a root `.zeppelin-allow` with an overly broad `path`
  (e.g. `path = "src/"`).** Mitigation: the `path` requirement forces them to write
  *something* concrete, and the entry's `reason` is visible in every allowed-finding report
  — reviewers can see what's being waived and push back. We accept this as an existing
  allow-list risk that is not made meaningfully worse by wildcards (a user who writes a
  broad `path` today already suppresses any exact matches under it; wildcards extend that to
  the whole rule, which is the explicit intent of the feature).
- **Risk: first-match-wins precedence surprises users who expected exact-match priority.**
  Mitigation: documented in the spec delta and in the user manual. Authors who need
  fine-grained reasons can order entries accordingly.
- **Trade-off: no discoverable `"*"` token.** Users reading a wildcard entry see the absence
  of `match` and have to infer the wildcard semantics. We accept this in exchange for a
  smaller schema surface and an unambiguous format. ARCHITECTURE.md and the user manual
  carry a worked example.
- **Trade-off: no TUI support for generating wildcards in v1.** Hand-written only. Revisit
  if the TUI baseline flow gains a "widen to rule wildcard?" prompt.
