## Why

Allow-list entries today must specify an exact `match` value. For rule-wide noise — e.g. a
Terraform file with a dozen known-public IPs in `terraform/dev/main.tf` — users must write one
`[[allow]]` entry per IP address, which scales badly and makes diffs unreadable when the
underlying file changes.

Users expect to be able to say:

```toml
[[allow]]
rule_id = "public-ip"
path = "terraform/dev/main.tf"
reason = "Known infrastructure IPs"
```

and have that suppress every `public-ip` finding in that file. Today this silently does
nothing: `_entry_matches()` in `src/zeppelin/allowlist.py` requires both `rule_id ==
finding.rule_id` AND `match == finding.match`. An omitted `match` defaults to the empty string
and therefore never equals a real finding. The entry looks valid, the TOML parses cleanly, and
the user gets zero suppression — a silent failure mode.

The fix is small in code but non-trivial in semantics: the behavior of omitting `match`
changes from "dead entry" to "wildcard within the path scope". We own the blast radius with a
mandatory `path` scope whenever `match` is omitted.

## What Changes

- Treat an omitted or empty `match` field in a `.zeppelin-allow` entry as a wildcard meaning
  "any match value for this `rule_id` within the path scope", instead of the current silent
  no-op
- Require `path` to be set (non-empty) whenever `match` is omitted; entries with neither
  `match` nor `path` SHALL be skipped with a warning (same treatment as missing `reason`)
- Apply this behavior to both repo-level `.zeppelin-allow` files and the org-level allow file
  loaded via `--org-config` (both paths share `_entry_matches()`)
- When an exact-match entry and a wildcard entry both match a finding, the first match in
  iteration order wins (preserves current `_match_allow_entry` / `_match_org_entry`
  semantics; no new precedence rule is introduced)
- No new field or literal is introduced (`"*"`, `match_pattern`, regex, etc.) — omission IS
  the wildcard
- TUI/baseline writers continue to emit exact-match entries; wildcards are written by hand in
  v1

## Capabilities

### Modified Capabilities

- `pipeline/allow-list`: amend `directory-scoped-files` to mark `match` as optional (required
  only when `path` is absent) and to define wildcard matching semantics; amend `path-scoping`
  to cover wildcard entries explicitly.

## Impact

- `src/zeppelin/allowlist.py` — `_entry_matches()` is the only production code that changes.
  Two adjustments: (1) skip the `match == finding.match` equality check when the entry's
  `match` is empty/absent; (2) before running any comparison, skip + warn when BOTH `match`
  and `path` are empty.
- `tests/` — new tests for file-scoped wildcard, directory-scoped wildcard, missing-both-
  fields warn-and-skip, exact-and-wildcard precedence, org-level vs repo-level wildcards.
- `openspec/specs/pipeline/allow-list/spec.md` — `directory-scoped-files` and `path-scoping`
  requirements updated.
- `docs/design/ARCHITECTURE.md` — "Allow-listing" section gains a wildcard example alongside
  the existing exact-match TOML example.
- `docs/USERMANUAL.md` — allow-list syntax documentation gains the wildcard form plus the
  `path` safety rail explanation.
- Sample data validation: run `zeppelin scan sample_data/ --no-cache` after implementation
  and verify no unexpected suppressions against `docs/SAMPLE_DATA.md`.
- No plugin changes, no finding-model changes, no cache-key changes. Cached findings are
  re-resolved against the allow-list on every run, so this change takes effect immediately
  without cache invalidation.
