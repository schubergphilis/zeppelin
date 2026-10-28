## 1. Spec updates (architect)

- [x] 1.1 Amend `directory-scoped-files` in `openspec/specs/pipeline/allow-list/spec.md`:
      mark `match` optional (required only when `path` is absent); document wildcard
      semantics; add scenarios for file-scoped and directory-scoped wildcards, for
      neither-match-nor-path entries being skipped with a warning, and for exact-match
      entries continuing to work alongside wildcard entries. Keep all existing scenarios.
- [x] 1.2 Amend `path-scoping` in the same spec: add a scenario covering
      "wildcard entry scoped to a file matches every finding of the rule in that file" and
      "wildcard entry scoped to a directory matches every finding of the rule under that
      directory".
- [x] 1.3 Cross-check `mandatory-justification` and `file-writing` requirements — no
      changes expected; verify the spec still reads consistently after 1.1 and 1.2.

## 2. Implementation (engine)

- [x] 2.1 In `src/zeppelin/allowlist.py::_entry_matches`, skip the `match == finding.match`
      equality check when the entry's `match` is empty/absent. Path-scoping checks run
      before this and are unchanged.
- [x] 2.2 In the same function, before any path or rule_id check, detect entries where
      BOTH `match` and `path` are empty/absent. Log a warning (mirroring the missing-reason
      warning at lines 194-196) and return `None`.
- [x] 2.3 Confirm the new behavior applies to both repo-level (`_match_allow_entry`) and
      org-level (`_match_org_entry`) allow entries — both already delegate to
      `_entry_matches`, so no additional changes should be required. Verify.

## 3. Tests (quality)

- [x] 3.1 Add test: wildcard entry with `path` pointing at a file suppresses every finding
      of the rule in that file and leaves findings in sibling files untouched.
- [x] 3.2 Add test: wildcard entry with `path` ending in `/` suppresses every finding of
      the rule anywhere under that directory subtree.
- [x] 3.3 Add test: entry with neither `match` nor `path` is skipped and emits a warning
      log; no findings are marked allowed by that entry.
- [x] 3.4 Add test: exact-match entry and wildcard entry can coexist for the same rule —
      both findings are suppressed (one via the exact entry, one via the wildcard).
- [x] 3.5 Add test: first-match-wins precedence — an exact-match entry placed before a
      wildcard supplies its own reason; an exact-match entry placed after a wildcard does
      not (the wildcard's reason wins). Document this behavior in the test comment.
- [x] 3.6 Add test: org-level wildcard in the org `.zeppelin-allow` suppresses matching
      findings in the scanned repo, with `AllowSource.ORG_FILE`. Resolve `path` relative to
      the scanned repo root, not the org config directory.
- [x] 3.7 Add test: repo-level wildcard + org-level wildcard both matching the same
      finding → `AllowSource.ORG_FILE` wins (existing precedence behavior, verified for
      wildcards).
- [x] 3.8 Add test: ensure existing exact-match tests still pass unchanged (regression
      guard).

## 4. Sample data validation (engine / quality)

- [x] 4.1 Run `zeppelin scan sample_data/ --no-cache` and confirm no unexpected
      suppressions against `docs/SAMPLE_DATA.md`. If the sample corpus does not exercise
      wildcard allow entries, note this explicitly in the PR and consider adding a
      fixture.
- [x] 4.2 If any expected counts in `docs/SAMPLE_DATA.md` change, update the doc in the
      same PR.

## 5. Documentation (quality)

- [x] 5.1 Update `docs/design/ARCHITECTURE.md` "Allow-listing" section: add a worked
      wildcard example alongside the existing exact-match example; document the
      `path`-required safety rail; mention first-match-wins precedence.
- [x] 5.2 Update `docs/USERMANUAL.md` wherever `.zeppelin-allow` syntax is described:
      same worked example, same safety-rail note, plus a "when to reach for a wildcard"
      section (bulk rule suppression in generated or vetted files).
- [x] 5.3 Update any in-repo example `.zeppelin-allow` comment blocks that show entry
      syntax (if any).

## 6. Review gates

- [x] 6.1 pii-expert review: confirm that the wildcard mechanism does not create a path
      for silently suppressing a category of PII findings in an unexpected scope.
      Specifically review: (a) what happens if a user writes `rule_id = "bsn"` with
      `path = "tests/"` — is that acceptable blast radius? (b) can any detector whose
      `rule_id` is ambiguous across categories (e.g. future multi-category rule IDs) get
      accidentally over-suppressed?
- [x] 6.2 Architect review of final spec delta and docs for consistency.
- [x] 6.3 Run `ruff check` and `ruff format` on changed files before opening the PR.
