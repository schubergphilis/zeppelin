# Proposal

## Why

A usage error in `zeppelin scan` — a mistyped option, a path that does not exist, conflicting cache flags — exits with code 2, the same code as RED. A wrapper or CI gate that maps exit 2 to "secrets found" therefore reports a classification that no scan produced. Exit codes 0, 1 and 2 must only ever come from a finished scan; "the invocation was invalid" needs a code outside the TLP range, and 255 ("no classification produced") already exists for exactly that meaning.

## What Changes

- **BREAKING** for wrappers that matched exit 2 to detect a bad invocation of `zeppelin scan`: every usage error of `scan` now exits **255** instead of Click's default 2. This covers both parameter-parse errors (unknown option, `PATH` that does not exist, invalid option value) and usage errors the command raises itself (conflicting cache flags, `--changed-since` misuse, multiple PATH arguments with `--changed-since`, a target outside the repository root, paths in two different projects). The error message on stderr is unchanged; only the exit code moves.
- After this change, exit codes 0, 1 and 2 from `zeppelin scan` only ever come from a finished scan with a TLP classification. 255 means "no classification produced" — which now includes "the invocation was invalid".
- `baseline`, `clean`, `interactive` and `ui` keep Click's default exit 2 for usage errors: exit 2 has no second meaning for those commands (they emit no TLP classification), so nothing is gained by moving them. Group-level parse errors (an unknown command name, an invalid option on `zeppelin` itself) also keep exit 2; they are not usage errors *of `scan`*.
- The exit-code tables in `docs/USERMANUAL.md` (§4, §12.1, and the per-flag notes that currently say "usage error (exit 2)") and the `cli-interface` spec are updated to state the new code.
- Detection quality: unchanged. This change touches no detection, classification, or plugin logic, so it adds no false positives or negatives; the corpus regression expectation file must not change. No plugins or scanner components are affected — the change is confined to CLI exit-code mapping in `src/zeppelin/cli.py`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli-interface`: the `scan-exit-codes`, `cache-control`, `changed-since-flag` and `multi-path-scan-arguments` requirements change — a usage error of `scan` exits 255 instead of 2 (scenarios updated accordingly). The `symlink-path-arguments` rationale text ("255, not a click usage error, because exit 2 means RED") is reworded, since usage errors of `scan` now also exit 255; its behaviour is unchanged. Requirements for `baseline` and `clean` are unchanged — they keep exit 2 on usage errors.

## Impact

- Code: `src/zeppelin/cli.py` — the `_ScanCommand` click.Command subclass (exit-code mapping for `scan`); no scanner, plugin, cache, or config code.
- Specs: `openspec/specs/cli-interface/spec.md` (delta in this change).
- Tests: `tests/test_cli.py` — the scan usage-error tests that assert exit 2 (conflicting cache flags, `--changed-since` misuse, multi-root refusal, nonexistent PATH) now assert 255; `baseline`/`clean` usage-error tests keep asserting 2.
- Docs: `docs/USERMANUAL.md` exit-code tables and per-flag usage-error notes, and `docs/design/ARCHITECTURE.md:448` (the cross-project refusal described as "a usage error (exit 2)").
- Downstream consumers: CI gates and hooks (for example the Claude Code pre-read hook example) that read `scan`'s exit code — they stop misclassifying usage errors as RED; any that matched 2 as "bad invocation" must match 255 instead.
