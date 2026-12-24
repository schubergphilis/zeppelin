# Design

## Context

`scan` is a subcommand of the `main` click group, declared with `cls=_ScanCommand` (`src/zeppelin/cli.py:353,402`). `_ScanCommand.invoke` already maps Ctrl-C to 130, output-write failures and non-usage `ClickException`s to 255, but re-raises `click.UsageError` so Click's default exit 2 applies (see proposal.md — Why).

The constraint that shapes the approach is Click's call architecture (click 8.5, verified against the installed source):

- The process entry point is `_cli_entry()` → `main()` — the **group's** `Command.main()`, running in standalone mode. A subcommand's own `main()` is never called.
- The group's `main()` calls `MultiCommand.invoke`, which calls `cmd.make_context("scan", args)` and then `sub_ctx.command.invoke(sub_ctx)`, both inside the group's `try`.
- **Parse-time** usage errors (unknown option `--formt`, `click.Path(exists=True)` rejecting a missing PATH, invalid option value) are raised in `make_context` → `parse_args`, i.e. **before** `invoke` runs. **Callback-time** usage errors (the explicit `raise click.UsageError(...)` sites in `scan`, cli.py:589-723) are raised inside `invoke`.
- Any `ClickException` that reaches the group's `main()` ends as `e.show(); sys.exit(e.exit_code)` — exit 2 for `UsageError`. `SystemExit` is not caught there and propagates through `_cli_entry` (which re-raises it, ahead of the crash handler) to the process.
- Tests use `CliRunner.invoke(main, [...])`, which runs the same standalone-mode path and records `SystemExit.code` as `result.exit_code`.

## Goals / Non-Goals

**Goals:**

- Every usage error of `zeppelin scan` — parse-time and callback-time — exits 255 with the same stderr message Click prints today.
- Exit codes 0/1/2 from `scan` only ever come from a finished scan.

**Non-Goals:**

- Changing `baseline`, `clean`, `interactive`, `ui` (they keep Click's default exit 2) or group-level parse errors (`zeppelin <bad-command>`, invalid group options) — see proposal.md — What Changes.
- Changing any error message text, output format, or detection behaviour.

## Decisions

### 1. Intercept at both origin points in `_ScanCommand`: `parse_args` and `invoke`

Override `parse_args` to catch `click.UsageError` from `super().parse_args(...)` (covers every parse-time error: `NoSuchOption`, `BadParameter`, `MissingParameter`, extra arguments), and remove the `isinstance(e, click.UsageError): raise` special case in `invoke`'s existing `except click.ClickException` handler (covers every callback-time error). Two points are unavoidable: parse errors happen in `make_context` before `invoke`, and both run inside the group's `main()`, not the subcommand's.

Alternatives considered:

- **Override `main()` on `_ScanCommand`** — dead end: for a group subcommand, `main()` is only ever called on the group; the subcommand's `main()` is never invoked.
- **Override the group's `main()`** — rejected: it would see every command's exceptions and cannot cleanly attribute parse errors to `scan` (at group-parse time the subcommand is not yet resolved); far too broad for a scan-only change.
- **Mutate `e.exit_code = 255` and re-raise** instead of showing + `SystemExit` — rejected: it relies on the group's `main()` being the handler that calls `e.show()`; under `standalone_mode=False` the raw exception would surface to embedders as a generic failure (exit 1) instead of 255. Showing + `SystemExit(255)` behaves identically in both modes.

### 2. Show the error, then raise `SystemExit(255)`

Both interception points call `e.show()` on the original exception object and then `raise SystemExit(255) from None`. Because it is the same object Click would have shown, the stderr output (usage line, "Try ... --help", "Error: ...") is byte-identical to today. `SystemExit` passes through the group's `main()` and `_cli_entry` untouched and never reaches the crash handler, so a usage error still writes no crash file. `from None` keeps the traceback clean, matching the existing handlers in `_ScanCommand.invoke`.

`parse_args` is the right hook (rather than `make_context`): `make_context` wraps the call in `with ctx.scope(cleanup=False)`, so context cleanup still runs when our `SystemExit` propagates.

Not affected: `zeppelin scan --help` exits 0 via `click.exceptions.Exit` (not a `UsageError`), and the existing `SystemExit` raises in `scan`'s body (fatal plugin error, symlink refusal, unwritable `--summary-json-out`) bypass both handlers exactly as today.

### 3. Scope stays scan-only; stale rationale comments are updated in the same change

`baseline`/`clean`/`interactive`/`ui` keep Click's default, so no subclass or hook is added for them. Several comments in `cli.py` state the old rationale and must be reworded in the same change so the code does not contradict the spec: the `_ScanCommand` docstring ("Usage errors keep click's exit 2"), the `TargetOutsideRootError` comment ("exit 2 naming the path beats a traceback", cli.py:719), the `_exit_nothing_to_scan` docstring ("Not a UsageError: click exits 2 on usage errors and 2 means RED"), and the `_preflight_summary_json_out` docstring ("click exits 2 on usage errors and 2 means RED", cli.py:178, called only from `scan` at cli.py:649), and the `MultiRootError` comment ("Exit 2 before load_config", cli.py:641) — the behaviour in each is unchanged, but "usage errors exit 2" is no longer true for `scan`.

## Risks / Trade-offs

- [Wrappers that matched exit 2 as "bad invocation" of `scan` break] → Mitigation: **BREAKING** marked in the proposal; release notes and the USERMANUAL exit-code tables state the new code; the error message on stderr is unchanged so message-based matching keeps working.
- [A future Click release moves parse errors elsewhere] → Mitigation: the two hooks sit on stable, documented `Command` API (`parse_args`, `invoke`); the spec scenarios test observable exit codes, so a Click change that breaks the mapping fails tests loudly.
- [Non-standalone embedders of `main` now get `SystemExit(255)` instead of a propagated `UsageError`] → Mitigation: accepted; process exit codes are the documented contract, and `SystemExit` carries the code either way.
- [Missing an interception point leaves some usage error at exit 2] → Mitigation: tests cover both families — parse-time (unknown option, nonexistent PATH) and callback-time (conflicting flags, `--changed-since` misuse, multi-root refusal) — plus a check that `baseline`/`clean` usage errors still exit 2.

## Migration Plan

Ship in a normal release with the **BREAKING** note in the changelog/release notes: "`zeppelin scan` usage errors now exit 255, not 2; 0/1/2 only come from a finished scan." No deprecation period is proposed — the old behaviour was the bug. Rollback is a revert of the two hooks; no data or config migration is involved.

## Open Questions

None. The scope boundary (group-level parse errors and the TUI commands keep exit 2) is recorded in the proposal; widening it would be a new change.
