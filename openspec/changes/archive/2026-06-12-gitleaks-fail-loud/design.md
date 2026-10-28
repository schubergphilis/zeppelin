# Design: gitleaks-fail-loud

## Context

`GitleaksPlugin` (default-enabled, `gitleaks.py`) wraps the external `gitleaks` CLI. It has no separate init phase — availability and execution are both resolved inside `scan()`:

- `scan()` (line ~221): `shutil.which(binary)` is None → log warning, `return []`.
- `_run_scan()` (line ~251): `subprocess.TimeoutExpired` → warn, `return []`; any other exception → log, `return []`; `returncode > 1` → warn, `return []`. Exit 0/1 are normal; a missing report file after 0/1 yields `[]` (legitimate "no findings").

An earlier change added `PluginInitError` (now in `plugins/base.py`, re-exported from `scanner`). The scanner's `sequential-execution` catches generic plugin exceptions and degrades quietly, but **re-raises `PluginInitError`** so it propagates out of `Scanner.scan()`; `cli.scan`/`cli.baseline` catch it via `_exit_plugin_init_error()` → one stderr line + exit 1; the TUI surfaces it as an error notification. `presidio_pii` raises `PluginInitError` from its lazy `_init_analyzer()` (called inside `scan()`), demonstrating that raising from `scan()` is the established pattern.

The composite action (`.github/actions/scan/action.yml`) installs gitleaks when `gitleaks == 'true'` (default), and passes `--disable-plugin presidio_pii` when `presidio != 'true'` — but passes nothing for `gitleaks != 'true'`, because gitleaks currently can't abort.

## Goals / Non-Goals

**Goals:**

- A scan with gitleaks in the active set either runs gitleaks to completion or fails loudly — never reports a clean/empty secret result because gitleaks was absent or errored.
- Opting out of secret scanning is an explicit user action (`--disable-plugin gitleaks` / config), never an implicit consequence of a missing binary.
- Keep the change self-contained: no edits to the scanner or `shared-plugin-system`/`pipeline-scanning` specs (owned by the sibling change in this PR).

**Non-Goals:**

- No new report-parsing, confidence, or path-filter behavior.
- No change to other plugins' per-file runtime-error degradation policy.
- The fatal-error taxonomy itself (`FatalPluginError` family, scanner re-raise) is NOT introduced here — it lives in the sibling change; this change only consumes it (Decision 1).

## Decisions

### Decision 1: Distinguish cannot-start from failed-to-complete via the fatal-error family

gitleaks raises `PluginInitError(plugin_name="gitleaks", ...)` when it **cannot start** (binary not found in PATH), and `PluginExecutionError(plugin_name="gitleaks", ...)` when it **started but could not complete** (timeout, exit code > 1, unexpected subprocess error). Both subclass `FatalPluginError`, which the scanner re-raises and the CLI/TUI catch.

The fatal-error family (`FatalPluginError` / `PluginInitError` / `PluginExecutionError`) is defined in the **sibling change** `surface-disabled-plugins-and-cache-refresh`, which already owns the `shared-plugin-system` and `pipeline-scanning` deltas and moved the exceptions into `plugins/base.py`. Defining the taxonomy there (and the scanner's re-raise-`FatalPluginError` generalization) keeps **this** change spec-disjoint: `gitleaks-fail-loud` only *consumes* the family, touching `plugins-gitleaks` + `ci-scan-action` and nothing the sibling owns. No two changes edit the same spec → clean archival.

Why the distinction is worth a class and not a reuse of `PluginInitError`: "can't start" and "failed to complete" are genuinely different operator situations ("install the binary" vs. "the tool crashed/timed out — investigate"), and Zeppelin's composability principle means external-tool wrappers will keep hitting the failed-to-complete cases — gitleaks is the first, not the last. Reusing `PluginInitError` for a 300s timeout is a semantic lie the next maintainer has to decode.

Alternatives considered:
- **Reuse `PluginInitError` for all four paths** (the original draft of this design) — zero new classes, but stretches "init" to cover runtime failures and leaves the next external-tool wrapper with the same bad choice. Rejected in favor of the small, reusable taxonomy.
- **`PluginExecutionError(PluginInitError)` with no shared base** — avoids a scanner change, but making an execution error a *subtype of* an init error is backwards and misleads `except PluginInitError` call sites. Rejected (see sibling design D7).
- **Keep returning `[]` but report via `plugins_skipped`** (the sibling change's mechanism) — explicitly rejected by the maintainer: visibility-only preserves the false-clean verdict the strict policy exists to kill.

### Decision 2: Neutralize the CLI error prefix from "failed to initialize" to "failed"

`_exit_plugin_init_error()` renders `Error: plugin '{name}' failed to initialize: {message}`. With gitleaks raising on a timeout, "failed to initialize: gitleaks timed out after 300s" is misleading. Change the prefix to `Error: plugin '{name}' failed: {message}`, which reads correctly for both init failures ("...failed: spaCy model not loadable") and runtime failures ("...failed: gitleaks timed out after 300s"). No spec pins this wording (the presidio `strict-init` spec only requires "a one-line stderr message"), so this is an implementation + test-fixture change, applied once and benefiting presidio too.

### Decision 3: Exactly which outcomes are fatal vs. normal

Fatal (raise `PluginInitError`): binary not in PATH; `TimeoutExpired`; `returncode > 1`; any other subprocess exception (e.g. `OSError` "binary not executable"). Normal (return findings/`[]`): exit 0 (clean), exit 1 (findings), and exit 0/1 with no report file written (gitleaks omits the report for zero findings on some versions — a genuine empty result, not a failure). `_get_version()` failure stays non-fatal: the version string is informational and its absence does not mean the scan failed.

### Decision 4: Symmetric CI opt-out

In `action.yml`, extend the disable logic: `if gitleaks != 'true' → DISABLE_ARGS += "--disable-plugin gitleaks"`, exactly mirroring presidio. This is required (without it, `gitleaks: false` would now abort the scan) and it closes the latent silent-skip bug (the action previously ran without secret scanning and without disabling it).

### Decision 5: Version bump

gitleaks `version` `0.1.1` → `0.2.0` (minor: a new, observable failure policy). gitleaks sets `supports_cache = False`, so this is semver hygiene rather than cache invalidation, but the convention (bump on behavior change) applies regardless.

## Risks / Trade-offs

- [Existing CI/automation that runs the default plugin set without gitleaks installed will start failing] → Intended: that is the silent-coverage-loss this change targets. Mitigation: the composite action's symmetric `--disable-plugin gitleaks` (Decision 4), and docs that make the install-or-disable choice explicit. Call out the behavior change in the PR description.
- [A flaky gitleaks (intermittent timeout on a huge repo) now aborts the whole scan instead of degrading] → Correct by policy: an incomplete secret scan must not be reported as clean. Users with legitimately slow scans can raise the timeout via `extra_args`/config or disable gitleaks deliberately. (Timeout remains 300s; not changed here.)
- [The fatal-error taxonomy is defined in the sibling change, so this change depends on it landing] → Both ship in the same PR/branch; the sibling change is implemented first. The dependency is one-directional (consume only) and the spec surfaces stay disjoint.
- [The `ci-scan-action` `detector-set` scenario previously referenced a `[presidio]` extra that the earlier strict-init change removed] → Corrected in this change's delta: the "default install enables both detectors" scenario now reads "presidio (a hard runtime dependency)".

## Migration Plan

Single PR (shared with `surface-disabled-plugins-and-cache-refresh`). No data/format migration. Rollback = revert. Operators who relied on implicit gitleaks-absence must add `--disable-plugin gitleaks` (or `gitleaks: false`, which now wires that automatically). The version bump invalidates nothing meaningful (gitleaks is uncached).

## Open Questions

None — scope (all non-completion paths fail loud) and mechanism (reuse `PluginInitError`) confirmed with the maintainer.
