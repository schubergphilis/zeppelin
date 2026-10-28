# Proposal: gitleaks-fail-loud

## Why

An earlier change established the strict-init policy — a configured, default-enabled detector that cannot run MUST fail the scan loudly rather than silently produce a clean result — and applied it to `presidio_pii`. The gitleaks plugin was left on the legacy graceful-skip policy: when its binary is missing, or its subprocess times out, exits with code > 1, or raises an unexpected error, it returns `[]` and logs a warning, and the scan continues as if the primary SECRET detector had run and found nothing. SECRET is one of only two categories that map to RED, so a silently-skipped gitleaks can turn a credential-leaking repo into a GREEN/AMBER verdict — the exact "missed finding is a data breach" failure mode the tool exists to prevent. In the TUI the warning is invisible (the logger has no handler), and there is no signal in the JSON report at all.

This is not hypothetical: the shipped composite scan action installs gitleaks only when `gitleaks: true` (the default), but its `gitleaks: false` path passes **no** `--disable-plugin gitleaks` — unlike the symmetric `presidio: false` path, which must pass `--disable-plugin presidio_pii` precisely because presidio fails loud. A user who opts out of installing the heavy external binary therefore gets a scan that silently omits secret detection. gitleaks is the last default-enabled detector that can silently no-op (the other pure-Python plugins have no external dependency to be absent).

## What Changes

- **gitleaks fails loud on every non-completion path.** `scan()` raises a `FatalPluginError` instead of returning `[]`: `PluginInitError` when the binary is not found in PATH (cannot start); `PluginExecutionError` when the subprocess times out (300s), gitleaks exits with code > 1, or the subprocess raises an unexpected error (started but did not complete). The scanner re-raises `FatalPluginError`, so the scan aborts non-zero with a one-line stderr message. **BREAKING** (behavior): a scan that previously continued without gitleaks now fails unless gitleaks is installed or explicitly disabled. (The `FatalPluginError` / `PluginExecutionError` family is defined in the sibling change `surface-disabled-plugins-and-cache-refresh`; this change consumes it.)
- **Exit 0 (ran, clean) and exit 1 (ran, found secrets) remain the only normal completions.** A missing report file after a 0/1 exit still yields an empty result (some gitleaks versions write no report for zero findings) — that is a real "ran and found nothing", not a failure.
- **CLI error wording neutralized**: the top-level `PluginInitError` message changes from "failed to initialize" to "failed" so it reads correctly for runtime failures (e.g. a timeout) as well as init failures. Applies to all plugins (improves presidio's message too); no spec text pinned this wording.
- **Composite scan action gains a symmetric gitleaks opt-out**: when `gitleaks != 'true'`, the action passes `--disable-plugin gitleaks`, mirroring the presidio handling. This both prevents the action from aborting when the binary is intentionally not installed and closes the silent-skip bug.
- **gitleaks plugin `version` bumped** (behavior change).
- Docs (QUICKSTART/USERMANUAL) updated: gitleaks joins presidio in the "install it, or explicitly disable it" model — there is no silent-coverage-loss path.

This change ships in the **same PR** as `surface-disabled-plugins-and-cache-refresh`. The two are independent at the spec level (no shared capability deltas): the fatal-error family (`FatalPluginError` / `PluginInitError` / `PluginExecutionError`) is defined by the sibling change, so this change only *consumes* it and stays off the scanner and plugin-system specs the sibling owns.

Non-goals: no change to how gitleaks parses reports, computes confidence, or filters paths; the fatal-error taxonomy is not defined here (it lives in the sibling change — this change only consumes it); no change to the per-file scan-error policy for other plugins (runtime errors there still degrade quietly — gitleaks is whole-repo, so for it "did not complete" ≠ "clean").

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plugins-gitleaks`: the `cli-invocation` requirement is rewritten — the four graceful-skip paths now raise instead of returning an empty list: binary missing → `PluginInitError` (cannot start); error exit / timeout / unexpected error → `PluginExecutionError` (started, did not complete). Exit 0/1 handling and report parsing are unchanged.
- `ci-scan-action`: the detector-disable behavior is generalized so that `gitleaks: false` passes `--disable-plugin gitleaks`, symmetric with `presidio: false`.

## Impact

- **Code**: `src/zeppelin/plugins/gitleaks.py` (raise `PluginInitError`/`PluginExecutionError` on the four paths; version bump), `src/zeppelin/cli.py` (neutralize the fatal-error message prefix). The taxonomy + scanner re-raise generalization land in the sibling change.
- **CI**: `.github/actions/scan/action.yml` (add `--disable-plugin gitleaks` when not installed).
- **Specs**: deltas to `plugins-gitleaks` and `ci-scan-action`.
- **Docs**: QUICKSTART.md, USERMANUAL.md.
- **Tests**: `tests/test_gitleaks_plugin.py` (the four paths now assert `PluginInitError`, not `[]`), `tests/test_cli.py` (updated init-error message wording; gitleaks-missing exits non-zero), and the CI action's behavior is covered by `ci-scan-action` scenarios.
- **Compatibility**: behavior change for environments running default plugins without gitleaks installed — they now fail loudly. The composite action and docs provide the explicit-disable path. No data-format or JSON-schema change. `PluginInitError` is unchanged (reused as-is).
- **Closes**: the runtime-skip half of the disabled-plugin-visibility report for the secret detector and completes the strict-init philosophy across all default-enabled plugins.
