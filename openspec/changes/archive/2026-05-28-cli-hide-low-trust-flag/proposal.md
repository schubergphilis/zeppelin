## Why

The interactive TUI lets the user collapse the scan-results table down to the rows that actually drive the TLP outcome (`CONFIRMED` and `REVIEW`-trust) by toggling `l` or setting `[tui] hide_low_trust = true`. The same control does not exist on the CLI. Users running Zeppelin in CI/CD pipelines — for example, the dogfood `Zeppelin Scan` workflow against this repo — see every `LOW`-trust finding in the terminal table, including the long tail that reports for human review but does not influence classification (`scanner._classify` (defined at line 410) skips them at line 431). On a real repo, those rows dominate the table.

This change adds a `--hide-low-trust` flag to `zeppelin scan` so non-interactive output can be filtered the same way the TUI can. The flag mirrors the TUI's terminology and semantics: a pure render filter, opt-in, no effect on classification or exit code, no effect on machine-readable output formats.

## What Changes

- Add a `--hide-low-trust` flag to `zeppelin scan`. When passed, findings whose `trust_level` equals `TrustLevel.LOW` are excluded from terminal (rich) and plain (`--non-interactive`) output. When omitted, output is unchanged from today.
- The flag SHALL be a pure render filter. It SHALL NOT change the TLP score, the exit code, the contents of `result.active_findings`, the summary counts line, or `--format json`, `--format sarif`, or `--format result-json` output. Machine-readable formats remain authoritative; consumers filter downstream if they want to.
- The flag SHALL be independent of `--show-allowed`. Filter composition is logical AND: a row is shown iff it is not LOW-trust (when the flag is set) AND it is either active or `--show-allowed` was passed.
- **Rename** `--show-low-confidence` to `--show-suppressed`. The current name is misleading — the flag controls `TrustLevel.SUPPRESSED` rows (confidence below `thresholds.low`), not `TrustLevel.LOW`. The "low" word also collides with the new `--hide-low-trust` flag introduced by this same change, and the two distinct bands deserve distinct vocabulary. The rename is a hard break — no hidden alias, no deprecation period.
- After the rename, the two flags are independent and clearly named: `--show-suppressed` adds `SUPPRESSED` rows below `thresholds.low`; `--hide-low-trust` removes `LOW` rows between `thresholds.low` and `thresholds.medium`. They can be combined and never short-circuit each other.
- Update the existing `tui-section-hide-low-trust-key` requirement in `shared/config` so the cross-reference text uses the new `--show-suppressed` name and acknowledges the new `--hide-low-trust` CLI flag. `[tui] hide_low_trust` remains TUI-only.
- Wire `--hide-low-trust` into the reusable `.github/workflows/scan.yml` so the dogfood scan that triggered this work — and every downstream consumer of the reusable workflow — shows only TLP-affecting rows by default. This is a deliberate default-behaviour change for external callers of the reusable workflow; see "Breaking change" under `## Impact`. The flag itself remains opt-in on the CLI for direct `zeppelin scan` invocations.

## Capabilities

### Modified Capabilities

- `cli/interface`:
  - Add a `hide-low-trust-flag` requirement specifying the new CLI flag, its scope (terminal + plain only), its independence from `--show-suppressed` and `--show-allowed`, and its non-effect on TLP / exit code / machine-readable formats.
  - Rename the existing `show-low-confidence-flag` requirement to `show-suppressed-flag` and update its content to use the new `--show-suppressed` flag name throughout. No semantics change — same behaviour, same target finding set (`SUPPRESSED`), only the flag name and requirement slug change.
  - Update the `output-formats` and `json-group-by` requirements that reference `--show-low-confidence` to use `--show-suppressed`. No behaviour change.
- `shared/config`: Update `tui-section-hide-low-trust-key` to reference the renamed `--show-suppressed` flag and acknowledge the parallel `--hide-low-trust` CLI flag. The `[tui] hide_low_trust` setting remains TUI-only — it is NOT honoured by non-interactive output. The CLI flag is a separate knob with the same semantic name and target finding set.

## Impact

- Code:
  - `src/zeppelin/cli.py`: new `@click.option("--hide-low-trust", ...)` plumbed through `_output_rich` and `_output_plain` to filter `display_findings` on `trust_level != TrustLevel.LOW`.
  - `src/zeppelin/cli.py`: rename `--show-low-confidence` → `--show-suppressed` and the `show_low_confidence` parameter → `show_suppressed` through `scan()`, `_output_rich`, `_output_plain`, `_output_json`, and the stderr-note string. Help text updated.
  - `.github/workflows/scan.yml`: append `--hide-low-trust` to the workflow's resolved scan args so the dogfood run uses it.
- Tests: New CLI tests covering `--hide-low-trust` in terminal and plain modes, independence from `--show-suppressed`, independence from `--show-allowed`, non-effect on JSON / SARIF / result-json output, non-effect on exit code and summary counts. Existing tests that exercise `--show-low-confidence` rename their CLI invocations and assertion strings to `--show-suppressed`.
- Docs:
  - `docs/USERMANUAL.md`: CLI flag reference for both flags; cross-reference to the TUI's `l` toggle and `[tui] hide_low_trust`; small TrustLevel → flag table for clarity.
  - `docs/QUICKSTART.md`: if it shows the scan command with flags, swap `--show-low-confidence` for `--show-suppressed` and mention `--hide-low-trust`.
  - `docs/design/ARCHITECTURE.md`: one sentence noting that the CLI now offers a parallel view-mode filter to the TUI's `hide_low_trust`, both pure render filters; ensure any reference to `--show-low-confidence` uses the new name.
  - Search the repo for `--show-low-confidence` and `show_low_confidence` and update every remaining reference (READMEs, comment blocks, sample configs, ADRs).
- **Breaking changes** — call out in the release notes under "Breaking changes":
  - `--show-low-confidence` is removed (no alias). Callers that pass it will get a Click error and a non-zero exit. The migration is a one-token rename for every consumer (CI workflows, scripts, docs).
  - The reusable `.github/workflows/scan.yml` workflow now passes `--hide-low-trust` to `zeppelin scan` by default. Every downstream consumer of the reusable workflow (including external callers, e.g. `example-org/zeppelin-configs`) gets LOW-trust rows hidden from the rendered scan summary without any local change. This is deliberate: LOW-trust rows do not influence the TLP score or the exit code, the existing CI surface already buries them as noise, and the same hide-by-default behaviour now applies uniformly to interactive and non-interactive surfaces. No in-workflow opt-out is shipped in v1; consumers that need LOW-trust rows in the rendered output can either invoke `zeppelin scan` directly (where the flag remains opt-in) or wait for a `hide-low-trust` workflow input, which is a candidate for a future, separately-scoped change.
- No plugin code changes. No detection-quality impact (both flags are pure render filters). Machine-readable formats (`--format json`, `--format sarif`, `--format result-json`) are unchanged by the workflow flip — only the rendered terminal summary loses LOW-trust rows.
