## 1. CLI flag plumbing (engine)

> **Note on flag names below.** Sections 1–3 reference the post-rename flag name `--show-suppressed` (and parameter `show_suppressed`). The rename itself is in §4. An implementer working strictly in section order will find the OLD name `--show-low-confidence` / `show_low_confidence` in the codebase when §1–3 are being implemented; §4 mechanically replaces it everywhere. The references below are phrased in terms of the post-§4 state to keep the task descriptions stable across the rename.

- [x] 1.1 Add a new `@click.option("--hide-low-trust", is_flag=True, ...)` to the `scan` command in `src/zeppelin/cli.py`, alongside the existing `--show-allowed` option and `--show-suppressed` (renamed from `--show-low-confidence` in §4 below). Help text: `"Hide LOW-trust findings (between low and medium confidence thresholds) from terminal output. Pure display filter — does not change TLP, exit code, or machine-readable formats."`.
- [x] 1.2 Add `hide_low_trust: bool` to the `scan` function signature, immediately after `show_allowed`.
- [x] 1.3 Thread `hide_low_trust` through to `_output_rich` and `_output_plain` (new parameter, default `False`). Do NOT pass it to `_output_json`, `_output_sarif`, or `build_result_json` — machine-readable formats are unaffected.

## 2. Output filtering (engine)

- [x] 2.1 In `_output_rich` (`src/zeppelin/cli.py:234`), after building `display_findings` and before iterating to populate the table, filter: `if hide_low_trust: display_findings = [f for f in display_findings if f.trust_level != TrustLevel.LOW]`. Import `TrustLevel` from `zeppelin.models` (it is not currently imported in `cli.py`).
- [x] 2.2 In `_output_plain` (`src/zeppelin/cli.py:312`), apply the same filter to `display_findings` before iterating.
- [x] 2.3 Do NOT modify the suppressed-findings block (currently `if show_low_confidence and result.suppressed:` in both functions; renamed to `if show_suppressed and result.suppressed:` in §4). `--hide-low-trust` is silent on the SUPPRESSED band; that band is owned by `--show-suppressed`.
- [x] 2.4 Do NOT modify the summary line. `counts['active']` continues to reflect the unfiltered active set so the user always sees true totals.

## 3. Stderr note for incompatible formats (engine)

Decision per design.md "Open Question 1" — recommended answer: yes.

- [x] 3.1 In `scan()` in `cli.py`, after the existing `--show-low-confidence` + `--group-by` check (around line 202), add: when `hide_low_trust` is set and `output_format` is `"json"`, `"sarif"`, or `"result-json"`, emit a single line to stderr: `Note: --hide-low-trust has no effect with --format <format>; the flag is a terminal display filter only.`
- [x] 3.2 Verify the note is written before the format-specific output function is called so the note appears in stderr above the format-specific stdout.

## 4. Rename --show-low-confidence to --show-suppressed (engine)

Hard break — no alias. Update every reference in the same PR as the rest of this change so users see one coherent CLI surface.

- [x] 4.1 In `src/zeppelin/cli.py`, rename the Click option `--show-low-confidence` to `--show-suppressed` (line ~62). Update the help text to: `"Include suppressed findings (confidence below thresholds.low) in output."`.
- [x] 4.2 Rename the Click destination / Python parameter `show_low_confidence` to `show_suppressed` across `scan()`, `_output_rich`, `_output_plain`, `_output_json`, and every call site. Verify with `grep -rn "show_low_confidence\|show-low-confidence" src/`.
- [x] 4.3 Update the existing stderr note for `--group-by` (`cli.py:202-207`) to reference the new flag name: `"Note: --show-suppressed has no effect with --group-by; …"`.
- [x] 4.4 Verify no other source code, sample config, README, or comment in the repo still references the old name: `grep -rn "show.low.confidence\|show_low_confidence" .` (excluding `openspec/changes/archive/` and `openspec/specs/` — those are intentionally left until the spec MODIFIED block applies).
- [x] 4.5 Search the live spec at `openspec/specs/cli/interface/spec.md` for any other references to the old flag beyond the three requirements already targeted by this change's deltas. There should be none after the deltas apply — if grep finds anything, add a MODIFIED block to this change's delta covering it.

## 5. CI workflow (engine)

- [x] 5.1 Append `--hide-low-trust` to the `SCAN_ARGS` variable in `.github/workflows/scan.yml`'s "Resolve scan invocation" step. `SCAN_ARGS` is built across two lines: an initial assignment at line 82 (`--exclude` patterns) and a conditional append at line 84 (`--org-config`) inside an `if/fi` block that ends at line 85. The new flag MUST be appended after the conditional resolves and before the `echo "scan-args=$SCAN_ARGS" >> "$GITHUB_OUTPUT"` at line 86 — i.e. as a new line between line 85 (`fi`) and line 86 (`echo`), so the flag is present regardless of whether the `--org-config` branch fired. Do NOT append `--hide-low-trust` inside the conditional (that would make the flag conditional on org-config checkout success — a wrong outcome). Resulting order in `SCAN_ARGS`: `--exclude` patterns, optional `--org-config`, then `--hide-low-trust` last. Concretely the new line reads `SCAN_ARGS="$SCAN_ARGS --hide-low-trust"`.
- [x] 5.2 Confirm `.github/workflows/zeppelin-scan.yml` (the dogfood caller) inherits the new behaviour automatically — it does not need to change because it consumes the reusable workflow's resolved `scan-args`.
- [x] 5.3 Document in `scan.yml`'s leading comment that the reusable workflow now passes `--hide-low-trust` by default — including the explicit note that this is a deliberate default-behaviour change for downstream consumers (see design.md "Decision: bake `--hide-low-trust` into the reusable `scan.yml` workflow"). No `hide-low-trust` workflow input is shipped in v1; consumers that need LOW-trust rows back in their rendered output must either invoke `zeppelin scan` directly in their own job step (the CLI flag remains opt-in) or wait for a future, separately-scoped change that adds the input. Machine-readable output formats (`--format json`, `--format sarif`, `--format result-json`) are unaffected by the workflow flip.

## 6. Tests (quality)

- [x] 6.1 CLI tests in `tests/test_cli.py` (or the appropriate sibling file — check the existing pattern):
  - With a finding set containing one CONFIRMED, one REVIEW, and one LOW row: `--hide-low-trust` in terminal (rich) mode hides the LOW row, shows the other two.
  - Same set in `--non-interactive` mode: `--hide-low-trust` filters the plain output identically.
  - `--hide-low-trust --format json`: JSON output contains all three findings (filter is silent on JSON path).
  - `--hide-low-trust --format sarif`: SARIF output contains all three findings.
  - `--hide-low-trust --format result-json`: result-json output is unchanged.
- [x] 6.2 Stderr note tests (per "Decision: emit a stderr note when `--hide-low-trust` is combined with a machine-readable `--format`" in design.md):
  - `--hide-low-trust --format json`: stderr contains the explanatory note; stdout JSON is unaffected.
  - `--hide-low-trust --format sarif`: stderr contains the note.
  - `--hide-low-trust --format result-json`: stderr contains the note.
  - `--hide-low-trust` without `--format` (terminal default): stderr is empty.
  - `--hide-low-trust --non-interactive` (plain output, no `--format`): stderr is empty.
  - `--hide-low-trust --format terminal` (explicit terminal): stderr is empty.
  - **Baseline (no `--hide-low-trust`)**: `--format json` alone, `--format sarif` alone, and `--format result-json` alone each produce empty stderr (or stderr unchanged from current behaviour on that format). Locks in that the note is gated on `--hide-low-trust` being passed, not accidentally emitted from a sibling code path.
- [x] 6.3 Rename-related tests:
  - All existing tests that invoke `--show-low-confidence` are updated to `--show-suppressed`. Verify with `grep -rn "show-low-confidence\|show_low_confidence" tests/` returning no matches.
  - A new test passes `--show-low-confidence` and asserts the CLI exits non-zero with Click's standard error containing the string `"No such option '--show-low-confidence'."`. Do NOT assert any specific "Did you mean" suggestion — empirical verification against Click 8.4.1 shows the algorithm picks `--show-allowed` (the new `--show-suppressed` flag is NOT in the suggestion). Locks in the hard-break decision without coupling the test to Click's edit-distance heuristic.
- [x] 6.4 Composition tests:
  - `--hide-low-trust --show-suppressed`: LOW rows hidden in active table; SUPPRESSED rows shown below in the dimmed block (rich) or with `[suppressed]` prefix (plain).
  - `--hide-low-trust --show-allowed`: LOW rows hidden in both the active and allowed slices of `display_findings`; non-LOW active and non-LOW allowed rows are shown.
  - All three flags together produce the expected cross-product (LOW hidden everywhere it would otherwise appear; allowed and suppressed visible).
- [x] 6.5 Exit-code and TLP invariance:
  - For a finding set with at least one CONFIRMED SECRET and at least one LOW finding, `zeppelin scan` exits with code 2 (RED) with or without `--hide-low-trust`.
  - The summary line shows the same `N active` count with and without `--hide-low-trust`. Only the rendered table rows change.
- [x] 6.6 TUI/CLI separation test:
  - `[tui] hide_low_trust = true` in `.zeppelin.toml` does NOT affect `--non-interactive` output (LOW rows still rendered) — this re-asserts the existing contract.
  - `--hide-low-trust` on the CLI does NOT modify any `.zeppelin.toml` file on disk.
- [x] 6.7 Help-output test (snapshot or substring): `zeppelin scan --help` includes the new `--hide-low-trust` and `--show-suppressed` lines, and does NOT mention `--show-low-confidence`.

## 7. Documentation (quality)

- [x] 7.1 `docs/USERMANUAL.md`: add `--hide-low-trust` to the `scan` command flag reference. Section heading or paragraph should explicitly state: (a) the filter is purely cosmetic on terminal/plain output, (b) TLP / exit code / JSON / SARIF / result-json are unaffected, (c) the parallel TUI control is `l` at runtime or `[tui] hide_low_trust = true` in config, (d) the two are not bound — setting `[tui] hide_low_trust` does NOT change CLI output and vice versa.
- [x] 7.2 `docs/USERMANUAL.md`: rename every `--show-low-confidence` reference to `--show-suppressed`. Add a small TrustLevel → flag table to make the band distinction obvious:
  | TrustLevel | Default visibility | Toggle flag |
  |---|---|---|
  | CONFIRMED, REVIEW | shown | (none) |
  | LOW | shown | `--hide-low-trust` to hide |
  | SUPPRESSED | hidden | `--show-suppressed` to show |
- [x] 7.3 `docs/USERMANUAL.md`: add a "Breaking changes" or "Migration" call-out noting that `--show-low-confidence` was renamed to `--show-suppressed` in this release.
- [x] 7.4 `docs/QUICKSTART.md`: if the CLI sample invocation lists flags, add `--hide-low-trust` to the "tighten output" suggestion paragraph (or wherever flags are introduced) and rename any `--show-low-confidence` reference to `--show-suppressed`. If QUICKSTART does not show CLI flags, skip the addition but still grep for the old name.
- [x] 7.5 `docs/design/ARCHITECTURE.md`: one sentence near the TLP / TrustLevel discussion noting that both the TUI (`l` / `[tui] hide_low_trust`) and the CLI (`--hide-low-trust`) offer a render-only filter for LOW-trust rows, distinct from the `_classify` participation rule which already excludes them from the TLP score. Rename any `--show-low-confidence` reference to `--show-suppressed`.
- [x] 7.5b `docs/design/PHASE_3_5_2_CONTEXT_ADJUSTMENT.md`: rename the `--show-low-confidence` reference at line 310 (the SUPPRESSED-band row in the confidence-adjustment table) to `--show-suppressed`. No other content change required — the table illustrates the adjustment math, not the flag itself; only the flag name needs updating.
- [x] 7.6 README.md and CHANGELOG.md / release notes (if maintained): add the new flag, rename references, and note the breaking change for `--show-low-confidence`.
- [x] 7.7 Final sweep: `grep -rn "show-low-confidence\|show_low_confidence" docs/ README.md CHANGELOG.md 2>/dev/null` returns no matches (excluding files that are themselves describing the rename historically — flag any such cases for the reviewer).

## 8. Verify (quality)

- [x] 8.1 Run `ruff check` and `ruff format` on every modified file; resolve any findings.
- [x] 8.2 Run the full test suite (`pytest`) and confirm green. Pay particular attention to `tests/test_cli.py` and any tests that snapshot CLI output.
- [x] 8.3 Manual CLI smoke test on a small repo with a mix of CONFIRMED, REVIEW, and LOW-trust findings:
  - `zeppelin scan` — table shows all rows; summary lists true counts; exit code reflects TLP.
  - `zeppelin scan --hide-low-trust` — LOW rows removed from table; summary unchanged; exit code unchanged.
  - `zeppelin scan --hide-low-trust --show-allowed` — LOW removed, allowed rows still appear (minus LOW-allowed if any); summary unchanged.
  - `zeppelin scan --hide-low-trust --show-suppressed` — LOW hidden in active table; SUPPRESSED block printed below; summary unchanged.
  - `zeppelin scan --hide-low-trust --format json | jq '.findings | length'` — count matches the unfiltered active+allowed total; stderr shows the note.
  - `zeppelin scan --show-low-confidence` — fails non-zero with Click's standard `"No such option '--show-low-confidence'."` error. The "Did you mean" suggestion is whatever Click 8.x picks by edit distance (empirically `--show-allowed`); do not require the suggestion to name `--show-suppressed`.
- [x] 8.4 Manual workflow smoke: trigger the dogfood `Zeppelin Scan` workflow on a branch (or `workflow_dispatch`) and confirm the action log shows `--hide-low-trust` in the resolved `scan-args` and the terminal output omits LOW rows.
- [x] 8.5 Run detection against the sample dataset with no cache to confirm no regression: `zeppelin scan ../sample-datasets/synthetic-sensitive-data/ --no-cache` and compare counts (with and without `--hide-low-trust`) against `../sample-datasets/docs/synthetic-sensitive-data.md`. No detection-rule changes in this change, so the unfiltered counts MUST be identical to the pre-change baseline. The `--hide-low-trust` variant is informational only.
