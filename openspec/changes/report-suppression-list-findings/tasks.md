# Tasks

## 1. Reproduce

- [ ] 1.1 (quality) Reproduce on the unmodified code with the real CLI the two rows of the table in `proposal.md` (a token only gitleaks reports with `suppress_placeholder_values`, a CSV name with a `structured_pii` hint), and with the plugin directly the line of the finding after a hinted JSON value (design decision 5). Verify: the counts and the line match `proposal.md` and `design.md`; correct them if they differ.
- [ ] 1.2 (quality) Record the baseline: JSON findings (with `--show-suppressed`) and time of a `--no-cache` scan of a checkout of this repository and of the private sample corpus on the unmodified code. Verify: the two JSON files and the timings are kept for the comparison in 5.2.

## 2. Plugins (`plugins-gitleaks`, `plugins-structured-pii`, `shared-plugin-system`)

- [ ] 2.1 (plugins) `gitleaks`: a placeholder finding is returned with `suppress_placeholder_values = True` in its metadata instead of being skipped; the key is declared in `public_metadata_keys`; version 0.5.0. Verify: the tests in `tests/test_gitleaks_placeholder_suppression.py` and `tests/test_gitleaks_plugin.py` are adapted to every scenario of `placeholder-suppression` (marked, not dropped; a placeholder finding in an excluded file; a finding mapped onto real file names keeps the flag), the scenario "suppression-list keys are declared public" of `plugin-public-metadata-keys` is covered, and the version assertion passes.
- [ ] 2.2 (plugins) `structured_pii`: a value a hint matches is built into its finding as without the hint, with `false_positive_hints = True` in its metadata, in the CSV, JSON and YAML paths; the key is declared public; version 0.3.0. Verify: tests in `tests/test_structured_pii.py` cover the five scenarios of `false-positive-hints-suppression`, including the line of a finding after a hinted value, and the version assertion passes; the test for the line fails on the unmodified code.

## 3. Pipeline (`pipeline-classification`, `pipeline-scanning`, `pipeline-allow-cleanup`)

- [ ] 3.1 (engine) In `config.py`: the table of suppression lists and `suppressing_option()`. In `Scanner.scan`: take the marked findings out after CSV column assignment and before the pre-deduplication snapshot, set SUPPRESSED, append them to the suppressed list (design decisions 1 and 2). Verify: tests in `tests/test_suppression_lists.py` cover the scenarios added to `confidence-determines-trust` for the scan (whatever its confidence, another plugin's finding of the same value, a value other than `true`, the key of another plugin, an allow entry, a warm cache) and the added scenario of `pre-dedup-finding-retention`, and fail on the unmodified code.
- [ ] 3.2 (engine) Staleness and the `baseline` note keep meaning "below the threshold": the two callers of `mark_stale_entries` in `tui/screens.py` and the note in `cli.py` leave marked findings out (design decision 3). Verify: tests cover the scenarios "an allow entry that covers only a marked finding is stale" and "baseline note leaves marked findings out", and the existing scenario "an org-contributed structured_pii false-positive hint blocks stale removal" of `cleanup-stale-requires-trustworthy-scan` still passes with a real hinted CSV.
- [ ] 3.3 (pii-expert) Review that no detection decision changed and that a marked finding can never be active or change the TLP level: every path from `plugin.scan()` and from a cache entry to `ScanResult.findings`, and the forged-marker cases. Verify: the review lists the paths checked; any path found is closed with a test.

## 4. Output (`cli-interface`)

- [ ] 4.1 (engine) `--show-suppressed`: `suppressed by <option>` in plain and rich output, the rich heading, `suppressed_by` in `--format json` (top-level `suppressed` and `findings.suppressed` with `--group-by`), and the help text. Verify: tests cover the five scenarios added to `show-suppressed-flag` with the exact text of the spec and fail on the unmodified code; the existing `--show-suppressed` tests pass.
- [ ] 4.2 (quality) `docs/USERMANUAL.md`: the two lists (suppressed, not dropped), `--show-suppressed`, what the suppressed count includes, `suppressed_by` in the JSON reference. `docs/design/ARCHITECTURE.md`: the pipeline step, `ScanResult.suppressed`, the gitleaks placeholder paragraph, the plugin author's rule for a suppression list. Verify: every command and output shown in the changed text was run and matches.

## 5. Verification

- [ ] 5.1 (quality) Run `pytest tests/test_corpus_regression.py`; when the expectation changes (placeholder findings now listed as suppressed), regenerate `tests/corpus/expected-findings.tsv` with `--update-corpus-expectation`, review that the diff only adds suppressed rows, and commit it on its own. Verify: the corpus regression test passes.
- [ ] 5.2 (quality) Scan the checkout and the private sample corpus again with `--no-cache` and compare with 1.2. Verify: the active and allowed findings are identical (a difference is accepted only for the line of a `structured_pii` finding after a hinted value, and is listed), the only other difference is added suppressed findings that carry `suppressed_by`, and the scan time is reported next to the baseline.
- [ ] 5.3 (quality) Repeat 1.1 with this change through the real CLI, with and without a warm cache. Verify: both rows now show the finding as suppressed with its option under `--show-suppressed`, the active findings are those of 1.1, and the exit codes are unchanged.
- [ ] 5.4 (quality) `ruff check` and `ruff format --check` on `src`, `tests`, `scripts`; `openspec validate --specs`. Verify: the commands succeed.
