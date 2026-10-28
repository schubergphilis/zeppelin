Implementation already shipped on `worktree-fix-proper-amber` (commits
`a496476`, `905e184`, `4625e8b`); see the PR that landed this change. Tasks are pre-checked to
reflect that state. Tasks that the reviewer flagged as
outstanding for this PR are left **unchecked** — they form the remaining
work to land this change.

## 1. Core enum + classification rule (engine)

- [x] 1.1 Rename `TLPLevel.ORANGE` → `TLPLevel.AMBER` (value `"orange"` → `"amber"`) in `src/zeppelin/models.py`.
- [x] 1.2 Update `_natural_tlp` in `src/zeppelin/scanner.py` to take a `Finding` (was: a `Category`) and apply the new rule: `Category.SECRET` → RED; PII with PCI rule_id → RED; everything else → AMBER. No findings → GREEN.
- [x] 1.3 Add `_PCI_RULE_IDS = frozenset({"credit_card", "creditcard", "cc_number", "cc_num"})` and an `_is_pci_rule()` helper that matches exact membership OR suffix membership (so `column-inferred-credit_card` is caught).
- [x] 1.4 Update `_worst_tlp` ordering map: `{GREEN: 0, AMBER: 1, RED: 2}`.
- [x] 1.5 Update every TLP-aware call site (`cli.py`, `tui/screens.py`, `plugins/test_plugin.py`, `result_json.py`) to reference `AMBER` instead of `ORANGE`.

## 2. Exit-code mapping (engine) — BREAKING

- [x] 2.1 Update `EXIT_CODES` in `src/zeppelin/cli.py` to `{GREEN: 0, AMBER: 1, RED: 2}` (was `{GREEN: 0, RED: 1, ORANGE: 2}`).
- [x] 2.2 Update the `docs/examples/claude-code/zeppelin-pre-read.sh` `case` branches so `1` is AMBER (ask) and `2` is RED (block).
- [x] 2.3 Update the `BREAKING!` marker on the commit and the exit-code table in the PR body to communicate the swap to downstream consumers.

## 3. TUI surface (engine + quality)

- [x] 3.1 Rename the status-bar CSS class `tlp-orange` → `tlp-amber` in `src/zeppelin/tui/screens.py`.
- [x] 3.2 Update the `_TLP_COLORS` map and any status-bar rendering helpers that referenced `ORANGE`.
- [x] 3.3 Update the category-rank labelling in the sort module to render `RED → AMBER → GREEN` rather than `RED → ORANGE → GREEN`. No logic change — only the user-visible token.

## 4. Dashboard (engine)

- [x] 4.1 In `scripts/generate_site.py`, render AMBER badge / filter / banner colour everywhere it previously rendered ORANGE.
- [x] 4.2 In `_classify()`, normalise legacy `"ORANGE"` classification payloads to `"AMBER"` so artifacts produced by older scanner versions still render correctly during rollout. Any other value outside `{GREEN, AMBER, RED, null}` continues to render as "Not scanned".
- [x] 4.3 Render the repo name as a clickable link to `https://github.com/<repo>` with `target="_blank"` and `rel="noopener noreferrer"`.
- [x] 4.4 Fix the pre-existing ruff E501 in `scripts/generate_site.py:183` (header `<span class="meta">…</span>` line was 123 chars) by splitting it across three lines. Shipped as its own commit `a496476` so the substantive change diff stays clean.

## 5. Tests (quality)

- [x] 5.1 Update every test referencing `TLPLevel.ORANGE` or the literal string `"orange"` / `"ORANGE"` to AMBER.
- [x] 5.2 Add a unit test for `_is_pci_rule` covering exact match (`credit_card`) and suffix match (`column-inferred-credit_card`).
- [x] 5.3 Replace the prior `test_high_confidence_pii_is_red` with `test_high_confidence_pii_non_financial_is_amber` (BSN → AMBER) and add `test_high_confidence_credit_card_is_red`.
- [x] 5.4 Add an integration test asserting that an IBAN finding via `regex_pii` produces TLP AMBER (post the scope narrowing). Replace the prior `test_real_email_triggers_red` / `test_valid_bsn_triggers_red` integration tests with their AMBER equivalents.
- [x] 5.5 Update `test_cli.py` so the previously named `test_orange_exits_2` / `test_red_exits_1` map to the new `test_amber_exits_1` / `test_red_exits_2`.
- [x] 5.6 Add a dashboard test for the legacy `ORANGE` → `AMBER` normalisation and a separate test that the rendered repo cell contains the GitHub link.

## 6. Allow-list maintenance (engine)

- [x] 6.1 Update the `.zeppelin-allow` entry for the synthetic ODBC connection-string example in `docs/USERMANUAL.md:794` to match the new "AMBER" literal text. Without this, the self-scan CI job regresses to RED. Shipped as commit `4625e8b`.

## 7. Documentation (quality)

- [x] 7.1 Update `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`, and the `docs/design/PHASE_*` files to use AMBER and the new exit-code mapping.
- [x] 7.2 Update `docs/examples/github-actions-zeppelin-scan.yml` to reference the new exit-code mapping.
- [x] 7.3 Update both `docs/examples/claude-code/*.sh` hook scripts (`zeppelin-pre-read.sh`, `zeppelin-prompt-gate.sh`) for the new wording / exit-code mapping.
- [x] 7.4 Update `.github/actions/scan/action.yml` and `.github/workflows/scan.yml` doc-strings.
- [x] 7.5 Update `CLAUDE.md` to match the new detection model. Three places: (a) the top-line "Traffic Light Protocol (GREEN / ORANGE / RED)" → "(GREEN / AMBER / RED)"; (b) the Detection Model bullets now read "`SECRET` → RED; PII with PCI rule_id → RED; everything else → AMBER" with a paragraph explaining why RED is reserved for credentials + PCI; (c) the trust-vs-TLP illustration switches from "a 60% SSN is a possible RED" (no longer true under the new rule) to "a 70% SECRET is a possible RED, must never silently downgrade to AMBER" — same principle, correct example. Also fixed the `jan@devries.nl` example in the "PII Detection Spectrum" section to say `TLP AMBER` instead of `TLP RED`. **(Done — reviewer blocker #1.)**

## 8. Spec deltas (engine)

- [x] 8.1 Author proposal.md, design.md, tasks.md (this file), and spec deltas under `openspec/changes/tlp-rename-amber-narrow-red/`.
- [x] 8.2 Reverted the direct edits to `openspec/specs/{pipeline/classification,cli/interface,shared/data-models,tui,tui-review-sort,ci/dashboard,ci/reusable-workflow,ci/scan-action}/spec.md` in commit 211eaa3. The deltas in this change folder were the authoritative record up until archive; main specs now update via the archive (this step).

## 9. Code quality (engine)

- [x] 9.1 De-duplicate the PCI rule_id set. `scanner.py` now exports `PCI_RULE_IDS`, `is_pci_rule(rule_id)`, and `is_red(finding)` as the single source of truth; `tui/screens.py` imports `is_red` from `scanner` and the local copy of `_PCI_RULE_IDS` / `_is_red` is deleted. Both `_natural_tlp` and the TUI Category sort key consult the same helper. **(Done — reviewer code-quality #1.)**
- [x] 9.2 Tighten the suffix match on `_` / `-` boundaries: `is_pci_rule` accepts the exact token OR `endswith("-" + token)` OR `endswith("_" + token)`. Bare suffix matches like `bcc_num` ending in `cc_num` no longer register. Regression coverage in `TestIsPciRule.test_does_not_match`. **(Done — reviewer code-quality #2.)**
- [x] 9.3 Restore explicit category handling in `_natural_tlp`: SECRET / PCI rule_id route through `is_red`; the remaining branch explicitly enumerates `(Category.PII, Category.INFRASTRUCTURE, Category.CUSTOM)` → AMBER and `raise ValueError` on anything else. Regression coverage in `TestNaturalTlpUnknownCategory`. **(Done — reviewer code-quality #3.)**
- [x] 9.4 Trim the `docs/design/ARCHITECTURE.md` history-scan reference: the "PII in git history → AMBER (or RED if PCI / secret)" classification-edge-case bullet is removed, and a short note added beneath the edge-case list clarifying that only `gitleaks` actually scans git history today (and only for secrets) — so there is no separate classification rule for the case the bullet described. **(Done — reviewer code-quality #4.)**

## 10. Verify (quality)

- [x] 10.1 Run `ruff check src/ tests/ scripts/`; all checks pass.
- [x] 10.2 Run the full test suite (`uv run pytest tests/`); 2684 passed, 57 skipped.
- [x] 10.3 Build the dashboard locally against `zeppelin/results/*.json` and confirm no `ORANGE`/`orange` strings remain and every repo row is anchored.
- [x] 10.4 Walked each downstream consumer of the exit code: (a) `.github/workflows/scan.yml` does not branch on the value — artifact upload uses `if: always()`; (b) `.github/actions/scan/action.yml` runs `zeppelin scan` under default bash semantics so the code propagates unchanged, and the one in-file `exit 1` is the install-resolution path, unrelated to TLP; (c) the central config repository's `collect.py` fetches the result artifact via the GH API and never sees the scan's exit code; (d) `zeppelin-prompt-gate.sh` only checks `returncode == 0`; (e) `zeppelin-pre-read.sh` was live-tested against synthetic GREEN / AMBER / RED inputs and the case branches match the new mapping (clean → `exit 0`; IBAN → `{"permissionDecision":"ask"}` and `exit 0`; PEM private key → block message and `exit 2`). **(Done — reviewer blocker #4.)**
- [ ] 10.5 Run detection against `../sample-datasets/synthetic-sensitive-data/` with no cache and confirm the resulting TLPs match expectations under the new rule (secrets / PCI → RED; everything else with findings → AMBER). **(Outstanding — Zeppelin convention. Cannot be executed in this worktree — the `sample-datasets` repo is not mounted here. Re-run during a future maintenance pass or as part of the PCI detector follow-up work (see task 11.1), where the card detector lands alongside fresh fixtures.)**

## 11. Follow-up (out of scope for this change)

- [x] 11.1 Open a follow-up GitHub issue for the PCI detector work: regex + Luhn validator in `regex_pii` emitting `rule_id="credit_card"`, column / key inference in `structured_pii` emitting `column-inferred-credit_card` / `key-inferred-credit_card`, drop `financial` from `_REGEX_PII_SUBTYPES`, and fixture tests with Luhn negatives. Until that lands, the PCI → RED branch in `_natural_tlp` is unreached — the gap is now explicitly documented in `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`, and as a comment near `_PCI_RULE_IDS` in `src/zeppelin/scanner.py`. **(Done — reviewer blocker #2; detector work intentionally deferred to its own change.)**
