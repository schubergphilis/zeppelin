## Why

The current TLP convention bundles two unrelated concerns into RED: real
exfiltration risk (credentials, payment-card numbers) and softer signals
(any name / email / national-ID / IBAN) that warrant review but not a full
block. Treating them identically forces consumers to choose between
ignoring the RED status altogether or blocking pipelines on findings that
do not represent immediate disclosure risk. The result is alert fatigue
and silent bypasses.

Separately, the existing `ORANGE`/`RED`/`GREEN` enum spells the second
level inconsistently — TLP's canonical name is **Amber** — and the CLI
exit-code mapping is `0/1/2 = GREEN/RED/ORANGE`, which inverts the
standard `0 ok / 1 warning / 2 error` convention every other CI tool
follows.

This change tightens what RED means, renames the middle level to AMBER,
and aligns the exit codes with the standard convention.

## What Changes

- **Rename `TLPLevel.ORANGE` → `TLPLevel.AMBER`** (value `"amber"`).
  Touches the enum, every call site, status-bar CSS class (`tlp-orange`
  → `tlp-amber`), terminal output, JSON / SARIF / result-JSON payloads,
  TUI sort ranks, plugin docstrings.
- **Narrow RED to secrets + PCI cardholder PAN.** Replace the prior
  category-only rule with a category + `rule_id` rule:
  - `Category.SECRET` → RED
  - PII whose `rule_id` is in `{credit_card, creditcard, cc_number,
    cc_num}` (suffix-matched so `column-inferred-credit_card` / similar
    structured-PII variants are caught) → RED
  - any other finding (non-PCI PII, INFRASTRUCTURE, CUSTOM) → AMBER
  - no findings → GREEN

  This is a deliberate relaxation: findings for BSN, SSN, email, name,
  phone, IBAN, bank-account previously drove RED and now drive AMBER.
- **BREAKING — swap CLI exit codes** to match `0 = ok / 1 = warning /
  2 = error`:
  - GREEN → `0` (unchanged)
  - AMBER → `1` (was `2`)
  - RED → `2` (was `1`)

  CI pipelines that branch on Zeppelin's exit code need to update; the
  bundled `docs/examples/claude-code/zeppelin-pre-read.sh` hook and the
  reusable-workflow / scan-action docs are updated in-tree.
- **Dashboard** in `scripts/generate_site.py`: render AMBER badges and
  filter options, normalise legacy `ORANGE` payloads to `AMBER` so
  in-flight artifacts from older scanners still render correctly during
  rollout, and turn each repo cell into a clickable link to its GitHub
  page.
- **Allow-list maintenance**: `.zeppelin-allow` contains an exact-match
  entry for a synthetic ODBC connection-string example on
  `docs/USERMANUAL.md:794` whose literal text changed from "ORANGE" to
  "AMBER"; the entry is updated in lock-step so the self-scan in CI does
  not regress.

### Known gap, intentionally out of scope

**No production detector currently emits the PCI `rule_id`s** that
escalate to RED. `regex_pii` does not have a credit-card detector;
`structured_pii` skips the `financial` subtype with a stale comment that
says `regex_pii` handles it. So in practice today the PCI → RED branch
is unreached and every real-world scan resolves to GREEN or AMBER.

The PCI → RED path is shipped as a forward-looking hook so the
classification rule is correct the day a detector lands, and the spec
language documents the contract detectors must satisfy. Wiring an
actual card detector (regex + Luhn in `regex_pii`, structured column
action in `structured_pii`, dropping `financial` from
`_REGEX_PII_SUBTYPES`) is tracked as a separate follow-up change.

## Capabilities

### New Capabilities

_(none — this change only modifies existing capabilities)_

### Modified Capabilities

- `pipeline/classification`: new TLP mapping (SECRET / PCI rule_id →
  RED; everything else with findings → AMBER); PCI rule_id set defined
  by suffix match.
- `cli/interface`: `scan-exit-codes` requirement swaps the meaning of
  exit 1 and exit 2 to align with `0 ok / 1 warning / 2 error`.
- `shared/data-models`: `TLPLevel` enum members renamed (`ORANGE` →
  `AMBER`, value `"orange"` → `"amber"`).
- `tui`: `_TLP_COLORS` and the status-bar CSS class are renamed
  (`tlp-orange` → `tlp-amber`); the existing TLP-unaffected-by-filter
  scenario is reworded.
- `tui-review-sort`: category rank labels rename (RED → AMBER → GREEN);
  no logic change.
- `ci/dashboard`: badges and filter options rendered as AMBER; legacy
  `ORANGE` payloads from older scanners normalised to AMBER on render.
- `ci/reusable-workflow`: exit-code commentary in the workflow contract
  updated for the new mapping.
- `ci/scan-action`: exit-code propagation contract updated for the new
  mapping.

## Impact

- **Code**: `src/zeppelin/models.py`, `src/zeppelin/scanner.py`,
  `src/zeppelin/cli.py`, `src/zeppelin/tui/screens.py`,
  `src/zeppelin/result_json.py`, `src/zeppelin/plugins/test_plugin.py`,
  `scripts/generate_site.py`, `.zeppelin-allow`,
  `.github/workflows/scan.yml`, `.github/actions/scan/action.yml`.
- **Tests**: every test that asserts ORANGE or the old exit-code mapping
  is updated; new tests cover non-PCI PII → AMBER, PCI rule_id → RED,
  legacy `ORANGE` → AMBER dashboard normalisation, and the new clickable
  repo link.
- **Docs**: `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`,
  `docs/design/ARCHITECTURE.md`, `docs/design/PHASE_*` files, every
  `docs/examples/claude-code/*.sh` hook example.
- **Downstream consumers**: any CI pipeline that branches on Zeppelin's
  exit code must update its expectations (`1` and `2` swapped).
- **No detection-quality regression**: the classification rule changed,
  not the detectors themselves. False-positive / false-negative rates per
  detector are unaffected; what changes is which findings cause RED.
- **Detection-quality follow-up**: the unwired PCI → RED hook is a known
  gap. Tracked separately so this change can land the rename / scope
  narrowing / exit-code swap without bundling detector work.
