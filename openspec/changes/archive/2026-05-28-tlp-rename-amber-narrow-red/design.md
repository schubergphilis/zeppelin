## Context

Before this change, `scanner._classify()` mapped categories directly to TLP
levels: `SECRET` and `PII` → RED, `INFRASTRUCTURE` and `CUSTOM` → ORANGE,
no findings → GREEN. The CLI surfaced TLP via `EXIT_CODES = {GREEN: 0,
RED: 1, ORANGE: 2}`. The TLP enum value for the middle level was the
string `"orange"`. Internally the code spelled it ORANGE; externally most
consumers expect "Amber" (it's what the TLP standard publishes, what
compliance teams use in tickets, and what the central dashboard
displays). The exit-code mapping put the more-severe outcome (RED) on a
lower numeric code than the less-severe one (ORANGE), inverting the
`0 = ok / 1 = warning / 2 = error` convention that every other CI tool
in the pipeline follows.

The detection model in `CLAUDE.md` and `docs/design/ARCHITECTURE.md`
treated PII as uniformly RED. In production usage that produced too many
RED scans for findings that, while worth flagging, did not represent
immediate disclosure risk — for example a `bsn` keyword in a sample
fixture, an email on a marketing-list page, an internal user's
phone number in a runbook. Pipelines either started ignoring RED
results, or maintainers allow-listed broadly, both of which weaken the
signal.

The team chose to keep RED reserved for two specific cases:
1. **Credentials and secrets** — anything an attacker could lift and use.
2. **Payment & cardholder data (PCI)** — cardholder PAN data, which has
   external regulatory weight and direct fraud value.

Everything else with findings (other PII, infrastructure exposure,
project-specific custom rules) becomes **AMBER** — "look at it, but the
pipeline does not need to block."

The TUI status-bar styling, JSON output, dashboard renderer, every
example pipeline script, and every spec referenced the old name and the
old mapping, so the rename is wide but mechanical.

## Goals / Non-Goals

**Goals:**

- Tighten the meaning of RED so a RED status reliably means
  "credential or PCI data present."
- Rename the middle level to the canonical TLP spelling **AMBER**.
- Align CLI exit codes with `0 ok / 1 warning / 2 error`.
- Preserve the legacy `ORANGE` artifact format on the dashboard so
  in-flight results from older scanners still render during rollout.
- Update the test plan + examples + specs in lockstep so behaviour and
  documentation match.

**Non-Goals:**

- **Adding a credit-card / PCI detector.** The classification rule is
  the contract; the detector that fills the PCI rule_id is tracked as a
  separate follow-up. Until that lands, the PCI → RED branch is unreached
  in production scans. The decision to ship the rule ahead of the
  detector is explicit (see Decisions §3).
- **Changing the trust-level model.** CONFIRMED / REVIEW / LOW /
  SUPPRESSED keep their existing meanings.
- **Changing detector confidence scores or thresholds.** No
  false-positive / false-negative rate moves.
- **Multi-org dashboard behaviour.** Out of scope; the central config
  repository's dashboard side ships in a parallel PR with the same rename + the new
  clickable repo links.

## Decisions

### Decision 1: Rename `ORANGE` → `AMBER` (both the enum member name and the string value)

The enum is renamed to `TLPLevel.AMBER` and the string value moves from
`"orange"` to `"amber"`. We considered keeping the wire value `"orange"`
and only renaming the Python symbol to avoid a payload break, but
rejected that for three reasons:
1. The dashboard, the JSON output, and the SARIF properties all surface
   the enum value externally. Renaming the member without the value
   would leave the user-visible label out of sync with the codebase.
2. The result-JSON artifact format is versioned via `schema_version`;
   bumping is not required for a value rename because the dashboard
   normalises legacy `ORANGE` to `AMBER` on read (see Decision 4).
3. The TLP standard publishes the level as "Amber", not "Orange".
   Picking the canonical spelling once removes a perpetual minor
   inconsistency.

### Decision 2: Classification rule keyed on category + `rule_id`, not category alone

`_natural_tlp` previously took a `Category` and returned a TLP level.
Card-vs-other-PII cannot be distinguished by category alone (both are
`Category.PII`), so the function now takes a `Finding` and inspects
`rule_id` for the PCI bucket.

Alternative considered: introduce a separate `Category.PCI`. Rejected
because (a) PCI is a sub-classification of PII, not a peer category, and
(b) it would force every existing PII detector to decide whether each
finding is or isn't PCI at emit time, which is a larger blast radius
than the rule-id approach.

The PCI rule_id set is intentionally narrow: only `credit_card`,
`creditcard`, `cc_number`, `cc_num`. IBAN, bank-account numbers, and
other "financial" identifiers stay AMBER. PCI under PCI-DSS scope means
cardholder PAN data; bank-account data is sensitive but not what the
acronym refers to. Pulling IBAN into RED was discussed and rejected
because it would re-create the alert-fatigue problem this change is
trying to solve — IBANs are routinely embedded in fixtures, invoices,
and customer-management docs without representing exfiltration risk.

### Decision 3: Suffix match on rule_id, not exact match

`_is_pci_rule(rule_id)` returns True if the lowercased rule_id is in
the PCI set OR if it ends with one of those tokens. This handles the
structured-PII variants `column-inferred-credit_card`,
`key-inferred-cc_number`, etc. without enumerating them.

We considered anchoring on `_`/`-` boundary
(`endswith(("_" + s, "-" + s))`) instead of bare suffix to avoid matching
hypothetical IDs like `bcc_num`. The looser form was chosen for now
because (a) no detector emits any such name today, (b) tightening the
match later is non-breaking, (c) the test suite enumerates the actual
rule_ids in play. If `structured_pii` or a future detector emits a
problematic suffix, the tighter form is a 3-line change.

### Decision 4: Ship the PCI → RED branch ahead of the detector

The PCI rule_id set is checked by `_natural_tlp`, but no production
detector emits those rule_ids today. `regex_pii` has BSN/SSN/IBAN/email
detectors but no card detector; `structured_pii` actively skips the
`financial` subtype with a comment claiming `regex_pii` handles it.

Two options were considered:

**(a) Ship the rule + a stub detector now.** Adding a real card detector
would require a Luhn validator, a fixture set with negatives,
context-adjustment policies, and another spec capability — too big to
bundle into a rename PR.

**(b) Ship the rule + document the gap, defer the detector.** Chosen.
The classification rule is the contract; detectors must satisfy it. The
contract is correct the day a card detector lands, even if today no
scan reaches the PCI branch.

The proposal explicitly calls out the gap. The follow-up issue/change
will (i) add a `credit_card` rule to `regex_pii` with Luhn validation,
(ii) remove `financial` from `_REGEX_PII_SUBTYPES` in `structured_pii`,
(iii) add a `column-inferred-credit_card` / `key-inferred-credit_card`
emitter in `structured_pii`, (iv) add fixtures that produce a confirmed
RED via the PCI branch.

### Decision 5: Exit-code semantics swap (BREAKING)

Old: `{GREEN: 0, RED: 1, ORANGE: 2}`. New: `{GREEN: 0, AMBER: 1, RED: 2}`.

The new mapping matches `0 ok / 1 warning / 2 error`, which is what
`ruff`, `pre-commit`, `make`, GH Actions composite actions, and every
other tool in the pipeline use. CI authors will read `exit_code != 0` to
mean "something to look at," `exit_code == 2` to mean "treat as
failure" — both intuitions are now consistent with Zeppelin.

The breakage is real but small: there is one in-tree consumer that
branches on exit code (`docs/examples/claude-code/zeppelin-pre-read.sh`,
updated in this change) and two contract specs (`ci/scan-action`,
`ci/reusable-workflow`, both updated). External consumers are flagged
via the `!` marker on the commit and an explicit table in the PR body.

Reverting the exit code swap was considered as a way to limit blast
radius. Rejected because the new convention is so widely shared that
leaving Zeppelin inverted indefinitely was strictly worse than a
one-time break.

### Decision 6: Dashboard accepts both `ORANGE` and `AMBER` payloads during rollout

`generate_site._classify()` in `scripts/generate_site.py` and in the
central config repository's copy of `generate_site.py` normalise a
legacy `"ORANGE"` classification value to `"AMBER"` so artifacts produced
by older Zeppelin installations still render correctly.

Without this, the rollout window between "central dashboard rebuilt
with new code" and "every onboarded repo has re-scanned with new code"
would render those repos as `"Not scanned"` (the dashboard's grey
treatment for unknown values). The normalisation removes the rollout
ordering constraint.

The legacy path will be retired once all onboarded repos have re-scanned
post-merge. Removing it is a non-functional change and not tracked here.

## Risks / Trade-offs

- **PCI → RED is unreached in production until the detector lands** →
  Mitigation: documented in proposal §"Known gap", in this design's
  Decision 3, and in the PR body. The follow-up issue is the
  enforcement mechanism. Users who actually care about cardholder PAN
  data are blocked from getting a RED status they would expect, which
  is a real downside; the alternative (waiting to bundle the detector)
  was rejected to keep this PR scoped.
- **A repo with only PII findings (no secrets, no cards) was RED before
  and is AMBER now** → Mitigation: this is the intended behaviour. CI
  consumers that previously failed on exit 1 (= old RED) will now fail
  only on exit 2 (= new RED). The semantic of "fail when there is
  exfiltration risk" is preserved; the false-positive load on PII-only
  scans drops sharply.
- **Suffix-match on rule_id could over-match a future detector emitting
  a name like `bcc_num`** → Mitigation: no detector emits such a name
  today; the tighter match is a small follow-up if needed. The test
  suite pins the rule_ids that actually exist.
- **A pipeline that branches on the old `exit 1 = RED` semantics will
  now branch on AMBER findings as if they were RED** → Mitigation:
  `!` marker on the commit + exit-code table in PR body + updated
  `zeppelin-pre-read.sh` hook + updated `ci/scan-action` and
  `ci/reusable-workflow` specs. External consumers must be updated
  out-of-tree; this is the cost of the swap.
- **TLP enum value rename breaks any out-of-tree code that compares
  against the string `"orange"`** → Mitigation: dashboard handles the
  legacy value transparently. Out-of-tree consumers parsing JSON for
  the string match are responsible for updating; the value is part of
  the result-JSON schema and a rename is detectable.

## Migration Plan

1. **Merge the upstream Zeppelin PR for this change.** New scans emit
   `"amber"` classification, new exit-code mapping is in effect.
2. **Onboarded repos re-scan on their normal CI schedule.** No action
   required from repo maintainers; the new tool produces the new
   payload format.
3. **The central dashboard follow-up PR** renders AMBER and
   normalises legacy `ORANGE` payloads. Order vs step 1 does not
   matter: rebuilt dashboard accepts both formats.
4. **External CI consumers** (Slack alert rules that key off exit code,
   external dashboards parsing `tlp_level`) follow up via their own
   release cycles. The breaking-change `!` and PR-body table are the
   notification channel.
5. **Follow-up change**: PCI card detector wired into `regex_pii` and
   `structured_pii`. Until then PCI → RED is documented as unreached.
6. **Legacy `ORANGE` normalisation in the dashboard** can be removed in
   a later cleanup once all onboarded repos have rolled the new
   scanner (track via the dashboard "last scan" timestamps).

**Rollback**: revert the commit. Spec deltas in this change folder are
deltas, not authoritative — reverting the commit takes the code back to
the old enum / classification rule / exit codes. The dashboard's
legacy-`ORANGE` normalisation will still accept the old `ORANGE`
classification value (because that value is what gets emitted post-
revert), so the rollback is symmetric.

## Open Questions

- **Does the central config repository's collector branch on Zeppelin's exit code
  anywhere?** → Reviewer flagged this as a test-plan item; verified
  against the upstream PR. The collector ignores the scan step's exit
  code (artifact upload uses `if: always()`), so the swap is safe there.
- **Should the legacy-`ORANGE` normalisation log a one-time deprecation
  warning?** → Deferred. The normalisation is silent for now; revisit
  if the cleanup-removal step needs visibility into which repos still
  emit the legacy value.
