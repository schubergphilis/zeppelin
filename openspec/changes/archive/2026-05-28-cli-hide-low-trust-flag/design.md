## Context

`TrustLevel.LOW` findings sit in a deliberate grey zone: confidence is at or above `thresholds.low` but below `thresholds.medium`. The scanner reports them so a human can see them, but `_classify` (defined at `scanner.py:410`) skips them when computing the TLP score (`scanner.py:431`, `if finding.trust_level in (TrustLevel.LOW, TrustLevel.SUPPRESSED): continue`). On a long-running repo with many borderline regex matches, `LOW` rows can dominate the table.

The interactive TUI already lets the user collapse the table to "rows that actually matter for the TLP outcome" via the `l` binding and `[tui] hide_low_trust = true` (shipped in change `2026-05-13-tui-hide-low-trust-findings`). The CLI has no equivalent. The closest existing flag — `--show-low-confidence` (renamed to `--show-suppressed` by this same change, see the rename decision below) — targets the `SUPPRESSED` band below `thresholds.low`, not the `LOW` band. The two bands are adjacent on the confidence axis but disjoint, and conflating them would mislead users; the rename of the existing flag is itself motivated by that confusion.

The `tui-section-hide-low-trust-key` requirement in `shared/config` currently says the TUI setting "SHALL have no effect on … any non-interactive output format" and "SHALL be independent of the CLI `--show-low-confidence` flag … The two settings target different finding sets and never interact." After this change, the CLI has a `--hide-low-trust` flag that does target the same set as the TUI setting, and the suppressed-band flag itself is renamed to `--show-suppressed`. The requirement's wording is updated to reflect both shifts: TUI setting remains TUI-only, the CLI now exposes the LOW-trust filter on its own surface, and the cross-reference uses the renamed `--show-suppressed`.

## Goals / Non-Goals

**Goals:**
- The user can run `zeppelin scan --hide-low-trust` (or any combination with other flags) and get a terminal / plain table that omits `LOW`-trust rows.
- The flag mirrors the TUI's `hide_low_trust` semantics: pure render filter, no impact on TLP, no impact on exit code, no impact on machine-readable output.
- Naming aligns with the TUI: same word ("low-trust"), same direction (`hide-...` = opt-in suppression), so the user reaching across surfaces does not have to translate.
- The flag composes cleanly with `--show-suppressed` and `--show-allowed`. None of the three flags short-circuit each other; each describes one independent dimension of "what rows do I want to see".
- The GitHub Actions dogfood scan, which triggered this work, uses the flag so its terminal output focuses on TLP-affecting rows.

**Non-Goals:**
- Honouring `[tui] hide_low_trust` from the CLI. The TUI setting stays TUI-only; the CLI flag is its own knob. (See "Decision: keep `[tui] hide_low_trust` TUI-only" below.)
- Adding a `[cli]` or `[output]` config section. The CLI flag is on/off per invocation. Persistent configuration of CLI defaults is out of scope and would be a separate change.
- Changing `--show-suppressed`. Its semantics and target finding set are unchanged.
- Filtering by `REVIEW`-only or `CONFIRMED`-only. A multi-state trust filter is a future change.
- Modifying any output format other than terminal (rich) and plain. JSON, SARIF, and result-json remain authoritative.
- Touching the TLP score, exit code, summary counts, or `result.active_findings` semantics. The filter is purely cosmetic.

## Decisions

### Decision: name the flag `--hide-low-trust`

Use `--hide-low-trust`. Help text: `"Hide LOW-trust findings (between low and medium confidence thresholds) from terminal output. Pure display filter — does not change TLP, exit code, or machine-readable formats."`

**Why:** Mirrors the TUI's `hide_low_trust` config key and `Hide low-trust` footer label exactly. The user who learns the term in the TUI brings it to the CLI without translation. Verb form (`hide-`) matches the existing `--show-suppressed` / `--show-allowed` pattern (both `--show-*`) and parallel `--hide-*` reads as the inverse.

**Alternatives considered:**
- `--no-low-trust` — terser, but reads as a "remove the LOW band" semantic change, not a display filter. The flag does not affect classification, so the wording would mislead.
- `--hide-low-confidence` — collides with `--show-suppressed`. Two CLI flags with overlapping wording but different target bands would be a footgun.
- `--low-trust=hide` or `--trust-level=confirmed,review` — multi-state filter. Worth pursuing later, but ships more than the user asked for and adds parser surface for a binary toggle.

### Decision: flag applies to terminal and plain only

`--hide-low-trust` filters `display_findings` in `_output_rich` and `_output_plain`. It is a no-op for `--format json`, `--format sarif`, and `--format result-json`.

**Why:** Machine-readable formats are consumed by downstream tools that do their own filtering. Removing rows from them is silently lossy and breaks the contract that "JSON output is the complete picture". The terminal table is for humans, and humans benefit from focus. The TUI's `hide_low_trust` is similarly described as a "pure render concern" — applying that same scope on the CLI preserves the symmetry.

**Alternative considered:** also drop LOW-trust rows from JSON `findings`. Rejected — JSON consumers expect a faithful serialisation of `result.active_findings`. Filtering would surprise tooling that walks the array assuming completeness, and would force consumers to set `--no-hide-low-trust` (or equivalent) defensively.

If a user passes `--hide-low-trust --format json`, the flag is silently ignored on the data path, but a one-line note is emitted to stderr — see "Decision: emit a stderr note when `--hide-low-trust` is combined with a machine-readable `--format`" below.

### Decision: emit a stderr note when `--hide-low-trust` is combined with a machine-readable `--format`

When `--hide-low-trust` is passed alongside `--format json`, `--format sarif`, or `--format result-json`, the flag is a no-op on the data path (machine-readable output is unaffected, per the previous decision). In that situation, emit a single line to stderr explaining the no-op: `"Note: --hide-low-trust has no effect with --format <format>; the flag is a terminal display filter only."`. Stdout is unaffected — the format-specific payload is byte-identical to a run without `--hide-low-trust`.

**Why:**
1. **Consistency with existing precedent.** The CLI already emits a stderr note for the structurally identical case of `--show-suppressed` + `--group-by`, where the flag is a no-op on the chosen output mode (`openspec/specs/cli/interface/spec.md:457`). Diverging here would create a UX inconsistency on no-op flag combinations that users would have to memorise. Mirroring the precedent is the path that requires zero new vocabulary.
2. **Misuse detection at the point of misuse.** A user who runs `zeppelin scan --hide-low-trust --format json` expecting filtered JSON gets a silent surprise without the note. The note tells them *immediately* why the JSON they piped to `jq` still contains LOW rows, and points implicitly at the help text. Help text is necessary but not sufficient — it requires the user to suspect the flag has no effect before they read it.
3. **Stderr is the safe channel.** It does not corrupt the stdout JSON / SARIF / result-json payload. Consumers piping `2>/dev/null` who already filter stderr noise are unaffected. Consumers piping `2>&1 | jq` would see the note, but that pipe already conflates streams and is the consumer's choice; the note's existence does not make that pipe more broken than it already is.

**Scope:** The note fires only for the three machine-readable formats. Terminal (rich) and plain (`--non-interactive`) renders do NOT emit the note — the flag has its intended effect there, and adding noise to the normal-use path would invert the UX of the flag. A negative spec scenario locks this in (no stderr note in terminal/plain mode).

**Alternative considered:**
- **Stay silent on incompatible formats.** Argument: stderr noise has a UX cost on CI runs. Rejected — the note fires only when the user passes a flag with no effect on the chosen format, which is the moment a hint is most useful. CI noise on a no-op flag combination is the price of telling the user their command does nothing on the data path, and consumers who object can suppress stderr explicitly.

**Stream ordering:** the note is written before the format-specific output function is called, so the note lands above the format payload on a combined `2>&1` pipe. Tasks 3.1 and 3.2 cover the implementation; spec scenarios for the `hide-low-trust-flag` requirement cover the behaviour.

### Decision: keep `[tui] hide_low_trust` TUI-only — do not honour it from the CLI

`[tui] hide_low_trust` continues to control only the TUI's scan-results screen. The CLI does NOT consult this key. To get the LOW-trust filter on the CLI, the user passes `--hide-low-trust` explicitly.

**Why:** Three reasons:
1. The existing spec (`tui-section-hide-low-trust-key`) is explicit that `[tui]` is TUI-only. Quietly extending one of its keys into non-interactive output mode would be a silent behaviour change for any existing config that has `[tui] hide_low_trust = true` set today. That user has not opted into changing their CI/CD output and shouldn't have to scramble to unset it.
2. CLI flags belong on the command line. Persistent CLI default-flags configuration is a broader concern (it would apply to `--show-suppressed`, `--show-allowed`, `--verbose`, etc. too) and deserves its own design, not a one-off hijack of `[tui]`.
3. Separation makes failure modes easier to reason about: when a CI run shows LOW rows, the user knows to look at `scan-args`, not at three layers of `[tui]` config merging.

**Alternative considered:** add a `[cli]` or `[output]` section with `hide_low_trust`. Rejected for this change — it expands scope from "add one CLI flag" to "design a CLI defaults config story". Worth doing as a follow-up if usage shows it is needed.

### Decision: filter is a pure render concern — no TLP, exit-code, or summary effect

The CLI flag drops rows from the rendered table only. `result.tlp_level`, the exit code derived from it (`EXIT_CODES[result.tlp_level]`), and the summary counts line (`{counts['active']} active, {counts['allowed']} accepted, {counts['suppressed']} suppressed`) all read from the unfiltered finding set.

**Why:** Matches the TUI's pure-render contract. The summary is the headline number — silently undercounting it when a filter is on would let the user think their repo is cleaner than it is. The exit code drives CI gates; flipping AMBER-to-GREEN because the user hid the LOW rows from their own terminal would be a silent downgrade of a security signal.

This means the user's screen can show an empty table next to a summary that says `12 active`. That is intentional, parallel to the TUI's empty-table-with-real-counts behaviour. The footer / surrounding text makes the filter state legible — see "Open Questions" for whether the CLI should also surface the filter state in output.

### Decision: composition with other flags is logical AND, no short-circuits

A finding is rendered iff (paraphrasing the active code paths):
- it is in `result.active_findings` OR (`--show-allowed` AND it is in `result.allowed_findings`)
- AND (NOT `--hide-low-trust` OR `finding.trust_level != TrustLevel.LOW`)

`--show-suppressed` continues to control whether `result.suppressed` rows are printed below the table (rich) or interspersed with a `[suppressed]` prefix (plain). `--hide-low-trust` is silent on suppressed rows — those are a separate band.

**Why:** Predictable. Each flag does exactly what its name says. The user does not need a precedence table.

**Implementation invariant — filter MUST be applied after the active+allowed union.** `_output_rich` (`src/zeppelin/cli.py:234`) and `_output_plain` (`src/zeppelin/cli.py:312`) build `display_findings` by concatenating `result.active_findings` with the allowed slice when `--show-allowed` is set, then iterate to populate the table. The `--hide-low-trust` filter SHALL be applied to `display_findings` *after* that concatenation, not to `result.active_findings` *before* it. Otherwise the "LOW-trust allowed finding" case is silently wrong: filtering `active_findings` before the union leaves a LOW-trust *allowed* finding still visible, which contradicts the "LOW rows dropped from the union" semantics asserted by the `independence from --show-allowed` spec scenario. Tasks 2.1 and 2.2 already specify this ordering; this invariant exists in design.md so a future refactor (e.g. moving the union into a helper) cannot quietly invert the order without tripping the spec scenario.

### Decision: no `--no-hide-low-trust` paired form in v1

Click 8 supports a `--flag/--no-flag` pair for boolean options (`@click.option("--hide-low-trust/--no-hide-low-trust")`), which auto-generates a complementary `--no-...` form. We do NOT ship this pair in v1. `--hide-low-trust` is declared with `is_flag=True` (no `--no-` complement). To NOT hide LOW-trust rows on the CLI, the user simply omits the flag.

**Why:**
1. **No use case in v1.** Direct `zeppelin scan` callers control their own command line — they re-enable LOW rows by omitting `--hide-low-trust`, not by adding `--no-hide-low-trust`. The only situation where a `--no-` complement would matter is overriding a default that was set elsewhere. The flag has no `[cli]` config default ("Decision: keep `[tui] hide_low_trust` TUI-only" rejects honouring `[tui]` from the CLI, and we explicitly chose not to ship a CLI-defaults config section in this change). So there is no default to override on the direct-CLI path.
2. **Workflow-baked default is a separate problem.** The reusable `scan.yml` workflow bakes `--hide-low-trust` into its resolved `SCAN_ARGS` (per "Decision: bake `--hide-low-trust` into the reusable `scan.yml` workflow"). A downstream consumer of that workflow CANNOT override the baked flag by passing `--no-hide-low-trust` to the workflow — the workflow does not accept additional CLI args from callers in this v1 scope. So shipping `--no-hide-low-trust` would not help that consumer either; they would have to either invoke `zeppelin scan` directly in their own job step, or wait for a future `hide-low-trust` workflow input. Both options are already documented in the workflow Decision block. A CLI complement that doesn't change either of those escape hatches is pure surface bloat.
3. **CLI surface stays minimal.** `--hide-low-trust` is one flag with one effect: hide LOW rows on the rendered table. Adding a `--no-...` complement doubles the help-output footprint (Click shows both names in `--help`), doubles the test matrix (every test that asserts "no `--hide-low-trust`" semantically also has to cover `--no-hide-low-trust`), and signals to users that there is some default-state ambiguity to resolve. There is no such ambiguity in v1.

**Scope:** v1 only. If a future change introduces a CLI-defaults config section, or a workflow input that lets callers override the baked default per-job, a `--no-hide-low-trust` complement becomes useful and SHALL be added in the same change that introduces the corresponding default mechanism. Until then, omission of the flag is the documented and only way to keep LOW rows visible.

**Alternative considered:**
- **Ship the `--hide-low-trust/--no-hide-low-trust` pair now.** Considered for future-proofing. Rejected — adds surface area without solving any v1 use case. The pair is a near-zero-cost addition in a future change once a real default-override scenario exists; deferring it follows CLAUDE.md's "don't design for hypothetical future requirements" guidance.

### Decision: rename `--show-low-confidence` to `--show-suppressed`, hard break, no alias

Rename the existing `--show-low-confidence` flag to `--show-suppressed`. Remove the old name entirely — no hidden alias, no deprecation period, no warning-on-use fallback. Callers passing `--show-low-confidence` after this change ships will get the standard Click "no such option" error.

**Why:** Three reasons.
1. **The current name is misleading.** The flag controls `TrustLevel.SUPPRESSED` rows (confidence below `thresholds.low`), but its name promises "low confidence" which most users will read as the LOW-trust band (confidence between `thresholds.low` and `thresholds.medium`). The mismatch shows up in the JSON output too — the top-level key is `suppressed`, not `low_confidence`. Renaming aligns the CLI vocabulary with the data model (`TrustLevel` enum, JSON keys, and the `result.suppressed` collection).
2. **The "low" collision with `--hide-low-trust`.** This same change introduces `--hide-low-trust`. Shipping both `--show-low-confidence` and `--hide-low-trust` in the same CLI surface invites users to assume they target the same band. They do not. `--show-suppressed` vs `--hide-low-trust` reads cleanly — different bands, different verbs, no shared modifier word.
3. **CLAUDE.md style.** The project's style guide says "Avoid backwards-compatibility hacks" and "don't add … shims when you can just change the code". A hidden alias would be exactly that kind of shim. The user count is bounded (the only known consumers are the project's own workflows, this repo's tests, and the docs), so the migration cost is small and local.

**Migration:** every consumer (CI workflows, scripts, docs, tests) flips `--show-low-confidence` to `--show-suppressed` in the same PR. The release notes call the rename out as a breaking change.

**Alternatives considered:**
- Keep `--show-low-confidence` and add `--show-suppressed` as a synonym. Rejected — two names for the same thing is permanent vocabulary debt, and the misleading name stays as the "default" in users' muscle memory.
- Hidden alias with a stderr deprecation warning. Rejected — see CLAUDE.md guidance and the bounded consumer count above. Also, a hidden alias means new users still find both names in `--help` (or worse, only the new name), so the migration cost is paid either way.
- Move the rename to a separate openspec change. Considered — the rename is logically separable. Rejected because the motivation for the rename (the "low" collision) is created by this same change. Reviewing them together is clearer than reviewing them sequentially.

### Decision: no v1 terminal indicator for active `--hide-low-trust`

When `--hide-low-trust` is in effect, the rich and plain renders do NOT print a banner / indicator (e.g. `[low-trust: hidden]`) above or below the scan-results table. The user knows the filter is on because they just typed the flag, and the summary line under the table continues to show the true unfiltered counts, so the unfiltered reality is one line away without any added chrome.

**Why:**
1. **CLI output is ephemeral and command-line-adjacent.** Unlike the TUI's persistent status bar, the rich render scrolls past as soon as the next command runs. The user's own typed `--hide-low-trust` is two lines above the output on most terminals; an extra `[low-trust: hidden]` line duplicates information the user already has.
2. **Clean-scan output stays clean.** On a GREEN scan with no findings, the rendered output today is intentionally terse. Adding a filter-state line would put chrome on every run regardless of whether the filter actually hid anything, which is the opposite of the project's clean-output posture.
3. **The summary line is the existing legibility hook.** `{counts['active']} active, {counts['allowed']} accepted, {counts['suppressed']} suppressed` already exposes the unfiltered totals. A user who notices the rendered table is shorter than the summary count has the discrepancy explained by the help text and by their own command-line invocation.

**Scope:** Applies to v1 only. If user feedback (or our own dogfood experience) says the filter state is missed, a future, separately-scoped change can add an indicator with explicit design discussion (placement, wording, suppression on no-op runs where no LOW rows existed in the first place). The spec for `hide-low-trust-flag` deliberately omits any indicator scenarios so a future change can introduce them without conflicting with v1 behaviour.

**Alternative considered:**
- **Print `[low-trust: hidden]` above the rendered table.** Considered for TUI parity. Rejected for v1 — the TUI's indicator lives on the persistent status bar, which has no analog in non-interactive output. Replicating it as a one-shot print would be visual chrome rather than persistent state, and the cost (every clean scan grows by one line) outweighs the marginal legibility win for a flag the user just typed.

### Decision: bake `--hide-low-trust` into the reusable `scan.yml` workflow — accept the default-behaviour change for downstream consumers

`.github/workflows/scan.yml` is the *reusable* workflow consumed both by this repo's dogfood caller (`.github/workflows/zeppelin-scan.yml`) and by external callers (e.g. `example-org/zeppelin-configs`). Adding `--hide-low-trust` to the resolved `SCAN_ARGS` inside `scan.yml` flips the default rendered output for every downstream consumer, not just the dogfood scan. We do this deliberately and ship no `hide-low-trust` workflow input in v1 to override it.

**Why:**
1. **LOW-trust rows are noise on the CI surface, by construction.** `_classify` already excludes them from the TLP score — they cannot turn an AMBER scan RED or a GREEN scan AMBER. The exit code does not depend on them. The summary line continues to count them. The only thing they do on the rendered terminal table is dominate it on real repos, which is the same problem this change fixes for the dogfood scan. Every consumer of the reusable workflow has the same problem; fixing it once for everyone is the honest default.
2. **Machine-readable output is unchanged.** The workflow flip only affects the rendered terminal summary. Any consumer that parses `--format json`, `--format sarif`, or `--format result-json` sees identical data before and after. The contract that machine-readable output is the authoritative serialisation of `result.active_findings` is preserved.
3. **Symmetric with the TUI default trajectory.** The TUI ships `[tui] hide_low_trust` as a per-user setting; this change makes the same posture the workflow-level default on the CI surface. A consumer who *wants* LOW rows back has the CLI flag absence — they can wire their own `zeppelin scan` invocation that omits the flag.
4. **CLAUDE.md "no shims" applies here too.** Adding a `hide-low-trust` workflow input now, set to `false` by default to preserve existing behaviour, is exactly the backwards-compatibility scaffolding the project rejects elsewhere. The bounded, known consumer set (this repo plus a small number of internal callers) makes the breaking change cheap to absorb.

**Alternatives considered:**
- **Move the flag to the dogfood caller `zeppelin-scan.yml` only.** Rejected — leaves every other consumer with the same long-tail-of-LOW problem. We would have re-litigated this for the next consumer who hit it.
- **Add a `hide-low-trust` input to `scan.yml` (default `false`).** Rejected for v1 — it expands the change from "one flag" to "one flag plus a workflow input plumbing pattern" and preserves the misleading default. A future change can introduce the input if a real consumer needs LOW rows back; the input pattern is then justified by an actual use case rather than speculative compatibility.
- **Ship the input but default it to `true` (hide-by-default with an opt-out).** Considered. Functionally identical to the no-input version for callers that don't set it; the only added value is one-line opt-out. Rejected for v1 to keep workflow surface minimal — same reasoning as the previous alternative, and the opt-out can be added later without breaking anyone again.

**Migration for downstream consumers:** None required if the new default is acceptable. Consumers that need LOW-trust rows back in their rendered output have two paths today: (a) invoke `zeppelin scan` directly in their own job step instead of consuming the reusable workflow, where the CLI flag remains opt-in; (b) wait for a future, separately-scoped change that adds a `hide-low-trust` workflow input. The breakage is called out in the proposal's `## Impact → Breaking changes` and in the release notes.

### Decision: update `shared/config` `tui-section-hide-low-trust-key` rather than only adding to `cli/interface`

The existing config requirement at `openspec/specs/shared/config/spec.md:404` says:
> "The `hide_low_trust` setting SHALL be independent of the CLI `--show-low-confidence` flag … The two settings target different finding sets and never interact."

After this change, the CLI has a `--hide-low-trust` flag that targets the same set as the TUI setting, and the suppressed-band flag itself is renamed to `--show-suppressed`. The existing wording is now misleading on two counts — it leaves a reader to conclude the CLI has no LOW-trust filter (no longer true), and it cites a flag name that no longer exists. Update the requirement to make the relationship explicit: TUI setting is TUI-only; CLI flag is the CLI parallel; the two are not bound to each other; `--show-suppressed` remains a separate, suppressed-band flag.

**Why:** Spec text drives future readers, including AI agents. Letting stale wording sit invites someone to "fix" it by wiring `[tui]` into non-interactive output, which is exactly what we decided not to do.

## Risks / Trade-offs

- **Risk:** Users assume the flag changes the TLP score or exit code. → Mitigation: the help text and USERMANUAL.md both explicitly state "display filter, no effect on TLP or exit code". The summary line continues to show the true counts under the table, so the unfiltered reality is one glance away.
- **Risk:** Users set `--hide-low-trust` in CI and then quietly miss a `LOW`-trust SECRET that needed manual review. → Mitigation: SECRET findings at any trust level above `SUPPRESSED` map to RED in TLP and fail CI via the exit code regardless of the render filter. The filter affects what the human reads, not what the pipeline gates on. A LOW-trust SECRET still fails the build; it just doesn't appear in the table.
- **Risk:** Users expect `[tui] hide_low_trust = true` to also affect their CLI runs. → Mitigation: documentation. USERMANUAL.md states the two are separate knobs and shows both in the same section so the contrast is immediate. Spec wording is updated to match.
- **Risk:** Naming asymmetry between `--show-suppressed` (verb `show`) and `--hide-low-trust` (verb `hide`). → Acceptable. The two flags do opposite things — one reveals hidden rows, the other hides shown rows — and their verbs reflect that. After the `--show-low-confidence` → `--show-suppressed` rename, there is no shared modifier word between the two flags, eliminating the collision concern that motivated the rename in the first place.
- **Trade-off:** The CLI flag and the TUI config are not bound to each other. A user who wants the filter everywhere must set both `[tui] hide_low_trust = true` and `--hide-low-trust`. Acceptable for v1; a future change can introduce a shared persistent default if usage warrants.
- **Breaking change:** `--show-low-confidence` is renamed to `--show-suppressed` with no alias. Every consumer must flip the token in the same PR. → Mitigation: the rename is mechanical and the consumer set is bounded (project workflows, tests, docs). The release notes call it out under "Breaking changes". A stale caller gets Click's standard `"No such option '--show-low-confidence'."` error and a "Did you mean" suggestion; empirical verification on Click 8.4.1 shows the suggestion picks `--show-allowed` (lower edit distance), not the renamed `--show-suppressed`. We accept this — the new flag is one `zeppelin scan --help` away, and synthesising a project-specific suggestion would require exactly the kind of compatibility shim CLAUDE.md tells us to avoid.

## Open Questions

None — both questions previously raised here have been folded into the Decisions section above:
- The stderr-note-on-machine-readable-formats question is resolved by "Decision: emit a stderr note when `--hide-low-trust` is combined with a machine-readable `--format`".
- The terminal-indicator question is resolved by "Decision: no v1 terminal indicator for active `--hide-low-trust`".
