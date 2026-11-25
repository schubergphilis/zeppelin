# Proposal

## Why

Two options drop a finding because of its value, and the result does not show it (the issue "Repository config can reduce the result without a trace: add one scan-narrowing report" in the project's tracker, whose comments hold the maintainer's decisions this change implements). Reproduced on the unmodified code:

| Setting | Result | Trace today |
|---|---|---|
| gitleaks `suppress_placeholder_values` holding a token that only gitleaks reports | 9 active findings become 8 | none: the summary still says `1 suppressed`, as without the setting |
| `structured_pii` `false_positive_hints = ["exampleco"]` with a CSV name `Exampleco Treasury` | 9 active findings become 8 | none, same summary |

Both are legitimate: a placeholder is not a secret and a company name is not a person. But a finding accepted through the allow list is counted and can be listed, while one dropped by these lists disappears inside the plugin. The maintainer decided that such findings are counted as suppressed and listed with `--show-suppressed`.

This is the first of two changes for that issue. The second, `report-repo-scan-narrowing`, reports what a repository's configuration narrowed and counts these findings in it. They are separate changes because together they touch more requirements than one change may carry.

This fits the project's principles: the lists stay configurable (*Configurable*), the result says what was set aside and why (*Accurate*, *Actionable*), and no line is added to the output of a default scan (*Easy to use*).

## What Changes

- **A finding that a suppression list matches is reported as suppressed.** A suppression list is a plugin option whose entries set a finding aside because of its value: gitleaks `suppress_placeholder_values` and `structured_pii` `false_positive_hints`. The plugin no longer discards such a finding. It returns it with a flag, and the pipeline puts it in the suppressed list with trust level SUPPRESSED, whatever its confidence. It never becomes active or allowed and never affects the TLP level.
- **It names its option.** With `--show-suppressed` the finding is followed by `suppressed by plugins.gitleaks.suppress_placeholder_values`; in `--format json` its object has a `suppressed_by` member. The help text of `--show-suppressed` says that it shows both kinds of suppressed finding.
- **The built-in placeholder list too.** The rule is per option, not per configuration layer, so a gitleaks finding with the value `CHANGEME` is counted as suppressed in every repository. The suppressed count of a repository with such values goes up; nothing else changes for it.
- **What does not change.** Whether an allow entry is stale: `zeppelin clean` and the allow-list screen still treat a value a suppression list matches as producing no finding, and `clean` still refuses stale removal when the org layer contributes a hint. The note of `zeppelin baseline` about findings below the threshold counts only those.
- **Plugin versions are bumped** for `gitleaks` and `structured_pii`, whose output changes.

Detection quality. No detector, pattern or confidence value changes. False negatives: none added; a finding that was dropped is now visible in the suppressed bucket. False positives: none added; the suppressed bucket does not take part in classification, and a marked finding cannot displace another plugin's finding of the same value. One correction comes with it: in a JSON or YAML file, a `structured_pii` finding that follows a value matched by a hint was reported on the line of that value (the skipped value left the line search where it was); it now gets the line it has without the hint. Its `id` changes with the line; allow entries match on rule and value and are not affected.

Not part of this change: `presidio_pii` hints and technical terms, which lower a confidence and do not drop a finding; the placeholder rules built into `structured_pii` and `secrets_regex`, which are not options.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-plugin-system`: how a plugin marks a finding that one of its suppression lists matched.
- `plugins-gitleaks`: a placeholder finding is reported as suppressed, not dropped.
- `plugins-structured-pii`: a finding matched by a false-positive hint is reported as suppressed, not dropped.
- `pipeline-classification`: a marked finding is SUPPRESSED whatever its confidence, and where it leaves the pipeline.
- `pipeline-scanning`: the pipeline gets the stage that sets marked findings aside, and a marked finding is not part of the retained pre-deduplication set.
- `pipeline-allow-cleanup`: the reason for the org-hint refusal is restated; the refusal itself is unchanged.
- `cli-interface`: `--show-suppressed` shows both kinds of suppressed finding and names the option; the sentence of `hide-low-trust-flag` that describes suppressed findings follows.
- `shared-config`: the same sentence in `tui-section-hide-low-trust-key`.

## Impact

- Code: `src/zeppelin/plugins/gitleaks.py`, `plugins/structured_pii.py` (flag, public key, version), `config.py` (the table of suppression lists and `suppressing_option()`), `scanner.py` (taking marked findings out), `cli.py` (`--show-suppressed`, its help text, `suppressed_by` in JSON, the `baseline` note), `tui/screens.py` (stale marking keeps looking at findings below the threshold only).
- Outputs: a `suppressed_by` member on a suppressed finding in `--format json`, and one more public metadata key per plugin on such a finding. No existing field changes its meaning; `match_redacted` and `match_length` are untouched. The suppressed counts (`counts.suppressed`, `counts_by_rule.suppressed`, `summary.suppressed` in result-json, the summary line) now include these findings.
- Cache: no format change. A marked `structured_pii` finding is stored like any other finding; the plugin version bump discards the entries written before. gitleaks is not cached.
- Docs: `docs/USERMANUAL.md` and `docs/design/ARCHITECTURE.md` where they describe the two lists, `--show-suppressed`, the suppressed count and the plugin author's rules.
