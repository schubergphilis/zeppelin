# Design

## Context

See `proposal.md` for the motivation and the reproduction.

What exists today:

- gitleaks drops a finding whose value is in `suppress_placeholder_values` inside `_parse_report`, before the finding leaves the plugin. `structured_pii` skips a value that a `false_positive_hints` entry matches before it builds the finding. Neither leaves a trace outside a debug log line.
- `ScanResult.suppressed` holds the findings below `thresholds.low`. Every output counts it; `--show-suppressed` lists it.
- The scan cache stores a finding's metadata as its report projection: only keys the plugin declares public survive, and a string value has the finding's own match masked in it. The cache is untrusted input.
- Allow-entry staleness is judged from findings: `zeppelin clean` from the retained pre-deduplication set, the allow-list screen from `findings` and `suppressed`. Both specifications rest on the fact that a value a suppression list matches produces no finding, and `clean` refuses stale removal when the org layer contributes a `structured_pii` hint for that reason.
- `zeppelin baseline` prints how many findings below the threshold it did not baseline, from `counts["suppressed"]`.

Constraints: no change for a scan in which no list matches anything; no cache format change; `match_redacted` and `match_length` do not change; what `clean` and the allow-list screen call stale does not change.

## Goals / Non-Goals

**Goals:**

- A finding that a suppression list matches is counted as suppressed in every output and can be listed with the option that suppressed it.
- It can never be active, allowed, or part of the TLP decision, also when it comes from a forged cache entry or has a high confidence.
- The same result with a cold and a warm cache.

**Non-Goals:**

- Changing what the lists match, their merge rules or their defaults.
- Changing allow-entry staleness, in `clean` or in the TUI.
- Naming the list entry that matched (it is repository content).
- Reporting which configuration layer extended a list; that is the second change, `report-repo-scan-narrowing`.

## Decisions

### 1. The marker is a boolean under the option's key

The plugin sets `metadata[<option key>] = True` (`suppress_placeholder_values`, `false_positive_hints`) and declares the key in `public_metadata_keys`. A table in `config.py`, next to `_ADDITIVE_LIST_FIELDS`, names the suppression lists per plugin; `suppressing_option(finding)` returns `plugins.<plugin>.<option>` when the finding of that plugin holds the boolean `True` under such a key, else `None`. The scanner and the renderers use that one function.

- *Why a boolean and not the option name as text.* The projection masks the finding's own match inside every string value, and the cache stores the projection. A finding whose value is `placeholder` would get the text `suppress_placeholder_values` back from the cache as a different string. A boolean passes unchanged.
- *Why a declared key and not an undeclared one.* An undeclared key is stored as `[redacted-key-N]`, so a marked finding replayed from the cache would have lost its marker and come back as an active finding.
- *Why not a new field on `Finding`.* The cache would need a new key and a new format version, and every cache would be rebuilt, for one flag that metadata already carries safely.
- *Why not a side channel next to `scan()`'s return value* (as `record_unread` is for files). The cache entry would have to store what the channel carried, which is again a format change.
- *Untrusted cache.* A forged entry can mark a real finding. That is weaker than what a forged entry can already do (leave the finding out), and the marked finding is still counted and listed.

A value other than `True` under the key, and the key on a finding of another plugin, mark nothing: the finding stays ordinary and active. That is the safe side.

### 2. Where a marked finding leaves the pipeline

Directly after plugin execution (after `discard_reserved` and after `mark_secret_lines`, so a marked credential still masks the other findings on its line), before exact-ID deduplication, the scanner takes the marked findings out. They get trust level SUPPRESSED and are appended to `ScanResult.suppressed` after confidence filtering.

- Not in exact-ID deduplication. `gitleaks` and `secrets_regex` share the rule ids `jwt`, `github-pat` and `private-key`, so their findings for one token have the same id, and that pass keeps the one with the higher confidence. A marked gitleaks finding (0.85 for a JWT) would replace the unmarked `secrets_regex` finding (0.80), and a secret that is active today would end up in the suppressed list only. Taken out first, the marked finding cannot do that.
- Ids stay unique: marked findings are reduced to one per id among themselves, and a marked finding whose id an unmarked finding also has is dropped. The unmarked finding reports that value, so nothing is hidden and nothing is counted twice.
- Not in cross-plugin deduplication, for the same reason with different rule ids: a marked gitleaks finding with a higher confidence must not win over the unmarked `secrets_regex` finding for the same value.
- Not in context adjustment, the allow list or confidence filtering: none of them can change what the finding is.
- Not in the pre-deduplication snapshot: see decision 3.

*Alternative: give the finding confidence 0 and let the pipeline run.* Rejected: a context boost can raise it, `thresholds.low = 0` would make it active, and in cross-plugin deduplication it would silently lose and disappear instead of being counted.

### 3. Allow-entry staleness does not change

Being in `suppressed` makes every suppressed count include the finding. It must not make an allow entry that covers only that value "live":

- the marked findings are taken out before the snapshot (it is taken after exact-ID deduplication), so `pre_dedup_findings` is what it was;
- the two calls of `mark_stale_entries` in `tui/screens.py` pass the suppressed findings that are not marked;
- so `cleanup-stale-requires-trustworthy-scan` keeps its refusal for an org-contributed hint with its reason intact: such a hint still removes a finding from the set staleness is judged from. Only the sentence that described the mechanism ("skipped before any finding is constructed") is restated.

*Alternative: retain the marked findings, so an entry that covers a placeholder value is kept by `clean`.* It is the conservative side for a single entry, but it changes what two commands call stale, makes the org-hint refusal pointless, and none of it is asked for.

The `baseline` note ("N low-confidence finding(s) were not baselined ... Use --min-confidence to include them") counts the suppressed findings that are not marked, since `--min-confidence` cannot reach a marked one.

### 4. The built-in placeholder list too

The rule is per option, not per layer: a gitleaks finding with the value `CHANGEME` is a suppressed finding in every repository. It is what the issue asks for ("count findings dropped by `suppress_placeholder_values` as suppressed"), and treating the shipped entries of a list differently from configured ones would need the plugin to know configuration layers. The second change reports a list only when the repository extended it, so a default scan gets no new line: only its suppressed number can be higher.

### 5. `structured_pii` builds the finding as without the hint

The hint test moves from "skip the value" to "remember that a hint matched". The value then goes through the same steps as without the hint (base confidence, sibling boost, line lookup), and the flag is added to the metadata of the finding that results. A value that yields no finding for another reason still yields none.

This also corrects a line number. In the JSON and YAML path the line search for a key continues from where the previous mapping ended, and a skipped value never advanced it. With `[{"full_name": "Acme Treasury Desk"}, {"full_name": "Jan de Vries"}]` on two lines and the hint `acme`, the unmodified code reports "Jan de Vries" on the line of the Acme value. Processing the hinted value advances the search, so the later finding gets its own line, the one it has without the hint. Keeping the old line would need code written to stay wrong.

`presidio_pii` hints are a confidence penalty, not a drop, and are not suppression lists.

### 6. gitleaks

`_parse_report` marks instead of skipping; the debug and info log lines stay. The scope filter and the history filters run afterwards on all findings, so a marked finding in an excluded file is returned no more than an unmarked one. `_LossyNameResolver` copies a finding with `dataclasses.replace`, which keeps the metadata, so the flag survives the mapping onto real file names.

### 7. Cache and versions

No format change. `structured_pii` goes from 0.2.2 to 0.3.0 and `gitleaks` from 0.4.0 to 0.5.0: the findings they return change, and the cache key includes the version, so entries written before are not replayed. gitleaks is not cached.

### 8. Output

- Plain: `  [suppressed] SECRET generic-api-key deploy.yml:4 (70%) suppressed by plugins.gitleaks.suppress_placeholder_values`.
- Rich: the same words after the entry; the heading becomes `Suppressed findings:`, since "below confidence threshold" is no longer true of every entry.
- `--format json`: `suppressed_by` on the finding object, present only on a marked finding, like `allow_source`. The flag is also visible in the finding's `metadata`.
- The help text of `--show-suppressed` names both kinds.
- SARIF omits suppressed findings and is unchanged. The TUI shows the suppressed count only and is unchanged.

## Risks / Trade-offs

- [The suppressed count goes up for repositories with placeholder values, without any configuration change] → It is the decided behaviour and adds no line; documented in the user manual and called out for the release notes.
- [A later caller reads `result.suppressed` as "below the threshold"] → `suppressing_option()` is the one test; the three existing callers that mean "below the threshold" (the two stale markings, the `baseline` note) use it, each with a test.
- [A `structured_pii` finding after a hinted value moves to another line, so its `id` changes] → Only in JSON and YAML files with a configured hint that matches; the new line is the correct one; allow entries do not match on lines.
- [A third-party plugin sets one of the two keys] → The key counts only on a finding of the plugin that owns the list.

## Migration Plan

No migration. The first scan after the upgrade re-runs `structured_pii` for every file (version bump). Rolling back restores the old behaviour.
