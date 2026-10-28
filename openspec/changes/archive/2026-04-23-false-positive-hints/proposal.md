## Why

Real-world scans show the `presidio_pii` plugin producing false positives on technical terms and organisation-specific words that are not person names. Two concrete patterns emerge:

1. **Technical terms detected as person names** — words like "Run", "Cloud", "Linting", "Setup" appear in CI YAML step names, Terraform resource blocks, and script comments. spaCy's NER model recognises them as PERSON entities. Currently the plugin has a hardcoded `_TECHNICAL_TERMS` frozenset (47 entries) that applies a −0.25 confidence penalty, but it is not visible or configurable by users.

2. **Organisation- and repo-specific words** — company names, project codenames, and customer identifiers are flagged as person names. These are specific to each team and must not be bundled into Zeppelin's defaults.

Additionally, a double-counting bug amplifies false positives in YAML and JSON files: a finding that already received a Tier 1 context-keyword boost inside the plugin (because "name:" appears on the same line) then receives a second boost from the file-type context adjustment pass for the same "key=name" signal. This causes findings like "Run \*\*\*\*\*\*\*" in a GitHub Actions `name:` step to reach 0.85+ confidence before the co-occurrence boost even fires.

## What Changes

### 1. Remove the hardcoded `_TECHNICAL_TERMS` frozenset

The frozenset is deleted from `presidio_pii.py`. Its values move to the default `.zeppelin.toml` shipped with Zeppelin, under `[plugins.presidio_pii]`. No hidden behaviour remains in source.

### 2. Two configurable word lists in `[plugins.presidio_pii]`

```toml
[plugins.presidio_pii]

# Universal technical terms — universally not person names.
# Shipped with sensible defaults. Teams may extend this list.
technical_terms = [
  "api", "token", "key", "admin", "user", "system", "config",
  "manager", "handler", "controller", "service", "cache", "session",
  "request", "response", "client", "server",
  "iam", "aws", "s3", "ec2", "vpc", "cdn", "nat", "dns", "ssl", "tls",
  "sqs", "sns", "rds", "eks", "ecs", "emr", "etl", "lambda",
  "gcp", "gcloud", "azure",
  "k8s", "kube", "kubernetes", "docker", "terraform",
  "sso", "ldap", "oauth", "saml", "jwt", "mfa", "acl", "rbac",
  "sdk", "cli", "url", "uri", "http", "https", "ssh", "vpn",
  "ci", "cd", "cicd",
  "policy", "bucket", "queue", "topic", "cluster", "instance",
  "volume", "snapshot", "image", "container",
  "cloud", "run", "linting", "setup",
]

# Repo- or org-specific hints — words known not to be person names
# in this context. Ships empty; teams fill this for their environment.
false_positive_hints = []
```

Both lists apply the same confidence penalty, with a graduated scale based on how many unique words in the detected match appear in the merged list:

- **1 unique hit**: −0.25 (configurable via `hint_penalty_single`, default −0.25)
- **2+ unique hits**: −0.35 (configurable via `hint_penalty_multiple`, default −0.35)

The rationale: two technical-term hits is stronger evidence of a false positive. "Run Linting" — both words in the technical terms list — is more certainly not a person name than "Setup Alice", where only "Setup" is a hint. The graduated penalty pushes the two-hit case into suppressed territory while leaving single-hit findings visible at LOW trust for human review.

Duplicate words in the match do not count twice — only unique matching words are counted.

Example with defaults (Tier 2 base = 0.70):
- `"Setup Alice"` — 1 hit ("Setup"): 0.70 − 0.25 = **0.45** → LOW trust, reported
- `"Run Linting"` — 2 hits ("Run", "Linting"): 0.70 − 0.35 = **0.35** → suppressed

The plugin merges both lists at runtime. The distinction between them is semantic: `technical_terms` holds universally-safe suppressions; `false_positive_hints` holds context-specific ones. Both contribute to the same hit count.

**Matching semantics**: case-insensitive, whitespace-split word-level matching — not substring. The detected match text is split into words; a hint entry fires if all of its words appear as distinct words in the match. Single-word entry `"Cloud"` matches `"Cloud Formation"` but not `"CloudFormation"`. Multi-word entry `"Fictitious Holdings"` matches only when both words appear in the detected text (AND semantics — not OR). A matched multi-word entry counts as one hit toward the penalty tier, not one hit per word.

### 3. Additive list merging with opt-out across config layers

The three config layers (Zeppelin defaults → org `.zeppelin.toml` → repo `.zeppelin.toml`) currently replace list values when merging plugin config. Additive merging applies **only to the four named fields**: `technical_terms`, `technical_terms_exclude`, `false_positive_hints`, and `false_positive_hints_exclude`. All other list-valued plugin config fields (e.g., `enabled_entities`, `languages`) retain existing replace semantics so that a repo can still narrow an org-level list.

This means an org config can add `false_positive_hints = ["CustomerName"]` and the repo config can add `false_positive_hints = ["Fictitious", "Fictitious Holdings"]` — the plugin sees all three at scan time without either list overwriting the other.

Pure additive merging is a one-way door: a team cannot remove a word from the Zeppelin-shipped defaults. To handle legitimate opt-outs (e.g., an employee whose name happens to match a default technical term), a companion `technical_terms_exclude` list is supported:

```toml
[plugins.presidio_pii]
# Remove specific entries from the merged technical_terms list
technical_terms_exclude = ["Cloud"]
```

The final effective set is computed as:

```
(defaults ∪ org.technical_terms ∪ repo.technical_terms) − technical_terms_exclude
```

`technical_terms_exclude` itself merges additively across layers, so org and repo can each opt out of different defaults without conflict. The same opt-out mechanism applies to `false_positive_hints` via `false_positive_hints_exclude` for symmetry.

### 4. Fix: YAML/JSON key=name double-counting

The file-type context adjustment (`_handle_json_yaml_file`) boosts any PII finding whose line contains a recognised key (e.g., `name:`). The presidio plugin independently grants Tier 1 confidence (0.85) to findings where a context keyword like "name" appears on the same line. Both signals originate from the same `name:` token — applying both is double-counting.

**Fix**: before applying the file-type boost, skip findings that already have structural context applied. The codebase already uses `metadata["co_occurrence_applied"]` for this purpose — set by `structured_pii` and honoured in three places in `context_adjustment.py` including the JSON/YAML handler. The `presidio_pii` plugin will set the same flag when it grants Tier 1 confidence based on an on-line context keyword. No new metadata key is introduced.

### 5. TUI configuration experience

The four new options are declared in `config_schema()` as `list[str]` fields, which the existing settings screen renders with its list editor modal. They are grouped under a **"False Positive Suppression"** section in the `presidio_pii` plugin settings panel:

```
╭─ presidio_pii (v0.x.0) ────────────────────────────────────────────────╮
│  Enabled: [x]                                                           │
│                                                                         │
│  False Positive Suppression                                             │
│    technical_terms        52 terms (50 default + 2 yours)  ▸ edit      │
│    technical_terms_exclude  (empty)                         ▸ edit      │
│    false_positive_hints     Fictitious, Fictitious Holdings       ▸ edit      │
│    false_positive_hints_exclude  (empty)                    ▸ edit      │
│                                                                         │
│  ...other plugin options...                                             │
╰─────────────────────────────────────────────────────────────────────────╯
```

**`technical_terms` list editor — UX challenge and solution**

`technical_terms` ships with ~50 defaults, and org config may add further entries. The TUI editor must show **shipped ∪ org** terms as read-only context — repo users should not see org-level terms as if they authored them, and should not be able to "delete" them via their additions list. The editable section shows only the repo layer's own additions.

This requires the config loader to preserve per-term provenance rather than collapsing all layers into a single list at load time. The four additive fields must carry layer attribution (`shipped`, `org`, `repo`) through the merge so the TUI can render sections correctly.

Proposed editor layout:

```
╭─ Edit: technical_terms ────────────────────────────────────────────────╮
│                                                                         │
│  Shipped defaults (50)  [collapse ▲]                                    │
│  ── api, token, key, admin, user, system, config, manager, ...         │
│     (read-only — use technical_terms_exclude to opt out)               │
│                                                                         │
│  Org additions (3)  [collapse ▲]                                        │
│  ── customercodename, projectfoo, internalservice                       │
│     (read-only at repo level — managed in org config)                  │
│                                                                         │
│  Your additions (2)                                                     │
│  ── MyTerm                                                              │
│  ── AnotherTerm                                                         │
│                                                                         │
│  a Add   d Delete   e Edit   Enter Confirm   Esc Cancel                 │
╰─────────────────────────────────────────────────────────────────────────╯
```

- Shipped and org sections are read-only, collapsed by default.
- Only "Your additions" (repo layer) are editable. `a/d/e` actions operate on this section only.
- On save, only the repo's own additions are written to `.zeppelin.toml`.

`false_positive_hints`, `technical_terms_exclude`, and `false_positive_hints_exclude` use the standard list editor modal (all items editable, no defaults section needed since they ship empty).

**Common user journeys**

| Goal | Action |
|------|--------|
| Add a company-specific false positive | Settings → presidio_pii → `false_positive_hints` → `a` Add |
| Remove a default technical term ("Cloud") | Settings → presidio_pii → `technical_terms_exclude` → `a` Add → type "Cloud" |
| Add a new universal technical term | Settings → presidio_pii → `technical_terms` → `a` Add |

## Capabilities

### New Capabilities

- `plugins/presidio_pii`: `technical_terms` config option — user-visible, configurable list replacing the hardcoded frozenset
- `plugins/presidio_pii`: `technical_terms_exclude` config option — removes specific entries from the merged `technical_terms` list
- `plugins/presidio_pii`: `false_positive_hints` config option — repo/org-specific suppression list with same penalty semantics
- `plugins/presidio_pii`: `false_positive_hints_exclude` config option — removes specific entries from the merged `false_positive_hints` list
- `plugins/presidio_pii`: `hint_penalty_single` config option — confidence penalty for 1 unique hit (default −0.25)
- `plugins/presidio_pii`: `hint_penalty_multiple` config option — confidence penalty for 2+ unique hits (default −0.35)

### Modified Capabilities

- `plugins/presidio_pii`: penalty logic reads from merged config lists instead of hardcoded frozenset
- `shared/config`: `_merge_plugin_configs` applies additive merging for the four named fields (`technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`) with per-term layer provenance tracking; all other list-valued plugin config keys retain replace semantics
- `pipeline/context_adjustment`: YAML/JSON file-type boost skips findings already boosted to Tier 1 by context-keyword detection in the plugin

## Impact

### Files affected

- `src/zeppelin/plugins/presidio_pii.py` — remove `_TECHNICAL_TERMS`, add config fields (`technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`, `hint_penalty_single`, `hint_penalty_multiple`), set Tier 1 metadata flag, apply graduated penalty based on unique hit count
- `src/zeppelin/config.py` — update `_merge_plugin_configs` to additively merge list values
- `src/zeppelin/context_adjustment.py` — skip file-type boost for Tier 1 context-keyword findings
- Default `.zeppelin.toml` template — add `technical_terms` with current hardcoded values plus new additions, `false_positive_hints` empty

### Detection quality impact

- False positive rate decreases for technical terms and organisation-specific words
- True positive rate is unaffected: real person names that happen to share one word with a hint still surface (e.g., "Jan Lambda" at Tier 2 = 0.70 − 0.25 = 0.45, LOW trust). Two-hit suppression only fires when both words in a match are in the list, which is unlikely for a genuine person name
- The double-counting fix reduces artificially inflated confidence on CI/config file findings without suppressing genuine detections
