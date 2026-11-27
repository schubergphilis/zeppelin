# Zeppelin

Zeppelin is a Python 3.13+ CLI tool and library for scanning code repositories to detect sensitive data (secrets, PII, infrastructure details) and classifying them using a Traffic Light Protocol (GREEN / AMBER / RED) to determine AI-readiness.

## What's at Stake

Zeppelin is the gate between an organization's codebase and AI. When Zeppelin says GREEN, people will feed that repo to LLMs, copilots, and AI agents. A false negative — a missed SSN, a leaked API key, an internal hostname that reveals network topology — means real sensitive data enters systems the organization does not control.

Our users are enterprises and government organizations. They operate critical infrastructure. They handle citizen data across multiple EU jurisdictions. They trust this tool to protect them.

**A missed finding is not a bug — it is a data breach waiting to happen.**

This sets the quality bar for everything we build:

**Detection is not pattern matching — it is threat modeling.** Every detector must answer: where does this data appear in real codebases? What looks similar but isn't? How do we tell them apart? A regex is the starting point, not the finish line. Checksums, structure validation, and context awareness are what turn a pattern into a detector.

**Confidence is earned, not assigned.** A confidence score must have a rationale: regex matched, checksum passed, appears in a sensitive context (variable assignment, config block), not in an excluded context (comment, documentation, test fixture). `base_confidence=0.85` is not a design — it is a placeholder. Every detector should document why its confidence value is what it is.

**The test suite is the product.** In a security tool, the tests define what you catch and what you miss. Tests must cover real-world scenarios: a Terraform plan with embedded IPs, a Django settings file with a database URL, a CSV data export with PII columns, a `.env.example` with placeholder secrets, a log file with user data. Fixture files that simulate real repos, not just synthetic one-liners.

**When in doubt, flag it.** A false positive that a human can dismiss is always better than a false negative that nobody sees. But earn trust by being precise — use every available signal to reduce noise without suppressing real findings.

## Target Environment

- Built for organizations that operate mission-critical infrastructure for large enterprises and government organizations
- Teams are typically international (Netherlands, Germany, Nordics, USA) — this drives multi-language PII detection
- EU data residency is a common concern — all scanning runs fully locally, no data sent to external services

## Design Principles

1. **Generic**: Works for any organization — not tied to a specific team, customer, or policy
2. **Configurable**: Detection rules, thresholds, and plugin selection customizable via configuration. Ships with sensible defaults that can be overridden per project or per team
3. **Easy to use**: Simple to install and run. Minimal external dependencies that require manual installation. `pip install` and go
4. **Fast**: Fast enough to run in CI/CD pipelines
5. **Accurate**: Catch real sensitive data, but earn trust by not crying wolf. False negatives are data breaches; false positives erode confidence in the tool. Use checksums, structure validation, and context to be precise — not by suppressing uncertain findings
6. **Actionable**: Reports clearly indicate what was found, where, and what to do
7. **Composable**: Integrate with or wrap existing scanning tools where they are stronger, build custom where needed
8. **Python-native**: Built for Python 3.13+, following modern Python practices
9. **Full-repo scanning**: Scan all files, not just code — AI agents see everything in a repo
10. **CI/CD first**: Non-interactive mode is a first-class requirement, not an afterthought
11. **LLM-optional**: Core scanning is rule-based. Local LLM integration is optional and outputs to a file that the rule-based scanner can consume in CI/CD
12. **Language-agnostic scanning**: Detection rules should not assume a specific programming language or tech stack

## Detection Model

Two independent dimensions drive classification. Never conflate them.

**Confidence** answers: "How sure are we this IS what we think it is?" A regex match with a passing checksum is high confidence. A bare 12-digit number that might be an AWS account ID is low confidence. Confidence is set by the detector based on the strength of the evidence.

**Category + rule_id** answer: "If this IS real, what is the impact?" Together they determine the TLP level deterministically:
- `Category.SECRET` (credentials, tokens, private keys, …) → **RED** (always, regardless of confidence)
- `Category.PII` with a PCI cardholder-PAN `rule_id` (`credit_card`, `creditcard`, `cc_number`, `cc_num`, suffix-matched) → **RED** (always, regardless of confidence)
- Every other finding — non-PCI `Category.PII` (names, emails, BSN, SSN, phone, IBAN, bank-account, …), `Category.INFRASTRUCTURE`, `Category.CUSTOM` → **AMBER** (always, regardless of confidence)
- No active findings → **GREEN**

RED is reserved for two specific exfiltration risks: credentials and payment-card data. Everything else worth reporting is AMBER — a signal to look, not a hard block. This split is deliberate: it keeps RED rare and meaningful instead of drowning the user in PII findings that warrant review but not pipeline failure. The full classification rule lives in `openspec/specs/pipeline-classification/spec.md`.

**Confidence thresholds** control whether we trust and act on a finding, NOT what TLP level it maps to:
- High confidence: finding is trusted, applies its natural TLP level
- Medium confidence: finding is flagged for review, still applies its TLP level
- Low confidence: reported but does not affect TLP classification
- Below low: suppressed entirely

A 70%-confidence SECRET is a "possible RED" that needs review — it must never silently downgrade to AMBER. Trust level (CONFIRMED / REVIEW / LOW / SUPPRESSED) is a separate axis from TLP, communicating to the human how much to trust a finding — not how severely it is classified.

### The PII Detection Spectrum

Consider this: `jan@devries.nl` is detected at 0.95 confidence (RFC 5321 validated, real domain). Category PII, TLP AMBER (PII without a PCI rule_id). But "Jan de Vries" written in a comment three lines above it? Currently invisible — zero detection.

The same person's identity, two representations. One we catch with certainty. The other we miss entirely. A GREEN light on that repo would be a lie — AMBER is the honest signal that the engineering team needs to look.

Now consider "Fixed by Jan" — is that PII? Technically yes, it's a person's name. But it reveals almost nothing without context. Flagging every first name in every comment would drown the user in noise and erode trust in the tool.

This is the balancing act at the heart of Zeppelin: catch what matters, ignore what doesn't, and be honest about the grey zone in between. The answer is not to suppress uncertain findings — it is to assign confidence that reflects what we actually know, and let the trust level system communicate the uncertainty to the human.

## Spec-Driven Development

- `spec-root`: `openspec/`
- Load `/spec` skill before writing or reviewing specs
- **New features or changes that introduce new behavior** must use an openspec change (proposal → design → tasks → implement)
- **Bug fixes and minor changes** do not require an openspec change, but must update the relevant existing spec if the fix adds, clarifies, or changes specified behavior
- **Capability specs follow OpenSpec's native flat layout** — one `spec.md` per capability at `openspec/specs/<capability>/spec.md`, kebab-case, exactly as the `/opsx` commands and `openspec-*` skills describe. Do **not** nest under a category directory (`openspec/specs/<category>/<capability>/`): the CLI reads only one level under `specs/`, so a nested spec is silently dropped by `archive` and invisible to `list`/`validate`. Keep category grouping as a name prefix instead (`pipeline-scanning`, `shared-data-models`).

## Conventions

- Python 3.13+ (use modern syntax: type unions with `|`, etc.)
- Use `pyproject.toml` for project configuration
- Use `pytest` for testing
- Follow standard Python project layout (`src/zeppelin/`)
- Keep detection rules separate from scanning logic
- All output must be anonymized in examples and tests (no real PII or secrets)
- **Placeholder names only** — never use a real customer, vendor, colleague, or the organisation itself in examples, fixtures, docs, or specs. Use names that are self-evidently placeholders, not pop-culture references: well-loved fictional companies (Globex, Initech, Vandelay, …) turn out to be registered by real firms, in one case a sanctioned bank. The repo standardises on:
  - **Exampleco** — the example customer / operator (`"Exampleco Treasury"` as an org-specific value under a name-like key, `"exampleco"` as a `false_positive_hints` entry)
  - **Fictitious Holdings** — the example company used to demonstrate multi-word hint matching (`"Fictitious"` alone for the partial-match case)
  - **`example-org/<repo>`** — illustrative GitHub `owner/repo` strings (`example-org/zeppelin-configs` for a central config repo, `example-org/payments-api`, `example-org/batch-scheduler`); artifact filenames follow as `example-org--<repo>.json`
  - **Acme / Acmecorp** — generic filler for any further organisation or vendor (so widely understood as a placeholder that the many real Acmes do not matter)
  - **`large-linux`** — example self-hosted runner pool label
  - Example people are synthetic names such as Jan de Vries, Klaus Mueller, or "Setup Alice"; never a real contributor
  Real `https://github.com/schubergphilis/zeppelin` links are fine where they point at this repository. Do not reference issue or PR numbers in docs or specs — describe the problem in a sentence instead.
- Use `ruff` for linting and formatting — run `ruff check` and `ruff format` before considering code complete
- Plugin `version` must be bumped (following semver) when detection logic changes — new rules, modified validation, confidence adjustments, anything beyond formatting or comments. The scan cache uses `plugin.version` to invalidate cached results. If you change what a plugin detects without bumping version, stale cached findings will be silently replayed.
- Every plugin must implement `config_schema()` — a classmethod that returns a list of `ConfigOption` describing the plugin's configurable options (key, type, default, description, constraints). The TUI settings screen renders plugin configuration dynamically from this schema. Without it, the plugin only shows an enable/disable toggle in the settings screen. See `docs/design/SETTINGS_SCREEN.md` for the `ConfigOption` specification and `docs/design/ARCHITECTURE.md` for the plugin interface.

## GitHub Actions Security

- **Only use GitHub's own trusted actions** (`actions/*`). This includes checkout, setup-python, cache, and other GitHub-maintained actions.
- **No third-party actions**: Replace external actions (e.g., `astral-sh/ruff-action`) with equivalent shell scripts or `pip install` + shell invocation.
- **SHA pinning is mandatory**: Pin all actions to their full commit SHA, not version tags. This prevents malicious updates to major versions. Example: `uses: actions/checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd # v5.0.1`
- **Add exact version comments**: Follow each SHA with a comment naming the exact release tag that SHA points to (e.g., `# v5.0.1`), never a moving major or minor tag such as `# v5`. Verify it with `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`. `tests/test_action_pins.py` enforces the format.
- **Least-privilege token**: Every workflow declares `permissions:` (top level or on every job), read-only unless a write scope is required and listed with its reason in `tests/test_workflow_permissions.py`, which enforces this. Always set `persist-credentials: false` on `actions/checkout`; a step that must talk to the remote gets the token passed to that one command.
- **Pin external tool versions and hashes**: When installing tools via `pip install` or `uv pip install`, pin the exact version and the SHA-256 of every release file, and install with `--require-hashes`. A version pin alone is not enough: pip only compares a download with the hash the package index itself reports, so it accepts a replaced or added file for the same version. Code CI's tools live in `ci/requirements-<tool>.txt`, one file per tool so a job installs only what it runs; a version bump there must update the hashes too (the file header has the command).
- **Exception**: Actions from the Zeppelin repository itself (`schubergphilis/zeppelin/.github/actions/*`) are allowed and trusted, but should still use the main branch or pinned tags.

## Key Files

- `docs/design/ARCHITECTURE.md` — Plugin system, finding format, TLP classification, configuration, and allow-listing
- `docs/reference/SCANNING_RESEARCH.md` — Tool landscape research and PII detection deep dive (reference material)

Bugs, feature requests, and enhancements are tracked as GitHub Issues — not in documentation files.

## Git Workflow

- **Always work in a feature branch** — never commit directly to `main`
- Branch naming: `<type>/<short-description>` (e.g. `feat/fileutil`, `fix/config-validation`, `chore/update-deps`)
- Use `gh` CLI for creating PRs, checking CI status, and merging — do not assume a specific remote URL or hosting setup
- Keep commits focused: one logical change per commit
- Open a PR when the branch is ready for review; include a summary of what changed and why
- **Never merge PRs** — a human must review and merge. Agents may create and update PRs, not merge them
- After merge, delete the feature branch
- **Test plan before PR**: If the PR includes a test plan, execute every item in it before creating the PR. Tick off checkboxes as you verify each item. Do not create a PR with an unverified test plan

## Releases

Zeppelin is installed from a git tag until it is on PyPI, so the install instructions name the tag of the latest release. Before a release is published, change that tag to the new version in one PR, and publish the release right after it merges, so the tagged tree names its own version:

- `README.md`: the `pip install` line and the "Replace `vX.Y.Z`" sentence
- `docs/QUICKSTART.md`: the install sentence and every `pip install ... @vX.Y.Z` line
- `docs/USERMANUAL.md`: every `pip install ... @vX.Y.Z` line, the pinned `actions/scan@vX.Y.Z` example and `ZEPPELIN_VERSION` in the GitLab CI example
- `docs/examples/central-config/workflows/collect.yml`: the `pip install` line

`git grep -n "vX\.Y\.Z" -- README.md docs` with the previous version must come back empty afterwards. The same strings in `tests/` are sample refs and stay.

## Agent Instructions

- Read `docs/design/ARCHITECTURE.md` before starting any work
- Start with the core scanning pipeline before adding features
- Keep all files free of PII, real company names, or customer names
- Prefer simple, working code over clever abstractions
- When writing detection rules, keep them language/stack agnostic unless explicitly scoped to a specific technology

### Definition of Done

A detector is not done when the regex works. It is done when:
1. The confidence value has a documented rationale (why this number and not higher/lower)
2. The test suite covers true positives, true negatives, edge cases, and real-world file contexts
3. The pii-expert has reviewed the detection logic for false positive/negative risk
4. You can explain what this detector catches, what it misses, and why the tradeoff is acceptable

A test suite is not done when it passes. It is done when it includes cases that would break a naive implementation. If you can't think of a case that would trip up a simpler version of the detector, think harder.

### Sample Data Validation

The sample data corpus is part of this repository (`tests/corpus/synthetic-sensitive-data/`), and validating against it is a test, not a manual step. After any change that affects detection (new plugins, modified rules, confidence adjustments, format parser changes), run:

```bash
pytest tests/test_corpus_regression.py
```

The test scans a copy of the corpus with the default plugin set and no cache, and compares every finding (file, line, rule, category, plugin, confidence, trust level, allowed state) and the totals with the committed expectation in `tests/corpus/expected-findings.tsv`. It needs the real gitleaks binary and the spaCy model at the versions pinned in `.github/actions/scan/action.yml`. CI runs it on every pull request, where a missing detector fails it; on a machine without the detectors it skips, so check that it actually ran.

When it fails, it lists the findings that appeared, disappeared or changed. If the change is intended, regenerate the expectation and commit the diff together with the change, so the reviewer sees exactly what moved:

```bash
pytest tests/test_corpus_regression.py --update-corpus-expectation
```

Validate that diff against `tests/corpus/README.md`, which documents what each corpus file is expected to trigger — confirm expected findings are present and no unexpected suppressions occurred. Never edit the expectation by hand, and never change corpus content to make a detector pass.

### How to Make Decisions

When choosing between shipping and improving: if the gap is in detection quality or test coverage, improve. If the gap is in code aesthetics or nice-to-haves, ship.

Challenge each other's work. The pii-expert exists to find the holes in detection logic. The quality agent exists to find the holes in test coverage. A review that says "looks good" is not valuable — a review that says "what happens when the BSN has a leading zero" is.

## Agent Delegation

Use specialized agents for all non-trivial work. Handling work directly is only appropriate for small edits (< ~10 lines), running commands, and coordination tasks.

| Work type | Agent |
|---|---|
| Core pipeline, scanner, data models, config system, CLI changes | `engine` |
| New plugins or changes to existing plugin code | `plugins` |
| Tests, code review, user-facing documentation | `quality` |
| Architecture decisions, design before implementation | `architect` |
| PII detection logic, confidence scores, false positive/negative risk | `pii-expert` |

**Parallel execution**: Spawn multiple agents simultaneously when their work is independent. Standard pattern for a new plugin: `plugins` writes the detector while `quality` writes the test suite in parallel.

**Docs are not optional**: Every feature that changes user-visible behavior must include documentation updates. Launch the `quality` agent for docs IN THE SAME BATCH as the implementation agents — not as an afterthought. This covers: QUICKSTART.md, USERMANUAL.md (how to use it), ARCHITECTURE.md (how it works). If you're about to open a PR and the docs haven't been updated, the feature is not done.

**Architect first**: For any non-trivial implementation task, invoke `architect` to design the approach before spawning implementation agents. Skip this only for clearly scoped, low-risk changes.

**pii-expert proactively**: Invoke whenever changing detection rules, adding detectors, or adjusting confidence values — not only when something is broken.
