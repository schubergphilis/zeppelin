# Zeppelin — Quick Start

## Install

Zeppelin requires Python 3.13 or later. The distribution is named `zeppelin-scanner` (the bare `zeppelin` name on PyPI belongs to an unrelated package) while the command stays `zeppelin`. It is not on PyPI yet, so install it from a release tag, replacing `v4.1.1` with the tag you want:

```bash
pip install "zeppelin-scanner @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

Or, from the root of a Zeppelin clone:

```bash
pip install .
```

For an editable (development) install:

```bash
pip install -e .
```

Structured PII detection and infrastructure scanning run as soon as Zeppelin is installed. Two default-enabled plugins — `presidio_pii` (NER-based name detection) and `gitleaks` (secret detection) — require external dependencies and **fail the scan loudly** if those dependencies are missing, rather than silently skipping. You have two ways to start.

**Fast start — skip the external dependencies (reduced coverage):**

```bash
zeppelin scan . --disable-plugin presidio_pii --disable-plugin gitleaks
```

This gets you running in seconds. Zeppelin will write a warning line to stderr to make the reduced coverage explicit:

```
Warning: 2 plugins did not run: presidio_pii (disabled by --disable-plugin), gitleaks (disabled by --disable-plugin)
```

This warning appears for every output format and cannot be suppressed — reduced coverage should always be visible in scan logs. This is **not** the full Zeppelin suite — you lose unstructured person-name detection and provider-specific secret detection. The built-in `secrets_regex` plugin still runs and covers connection strings, passwords in URLs, private keys, JWTs, hardcoded passwords, AWS access keys, and GitHub PATs. Use the reduced-coverage mode only to try Zeppelin quickly; do not rely on a GREEN result from this command as a clean bill of health.

**Full coverage — install the spaCy model and gitleaks, then scan normally:**

```bash
python -m spacy download en_core_web_lg
brew install gitleaks   # macOS — see below for Linux
zeppelin scan .
```

`presidio-analyzer` ships as a hard dependency of Zeppelin, so only the spaCy model is installed separately. Zeppelin never downloads it during a scan: without the model the scan stops with exit code 255 and prints the install command. After these one-time steps every default detector runs.

To install the remaining optional features (TUI, central-scan reporting) in one go:

```bash
pip install "zeppelin-scanner[all] @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

## Interactive mode (recommended for first use)

The easiest way to get started is the interactive terminal UI. Install the TUI extra (skip if you already installed `[all]` above):

```bash
pip install "zeppelin-scanner[tui] @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

Then launch it:

```bash
zeppelin interactive         # scan the current directory
zeppelin ui /path/to/repo    # scan a specific path
```

**Quick flow:**

1. Select **[1] Scan & Review** from the main menu.
2. Navigate findings with arrow keys. Press `Enter` to inspect a finding in detail.
3. Press `a` to accept a finding. Choose a reason from the suggestions (or type your own), then choose a scope: entire project, a parent directory, or the exact file.
4. The entry is written to `.zeppelin-allow`. The accepted finding disappears from the table immediately — no re-scan needed. Press `h` to toggle between hiding and showing accepted findings (`Allowed: hidden` / `Allowed: shown` in the status bar). Press `1` / `2` / `3` to show or hide the CONFIRMED / REVIEW / LOW trust levels independently — for example, press `3` to hide `LOW`-trust findings, those that are reported but do not affect the TLP score, so the table shows only the rows that drive the outcome (the `Trust: …` indicator in the status bar tracks which levels are currently visible).

**Allow-list management:** Select **[2] Manage Allow-list** from the main menu to browse, edit, and clean up existing allow entries. Use `Space` to bulk-select rows, `R` to select every entry in the current group with the same rule, `S` to select every stale entry, then `D` to delete the selection.

## CLI scan

```bash
zeppelin scan /path/to/your-repo
```

Or from inside the repo:

```bash
cd your-repo
zeppelin scan .
```

You can also name several files or directories in one invocation — shell globs work:

```bash
zeppelin scan src/ tests/ notes.md
zeppelin scan *.log
```

Zeppelin frames the scan on the project root (the nearest ancestor holding `.zeppelin.toml` or `.zeppelin-allow`, or the paths' common ancestor if none has one) so the same allow-list and cache apply as a full scan — but it still scans only the paths you named. Because this covers less than the whole repository, the terminal output shows a banner and `--format result-json` reports `scan_mode: "partial"`; see [USERMANUAL.md § Scanning multiple paths](USERMANUAL.md#scanning-multiple-paths).

## Understanding the result

```
  TLP Classification: RED

  Findings: 3 active, 0 allowed, 1 suppressed

  Category    Rule        File                  Confidence  Match
  PII         bsn         data/seed.csv:12      95%         12******* (len=9)
  PII         email       tests/fixtures.py:5   95%         test************ (len=16)
  SECRET      github-pat  .env:1                95%         **************************************** (len=40)
```

A secret is shown as asterisks only; any other match shows at most its first four characters, and fewer when it is short. Every Match value ends with `(len=N)` — the exact length of the underlying match, alongside the redacted text. It appears in terminal, plain (`--non-interactive`), and JSON (`match_length`) output, so a redacted CI log line is still fingerprintable without revealing the value itself.

| TLP Level | Exit code | Meaning |
|-----------|-----------|---------|
| **GREEN** | 0 | No findings — safe for AI tooling |
| **AMBER** | 1 | Findings detected, but no secrets / credentials or payment-card data — human review required |
| **RED**   | 2 | Secrets / credentials, or payment & cardholder (PCI) data detected — resolve before AI use |
| —         | 255 | No classification produced — for example an invalid `.zeppelin.toml` (the error names the file and key), a detector that could not run, or a crash |
| —         | 130 | Interrupted (Ctrl-C) — no classification produced |

Exit codes follow the standard `0 = ok, 1 = warning, 2 = error` convention.

> **Card numbers are not detected yet.** The rule that makes payment-card findings RED is in place, but no built-in detector reports card numbers, so a repository that contains them can still be GREEN. See the [user manual](USERMANUAL.md#trust-levels-and-tlp).

## CI/CD integration

Zeppelin ships a reusable GitHub Action. Add this workflow to your repository:

```yaml
# .github/workflows/zeppelin-scan.yml
name: Zeppelin Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: schubergphilis/zeppelin/.github/actions/scan@main
```

The action installs Zeppelin, gitleaks, and presidio automatically. It fails on any non-GREEN result (exit 1 for AMBER, exit 2 for RED) and on a run that produced no classification (exit 255: an invalid configuration, a usage error of `scan`, a fatal plugin error or a crash).

**Prerequisite:** In the Zeppelin repo, enable **Settings > Actions > General > Access > "Accessible from repositories in the organization"**.

See [USERMANUAL.md](USERMANUAL.md#12-cicd-integration) for configuration options, SARIF upload, and standalone workflow examples.

## Claude Code integration

Zeppelin integrates with [Claude Code](https://docs.anthropic.com/en/docs/claude-code) via hooks to prevent sensitive data from reaching the Claude API.

**What you get:**

- **Prompt gate** — blocks prompts that reference sensitive files via `@file` syntax before they are sent to the API
- **Pre-read gate** — blocks Claude from reading files with RED findings (secrets / credentials, PCI). AMBER findings prompt you to decide

**Setup (per project):**

1. Copy the hook scripts into your project:

```bash
mkdir -p .claude/hooks
cp docs/examples/claude-code/zeppelin-prompt-gate.sh .claude/hooks/
cp docs/examples/claude-code/zeppelin-pre-read.sh    .claude/hooks/
chmod +x .claude/hooks/zeppelin-*.sh
```

2. Copy the example settings into `.claude/settings.json` (create it if it doesn't exist, or merge the `hooks` key into your existing file):

```bash
cp docs/examples/claude-code/settings.json .claude/settings.json
```

   The example settings set `"onFailure": "block"`, so a hook that cannot start or times out blocks instead of letting content through. `onFailure` needs Claude Code v2.1.295 or later. Both hooks fail closed: without `python3` or `zeppelin` on the PATH they block.

   **Start Claude Code in the repository root** (the directory that holds `.claude/settings.json`). Started from a subdirectory, Claude Code does not load these settings and neither hook runs, with no warning. To cover every start directory, install the hooks in your user settings instead (see the User Manual).

3. Commit `.claude/` to share hooks with your team. See [USERMANUAL.md](USERMANUAL.md#17-claude-code-integration) for details and troubleshooting.

## Output formats

```bash
# Rich terminal output (default)
zeppelin scan .

# Plain text for CI/CD pipelines
zeppelin scan . --non-interactive --no-cache

# JSON for machine consumption
zeppelin scan . --format json

# SARIF for GitHub Advanced Security
zeppelin scan . --format sarif > results.sarif

# CI/CD: masked findings in the job log AND a summary file for a dashboard
zeppelin scan . --non-interactive --no-cache --summary-json-out zeppelin-result.json
```

`--summary-json-out` writes the repository-level summary (no finding detail) to a file, so stdout stays free for the findings table. It works with any `--format`, and exits 255 if the path cannot be written.

## Suppress a known false positive

Add an inline comment on the offending line:

```python
TEST_BSN = "123456782"  # zeppelin: allow(bsn, reason="anonymized test fixture")
```

Or create a `.zeppelin-allow` file in the relevant directory:

```toml
[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Anonymized test fixture — fails 11-proef checksum"
```

Accepting a finding is a decision anyone who can commit can make, and git is its only audit trail. Review allow-listings in every pull request, like code; see [Way of working for teams](USERMANUAL.md#way-of-working-for-teams). gitleaks' own `gitleaks:allow`, `.gitleaksignore` and `.gitleaks.toml` do not suppress anything in Zeppelin; see [Converting gitleaks suppressions](USERMANUAL.md#converting-gitleaks-suppressions).

## Keep your allow file tidy

`.zeppelin-allow` only grows over time — nothing removes an entry once it stops doing anything. Run `zeppelin clean` periodically to prune duplicate, subsumed, invalid, and stale entries:

```bash
# See what would be removed first — writes nothing
zeppelin clean --dry-run

# Apply it
zeppelin clean
```

See [USERMANUAL.md](USERMANUAL.md#10-the-clean-command) for what each removal reason means and how staleness is judged.

## Configuration

Create a `.zeppelin.toml` in your repository root to customise behaviour. Without it, sensible defaults apply.

```toml
# Exclude test fixtures from scanning
exclude_paths = ["test/fixtures/**", "docs/examples/**"]

# Only enable specific plugins
[plugins]
enabled = ["regex_pii", "secrets_regex", "gitleaks"]

# Adjust confidence thresholds
[thresholds]
high = 0.85
```

A file like this one reduces what a scan reports, so the report says so on one line above the TLP line, for example `Scan narrowed by 3 settings of .zeppelin.toml: 1 file excluded, 4 plugins off (--verbose lists them)`. See [USERMANUAL.md](USERMANUAL.md#what-the-repositorys-configuration-narrowed) for what counts.

## Install Gitleaks for secret detection

The built-in `secrets_regex` plugin detects connection strings, passwords in URLs, private keys, JWTs, hardcoded passwords, AWS access keys, and GitHub PATs with no external dependencies.

[Gitleaks](https://github.com/gitleaks/gitleaks) is a **default-enabled plugin** that adds provider-specific token rules on top of the built-in secret detection. It is a required dependency for a full scan — install it or disable it explicitly.

```bash
brew install gitleaks   # macOS
# Linux: download from https://github.com/gitleaks/gitleaks/releases
```

If gitleaks is not installed and you run `zeppelin scan .`, the scan **aborts** with:

```
Error: plugin 'gitleaks' failed: gitleaks binary 'gitleaks' not found (only absolute PATH entries are searched); install gitleaks (https://github.com/gitleaks/gitleaks), or disable the gitleaks plugin to scan without secret detection (CLI: --disable-plugin gitleaks; TUI: Settings screen)
```

To run without secret detection, pass `--disable-plugin gitleaks` (or set `gitleaks: false` in the GitHub Actions composite action). This makes the decision explicit and visible in scan logs.

## Settings (interactive mode)

Select **[3] Settings** from the main menu to configure Zeppelin without hand-editing `.zeppelin.toml`. You can adjust confidence thresholds, enable or disable plugins, and change plugin-specific options. Changes are saved to `.zeppelin.toml` in the project root when you press `s`. To reset a value to its default, clear its input and press Enter. With `--org-config`, only the repository's own values are saved there; org values are not copied into it. `--enable-plugin` / `--disable-plugin` given to `zeppelin interactive` apply to that session only and are never saved; the screen marks the plugins they switch.

## Verbose output

```bash
zeppelin scan . -v
```

## Show or hide specific trust levels

```bash
# Show SUPPRESSED findings (below the low confidence threshold, or set aside by a plugin's suppression list)
zeppelin scan . --show-suppressed

# Hide LOW-trust findings from the terminal table (display filter only — TLP unaffected)
zeppelin scan . --hide-low-trust
```

---

See [USERMANUAL.md](USERMANUAL.md) for the complete reference.
