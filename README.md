# Zeppelin

Scan a repository for secrets, PII, and sensitive infrastructure details before exposing it to AI tooling. Zeppelin classifies each repository as **GREEN**, **AMBER**, or **RED** so you know at a glance whether it is safe to use with an LLM.

```
  TLP Classification: RED

  Findings: 3 active, 0 allowed, 1 suppressed

  Category    Rule        File                  Confidence  Match
  PII         iban        data/seed.csv:12      95%         NL91**************
  PII         email       tests/fixtures.py:5   95%         test************
  SECRET      github-pat  .env:1                95%         ****************************************
```

| Level | Meaning |
|-------|---------|
| **GREEN** | No findings — safe for AI tooling |
| **AMBER** | Findings detected, but no secrets or payment-card data — human review required |
| **RED** | Secrets / credentials, or payment & cardholder (PCI) data detected — resolve before AI use |

> **Card numbers are not detected yet.** The rule that makes payment-card findings RED is in place, but no built-in detector reports card numbers, so a repository that contains them can still be GREEN. See the [user manual](docs/USERMANUAL.md#trust-levels-and-tlp).

## Quickstart

Before the first scan you need three things:

- **Python 3.13** or later.
- **The spaCy model `en_core_web_lg`**, used by the default-enabled person-name detector (`presidio_pii`).
- **[Gitleaks](https://github.com/gitleaks/gitleaks)**, used by the default-enabled secret detector (`gitleaks`).

**1. Install Zeppelin.** The distribution is named `zeppelin-scanner` (the bare `zeppelin` name on PyPI belongs to an unrelated package); the import package and the command are still `zeppelin`. It is not on PyPI yet, so install it from a release tag on GitHub:

```bash
pip install "zeppelin-scanner[all] @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

Replace `v4.1.1` with the [release tag](https://github.com/schubergphilis/zeppelin/tags) you want. Drop `[all]` to skip the optional TUI and central-scan extras.

**2. Install the spaCy model** into the same Python environment:

```bash
python -m spacy download en_core_web_lg
```

A scan never downloads the model. When it is missing, the scan stops with exit code 255 and prints this command.

**3. Install gitleaks:**

```bash
brew install gitleaks   # macOS
# Linux: download from https://github.com/gitleaks/gitleaks/releases
```

**4. Scan:**

```bash
zeppelin scan /path/to/repo
```

To try Zeppelin without steps 2 and 3, disable the two detectors explicitly. The scan then has no person-name detection and no provider-specific secret detection, and prints a warning that says so; do not treat its GREEN as a clean result:

```bash
zeppelin scan /path/to/repo --disable-plugin presidio_pii --disable-plugin gitleaks
```

For CI/CD pipelines (plain output, meaningful exit codes, and no scan cache: a `.zeppelin-cache.json` in the checkout is untrusted input):

```bash
zeppelin scan . --non-interactive --no-cache
```

Exit codes follow the standard `0 = ok, 1 = warning, 2 = error` convention: `0` = GREEN (no findings), `1` = AMBER (findings, no secrets/PCI), `2` = RED (secrets/credentials or PCI present), `255` = no TLP classification produced (an invalid `.zeppelin.toml`, a usage error of `scan`, a configured detector could not run, or Zeppelin crashed), `130` = interrupted (Ctrl-C).

## Documentation

- [Quick Start](docs/QUICKSTART.md) — install, first scan, suppressing false positives
- [User Manual](docs/USERMANUAL.md) — complete reference: output formats, allow-listing, configuration, CI/CD integration

## What it detects

- **Secrets** — API keys, tokens, passwords, private keys, connection strings (via [Gitleaks](https://github.com/gitleaks/gitleaks))
- **PII** — national IDs (BSN, SSN, Steuer-ID, Nordic personnummer), email addresses, phone numbers, IBAN — with checksum validation
- **Infrastructure** — internal hostnames, private IP ranges, cloud resource identifiers

Detection is language-agnostic: it scans every text file in the repository, not just source code, and reports how many files it could not read and what the repository's own configuration kept out of the scan.

## Gitleaks for secret detection

Secret scanning uses [Gitleaks](https://github.com/gitleaks/gitleaks), which is **enabled by default**; if it is not installed, the scan aborts (exit `255`) rather than report a GREEN that no secret scanner produced.

---

## For contributors

- [Contributing](CONTRIBUTING.md) — dev setup, checks, pull request expectations
- [Architecture](docs/design/ARCHITECTURE.md) — plugin system, finding format, TLP classification, configuration
- [Security policy](SECURITY.md) — reporting vulnerabilities and missed detections privately
- [Code of Conduct](CODE_OF_CONDUCT.md)

Bugs and feature requests are tracked as GitHub Issues.

## License

Apache License 2.0. See LICENSE and NOTICE.
