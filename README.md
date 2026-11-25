# Zeppelin

Scan a repository for secrets, PII, and sensitive infrastructure details before exposing it to AI tooling. Zeppelin classifies each repository as **GREEN**, **AMBER**, or **RED** so you know at a glance whether it is safe to use with an LLM.

```
  TLP Classification: RED

  Findings: 3 active, 0 allowed, 1 suppressed

  Category    Rule        File                  Confidence  Match
  PII         credit_card data/seed.csv:12      95%         ****************
  PII         email       tests/fixtures.py:5   95%         test************
  SECRET      github-pat  .env:1                95%         ****************************************
```

| Level | Meaning |
|-------|---------|
| **GREEN** | No findings — safe for AI tooling |
| **AMBER** | Findings detected, but no secrets or payment-card data — human review required |
| **RED** | Secrets / credentials, or payment & cardholder (PCI) data detected — resolve before AI use |

## Install

Zeppelin requires Python 3.13 or later. The distribution is named `zeppelin-scanner` (the bare `zeppelin` name on PyPI belongs to an unrelated package); the import package and the command are still `zeppelin`. It is not on PyPI yet, so install it from a release tag on GitHub:

```bash
pip install "zeppelin-scanner[all] @ git+https://github.com/schubergphilis/zeppelin@v4.0.0"
```

Replace `v4.0.0` with the [release tag](https://github.com/schubergphilis/zeppelin/tags) you want. Drop `[all]` to skip the optional TUI and central-scan extras. Full-coverage scanning also needs the spaCy model and gitleaks, see the [Quick Start](docs/QUICKSTART.md).

## Usage

```bash
zeppelin scan /path/to/repo
```

For CI/CD pipelines (plain output, meaningful exit codes, and no scan cache: a `.zeppelin-cache.json` in the checkout is untrusted input):

```bash
zeppelin scan . --non-interactive --no-cache
```

Exit codes follow the standard `0 = ok, 1 = warning, 2 = error` convention: `0` = GREEN (no findings), `1` = AMBER (findings, no secrets/PCI), `2` = RED (secrets/credentials or PCI present), `255` = no TLP classification produced (an invalid `.zeppelin.toml`, or a configured detector could not run).

## Documentation

- [Quick Start](docs/QUICKSTART.md) — install, first scan, suppressing false positives
- [User Manual](docs/USERMANUAL.md) — complete reference: output formats, allow-listing, configuration, CI/CD integration

## What it detects

- **Secrets** — API keys, tokens, passwords, private keys, connection strings (via [Gitleaks](https://github.com/gitleaks/gitleaks))
- **PII** — national IDs (BSN, SSN, Steuer-ID, Nordic personnummer), email addresses, phone numbers, IBAN — with checksum validation
- **Infrastructure** — internal hostnames, private IP ranges, cloud resource identifiers

Detection is language-agnostic: it scans every file in the repository, not just source code.

## Gitleaks for secret detection

Secret scanning uses [Gitleaks](https://github.com/gitleaks/gitleaks), which is **enabled by default**. Because a missing secret scanner could let credentials slip into a "GREEN" AI-readiness verdict, Zeppelin **fails loud**: if gitleaks is not installed, the scan aborts rather than silently continuing without it. Install gitleaks, or pass `--disable-plugin gitleaks` to run without secret detection as an explicit, logged choice.

```bash
brew install gitleaks   # macOS
# Linux: download from https://github.com/gitleaks/gitleaks/releases
```

---

## For contributors

- [Contributing](CONTRIBUTING.md) — dev setup, checks, pull request expectations
- [Architecture](docs/design/ARCHITECTURE.md) — plugin system, finding format, TLP classification, configuration
- [Security policy](SECURITY.md) — reporting vulnerabilities and missed detections privately
- [Code of Conduct](CODE_OF_CONDUCT.md)

Bugs and feature requests are tracked as GitHub Issues.

## License

Apache License 2.0. See LICENSE and NOTICE.
