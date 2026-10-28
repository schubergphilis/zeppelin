# Scanning Research

Reference material on available tools and approaches for repository scanning. This document captures research findings — see `docs/design/ARCHITECTURE.md` for the actual design decisions.

## Tool Landscape

### Secret Scanning

| Tool | License | Approach | Git History | CI/CD | Fully Local |
|------|---------|----------|-------------|-------|-------------|
| **Gitleaks** | MIT (CLI) | 150+ regex rules, entropy filtering, custom TOML rules | Full | GitHub Action, CLI in any CI | Yes |
| **TruffleHog** | AGPL-3.0 | 800+ regex + verified checks (validates if secret is live) | Full (including dangling commits) | GitHub Action, CLI | Yes* |
| **detect-secrets** (Yelp) | Apache-2.0 | Plugin-based, entropy + regex. Baseline file for tracking | Working tree only | Any CI via pip | Yes |
| **GitHub Secret Scanning** | Proprietary (GHAS) | Pattern-based + partner verification. Push Protection | Full | Built-in | No (US processing) |
| **git-secrets** (AWS) | Apache-2.0 | Regex only, AWS-focused | Basic | Manual | Yes, unmaintained |

*TruffleHog verified checks make outbound calls to target service APIs.

**Assessment**: Gitleaks is the best fit for CI/CD (fast, SARIF output, custom rules via TOML). TruffleHog is stronger for deep/scheduled scans (verified checks reduce false positives). Both are good candidates for wrapper plugins.

### PII Detection

| Tool | License | Approach | Multi-language Names | EU National IDs | Fully Local |
|------|---------|----------|---------------------|-----------------|-------------|
| **Microsoft Presidio** | MIT | NLP (spaCy/transformers) + regex + checksums. Custom recognizer API | Yes, via spaCy/multilingual transformers | Not built-in, add via custom recognizers | Yes |
| **Google Cloud DLP** | Commercial | Cloud API | Good | Yes, many built-in | No |
| **Nightfall AI** | Commercial | SaaS | Good | Some | No |
| **spaCy (direct)** | MIT | NER models for entity recognition | Yes, per-language or multilingual | No (NER only) | Yes |

**Assessment**: Presidio is the best fit. Runs fully locally, has a well-designed custom recognizer API, integrates with spaCy or Hugging Face models. Custom recognizers for EU national IDs (BSN, Steuer-ID, personnummer) are ~30-80 lines each with regex + checksum validation. Presidio is a Python library installable via pip — no external binary dependencies.

### Infrastructure Patterns

No purpose-built OSS tool exists. Practical approach:

- Custom Gitleaks TOML rules for private IPs, internal hostnames, ARNs, connection strings
- Custom Presidio recognizers for IP/ARN patterns
- Semgrep rules for code-aware detection (e.g., hardcoded connection strings)

## PII Detection Deep Dive

### Structured PII (regex + checksum)

Reliable with rule-based approaches:

| PII Type | Pattern | Validation | False Positive Risk |
|----------|---------|------------|-------------------|
| Dutch BSN | 9 digits | 11-proef checksum | Low |
| German Steuer-ID | 11 digits | Check digit algorithm | Low |
| Swedish personnummer | YYMMDD-XXXX | Luhn-like check digit | Low |
| Norwegian fodselsnummer | 11 digits | Two check digits | Low |
| Danish CPR | DDMMYY-XXXX | Modulus 11 | Low |
| US SSN | XXX-XX-XXXX | Area/group validation | Medium |
| IBAN | Country-specific | Modulus 97 | Low |
| Email addresses | RFC 5322 pattern | N/A | Low |
| Phone numbers | International formats | `phonenumbers` library | Low |

### Unstructured PII (NLP required)

Names and addresses cannot be reliably detected with regex. NER (Named Entity Recognition) is required.

Best approach for multi-language name detection:

1. **Primary**: Hugging Face multilingual NER model (`xlm-roberta-large-ner-hrl`) — handles Dutch, German, English, and more in a single model
2. **Supplementary**: Name dictionary lookup (Wikidata extraction, ~500K+ names) as a confidence booster
3. **Post-processing**: Rules to merge Dutch tussenvoegsels (van, van der, de) with adjacent name tokens

Known limitations:
- Romanized Asian names are the hardest category — NER models often miss them
- German transliterated names (Mueller vs Muller) may not be recognized in all contexts
- Trade-off between catching names and flagging variables/class names as names
- NER models give consistent results (unlike LLMs) — important for a compliance tool

### Three-Stage PII Pipeline

```
Stage 1 (fast):     Regex for structured PII (BSN, IBAN, phone, email, SSN)
Stage 2 (medium):   NER model for names and addresses
Stage 3 (optional): Local LLM to verify borderline findings
```

Design decision: Stage 1 (structured PII) is handled by the `regex_pii` plugin — pure Python, zero external dependencies, fast for CI/CD. Stage 2 (unstructured PII) is handled by the `presidio_pii` plugin added in a later phase. This avoids pulling in the full NLP stack (~50MB+ with spaCy models) until it's actually needed. Deduplication handles any overlap between the two plugins.

## False Positive Management

Best practices drawn from detect-secrets, Gitleaks, and Trivy. See `docs/design/ARCHITECTURE.md` for Zeppelin's allow-listing design.

Key patterns from existing tools:
- **detect-secrets**: Baseline file approach — checked-in JSON recording known findings
- **Gitleaks**: Inline `#gitleaks:allow` comments + `.gitleaksignore` file
- **Trivy**: `.trivyignore` file with optional expiry dates

## EU Data Residency

All recommended tools run fully locally:

| Tool | Data Leaves Infra? | Notes |
|------|-------------------|-------|
| Gitleaks | No | Fully local |
| TruffleHog (OSS) | No* | *Verified checks call target service APIs |
| Presidio (spaCy backend) | No | Fully local, pip installable |
| Local LLM (Ollama) | No | Runs on local hardware |
| GitHub Push Protection | Yes | US processing — supplementary only |
