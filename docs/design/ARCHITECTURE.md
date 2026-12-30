# Zeppelin - Architecture

## Detection Categories

Zeppelin detects four categories of sensitive data. Detection rules are language-agnostic by default — they scan file content regardless of programming language or tech stack.

### Secrets

- API keys and tokens (AWS, Azure, GCP, generic)
- Passwords and credentials (hardcoded, in config files)
- Private keys and certificates
- Connection strings (databases, message queues)
- OAuth client secrets
- Webhook URLs with tokens

### PII (Personally Identifiable Information)

- Full names (in comments, test data, configuration) — see "Multi-language PII Detection" below
- Email addresses
- Phone numbers (Dutch, German, Scandinavian, US, and international formats)
- National ID numbers (Dutch BSN, German Steuer-ID, US SSN, Nordic personal numbers, etc.)
- Physical addresses
- IP addresses (when tied to individuals)
- Bank account numbers (IBAN, local formats)

### Sensitive Infrastructure

- Internal hostnames and FQDNs
- Private IP addresses and CIDR ranges
- Environment-specific URLs (staging, production endpoints)
- Cloud resource identifiers (ARNs, resource IDs)
- VPN/network configuration details
- Internal domain names

### Custom

- Organization-specific patterns and keywords (defined via TOML config)
- Customer-specific terminology or identifiers
- Proprietary identifiers
- Compliance-sensitive data patterns

## Multi-language PII Detection

The tool detects PII across multiple languages and naming conventions in Latin alphabet:

- **Dutch names**: Including prefixes (van, van de, van der, de, het), e.g., "van der Berg", "de Vries"
- **German names**: Including umlaut substitutions (ae/oe/ue), e.g., "Mueller", "Schroeder"
- **Scandinavian names**: Including ae/oe/aa and patronymics (-son, -sen, -dottir), e.g., "Joergensen", "Oestergaard"
- **US/English names**: Standard English name patterns
- **Romanized Asian names**: Phonetically transliterated, e.g., "Zhang Wei", "Takahashi", "Nguyen"
- Non-Latin scripts are out of scope

Country-specific PII formats:

| Country/Region | ID Numbers | Phone Formats | Address Patterns |
|---|---|---|---|
| Netherlands | BSN (9 digits, 11-check) | +31, 06-xxxxxxxx | Postcode: 1234 AB |
| Germany | Steuer-ID, Personalausweis | +49 formats | PLZ: 5-digit |
| Nordics (SE/NO/DK/FI) | Personnummer / CPR / Henkilotunnus | +46/+47/+45/+358 | Various postal formats |
| USA | SSN (XXX-XX-XXXX) | +1, (XXX) XXX-XXXX | ZIP: 5 or 9 digit |

## Plugin System

### Plugin Interface

Each plugin implements a simple interface:

```python
class ScannerPlugin(Protocol):
    name: str                                    # Plugin identifier
    version: str                                 # Plugin version
    categories: list[Category]                   # What this plugin detects

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan the given context and return findings."""
        ...

    def configure(self, config: dict[str, Any]) -> None:
        """Apply plugin-specific configuration."""
        ...
```

`ScanContext` carries `root` (absolute), `files` (root-relative paths after exclude filtering and without Zeppelin's own files, see [Scan Modes](#scan-modes-full-diff-and-partial)), `scan_history` and `exclude_patterns` (the exclude globs, defaults included, behind `files`). The scanner sets `scan_history` when it walked the root itself, and for a diff scan with `history_range` = `<base>..HEAD`, so the history of the diff's own commits is scanned; a single-file or explicit-target scan never scans history. `exclude_patterns` lets a plugin filter paths that are not on disk, such as the files of past commits.

### Plugin Config Schema

Plugins declare their configurable options via an optional `config_schema()` classmethod. The TUI settings screen renders plugin configuration dynamically from this metadata — no TUI changes needed when a plugin adds or modifies options.

```python
@classmethod
def config_schema(cls) -> list[ConfigOption]:
    return [
        ConfigOption(
            key="min_confidence",
            type="float",
            default=0.1,
            description="Minimum confidence threshold",
            min=0.0,
            max=1.0,
        ),
        ...
    ]
```

`ConfigOption` is a frozen dataclass in `src/zeppelin/plugins/base.py`:

| Field | Type | Description |
|-------|------|-------------|
| `key` | `str` | TOML key name (e.g., `"max_file_size"`) |
| `type` | `str` | One of: `"str"`, `"int"`, `"float"`, `"bool"`, `"list[str]"`, `"detectors"` |
| `default` | `Any` | Default value when not configured |
| `description` | `str` | One-line human-readable description |
| `min` | `float \| int \| None` | Minimum (inclusive) for int/float fields |
| `max` | `float \| int \| None` | Maximum (inclusive) for int/float fields |
| `choices` | `list[str] \| None` | Valid values for str or detectors fields |
| `section` | `str` | Grouping label (reserved for future use) |

The `"detectors"` type is special: `choices` lists all available detector IDs from the plugin, and a `None` default means "all enabled". See `docs/design/SETTINGS_SCREEN.md` for the full design.

Plugins that do not implement `config_schema()` show only an enable/disable toggle in the settings screen. All plugins should implement it.

### Public Metadata Keys

`Finding.metadata` is free-form: a plugin may store anything there, and the pipeline reads flags from it. Reports are a different matter. A match is masked in every report, so a metadata value derived from the match — the URL a host was parsed from, the line a keyword was found on — printed next to it would undo the masking. Nothing in `metadata` is therefore printed unless the plugin that produced the finding says it may be:

```python
class MyPlugin:
    name = "my_plugin"
    ...
    # Values of these keys are printed in reports. Everything else the plugin
    # stores in Finding.metadata is shown as "[redacted-key-N]": "[redacted]".
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset({"entropy", "host_class"})
```

`public_metadata_keys` is an optional class attribute, read with `getattr` like `supports_cache`. Without it the plugin declares nothing, and every value it stores is withheld from JSON output and from the TUI inspector.

**Rule for plugin authors:** declare a key only when its value can never be, or contain, a credential or personal data taken from the scanned content. Concretely, the value must be a boolean or number you computed, a word from a fixed vocabulary, or scanned text you have *reduced* to a form that cannot hold a credential. Text copied from the file as written does not qualify, whatever you expect it to contain: a Docker registry key is "a host" until someone writes `user:password@host` there, a JWT `alg` is "an algorithm name" until a header says otherwise.

**Suppression lists.** An option whose entries set a finding aside because of its value (gitleaks `suppress_placeholder_values`, `structured_pii` `false_positive_hints`) does not discard the finding. The plugin returns it with the boolean `True` in its metadata under the option's key, declares that key public, and lists the option in `SUPPRESSION_LISTS` in `config.py`. The scanner takes such findings out before any deduplication, so a marked finding can never win over another plugin's finding of the same value, and adds them to `ScanResult.suppressed` with trust level SUPPRESSED; `config.suppressing_option(finding)` names the option for the reports. They are not part of `pre_dedup_findings`, so allow-entry staleness is judged as if the plugin had discarded them.

A host is the commonest case, and the rule for it is stricter than "reduce it": **a host is reported as the match of an INFRASTRUCTURE finding, and stored nowhere else** (see below). Metadata carries no host, no port and no source.

The declaration is the first of two layers, both implemented in `src/zeppelin/redaction.py` and applied by every renderer through `public_metadata(finding)` and `public_description(finding)`:

1. **Default-deny by key.** An undeclared entry is printed as `"[redacted-key-N]": "[redacted]"` — neither its value nor its name (a name can be built from content too), but still one entry per key, so the omission is visible. Keys the pipeline writes during context adjustment (`confidence_boost`, `file_type_context`, `test_context`, ...) are declared by the pipeline and are public for findings of every plugin; they are *reserved*: the scanner discards whatever a plugin stored under them before the pipeline runs, so a plugin cannot get a string printed by naming it `boost_reason`. The two flags plugins and pipeline share (`co_occurrence_applied`, `pii_dataset`) are printed only while they are booleans.
2. **Scrub of what is let through.** In the value of a declared key, and in the finding's `description`, every occurrence of the finding's own raw match is replaced by asterisks (no visible prefix: that is printed once, as the redacted match), and in every URL the userinfo and the query string are replaced by `***`. This catches the two mistakes a declaration does not: copying the match under a declared key, and keeping a credentialed URL.

The scrub is a safety net, not a secret detector. Under a declared key (and in a description) it does not catch another secret than the finding's own match, a `key=value` pair, a scheme-less `user:password@host`, a token in a URL path, a re-cased or re-encoded copy of the match, or the keys of a nested mapping. That is why the rule above is about what a plugin *stores*, and why the declared sets are small, listed per key with what each value is in the `shared-plugin-system` spec, and pinned by a test — widening one is a reviewable change.

The same care applies to the names the pipeline records in `file_type_context`: a key name is copied only when it looks like a name (no URL, path, key-value or quoting characters, at most 64 characters); otherwise the generic label is recorded.

**A host is the match of an INFRASTRUCTURE finding, and nothing else.** When a plugin reports a credential together with the system it belongs to (a connection string, a `.pgpass` line, a `.netrc` entry, a Docker registry entry), the host is a finding of its own: an INFRASTRUCTURE finding whose match is the host, masked like every match.

- *A credential finding carries no host.* The SECRET finding stores no host and nothing derived from one — no `hostname`, no `host_class`, no source.
- *A host finding stores nothing positional.* No `source_url`, no port, no registry key, no copy of the host: its metadata is the scheme or format and, when the host is certain, its class — words from fixed vocabularies.

Both are rules about what is stored, not about parsing, and they exist because parsing cannot be made safe. A host taken out of a URL whose password contains reserved characters can be a piece of that password: review found a new shape of that three times, and one shape — a URL literal split across lines inside its password — cannot be decided from one line at all. Its first line is a complete URL, so a host-shaped piece of the password is reported as a host, and the digits after it look like a port. With nothing positional stored, what such a finding prints is a masked match and a class word; with a `source_url` it printed four characters of the password as a port.

`credential_free_host()` and `is_plain_host()` in `zeppelin.redaction` are how a plugin decides whether a host is certain (an `@` after the authority, an IPv6 literal without brackets or an invalid port make it uncertain). `secrets_regex` records the host class only for a certain host: one behind the only `@` of the URL that can end the userinfo (see the `url_credentials` shared module below), with no `@` anywhere on the rest of the line after it.

### Fatal Plugin Error Contract

Three exception classes form the fatal-error family, all defined in `zeppelin.plugins.base` and re-exported from `zeppelin.scanner` for backward compatibility:

```python
# Preferred — import from the plugin contract module
from zeppelin.plugins.base import FatalPluginError, PluginInitError, PluginExecutionError

# Also works — scanner re-exports for existing callers
from zeppelin.scanner import FatalPluginError, PluginInitError, PluginExecutionError
```

| Class | When to raise |
|---|---|
| `FatalPluginError` | Base class only — catch this to handle both failure modes; never raise it directly |
| `PluginInitError(FatalPluginError)` | Plugin **cannot start**: missing model, missing or unimportable dependency, binary not in PATH, or any condition that prevents the detector from beginning work |
| `PluginExecutionError(FatalPluginError)` | Plugin **started but could not complete**: external process timed out, exited with an error status, or crashed so the detector produced no valid result |

Each exception carries the failing plugin's `plugin_name` and a human-readable `message` suitable for display to an end user.

Plugin authors **MUST raise the appropriate subclass** rather than returning an empty findings list from a plugin that did not actually run. Returning `[]` from a failed plugin is a **contract violation** because the scanner cannot distinguish "failed and returned nothing" from "ran and found nothing". An empty result from a failure is cached as valid, the user sees a clean result with a detection layer silently missing, and because the file hash and plugin version still match, the stale entry will be served on every subsequent scan. For a tool that gates AI-readiness, this is the highest-cost failure mode.

Any `FatalPluginError` propagates out of `Scanner.scan()` — it is the only exception family the scanner does not catch and swallow. The CLI translates it into exit code **255** (deliberately outside the TLP range 0/1/2, so CI gates that tolerate AMBER cannot mask an aborted scan) and a single stderr line:

```
Error: plugin '<name>' failed: <message>
```

Silent degradation is deliberately impossible: a configured plugin that cannot start or cannot complete fails the scan loudly.

**Runtime errors are different.** An exception that occurs while scanning an individual file — not during plugin initialization or whole-repo execution — is a per-file runtime error. The scanner catches it, logs it, and continues. Only `FatalPluginError` (init failure or execution failure) is fatal.

Plugin authors: the line between init/execution and per-file runtime is the scope of the failure. If you need a model, a binary, or an external service to process any file, validate that it exists and is usable before processing the first file — and raise `PluginInitError` if it is not. If that external process fails or times out during the scan itself, raise `PluginExecutionError`.

### Unified Finding Format

Every plugin produces findings in this structure (see `src/zeppelin/models.py` for the canonical implementation):

```python
@dataclass
class Finding:
    # Identity — id is a computed property, not set by plugins
    rule_id: str                     # Which rule/detector triggered (e.g., "bsn", "aws-access-key")

    # Classification
    category: Category               # SECRET | PII | INFRASTRUCTURE | CUSTOM
    severity: Severity               # CRITICAL | HIGH | MEDIUM | LOW
    confidence: float                # 0.0 - 1.0 (from the plugin)

    # Location
    file_path: str                   # Relative path within the repo, as the OS names it
    line_number: int | None          # Line number (if applicable)
    commit: str | None               # Git commit SHA (if from history scan)

    # Content
    match: str                       # The matched text (redacted in reports)
    context: str                     # Surrounding context for human review
    description: str                 # Human-readable explanation (scrubbed in reports)

    # Source
    plugin: str                      # Which plugin produced this finding

    # Plugin-specific data (wrapper plugins preserve source tool details here)
    # Printed only for keys the plugin declares public — see "Public Metadata Keys".
    metadata: dict[str, Any]         # e.g., gitleaks entropy, presidio entity type

    # Allow-list resolution (populated by core engine, not plugins)
    allowed: bool = False
    allow_reason: str | None = None

    @property
    def id(self) -> str:             # Stable fingerprint (hash of file + line + commit + match + rule)
        ...

    @property
    def display_path(self) -> str:   # file_path in its printable spelling (see below)
        ...
```

**File names that are not valid UTF-8.** On POSIX a file name is bytes, and Python presents a name that is not valid UTF-8 with surrogate escapes (byte `0xfc` becomes U+DCFC). Such a string opens the file but cannot be written as UTF-8. Zeppelin keeps two spellings:

- `file_path` holds the operating-system name unchanged. File access, the scan cache key, deduplication and the finding `id` use it. The `id` hashes it with `surrogatepass`, which is lossless and gives exactly the plain UTF-8 bytes for every valid name, so no existing id changes.
- `display_path` (`zeppelin.pathutil.escape_undecodable`) writes each undecodable byte as `\xNN` and leaves every valid name untouched. Every report (terminal, JSON, SARIF), baseline, the TUI, allow-list matching of `path` and `match`, and `exclude_paths` matching use it, so a name copied from a report into `.zeppelin-allow` or `.zeppelin.toml` matches on the next scan.

**Control characters in repository text.** A file name, rule id, matched value, configuration value or tool message can hold an escape sequence, a line break or a bidi control. Everything a person reads on a terminal passes through one function, `zeppelin.pathutil.terminal_safe`, a superset of the spelling above: C0 controls, DEL and C1 controls become `\xNN` (`\t`, `\n`, `\r` for the three common ones), U+2028, U+2029 and the bidi controls become `\uNNNN`, and everything else is kept. It is applied where the text is written, never stored: the plain report and every warning and error escape the finished line (`_print_line`, `_echo_err` in `cli.py`); log records of all loggers go through one formatter; a traceback keeps one line per message (`crash_handler.format_traceback`); and the rich table and the TUI show such text as `Text` objects (`zeppelin.tui.base.literal`), which are never read as markup. JSON, SARIF and result-json do not use it: their encoder escapes, and they keep the exact text.

The cache file stores the operating-system name with each surrogate as the JSON escape `\udcNN`, which keeps the file valid UTF-8 and reloads losslessly. gitleaks reports such a name with U+FFFD per undecodable byte; the gitleaks plugin maps that spelling back to the in-scope file. When several files share the spelling it confirms the secret in the in-scope files' raw bytes, and reports a secret it cannot confirm against every one of them, flagged `ambiguous-file-name`; a finding is never dropped while an in-scope file has the reported name (see `plugins-gitleaks`).

### ScanResult

The pipeline produces a `ScanResult` (see `src/zeppelin/models.py`) that collects all findings and pipeline metadata:

```python
@dataclass
class ScanResult:
    tlp_level: TLPLevel                   # GREEN / AMBER / RED
    findings: list[Finding]               # Active + allowed findings (post-dedup)
    suppressed: list[Finding]             # Below-threshold findings, and findings a suppression list set aside
    allow_errors: list[tuple[Path, str]]  # .zeppelin-allow files that are not allow files, with the reason
    cache_file_errors: list[tuple[Path, str]]  # Cache-named files scanned as content: reason and what to do

    # Diagnostic timing — does NOT affect classification, exit code, or any output format
    timings: dict[str, float]             # plugin_name -> scan() wall-clock seconds
    total_seconds: float                  # Grand-total scan wall clock (discovery through classify)

    # Diagnostic plugin-run metadata — does NOT affect classification, exit code, or any output format
    plugins_ran: list[str]                # Names of plugins that executed, in execution order
    plugins_skipped: list[PluginSkip]     # Default-enabled plugins that did not run, unknown names, or modules that failed to import
    plugin_errors: list[PluginError]      # Plugins invoked that raised a non-fatal exception (see PluginError)

    # Diagnostic — does NOT affect classification or exit code
    files_not_read: list[FileNotRead]     # Files a plugin asked the shared reader for and did not get, ordered by path
    narrowing: ScanNarrowing              # What the repository's own configuration kept out of the result (see "Scan narrowing")

    # Diagnostic, opt-in — empty unless the caller asks for it
    pre_dedup_findings: list[Finding]     # Findings before cross-plugin dedup; populated only when Scanner(retain_pre_dedup=True)
```

`timings` contains one entry per plugin whose `scan()` was invoked and completed successfully. A plugin is absent from `timings` when it was fully served from cache (no `scan()` call), when its `scan()` raised and was caught, or when it was disabled. `total_seconds` covers the whole pipeline including discovery, plugin execution, deduplication, allow-list, and classification — it is always `>= sum(timings.values())` since plugins run sequentially. Both fields default to empty/zero so existing construction sites remain valid.

These fields are diagnostic only: they are logged at `INFO` level during the scan and attached to `ScanResult` for programmatic use. By default they do not appear in any output format. With the opt-in `--timing` flag, `--format result-json` gains a top-level `timing` block and the terminal prints a timing table; `--format json` and `--format sarif` never include timing under any circumstances. No plugin implementation is required to support timing — measurement happens at the orchestration boundary in `Scanner._run_plugins`. An optional per-plugin sub-timing interface is explicitly deferred (see design Decision 8 in `openspec/changes/archive/2026-06-08-perf-read-alloc-timing/design.md`).

`plugins_ran` lists the names of all plugins that executed during the scan, in execution order. `plugins_skipped` carries a `PluginSkip` entry for each detection layer that did not run:

```python
@dataclass(frozen=True)
class PluginSkip:
    name: str    # Plugin name
    reason: str  # One of: "cli_flag", "config", "unknown"
```

| `reason` | Meaning |
|---|---|
| `"cli_flag"` | Plugin was removed from the active set by `--disable-plugin` |
| `"config"` | Plugin is default-enabled but absent from `plugins_enabled` in configuration |
| `"unknown"` | Plugin expected to register but missing from the registry — either a name in the enabled set with no match (e.g. a typo), or a plugin module that raised on import, in which case `name` is the module's filename |

Only **default-enabled** plugins that did not run appear in `plugins_skipped` — with one exception: a plugin module that fails to import is recorded regardless of `plugins_enabled`, because a failed import never reaches the code that would tell the registry its intended `default_enabled` value, so it cannot be dismissed as a normal opt-in absence. Aside from that case, opt-in plugins (`default_enabled=False`) that were simply never enabled are not listed — their absence is expected, not a degradation signal.

Both `plugins_ran` and `plugins_skipped` default to empty lists so existing `ScanResult` constructors remain valid. They are **diagnostic only**: they MUST NOT affect TLP level, `active_findings`, `allowed_findings`, or the process exit code. The same contract applies to `timings`.

`plugin_errors` closes the gap `plugins_skipped` cannot cover: a plugin that raised mid-scan was invoked (it belongs in `plugins_ran`, not `plugins_skipped`) but contributed no findings for that run — its cache hits are discarded along with its fresh results. Without this field, a plugin that crashed after starting is indistinguishable from one that ran cleanly and found nothing, which is exactly the failure mode that makes stale-entry detection unsafe (see the `cleanup-stale-requires-trustworthy-scan` rule; see "When stale removal is skipped" in User Manual §10). Each entry is a `PluginError`:

```python
@dataclass(frozen=True)
class PluginError:
    name: str     # Plugin name
    message: str  # The exception rendered as text
```

`plugin_errors` defaults to an empty list and never affects classification, under the same contract as `timings` and `plugins_skipped` — but unlike `timings`, it is not purely internal: the `scan` command surfaces it to the user via a stderr warning line and the `plugin_errors` field in `--format result-json` (see "Result JSON Schema" below), mirroring how `plugins_skipped` is already reported.

`pre_dedup_findings` holds the findings as the plugins produced them, before cross-plugin deduplication and confidence filtering — the set that still contains every plugin's `rule_id` for a value two plugins both reported, before deduplication keeps only the highest-confidence one and discards the rest. It is populated only when the caller opts in (`Scanner(..., retain_pre_dedup=True)`); every other caller leaves it empty and carries no second copy of the finding set. `zeppelin clean` is the first consumer: it needs to know that a `rule_id` cross-plugin deduplication discarded is still present in the codebase, not stale. Diagnostic only, same contract as `timings`.

### Plugins

| Plugin | Type | Wraps | Categories | Status |
|--------|------|-------|------------|--------|
| `test_plugin` | Internal | N/A (generates synthetic findings) | All (for testing) | ✓ Phase 1 — disabled by default |
| `regex_pii` | Internal | Custom regex + checksums + `phonenumbers` | PII (structured: BSN, Steuer-ID, SSN, Nordic IDs, IBAN, email, phone) | ✓ Phase 2 — default-enabled |
| `gitleaks` | Wrapper | Gitleaks CLI | SECRET | ✓ Phase 2 — default-enabled, fails loud if binary absent |
| `infrastructure` | Internal | Custom regex patterns | INFRASTRUCTURE | ✓ Phase 3 — default-enabled |
| `presidio_pii` | Internal | Microsoft Presidio NER | PII (unstructured: person names via NER) | ✓ Phase 3 — default-enabled, fails loud if spaCy model absent |
| `secrets_regex` | Internal | Custom regex + structural validation | SECRET + INFRASTRUCTURE (dual findings for connection strings) | ✓ Phase 3.5.1 — default-enabled |
| `structured_pii` | Internal | Column-header/key classification via keyword registry | PII (names, addresses, DOB in CSV columns, JSON/YAML key-inferred) | ✓ Phase 3.5.4 — default-enabled |
| `credential_files` | Internal | Positional and structured credential file parsing | SECRET (passwords) + INFRASTRUCTURE (hosts/registries) | ✓ Phase 3.5.6 — default-enabled |
| `custom_rules` | Internal | User-defined TOML rules | CUSTOM | Backlog |
| `trufflehog` | Wrapper | TruffleHog CLI | SECRET | Phase 3+ |
| `llm_verify` | Internal | Ollama (optional) | PII (verification of borderline findings) | Phase 4 |

`regex_pii` handles structured PII using regex, checksums, and pip-installable libraries (`phonenumbers` for phone number validation). It has no external tooling dependencies — everything installs with the package itself. `presidio_pii` adds unstructured PII detection (person names) via NER. When a multi-word PERSON entity fails name validation, for example because a comment marker was tagged with it, the plugin reports the names inside it (spec `plugins-presidio-pii`, requirement `name-recovery`). Entities that pass validation are reported with their text unchanged. `presidio-analyzer` is a hard runtime dependency (no longer an opt-in extra), but a spaCy model must still be installed separately: `python -m spacy download en_core_web_lg`. A model is used only as an installed package: before the NLP engine is built the plugin checks that the model of every configured language is one, and a scan never downloads a model or loads one from a directory, whatever a configuration layer names. Init failures (missing model, invalid `languages` entry, broken NLP engine) are fatal under the strict-init policy: a configured plugin that cannot start raises `PluginInitError`, which the CLI translates into a non-zero exit. Silent degradation is rejected because a missed PII finding in a tool that signals AI-readiness can mean a data breach. Both plugins can coexist — the cross-plugin deduplication step handles overlap on email/phone.

`credential_files` parses positional and structured credential file formats that other plugins handle only with blanket file-type boosts. It currently supports three formats: `.pgpass` (PostgreSQL password file — colon-delimited, field 5 = password, field 1 = host), `.docker/config.json` (Docker registry auth blocks — base64 `user:password` in the `auth` field) and `.netrc` / `_netrc` / `.authinfo` (auto-login file — a token stream read in any line layout, the token after `password` = password, after `machine` = host). It emits `pgpass-password` (SECRET, 0.95 confidence), `pgpass-host` (INFRASTRUCTURE), `docker-auth-password` (SECRET, 0.90 confidence), `docker-auth-registry` (INFRASTRUCTURE), `netrc-password` (SECRET, 0.95 confidence), `netrc-account` (SECRET, 0.52 confidence — the format's "additional account password", rated so that it ends as a finding for review after the pipeline's boosts; not reported in `.authinfo`, where the token is a user name) and `netrc-host` (INFRASTRUCTURE). These findings are produced from structural parsing, not value-pattern matching — confidence reflects the format's unambiguity.

`secrets_regex` provides zero-dependency secret detection that **complements** (not replaces) `gitleaks`. It focuses on detectors where Zeppelin offers genuine differentiation over gitleaks' many prefix rules: full URI parsing for connection strings and for passwords in any other URL (`https://user:password@host`, Oracle JDBC), context-aware keyword + entropy detection, structural PEM validation, JWT header decoding, and a minimal prefix set (AWS AKIA, GitHub PATs). Connection strings emit **two findings per match**: a SECRET finding for the embedded password and an INFRASTRUCTURE finding for the host when the host is private, internal, or public. See "Dual-finding behavior" below.

`secrets_regex` and `gitleaks` are designed to coexist. The cross-plugin deduplication step handles any overlap (e.g., both detecting the same AWS AKIA key). Gitleaks is default-enabled and required — operators who do not want secret detection must disable it explicitly (`--disable-plugin gitleaks`), at which point `secrets_regex` alone provides baseline secret coverage.

**structured_pii column/key-inferred detection**: The `structured_pii` plugin detects PII in CSV, JSON, and YAML files using column headers and key names as the primary evidence. It fills the gap where `regex_pii` and `presidio_pii` cannot detect values like single-word names ("Jan", "de Vries"), street addresses ("Keizersgracht 123"), and dates of birth ("1990-05-15") that have no reliable regex pattern.

**CSV (column-inferred)**: The plugin classifies each CSV column header using the shared keyword registry (`src/zeppelin/keywords.py`), then generates findings only for PII subtypes that existing plugins miss: names, addresses, and DOB. Email, phone, national ID, and financial columns are skipped because `regex_pii` handles those. Rule IDs are `column-inferred-name`, `column-inferred-address`, and `column-inferred-dob`.

Confidence is based on header specificity:
- Specific name headers (`first_name`, `last_name`, `fname`, etc.): 0.70 (REVIEW)
- Ambiguous name header (`name`): 0.20 (SUPPRESSED — earns visibility through co-occurrence boosting)
- Address headers (`street`, `city`, `zip_code`, etc.): 0.60 (REVIEW)
- DOB headers (`date_of_birth`, `birthday`, etc.): 0.65 (REVIEW)

**JSON/YAML (key-inferred)**: The plugin walks every mapping at any depth in `.json`, `.yaml`, and `.yml` files. Each key is classified using the shared keyword registry. PII-classified keys (names, addresses, DOB) generate findings at the same confidence tiers as CSV. Rule IDs are `key-inferred-name`, `key-inferred-address`, and `key-inferred-dob` — distinct from the `column-inferred-*` IDs used for CSV.

**Sibling co-occurrence (JSON/YAML)**: Within a single JSON/YAML mapping, the count of PII-classified sibling keys is used to boost confidence. Each additional PII key in the same mapping adds `sibling_boost_per_key` (default: 0.05) to the finding's confidence, capped at `sibling_boost_cap` (default: 0.30). For example, a mapping with `first_name`, `last_name`, and `email` has two PII siblings relative to `first_name`, yielding a +0.10 boost. When sibling boosting is applied, `metadata["co_occurrence_applied"] = True` is set on the finding, which signals the pipeline co-occurrence boosting pass (Pass 2) to skip it — preventing double-counting. See `co_occurrence_applied` semantics below.

Both tabular arrays (lists of employee records) and nested config structures (deeply nested application settings) are supported.

**PII dataset flag**: When a CSV file has ≥3 PII-classified columns (including those handled by `regex_pii`), all findings in the file receive `metadata["pii_dataset"] = True`, displayed as `[pii-dataset]` in terminal output. This is informational — it does not change confidence or TLP.

**Shared keyword registry**: `src/zeppelin/keywords.py` is the single source of truth for field/column/key classification. It provides segment-based matching (for .env/JSON/YAML keys) and exact matching (for CSV headers), with camelCase header normalization (`firstName` → `first_name`). Both `format_parsers.py` (confidence adjustment) and `structured_pii` (detection) use the same registry, ensuring consistency.

**gitleaks placeholder suppression**: The gitleaks plugin suppresses findings whose matched value is a known placeholder (e.g., `REDACTED`, `CHANGEME`, `YOUR_PASSWORD_HERE`). These appear frequently in `.env.example` and template files — gitleaks flags them because they match password/secret patterns, but they carry zero risk. The matched value is stripped of surrounding quotes (`"`, `'`) and whitespace, then compared case-insensitively against a configurable list. The plugin returns such a finding with `suppress_placeholder_values: true` in its metadata, and the pipeline reports it as suppressed (see "Pipeline Flow"): it is counted, listed with `--show-suppressed`, and never active.

Built-in defaults: `REDACTED`, `CHANGEME`, `PLACEHOLDER`, `REPLACE_ME`, `YOUR_PASSWORD_HERE`, `TODO`, `FIXME`, `EXAMPLE`, `DUMMY`, `FAKE`, `TEST`, `SAMPLE`.

Configure via `suppress_placeholder_values` in `[plugins.gitleaks]`. When set, it **replaces** (not extends) the built-in defaults. Set to an empty list (`[]`) to disable placeholder suppression entirely.

**presidio_pii entity scope**: Only PERSON detection is enabled by default. LOCATION detection is available but disabled by default due to high false positive rates on code repositories (timezone strings, AWS regions, config values). Enable via `enabled_entities = ["PERSON", "LOCATION"]` in `.zeppelin.toml`.

**Dependency model**: Internal plugins may use any pip-installable Python library — these are standard dependencies declared in `pyproject.toml`. Wrapper plugins depend on external tools (separate binaries like gitleaks, trufflehog). External tools are auto-detected at runtime. A default-enabled wrapper plugin whose binary is absent raises `PluginInitError` and aborts the scan — silent skip is a contract violation because the user would see a clean result with a detection layer missing. To run without a wrapper plugin, disable it explicitly (`--disable-plugin gitleaks`) or install the binary.

### Dual-finding behavior (`secrets_regex`)

Connection strings (URI format, Oracle JDBC and ODBC/ADO.NET key-value format) and URLs of any other scheme that carry a password produce two independent findings from a single match:

1. **SECRET finding** — the embedded password (e.g., `rule_id: connection-string`, category SECRET, severity CRITICAL).
2. **INFRASTRUCTURE finding** — the host, when the host is classified as private (RFC 1918), internal (known organizational suffix), or public (routable). Private/internal hosts emit at 0.85–0.90 confidence; public hosts emit at 0.70 (REVIEW). Localhost, documentation IP ranges, and well-known DNS resolvers do not produce an INFRASTRUCTURE finding.

Neither finding stores the connection string in `metadata`. The SECRET finding stores nothing about the host: its metadata is the `scheme` (URI) or empty (ODBC). The INFRASTRUCTURE finding has the host as its match and stores the `scheme` and, when the host is certain, its `host_class` — no source URL, no port. The host is not certain when more than one `@` of the URL could end the userinfo, or an `@` occurs anywhere after the host — in the path or on the rest of the line — nor for an ODBC server value that is not a plain host. The finding is emitted either way; an uncertain host just gets no class. A URL whose scheme is not a database/service scheme reports its host only next to a password: a host finding for every `https://` link would be noise.

Both findings are emitted at the same line number and can be allow-listed independently. This is intentional: a password might be a placeholder (`${DB_PASSWORD}`) while the host is still a real internal address worth flagging — or vice versa. In gitleaks, this pattern is architecturally impossible because gitleaks operates on the whole match and produces a single finding.

### `net_classify` shared module

`src/zeppelin/net_classify.py` is a shared utility module used by both `infrastructure` and `secrets_regex` to make consistent host classification decisions. It provides:

| Function / class | Description |
|---|---|
| `classify_host(host) -> HostClass` | Primary entry point. Returns LOCALHOST, PRIVATE, INTERNAL, PUBLIC, or UNKNOWN. |
| `is_localhost(host)` | True for `localhost`, `localhost.localdomain`, `127.x.x.x`, `::1`, `0.0.0.0`. |
| `is_private_ip(ip_str)` | True for RFC 1918 addresses (10.x, 172.16-31.x, 192.168.x). Does not include loopback. |
| `is_excluded_ip(ip_str)` | True for loopback, link-local, broadcast, `0.0.0.0`, RFC 5737 documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24). |
| `is_well_known_public_ip(ip_str)` | True for well-known public DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9, etc.) — not org-specific infrastructure. |
| `is_multicast_or_reserved(ip_str)` | True for multicast (224.0.0.0/4) and reserved (240.0.0.0/4) ranges — not routable. |
| `is_internal_hostname(hostname)` | True if the hostname ends with `.internal`, `.local`, `.corp`, `.lan`, `.private`, `.intranet`, or `.svc.cluster.local`. |
| `HostClass` | StrEnum: `LOCALHOST`, `PRIVATE`, `INTERNAL`, `PUBLIC`, `UNKNOWN`. |

Classification decision order in `classify_host`: localhost check → IP path (excluded → private → public) → hostname path (internal suffix → public) → UNKNOWN for bare words with no dots.

Both `infrastructure` and `secrets_regex` import from this module to avoid logic duplication. Any update to host classification rules (e.g., adding a new internal suffix) takes effect in both plugins.

### `url_credentials` shared module

`src/zeppelin/url_credentials.py` decides where the userinfo of a URL ends. `secrets_regex` uses it to report the password and the host, and exposes `url_password_spans()` so that `regex_pii` does not report `password@host` as an e-mail address: up to the password that is reported, or up to the userinfo when none is. The e-mail detector has no parser and no placeholder rules of its own; it imports that function when it first needs it, because importing a plugin module registers the plugin.

A URL parser ends the authority at the first `/`, `?` or `#`, and a pattern ends a URL at the first quote, backtick, `<`, `>` or blank. A password may contain any of those unencoded. The module therefore takes the userinfo up to the last `@` that is followed by a host (a named host or IP literal before a bare word), follows a password across a character that ended the URL token when the next word leads to a host and no host with a path has been seen yet, keeps the earlier `@` as other readings so that a real password is reported whichever `@` was chosen, and reads an authority that is a plain `host[:port]` as having no userinfo, however many `@` its path or query holds. It never raises and runs in time linear in the text. The rules and their known limits are in the module docstring and in `openspec/specs/plugins-secrets-regex/spec.md` (`url-userinfo-parsing`, `oracle-jdbc-detection`).

| Function | Description |
|---|---|
| `parse_url(text, sep) -> UrlCredentials \| None` | The URL whose `://` is at index `sep`: extent, scheme, password and its position, host. |
| `parse_oracle(text, match) -> UrlCredentials \| None` | `jdbc:oracle:thin:user/password@target` at an `ORACLE_PREFIX` match. |
| `host_is_certain(text, url)` | Whether a host class may be recorded for the URL's host. |

### Scan Modes: Full, Diff, and Partial

Zeppelin operates in one of three scan modes, selected at invocation time. All three run the identical pipeline (plugins, deduplication, context adjustment, allow-list, classification) over whatever file set the mode resolves — the mode changes *what is scanned*, never *how*.

**Full scan** (default, `zeppelin scan` or `zeppelin scan .` from the repository root) — discovers and scans all files in the repository root (subject to exclude patterns). This is the only authoritative mode: it is the sole mode whose `result-json` payload can claim `scan_mode: "full"`, meaning the payload is an inventory of the whole repository it names. Full scans are used on push-to-main, scheduled runs, and any run that feeds the central dashboard.

**Diff scan** (`--changed-since <ref>`) — constrains the scan to whole files changed since a git base ref. Zeppelin computes `git merge-base <ref> HEAD` (merge-base / three-dot diff semantics) and runs `git diff --name-only --diff-filter=ACMRT` to enumerate Added, Copied, Modified, Renamed (new path), and Type-changed files; deleted files are skipped. Whole files are scanned end-to-end — not just the changed hunks — so context-aware detectors see each match in its full file context and pre-existing findings in a touched file are surfaced.

Diff mode is designed for PR workflows: it scans in time proportional to the PR's changed file set, not the entire repository.

**Important limitations of diff mode:**

- Diff mode is blind to unchanged files by construction. Secrets or PII in untouched files are not surfaced by the diff scan; they appear on the next full or scheduled scan.
- If the base ref cannot be resolved (the path is not a git repository, the ref is unknown, git is unavailable, or the checkout is too shallow to contain the merge-base), the CLI exits **255** with an actionable error — it never scans zero files and reports a false GREEN.
- The scan cache is forced off in diff mode (`cache_mode = "off"`, no read, no write). The win comes from scanning fewer files, not from caching.
- Diff mode requires the scan target to be a single repository-root path — not a single file, not a subdirectory, and not two or more paths.
- **Diff mode cannot see unchanged files; the full/scheduled scan is the safety net. Zeppelin is a classification signal for the dashboard — it is not a release gate.**

Configured and default exclude patterns apply to the changed-file set in diff mode: a changed file under an excluded path is not scanned.

**Zeppelin's own files are left out by content, not by name.** The default exclude globs name neither `.zeppelin-allow` nor `.zeppelin-cache.json`. After discovery (and on the changed-file set of a diff scan) `Scanner.scan` drops a file with one of those names only when `allowlist.is_allow_file` or `cache.is_cache_file` says its bytes are that file, and a cache only in the scan root, the one place a scan uses it; anything else with the name is scanned as ordinary content. Only files with these names are read for this, a named file is never dropped, and `use_default_excludes = false` switches the step off with the globs. History findings get the same treatment after the plugins ran: a finding with a `commit` in a file of one of these names (a cache only at the root) is dropped only when `gitutil.file_at_commit` returns bytes that are that file, and kept when the content cannot be read. Plugins need no change: working-tree findings follow `ScanContext.files`. `.zeppelin.toml` is not treated this way and is scanned in every directory.

**Symbolic links are never followed, in any mode.** Discovery checks each entry with `lstat` and keeps regular files only; `os.walk` already does not descend directory links. Diff mode applies the same check to each changed path and also drops a path whose parent resolves elsewhere (a symlinked directory). A named target or scan root is left out with a warning when it is a link to a file, or a link inside a project, or is reached through a link inside a project (`config.symlink_on_named_path`: a link whose directory is at or below one holding `.git`, `.zeppelin.toml` or `.zeppelin-allow`; the cache file does not count, since Zeppelin writes it itself; the path is walked one component and one link hop at a time). A link outside every project, such as `~/checkout`, is followed, so a symlinked checkout keeps working. The CLI applies the same rule to the PATH arguments of `scan`, `baseline`, `clean`, `interactive` and `ui` and exits 255 when none is left (2 would read as RED). `Scanner.scan()` itself raises `SymlinkRefusedError` (a `ValueError`, next to `TargetOutsideRootError`) for a refused scan root, or when every supplied target is refused, before any cache or plugin work; it never returns a GREEN result for a scan that did not run. The CLI turns it into exit 255, the terminal UI into an error notification. In a tree with no `.git` and no Zeppelin file at or above a link, such a link is not recognised as repository content. Every re-read of a scanned file after discovery (plugins via `fileutil.read_text`, cache file hashing, CSV column assignment, context adjustment, the inline-allow check, the TUI source view) goes through `fileutil`'s no-follow reader: `lstat` type check, `os.open` with `O_NOFOLLOW | O_NONBLOCK` where available, then an `fstat` type check, so a file swapped for a link or a FIFO after discovery is not read either. `O_NOFOLLOW` covers the last component only: a parent directory swapped for a link during the scan is not detected. The repository's own `.zeppelin.toml` and `.zeppelin-allow` (root and nested) are not read or written through a link either: `fileutil.read_regular` makes the same three checks and raises `SymlinkedFileError` (and, opening without blocking, an `OSError` for a FIFO, socket or directory with one of the names), which `config._load_toml_file` turns into a configuration error (exit 255) and `allowlist.read_allow_file` into "not an allow file" with a warning, and `fileutil.write_regular`, the one writer of both files (`baseline`, the TUI allow-list add, edit and remove, `clean`, the settings save), refuses a link and otherwise writes a temporary file in the same directory and renames it over the path, keeping the mode. A file with more than one hard link is written in place; git does not record hard links, so one in a checkout is the operator's. The files of the `--org-config` directory may be links: that path is the operator's own. A link to a file inside the repository loses nothing (the file is scanned under its real path); a link out of the repository, or to an excluded file such as `.git/config`, is the reason for the rule. Skipped links are logged at debug level (`Skipping symbolic link: <path>`). gitleaks does not follow links in directory mode unless `--follow-symlinks` is passed through `extra_args`, and its findings are trimmed to the scan's file set, which holds no links.

**Partial scan** covers three invocation shapes that all get the same `scan_mode: "partial"` label because none of them is an authoritative inventory of the repository, even though only the first changes *how* the scan runs:

- **Multi-path** (two or more `PATH` arguments) — `Scanner.scan()` takes an explicit `targets: list[Path] | None` parameter for this: a named regular file is added to the scan set with **no** exclude filtering (a human naming a path outranks a default-scope glob — dropping it would scan zero files and report a false GREEN), and a named directory is walked with exclude patterns applied exactly like a full scan. The scan set is `sorted(named_files | walked_files)`, so overlap, duplicates, and argument order all resolve for free.
- **Single-file scan** (`zeppelin scan app.py`) — unchanged single-file mode, pre-dating this label: the scan root becomes the file's project root and the file set is that one file, with no exclude filtering.
- **Subdirectory scan** (`zeppelin scan src/` from a git repository whose root is above `src/`) — an ordinary full discovery walk, unchanged; only its scan_mode label and banner are new, because a walk of `src/` was never a whole-repository inventory either.

**Root resolution for two or more PATH arguments.** `resolve_scan_root()` (`src/zeppelin/config.py`, next to `find_project_root`) anchors each target (itself if a directory, else its parent) and walks every anchor up — inclusive of the anchor — for project markers. The two kinds of marker are **not** treated alike:

- **Declarative** (`.zeppelin.toml`, `.zeppelin-allow`) — authored, committed, and carrying project identity. These resolve the root: one shared declarative directory is the scan root, and disagreement is a refusal.
- **Derived** (`.zeppelin-cache.json`) — written by Zeppelin itself, recording only where some earlier scan was framed. It is consulted only when *no* anchor has a declarative root, and only frames the scan when *every* anchor walks up to the *same* cache directory. A cache root can never cause a refusal; disagreeing cache roots are ignored.

A derived artifact must not change how the next scan is framed. Treating the cache file as a declaration meant `zeppelin scan src/` (which plants `src/.zeppelin-cache.json`) made the following `zeppelin scan src/a.py README.md` refuse as "different Zeppelin projects" inside one repository — and deleting the cache file made the identical command work again. Keeping the cache file in the second pass rather than dropping it outright covers the opposite failure: in a repository whose only marker is a root cache file, `scan src/a.py src/b.py` would otherwise narrow to `src/` and plant a second cache file there. A cache root shared by every anchor is an ancestor-or-self of all of them, so honouring it can only widen the frame, never narrow it.

When neither pass yields a root, the root is the common ancestor of the anchors — git is deliberately not consulted to pick a root, only to detect a conflict between git working trees. **That git conflict check guards every root not resolved from a declaration** — the shared cache root as well as the common ancestor. Checking only the common ancestor would make the refusal depend on whether an earlier scan left a cache file above both anchors: two repositories under a `/parent` holding one would fuse into a single TLP verdict, with the cache file landing in a directory neither path named. `find_project_root()` keeps the full marker set including the cache file; a single-PATH invocation never calls `resolve_scan_root()`, so `zeppelin scan src/` still roots at `src/` exactly as before this helper existed (an accepted frame inconsistency with the two-or-more-argument case, since re-rooting it would relocate existing cache files for every subdirectory-scanning user). Targets that resolve to more than one declarative project root — or a marker-less git working tree that disagrees with another — are refused with a usage error (exit 255) naming the conflicting roots, never silently widened to an ancestor: an ancestor root would fuse two repositories into one TLP verdict, load both `.zeppelin-allow` files into one namespace, and write a cache file into a directory nobody named.

**Important limitations of partial mode:**

- Partial mode is blind to everything outside the named targets by construction, exactly like diff mode is blind to unchanged files — a GREEN result covers only what was named.
- The scan cache is **not** forced off (unlike diff mode): cache entries are keyed on `(file_content_sha256, plugin_version)`, so a partial-scope write can never poison a later full scan. Missing-file eviction is skipped in partial mode (see "Scan Cache" below), same as single-file and diff mode.
- **Partial mode cannot see anything outside the named targets; the full/scheduled scan is the safety net, same as diff mode.**

The terminal output shows a partial-scan banner before the findings table for every partial scan, stating how many files were scanned and how many paths were named:

```
Partial scan — 12 files scanned from 3 named paths; this is NOT a full-repo scan.
```

The `result-json` payload includes a top-level `scan_mode` field (`"full"`, `"diff"`, or `"partial"`) on every run — see the Result JSON Schema table below for the exact rule. The banner and `scan_mode` are computed from the same predicate in the CLI, so a human reading a CI log and a consumer reading the `result-json` artifact for the same invocation are always told the same thing. The reusable `scan.yml` workflow always scans the checkout root with no `PATH` argument and skips the result-artifact upload for PR diff runs, so the central dashboard only ever sees `scan_mode: "full"`.

### Pipeline Flow

```
[Plugins run sequentially]               (parallel execution is a future optimization)
  regex_pii, gitleaks, infrastructure, presidio_pii, secrets_regex, structured_pii, credential_files
         |
         v
[Unified findings collected]
         |
         v
[Suppression-list separation]    Findings a plugin marked as suppressed by one of its suppression
                                 lists leave here and join the suppressed findings at the end
         |
         v
[Deduplication (by finding id)]  Remove exact duplicates from overlapping plugins
         |
         v
[CSV column assignment]          Assign csv_column_index to findings in CSV files
         |
         v
[Cross-plugin deduplication]     Same (file, line, match, csv_column) → keep highest confidence (never hiding a RED finding)
         |
         v
[Context-aware confidence]       Four passes: structured lowering → file-type adjustment →
                                 co-occurrence boosting → test context flagging
                                 (see "Context Adjustment" below)
         |
         v
[Allow-list check]               Match against .zeppelin-allow files + inline comments + baseline
         |
         v
[Confidence threshold]           Apply confidence-based classification rules
         |
         v
[TLP classification]             Determine GREEN / AMBER / RED
         |
         v
[Report generation]              Terminal, JSON, SARIF
```

### JSON Output Schema (`--format json`)

`--format json` produces a machine-readable full-detail report including all finding objects and aggregation summaries. Use this format for scripted analysis, dashboards, or downstream tooling that needs the raw findings.

#### Base structure

```json
{
  "tlp_level": "amber",
  "counts": {
    "total": 49,
    "active": 35,
    "active_by_trust": { "confirmed": 20, "review": 10, "low": 5 },
    "allowed": 7,
    "suppressed": 5
  },
  "counts_by_category": {
    "active":     { "SECRET": 10, "PII": 15, "INFRASTRUCTURE": 10, "CUSTOM": 0 },
    "allowed":    { "SECRET": 5,  "PII": 2,  "INFRASTRUCTURE": 0,  "CUSTOM": 0 },
    "suppressed": { "SECRET": 2,  "PII": 3,  "INFRASTRUCTURE": 0,  "CUSTOM": 0 }
  },
  "counts_by_rule": {
    "active":     { "PASSWORD_IN_ENV": 8, "AWS_ACCESS_KEY": 6, "EMAIL_ADDRESS": 5 },
    "allowed":    { "AWS_ACCOUNT_ID": 5, "INTERNAL_IP": 2 },
    "suppressed": { "POSSIBLE_SECRET": 3, "EMAIL_ADDRESS": 2 }
  },
  "findings": [ ... ]
}
```

#### `counts`

| Field | Description |
|---|---|
| `counts.total` | Total findings (active + allowed; excludes suppressed) |
| `counts.active` | Rollup count of non-allowed, non-suppressed findings |
| `counts.active_by_trust` | Trust-level breakdown of `active` — always present, sub-keys always present even when zero |
| `counts.active_by_trust.confirmed` | Active findings at CONFIRMED trust level |
| `counts.active_by_trust.review` | Active findings at REVIEW trust level |
| `counts.active_by_trust.low` | Active findings at LOW trust level |
| `counts.allowed` | Allow-listed findings |
| `counts.suppressed` | Findings below the confidence threshold, and findings a plugin's suppression list set aside (not classified) |

The invariant `counts.active == counts.active_by_trust.confirmed + counts.active_by_trust.review + counts.active_by_trust.low` always holds.

`counts.active` is a rollup total; the TLP verdict lives in the top-level `tlp_level` field. A scan can be GREEN with `counts.active > 0` when all active findings are `LOW`-trust — LOW findings are reported but do not affect classification.

`counts_by_category` and `counts_by_rule` expose only `active`, `allowed`, and `suppressed` sub-objects. The trust breakdown is not propagated to those blocks.

#### `counts_by_category`

| Field | Description |
|---|---|
| `counts_by_category.active` | Finding counts from `active_findings` (not allow-listed), broken down by category |
| `counts_by_category.allowed` | Finding counts from `allowed_findings` (allow-listed), broken down by category |
| `counts_by_category.suppressed` | Finding counts from `suppressed` (below the confidence threshold, or set aside by a suppression list), broken down by category |

All three sub-objects always include all four category keys (`SECRET`, `PII`, `INFRASTRUCTURE`, `CUSTOM`) with zero values when no findings of that category were found. This makes the field stable for consumers that rely on fixed keys.

#### `counts_by_rule`

| Field | Description |
|---|---|
| `counts_by_rule.active` | Finding counts from `active_findings` keyed by `rule_id`, sorted by count descending (alphabetical tie-break) |
| `counts_by_rule.allowed` | Finding counts from `allowed_findings` keyed by `rule_id`, sorted by count descending (alphabetical tie-break) |
| `counts_by_rule.suppressed` | Finding counts from `suppressed` keyed by `rule_id`, sorted by count descending (alphabetical tie-break) |

Only rules with at least one finding appear in each sub-object (no zero-count entries).

#### `--group-by` flag

Pass `--group-by rule` or `--group-by category` to restructure the `findings` value from a flat array to a three-bucket object.

With `--group-by rule`:

```json
{
  "findings": {
    "active": {
      "PASSWORD_IN_ENV": [
        { "rule_id": "PASSWORD_IN_ENV", "category": "secret", ... },
        { "rule_id": "PASSWORD_IN_ENV", "category": "secret", ... }
      ],
      "AWS_ACCESS_KEY": [
        { "rule_id": "AWS_ACCESS_KEY", "category": "secret", ... }
      ]
    },
    "allowed": {
      "AWS_ACCOUNT_ID": [ { "rule_id": "AWS_ACCOUNT_ID", ... } ]
    },
    "suppressed": {
      "POSSIBLE_SECRET": [ { "rule_id": "POSSIBLE_SECRET", ... } ]
    }
  }
}
```

Each bucket is a dict keyed by `rule_id`. Within `active`, keys follow `counts_by_rule.active` order (count descending, alphabetical tie-break). The same ordering applies to the `allowed` and `suppressed` buckets — each uses its own `counts_by_rule` sub-object (count descending, alphabetical tie-break). Active, allowed, and suppressed findings are strictly separated — no finding appears in more than one bucket. Suppressed findings are always included in the `suppressed` bucket regardless of `--show-suppressed`.

With `--group-by category`:

```json
{
  "findings": {
    "active": {
      "SECRET": [ { "rule_id": "PASSWORD_IN_ENV", ... } ],
      "PII":    [ { "rule_id": "EMAIL_ADDRESS", ... }, { "rule_id": "bsn", ... } ]
    },
    "allowed": {
      "SECRET": [ { "rule_id": "AWS_ACCOUNT_ID", ... } ]
    },
    "suppressed": {
      "PII": [ { "rule_id": "POSSIBLE_NAME", ... } ]
    }
  }
}
```

Each bucket is a dict keyed by uppercase category name in canonical order: `SECRET` → `PII` → `INFRASTRUCTURE` → `CUSTOM`. Only populated categories appear within each bucket. Active, allowed, and suppressed findings are strictly separated.

`--group-by` has no effect outside `--format json` — a warning is written to stderr and the scan proceeds normally.

#### Finding objects: what is never printed

A finding object carries `match_redacted` and `match_length`, never its own match. `match_redacted` is one asterisk per hidden character after a visible prefix that `mask_match()` in `zeppelin.models` decides, for every surface (`Finding.redacted_match()`, `zeppelin.redaction.mask()` for log lines, `redact_match()` for allow entries): none for a finding whose natural TLP level is RED, for any finding the scanner flags as a possible piece of one (`mark_secret_lines()`: on the same line, or with the same text under another line number, since a detector can report a piece of a password under another category, a finding has no column to compare, and plugins do not number lines alike), and for text that is not a finding's match (an allow entry, a candidate in a log line); otherwise a quarter of the match, at most four characters, and none where that is a single character. Its `description` and `metadata` are the report projection described under [Public Metadata Keys](#public-metadata-keys), not the raw fields: a metadata entry the producing plugin has not declared public is emitted as `"[redacted-key-N]": "[redacted]"`, and declared values and the description have the finding's own match and any URL credentials masked. A credential finding carries no host: the host a credential belongs to is reported by its INFRASTRUCTURE sibling, masked (see Public Metadata Keys). The same projection feeds SARIF (`message.text`, `shortDescription.text`) and the TUI inspector. Logs follow the same rule at every level: a plugin logs a candidate as asterisks only, and the warning for a record from an external tool that cannot be converted contains no value taken from that record.

Three artefacts are outside this guarantee, by design: the scan cache (it stores raw matches to replay them — see [Scan Cache](#scan-cache)), `.zeppelin-allow` entries (they identify a finding by its match), and the text of an exception raised by a plugin, which reaches the log and the crash report as written.

### Result JSON Schema

When running in a CI/CD pipeline configured for central scan management, Zeppelin produces a result JSON summarising the scan at repository level. It contains no finding-level detail — findings may contain sensitive matched values, and this payload is retained as a CI artifact and aggregated across repositories. Teams drill into findings via `zeppelin interactive` in the repo.

The payload has two destinations and identical content in both: `--format result-json` writes it to stdout, and `--summary-json-out PATH` writes it to a file while `--format` continues to render to stdout. CI uses the latter, so one invocation both logs the masked findings table and produces the artifact. The "no finding-level detail" invariant is a property of the payload, not of the destination: the file carries no matched value, file path or line number even when stdout is rendering full finding detail. Both destinations serialise a single payload built once per scan, so they cannot disagree — including on `scanned_at`.

A destination that cannot be written is fatal (exit 255, outside the TLP range), because a missing summary is indistinguishable from an unscanned repository to the collection workflow.

```json
{
  "schema_version": 1,
  "repo": "example-org/repo-a",
  "ref": "main",
  "sha": "abc1234",
  "scanned_at": "2026-04-15T14:30:00Z",
  "classification": "AMBER",
  "zeppelin_version": "0.8.0",
  "org_config_loaded": true,
  "org_config_ref": "def5678",
  "plugins_enabled": ["regex_pii", "gitleaks", "infrastructure", "secrets_regex"],
  "plugin_versions": {
    "regex_pii": "2.1.0",
    "gitleaks": "1.3.0",
    "infrastructure": "1.0.0",
    "secrets_regex": "1.2.0"
  },
  "plugins_skipped": [
    {"name": "presidio_pii", "reason": "cli_flag"}
  ],
  "plugin_errors": [],
  "scan_mode": "full",
  "summary": {
    "total_findings": 42,
    "confirmed": 5,
    "review": 12,
    "low": 20,
    "suppressed": 5,
    "allowed": 15,
    "allowed_by_org": 8,
    "allowed_by_repo": 7
  },
  "by_category": {
    "SECRET": 0,
    "PII": 3,
    "INFRASTRUCTURE": 14,
    "CUSTOM": 0
  },
  "scan_coverage": {
    "files_not_read": {
      "total": 3,
      "by_reason": {"binary": 2, "too_large": 1, "unreadable": 0}
    },
    "narrowed_by_repo_config": {
      "narrowed": true,
      "files_excluded": 12,
      "plugins_disabled": ["gitleaks"],
      "detectors_disabled": {"regex_pii": ["personnummer", "foedselsnummer"]},
      "findings_suppressed": 1,
      "options": [
        {"option": "exclude_paths", "change": "added"},
        {"option": "plugins.enabled", "change": "removed"},
        {"option": "thresholds.medium", "change": "raised"},
        {"option": "plugins.regex_pii.enabled_detectors", "change": "removed"},
        {"option": "plugins.structured_pii.false_positive_hints", "change": "added"}
      ]
    }
  }
}
```

| Field | Description |
|---|---|
| `schema_version` | Integer — always `1` for this format version |
| `repo` | GitHub repository in `owner/repo` format |
| `ref` | Git ref that was scanned (e.g. `main`) |
| `sha` | Full commit SHA of the scanned HEAD |
| `scanned_at` | ISO 8601 UTC timestamp when the scan completed |
| `classification` | TLP result: `"GREEN"`, `"AMBER"`, or `"RED"` |
| `zeppelin_version` | Zeppelin version string |
| `org_config_loaded` | `true` if org config was loaded from `--org-config`; `false` if unavailable or not provided |
| `org_config_ref` | Commit SHA of the org config directory at scan time when it lives inside a git repo; `null` when unavailable or `org_config_loaded` is `false` |
| `plugins_enabled` | List of plugin names that actually ran (sourced from `ScanResult.plugins_ran`) |
| `plugin_versions` | Map of plugin name → version string for plugins that ran (sourced from `ScanResult.plugins_ran`) |
| `plugins_skipped` | Array of `{"name": <str>, "reason": <code>}` objects — always present, `[]` when nothing was skipped. Reason codes: `"cli_flag"` (removed by `--disable-plugin`), `"config"` (absent from `plugins_enabled` in configuration), `"unknown"` (expected to register but missing from the registry — a typo'd name or a module that failed to import). This field is additive: `schema_version` stays `1`. |
| `plugin_errors` | Array of `{"name": <str>}` objects — always present, `[]` when no plugin raised. One entry per plugin that raised a non-fatal exception during the scan (see `PluginError`). Name only, never the exception message — it is free-form text that can embed a file path or config value. This field is additive: `schema_version` stays `1`. |
| `scan_mode` | Always present. Means, and only means, repository coverage: `"full"` — a full walk whose scan root is the repository root, or one where no git repository could be identified for the scan root (so there is no repository claim to falsify). `"diff"` — the scan was constrained by `--changed-since`. `"partial"` — the scanned file set was supplied explicitly (two or more `PATH` arguments, or a single-file scan) or the scan was a full walk whose scan root lies below the repository root. A single-file scan and a subdirectory scan used to report `"full"`; both now report `"partial"`, correcting a false inventory claim — see "Scan Modes" above. This field is additive: `schema_version` stays `1`. |
| `base_ref` | Present only in diff mode (`scan_mode == "diff"`). The git ref passed to `--changed-since`. Absent (or `null`) in full and partial scans. |
| `summary.total_findings` | Total findings before allow-list (active + allowed) |
| `summary.confirmed` / `review` / `low` / `suppressed` | Active findings by trust level |
| `summary.allowed` | Findings suppressed by any allow-list source |
| `summary.allowed_by_org` | Subset of `allowed` matched by org-level allow entries (`AllowSource.ORG_FILE`) |
| `summary.allowed_by_repo` | Subset of `allowed` matched by any non-org source — repo `.zeppelin-allow` entries (`AllowSource.FILE`) or inline comments (`AllowSource.INLINE`). Includes repo `.zeppelin-allow` entries **and** inline comments — effectively, every allow source that isn't `ORG_FILE`. |
| `by_category` | Active finding counts by category (`SECRET`, `PII`, `INFRASTRUCTURE`, `CUSTOM`) |
| `scan_coverage.files_not_read` | Always present. `total` and `by_reason` (`binary`, `too_large`, `unreadable`, all three always present): the files at least one plugin that ran did not read (see "Reading files" below). Counts only, never a file name. This field is additive: `schema_version` stays `1`. `scan_coverage` is an object so that other statements about what a scan covered can be added next to `files_not_read`. |
| `scan_coverage.narrowed_by_repo_config` | Always present. What the repository's own `.zeppelin.toml` narrowed in this scan, compared with what it inherits (see "Scan narrowing" below): `narrowed` (`true` exactly when `options` is not empty), `files_excluded`, `plugins_disabled`, `detectors_disabled` (plugin name → detector names), `findings_suppressed`, and `options`, a list of `{"option": <path in the file>, "change": <code>}` with the codes `raised`, `lowered`, `added`, `removed`, `enabled`, `disabled`, `changed`. Zeppelin's own names and counts only: never an exclude pattern, a hint, a number or another value from the repository's file. This member is additive: `schema_version` stays `1`. |

The `allowed_by_org` / `allowed_by_repo` split makes org-level suppression visible — central dashboards show when org-wide allow entries are doing most of the suppression work, which may indicate org-config drift or overly broad suppressions.

`plugins_skipped` and `plugin_errors` do not affect TLP classification, `summary` counts, or the process exit code. When `plugins_skipped` is non-empty, the CLI writes a warning line to stderr; when `plugin_errors` is non-empty, it writes a second, independent warning line — both can appear in the same run (see "Skipped-plugins warning" in the CLI section).

### Reading files

The built-in content plugins read a file through `fileutil.read_text(path, max_size=...)`, which returns the text or `None`. It decides text or binary from the head of the file, by the first rule that applies:

1. A byte order mark for UTF-32, UTF-16 or UTF-8: text in that encoding (UTF-32 is tested before UTF-16, whose little-endian mark it starts with).
2. The first 8192 bytes have the UTF-16 shape: UTF-16 in that byte order. A byte order has the shape when the bytes decode in it without error, the text has no control character other than tab, line feed, form feed and carriage return, and more characters are below U+0100 than are made of two printable ASCII bytes (what 8-bit text looks like read as UTF-16). When both orders qualify, the one with more U+0020, U+0009, U+000A and U+000D wins, then the one with more characters below U+0100; a full tie is not UTF-16.
3. No NUL among the first 512 bytes: UTF-8, whatever follows. Rules 4 and 5 only apply to a file that this one does not already make text, so NUL bytes beyond the first 512 never make a file binary. The price: UTF-16 prose without a mark, with no NUL among its first 512 bytes and too little ASCII in 8 KB for rule 2, is read as UTF-8 noise and not counted as not read.
4. At most 8 NUL bytes in the first 8192 bytes: UTF-8.
5. Otherwise binary: `None`, after reading at most those 8192 bytes.

Decoding uses `errors="replace"`, and every U+0000 in the result becomes a space. A line number or a match length that a plugin derives from the text therefore refers to decoded text. Every later re-read by line number decodes the same way: CSV column assignment and context adjustment call `read_text`, and the inline-allow check and the TUI source view call `fileutil.decode(data)`, which falls back to UTF-8 for content that rule 5 calls binary (gitleaks can report a finding there).

`read_text` also returns `None` for a file larger than `max_size` and for a file it cannot open. Inside `fileutil.record_unread()` it notes which of the three it was (`binary`, `too_large`, `unreadable`). `Scanner._run_plugins` wraps each `plugin.scan()` in that context manager and merges the notes into `ScanResult.files_not_read`: one `FileNotRead(path, reason, plugins)` per file that at least one plugin asked for and did not get, with the first of binary, too large, unreadable when plugins differ. A plugin that raised contributes no notes, as it contributes no findings. On a cache hit the plugin is not called, so the cache entry carries the reason (`not_read`; never `unreadable`, which is not a property of the hashed content). Plugin authors: read scanned files through `fileutil.read_text`, or the files your plugin skips are not reported. A wrapper that lets an external tool read the files (gitleaks) is outside this record.

The CLI prints `format_files_not_read()` above the TLP line (the list with `--verbose`) and adds `scan_coverage.files_not_read` to the JSON and result-json outputs and `scanCoverage.filesNotRead` to the SARIF run properties; the TUI results screen shows the same sentence. None of it affects the TLP level or the exit code.

### Scan narrowing

A repository's own `.zeppelin.toml` may reduce what a scan reports. That is allowed (the file is committed and reviewed), but a result has to show it, so every scan records what the repository layer narrowed.

**The configuration's record.** `load_config` keeps a copy of the inherited configuration (built-in defaults plus the org layer) before it applies the repository file, and afterwards stores `ZeppelinConfig.repo_narrowing`, a `RepoNarrowing` made by `repo_scan_narrowing(config, inherited)`. That function takes the repository's own values from `_config_to_toml_dict`, the comparison the settings save uses, and judges each against the inherited value with a direction table in `config.py`: `_PLUGIN_OPTION_NARROWS` per `(plugin, option)`, `_CONTEXT_ADJUSTMENT_NARROWS` and `_TOP_LEVEL_NARROWS`. A threshold narrows when raised, a size limit when lowered, a hint list when an entry is added, `enabled_detectors` when a detector is left out, and so on; an option without an entry is recorded as `changed` on any difference, and a test fails until a new built-in option has an entry. The record holds the repository's own exclude patterns, the plugins and detectors it switched off, and the other narrowing options by their TOML path. It is empty for a configuration built in code, is not touched by command-line overrides, and `save_repo_config` returns the record of the saved layer so the settings screen can keep the session's configuration current.

**The scan's record.** `Scanner.scan` turns it into `ScanResult.narrowing`, a `ScanNarrowing`: `files_excluded`, `plugins_disabled`, `detectors_disabled`, `findings_suppressed` and `options`. It leaves out what changed nothing in this scan: a plugin that ran after all (`--enable-plugin`), the options and detectors of a plugin that did not run, the `cache` option when no cache was read. `findings_suppressed` counts the findings suppressed by a suppression list that is among the options.

**Counting excluded files.** The scanner splits the exclude patterns into the repository's own and the rest (default excludes, org patterns, `--exclude`), by source and not by text: a pattern the repository copies from the defaults, or one repeated with `--exclude`, stays in the rest. A file counts when the full set excludes it and the rest does not: it would have been scanned without the repository's patterns. A real allow file or cache does not count, since a scan leaves it out for what it is; a path with one of those names is read to tell. Without own patterns discovery is unchanged. With them, a directory that only an own pattern wholly excludes is still pruned from the main walk, but its subtree is enumerated by `os.scandir` (no `stat`, no open) to count its regular files, and a directory inside it that the rest wholly excludes is not entered. `_OtherExcludes.may_match` keeps the per-file question cheap: a pattern can only match a path whose last segment matches the pattern's last segment that is not `**`, so one regular expression over the file name rules out almost every file before the full match. A `changed_files` scan matches each dropped path in full. `exclude_paths` is one of the options when a file counts, or when gitleaks scanned git history and the repository has a pattern that is not also in the rest: there the patterns filter findings that cannot be counted as files.

The CLI prints `format_narrowing()` above the files-not-read line (`narrowing_details()` with `--verbose`) and adds `narrowing_summary()` as `scan_coverage.narrowed_by_repo_config` to the JSON and result-json outputs and as `scanCoverage.narrowedByRepoConfig` to the SARIF run properties; the TUI results screen shows the same sentence. None of it affects the TLP level or the exit code, and none of it is a warning.

### Context Adjustment

After deduplication, the scanner applies a context-aware confidence adjustment pass before allow-list resolution. This is implemented in `src/zeppelin/context_adjustment.py` and runs four independent sub-passes in a fixed order:

```
Pass 1:   Structured context lowering (ARN patterns)
Pass 1.5: File-type context adjustment (.env, CSV, JSON/YAML, credential files)
Pass 2:   Co-occurrence boosting
Pass 3:   Test context flagging
```

**Pass 1 — Structured context lowering**

Reduces confidence for `hardcoded-secret` findings that appear inside known structured patterns where the keyword is not a secret. Currently handles one pattern: AWS ARNs (`arn:aws[...]:secret:...`). When the line containing a `hardcoded-secret` finding matches the ARN pattern, the confidence is multiplied by 0.5 (halved). This reflects the real-world false positive where the `secret` keyword is an ARN field separator, not a key-value operator.

Lowering only applies to `hardcoded-secret` findings — other detectors use structural validation (checksums, PEM markers, URI parsing) that is not susceptible to this class of false positive.

**Pass 1.5 — File-type context adjustment**

Boosts or lowers confidence based on structured file context. Implemented in `src/zeppelin/format_parsers.py` (parsing) and dispatched from `context_adjustment.py`. Five file types are handled:

**.env files** — a file is treated as .env when its filename is exactly `.env` or matches `.env.*` (e.g., `.env.local`, `.env.production`). Each `KEY=value` line is parsed and the key name is classified using segment-based keyword matching: the key is split on `_` into segments, and a keyword matches only if its segment sequence appears as a contiguous slice in the key's segments. This prevents false matches on compound words (`PASSPORT` does not match `PASS`; `GHOST_CONFIG` does not match `HOST`).

Key categories and boost values:

| Key category | Example keys | Boost for matching finding |
|---|---|---|
| SECRET | `PASSWORD`, `SECRET_KEY`, `API_KEY`, `DATABASE_URL`, `GITHUB_TOKEN`, `JWT_SECRET` | +0.10 (capped at 0.95) |
| INFRASTRUCTURE | `HOST`, `HOSTNAME`, `SERVER`, `ENDPOINT`, `AWS_ACCOUNT_ID`, `AWS_REGION` | +0.08 |
| PII | `EMAIL`, `PHONE`, `SSN`, `BSN`, `FIRST_NAME`, `USER_EMAIL` | +0.08 |

A finding is boosted only when its category matches the key's category. A key can match multiple categories independently (e.g., `DATABASE_URL` matches SECRET; `ADMIN_EMAIL` can match both PII and SECRET depending on the keyword lists).

**Credential files** — files with unambiguous filenames get a blanket category-appropriate boost for all findings, because the filename alone is sufficient context:

| Filename | Boost |
|---|---|
| `credentials`, `.credentials` | +0.10 for SECRET findings |
| `.htpasswd` | +0.10 for SECRET, +0.08 for PII |
| `.netrc`, `_netrc` | +0.10 for SECRET |
| `.pgpass` | +0.10 for SECRET, +0.08 for INFRASTRUCTURE |

**CSV files** — column headers are parsed from the first row (using `csv.Sniffer` for dialect detection, falling back to comma-delimited). Headers are normalized (strip whitespace, lowercase, spaces replaced with underscores) before classification. This means a header like `"First Name"` becomes `first_name` and matches the PII keyword list. Classification uses whole-header matching: `name` matches, `filename` does not.

PII header examples: `name`, `first_name`, `last_name`, `fname`, `lname`, `maiden_name`, `email`, `phone`, `mobile`, `ssn`, `bsn`, `cc_number`, `iban`, `date_of_birth`, `birthdate`, `national_id`, and multi-language equivalents (`naam`, `telefoon`, `geboortedatum`, `geburtsdatum`, etc.).

Business header examples: `order_id`, `transaction_id`, `amount`, `price`, `timestamp`, `status`, `product_id`, `sku`, `version`, `cc_type`, `gender`, `notes`, `description`.

**CSV column-aware dedup** — a pipeline step (`_assign_csv_columns`) runs before cross-plugin dedup to assign a `csv_column_index` to each finding in CSV files. The cross-plugin dedup key is `(file_path, line_number, match, csv_column_index)`, grouping by the matched text rather than by category. This means different PII types on the same line (e.g., a BSN, an IBAN, and an email in a SQL INSERT) each survive as distinct findings — only exact duplicate matches from overlapping plugins are collapsed. Non-CSV files are unaffected (`csv_column_index` is `None`).

Both dedup passes keep the highest-confidence finding of a group, but a finding never hides one of a higher natural TLP level. In the cross-plugin pass, when a non-secret outranks a secret, the best RED finding is kept beside it; in the exact-id pass exactly one finding survives per id, the RED one if there is one (a shared id means a shared rule_id, which real plugins report under one category only). No real file produces a mixed-level group today (none in either corpus, uncached, cached or partly cached); the rule is defence in depth against a forged cache entry. It does not stop a forged *secret*: see the cache trust section.

**Multi-column match priority** — when a value appears in multiple CSV columns, the highest-impact column is used for adjustment: PII > business > unclassified. This prevents incorrect lowering when a value appears in both a PII column and a business column.

Confidence adjustment by column type:

| Column type | Adjustment | Applies to |
|---|---|---|
| PII column | Boost +0.08 | All PII `rule_id`s |
| Business column | Lower ×0.6 | Numeric-pattern `rule_id`s only (see below) |
| Unclassified column | No adjustment | — |

The lowering factor ×0.6 was chosen so that even the weakest validated match (CPR date-only at 0.75) stays above the suppression threshold after lowering (0.75 × 0.6 = 0.45, trust level LOW), while pushing checksum-validated matches like BSN (0.95 → 0.57) from CONFIRMED to LOW — reported for review but not blocking the pipeline.

Rule IDs subject to business-column lowering (susceptible to numeric false positives in tabular data):

```
bsn, steuer_id, personnummer, foedselsnummer, cpr, ssn, phone, aws-account-id
```

Rule IDs NOT lowered (structural validation makes them reliable regardless of column):

```
iban, email
```

If the first row of the CSV is all-numeric or the file is empty, no column-based adjustment is applied.

**JSON and YAML files** — for each finding in a `.json`, `.yaml`, or `.yml` file, the source line is checked for a recognizable key name using regex (not full structural parsing):

- JSON: `"key_name"\s*:` — a quoted key followed by a colon
- YAML: `key_name\s*:` — an unquoted or quoted key at the start of meaningful content

The key name is classified using the same segment-based keyword matching as .env files. Boost values are the same (+0.10 for SECRET keys, +0.08 for INFRASTRUCTURE or PII keys). Lowering is not applied in JSON/YAML — numeric false positives are less common in key-value formats than in tabular CSV data.

This does not handle minified JSON (safe default: no adjustment), YAML block scalars, or full key path traversal — those cases are deferred to future structural parsing work.

**INI and properties files** — files with extensions `.ini`, `.properties`, `.cfg`, `.conf`, and files named `.my.cnf` or `.pypirc` are parsed line-by-line for `key = value` or `key: value` pairs. Comments (`#`, `;`), section headers (`[...]`), and blank lines are skipped. The key name is normalized before classification: dots and hyphens are replaced with underscores, then the result is split on `_` for segment-based keyword matching. This means `spring.datasource.password` normalizes to `spring_datasource_password` and matches the `PASSWORD` keyword segment, and `smtp-password` normalizes to `smtp_password` and matches `PASSWORD`. Boost values are the same as .env files (+0.10 for SECRET keys, +0.08 for INFRASTRUCTURE or PII keys). `PWD` is included in the SECRET keyword list to handle ODBC-style `Pwd =` keys. The parser is maximally defensive — malformed or binary content skips without error.

**Pass 2 — Co-occurrence boosting**

Increases confidence when two findings with different `(category, rule_id)` pairs appear close together. Co-location is corroborating evidence: an email address on the same line as a BSN is more likely to be real PII than either alone.

| Distance | Boost |
|----------|-------|
| Same line (distance 0) | +0.08 |
| Adjacent line (distance ±1) | +0.06 |
| Nearby (distance ±2) | +0.04 |

Boosts are additive and capped at 0.95 (`boost_cap`). The cap limits how far a boost raises a confidence and never lowers one: a boosted confidence is `max(old, min(round(old + boost, 4), boost_cap))`, so a finding already at or above the cap keeps its confidence (only float noise below 1e-9 is rounded away). This holds for the file-type boosts as well. Only findings with a `line_number` participate. The same `(category, rule_id)` pair is counted at most once per finding, at its closest distance.

Co-occurrence boosting runs after file-type adjustment so that it operates on already-adjusted confidence values. A finding boosted by a `.env` key name participates in co-occurrence at its new (higher) confidence.

**Pass 3 — Test context flagging**

Sets `metadata["test_context"] = True` for findings whose `file_path` matches a test directory (`tests/`, `test/`, `testing/`, `fixtures/`, `mock/`, `mocks/`, `mocking/`, `testdata/`, `__tests__/`) or a test file naming convention:

- `test_*.py`, `*_test.py` — Python (pytest)
- `conftest.py` — pytest infrastructure (fixtures, hooks)
- `*_test.go` — Go
- `*.test.js`, `*.test.ts`, `*.test.tsx` — JavaScript/TypeScript (Jest)
- `*.spec.js`, `*.spec.ts`, `*.spec.tsx` — JavaScript/TypeScript (Jasmine/Mocha)
- `*Test.java`, `*Tests.java` — Java (JUnit)
- `test_*.rb` — Ruby (RSpec)
- `*_test.dart` — Dart/Flutter

This flag is **purely informational**. It does NOT change confidence or TLP classification. Real PII in test files is still a problem — the allow-list is the mechanism for handling it.

**Ordering rationale**

Structured lowering (Pass 1) runs first so that a finding corrected for a known false positive is not then inflated by file-type adjustment or co-occurrence boosting. File-type adjustment (Pass 1.5) runs before co-occurrence boosting (Pass 2) so that boosting operates on already-adjusted confidence values. Test context flagging (Pass 3) is orthogonal to confidence and runs last.

**`original_confidence` field**

When any adjustment changes a finding's confidence, the pre-adjustment (plugin-assigned) value is stored in `finding.original_confidence`. This field is `None` for unadjusted findings. It appears in JSON output and verbose terminal output so the adjustment is always transparent. `original_confidence` is never cached — it is recomputed on every run.

**`metadata["co_occurrence_applied"]`**

The `co_occurrence_applied` flag on a finding's metadata means: "context was already used as primary evidence — skip file-type and co-occurrence boosts to avoid double-counting." When this flag is set, the three consumers in `context_adjustment.py` skip their respective boosts for that finding:

- **Pass 1.5 CSV handler** — skips the PII column header boost.
- **Pass 1.5 JSON/YAML handler** — skips the key-name boost (e.g., `name:` on the same line).
- **Pass 2 co-occurrence boosting** — the finding does not receive a boost, but it still acts as a neighbour for other findings.

Two plugins set this flag:

- **`structured_pii`**: set when sibling key co-occurrence boosting is applied inside the plugin (JSON/YAML key-inferred findings where adjacent PII keys are already counted as evidence).
- **`presidio_pii`**: set when a PERSON finding is granted Tier 1 confidence because a context keyword (e.g., `name:`) appeared on the same line as the match. The plugin already incorporated that on-line keyword signal internally; the JSON/YAML file-type boost in `context_adjustment` would otherwise apply the same signal a second time.

The semantics are the same for both setters: the context evidence was already consumed by the plugin as primary evidence, and applying it again externally is double-counting.

**Pipeline position**

Context adjustment runs after cross-plugin deduplication (so boosting sees the final, merged finding set) and before allow-list resolution (so the allow-list operates on adjusted confidence values, and allow-listed findings still show their adjustment in reports).

## Scan Cache

Zeppelin caches scan results per file to avoid re-scanning files whose content has not changed. This is especially valuable for the `presidio_pii` plugin, where NER can take 20-30 seconds on medium repositories.

### How it works

The cache operates at the `(file, plugin)` level. Before invoking a plugin on a file, the scanner checks whether a cache entry exists for that `(file_path, plugin_name)` pair with a matching file hash and plugin version. If so, the cached findings are replayed instead of running the plugin. Files that have changed, and files that have never been scanned, are passed to the plugin normally.

**Cache key**: `(file_content_sha256, plugin_version)`. Both components must match for a cache hit. If the file content changes, or if the plugin version string changes, the entry is invalidated.

**What is cached**: Raw `Finding` objects as produced by the plugin, before allow-list resolution, and the reason the plugin could not read the file, if any (see "Reading files"). The allow-list is applied fresh on every run — to both cached and newly scanned findings. This means changing a `.zeppelin-allow` file takes effect immediately without invalidating the cache.

**Cache eviction**: At the end of each full scan, entries for files that no longer exist in the repository are removed automatically. Eviction is skipped whenever the scanned file set was supplied by the caller rather than produced by full discovery — single-file mode, diff mode, and partial (explicit-target) mode all share this rule, and it holds even when the named targets happen to include the scan root itself: the cache file is shared with full scans of the same root, and a caller-supplied set is never guaranteed to be the full repository inventory, so evicting from it would silently discard entries a later full scan still needs. A stale entry surviving one extra scan is cheap and self-correcting (it is keyed on file content hash and plugin version, so it can never be served for changed content); discarding a live one costs a full rescan.

### Cache modes

| Mode | Behaviour |
|------|-----------|
| `auto` | Load cache, use hits, write updated cache after scan. **Default.** |
| `read-only` | Load cache, use hits, but never write updates. |
| `off` | Ignore cache entirely — full scan on every run. |
| `refresh` | Load cache (to preserve entries outside the current scan scope), bypass every lookup (all files treated as misses and rescanned), write fresh results back. Recovery path for poisoned or stale entries. |

The mode is controlled by the `cache` setting in `.zeppelin.toml`, or by CLI flags at runtime. CLI flags take precedence over config.

`refresh` is an invocation-only mode — it is not a valid value for the `cache` config-file setting, which accepts only `"auto"`, `"read-only"`, and `"off"`. Persisting `refresh` in config would permanently defeat the cache; use the `--refresh-cache` CLI flag for one-shot recovery.

The key difference between `off` and `refresh`: `off` never writes the cache file, so it cannot fix poisoned entries — bad entries stay in the file and will be served again on the next `auto` scan. `refresh` reads the cache (preserving other entries), rescans everything in scope, and overwrites stale entries with fresh results.

### Plugin opt-out

Plugins that cannot be cached per-file (because they scan the whole repository in a single invocation) declare `supports_cache = False`. The `gitleaks` plugin uses this: Gitleaks runs against the repo root and cannot be split into per-file calls, so it always runs in full regardless of cache mode.

The scanner checks `supports_cache` via `getattr(plugin, "supports_cache", True)`, so any plugin that does not declare the attribute is assumed to support caching.

### Cache file

The cache is stored in `.zeppelin-cache.json` at the repository root. It is a JSON file with a version field (currently 3) and a nested structure of `file_path -> plugin_name -> {file_hash, plugin_version, config_hash, findings}`. A file with another version is discarded and rebuilt.

The `.zeppelin-cache.json` in the scan root is left out of the scan only when it is a valid cache: `cache.is_cache_file` says so when the bytes are UTF-8 JSON without a repeated key, the top level holds exactly `version` (the current integer) and `entries`, and every entry passes the loader's validation. `ScanCache.load` is built on the same `parse_cache_file`, so the scan never skips a file the loader would not accept in full; the loader stays tolerant and still loads the valid entries of a file with rejected ones, which the same run scans as content. Entry validation reads the plugin registry (declared public metadata keys), so both functions are called with the plugins of the scan registered. A file that is not a valid cache, or that is not in the scan root, is scanned as an ordinary file and reported once through `ScanResult.cache_file_errors`, with the reason (`cache.cache_file_problem`: older or newer cache format, not a Zeppelin cache, entries this version did not write; for a valid cache in another directory, that it is not at the scan root) and what happens next (the root cache is rewritten by a scan that writes the cache; otherwise delete it); `scan` and `baseline` print it as a `Warning:` line. The loader's own messages for it are at info level. A well-formed cache built by hand passes: `match` and the other strings of an entry are free text, and nothing short of a key outside the tree can tell it from a real cache.

**What a cached finding holds.** The raw `match` (finding ids, allow-list matching and TUI unmasking need it), the classification and location fields, and the description and metadata *as every report prints them* (`zeppelin.redaction`): undeclared metadata keys become `[redacted-key-N]` placeholders and the raw match is replaced by asterisks in the description. `context` is not stored. Replay is therefore indistinguishable in every output from a fresh scan, but the file still holds every finding's raw match, so it is written with mode `0600`.

**File safety.** The file lives in the scanned tree, so its path may be a planted symlink. It is read and written only relative to a descriptor of the scan root opened with `O_NOFOLLOW`; a cache path that is not a regular file is neither read nor written. A write goes to a new `0600` file in the same directory that gets the cache path's name only when complete, so a link at that path is replaced, never written through, also if it appears mid-scan. Where the file system supports it, the file is opened `O_TMPFILE` (unnamed) and linked in with `linkat(AT_SYMLINK_FOLLOW)` through `/proc/self/fd` (no privileges needed, unlike `AT_EMPTY_PATH`): directly to the cache name if none exists, otherwise to a unique temporary name that is renamed over it at once, so a killed scan leaves nothing. Elsewhere it is a named `O_CREAT | O_EXCL | O_NOFOLLOW` temporary file, removed on any exception; a hard kill can leave it behind as an ordinary file, which the next scan scans (fail safe). Temporary-file names are not excluded from scanning: a committed file with such a name is scanned like any other. Platforms without `dir_fd` support fall back to the same checks on paths.

**Trust.** The cache is untrusted input: anyone who can commit can write it. Loading rejects (and rescans the file of) any entry the scanner could not have written: a missing or extra field, a value of the wrong type, an unknown category or severity, a confidence outside 0–1 or not finite, a line number below 1, a finding whose `file_path` or `plugin` differs from the entry's key, or a description or metadata that is not a fixed point of the report projection. Any content of the file that cannot be parsed or validated (including nesting deep enough to exhaust the recursion limit) discards the entry or the whole cache, never the scan. What validation cannot catch is a well-formed entry that claims no findings, fewer findings, a lower confidence (within 0–1), or a different rule for a file: proving that wrong means rescanning, which is what the cache avoids. Plugins do not expose a reliable rule→category catalogue (`secrets_regex` declares `categories = [SECRET]` but also emits INFRASTRUCTURE host findings), so a replayed finding's category is not checked against its rule. Nor is a detector that never uses the cache (gitleaks) protected: a forged finding at the same place can absorb what it reports, for example a SECRET under a rule that an allow entry accepts. The cache is therefore trusted input: whoever can write it can change the result. Committing it is not recommended, and CI/CD and any run whose result is relied on use `--no-cache` (the composite action adds it for full scans).

### Plugin versioning and cache correctness

The cache uses the plugin's `version` string as part of the cache key. If detection logic changes without a version bump, stale cached findings will be silently replayed, hiding new detections or preserving old false positives.

**Plugin authors must bump `version` (following semver) whenever detection logic changes** — new rules, modified validation, confidence adjustments. Formatting and comment changes do not require a bump. See `CLAUDE.md` for the full convention.

### Scan timing

Scan timing is measured at the orchestration boundary in `Scanner._run_plugins` and requires no plugin participation — a plugin does not declare, implement, or opt into anything to be timed. Results are surfaced on `ScanResult.timings` (per-plugin seconds) and `ScanResult.total_seconds` (grand-total wall clock). There is no `scan_timings` plugin interface today; an optional per-plugin sub-timing interface is explicitly deferred until baseline data from real scans justifies its design (see design Decision 8 in `openspec/changes/archive/2026-06-08-perf-read-alloc-timing/design.md`).

## TLP Classification

Repositories are classified using a Traffic Light Protocol:

| Level | Meaning | Implication |
|-------|---------|-------------|
| **GREEN** | No findings (or all findings allow-listed with justification) | Safe for AI tooling with any LLM |
| **AMBER** | Findings detected, but no secrets / credentials or payment-card data | Restricted — e.g., EU-hosted tools only, or manual review required |
| **RED**   | Secrets / credentials, or payment & cardholder (PCI) data detected | No AI tooling until resolved and re-scanned |

### Default Classification Rules

The convention is intentionally narrow at the top end: only secrets and PCI data
escalate to RED. Everything else with findings is AMBER. Defaults are
configurable per project via configuration.

#### RED (any single finding triggers RED):

| Category | Default Trigger |
|----------|----------------|
| **Secrets / credentials** | 1 confirmed secret (API key, token, password, private key, certificate, connection string, OAuth secret) |
| **Payment & cardholder data (PCI)** | Credit card / cardholder PAN (`credit_card`, `creditcard`, `cc_number`, `cc_num`) — see "Known gap" below |

> **Known gap — PCI → RED branch is currently unreached.** The
> classification rule above is in place, but no production detector
> emits the PCI `rule_id`s today: `regex_pii` lacks a card detector and
> `structured_pii` skips the `financial` subtype. In practice every
> real-world scan resolves to GREEN or AMBER until a card detector —
> with checksum validation for PAN candidates — is built. When it
> merges, the same classification rule will produce RED with no further
> change here.

#### AMBER (triggers AMBER if there are findings and none are RED):

| Category | Default Trigger |
|----------|----------------|
| **PII (non-PCI)** | National IDs (BSN, SSN, Steuer-ID, personnummer), names, emails, phone numbers, addresses |
| **Infrastructure** | 1+ internal hostname, FQDN, private/public IP, CIDR range, env-specific URL, cloud resource ID, VPN config |
| **Customer-specific** | Customer-specific terminology, proprietary identifiers, customer-facing IPs and endpoints |

#### GREEN:

- No active findings (after allow-listing and confidence filtering)
- GREEN status is valid until the next scan

### Classification Edge Cases

- **Test fixtures with fake PII**: Allow-list with justification. Repo stays GREEN.
- **Example/placeholder values**: Allow-list with justification. Repo stays GREEN.
- **Mixed findings (RED + AMBER)**: Always the worst level. RED takes precedence.

> Git-history scanning is currently limited to the `gitleaks` plugin
> (enabled via `scan_history = true`), which surfaces *secret* findings
> from past commits. It is a second gitleaks run in addition to the
> working-tree run, never a replacement: uncommitted files stay covered.
> History findings carry `commit`, are filtered by the exclude patterns
> (not by whether the file still exists), are rebased onto the scan
> root, and are dropped when the working tree already reports the same
> rule and value in the same file. Only a root with no `.git` in it or
> any parent has no history; every git failure fails the scan. Inline
> allow comments and file-reading context adjustments never apply to a
> history finding. The other detectors (regex_pii, presidio_pii,
> structured_pii, infrastructure, secrets_regex) scan the current
> working tree only. PII / infrastructure findings that exist only in
> git history are therefore NOT detected — there is no separate
> classification rule for that case because the pipeline has nothing to
> classify.

### Confidence and Trust Levels

The confidence score (0.0-1.0) from each plugin answers one question: "How sure are we this match is actually the thing we think it is?" The scanner maps confidence to a **trust level** that controls whether the finding affects TLP classification:

| Confidence | Trust Level | Classification Behavior |
|-----------|-------------|------------------------|
| **>= 0.8 (high)** | CONFIRMED | Finding applies its natural TLP level. |
| **0.6 - 0.8 (medium)** | REVIEW | Finding applies its natural TLP level but is flagged for human review. |
| **0.4 - 0.6 (low)** | LOW | Reported but does NOT affect TLP classification. |
| **< 0.4** | SUPPRESSED | Hidden by default (shown with `--show-suppressed` flag). |

A finding that a plugin's suppression list set aside is SUPPRESSED whatever its confidence (see "Public Metadata Keys").

**Critical design rule**: confidence never changes a finding's TLP level. Category + rule_id determine TLP deterministically:
- SECRET → RED (always)
- PII with a PCI rule_id (`credit_card`, `creditcard`, `cc_number`, `cc_num`) → RED (always)
- All other PII (names, email, BSN, SSN, phone, IBAN, bank account, …), INFRASTRUCTURE, CUSTOM → AMBER (always)

A REVIEW-level SECRET is still RED — it is a *possible* RED that needs verification, not an AMBER. The trust level tells the human how much to trust the finding. The category tells them what the risk is.

The TUI's scan-results screen lets the user show or hide each trust level independently: keys `1` / `2` / `3` toggle the CONFIRMED / REVIEW / LOW facet of a per-trust-level view filter, and `l` is retained as an alias for the LOW facet. The `[tui] hide_low_trust` config setting seeds the LOW facet as hidden on mount. Findings with no classifiable trust level are never hidden by this filter, regardless of which facets are visible. The CLI exposes a related but independent filter via `--hide-low-trust` (setting `[tui] hide_low_trust` does not affect CLI output and vice versa). Both filters are purely a render concern and have no effect on `_classify`, the exit code, or any machine-readable output format.

All thresholds are configurable via `.zeppelin.toml`.

## Configuration

Zeppelin uses a layered configuration approach. Everything ships with sensible defaults — zero configuration is needed to get started.

### Configuration Hierarchy

```
Built-in defaults                         (hardcoded in Zeppelin)
  └── Org config (.zeppelin.toml)         (from --org-config directory, optional)
        └── Project config (.zeppelin.toml)  (checked into the repo)
              └── CLI flags               (override at runtime)
```

When `--org-config <path>` is provided, Zeppelin loads `.zeppelin.toml` from that directory as an additional layer between built-in defaults and the repo-level config. When `--org-config` is not provided, the system behaves identically to the two-layer merge (defaults → repo → CLI).

#### Merge semantics

| Config type | Merge behaviour |
|---|---|
| Scalars (`cache`, `scan_history`, `use_default_excludes`) | Later layer overrides entirely |
| `exclude_paths` | Additive — later layers append to earlier layers (org + repo both contribute) |
| `plugins_enabled` | Later layer replaces entirely (not merged) |
| Nested sections (`thresholds`, `context_adjustment`) | Field-level merge — later layer overrides individual fields, unset fields retain the previous layer's value |
| `plugin_configs` | One-level merge per plugin — later layer's keys override earlier layer's keys at the top level of each plugin dict; nested dicts within a plugin config are replaced, not recursively merged |
| `.zeppelin-allow` entries | **Union** — both org and repo entries apply; neither replaces the other |

**Exception — additive list fields in `[plugins.presidio_pii]` and `[plugins.structured_pii]`**

Four fields under `[plugins.presidio_pii]` use additive merge semantics instead of replace semantics: `technical_terms`, `technical_terms_exclude`, `false_positive_hints`, and `false_positive_hints_exclude`. The `false_positive_hints` field under `[plugins.structured_pii]` also uses additive merge semantics. All other list-valued plugin config keys (e.g., `enabled_entities`, `languages`) retain replace semantics.

For these four fields the effective set at scan time is:

```
effective = (shipped ∪ org ∪ repo) − exclude
```

Where `shipped` is the default value declared in the plugin's `ConfigOption`, `org` is what the org `.zeppelin.toml` adds, and `repo` is what the repo `.zeppelin.toml` adds. Both `technical_terms_exclude` and `false_positive_hints_exclude` also merge additively across layers — org and repo can each opt out of different defaults without conflict.

This means a repo config entry of `technical_terms = ["mytool"]` adds to, rather than replaces, the shipped defaults. Use `technical_terms_exclude = ["cloud"]` to remove a specific entry from the merged list.

**Top-level `false_positive_hints` shorthand**

For convenience, `false_positive_hints` may also be set at the top level of `.zeppelin.toml` (outside any `[plugins.xxx]` section). When present, the list is fanned out additively into both `presidio_pii` and `structured_pii` so callers do not need to duplicate the same list under each plugin section:

```toml
# Top-level shorthand — applied to both presidio_pii and structured_pii
false_positive_hints = ["acme", "exampleco"]

# Optional plugin-specific additions still work and merge additively
[plugins.presidio_pii]
false_positive_hints = ["presidio-only-term"]
```

With the example above, `presidio_pii` sees `["acme", "exampleco", "presidio-only-term"]` and `structured_pii` sees `["acme", "exampleco"]`. The top-level list participates in the same additive merge as `[plugins.presidio_pii] false_positive_hints` and `[plugins.structured_pii] false_positive_hints`, so org-level and repo-level lists combine cleanly across layers.

**`list_field_provenance`**

`ZeppelinConfig` carries a parallel provenance structure alongside `plugin_configs`:

```python
list_field_provenance: dict[tuple[str, str], dict[str, str]]
# keyed by (plugin_name, field_name) -> {term: layer}
# where layer is one of: "shipped", "org", "repo"
```

This tracks which config layer contributed each term to the four additive fields. It is used by the TUI settings screen to render the three-section editor for `technical_terms` (showing shipped defaults, org additions, and repo additions as distinct sections). The provenance map is never serialised to disk — it is recomputed on every `load_config` call and has no effect on the scanning pipeline.

**Example** — org sets `[thresholds] high = 0.9`, repo sets `[thresholds] low = 0.3`:

```
final: high=0.9 (from org), medium=0.6 (built-in default), low=0.3 (from repo)
```

**Example** — org sets `exclude_paths = ["**/pnpm-lock.yaml"]`, repo sets `exclude_paths = ["test/fixtures/**"]`:

```
final: exclude_paths = ["**/pnpm-lock.yaml", "test/fixtures/**"]  (org + repo combined)
```

**Example** — org sets `plugins_enabled = ["regex_pii", "gitleaks", "infrastructure"]`, repo sets `plugins_enabled = ["regex_pii", "gitleaks"]`:

```
final: plugins_enabled = ["regex_pii", "gitleaks"]  (repo replaces entirely)
```

**Example** — plugin config one-level merge — org sets `[plugins.gitleaks] binary = "/opt/acme/bin/gitleaks"` and `min_confidence = 0.2`, repo sets `[plugins.gitleaks] binary = "gitleaks"`:

```
final: gitleaks config = {binary: "gitleaks", min_confidence: 0.2}
```

**Trusted-layer-only options.** The repository `.zeppelin.toml` is part of the content being scanned, so whoever can commit writes it. Plugin options that choose a program Zeppelin runs or its arguments are listed in `config.TRUSTED_LAYER_ONLY_OPTIONS` (today `[plugins.gitleaks] binary` and `extra_args`). `load_config` raises `ZeppelinConfigError` when the repository file sets one; the org layer may, and the plugin reads an override from `ZEPPELIN_<PLUGIN>_<OPTION>` at scan time. The TUI settings screen shows these options read-only and never saves them. In the same spirit the gitleaks plugin applies none of gitleaks' own suppressions from the repository (`gitleaks:allow`, `.gitleaksignore`, `.gitleaks.toml`): it passes `--ignore-gitleaks-allow`, an empty `--gitleaks-ignore-path` and the built-in rules via `--config`, runs the history scan from an empty `--source` with `GIT_DIR` pointing at the repository, and when the scan root has a `.gitleaksignore`, walks the working tree through a randomly named symbolic link to the root (with a trailing separator, after a canary run proves this gitleaks follows it), so no line of the scan root's `.gitleaksignore`, which gitleaks always reads, can match; without links it scans the root directly and refuses a `.gitleaksignore` that contains the root path. `git`, for Zeppelin and for gitleaks, comes only from absolute `PATH` entries. Zeppelin's allow-list is the only suppression mechanism.

Scope: this closes the repository's influence on gitleaks itself, meaning which executable runs, its arguments, and gitleaks' own suppressions. Zeppelin's own repository layer is intended and unchanged: a repository can leave `gitleaks` out of `[plugins] enabled` (a warning names the plugins that did not run), exclude paths, and allow-list findings in `.zeppelin-allow` or inline. Those choices are in the repository's history and are meant to be peer reviewed; see "Way of working for teams" in [USERMANUAL.md](../USERMANUAL.md#way-of-working-for-teams).

**Example** — additive merge for presidio_pii — shipped defaults include `"cloud"`, org adds `["customercodename"]`, repo adds `["mytool"]`, repo excludes `["cloud"]`:

```
final technical_terms = (shipped ∪ {"customercodename"} ∪ {"mytool"}) − {"cloud"}
```

#### Error handling

- If `--org-config` points to a directory that does not contain `.zeppelin.toml`, the org layer is silently skipped.
- If the org `.zeppelin.toml` contains invalid TOML, a configuration error is raised with the file path.
- Anything at either layer's `.zeppelin.toml` path that cannot be read as a TOML file (no permission, a directory, a dangling symlink, bytes that are not UTF-8) is a configuration error naming the file, not a missing layer. The repository's `.zeppelin.toml` is read without following a link, so a symlink there, whatever it points to, is that error too; the org file may be a link. Any other `ValueError` / `TypeError` / `OverflowError` / `OSError` raised while a loaded file is applied is also turned into a configuration error, so loading never ends in a crash.
- Every layer (org and repo) is validated as it is loaded, before it is merged. Each recognised key must have its documented type: `exclude_paths`, `[plugins] enabled` and `false_positive_hints` are lists of strings, `scan_history`, `use_default_excludes` and the `[context_adjustment]` `*_enabled` keys are booleans, the `[thresholds]` and the other `[context_adjustment]` keys are numbers, `cache` is one of its three strings, and `[plugins]`, `[plugins.<name>]`, `[thresholds]`, `[context_adjustment]` and `[tui]` are tables. Values are never coerced: `"false"` is not a boolean and `"vendor/**"` is not a list (iterating it would yield one pattern per character).
- `[plugins.<name>]` options are checked against the plugin's `config_schema()`: the declared type (`int` rejects floats and booleans, `float` accepts integers), `min` / `max`, `choices` for `str`, and for `detectors` that every name is one of the plugin's detectors. A key the schema does not declare is an error in the repo layer, like an unknown `[tui]` key; in the org layer it is logged as a warning and dropped, because one org file is shared by repositories pinned to different Zeppelin versions. A plugin that is not registered (unknown name, or its module failed to import) or declares no schema is not checked. The gitleaks plugin's legacy `confidence` key is accepted as an alias of `min_confidence`.
- Numbers must be finite. Every numeric `[context_adjustment]` key (boosts, lowering factors, `boost_cap`) must lie in [0.0, 1.0].
- Unknown top-level keys and unknown keys in `[thresholds]` and `[context_adjustment]` are ignored.
- Each error is a `ZeppelinConfigError` naming the key and the file. The CLI reports it as `Configuration error: ...` on stderr and exits **255** — like a fatal plugin error, nothing was scanned, so no TLP exit code is emitted.

#### Saving from the TUI settings screen

The settings screen edits the merged configuration, but saving writes only the repository layer back to the repo `.zeppelin.toml`. The save is `save_repo_config(project_root, config, plugin_schemas, *, org_config_dir, original)` in `zeppelin.config`, next to the loader, and needs no Textual; the screen only checks the thresholds, calls it and shows the `RepoConfigSave` it returns. It compares against what the repository inherits — `load_inherited_config(org_config_dir)`, which is built-in defaults plus the org layer, without the repo file — and against the repo file as it is on disk, using the merge kind of each key:

- Overriding values (scalars, `thresholds`, `context_adjustment`, `plugins.enabled`, plugin options): a key the repo file sets is kept as long as the screen still holds the file's value, whatever it equals — an explicit repo value, even one equal to the built-in default, can be the only thing keeping an org value out. Otherwise a value is written only when it differs from the inherited value, so changing an override to the inherited value removes it and later org changes arrive. "All detectors" over an inherited restriction is written as the full detector list, and a file list containing every detector counts as "all", so it is kept.
- Additive lists (`exclude_paths` and the additive plugin fields above): only the entries the inherited layers do not contribute are written, plus entries the repo file already listed explicitly. Entries supplied by the repo's own top-level `false_positive_hints` shorthand are not copied into the plugin tables. An inherited entry cannot be removed from the repo file; the screen warns when one was deleted in an editor, and warns separately (naming the top-level key) for a hint that comes from the repo's own shorthand.

Keys the screen does not manage (`[tui]`, the `false_positive_hints` shorthand, unknown keys) are carried over unchanged. If the existing repo file cannot be read or parsed at save time, nothing is written. The new content is serialised before the file is touched and replaces it atomically (temporary file next to the real file, then rename). A file that is a symlink is refused and nothing is written through it (`fileutil.write_regular`), a read-only file is refused, and a hard-linked file is written in place so all its names stay in sync (if that write fails part-way, the old bytes are written back, best effort). A `None` option value is never written; the key is left out and the inherited value applies. As a result, an org change keeps reaching a repository after a TUI save, and saving the same state twice leaves the file unchanged. The written document keeps the key and table order of the existing file.

"Inherited" is what the session loaded (only the built-in defaults without `--org-config`), so the save reports in its notification each repo key it removed, saying the value is now inherited and, without an org layer, that an org configuration used elsewhere may set a different value. It also names added list entries it did not write because an inherited layer already provides them.

`presidio_pii.technical_terms` is the one additive list whose repository entries are edited apart from the merged list (the settings screen's "Your additions" section). `load_config` records them in `ZeppelinConfig.repo_list_entries`, including terms an inherited layer also lists. The merged list in `plugin_configs` stays the effective list; an edit replaces only the repository entries and rebuilds the merged list from the shipped and org entries plus those, and the save writes the repository entries from `repo_list_entries`.

Command-line flags are never saved. The interactive commands pass `--enable-plugin` / `--disable-plugin` to the app as a `CommandLineOverrides` object instead of applying them to the loaded configuration. The app keeps the file-derived configuration (`file_config`, what the settings screen edits and saves) apart from the effective one (`config`, `file_config` with the overrides applied to a copy, what scans use), and re-derives the effective one after each save, so the flags keep applying for the session. The screen marks plugins a flag switches for the session. A new configuration-changing command-line option of the interactive commands belongs in `CommandLineOverrides`, so it stays out of the saved file by construction.

### What's Configurable

| Setting | Scope | Example |
|---------|-------|---------|
| **Confidence thresholds** | Global | `[thresholds] high = 0.9` |
| **Enabled plugins** | Per project | `[plugins] enabled = ["regex_pii", "gitleaks", "infrastructure"]` |
| **Plugin-specific settings** | Per plugin | `[plugins.gitleaks] min_confidence = 0.2` |
| **TLP classification rules** | Per project | Override which categories trigger RED vs AMBER |
| **Excluded paths** | Per project / per run | `exclude_paths = ["test/fixtures/**"]` in `.zeppelin.toml`; `--exclude "build/**"` on the CLI (repeatable, additive) |
| **Custom rules** | Per project | Custom regex patterns with category/severity mappings |
| **Output format** | Per run | `--format json`, `--format sarif`, default terminal |
| **Plugin override (CLI)** | Per run | `--enable-plugin test_plugin`, `--disable-plugin gitleaks` |

### Example `.zeppelin.toml`

```toml
# Minimal config — most projects won't need more than this
exclude_paths = ["test/fixtures/**"]

[plugins]
enabled = ["regex_pii", "gitleaks", "infrastructure"]

# Override confidence thresholds (global, applied to all categories)
[thresholds]
high = 0.85
medium = 0.65

# Plugin-specific configuration
[plugins.gitleaks]
min_confidence = 0.2
# Suppress findings whose matched value is a known placeholder (case-insensitive,
# surrounding quotes/whitespace stripped). Replaces the built-in defaults.
# Set to [] to disable placeholder suppression entirely.
suppress_placeholder_values = ["REDACTED", "CHANGEME", "PLACEHOLDER", "TODO"]

[plugins.infrastructure]
# Custom internal domain patterns for this project
internal_domains = ["*.internal.example.com", "*.corp.example.com"]

# Interactive TUI preferences (read only by the TUI — no effect on zeppelin scan)
[tui]
hide_allowed_after_action = true  # hide accepted findings from table after allow-list action
hide_low_trust = false            # seed the LOW facet of the trust filter as hidden on mount
```

## Allow-listing

Allow-listing suppresses known false positives or accepted risks. Every allow-listed finding requires a mandatory justification — no silent suppressions.

### Three Mechanisms

#### 1. Per-directory `.zeppelin-allow` files

Similar to `.gitignore` — place a `.zeppelin-allow` file in any directory to allow-list findings in that directory's scope. This keeps allow-list decisions close to the code they apply to.

```toml
# src/tests/.zeppelin-allow

[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Anonymized test fixture — fails 11-proef checksum"

[[allow]]
rule_id = "email"
match = "test@example.com"
reason = "RFC 2606 reserved domain, not real PII"
```

**Rule-scoped wildcards.** Omit `match` to suppress every finding of `rule_id` within the entry's `path` scope. Useful when a single file or subtree contains many vetted values of the same rule (e.g. infrastructure IPs, synthetic test BSNs).

```toml
# root .zeppelin-allow

[[allow]]
rule_id = "public-ip"
path = "terraform/dev/main.tf"
reason = "Reviewed infrastructure IPs, 2026-04-21"

[[allow]]
rule_id = "bsn"
path = "tests/fixtures/"
reason = "Synthetic BSNs in test fixtures"
```

Rules:

- `match` is **optional** when `path` is present. An omitted `match` means "any value for this `rule_id` within the path scope."
- `path` is **required** when `match` is omitted. An entry with neither `match` nor `path` is skipped with a warning — this is the safety rail that prevents a single line from suppressing a rule repo-wide.
- `rule_id`, `match`, `path` and `reason` are the only keys of an entry; they must be strings, and `rule_id` and `reason` not blank. `allowlist.entry_validity_error` is the single predicate for this: an entry it rejects (a misspelt `mach = "…"`, an unquoted `match = 123456782`, a list-valued `path`, …) is skipped with a warning naming the file and the entry's position, suppresses nothing, and leaves the other entries in its file in force. An unknown key or a wrong-typed field is never read as absent, which would widen the entry. The scanner, `baseline`, `clean` and the TUI's allow-list screen all use the same predicate.
- When multiple entries match a finding, **the first match in iteration order wins** (array-of-tables order within a file, then lexicographic file order across multiple `.zeppelin-allow` files). Exact-match entries do **not** automatically take precedence over wildcard entries — if you want a specific reason for a specific value, place that exact-match entry *before* the wildcard.
- The `path` comparison is string-prefix based. Directory-scoped entries (`path` ending in `/`) match findings whose file path starts with the entry's path; file-scoped entries match exact file-path equality. Symlinks are not resolved — the scanner-provided relative path is compared as-is. A `path` without a trailing slash is always a file scope, so `path = "tests"` matches only a file literally named `tests`, not the `tests/` directory.

#### 2. Inline comments

Work in **any file type** that supports comments — Python, JSON (via `//` in JSONC), YAML, Markdown, plain text, Terraform, etc.

```python
test_bsn = "123456782"  # zeppelin: allow(bsn, reason="anonymized test fixture")
```

```hcl
# zeppelin: allow(private-ip, reason="VPC CIDR for dev environment, not sensitive")
cidr_block = "10.0.0.0/16"
```

```markdown
<!-- zeppelin: allow(email, reason="documentation example, not real") -->
Contact: user@example.com
```

For file types without comment syntax, use the `.zeppelin-allow` file in the same directory.

#### 3. `zeppelin baseline` command

Runs a full scan and writes all current findings as `[[allow]]` entries into the root `.zeppelin-allow` file. Uses the same TOML format as per-directory allow files — no new file format.

```
zeppelin baseline . --reason "Initial baseline — reviewed 2026-03-13"
```

`--reason` is mandatory — every entry gets an auditable justification. `--dry-run` previews what would be written without modifying the file. Findings already covered by existing allow entries are skipped (idempotent).

**When to use**: onboarding an existing repository with many pre-existing findings that you cannot fix immediately. Use it to establish a clean baseline so CI/CD catches only *new* findings going forward.

**Warning**: this suppresses all current findings in a single operation. Review the generated entries before committing. Prefer specific per-finding justifications for ongoing allow-listing; use `zeppelin interactive` (Phase 5) for guided bulk triage.

`zeppelin clean` is not a fourth mechanism for creating entries — it is maintenance over the three above, removing duplicate, subsumed, invalid, and stale entries without ever creating, widening, or relocating one. See the User Manual (§10) for usage.

### What an allow file is (`parse_allow_file`)

`allowlist.parse_allow_file(data)` is the single authority for whether bytes are a Zeppelin allow file: UTF-8 TOML whose top level holds nothing but `allow`, an array. It returns the raw entries, or the reason the bytes are not an allow file. The scan leaves a `.zeppelin-allow` out only when it says yes (`is_allow_file`), and every loader goes through it (`read_allow_file`): scan-time resolution of repo and org files, `baseline`'s already-covered check, and the entry loader of `clean` and the TUI. A file that is not an allow file therefore has no entry used anywhere, is reported through `ScanResult.allow_errors`, and is scanned as ordinary content. No entry is added to it either: the shared writer `allow_entries.append_allow_entries` raises `NotAnAllowFileError`, `baseline` stops before scanning (exit 1) and the TUI shows an error notification (`append_refusal`, which judges "exists" without following a link, so a symlink of any kind is refused too). Entry validity is a separate question (`entry_validity_error`): an allow file with invalid entries stays an allow file. The reason never repeats the file's text (keys are counted and not shown, a TOML error is given by position), since the content of such a file is arbitrary and may be a secret.

### Entry coverage (`entry_covers`)

"Which findings does this entry apply to?" is decided in exactly one place: `entry_covers` in `src/zeppelin/allowlist.py`. Scan-time resolution, the TUI's allow-list management screen, and `zeppelin clean` all call it rather than re-deriving the rule.

This single-authority requirement replaced two implementations that disagreed. The scanner's matcher treated an absent or empty `match` as a wildcard over the entry's `path` scope; a separate copy in the TUI compared `match` for equality and so never recognized a wildcard entry as covering anything. The divergence meant the TUI's stale indicator and its `S` (select-stale) bulk-delete target flagged actively-suppressing wildcard entries as dead weight — a false-negative risk, since deleting one re-exposes every finding it was suppressing.

`entry_covers(entry, finding, allow_dir)` returns whether `entry` covers `finding`: the `rule_id`s are equal, `match` is a wildcard (absent or empty) or equals the finding's matched value, the `path` scope holds, and the finding lies within `allow_dir` — the directory holding the entry's `.zeppelin-allow` file. `allow_dir=None` (or the scan root itself) imposes no directory constraint, which is what root-level and org-level entries need; it is an explicit parameter so coverage stays evaluable for an entry that is not being resolved during a live scan.

Scan-time matching semantics are unchanged by this: `entry_covers` names the rule the scanner already applied. The TUI and `zeppelin clean` now share that same rule instead of each re-implementing it.

### Allow-entry modules

Allow-list logic is split across three modules by responsibility:

| Module | Responsibility |
|---|---|
| `zeppelin.allowlist` | Scan-time resolution: loading allow files for a scan, matching findings against file entries and inline comments, and the shared `entry_covers` / `entry_validity_error` predicates. |
| `zeppelin.allow_entries` | The editable allow-entry layer, importable from anywhere: parsing `[[allow]]` blocks into `AllowEntry` records that remember their source file and position, staleness marking (`mark_stale_entries`, delegating coverage to `allowlist.entry_covers`), line-level TOML surgery, reason editing (`edit_entry_reason`) and entry removal (`apply_removals`, which the TUI and `clean` share). Surgery is checked against a TOML parse on both sides: every `[[allow]]` block must parse on its own to the entry at its position before anything is touched, and the result must parse to exactly the expected entries before it replaces the file; otherwise the file is left byte-identical and the caller gets the reason. |
| `zeppelin.allow_cleanup` | Classification only, for the `clean` command: decides which entries are invalid, duplicate, subsumed, org-subsumed (when `--org-config` is supplied), or stale, and returns that decision as data. It writes no allow file and prints nothing; the one file it reads is the org allow file (`load_org_entries`), whose entries are read-only candidate subsumers. |

`zeppelin.tui.allowlist_ops` now holds only TUI-display types — `InlineAllowEntry` and `OrgAllowEntry`, projections of a `ScanResult` for allow sources that have no editable on-disk record (inline comments and org-level entries, neither of which the TUI can rewrite). The allow-list management screen's editable, file-backed entries are `AllowEntry` records from `zeppelin.allow_entries`.

### Org-level allow entries

When `--org-config <path>` is provided, Zeppelin also loads `.zeppelin-allow` files from that directory. Org entries and repo entries are combined with **union semantics** — both sets apply independently. A finding matched by either source is marked as allowed. Neither set replaces the other.

Org allow entries with `path` scoping resolve paths relative to the **scanned repo root**, not the org config directory. This means an org allow entry scoped to `path = "src/"` matches findings in `src/` of whatever repo is being scanned, not in `src/` of the central config repo.

When `--org-config` is not provided, org-level allow-list loading is skipped.

**`zeppelin clean --org-config` is a separate, structural use of org entries — not the union matching above.** Scan-time resolution treats an org entry and a repo entry as two independent sources that each suppress findings on their own (union semantics, described above). `clean --org-config` instead asks a narrower, static question: does an org-level entry structurally cover — same `rule_id`, `match` no narrower, scope a superset — a *repo-level* entry, making that repo entry redundant? If so, the repo entry is removed and reported as org-subsumed; the org allow file itself is never read for suppression purposes by `clean` and is never written. See User Manual §10, "Org-level entries", for the read-only guarantee and the conditional-suppression trade-off this introduces.

#### AllowSource.ORG_FILE

The `AllowSource` enum has three values:

| Value | Meaning |
|---|---|
| `INLINE` | Finding was matched by an inline comment (`# zeppelin: allow(...)`) |
| `FILE` | Finding was matched by a repo-level `.zeppelin-allow` entry |
| `ORG_FILE` | Finding was matched by an org-level `.zeppelin-allow` entry (loaded from `--org-config`) |

When both an org-level and a repo-level entry match the same finding, the source is set to `ORG_FILE`. File-based matching (both `FILE` and `ORG_FILE`) takes precedence over inline comments.

The `allow_source` field appears in JSON output, SARIF output, and the TUI alongside `FILE` and `INLINE`:

```json
{
  "allowed": true,
  "allow_reason": "AWS Account ID suppressed org-wide — not sensitive for this org",
  "allow_source": "org_file"
}
```

### TUI in-memory re-resolution

The interactive TUI (`zeppelin interactive`) performs an additional allow-list resolution step that is **distinct from the `[Allow-list check]` pipeline pass** shown above.

After every successful allow-list write (`a` or `A` in the scan-results screen), the TUI calls `apply_allow_list` against the existing in-memory finding set without re-running any plugins or invalidating the scan cache. This re-resolution step reads `.zeppelin-allow` files fresh from disk, applies the same matching logic the scanner uses, and redraws the table. The `[Allow-list check]` pipeline pass only runs during a full scan (triggered by `r` or a fresh `zeppelin interactive` session).

### Allow-list Principles

- Allow-list config is **separate** from scanner config (`.zeppelin-allow` files vs `.zeppelin.toml`)
- A repo with all findings allow-listed (with justifications) is still GREEN
- Allow-list entries should be version-controlled and auditable
- Optional expiry date on suppressions to force periodic re-review

## Execution Modes

1. **Interactive / local mode**: Full scanning including optional local LLM for enhanced PII detection. LLM results are written to a file in the repository.
2. **Non-interactive / CI/CD mode**: Rule-based scanning only (no LLM required). If LLM results exist as a file (from a prior local run), those are picked up and included. CI/CD pipelines never depend on a running LLM.
3. **AI coding agent mode**: Single-file scanning triggered by Claude Code hooks. A prompt gate blocks `@file` references to sensitive files; a pre-read hook prevents sensitive files from being sent to the Claude API. See the User Manual for setup.
