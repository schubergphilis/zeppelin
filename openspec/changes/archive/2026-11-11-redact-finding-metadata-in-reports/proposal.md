## Why

`zeppelin scan --format json` masks the `match` of a finding and printed the
finding's `metadata` verbatim. For a connection string the host finding stored
the whole matched URL under `metadata.source_url`, so the password that
`match_redacted` hid appeared in clear a few lines below it:

```
$ zeppelin scan repo --no-cache --non-interactive --format json
...
  "rule_id": "connection-string-host",
  "match_redacted": "db-0*************************",
  "metadata": { "source_url": "postgres://svc_app:<the password, in clear>@<host>:5432/app", ... }
```

Reproduced with the real CLI on a one-line `.env` file. Anyone who pipes JSON
output into a CI log, an artifact or another tool published the credential that
the masked match was meant to protect. That is a defect in a tool whose whole
job is to keep such values out of places they should not be, and the project's
security policy names it explicitly as in scope ("exposing matched secrets or
personal data unmasked in logs, reports, or cache files").

Tracing every place a finding is printed showed the reported field was one
instance of a class:

- `metadata` and `description` are free text a plugin fills in, and nothing
  stood between them and the renderers. Other keys leaked the same way
  (`source_connection_string` for ODBC strings, the Docker registry key written
  with credentials), and any key a future plugin adds would too.
- A host parsed out of a credentialed URL can be a piece of the password. A
  password containing `@` and then a `/`, `?`, `#`, a quote, a backtick, `<`,
  `>` or a blank makes a URL parser — or the detector's own pattern — stop
  early, and the text after the password's `@` was stored as `hostname` on the
  credential finding.
- `--verbose` printed every person-name candidate of the NER plugin in full,
  next to a report that masks the same names, and logged a JSON key that was
  itself a credentialed URL.

## What Changes

- **A report boundary for plugin-supplied finding data.** Every renderer prints
  a *projection* of `metadata` and `description`, never the raw fields. The
  projection is default-deny: a metadata entry is printed only when the plugin
  that produced the finding declares its key in a new optional class attribute,
  `public_metadata_keys`, or the pipeline wrote it. Any other entry is printed
  as `"[redacted-key-N]": "[redacted]"`. Declared values and descriptions are
  additionally scrubbed of the finding's own match and of URL credentials.
- **A host is reported as the match of an INFRASTRUCTURE finding, and stored
  nowhere else.** The host of a credentialed connection (URI or ODBC connection
  string, `.pgpass` line, Docker registry entry) is reported by the
  INFRASTRUCTURE finding emitted for the same input, where it is the match and
  therefore masked. The SECRET finding no longer stores the host or anything
  derived from it, and the INFRASTRUCTURE finding no longer stores a source, a
  port or a copy of the host: its metadata is the scheme or format and, for a
  certain host, a class word. **BREAKING** for a consumer that read those keys
  — see Impact.
- **Plugins reduce what else they store.** JWT `alg` / `typ` are stored only
  when they are a known JOSE name; context adjustment records a key name only
  when it looks like a name.
- **Pipeline-owned metadata keys are reserved.** The scanner discards what a
  plugin stored under the keys the pipeline writes, so a plugin cannot get a
  string printed by naming it `boost_reason`.
- **Logs name a candidate in masked form**, at every level.
- **Plugin versions bumped** (`secrets_regex`, `credential_files`), so cached
  findings carrying the old metadata are rescanned rather than replayed.

Not changing: which findings are emitted, their match, rule, category,
confidence, trust level and id; `match_redacted` and `match_length`; the TLP
verdict; the terminal table; `result-json`; unmasking in the TUI; what the scan
cache stores for `match`.

## Capabilities

### New Capabilities

None — this extends six existing capabilities.

### Modified Capabilities

- `shared-data-models`: ADDS `finding-report-projection` (the projection, its
  default-deny rule, the scrub and its stated limits, reserved pipeline keys,
  and the host-certainty helpers).
- `shared-plugin-system`: ADDS `plugin-public-metadata-keys` (the optional
  class attribute, what a declared value may be, the built-in declarations key
  by key, and the rule that a credential finding carries no host).
- `cli-interface`: ADDS `no-unmasked-finding-data-in-output` (every format,
  stdout, stderr and the summary file; logs; the TUI inspector; what is
  explicitly out of scope).
- `plugins-secrets-regex`: ADDS `connection-string-metadata`. MODIFIES
  `jwt-detection` (header fields are a vocabulary).
- `plugins-credential-files`: MODIFIES `pgpass-detection` and
  `docker-config-detection` (credential findings carry `format` only; the
  registry finding stores nothing of the Docker key).
- `pipeline-context-adjustment`: ADDS `recorded-names`. MODIFIES
  `json-yaml-adjustment`, whose statement about the key name would otherwise
  no longer be true.

## Impact

**Affected components**

- `src/zeppelin/redaction.py` (new) — the projection, the scrub, the reserved
  pipeline keys and the host-certainty helpers.
- `src/zeppelin/plugins/base.py` — `public_metadata_keys` documented on the
  plugin protocol; `PluginRegistry.public_metadata_keys()`.
- `src/zeppelin/plugins/secrets_regex.py`, `credential_files.py` — metadata of
  the connection-string, ODBC, JWT, `.pgpass` and Docker findings; versions.
- `src/zeppelin/plugins/gitleaks.py`, `presidio_pii.py`, `structured_pii.py` —
  key declarations; `presidio_pii` log lines.
- `src/zeppelin/context_adjustment.py` — recorded key names.
- `src/zeppelin/scanner.py` — reserved keys discarded when plugin findings
  enter the pipeline.
- `src/zeppelin/cli.py` (JSON and SARIF renderers), `src/zeppelin/tui/dialogs.py`
  (finding inspector).
- Docs: `docs/design/ARCHITECTURE.md`, `docs/USERMANUAL.md`.

**Detection quality: unchanged, and proven rather than assumed.** No rule,
pattern, confidence value, classification or deduplication step is touched. On
the synthetic sample corpus and on an adversarial fixture the set of findings
is identical before and after — same ids, rules, categories, trust levels and
confidences, suppressed findings included. The plugin `version` bumps are for
cache correctness (stored metadata changed), not because detection did.

**False negatives.** None introduced: an INFRASTRUCTURE finding is still
emitted for every host it was emitted for before, including a "host" that is
really a piece of a password. A finding whose host is not certain now says less
about it (no host class), which is a loss of context on a finding whose match
may be wrong anyway, not a loss of a finding. The pre-existing false negatives found
while tracing — a URI password containing an unencoded `/`, a bracket in a
password, an ODBC `tcp:` server prefix — are not addressed here.

**False positives.** Unchanged. No finding is added.

**What a consumer of JSON output will notice**

| Finding | Key | Before | After |
|---|---|---|---|
| `connection-string`, `odbc-connection-string` (SECRET) | `hostname`, `host_class` | present | removed |
| `pgpass-password` (SECRET) | `host` | field 1 of the line | removed |
| `docker-auth-password` (SECRET) | `registry` | the `auths` key as written | removed |
| `connection-string-host` | `source_url` | the full matched URL | removed |
| `odbc-connection-string-host` | `source_connection_string` | the full matched string | removed |
| `docker-auth-registry` | `registry_key` | the `auths` key as written | removed |
| `connection-string-host`, `odbc-connection-string-host` | `host_class` | always present | omitted when the host is not certain |
| `jwt` | `alg`, `typ` | the header value | a known JOSE name, else `other` |
| any | `file_type_context` | `key=<key as written>` | unchanged for ordinary names, else `key_match` |
| any | an entry the plugin has not declared | key and value | `"[redacted-key-N]": "[redacted]"` (none for the built-in plugins) |

`match_redacted`, `match_length`, `id`, `rule_id`, `category`, `trust_level`
and `confidence` do not change for any finding. To see which system a
credential belongs to, a reader looks at the INFRASTRUCTURE finding on the same
file and line, or unmasks it in the TUI.

**Out of scope, deliberately:** what the scan cache stores (raw matches, so
that they can be replayed), `.zeppelin-allow` entries (they identify a finding
by its match), and the text of an exception raised by a plugin. Each has its
own contract and is named as out of scope in the new requirement.
