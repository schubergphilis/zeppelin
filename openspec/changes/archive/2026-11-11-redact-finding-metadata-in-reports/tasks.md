## 1. Report boundary (`shared-data-models`, `shared-plugin-system`)

- [x] 1.1 (engine) Reproduce the defect with the real CLI before changing code: a one-line `.env` with a credentialed `postgres://` URL, `--format json`, password printed in clear under `metadata.source_url` of the host finding. Record the same run for `sarif`, `result-json`, plain and rich output (no leak there).
- [x] 1.2 (engine) Inventory every `metadata` key every plugin and the pipeline write, what each value is derived from, and who reads it. Result: the pipeline reads `co_occurrence_applied`, `test_context` and `pii_dataset` only; nothing reads a host, a URL or a host class from metadata.
- [x] 1.3 (engine) Add `src/zeppelin/redaction.py`: `public_metadata()` (default-deny projection), `public_description()`, `scrub_text()` (own match, URL userinfo up to the last `@`, query and fragment), `mask()` for callers without a `Finding`.
- [x] 1.4 (engine) Add the optional `public_metadata_keys` class attribute to the plugin contract and `PluginRegistry.public_metadata_keys()` (reads the class without instantiating; empty for an unknown plugin).
- [x] 1.5 (engine) Print an undeclared entry as `"[redacted-key-N]": "[redacted]"` — neither value nor name — numbered in insertion order.
- [x] 1.6 (engine) Reserve the keys the pipeline writes: `discard_reserved()` drops what a plugin stored under them, called by the scanner on the findings plugins return (fresh or from the cache) before context adjustment. Print `co_occurrence_applied` and `pii_dataset` only while boolean.
- [x] 1.7 (engine) Add the host-certainty helpers `credential_free_host()` / `is_plain_host()`: host after the last `@` of the authority; nothing when an `@` follows the authority, the host is not a plain name or a bracketed IPv6 literal, or the port is not a port number.
- [x] 1.8 (engine) Replace the URL pattern scan in the scrub with a linear scan that locates `://`; verify identical results on 200,000 random strings and bounded time on 400,000-character inputs.

## 2. Renderers (`cli-interface`)

- [x] 2.1 (engine) JSON: emit `description` and `metadata` as their projection in `_finding_to_dict` (flat, `--group-by`, `--show-suppressed` all go through it).
- [x] 2.2 (engine) SARIF: emit the description projection in `results[].message.text` and `rules[].shortDescription.text`.
- [x] 2.3 (engine) TUI finding inspector: metadata and description through the projection; render the metadata block literally so `[redacted]` is not read as a style tag. Match and source-context sections unchanged.
- [x] 2.4 (engine) Confirm by running them that the terminal table (plain and rich), `result-json`, `--summary-json-out`, the crash report and the dashboard scripts carry neither metadata nor an unmasked match.

## 3. Plugins (`plugins-secrets-regex`, `plugins-credential-files`)

- [x] 3.1 (plugins) `secrets_regex`: the SECRET findings for URI and ODBC connection strings store no host and nothing derived from one (`scheme` only / empty).
- [x] 3.2 (plugins) `secrets_regex`: the host findings store no source (`source_url` and `source_connection_string` held the matched URL / connection string) and nothing else positional; they record the scheme and, only when the host is certain, its class — no `@` anywhere after the authority, inside the match or on the rest of the line; plain ODBC server value.
- [x] 3.3 (plugins) `secrets_regex`: JWT `alg` / `typ` stored only when a known JOSE name, else `other`.
- [x] 3.4 (plugins) `credential_files`: `pgpass-password` and `docker-auth-password` store `format` only; `docker-auth-registry` stores `host_class` and `format` and nothing of the Docker key.
- [x] 3.5 (plugins) Declare `public_metadata_keys` on `secrets_regex`, `credential_files`, `gitleaks`, `presidio_pii`, `structured_pii`; none on plugins that store nothing.
- [x] 3.6 (plugins) Bump `secrets_regex` and `credential_files` versions (stored metadata changed; cached findings must be rescanned) and update the tests that pin them.
- [x] 3.7 (plugins) `presidio_pii`: log accepted, rejected and hint-penalised candidates in masked form.

## 4. Pipeline (`pipeline-context-adjustment`)

- [x] 4.1 (engine) Record a key name in `file_type_context` and in the adjustment log line only when it is printable as a name (at most 64 characters, no URL, path, key-value or quoting characters); otherwise the generic label. Confirm CSV column names need no rule (classification is an exact keyword match).

## 5. Tests

- [x] 5.1 (quality) `tests/test_output_redaction.py`: every format and flag combination on a fixture repository with credentialed URLs (several schemes; passwords containing `@`, `:`, `/`, `#`, `?`, quotes, a backtick, `<`, `>`, a blank, brackets, percent-encoding; a literal split across lines; IPv6 without brackets; a password and a token in a query string; URLs in JSON and YAML values; a JSON key that is a URL), ODBC including easy-connect, `.pgpass`, Docker keys with credentials, JWTs. Assert on the whole of stdout, stderr and every written file, with case-insensitive fragment needles.
- [x] 5.2 (quality) Contract for future plugins: a registered test plugin that copies its match into undeclared and declared keys, nested values and the description, stores a different secret than its match, names a key after a secret, writes under pipeline-owned keys and misuses a pipeline flag — nothing printed in any format.
- [x] 5.3 (quality) No credential finding carries a host, and no finding of any category carries a positional key (host, port, source): over every finding of every plugin on the fixture, and per plugin on `Finding.metadata` itself. For a URL literal split across lines after a host-shaped fragment and digits, no run of five characters of the password, and no "port" made of its digits, occurs in any output.
- [x] 5.4 (quality) Pin `match_redacted` and `match_length` as a function of the raw match alone, in JSON and in the plain output; SARIF carries no match and no metadata.
- [x] 5.5 (quality) Drift guard in both directions, derived from `registry.public_metadata_keys()`: every key a built-in plugin emits on the fixture is declared, and every key it declares is emitted. Check it by mutation (an undeclared key added in a plugin; a declared key nothing emits).
- [x] 5.6 (quality) Cache replay end to end: a real cache rewritten to earlier plugin versions with raw URLs, a bare `user:password@host` registry key and hosts on credential findings injected is rescanned, not replayed, and rewritten without them; a cache of the current versions that still carries positional keys is replayed and the keys are withheld.
- [x] 5.7 (quality) `--verbose` as a real subprocess asserting on real stderr; crash-report guard; TUI with Pilot on a real scan (masked by default, `m` reveals the raw match, inspector shows the match in full and no host on the credential finding, the host on its sibling).
- [x] 5.8 (quality) Unit tests for the projection, the scrub, the helpers, reserved keys, and the per-plugin metadata of `secrets_regex` and `credential_files`.
- [x] 5.9 (quality) Run every new test against the source before each fix and keep the failing output; run them again after.

## 6. Review

- [x] 6.1 (pii-expert) Review for false-negative and leak risk with an adversarial fixture (163 secret fragments through 8 output shapes) and a hostile plugin. Findings of the first review: a password fragment stored as `hostname` when `@` is followed by `#` or `?`; the Docker `auths` key stored as written; an ODBC easy-connect server value stored as host.
- [x] 6.2 (pii-expert) Second review, with a script running 123 URL shapes through the pattern, the helper and the emitter: a password cut off by the pattern (`@` then a quote, a backtick, `<`, `>` or a blank) still stored as `hostname`; an IPv6 literal without brackets stored as its first group; the drift guard not derived from the declarations.
- [x] 6.3 (engine) Construct the shape no single-line rule decides (a URL literal split across lines inside its password) and report it instead of adding a special case.
- [x] 6.4 (engine) Apply the maintainer's decision: no host on any credential finding. Remove the SECRET-side host code and the checks that only served it.
- [x] 6.5 (pii-expert) Final pass: the split-literal case still reached the host finding when the fragment was host-shaped and followed by digits — `source_url` printed four characters of the password as a port.
- [x] 6.6 (engine) Remove what carried them: host findings store nothing positional (no `source_url`, `source_connection_string`, `registry_key`). Keep the certainty rules, which now decide only whether a class is recorded. Confirm nothing in `src/`, `scripts/` or the TUI read the removed keys.

## 7. Docs

- [x] 7.1 (quality) `docs/design/ARCHITECTURE.md`: "Public Metadata Keys" in the plugin interface (the declaration, what a declared value may be, the helpers, the two layers, the limits of the scrub, a credential finding carries no host); dual findings; JSON schema note.
- [x] 7.2 (quality) `docs/USERMANUAL.md`: JSON `metadata` and `description`, where host names appear, SARIF, the inspector, `--verbose`.

## 8. Verify

- [x] 8.1 (quality) Run detection against `../sample-datasets/synthetic-sensitive-data/` with `--no-cache`, once with the source of the base and once with the change, and compare: same findings and suppressed findings (id, rule, category, trust level, confidence, file, line), same `match_redacted` and `match_length`; SARIF and plain output carry the same results and lines. Raw credential material in metadata: present before, absent after; no `[redacted` marker for the built-in plugins.
- [x] 8.2 (quality) Same comparison on the adversarial fixture, and between successive versions of the change: the only keys removed are `hostname`, `host_class`, `host` and `registry` from SECRET findings and `source_url`, `source_connection_string` and `registry_key` from INFRASTRUCTURE findings; nothing else changes.
- [x] 8.3 (quality) Re-run the reviewer's tools on the final version: no URL shape flagged; no secret fragment of the adversarial fixture in any output file.
- [x] 8.4 (engine) `ruff check`, `ruff format --check`, `openspec validate --specs`, and the repository's own scan of the changed files.
