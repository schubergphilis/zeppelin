## Context

The scan cache maps `(file_path, plugin) -> {file_hash, plugin_version, config_hash, findings}` and is written to `<scan root>/.zeppelin-cache.json`. The maintainer decided to harden it in place: it stays in the scanned tree, and a git-tracked cache is not refused.

## Goals / Non-Goals

**Goals**

- A cache path can never make Zeppelin read or write another file.
- A forged or malformed cache cannot crash a scan, and cannot produce a result the scanner itself would not produce, as far as that can be checked without rescanning.
- Say plainly what a forged cache can still do.
- Store as little sensitive data as replay allows; keep `match_redacted` / `match_length` output and TUI unmasking unchanged.
- CI full scans do not depend on a cache file from the checkout.

**Non-Goals**

- Moving the cache out of the tree, or refusing a tracked cache (decided against).
- Authenticating the cache (see Alternatives).

## Decisions

### 1. Never through a link

`_directory()` opens the cache's parent with `O_DIRECTORY | O_NOFOLLOW` and every step names the file relative to that descriptor (`dir_fd`). The scanner resolves the scan root first, so the parent path holds no symlink when the scan starts, and a final component swapped for a symlink later makes the open fail.

- Read: `lstat` via `dir_fd`; anything but a regular file is ignored with a warning. The open adds `O_NOFOLLOW | O_NONBLOCK` and re-checks `fstat`, closing the window between the two calls (a FIFO cannot block the scan).
- Write: if the path exists and is not a regular file, nothing is written (a tracked symlink is left as it is, rather than replaced by a file that dirties the tree). Otherwise the JSON goes to `<name>.<random>.tmp`, created `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600`, is `fsync`ed and renamed over the cache path. `rename` replaces the directory entry, so a symlink or hard link placed at the path after the check is replaced, not followed. The temp file is removed on any error.
- An existing `0644` cache becomes `0600` at its next write; `read-only` mode never rewrites it.
- Platforms without `dir_fd` (Windows) fall back to the same checks on paths; the TOCTOU guarantee holds only where `dir_fd` exists.
- Out of scope: an attacker who can replace an ancestor directory of the scan root while the scan runs already controls the user's files.

### 2. Validation on load

Every entry is checked; a failing entry is dropped whole (its file is rescanned), never partially replayed, because dropping single findings would turn a malformed record into a silent miss. Checks: exact key sets for entry and finding; `str` hashes and version; `rule_id` a non-empty `str`; known `Category` / `Severity`; confidence an `int`/`float` (not `bool`), finite, in 0–1; `line_number` `None` or an `int` ≥ 1; `commit` `None` or `str`; `match`/`description` `str`; `metadata` a `dict`; the finding's `file_path` and `plugin` equal to the entry's keys (no findings placed on another file, no claiming another plugin's declared metadata keys); and the description and metadata are a fixed point of the report projection (`public_description`, `public_metadata`), which is all the scanner ever stores. The last check also rejects a non-boolean pipeline flag (`co_occurrence_applied`, `pii_dataset`), which the pipeline reads by truthiness.

### 3. What validation cannot do

A cache entry is a claim "plugin P at version V with config C found exactly these findings in content H". The file hash binds the claim to the content, but anyone who can write the cache can compute that hash. Nothing in the entry distinguishes a true claim from a false one; only rescanning can, and that is what the cache exists to avoid. So a well-formed entry claiming "no findings" (or fewer, or lower confidence within 0–1, or a different rule) is replayed. **A committed cache is exactly as trustworthy as everyone who can commit, and validation does not change that.** What limits the damage:

- Detectors with `supports_cache = False` (gitleaks) always run, and Decision 4 keeps their RED findings.
- CI full scans pass `--no-cache` (Decision 6); diff scans never used the cache.
- The docs no longer recommend committing the cache.

### 4. Deduplication never hides a higher TLP

Reproduced: a forged `regex_pii` finding with the same file, line and match as a gitleaks secret, category PII and confidence 1.0, wins both passes. Validation cannot reject it: `email` is a rule `regex_pii` really emits, and no generic rule→plugin catalogue exists. So the fix is in deduplication (`Scanner._keep_best`, used by both passes): per group, take the best finding of each natural TLP level from RED down, and keep each only if its confidence beats every finding already kept. A secret outranking a PII duplicate still absorbs it (unchanged behaviour); a PII finding outranking a secret is kept *beside* it. This also covers the unforged case of two real plugins disagreeing. Ties go to the higher TLP. The in-repo corpus regression test and the private sample corpus produce identical findings before and after.

### 5. What the cache stores

| Field | Stored | Why |
|---|---|---|
| `match` | raw | finding id, both dedup keys, allow-list `match` entries, CSV column assignment and TUI unmasking (results table `m`, inspector) all read it |
| `description` | `public_description()` | only ever printed through that projection |
| `metadata` | `public_metadata()` | only ever printed through it; the pipeline reads only boolean flags, which the projection keeps |
| `context` | not stored | nothing reads `Finding.context` after a plugin returns |

Replay is identical in every output; the corpus test and a cached-vs-fresh JSON comparison confirm it. The raw match must stay, so the file holds every finding's secret value: mode `0600`, and the docs say to treat it like the secrets. Format version 2: a version 1 file is discarded and rebuilt (the scan logs it at INFO level and continues).

### 6. CI

The composite action adds `--no-cache` unless `scan-args` contains `--changed-since` (diff scans run without the cache and reject cache flags) or a cache flag of its own (`--no-cache`, `--cache-readonly`, `--refresh-cache`), which stays the caller's choice. The repository's own workflows use the action, so they are covered.

## Risks / Trade-offs

- Every cache is rebuilt once after upgrading (format version 2).
- Library callers that read `Finding.context` from a cached run now get `""`. No Zeppelin code reads it.
- Hand-edited caches (as some tests did) are now rejected rather than replayed.
- Deduplication can now report two findings for one value when a non-secret outranks a secret; that is the intended "when in doubt, flag it" trade.

## Alternatives (proposed, not implemented)

- **Authenticated cache.** An HMAC over each entry with a per-user key stored outside the tree (for example under the user's data directory, mode 0600) would make a cache from another machine or another person a guaranteed miss, closing forgery completely. It would also make a committed cache useless to anyone else, which contradicts keeping a tracked cache usable; it is the natural next step if that requirement is dropped.
- **Cache only clean results.** Storing entries only for files where the plugin found nothing would remove every raw match from the cache and make forged findings impossible (only forged "clean" claims would remain). Files with findings would be rescanned on every run, which is expensive for large data files under `presidio_pii`.
- **Encrypting the raw match** with the same per-user key would keep unmasking working locally while making the file useless elsewhere.
- **Moving the cache out of the tree** (a per-user cache directory keyed by repository) removes the symlink and commit questions altogether.
