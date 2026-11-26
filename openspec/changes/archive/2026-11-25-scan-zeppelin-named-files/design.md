# Design

## Context

See `proposal.md` for the problem and the reproduction. The decision recorded in the issue is binding: a file with one of Zeppelin's names is skipped only when it is what its name says; one shared function per file kind; the scan and the loaders use it.

Current state that shapes the approach:

- `scanner.DEFAULT_EXCLUDES` holds four name globs (`.zeppelin-cache.json`, `**/.zeppelin-cache.json`, `.zeppelin-allow`, `**/.zeppelin-allow`). They are applied by discovery, by the diff-mode filter, and (through `ScanContext.exclude_patterns`) by the gitleaks plugin to history findings. `build_exclude_patterns` also feeds `clean`, which only uses subtree patterns.
- Four places decide on their own what an allow file is, with small differences: `allowlist._load_allow_files`, `allowlist.load_org_allow_file`, `allow_entries.load_allow_entries_with_errors` (`clean`, TUI allow-list screen) and `allow_entries.read_existing_keys` (`baseline`). All ignore other top-level keys.
- `ScanCache.load` accepts any JSON object with `version == 2`, ignores other top-level keys, and drops invalid entries one by one.
- `.zeppelin.toml` is not in the default excludes. Checked with the CLI: `sub/.zeppelin.toml` holding two credentials scans RED. Nothing to change; a test pins it for the root and a subdirectory.
- The temporary file of a cache write (`.zeppelin-cache.json.<hex>.tmp`) is not excluded by name today and is scanned like any file (`cache-file-safety`). Unchanged.

## Goals / Non-Goals

**Goals:**

- Close the false negative on every path where the name globs applied: full scan, walked directory target, diff scan, history findings.
- One definition per file kind, used by the scan and by every loader.
- No new finding and no new output for a repository whose allow files and cache are real.

**Non-Goals:**

- Scanning the content of a real allow file (its `match`, `reason` and comment text is reviewed, trusted content).
- Making a forged but well-formed cache detectable. That needs a key or a cache outside the tree (the separate cache-integrity issue).
- Symlinks named `.zeppelin-allow` or `.zeppelin.toml`, and atomic writes of those files: the next change in this stack. Today's behaviour is kept and stated below.
- The Claude Code hook examples (see Decisions, "Named files").

## Decisions

### 1. The allow-file definition

`zeppelin.allowlist.parse_allow_file(data: bytes) -> tuple[list[object] | None, str | None]` returns `(raw entries, None)` for an allow file and `(None, reason)` otherwise. `is_allow_file(data: bytes) -> bool` is `parse_allow_file(data)[1] is None`. `read_allow_file(path: Path)` reads the bytes and calls it; an `OSError` becomes a reason.

A file is an allow file when its bytes decode as UTF-8, parse as TOML, the top-level table has no key other than `allow`, and `allow`, when present, is a list.

| Input | Allow file? | Why |
|---|---|---|
| Empty file, whitespace, comments only | yes | Top level holds nothing. `touch .zeppelin-allow` marks a project root; a template with commented examples is common. Calling either "not an allow file" would warn and scan comment text for a normal user. |
| `allow = []`, inline array of tables | yes | Same value as `[[allow]]`. |
| Entries that are invalid (unknown key, wrong type, array member that is not a table) | yes | Entry validity is a separate, existing rule with its own warning per entry. Judging it here would warn twice and turn one typo into "the whole file is ignored and scanned". |
| Any other top-level key (`title = "x"`, `[settings]`, `Allow`) | no | The decided rule. This is the reproduction: `key = "value"` lines parse as TOML. |
| `allow` is a table or a scalar (`[allow]`) | no | Already reported and not used; now also scanned. Reason text stays `ALLOW_NOT_AN_ARRAY`. |
| Invalid TOML, not UTF-8, binary | no | |
| Content the parser cannot finish (`x = [[[[...` nested 200000 deep raises `RecursionError` in `tomllib`) | no | The decision runs during discovery, where an exception would abort the scan. Every exception out of the parser is caught and becomes the reason `invalid TOML` (nested too deeply to parse). The scan-time loader lets this one escape today; routing it through the shared function fixes that as well. |
| Larger than any size | judged like any other | The loaders read the whole file today with no limit; a limit would be a new failure for a large baseline. The plugins' own size and binary rules then apply to a file that is scanned. |
| Directory with that name | not read as a file | Loaders report "cannot be read", as they report an `OSError` today. Files inside it are ordinary files. |
| Symlink with that name | scan: never read. Loaders: followed | Unchanged. Discovery keeps regular files only. The loaders use a plain `open`, so they follow the link and use its entries when the target is an allow file. The next change refuses it. |

What stays possible inside an allow file: anything within the `allow` array is not scanned, whether a valid entry's `match` or an invalid entry's unknown key, and neither are comments. A file of this name that holds only comments is therefore skipped as well (a commented-out `.env` saved under this name would not be reported). Requiring an `allow` key would not close that: one valid entry next to the same comments passes. It would only add a warning for a marker file or a template. That is the trust the issue grants a reviewed file, and an invalid entry is named in a warning on every scan.

Alternative considered: require every array member to be a valid entry. Rejected for the double-warning reason above, and because it would make the scan's file set depend on the entry rules that the lower pull request of this stack is still changing.

Reason texts are one line and never repeat text of the file as written. A file that is not an allow file is arbitrary content, so a key can be a token or an email address, and the reason goes to stderr, CI logs, the TUI banner and the `clean` report, where `no-unmasked-finding-data-in-output` forbids raw matches. The texts: `invalid TOML at line 2, column 12` (the position is taken from the `tomllib` message; the message itself is dropped because it can quote a key, as in `Cannot declare ('<key>',) twice`), or `invalid TOML` when there is no position; `not UTF-8 text`; `cannot be read: <os message>`; `2 top-level keys other than 'allow'; an allow file holds only [[allow]] entries`, the number only (a key may be a credential, and masked output shows no character of one, so a masked key would add nothing but its length); `ALLOW_NOT_AN_ARRAY`.

### 2. The loaders

All four call `read_allow_file` and keep their own handling of the result: scan-time resolution and the TUI/`clean` loader add `(path, reason)` to their error lists, the org loader returns it as its error, `read_existing_keys` returns no keys. Each logs `<path> is not a Zeppelin allow file, so its entries are not used: <reason>` at info level only: the command that runs the loader reports the file once in its own output (`scan` and `baseline` print the `Warning:` line from `ScanResult.allow_errors`, `clean` lists it in its report, the TUI shows the banner), and a logger warning next to that would be a second line for the same file. `_load_allow_files` no longer needs its own `"allow" not in data` branch.

**Appending is refused.** Before this change every file that parsed as TOML took new entries and used them. A file with a stray top-level key is now not an allow file, and it is scanned. An entry appended to it is not used, and its own `match` comes back as a finding: three runs of `baseline` on a root file holding `title = "x"` took it from 1 to 3 to 7 entries, each run printing "Added N entries". `allow_entries.append_refusal(allow_file: Path) -> str | None` returns the reason when the file exists and is not an allow file, and the shared writer `append_allow_entries` raises `NotAnAllowFileError` for it, so no caller can write. `baseline` asks before it scans, also with `--dry-run`, prints `Error: <path> is not a Zeppelin allow file, so no entry can be added to it: <reason>. Fix or remove the file, then run baseline again.` and exits 1. Baseline has no specified exit code for a failed write; 1 is what `clean` documents for an allow file it could not rewrite, and what an unwritable file gives `baseline` today. The two TUI call sites (results screen, finding inspector) ask before writing and show the same text as an error notification. `file-writing` used to require that appending works on a file with encoding errors; such a file was never usable by the scan, so that requirement now says what is true.

**A table after the entries.** The lower change of this stack refuses to edit or remove an entry in a file that holds another table after its entries (`[settings]`), because cutting the last entry's block would take the table along; `clean` reports such a file as skipped and names the table. Under the definition above that file is not an allow file, so its entries are never loaded and there is nothing to edit: `clean` reports it once, as not an allow file, naming the key. The surgery check stays, and stays reachable, for a table that is added between loading the file and rewriting it. Its tests that load such a file change to add the table after loading; the `clean` test for it expects the not-an-allow-file report. The user manual sentence that lists `[settings]` among the files left untouched moves to the description of what an allow file may hold.

The line-level surgery in `allow_entries` (`_position_mismatch`, `_rewrite_damage`, ...) keeps its direct `tomllib` use: it re-checks text of a file that was already loaded through the shared function, and compares entries; it does not decide what an allow file is.

Today a TOML error is reported as `Warning: Failed to parse <path>: Invalid value (at line 1, column 21)`. The same file now gives `Warning: <path> is not a Zeppelin allow file, so its entries are not used: invalid TOML at line 1, column 21`. One message for every way a file fails, and it says the consequence. The logger warning the loaders emitted next to it is gone (info level), so a file is named once.

Where it appears: stderr, in every output format (unchanged channel, `ScanResult.allow_errors`); the two TUI banners (reworded from "could not be parsed" to "not valid allow files, entries not used"); the `clean` report ("left unchanged"). The JSON report does not carry allow errors today and does not gain them. The warning does not change the exit code.

### 3. The cache-file definition

`zeppelin.cache.parse_cache_file(data: bytes) -> tuple[dict[str, dict[str, CacheEntry]], int] | None` returns `None` when the bytes are not a cache in the current format, else the entries that validate and the number that were rejected. `is_cache_file(data: bytes) -> bool` is true when the result is not `None` and nothing was rejected. `ScanCache.load` reads the file as before (descriptor-relative, no symlink) and builds itself from `parse_cache_file`.

"A cache in the current format": UTF-8 JSON without a repeated object key at any level; a top-level object with exactly `version` and `entries`; `version` is the integer `_CACHE_VERSION` (not `true`, not `2.0`); `entries` is an object. "Valid cache": in addition every file maps to a non-empty object of plugin entries and every entry passes `_entry_from_dict` (`cache-entry-validation`). An empty object counts as a rejected entry: the scanner never writes one, and its key would be text that no validation looks at.

The whole decision is wrapped the way the loader is today: any exception while decoding or parsing (`RecursionError` for `[` repeated 200000 times, `MemoryError`) means "not a cache". The decision now runs during discovery for a file of this name in any directory (to skip the root cache, and to give the reason for any other), so it must not raise.

Repeated keys must be refused: `{"version": 2, "entries": {<anything>}, "entries": {}}` otherwise parses to an empty, valid cache while the first `entries` holds arbitrary text. `json.loads` gets an `object_pairs_hook` that raises on a repeat. Trailing data, a byte-order mark and invalid UTF-8 already fail to parse.

Both functions judge entries against the plugin registry (`declared_public_keys`), exactly as the loader does today, so they must be called after plugins are registered. The scanner calls them inside `Scanner.scan`, where the registry is the one the scan runs with (the CLI and the TUI call `discover_plugins()` before they build a scanner); the docstring of `is_cache_file` says so. Checked on a cache written by the CLI: fewer entries validate before `discover_plugins()` than after.

The loader's own messages change level. Today it warns for a file that does not parse and for rejected entries, and logs a version mismatch at info level. The scan now warns once for every file of this name that is not a valid cache, so the loader logs all three at info level; otherwise a root cache that is not valid would get two warning lines. Two loader warnings stay, because the scan says nothing in those cases: a path that is not a regular file (`cache-file-safety`), and a file the operating system will not let it read (the scan keeps such a file in its file set without a line of its own).

The loader stays tolerant of rejected entries (`json-persistence`: "one corrupt entry does not discard others"), so three outcomes exist:

| File | Scan | Loader |
|---|---|---|
| Valid cache | skipped | all entries loaded |
| Current format, some entries rejected | scanned, one warning | valid entries loaded, rejected ones rescanned (as today; logged at info level) |
| Not a cache in the current format | scanned, one warning | empty cache (as today, now also for extra top-level keys; logged at info level) |

The scan and the loader cannot disagree in the way that matters: a file is never skipped unless the loader would accept every byte of it. Alternative considered: make the loader discard the whole cache on one rejected entry, giving two outcomes instead of three. Rejected: it reverses a requirement of the recent cache hardening for no security gain, since the file is scanned either way.

Alternative considered: a looser, structure-only definition for the skip (not checking that description and metadata are the printed projection). Rejected: it would be a second definition next to the loader's, which is what the issue rules out.

**What a file that passes can still hold.** The format constrains types, the two enums, numeric ranges, the file and plugin attribution, and that description and metadata are the printed projection. It does not constrain the text of: the file-path keys, the plugin-name keys, `file_hash`, `plugin_version`, `config_hash`, and each finding's `rule_id`, `commit`, `match`, the description (any text that the redaction leaves unchanged), and the values of metadata keys a registered plugin declares public. `match` is free text by design: the cache exists to hold raw matches. So a file built on purpose as a well-formed cache can carry any text and is not scanned.

Would hashing or keys close this? The stored `file_hash` only says which content an entry was computed for; an entry for a file that has changed or is gone is normal, so a mismatch proves nothing, and a match does not show that the listed findings are what the plugin reports. Checking that each `match` occurs in its file fails for history findings and normalised matches. Only a secret the writer does not have (a per-user key outside the tree, or the cache itself outside the tree) can tell a real cache from a forged one; that is the structural fix tracked in the cache-integrity issue, and the issue for this change accepts the limit. What this change does close is the accidental and the low-effort case: a file that merely has the name, an old or damaged cache, and any content placed next to a valid structure (extra keys, repeated keys, extra entry fields).

Tightening single fields (hashes must be 64 hex digits, a version pattern) was considered and left out: it changes entry validation for the loader as well, and `match` stays free text, so it would not change the conclusion.

**Consequences accepted in the issue, made concrete.**

- A root cache in an old format is scanned once and then rewritten by the same run in `auto` mode. With `--no-cache` or `--cache-readonly` nothing rewrites it, so it is reported on every run until it is deleted or a run writes the cache.
- A leftover `sub/.zeppelin-cache.json` from an earlier `zeppelin scan sub/` is not used by scans of the repository root, so it is scanned, valid or not, and reported until deleted. Skipping a valid one would protect nothing and would hide whatever text it holds, also under `--no-cache`. The warning names the file and the documentation says to delete it.
- Entry validity depends on the registered plugins (a finding's metadata must be what its plugin declares public). A cache written with a plugin that is not installed in the current environment, or that has since dropped a public metadata key, has rejected entries and is scanned. Same remedy.

### 4. Where the scan applies the rule

The four name globs leave `DEFAULT_EXCLUDES`. `Scanner` gains one check, `own file`: for a relative path whose last segment is one of the two names, read the bytes with `open_regular` (no symlink) and ask `is_allow_file` or `is_cache_file`; only the cache directly in the scan root can be skipped. It is applied only when `use_default_excludes` is true, which keeps `--no-default-excludes` meaning "scan everything, real allow files included".

The check is a step of `Scanner.scan` on the list that discovery returned, not a part of `_discover_files`. `pruned-file-discovery` (`performance`) requires `_discover_files` to return exactly what a full walk filtered by the exclude patterns returns, and that stays true: the method keeps filtering by patterns only. In explicit-target mode the step runs on the walked files before they are merged with the named files, which are never filtered.

| Path | Before | After |
|---|---|---|
| Full scan, walked directory target | name glob | `own file` check on the files `_discover_files` returned |
| `--changed-since` | name glob | same check in the changed-file filter |
| File named as scan root or as a target | always scanned (named files bypass excludes) | unchanged: always scanned |
| `--no-default-excludes` | always scanned | unchanged |
| User `exclude_paths` naming the file | excluded | unchanged: a repository may narrow its own scan, visibly |
| gitleaks working tree | findings trimmed to `context.files` | unchanged code; follows the new file set |
| git history findings | name glob in the plugin | see below |
| TUI, `baseline`, `clean` | call `Scanner.scan` | same rule |
| `clean` allow-file walk | `iter_allow_files` by name, loader decides | loader uses the shared function; a file that is not an allow file is reported and left unchanged |
| Project-root detection | marker files by name | unchanged: a marker is a name, not a parsed file |

**Named files.** `zeppelin scan sub/.zeppelin-allow` scans the file whether it is an allow file or not; the false negative never existed on this path. The documented sharp edge stays: naming a real allow file reports its match values. Skipping a named real allow file instead was considered and rejected here: it changes the explicit-target contract ("a named file is scanned, or the scan would report GREEN for zero files") and the issue asks that a normal allow file gives the same result as today. For the same reason the Claude Code hook examples are not changed: they skip a file named `.zeppelin-allow` before scanning, because a named scan of a real allow file reports its accepted values. A hook can only stop doing that once Zeppelin can tell it whether the file is real, which is a new decision (skip named real allow files, or a command that answers the question). It is recorded as a follow-up.

**History.** The gitleaks plugin drops history findings by `context.exclude_patterns`, which no longer names these files, so it now returns history findings in them. A real allow file's past versions hold every accepted match, so they must still be dropped. The scanner does it after the plugins ran, for any finding with a `commit` whose file name is one of the two: it reads the file as stored in that commit (`gitutil.file_at_commit`, one `git cat-file blob <commit>:./<path>` per distinct commit and path) and drops the finding when the bytes are what the name says, for a cache only at the root. If the content cannot be read the finding is kept. Placing this in the scanner keeps the rule in one component for the working tree and for history, needs no change to the plugin interface, and leaves the plugin's own code and version alone.

`git cat-file blob` applies no filter or text conversion and runs no hook. It is started like every other git call (git from an absolute `PATH` entry, `-C <root>`), with `GIT_NO_LAZY_FETCH=1` so a partial clone is not asked to fetch a missing object (git 2.45 and later honour it; the history run of gitleaks reads the same objects before this point in any case). The commit is used only when it is a hexadecimal object name.

Alternative considered: keep the name globs for history only. Rejected: a credential committed in a file with one of these names and later deleted would stay hidden from a history scan, which is the issue's problem on the opt-in path.

Consequence: with `scan_history`, history findings in an old-format cache that was once committed are reported, since "current format" is judged by this version. Committing the cache is documented as not recommended, and the findings are true: those raw matches are in the history.

### 5. Scan cache and plugin versions

The decision depends only on the file's bytes and on the code. A skipped file is not in `ScanContext.files`, so it is never looked up; a full scan evicts entries of files that left the set. A file that enters the set has either no entry or an entry for the exact bytes it was scanned with before. No stale result can be replayed, so no plugin `version` is bumped. No plugin's detection logic changes.

### 6. Performance

The check reads and parses a file only when its name is one of the two, so a normal repository pays for its allow files and its cache file and nothing else. Parsing this repository's allow file (646 entries, 115 kB) takes about 6 ms; it is parsed once more per scan than before. The root cache is validated once more per scan than before (discovery, then the loader): 14 ms for this repository's 1.8 MB cache, against 1.3 s for a fully cached scan. Together that is about 1.5 % of the fastest scan this repository has, so the scanner does not hand the discovery result to the loader; it parses twice.

### 7. User-visible output

- Allow file that is not one: `Warning: <path> is not a Zeppelin allow file, so its entries are not used: <reason>` on stderr.
- Cache file that is not a valid cache: `Warning: <path> is not a valid Zeppelin cache file, so it is scanned as an ordinary file: <reason>; <what happens next>` on stderr, from `ScanResult.cache_file_errors`, printed by `scan` and `baseline`. The reason is one of `older cache format`, `newer cache format`, `not a Zeppelin cache`, `entries this version of Zeppelin did not write` (`cache.cache_file_problem`), or, for a valid cache outside the scan root, `not at the scan root, so this scan does not use it`. What happens next is `this scan rewrites it, and the findings in it are gone on the next scan` for the root cache in a mode that writes the cache, `delete it` for the root cache otherwise, and `delete it if it is a leftover of an earlier scan` for a file elsewhere. Every local user with an old-format cache sees this once after an upgrade, so it says what to expect. No log line repeats it. In the modes that do not judge the root cache (a named file, `--no-default-excludes`) the loader's message is visible with `--verbose` only; the cache is rebuilt either way.
- Nothing for real files. Exit codes come from the findings only.

## Risks / Trade-offs

- [A hand-edited allow file with a stray top-level key stops applying] → Decided in the issue. The warning gives the number of other keys; the user manual says an allow file holds only `[[allow]]` entries; listed as a behaviour change for the release notes.
- [Raw matches of an old, foreign or nested cache are reported, repeatedly for a leftover nested cache] → Warning names the file; documentation says to delete it and to keep the cache out of git.
- [A forged, well-formed cache hides text] → Stated in the spec, the documentation and the pull request; closing it is the cache-integrity issue.
- [History scans start one git process per distinct commit and path of a finding in such a file] → Memoised; only findings in these two file names; history scanning is opt-in.
- [`DEFAULT_EXCLUDES` loses four entries for code that imports it] → The list is what a scan applies as globs; the rule moved to the scanner. Noted under Impact in the proposal.

## Migration Plan

No data migration. A repository sees a difference only if it has a file with one of the two names that is not what the name says. Rollback is reverting the change.
