# Proposal

## Why

A file named `.zeppelin-allow` or `.zeppelin-cache.json` is left out of every scan by name, in any directory, whatever it holds. Content can therefore be hidden from a scan, or simply missed, by giving a file one of these names.

Reproduced on the unmodified code with the real CLI (`zeppelin scan <dir> --non-interactive --no-cache`), synthetic values:

- `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines (valid TOML, not an allow file): GREEN, exit 0, no warning. The same bytes as `sub/creds.toml`: RED, four findings.
- `sub/.zeppelin-allow` that is not valid TOML: GREEN, with only a "Failed to parse" warning.
- `sub/.zeppelin-cache.json` holding a JSON object with two credentials: GREEN. The same bytes as `sub/settings.json`: RED, four findings.

`.zeppelin.toml` is not affected: it is not excluded by name and is scanned in every directory today.

## What Changes

- A file with one of Zeppelin's own names is skipped by the scan **only when it is what its name says**. Anything else with that name is scanned as ordinary content.
  - **Allow file** (`.zeppelin-allow`, any directory): skipped only when it is UTF-8 TOML whose top level holds nothing but the `allow` array. A file that is not is scanned, and a one-line warning says that its entries are not used and why.
  - **Cache file** (`.zeppelin-cache.json`): skipped only in the scan root, the one place a scan uses it, and only when it is a valid cache in the current format, with every entry valid. A file that is not, or that lies in another directory, is scanned, with a one-line warning.
- One shared function per file kind decides "is this a Zeppelin allow file" and "is this a Zeppelin cache file". The scan and every loader (scan-time allow-list resolution, the org allow file, `baseline`, `clean`, the TUI allow-list screen, the cache loader) use it, so a file is never skipped by the scan while being treated as something else by a loader.
- **BREAKING** for a hand-edited allow file with a top-level key other than `allow` (a stray `title = "..."`, a `[settings]` table): it is no longer an allow file. Its entries stop applying, the file is scanned, and the warning says how many other keys it holds. Until now such keys were ignored.
- `zeppelin baseline` and the TUI refuse to add an entry to an existing `.zeppelin-allow` that is not an allow file, and say why. The entry would not be used and would itself be reported, so repeated baseline runs kept adding entries. Until now such an entry was appended, also to a file that did not parse.
- An allow file whose `allow` key is a table or a scalar (`[allow]` written for `[[allow]]`) was reported and not used; it is now also scanned.
- The four name patterns leave the default exclude globs. The rule that replaces them applies wherever those globs applied: a full scan, a walked directory target, `--changed-since`, and git history findings (judged by the file's content in the commit that holds the finding). `--no-default-excludes` switches it off together with the globs, as before.
- Unchanged, and now stated: a file named on the command line is always scanned; a valid allow file's `match`, `reason` and comment text is trusted content and is not scanned; `.zeppelin.toml` is scanned everywhere; a symlink with one of these names is never scanned, and the allow-list loaders still read through it (a later change deals with that).

Detection quality. This removes a false negative on the default path and adds no finding to a repository whose allow files and cache are what their names say: this repository's own 646-entry allow file stays skipped and produces no warning. Three cases add findings on purpose: a cache in an old format is reported until it is rewritten or deleted (the root cache is rewritten by the next scan that writes the cache); a valid cache outside the scan root, such as one an earlier `zeppelin scan sub/` left, is reported until it is deleted, because no scan of the parent uses it and it holds raw matches; and a hand-edited allow file with stray top-level keys is reported once those keys make it not an allow file. One limit stays, also decided in the issue: a well-formed cache file can still carry text in its string fields, because nothing can tell a forged entry from a real one without a key. It is described in `design.md` and in the documentation.

Vision fit: this follows "A missed finding is not a bug — it is a data breach waiting to happen" and the principles *Accurate* and *Full-repo scanning* in `CLAUDE.md`, and keeps the maintainer's rules that a reviewed allow file is trusted, that the scan cache is untrusted input, and that a normal repository gets no added output.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pipeline-scanning`: the default exclude globs no longer name the allow and cache files; a new requirement says when a file with one of those names is skipped, in which scan modes, and for history findings.
- `pipeline-allow-list`: a new requirement defines what an allow file is, as the single authority for the scan and all loaders, and the CLI warning; `directory-scoped-files` refers to it; `file-writing` says that a table after the entries is now met only when it appears after loading.
- `pipeline-cache`: `cache-file-excluded` skips only a valid cache in the current format in the scan root and defines that.
- `cli-interface`: `default-excludes` follows the rule.
- `pipeline-allow-cleanup`: `cleanup-org-subsumption` uses an org allow file's entries only when it is an allow file; `cleanup-file-preservation` reports a file that holds another table when it is read as not an allow file.
- `shared-gitutil`: a helper that reads a file's content at a commit, for judging history findings.

## Impact

- Scanner components: `src/zeppelin/scanner.py` (discovery, diff mode, history findings, `DEFAULT_EXCLUDES`), `src/zeppelin/allowlist.py` and `src/zeppelin/allow_entries.py` (the shared allow-file function and its four callers), `src/zeppelin/cache.py` (the shared cache-file function and the loader), `src/zeppelin/gitutil.py`, `src/zeppelin/cli.py` and `src/zeppelin/tui/screens.py` (warning wording).
- Plugins: no plugin code changes and no plugin `version` is bumped. Working-tree findings of every plugin, gitleaks included, already follow the scan's file set. A file that is newly scanned has no cache entry, and a file that is skipped is never looked up, so no stale cached result can be replayed.
- Public Python names: `zeppelin.scanner.DEFAULT_EXCLUDES` loses four patterns; `zeppelin.allowlist` and `zeppelin.cache` gain the shared functions.
- Documentation: `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`.
- Not in this change: the Claude Code hook examples, which let a file named `.zeppelin-allow` through by name. A named file is always scanned, so a hook cannot ask Zeppelin whether a file is a real allow file; that needs its own decision.
