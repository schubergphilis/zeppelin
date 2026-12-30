# Zeppelin — User Manual

## Contents

1. [What is Zeppelin?](#1-what-is-zeppelin)
2. [Installation](#2-installation)
3. [Running a scan](#3-running-a-scan)
    - [3.1 Diff scan mode](#31-diff-scan-mode)
4. [Understanding the output](#4-understanding-the-output)
5. [How the scanning pipeline works](#5-how-the-scanning-pipeline-works)
6. [Output formats](#6-output-formats)
7. [Plugins](#7-plugins)
8. [Allow-listing findings](#8-allow-listing-findings)
9. [The baseline command](#9-the-baseline-command)
10. [The clean command](#10-the-clean-command)
11. [Configuration reference](#11-configuration-reference)
12. [CI/CD integration](#12-cicd-integration)
    - [12.1 Single repository](#121-single-repository)
    - [12.2 Organization-wide](#122-organization-wide)
13. [Scan cache](#13-scan-cache)
14. [Default path exclusions](#14-default-path-exclusions)
15. [Common scenarios](#15-common-scenarios)
16. [Interactive TUI](#16-interactive-tui)
17. [Claude Code integration](#17-claude-code-integration)
18. [Debugging slow scans](#18-debugging-slow-scans)

---

## 1. What is Zeppelin?

Zeppelin scans a code repository for sensitive data and classifies it using a Traffic Light Protocol (TLP):

- **GREEN** — no findings (or all findings reviewed and allow-listed)
- **AMBER** — findings detected, but no secrets / credentials or payment-card data; human review required
- **RED** — secrets / credentials, or payment & cardholder (PCI) data detected; do not expose this repository to AI tooling

> **Card numbers are not detected yet.** The rule that makes payment-card findings RED is in place, but no built-in detector reports card numbers, so a repository that contains them can still be GREEN. See the [note on the PCI → RED escalation](#trust-levels-and-tlp).

The primary use case is AI-readiness: before sharing a repository with an LLM, an AI coding agent, or any AI-assisted tool, run Zeppelin to confirm there is nothing in it that should not leave your environment. Zeppelin integrates into CI/CD pipelines, AI coding agents like [Claude Code](#17-claude-code-integration), and pre-commit workflows.

Scanning runs entirely locally. No data is sent to external services.

---

## 2. Installation

### Python package

Zeppelin is not on PyPI yet. Install it from a [release tag](https://github.com/schubergphilis/zeppelin/tags):

```bash
pip install "zeppelin-scanner[all] @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

Or, from the root of a Zeppelin clone, `pip install .`.

Requires Python 3.13 or later.

### spaCy model for person-name detection

The default-enabled `presidio_pii` plugin needs the spaCy model `en_core_web_lg`. Install it into the same Python environment before the first scan:

```bash
python -m spacy download en_core_web_lg
```

Zeppelin uses a model only as an installed package and never downloads one during a scan. When the model is missing, `zeppelin scan` stops with exit code 255 and a message that gives the install command; the interactive UI shows the same message and returns to the main menu. To scan without person-name detection instead, pass `--disable-plugin presidio_pii`. See [Languages and models](#languages-and-models) for other languages.

### Gitleaks for secret detection

The `gitleaks` plugin wraps the [Gitleaks CLI](https://github.com/gitleaks/gitleaks). It is **default-enabled** and **fails the scan loudly** if the binary is not installed — the same policy as `presidio_pii` when its spaCy model is absent. A missing binary is not a silent skip; it aborts with a clear error.

```bash
# macOS
brew install gitleaks

# Linux — download the binary for your platform:
# https://github.com/gitleaks/gitleaks/releases
```

In CI/CD pipelines, install gitleaks as a setup step before running `zeppelin scan`. The GitHub Actions composite action does this automatically when `gitleaks: "true"` (the default).

To run without secret detection, disable the plugin explicitly:

```bash
zeppelin scan . --disable-plugin gitleaks
```

Or set `gitleaks: "false"` in the composite action input — this passes `--disable-plugin gitleaks` automatically so the scan does not abort.

The built-in `secrets_regex` plugin still runs when gitleaks is disabled and covers connection strings, passwords in URLs, private keys, JWTs, hardcoded passwords, AWS access keys, and GitHub PATs without any external dependencies.

If gitleaks starts but does not finish cleanly, the scan exits 255 instead of reporting a result: an exit code other than 0 or 1, a timeout, or a report that is missing, unreadable, not valid JSON, or holds an entry Zeppelin cannot convert (including one without a file or a rule). The error names the exit code but never repeats gitleaks' own output, because at debug and trace log levels that output contains matched secrets. To see it, run the `gitleaks detect` command named in the error yourself, with the `extra_args` from your configuration.

The scanned repository cannot choose which gitleaks runs or how:

- `[plugins.gitleaks] binary` and `extra_args` may be set in the org configuration (`--org-config`) or with the environment variables `ZEPPELIN_GITLEAKS_BINARY` and `ZEPPELIN_GITLEAKS_EXTRA_ARGS` (split like a shell would; it replaces the configured `extra_args`). The environment wins over the org configuration. A repository's own `.zeppelin.toml` that sets either is a configuration error: it would let anyone who can commit decide what program runs on the machine that scans the repository.
- `binary` is an absolute path or a command name. A command name is looked up in the absolute `PATH` entries only, never in the current directory or a relative `PATH` entry such as `node_modules/.bin`. A relative path such as `./tools/gitleaks` is refused.
- Paths in `extra_args` are resolved against the directory Zeppelin runs in, usually the repository being scanned, so give absolute paths.
- gitleaks' own suppressions in the repository are not applied: `gitleaks:allow` comments, `.gitleaksignore` and `.gitleaks.toml`. gitleaks runs with its built-in rules unless the org configuration or the environment supplies a configuration (`--config` in `extra_args`, or gitleaks' `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML`). To accept a finding, use Zeppelin's allow-list; see [Converting gitleaks suppressions](#converting-gitleaks-suppressions).
- gitleaks always reads the `.gitleaksignore` at the scan root and cannot be told not to. When the scan root has a `.gitleaksignore`, Zeppelin therefore lets gitleaks walk the working tree through a symbolic link with a random name in a private temporary directory, so no entry in the file can match; without one, gitleaks scans the root directly, and the scan fails if the file appears while gitleaks runs. Where symbolic links cannot be created (Windows without the privilege), or the installed gitleaks does not scan through one (checked with a canary file on every scan that uses the link), Zeppelin scans the root directly instead, and a `.gitleaksignore` that contains the scan root's absolute path (the only kind of entry that can then match) makes the scan exit 255 with an error naming the file.
- Zeppelin runs `git`, and gitleaks runs `git`, only from absolute `PATH` entries.

---

## 3. Running a scan

```bash
zeppelin scan /path/to/repo
```

Or from within the repository:

```bash
zeppelin scan .
```

### Scanning a single file

You can also scan a single file instead of a directory:

```bash
zeppelin scan src/config/settings.py
```

When scanning a single file, Zeppelin uses the file's parent directory as the project root for configuration (`.zeppelin.toml`) and allow-list resolution (`.zeppelin-allow`).

### Scanning multiple paths

`zeppelin scan` accepts one or more PATH arguments, so a shell glob or an explicit list of paths works in one invocation:

```bash
zeppelin scan *.log
zeppelin scan src/ tests/ notes.md
```

Each PATH may be a file or a directory. A named directory is walked recursively with exclude patterns applied, exactly like a full scan; a named file is added to the scan set directly. The whole invocation still produces exactly one TLP verdict and one exit code for the combined result — there is no per-path breakdown.

**Root resolution.** With two or more PATH arguments, Zeppelin resolves a single scan root for the whole invocation: the nearest ancestor directory of every named path that holds a project file you wrote (`.zeppelin.toml` or `.zeppelin-allow`), or the common ancestor directory of the named paths when none of them sit inside a project. Configuration, allow-list resolution, the cache file location, and every reported finding path all use that one resolved root.

Only files *you* author mark a project. A `.zeppelin-cache.json` that a previous scan left behind never splits a project in two or invents a project boundary — otherwise running `zeppelin scan src/` once would change how the next `zeppelin scan src/a.py README.md` is framed. The single exception widens rather than narrows: in a directory tree with no `.zeppelin.toml` and no `.zeppelin-allow` anywhere, a cache file that sits above *every* named path is used as the root, so repeated scans of different subsets of that tree keep sharing one cache file instead of scattering new ones. Widening the *root* does not widen the *scope* — the set of files scanned is still exactly the named targets (plus whatever their named directories contain). For example, `zeppelin scan src/a.py src/b.py` run from a repository whose root holds `.zeppelin.toml` scans only `src/a.py` and `src/b.py`, but in the same frame as a full scan of that repository: the repository-root `.zeppelin-allow` entries apply, reported paths are `src/a.py` / `src/b.py`, and the cache file used is the repository-root `.zeppelin-cache.json` — not one created under `src/`.

**Named files bypass exclude patterns; named directories do not.** A file you name explicitly is scanned even if it matches `exclude_paths`, `--exclude`, or a default exclude pattern — silently dropping a file you asked for by name would scan zero files and report a false GREEN, which is worse than showing you a finding in a path you chose to name. A directory you name is walked with all of those exclude patterns applied, exactly as `zeppelin scan .` already skips `.venv/` and `node_modules/`. So `zeppelin scan vendor/lib.py app.py` scans `vendor/lib.py` even when `vendor/*` is excluded, while `zeppelin scan vendor/ app.py` does not.

> **Sharp edge.** A real `.zeppelin-allow` or `.zeppelin-cache.json` is left out only while a directory is walked (see [Zeppelin's own files](#zeppelins-own-files)), so naming one of them directly — `zeppelin scan .zeppelin-allow` — scans it and reports its accepted match values as findings. This is the same named-file-bypasses-excludes rule above, applied to two files most users never expect to name on purpose.

> **`--exclude` is a no-op when every PATH is a file.** Exclude patterns — `exclude_paths` from `.zeppelin.toml`, `--exclude`, and the default excludes — are only ever evaluated while *walking a named directory*. A pure file list has no directory to walk, so `zeppelin scan a.log b.log --exclude "*.log"` scans both files anyway; this follows directly from named files bypassing excludes, but it is worth calling out because a pattern that looks like it should apply silently does nothing. Name a directory (or drop the file from the argument list) if you actually want it excluded.

**Two or more Zeppelin projects is a usage error.** If the named paths do not share a single Zeppelin project — two different project roots (each with its own `.zeppelin.toml` or `.zeppelin-allow`), or one path inside such a project and one outside any project — the command exits 255 before any scanning starts, naming the conflicting roots:

```
Error: paths belong to different Zeppelin projects (/work/repo-a, /work/repo-b); scan them separately.
```

The root is refused, not widened to a shared ancestor: one invocation produces one TLP verdict and writes one cache file, neither of which means anything useful spanning two repositories, and widening the root would load each project's `.zeppelin-allow` into one namespace where its accepted matches would start suppressing the other project's findings.

**Deterministic, order-independent scope.** The scanned file set is the `sorted()` union of every named file and the contents of every named directory. Duplicate arguments, overlapping paths (`zeppelin scan . src/`), and argument order (`zeppelin scan a/ b/` vs. `zeppelin scan b/ a/`) all produce byte-identical results — the same files, the same findings, in the same order.

**Partial-scan banner and `scan_mode`.** A multi-path scan is never an authoritative inventory of the whole repository, so the terminal output shows a banner before the findings table:

```
Partial scan — 12 files scanned from 3 named paths; this is NOT a full-repo scan.
```

and `--format result-json` / `--summary-json-out` report `scan_mode: "partial"` instead of `"full"` (see [§12.2 Result JSON](#122-organization-wide)). The banner and `scan_mode` are derived from the same rule and can never disagree about the same invocation. The same annotation also now applies to a single-file scan and to a scan of a directory below the repository root, since neither of those is a whole-repository inventory either — see the `scan_mode` table under [Result JSON](#122-organization-wide) for the full rule and what changed.

**`--changed-since` takes exactly one PATH.** The changed-file set computed from git already defines the scan scope, so combining it with a named-path list is a usage error — see [§3.1 Diff scan mode](#31-diff-scan-mode).

**Scope: `scan` only.** `baseline`, `clean`, and `interactive` still take a single PATH argument; see their own sections for why widening any of them to several paths would be unsafe.

**Operational notes:**

- A very large shell glob can exceed the shell's argument-length limit (`ARG_MAX`) before Zeppelin even starts. Name the directory instead of expanding a huge file list when this happens.
- A path that begins with `-` is parsed as an option, by Click and by every POSIX CLI. Separate it with `--`: `zeppelin scan -- -weird-name.log`.

### Symbolic links

Zeppelin never follows a symbolic link it finds inside the scanned tree, whether it points to a file or a directory, inside or outside the repository. A link is not read and produces no findings; this holds for full scans, named directories and [diff scans](#31-diff-scan-mode). Links in the path you name on the command line follow the rules below. A link to a file elsewhere in the same repository loses nothing: that file is scanned under its own path. A link to a file outside the repository, or to an excluded file such as `.git/config`, is exactly what a repository author could use to make a CI scan read files on the runner, so it is skipped.

Skipped links are listed with `--verbose`:

```
zeppelin.scanner: Skipping symbolic link: notes.txt
```

A PATH you name on the command line (for `scan`, `baseline`, `clean`, `interactive` and `ui`) is treated like this:

- A PATH that is a link to a file is not scanned.
- A link that sits inside a project (a directory that holds, or lies below one that holds, `.git`, `.zeppelin.toml` or `.zeppelin-allow`) is not followed, whether it points to a file or a directory and whether it is the PATH itself or a directory on the way to it. So with `linked` a link in your repository, `zeppelin scan linked` and `zeppelin scan linked/notes.txt` are both refused, and so is a committed link to `.git` that shows up in `git diff --name-only`.
- A link outside every project is your own and is followed: `zeppelin scan ~/checkout-link` and `zeppelin scan ~/checkout-link/src/app.py` work, and so does `zeppelin scan .` in a directory you reached through such a link. `..` and chains of links are judged by where they actually lead.

`.zeppelin-cache.json` does not mark a project for this rule, because Zeppelin writes it itself. In a tree with no `.git` and no Zeppelin file at or above a link (an exported or unpacked copy), a link on the way to a named path is not recognised as repository content; discovery and diff mode are not affected.

A refused PATH gets a warning on stderr. If no PATH is left, the command exits **255** instead of reporting GREEN for nothing (exit 2 would read as RED). Name the file the link points to instead.

A link's target path is not scanned in its place either: the file it points to is scanned only when discovery reaches it under its own path. One limit: a file swapped for a link while a scan runs is not read, but a directory swapped for a link while a scan runs is not detected.

#### `.zeppelin.toml` and `.zeppelin-allow` as links

Zeppelin does not read or write its own files in a repository through a link either, whatever the link points to (a file outside or inside the repository, a missing file, a directory, another link). The link is part of the repository, but its target is not: it can hold settings or allow entries nobody reviewed with the repository, and a write through it would put finding values in a place the repository chose.

- **`.zeppelin.toml` is a link**: every command stops with a configuration error and exit code **255**, instead of scanning with the defaults:

  ```
  Configuration error: Failed to read /repo/.zeppelin.toml: it is a symbolic link, which is not followed; replace the link with a regular file
  ```

- **`.zeppelin-allow` is a link** (at the root or in a subdirectory): its entries are not used, so the findings they would cover are reported, and a warning names the file. `zeppelin clean` lists it under the files it left unchanged, and the TUI shows its allow-file warning.

  ```
  Warning: /repo/sub/.zeppelin-allow is not a Zeppelin allow file, so its entries are not used: it is a symbolic link, which is not followed; replace the link with a regular file
  ```

- **Writing**: `zeppelin baseline` stops before it scans when the root `.zeppelin-allow` is a link, as for any file that is [not an allow file](#mechanism-2-zeppelin-allow-files) (exit 1, no entry added). Adding an entry in the TUI and saving the settings screen show an error instead of writing. Nothing is written to, or created at, the link's target.

To fix it, replace the link with a regular file, for example a copy of the file it points to. To share one configuration or allow list between repositories, keep it in a directory of its own and pass that with `--org-config` (see [§12.2](#122-organization-wide)): that directory is yours, not the scanned repository's, so its two files may be links.

Every write of these two files goes to a new file next to the old one, which then takes its place, so a failed write leaves the old file as it was. A process killed in that moment can leave `.zeppelin.toml.<random>.tmp` or `.zeppelin-allow.<random>.tmp` behind: delete it, and add both patterns to `.gitignore`:

```gitignore
.zeppelin.toml.*.tmp
.zeppelin-allow.*.tmp
```

A hard link is not a symbolic link and is treated as the regular file it is; a hard-linked file is updated in place, so every name sees the change. Git does not store hard links, so a clone never contains one that leads out of the repository.

### Useful flags

| Flag | Description |
|------|-------------|
| `--format terminal` | Rich terminal output with colours (default) |
| `--format json` | Machine-readable JSON |
| `--format sarif` | SARIF 2.1.0 for GitHub Advanced Security |
| `--format result-json` | Repository-level summary JSON for central scan management (no finding detail). See [§12.2](#122-organization-wide). |
| `--summary-json-out PATH` | Also write the result-json summary to `PATH`, whatever `--format` renders to stdout. Lets one run log masked findings *and* produce the summary artifact. Exits 255 if `PATH` cannot be written. See [§12.2](#122-organization-wide). |
| `--non-interactive` | Plain text output, no rich formatting — suitable for CI/CD |
| `--show-suppressed` | Include suppressed findings in output: those with a confidence below the low threshold, and those a plugin's suppression list set aside (see [Finding counts](#finding-counts)) |
| `--hide-low-trust` | Hide LOW-trust findings (between low and medium thresholds) from terminal/plain output. Pure display filter — does not change TLP, exit code, JSON, SARIF, or result-json. |
| `--show-allowed` | Include accepted findings in the output table (tagged `[accepted]`). Default: off. |
| `--exclude PATTERN` | Exclude an additional glob pattern (repeatable). Adds to config-file `exclude_paths`. |
| `--no-default-excludes` | Scan everything, including `.git/`, `.venv/`, etc. |
| `--enable-plugin NAME` | Add a plugin to the active set (repeatable) |
| `--disable-plugin NAME` | Remove a plugin from the active set (repeatable) |
| `--changed-since REF` | Diff scan: scan only files changed since `<ref>` (merge-base semantics). See [§3.1 Diff scan mode](#31-diff-scan-mode). |
| `--no-cache` | Disable scan cache — full scan every time (does not repair poisoned entries) |
| `--cache-readonly` | Read from the cache but do not update it |
| `--refresh-cache` | Force a full rescan and rewrite the cache — use this to repair poisoned or stale entries |
| `--org-config PATH` | Directory containing org-level `.zeppelin.toml` and `.zeppelin-allow` (see [§12.2](#122-organization-wide)) |
| `-v` / `--verbose` | Enable debug logging. Log lines name a detected or rejected value by asterisks only (its length), never by any of its characters. Also lists the [files that were not read](#files-that-were-not-read) and the [settings that narrowed the scan](#what-the-repositorys-configuration-narrowed) |

> **Cache flags are mutually exclusive.** `--no-cache`, `--cache-readonly`, and `--refresh-cache` cannot be combined. Specifying more than one is a usage error and exits with code 255 before any scanning starts.

> **`--changed-since` forces the cache off and is mutually exclusive with all cache flags.** Combining `--changed-since` with `--no-cache`, `--cache-readonly`, or `--refresh-cache` is a usage error (exit 255). The cache is already disabled in diff mode — passing a cache flag alongside it is contradictory.

### 3.1 Diff scan mode

Use `--changed-since <ref>` to limit the scan to files that changed since a given git base ref. This is a significant speed-up for PR workflows: instead of scanning the entire repository, Zeppelin scans only the files that the branch touched.

```bash
# Scan only files changed since the main branch
zeppelin scan . --changed-since main

# Scan only files changed since a specific commit SHA
zeppelin scan . --changed-since abc1234
```

**How it works.** Zeppelin computes `git merge-base <ref> HEAD` and runs `git diff --name-only --diff-filter=ACMRT` between the merge-base and HEAD. The diff filter keeps Added, Copied, Modified, Renamed (new path), and Type-changed files; deleted files are skipped. Whole files are scanned — not just the changed hunks — so context-aware detectors see each match in its surrounding context, and pre-existing findings in a touched file are surfaced too.

**Terminal output.** A diff-scan banner is shown before the findings table:

```
Diff scan — 3 changed file(s) since main; this is NOT a full-repo scan
```

When no changed files are found (for example, a PR that only deletes files), the banner reads:

```
Diff scan — 0 changed files to scan since main; this is NOT a full-repo scan
```

Full scans show no banner. A scan that names several paths, a single file, or a subdirectory below the repository root shows a different banner — see [Scanning multiple paths](#scanning-multiple-paths) — mutually exclusive with this one, since `--changed-since` requires a single repository-root path.

**Constraints and error behavior:**

- `--changed-since` requires the scan target to be a repository root, not a single file. Passing a single-file path alongside `--changed-since` is a usage error (exit 255).
- `--changed-since` forces the cache off. It cannot be combined with `--no-cache`, `--cache-readonly`, or `--refresh-cache` — doing so is a usage error (exit 255).
- If the base ref cannot be resolved — because the path is not a git repository, the ref is unknown, git is unavailable, or the checkout is too shallow to contain the merge-base — the scan exits **255** with an actionable error message. It does **not** scan zero files and report a false GREEN. See [§4 Understanding the output — exit codes](#4-understanding-the-output) for why 255 is used.
- Configured and default exclude patterns apply to the changed-file set: a changed file under an excluded path is not scanned.
- A changed path that is a symbolic link, or lies behind a symlinked directory, is not scanned (see [Symbolic links](#symbolic-links)).

**What diff mode cannot see.** A diff scan only examines the files that changed on the branch. Secrets or PII already present in unchanged files are invisible to the diff scan. The full/scheduled scan is the authoritative inventory. See [§12 CI/CD integration](#12-cicd-integration) for how PR diff scans and push scans complement each other.

**Shallow CI checkouts.** CI runners typically check out a repository with `fetch-depth: 1` (one commit). A shallow clone does not contain the merge-base for an older base ref and will cause a diff scan to exit 255. Fetch with `fetch-depth: 0` so the full history — and the merge-base — is available. The reusable `scan.yml` workflow does this automatically on PR runs.

> **Migration note — breaking change.** `--show-low-confidence` was renamed to `--show-suppressed` in this release. The old flag is removed with no alias. Scripts and CI/CD workflows that pass `--show-low-confidence` must update to `--show-suppressed`. Passing the old flag produces Click's standard `"No such option '--show-low-confidence'."` error.
>
> Additionally, the reusable `scan.yml` GitHub Actions workflow now passes `--hide-low-trust` by default. This affects the rendered terminal output for all downstream consumers of the workflow — LOW-trust rows no longer appear in the CI/CD log. Machine-readable output (JSON, SARIF, result-json) is unchanged. Consumers that need LOW-trust rows visible can invoke `zeppelin scan` directly in their own job step, omitting the flag.

---

## 4. Understanding the output

### TLP classification

| Level | Exit code | Meaning |
|-------|-----------|---------|
| **GREEN** | 0 | No active findings. Safe for AI tooling. |
| **AMBER** | 1 | Findings detected, but no secrets / credentials or payment-card data. Human review required. |
| **RED**   | 2 | Secrets / credentials, or payment & cardholder (PCI) data detected. Do not expose to AI tooling until resolved. |

The worst finding drives the classification. One confirmed secret or PCI finding makes the whole repository RED. Exit codes follow the standard `0 = ok, 1 = warning, 2 = error` convention. A scan aborted by a fatal plugin error (a configured detector could not start or complete) exits **255** — deliberately outside the TLP range so CI gates that tolerate AMBER cannot mistake an aborted scan for a reviewed result. An invalid `.zeppelin.toml` (see [Validation](#validation)) also exits **255**: nothing was scanned. A usage error — a mistyped option, a path that does not exist, or conflicting flags — exits **255** for the same reason, so exit codes 0, 1 and 2 only ever come from a finished scan. So does a crash (an unexpected error; Zeppelin names the crash report it saved), and an interrupted scan (Ctrl-C) exits **130**.

### Confidence and trust levels

Each finding has a confidence score (0.0–1.0) that reflects how certain the detector is that the match is real. The scanner maps this to a trust level:

| Trust level | Confidence range | Default visibility | Toggle flag |
|-------------|-----------------|-------------------|-------------|
| **CONFIRMED** | >= 0.8 | Shown | (none — always visible) |
| **REVIEW** | 0.6–0.8 | Shown | (none — always visible) |
| **LOW** | 0.4–0.6 | Shown | `--hide-low-trust` to hide in terminal/plain |
| **SUPPRESSED** | < 0.4 | Hidden | `--show-suppressed` to reveal |

LOW-trust findings are reported but do not affect TLP classification. CONFIRMED and REVIEW findings apply their category's TLP level. A finding that a plugin's suppression list set aside is SUPPRESSED whatever its confidence (see [Finding counts](#finding-counts)).

**Important**: the trust level does NOT downgrade a finding's TLP. A REVIEW-level secret is still a possible RED finding — not an AMBER one. The difference between CONFIRMED and REVIEW is whether a human needs to verify the match, not how severely it is classified.

All thresholds are configurable via `.zeppelin.toml`.

### `--hide-low-trust`

Pass `--hide-low-trust` to remove LOW-trust rows from the terminal (rich) or plain (`--non-interactive`) table. This is useful when a codebase has many borderline matches that dominate the display — the flag lets you focus on CONFIRMED and REVIEW findings that actively drive the TLP outcome.

Key properties of the filter:

- **Purely cosmetic on terminal/plain output.** The TLP level, exit code, JSON, SARIF, and result-json outputs are completely unaffected — they always show the unfiltered finding set.
- **Summary line unchanged.** The `N active` count under the table continues to reflect all active findings including LOW rows, so the unfiltered reality is always one line away.
- **Composes cleanly with `--show-suppressed` and `--show-allowed`**: each flag is independent. `--hide-low-trust` hides LOW rows from both the active and the allowed slices (when `--show-allowed` is also active) — the filter applies after the active+allowed union.
- **Parallel TUI control.** The interactive TUI (`zeppelin interactive`) offers a richer version of the same idea: the scan-results screen lets you show or hide the CONFIRMED, REVIEW, and LOW trust levels independently (keys `1` / `2` / `3`, with `l` retained as an alias for LOW). `[tui] hide_low_trust = true` in `.zeppelin.toml` seeds the LOW facet as hidden on mount, persistently.
- **The two are NOT bound to each other.** Setting `[tui] hide_low_trust = true` in config does NOT change CLI output. Passing `--hide-low-trust` on the command line does NOT write to any config file.

```bash
# Hide LOW-trust rows in the terminal table
zeppelin scan . --hide-low-trust

# Combine with --show-suppressed: LOW hidden in active, SUPPRESSED block shown
zeppelin scan . --hide-low-trust --show-suppressed
```

### Finding counts

```
Findings: 3 active, 1 allowed, 2 suppressed
```

- **Active** — findings above the low threshold, not allow-listed; these drive classification.
- **Allowed** — findings covered by an allow-list entry (`.zeppelin-allow` or inline comment).
- **Suppressed** — findings below the low confidence threshold, and findings a plugin's suppression list set aside; shown with `--show-suppressed`.

A suppression list is a plugin option whose entries set a finding aside because of its value: gitleaks `suppress_placeholder_values` (its built-in placeholder list included) and `structured_pii` `false_positive_hints`. Such a finding is suppressed whatever its confidence. It is never active, never changes the TLP level, and an allow entry is not needed for it. With `--show-suppressed` it names the option:

```
  [suppressed] PII key-inferred-name deploy.yml:2 (35%)
  [suppressed] SECRET generic-api-key deploy.yml:4 (75%) suppressed by plugins.gitleaks.suppress_placeholder_values
```

### Skipped-plugins warning

When one or more default-enabled plugins did not run for a scan, Zeppelin writes a single warning line to **stderr**:

```
Warning: 1 plugin did not run: presidio_pii (disabled by --disable-plugin)
```

The warning appears for all output formats (`terminal`, `--non-interactive`, `--format json`, `--format sarif`, `--format result-json`). Because it goes to stderr, it never pollutes stdout-based machine-readable formats.

The reason code tells you why the plugin was absent:

| Reason in output | What happened |
|---|---|
| `disabled by --disable-plugin` | The plugin was removed from the active set with `--disable-plugin` on the command line |
| `disabled by configuration` | The plugin is default-enabled but is absent from `plugins_enabled` in `.zeppelin.toml` |
| `not found in the registry` | Expected to register but didn't — either a name in `plugins_enabled` with no matching plugin (check for a typo), or a plugin module that raised an exception on import (check that its dependencies are installed). Both read the same way in the warning because from the scan's perspective neither produced a usable plugin. |

The warning does not appear when all default-enabled plugins ran. It does not affect the TLP level, finding counts, or exit code — it is a transparency signal.

In the TUI (`zeppelin interactive`), the same information is shown as a one-line banner above the findings table when any plugin was skipped.

### Plugin-errors warning

When one or more plugins raised a non-fatal exception mid-scan (the scan continued without them), Zeppelin writes a second, independent warning line to **stderr**:

```
Warning: 1 plugin raised an error and contributed no findings: presidio_pii
```

This is separate from the skipped-plugins warning: a plugin here was invoked and started (it also appears in `plugins_ran`), whereas a skipped plugin never ran at all. Both warnings can appear together in the same run, as two separate lines. The line names the plugin only — never the exception text, which may embed a file path or other repository detail; the full detail is still in the scan's log output. Like the skipped-plugins warning, it appears on stderr for every output format and does not affect the TLP level, finding counts, or exit code. `--format result-json` also carries this list as the top-level `plugin_errors` field (see "Result JSON" below).

### Files that were not read

The built-in plugins read text. A file is text when one of these holds, tried in this order:

1. It starts with a byte order mark for UTF-8, UTF-16 or UTF-32. It is decoded with that encoding.
2. Its first 8 KB look like UTF-16 without a byte order mark: read two bytes at a time, in either byte order, they are valid UTF-16 without control characters, and more of the characters are spaces, digits, punctuation, line ends or Latin letters than pairs of ASCII bytes. It is decoded as UTF-16 in that byte order.
3. None of its first 512 bytes is a NUL byte. It is read as UTF-8.
4. Its first 8 KB hold at most 8 NUL bytes. It is read as UTF-8.

Anything else is binary and is not read. So the UTF-16 files that Windows PowerShell `>`, `reg export` and SQL Server write are scanned like any other text, and one stray NUL byte does not hide a file. Bytes that are not valid in the encoding become `�`, and a NUL character in text becomes a space, so the values on either side of it stay apart. Line numbers and match lengths count lines and characters of the decoded text, whatever the encoding.

Three kinds of file are not read, each by the plugin that asked for it:

| Reason | In the output | What it means |
|---|---|---|
| `binary` | binary | The content is binary by the rules above: images, archives, executables, databases. Also UTF-32 without a byte order mark, UTF-16 without one in Chinese or Japanese prose (too few characters that look like text to tell the byte order; see the note below the table), and NUL-separated data with more than 8 NUL bytes |
| `too_large` | over the size limit | The file is larger than the plugin's `max_file_size` (see [Configuring a specific plugin](#configuring-a-specific-plugin)) |
| `unreadable` | unreadable | The file could not be opened or read, for example because the scanning user has no permission |

One case is neither read nor counted: Chinese or Japanese prose saved as UTF-16 without a byte order mark, with few ASCII characters in its first 8 KB, whose first 256 characters hold no line end, space, digit or other ASCII character. Such a file has no NUL among its first 512 bytes, so rule 3 reads it as UTF-8, which gives no usable text. Save such files with a byte order mark, or as UTF-8.

When that happened to at least one file, the report says so on one line above the TLP line:

```
3 files not read: 2 binary, 1 over the size limit (--verbose lists them)
TLP: AMBER │ 2 active, 0 accepted, 0 suppressed
```

With `--verbose` the files follow that line:

```
3 files not read: 2 binary, 1 over the size limit
  binary: assets/icon.png
  binary: assets/logo.png
  over the size limit: dumps/export.csv
TLP: AMBER │ 2 active, 0 accepted, 0 suppressed
```

The line is information, not a warning: it is not printed when every file was read, it does not go to stderr, and it changes neither the TLP level nor the exit code. A file counts when at least one plugin that ran did not read it, so a file over the size limit of one plugin is listed even though the other plugins scanned it; `--format json` names the plugins per file. The JSON, SARIF and result-json outputs carry the same numbers (see [§6](#6-output-formats)), and the TUI shows the line above the findings table.

A GREEN result with files that were not read says nothing about those files. Zeppelin does not look inside binary files.

gitleaks reads files itself and is not part of this count. It finds its secrets in a text file with stray NUL bytes; it finds nothing in UTF-16 or UTF-32 text, so there only the built-in `secrets_regex` rules apply.

### What the repository's configuration narrowed

A repository's own `.zeppelin.toml` may reduce what a scan reports: it can exclude paths, switch plugins and detectors off, raise thresholds, lower size limits and extend suppression lists. The file is committed and reviewed, so that is allowed. What a result must show is that it happened. When the repository's configuration narrowed a scan, the report says so on one line above the TLP line:

```
Scan narrowed by 5 settings of .zeppelin.toml: 12 files excluded, 1 plugin off, 2 detectors off, 1 finding suppressed (--verbose lists them)
TLP: AMBER │ 2 active, 0 accepted, 1 suppressed
```

With `--verbose` the settings follow that line, by their path in the file:

```
Scan narrowed by 5 settings of .zeppelin.toml: 12 files excluded, 1 plugin off, 2 detectors off, 1 finding suppressed
  exclude_paths: 12 files excluded
  plugins.enabled: gitleaks off
  thresholds.medium: raised
  plugins.regex_pii.enabled_detectors: personnummer, foedselsnummer off
  plugins.structured_pii.false_positive_hints: entries added
TLP: AMBER │ 2 active, 0 accepted, 1 suppressed
```

What counts is measured against what the repository inherits: the built-in defaults, and the org configuration when `--org-config` is given. So a value the org layer sets is not the repository's doing, a repository value equal to the inherited one is not reported, and neither is one that widens the scan (a lowered threshold, a raised size limit).

| Part | What it counts |
|---|---|
| files excluded | Regular files that only the repository's own `exclude_paths` patterns keep out of this scan. A file that a default exclude, an org pattern or `--exclude` leaves out anyway is not counted, and neither is a real `.zeppelin-allow` or cache file. The files are counted, not read |
| plugins off | Plugins that the repository's `[plugins] enabled` leaves out and that did not run |
| detectors off | Detectors that an `enabled_detectors` list of the repository leaves out |
| findings suppressed | Findings suppressed by a suppression list the repository extended (gitleaks `suppress_placeholder_values`, `structured_pii` `false_positive_hints`); see [Finding counts](#finding-counts). The count covers every finding that list suppressed |

Every other setting on the narrowing side is one of the settings in the number at the front and is listed with `--verbose`: a threshold `raised`, a size limit or a confidence value `lowered`, a hint or term list with `entries added`, a list with `entries removed`, a switch `switched off` or `switched on`, and `changed` for a setting that works both ways. `exclude_paths` is also listed, with `patterns added`, when no file counts but gitleaks scanned git history, where the patterns filter findings too, and the repository has a pattern that no default exclude, org pattern or `--exclude` gives as well. The top-level `false_positive_hints` shorthand shows up under the two plugin options it fills.

The line is information, not a warning: it is not printed when nothing was narrowed, it does not go to stderr, and it changes neither the TLP level nor the exit code. A plugin that did not run keeps its own warning on stderr. The report covers the repository's file only: what the org configuration or a command-line option (`--exclude`, `--disable-plugin`) narrowed is the choice of whoever runs the scan and is not in it. The JSON, SARIF and result-json outputs carry the same record (see [§6](#6-output-formats)), and the TUI shows the line above the findings. It holds counts and names only, never a pattern, a hint or another value from the file.

---

## 5. How the scanning pipeline works

Understanding the pipeline helps explain why a finding's confidence in the output may differ from what the plugin originally assigned, and what the `[test]` flag means.

```
Plugins scan files
       |
       v
Deduplication              Findings from overlapping plugins are merged.
       |                   Same file + line + category keeps the highest confidence.
       v
Context adjustment         Three passes (see below).
       |
       v
Allow-list resolution      .zeppelin-allow files and inline comments are applied.
       |
       v
Confidence thresholds      Each finding is assigned a trust level (CONFIRMED / REVIEW / LOW / SUPPRESSED).
       |
       v
TLP classification         Worst active finding determines GREEN / AMBER / RED.
```

### Context adjustment

This pass runs after deduplication and adjusts confidence based on context signals. Four sub-passes run in a fixed order:

**1. Structured context lowering**

Some patterns produce false positives because a keyword appears in a structured identifier rather than as a real key-value assignment. The current case: AWS ARNs such as `arn:aws:secretsmanager:us-east-1:123456789012:secret:my-service` contain the word `secret` as a field separator, not as a hardcoded password. When a `hardcoded-secret` finding falls on a line that contains an ARN, its confidence is halved.

This only affects `hardcoded-secret` findings. Other detectors use structural validation (checksums, PEM headers, URI parsing) that makes them immune to this class of false positive.

**1.5. File-type context adjustment**

Zeppelin understands the structure of common file formats and uses that structure as additional evidence. Four file types are handled:

- **.env files** (`.env`, `.env.local`, `.env.production`, etc.): the key name on each `KEY=value` line is classified and used to boost matching findings. `DATABASE_URL=...` boosts a SECRET finding by +0.10 because that key name is near-certain evidence of a real credential. `HOST=10.0.0.1` boosts an INFRASTRUCTURE finding by +0.08. The matching is segment-aware: `MY_APP_DATABASE_URL` matches `DATABASE_URL`, but `PASSPORT_NUMBER` does not match `PASS`.

- **Credential files** (`credentials`, `.credentials`, `.htpasswd`, `.netrc`, `_netrc`, `.pgpass`): the filename itself is sufficient evidence. All findings in these files receive a category-appropriate confidence boost regardless of their content.

- **CSV files**: column headers determine whether a numeric value is likely PII or business data. Headers are normalized (spaces become underscores, so `"First Name"` matches `first_name`). Short-form aliases are supported (`fname`, `lname`, `cc_number`, `dob`, etc.). A 9-digit number in an `ssn` column gets a +0.08 boost. The same number in an `order_id` column gets its confidence lowered by ×0.6, because the column context is counter-evidence. This specifically targets detectors susceptible to numeric false positives (`bsn`, `ssn`, `steuer_id`, `cpr`, `phone`, `aws-account-id`). Detectors with structural validation (`iban`, `email`) are not affected regardless of column. When a value appears in multiple columns, the highest-impact column wins (PII > business > unclassified). Each CSV column is treated as a separate location — multiple PII findings on the same row (e.g., email in one column, SSN in another) are all reported independently.

- **JSON and YAML files**: the key name on the same line as a finding is checked against the same keyword lists used for `.env` files. `"password": "abc123"` boosts the SECRET finding; `host: 10.0.0.1` boosts the INFRASTRUCTURE finding.

### Structured data detection

Beyond confidence adjustment, Zeppelin detects PII in CSV, JSON, and YAML files using column headers and key names as direct evidence. The `structured_pii` plugin classifies each column header or key name using a shared keyword registry and generates findings where regex-based detection cannot work — most notably person names, physical addresses, and dates of birth.

A column named `firstName` in a CSV alongside `email` and `phone` columns is overwhelmingly likely to contain real names. The column header IS the evidence — NER or regex validation of the cell value is not required. The same principle applies to JSON and YAML keys.

**What it detects:**
- **Names** — `first_name`, `last_name`, `customer_name`, `fname`, `lname`, `maiden_name`, and non-English equivalents (`naam`, `achternaam`, `vorname`, `nachname`, `fornavn`, `etternavn`, etc.)
- **Addresses** — `street`, `city`, `shipping_address`, `billing_address`, `street_address`
- **Postal codes** — `zipcode`, `postal_code`, `postcode`, `zip_code`
- **Dates of birth** — `date_of_birth`, `birthday`, `dob`, `geboortedatum`, `geburtsdatum`

**What it skips** (handled by `regex_pii`): email, phone, national IDs (BSN, SSN, etc.), financial identifiers (IBAN, credit card). These are detected by pattern matching on cell values, not column headers or key names.

**Ambiguous headers/keys**: Column names and keys like `name` receive low confidence (0.35, SUPPRESSED alone) — they could mean product name, server name, etc. With PII siblings they reach visibility: `name` + `email` = 0.40 (LOW). Address-type ambiguous headers (`address`, `addr`, `zip`, `plz`) start at 0.20 (SUPPRESSED) and follow the same boosting pattern.

**camelCase support**: Headers and keys like `firstName`, `lastName`, `streetAddress` are normalized before classification (`firstName` → `first_name`), so both camelCase and underscore conventions are supported.

**Rule IDs**: CSV findings use `column-inferred-name`, `column-inferred-address`, and `column-inferred-dob`. JSON/YAML findings use `key-inferred-name`, `key-inferred-address`, and `key-inferred-dob`. The distinct IDs allow them to be allow-listed and filtered independently.

**False-positive suppression**: Use `false_positive_hints` to suppress findings where the value contains org-specific non-name terms. A JSON `name: "Acmecorp Treasury"` under a name key will be suppressed if `"acmecorp"` or `"treasury"` appears in the hints list. Matching is word-level and case-insensitive. Multi-word hint entries (e.g., `"acme corp"`) require all words to be present in the value to suppress. A suppressed value is not dropped: its finding is counted as suppressed and listed with `--show-suppressed`, followed by `suppressed by plugins.structured_pii.false_positive_hints`. Set this at the top level (`false_positive_hints = [...]` outside any section) to apply to both `structured_pii` and `presidio_pii` at once; use `[plugins.structured_pii] false_positive_hints` for terms specific to this plugin only.

**Sibling co-occurrence in JSON/YAML**: When multiple PII-classified keys appear in the same JSON or YAML mapping, findings boost each other. Each additional PII sibling key adds +0.05 confidence (capped at +0.30 total). A YAML mapping with `first_name`, `last_name`, and `email` keys gives the name findings a +0.10 sibling boost (two PII siblings each). This reflects the real-world signal: a record with multiple PII-labelled fields is overwhelmingly likely to contain real personal data.

Example — a YAML file with three co-occurring PII keys:

```yaml
employee:
  first_name: Jan        # key-inferred-name, base 0.70 + 0.10 sibling boost = 0.80 (CONFIRMED)
  last_name: de Vries    # key-inferred-name, base 0.70 + 0.10 sibling boost = 0.80 (CONFIRMED)
  email: jan@example.nl  # detected by regex_pii, not structured_pii
```

Both name findings are lifted from REVIEW (0.70) to CONFIRMED (0.80) by the sibling context. The pipeline co-occurrence pass (Pass 2) is skipped for these findings because the sibling boost already accounts for the co-location evidence (`co_occurrence_applied: true` in JSON output).

**2. Co-occurrence boosting**

When two findings with different detectors appear close together, that co-location is corroborating evidence. A BSN and an email on the same line is more likely to be real PII data than either finding alone. Boosts are additive and capped at 0.95 (`boost_cap`); the cap only limits how far a boost raises a confidence, it never lowers a finding that is already higher:

| Proximity | Confidence boost |
|-----------|-----------------|
| Same line | +0.08 |
| Adjacent line (±1) | +0.06 |
| Nearby (±2 lines) | +0.04 |

The same detector type is counted at most once per finding, at its closest distance. Findings without a line number do not participate in boosting.

**3. Test context flagging**

Findings in test files are marked with `[test]` in the output (and `"test_context": true` in JSON). A file is considered a test file if its path contains a test directory (`tests/`, `test/`, `testing/`, `fixtures/`, `mock/`, `mocks/`, `testdata/`, `__tests__/`) or matches a test file naming convention (`test_*.py`, `*_test.go`, `*.test.ts`, `*.spec.js`, `*Test.java`, `test_*.rb`, `*_test.dart`, `conftest.py`, etc.).

**The `[test]` flag does NOT lower confidence or change TLP.** A finding marked `[test]` is still a real finding. If test data contains real PII or real credentials, that is a problem regardless of where the file lives. Use the allow-list to acknowledge known-safe test fixtures with a justification.

**4. PII dataset flagging**

When a CSV file has 3 or more PII-classified columns (including columns handled by `regex_pii`), all findings in that file are marked with `[pii-dataset]` in the output (and `"pii_dataset": true` in JSON metadata). This flag signals that the file is a PII dataset — not just a file with an incidental PII value, but a structured export of personal data.

**The `[pii-dataset]` flag does NOT change confidence or TLP.** It is an informational signal to help prioritize review. A CSV with 10 PII columns deserves more attention than a config file with one email address, even if both produce RED findings.

The threshold (default: 3 PII columns) is configurable:

```toml
[plugins.structured_pii]
pii_dataset_threshold = 5  # require 5 PII columns to set the flag
```

### Transparency: `original_confidence`

Whenever context adjustment changes a finding's confidence, the plugin-assigned value is saved as `original_confidence`. In verbose mode (`-v`), the terminal output shows both values. In JSON output, `original_confidence` appears when non-null, making the adjustment fully auditable.

Example: a `hardcoded-secret` finding with plugin confidence 0.65 on an ARN line will show `confidence: 0.325` and `original_confidence: 0.65` in the output.

### Trust levels and TLP

After context adjustment, confidence thresholds determine each finding's trust level:

| Trust level | Confidence | Effect on TLP |
|-------------|------------|---------------|
| CONFIRMED | >= 0.8 | Applies its category's TLP level |
| REVIEW | 0.6 – 0.8 | Applies its category's TLP level; flagged for review |
| LOW | 0.4 – 0.6 | Reported, but does NOT affect TLP classification |
| SUPPRESSED | < 0.4, or set aside by a plugin's suppression list | Hidden by default; shown with `--show-suppressed` |

TLP is determined by category + rule, not confidence:

- SECRET finding (credentials, any trust level above LOW) → RED
- PII finding with a payment-card rule_id (`credit_card`, `creditcard`, `cc_number`, `cc_num`) → RED — this is the **PCI** bucket (cardholder PAN data only)
- Any other PII finding (names, email, BSN, SSN, phone, IBAN, bank account, …) → AMBER
- INFRASTRUCTURE or CUSTOM finding → AMBER
- No active findings above LOW → GREEN

A REVIEW-level secret is still a possible RED finding — it is not downgraded to AMBER.

> **Note on the PCI → RED escalation.** The classification rule above
> escalates PII findings with a payment-card `rule_id` to RED, but **no
> production detector currently emits those `rule_id`s**. `regex_pii`
> ships with BSN / IBAN / SSN / email / phone detectors and no card
> detector; `structured_pii` skips the `financial` subtype, so a column
> or key named `credit_card` is not reported either. So in practice
> today card numbers produce no finding at all: a repository containing
> them classifies as GREEN, or as AMBER or RED only because of its other
> findings. The classification rule is the contract; the
> detector that fills it — a payment-card-number (PAN) detector with
> checksum validation — has not been built yet. The day
> that detector lands, the same scan will produce RED with no further
> code change here.

---

## 6. Output formats

### Terminal (default)

Rich, coloured output with a findings table. Intended for local development.

### Non-interactive (`--non-interactive`)

Plain text output. Use this in CI/CD pipelines where rich formatting would produce noise.

```
TLP: RED
Findings: 2 active, 0 allowed
  PII bsn data/seed.csv:12 (95%) 12******* (len=9)
  SECRET github-pat .env:1 (85%) **************************************** (len=40)
```

File names that are not valid UTF-8 are printed with each undecodable byte as `\xNN` (for example `schl\xfcssel.jks`), in this and every other output format, and in warnings and `zeppelin clean` output; see [Mechanism 2](#mechanism-2-zeppelin-allow-files) for using that name in an allow entry.

Control characters in a file name, a rule id or any other text taken from the repository are shown as escapes wherever a person reads them: the terminal and non-interactive formats, warnings and errors, `--verbose` logs, `zeppelin baseline` and `zeppelin clean` output, and the TUI. A file named `conf`, an escape character, `[2J`, a line break and `TLP: GREEN.env` is reported on one line as `conf\x1b[2J\nTLP: GREEN.env`, so a file name cannot clear the screen or add a line to the report. The same goes for Unicode line separators and the characters that reverse the reading direction (`\u202e`). JSON, SARIF and result-json keep the exact text, in JSON's own escapes.

gitleaks reports such names with the replacement character `�` in place of each undecodable byte, so two files can look identical to it (`conf\xe9.env` and `conf\xe8.env` both become `conf�.env`). Zeppelin attributes the finding to the scanned file whose bytes contain the secret, on the reported line if possible. When it cannot find the secret in any scanned file with that name — gitleaks decoded it from base64, say — it reports the finding against every one of them and marks each `[ambiguous-file]` (JSON: `"file_attribution": "ambiguous-file-name"` and the candidate names in `"file_attribution_candidates"` under `metadata`, plus a note in `description`). Review those files; the confidence is not lowered.

A finding reported under such a shared name is never dropped while a scanned file has that name, and a guess is always marked `[ambiguous-file]`. The price is one possible false alarm: if the secret sits only in a file you excluded (or, in a diff scan, did not change) and a scanned file shares its reported name, the scanned file gets the finding, marked `[ambiguous-file]`, with a note that a file outside the scan shares the name and may be the one that holds it. Zeppelin does not read files outside the scan and cannot tell which of the two gitleaks meant, so it reports rather than assumes. If the scanned file is clean, add an allow entry for the finding, rename one of the files, or remove the secret from the excluded file.

Every finding line ends with `(len=N)` — the exact character count of the raw match, alongside the redacted value. Since the redacted value shows at most the first 4 characters, the length is a far more reliable fingerprint for matching a log line to a specific finding than counting trailing asterisks when allow-listing from CI output alone. The same suffix appears in the rich terminal table's Match column.

**How much of a match is shown.** The redacted value is one asterisk per hidden character, in every output format:

- A SECRET finding, and a card number, shows no character at all, whatever its length. So does every other finding on the same line as one (and every finding in a file that holds a secret without a line number, such as a Docker `config.json`), and every finding in the same file whose match is part of a secret's match or contains it: a detector can report a piece of a password as a host name or an e-mail address, and its first characters would be the password's. Such a finding is still reported under its own category; only its match is masked completely.
- Any other finding shows a quarter of its match, at most four characters, and nothing when that would be a single character:

  | Match length | 1-7 | 8-11 | 12-15 | 16 and longer |
  |---|---|---|---|---|
  | Characters shown | 0 | 2 | 3 | 4 |

- The match of an allow entry (`zeppelin clean`, the allow-list screen of the TUI) shows no character: an entry names a rule, not a category.
- A `--verbose` log line names a value a plugin considered (a person-name candidate, a placeholder it set aside) by asterisks only, so by its length: the line is written before the scan knows whether the value is a piece of a secret.

This follows the secrets Zeppelin reports, line by line and match by match. A copy of a password that is not itself reported as a secret keeps the prefix of what it is reported as, at most four characters: the password of a connection URL repeated on another line (`reuse <password>@host` is an e-mail address there; the URL as a whole is the secret, and the copy is not the whole URL), a scheme-less `user:password@host`, or a commented-out line of a `.netrc` file.

Secrets of the same length therefore have the same redacted value; tell them apart by rule, file, line and, in JSON, `id`. To see a match in full, unmask it in the TUI.

### JSON (`--format json`)

```json
{
  "tlp_level": "red",
  "counts": {
    "total": 2,
    "active": 2,
    "active_by_trust": { "confirmed": 1, "review": 1, "low": 0 },
    "allowed": 0,
    "suppressed": 0
  },
  "findings": [
    {
      "id": "a1b2c3d4e5f6a7b8",
      "rule_id": "bsn",
      "category": "pii",
      "severity": "high",
      "confidence": 0.95,
      "original_confidence": null,
      "trust_level": "confirmed",
      "file_path": "data/seed.csv",
      "line_number": 12,
      "match_redacted": "12*******",
      "match_length": 9,
      "description": "Dutch Burgerservicenummer (BSN)",
      "plugin": "regex_pii",
      "allowed": false,
      "allow_reason": null,
      "metadata": {}
    }
  ],
  "scan_coverage": {
    "files_not_read": {
      "total": 1,
      "by_reason": { "binary": 1, "too_large": 0, "unreadable": 0 },
      "files": [
        { "path": "assets/logo.png", "reason": "binary", "plugins": ["regex_pii", "secrets_regex"] }
      ]
    },
    "narrowed_by_repo_config": {
      "narrowed": true,
      "files_excluded": 12,
      "plugins_disabled": ["gitleaks"],
      "detectors_disabled": { "regex_pii": ["personnummer", "foedselsnummer"] },
      "findings_suppressed": 1,
      "options": [
        { "option": "exclude_paths", "change": "added" },
        { "option": "plugins.enabled", "change": "removed" },
        { "option": "thresholds.medium", "change": "raised" },
        { "option": "plugins.regex_pii.enabled_detectors", "change": "removed" },
        { "option": "plugins.structured_pii.false_positive_hints", "change": "added" }
      ]
    }
  }
}
```

`scan_coverage.files_not_read` lists the [files that were not read](#files-that-were-not-read): `total`, the number per reason in `by_reason` (all three keys are always present), and in `files` one object per file, ordered by path, with the reason and the plugins that did not read it. The object is always present; when every file was read, the counts are zero and `files` is empty.

`scan_coverage.narrowed_by_repo_config` says [what the repository's configuration narrowed](#what-the-repositorys-configuration-narrowed). `narrowed` is `true` exactly when `options` is not empty. `options` lists the settings by their path in `.zeppelin.toml`, each with a `change`: `raised`, `lowered`, `added`, `removed`, `enabled`, `disabled` or `changed`. The object is always present; when nothing was narrowed, the counts are zero and the collections are empty. It never holds a value from the file.

`match_length` is an integer equal to the character count of the raw match, alongside the redacted `match_redacted` value — the same length shown as `(len=N)` in plain and rich output. It is reported even when the match is short enough that `match_redacted` is fully asterisks with no visible prefix.

`counts.active` is a rollup of all non-allowed, non-suppressed findings. `counts.active_by_trust` breaks that total down by trust level — the three sub-keys (`confirmed`, `review`, `low`) always sum to `active`. The invariant `active == confirmed + review + low` always holds.

> **Note:** A scan can be GREEN while `active` is greater than zero, if all active findings are `LOW`-trust. `LOW`-trust findings are reported but do not affect the TLP classification. The TLP verdict lives in the top-level `tlp_level` field — not in `counts.active`.

When a finding is allowed, `allow_source` indicates how it was allowed — `"file"` for `.zeppelin-allow` entries, `"inline"` for inline source comments:

```json
{
  "allowed": true,
  "allow_reason": "Test fixture with synthetic data",
  "allow_source": "file"
}
```

When context adjustment modifies a finding's confidence, `original_confidence` holds the plugin-assigned value and `metadata` carries details:

```json
{
  "rule_id": "hardcoded-secret",
  "confidence": 0.325,
  "original_confidence": 0.65,
  "metadata": {
    "confidence_lowered": true,
    "lowering_reason": "keyword appears in AWS ARN structure"
  }
}
```

```json
{
  "rule_id": "email",
  "confidence": 0.78,
  "original_confidence": 0.70,
  "metadata": {
    "confidence_boost": 0.08,
    "boost_reason": "co-occurring findings within 2 lines"
  }
}
```

File-type context adjustments also record their reason in `metadata`:

```json
{
  "rule_id": "connection-string",
  "confidence": 0.95,
  "original_confidence": 0.85,
  "metadata": {
    "file_type_adjustment": true,
    "file_type": "env",
    "file_type_context": "key=DATABASE_URL"
  }
}
```

```json
{
  "rule_id": "bsn",
  "confidence": 0.57,
  "original_confidence": 0.95,
  "metadata": {
    "file_type_adjustment": true,
    "file_type": "csv",
    "file_type_context": "column=order_id",
    "confidence_lowered": true,
    "lowering_reason": "numeric pattern in business column 'order_id'"
  }
}
```

A finding's `metadata` never contains that finding's own matched value, nor the string it was taken from. Each plugin declares which of its metadata keys may be printed; any other entry is shown as `"[redacted-key-N]": "[redacted]"` — neither its value nor its name. Printed values, and `description`, are additionally scrubbed: the finding's own match is replaced by asterisks (no visible prefix here, whatever the category), and in URLs the credentials (`user:password@`) and the query string are replaced by `***`.

> **Where host names appear.** Only as the match of an INFRASTRUCTURE finding, which is masked like every match — completely when it is on the line of a credential, as in the example below. A finding for a credential carries no host — not in `metadata`, not in `description`. The system a credential belongs to is reported as a separate INFRASTRUCTURE finding on the same file and line (`connection-string-host`, `odbc-connection-string-host`, `pgpass-host`, `netrc-host`, `docker-auth-registry`), and that finding's metadata holds no copy of the host, no port and no source either: only the scheme or format and a host class. To see the host in full, open the INFRASTRUCTURE finding in the TUI and unmask it.

For a connection string this means the password finding carries the scheme and nothing about the host, and the host finding carries the scheme and the host's class:

```json
{
  "rule_id": "connection-string",
  "match_redacted": "**************************************************************************",
  "match_length": 74,
  "metadata": { "scheme": "postgres" }
}
```

```json
{
  "rule_id": "connection-string-host",
  "match_redacted": "*****************************",
  "match_length": 29,
  "metadata": { "scheme": "postgres", "host_class": "internal" }
}
```

`host_class` is one of `internal`, `private` or `public`. It is omitted when the host is not certain — for instance when the URL's password contains characters that make it impossible to tell where the host starts — in which case the host finding carries the scheme only.

Pass `--show-suppressed` to also include a `"suppressed"` array. A finding in it that a suppression list set aside has a `suppressed_by` member with the option, for example `"plugins.gitleaks.suppress_placeholder_values"`; a finding that is suppressed for its confidence has no such member.

#### Aggregation fields

Every JSON scan result includes two aggregation blocks: `counts_by_category` and `counts_by_rule`. Both use three sub-objects aligned with the three finding buckets: `active`, `allowed`, and `suppressed`.

`counts_by_category` breaks down finding counts by category. All four category keys are always present in all three sub-objects, even when zero, so consumers can rely on fixed keys.

`counts_by_rule` breaks down finding counts by rule ID. Only rules with at least one finding appear in each sub-object. Entries within each sub-object are sorted by count descending; ties are broken alphabetically.

```json
{
  "tlp_level": "amber",
  "counts": {
    "total": 10,
    "active": 6,
    "active_by_trust": { "confirmed": 3, "review": 2, "low": 1 },
    "allowed": 2,
    "suppressed": 1
  },
  "counts_by_category": {
    "active":     { "SECRET": 3, "PII": 2, "INFRASTRUCTURE": 1, "CUSTOM": 0 },
    "allowed":    { "SECRET": 1, "PII": 1, "INFRASTRUCTURE": 0, "CUSTOM": 0 },
    "suppressed": { "SECRET": 0, "PII": 1, "INFRASTRUCTURE": 0, "CUSTOM": 0 }
  },
  "counts_by_rule": {
    "active":     { "PASSWORD_IN_ENV": 3, "EMAIL_ADDRESS": 2, "INTERNAL_HOST": 1 },
    "allowed":    { "AWS_ACCOUNT_ID": 1, "BSN": 1 },
    "suppressed": { "EMAIL_ADDRESS": 1 }
  },
  "findings": [ ... ]
}
```

`counts_by_category` and `counts_by_rule` use the three finding-bucket sub-objects (`active`, `allowed`, `suppressed`) only — they do not carry a trust breakdown.

#### `--group-by`

Pass `--group-by rule` or `--group-by category` to restructure the `findings` value from a flat array into a three-bucket object — `active`, `allowed`, and `suppressed` — with findings grouped within each bucket. This is useful for scripts or dashboards that need findings pre-separated and pre-grouped.

```bash
zeppelin scan . --format json --group-by rule
zeppelin scan . --format json --group-by category
```

With `--group-by rule`, each bucket is a dict keyed by `rule_id`. Within `active`, keys follow the same order as `counts_by_rule.active` (count descending, alphabetical tie-break). The same ordering applies to the `allowed` and `suppressed` buckets — each uses its own `counts_by_rule` sub-object (count descending, alphabetical tie-break):

```json
{
  "findings": {
    "active": {
      "PASSWORD_IN_ENV": [
        { "rule_id": "PASSWORD_IN_ENV", "category": "secret", "file_path": "app.env", ... }
      ],
      "EMAIL_ADDRESS": [
        { "rule_id": "EMAIL_ADDRESS", "category": "pii", "file_path": "users.csv", ... }
      ]
    },
    "allowed": {
      "AWS_ACCOUNT_ID": [
        { "rule_id": "AWS_ACCOUNT_ID", "allowed": true, ... }
      ]
    },
    "suppressed": {
      "POSSIBLE_SECRET": [
        { "rule_id": "POSSIBLE_SECRET", ... }
      ]
    }
  }
}
```

With `--group-by category`, each bucket is a dict keyed by uppercase category name in canonical order (`SECRET` → `PII` → `INFRASTRUCTURE` → `CUSTOM`). Only populated categories appear within each bucket:

```json
{
  "findings": {
    "active": {
      "SECRET": [ { "rule_id": "PASSWORD_IN_ENV", "category": "secret", ... } ],
      "PII":    [ { "rule_id": "EMAIL_ADDRESS", "category": "pii", ... } ]
    },
    "allowed": {
      "SECRET": [ { "rule_id": "AWS_ACCOUNT_ID", "allowed": true, ... } ]
    },
    "suppressed": {
      "PII": [ { "rule_id": "POSSIBLE_NAME", ... } ]
    }
  }
}
```

Active, allowed, and suppressed findings are always strictly separated — no finding appears in more than one bucket. Suppressed findings are always included in the `suppressed` bucket regardless of `--show-suppressed`. `counts_by_category` and `counts_by_rule` are always present regardless of grouping.

`--group-by` has no effect when used with `--format terminal`, `--format sarif`, or `--format result-json` — a warning is printed to stderr and the scan continues normally.

When `--group-by` is active, `--show-suppressed` has no effect on the top-level output — suppressed findings are already included in `findings.suppressed` for all three buckets. A note is written to stderr when both flags are passed together.

### SARIF (`--format sarif`)

SARIF 2.1.0 output, compatible with GitHub Advanced Security and other CI/CD tools that consume SARIF.

```bash
zeppelin scan . --format sarif > results.sarif
```

Severity mapping:

| Zeppelin severity | SARIF level |
|-------------------|-------------|
| CRITICAL / HIGH | `error` |
| MEDIUM | `warning` |
| LOW | `note` |
| Allow-listed | `none` (with suppression entry) |

Allow-listed findings appear in SARIF with `level: "none"` and a `suppressions` array containing the justification — so reviewers can see what was acknowledged and why.

The TLP level is stored in `runs[0].properties.tlpLevel`. The [files that were not read](#files-that-were-not-read) are in `runs[0].properties.scanCoverage.filesNotRead`, with `total`, `byReason` and `files` (`uri`, `reason`, `plugins`). [What the repository's configuration narrowed](#what-the-repositorys-configuration-narrowed) is in `runs[0].properties.scanCoverage.narrowedByRepoConfig`, with `narrowed`, `filesExcluded`, `pluginsDisabled`, `detectorsDisabled`, `findingsSuppressed` and `options`.

SARIF carries no match and no metadata. The finding description in `message.text` and `shortDescription.text` is scrubbed the same way as in JSON output.

---

## 7. Plugins

### Available plugins

| Plugin | Type | What it detects | Enabled by default |
|--------|------|-----------------|-------------------|
| `regex_pii` | Internal | Structured PII: BSN, Steuer-ID, SSN, Swedish personnummer, Norwegian fødselsnummer, Danish CPR, IBAN, email, phone numbers | Yes |
| `gitleaks` | External wrapper | Secrets: API keys, tokens, private keys, passwords (many provider-specific rules) | Yes — fails loud if binary absent |
| `secrets_regex` | Internal | Secrets: connection strings, passwords in URLs, Oracle JDBC, ODBC, hardcoded passwords, private keys, JWTs, AWS AKIA, GitHub PATs | Yes |
| `infrastructure` | Internal | Private IPs, CIDRs, AWS ARNs, cloud resource IDs, internal hostnames, env URLs | Yes |
| `presidio_pii` | Internal | Unstructured PII: person names via NER. Requires a spaCy model (`python -m spacy download en_core_web_lg`); presidio-analyzer is bundled. | Yes — fails loud if spaCy model absent |
| `structured_pii` | Internal | CSV column-inferred and JSON/YAML key-inferred PII: person names, addresses, DOB detected via column header or key name classification | Yes |
| `test_plugin` | Internal | Synthetic findings for pipeline validation | No |

### Presidio and NER-based name detection

The `presidio_pii` plugin uses Microsoft Presidio with spaCy's `en_core_web_lg` NER model to detect person names that regex patterns cannot catch — names like "Jan de Vries" or "Maria Elena Rodriguez" in comments, documentation, or configuration values.

The model often tags a name together with a comment marker or neighbouring text, such as `# Klaus von Braun`. Such a match fails name validation as a whole, so Zeppelin reports the name inside it (`Klaus von Braun`) on its own. A name is still missed when the model tags nothing there, when only one word of it is left, when it is written in lower case, or when it is written as `Surname, Given` with fewer than two words on each side of the comma. A name recovered from a CSV cell can replace another plugin's finding of the same text, so the rule id becomes `person-name`; an allow entry written for the other rule id no longer covers it. A recovered name also counts for [co-occurrence boosting](#context-adjustment), so findings near it can gain confidence; where it replaced another plugin's finding, a name finding next to it can lose some. The exact rule is in the spec capability `plugins-presidio-pii`, requirement `name-recovery`.

The NER model was trained on web text (news articles, Wikipedia), not code repositories. It has no knowledge of technology terms or product names. Title Case phrases that structurally resemble person names can trigger false positives — examples: "Setup Terraform" in a GitHub Actions workflow, "Active Directory" in configuration comments, or "Hourly EventBridge" in technical documentation.

Zeppelin mitigates this with:
- **Conservative confidence tiers** — Presidio's flat 0.85 score is mapped to Zeppelin's evidence-based tiers. Most two-word Title Case matches land at 0.70 (REVIEW), flagged for human judgment rather than treated as confirmed PII.
- **Configurable false-positive suppression** — A shipped list of ~70 technical terms (cloud platforms, containers, IaC, auth/security) reduces confidence for matches that look like technical vocabulary. The list is configurable and extendable. See [False Positive Suppression](#false-positive-suppression) below.
- **Single-word suppression** — Single Title Case words receive an additional 0.5× penalty and are almost always suppressed below visibility threshold.
- **Title Case validation** — Matches that fail Title Case checks (lowercase, camelCase, snake_case) are rejected before becoming findings.
- **Easy allow-listing** — The interactive TUI (`zeppelin interactive`) lets you quickly review and accept false positives with contextual reason suggestions.

If Presidio produces too many false positives for your codebase (e.g., infrastructure-as-code repos with many Title Case tool names), disable it:

```bash
zeppelin scan . --disable-plugin presidio_pii
```

Or permanently in `.zeppelin.toml`:

```toml
[plugins]
enabled = ["regex_pii", "secrets_regex", "gitleaks", "infrastructure", "structured_pii"]
```

The other plugins will continue to detect structured PII (emails, phone numbers, national IDs, IBANs) and names in structured files (CSV columns, JSON/YAML keys) without NER.

#### Languages and models

`languages` under `[plugins.presidio_pii]` lists the languages whose spaCy model analyses each file. The default is `["en"]`.

```toml
[plugins.presidio_pii]
languages = ["en", "nl"]
```

Each entry is a language code of two or three lowercase letters. The model is derived from the code: `en` → `en_core_web_lg`, `nl` → `nl_core_news_lg`, `de` → `de_core_news_lg`, `xx` → `xx_ent_wiki_sm`, any other code → `<code>_core_news_lg`. An entry cannot name a model or a path.

Every model must be installed as a package in the environment Zeppelin runs in:

```bash
python -m spacy download nl_core_news_lg
```

An added language model, such as `nl`, can tag much more code as a person than the English model does. Zeppelin then also recovers more phrases that are not names, such as product names and Title Case headings. Add recurring ones to [`false_positive_hints`](#false-positive-suppression).

Zeppelin never downloads or installs a model during a scan, and never loads one from a directory, so a model directory committed to the scanned repository is not used. A scan that needs a model that is not installed stops with exit code 255:

```
Error: plugin 'presidio_pii' failed: spaCy model nl_core_news_lg (language 'nl') is not installed, and Zeppelin never downloads a model during a scan. Install it with `python -m spacy download nl_core_news_lg`, or scan without person-name detection (CLI: --disable-plugin presidio_pii; TUI: Settings screen)
```

An entry that is not a language code, and an empty list, stop the scan the same way. This holds whichever configuration layer sets `languages`, the repository's own `.zeppelin.toml` included.

### False Positive Suppression

The `presidio_pii` plugin ships with a configurable suppression system for reducing false positives on technical vocabulary and organisation-specific words. It works out of the box with no configuration — you only need to configure it when the shipped defaults are insufficient for your environment.

#### The four word lists

**`technical_terms`** — words treated as evidence that a detected PERSON is a false positive. Ships with ~70 lowercase defaults covering cloud platforms, containers, IaC tools, and auth/security terms (`api`, `token`, `key`, `cloud`, `run`, `linting`, `setup`, `kubernetes`, `terraform`, `oauth`, etc.). Additive across config layers — your additions extend the shipped defaults; they do not replace them.

**`false_positive_hints`** — repo- or org-specific words known not to be person names in your context: company names, project codenames, customer identifiers. Ships empty. Additive across config layers.

**`technical_terms_exclude`** — words to remove from the merged `technical_terms` list. Use this when a shipped default collides with a legitimate person name in your organisation (e.g., if a colleague's surname happens to be "Cloud"). Additive across config layers.

**`false_positive_hints_exclude`** — words to remove from the merged `false_positive_hints` list. Additive across config layers.

#### Matching semantics

- **Case-insensitive**: entries are matched case-insensitively against the detected text.
- **Whole-word, not substring**: the detected text is split into words; a hint entry fires only if all of its words appear as distinct words in the match. `"cloud"` matches `"Cloud Formation"` but not `"CloudFormation"`.
- **Multi-word entries use AND semantics**: `"Fictitious Holdings"` only fires when both words appear in the detected text. A multi-word entry counts as one hit regardless of how many words it contains.

#### Graduated confidence penalty

The penalty scales with how many distinct entries from the merged list appear in the detected text:

| Unique hits | Penalty | Config key |
|---|---|---|
| 1 | −0.25 (default) | `hint_penalty_single` |
| 2 or more | −0.35 (default) | `hint_penalty_multiple` |

The rationale: two technical-term hits is stronger evidence of a false positive than one. Duplicate words in the match do not inflate the hit count — only unique matching entries are counted.

Examples with Tier 2 base confidence (0.70):

- `"Run Linting"` — 2 hits ("Run", "Linting"): 0.70 − 0.35 = **0.35** → suppressed
- `"Setup Alice"` — 1 hit ("Setup"): 0.70 − 0.25 = **0.45** → LOW trust, visible

#### Config layer merge

All four lists merge additively: org config adds to the shipped defaults, repo config adds to org and shipped. Exclude lists also merge additively — org and repo can each opt out of different defaults independently.

Final effective set at scan time:

```
(shipped ∪ org.technical_terms ∪ repo.technical_terms) − technical_terms_exclude
```

#### Configuration examples

**Top-level shorthand (recommended for most organisations)**

Use `false_positive_hints` at the top level to apply hints to both `presidio_pii` and `structured_pii` at once. You do not need to duplicate the list under each plugin section:

```toml
# .zeppelin.toml
# These hints are applied to all PII plugins.
false_positive_hints = ["acmecorp", "projectnova"]
```

**Plugin-specific additions**

Use `[plugins.presidio_pii]` or `[plugins.structured_pii]` when you need hints for only one plugin, or when you want to add plugin-specific terms on top of the shared list:

```toml
# .zeppelin.toml
# Shared hints applied to both plugins:
false_positive_hints = ["acmecorp"]

# Additional hints for presidio_pii only (e.g., NER-specific terms):
[plugins.presidio_pii]
false_positive_hints = ["codestep"]
technical_terms_exclude = ["cloud"]
hint_penalty_single = 0.25
hint_penalty_multiple = 0.40

# Additional hints for structured_pii only (e.g., column-value terms):
[plugins.structured_pii]
false_positive_hints = ["department"]
```

The lists are merged additively across sources: top-level + plugin-specific + config layers (org then repo). Each term appears only once in the final set regardless of how many sources list it.

Common user journeys:

| Goal | Action |
|---|---|
| Suppress a company name across all PII plugins | Add to top-level `false_positive_hints` |
| Suppress a term for `presidio_pii` only | Add to `[plugins.presidio_pii] false_positive_hints` |
| Suppress a term for `structured_pii` only | Add to `[plugins.structured_pii] false_positive_hints` |
| Remove a shipped default that is also a real name in your org | Add the term to `technical_terms_exclude` |
| Add a new universal technical term for all repos | Add to `technical_terms` in org config |
| Harden suppression (push 1-hit findings below threshold) | Increase `hint_penalty_single` to 0.40 |

### Controlling plugins at runtime

The `--enable-plugin` and `--disable-plugin` flags are available on `scan`, `ui`, and `interactive` commands.

```bash
# Add a plugin on top of the default set
zeppelin scan . --enable-plugin test_plugin

# Remove a plugin from the default set
zeppelin scan . --disable-plugin gitleaks

# Combine — only run test_plugin
zeppelin scan . --enable-plugin test_plugin --disable-plugin regex_pii --disable-plugin gitleaks
```

The flags apply to that one command only. In the TUI (`zeppelin interactive` / `zeppelin ui`) they apply to every scan of that session, but saving in the settings screen never writes them to `.zeppelin.toml`; to change the plugins a repository runs permanently, toggle them in the settings screen or set `[plugins] enabled` yourself. See [Settings screen](#settings-screen).

### Plugin confidence scores

| Plugin | Rule | Default confidence | Rationale |
|--------|------|--------------------|-----------|
| `regex_pii` | BSN, Steuer-ID, Personnummer, Fødselsnummer | 0.95 | Checksum validated |
| `regex_pii` | Danish CPR (with mod-11) | 0.92 | Date + mod-11 validated |
| `regex_pii` | IBAN | 0.95 | Mod-97 validated |
| `regex_pii` | Danish CPR (no mod-11, post-2007) | 0.75 | Date valid, mod-11 not applicable |
| `regex_pii` | Email (RFC 5321 compliant) | 0.95 | RFC 5321 validated via email-validator |
| `regex_pii` | Email (broad match only) | 0.85 | Passes regex but fails RFC 5321 |
| `regex_pii` | Phone | 0.95 | Validated by phonenumbers library |
| `regex_pii` | SSN | 0.85 | Range validated (no checksum exists) |
| `gitleaks` | High-specificity rules (AKIA, ghp_, etc.) | 0.90–0.95 | Unique prefix + entropy |
| `gitleaks` | Generic rules (generic-api-key, etc.) | 0.55–0.75 | Broad pattern, entropy-dependent |
| `gitleaks` | Other rules | 0.65–0.85 | Per-rule specificity + entropy |
| `secrets_regex` | Connection string (URI), remote host | 0.90 | Full URI parse + password present + not a placeholder |
| `secrets_regex` | URL with a password, any other scheme (`https://`, `ssh://`, ...), remote host | 0.85 | Same parse, but the scheme does not say a login is expected; stricter placeholder test |
| `secrets_regex` | Oracle JDBC (`jdbc:oracle:thin:user/password@...`), remote host | 0.90 | Prefix unique to Oracle JDBC + password present + not a placeholder |
| `secrets_regex` | Connection string or URL, localhost, real password | 0.75 | Real password, but localhost reduces leak severity |
| `secrets_regex` | ODBC/ADO.NET connection string | 0.85 | Key-value parse + password present + not a placeholder |
| `secrets_regex` | Hardcoded secret (HIGH keyword + entropy ≥ 4.0) | 0.80 | Unambiguous keyword (password, secret_key) + high entropy |
| `secrets_regex` | Hardcoded secret (MEDIUM keyword + entropy ≥ 4.0) | 0.70 | Slightly ambiguous keyword (token) + high entropy |
| `secrets_regex` | Hardcoded secret (HIGH keyword + entropy 3.0–4.0) | 0.65 | Specific keyword, lower entropy |
| `secrets_regex` | Hardcoded secret (MEDIUM keyword + entropy 3.0–4.0) | 0.60 | Weakest signal still above suppression threshold |
| `secrets_regex` | Private key (PEM, structurally validated) | 0.95 | PEM header/footer + valid base64 body — near-zero false positive rate |
| `secrets_regex` | Binary keystore (.p12, .pfx, .jks, .keystore) | 0.85 | Extension match only — cannot confirm file contents |
| `secrets_regex` | JWT (full validation: header + payload + alg + typ) | 0.80 | Three-part structure with valid JSON header/payload |
| `secrets_regex` | JWT (partial: alg present, no typ) | 0.75 | Very likely a JWT, minor uncertainty |
| `secrets_regex` | JWT (header-only decode with alg) | 0.70 | alg field makes random base64 collision unlikely |
| `secrets_regex` | AWS AKIA access key ID | 0.92 | AKIA prefix + 16-char alphanumeric — structurally unique |
| `secrets_regex` | GitHub PAT (ghp_, gho_, ghs_, ghu_, ghr_) | 0.92 | GitHub documented token format |
| `infrastructure` | Private IP, CIDR, AWS ARN | 0.95 | Structurally validated (ipaddress, partition check) |
| `infrastructure` | Cloud resource ID | 0.92 | Prefix + hex format nearly unique |
| `infrastructure` | Internal hostname | 0.85 | Internal TLD after exclusions |
| `infrastructure` | Environment URL | 0.75 | Subdomain keyword, weakest signal |
| `presidio_pii` | Person name (multi-word, high NER score) | 0.55–0.65 | NER score × 0.65 discount. REVIEW at best. |
| `presidio_pii` | Person name (single word) | 0.16–0.33 | Additional 0.5× penalty. Usually SUPPRESSED. |
| `structured_pii` | Column-inferred name (specific header: `first_name`, `last_name`, etc.) | 0.70 | Header is unambiguous name column; no value-level verification |
| `structured_pii` | Column-inferred name (ambiguous header: `name`) | 0.35 | Header could mean config/resource name; suppressed alone, reaches LOW with 1 PII sibling |
| `structured_pii` | Column-inferred address (specific: `street`, `city`, `shipping_address`) | 0.60 | Header-based; weaker signal than names |
| `structured_pii` | Column-inferred address (ambiguous: `address`, `addr`, `zip`, `plz`) | 0.20 | Header could mean IP/email/memory address; suppressed unless co-occurrence boosts |
| `structured_pii` | Column-inferred address (postal code: `zipcode`, `postal_code`, `postcode`) | 0.60 | Unambiguous postal code column |
| `structured_pii` | Column-inferred DOB (`date_of_birth`, `birthday`) | 0.65 | Unambiguous DOB column |
| `structured_pii` | Key-inferred name in JSON/YAML (specific: `first_name`, `voornaam`, etc.) | 0.70 + sibling boost | Same confidence tiers as CSV; sibling PII keys in the same mapping boost proportionally |
| `structured_pii` | Key-inferred name in JSON/YAML (ambiguous: `name`) | 0.35 + sibling boost | Suppressed alone, reaches LOW with 1 PII sibling |

### Configuring a specific plugin

```toml
# .zeppelin.toml
[plugins.gitleaks]
min_confidence = 0.5       # Floor for computed confidence (default: 0.1)
# binary and extra_args are org configuration (--org-config) or environment only;
# see "Gitleaks for secret detection" in section 2.
timeout = 600              # Seconds per gitleaks/git process (1-604800, default: 300); see "Scanning git history"

# Values to suppress (case-insensitive, quotes stripped).
# When a finding's matched value — after stripping surrounding quotes and
# whitespace — appears in this list, the finding is reported as
# suppressed, not as active. Useful for sanitised Terraform plans and
# .env.example files where placeholder strings trip gitleaks rules.
#
# Providing this option REPLACES the built-in defaults entirely.
# To extend them, list the defaults you want plus your additions.
#
# Built-in defaults:
#   REDACTED, CHANGEME, PLACEHOLDER, YOUR_SECRET_HERE, YOUR_API_KEY,
#   YOUR_TOKEN, REPLACE_ME, EXAMPLE, TODO, XXX, DUMMY
#
# suppress_placeholder_values = ["REDACTED", "CHANGEME", "MY_INTERNAL_SENTINEL"]
#
# Set to an empty list to disable suppression entirely:
# suppress_placeholder_values = []

[plugins.regex_pii]
enabled_detectors = ["bsn", "iban", "email"]  # Only run these detectors

[plugins.presidio_pii]
# Only PERSON is enabled by default. LOCATION is disabled due to high
# false positive rate on code repos (timezone strings, config values).
# Opt in to location detection:
# enabled_entities = ["PERSON", "LOCATION"]
ner_confidence_factor = 0.65   # NER discount (default: 0.65)
single_name_penalty = 0.5     # Extra penalty for single-word names (default: 0.5)
# languages = ["en", "nl"]     # Each needs its spaCy model installed (default: ["en"])

# False positive suppression — see "False Positive Suppression" section above.
# All four lists merge additively across config layers (org adds to shipped,
# repo adds to org+shipped). Only non-default additions need to be listed here.
#
# Prefer using top-level false_positive_hints (outside any section) to apply hints
# to both presidio_pii and structured_pii at once. Use this section only for terms
# specific to presidio_pii.
# false_positive_hints = ["acmecorp", "projectnova"]
#
# Opt out of a shipped default that collides with a real name in your org:
# technical_terms_exclude = ["cloud"]
#
# Tune penalty thresholds (default: 0.25 single, 0.35 multiple):
# hint_penalty_single = 0.25
# hint_penalty_multiple = 0.35

[plugins.secrets_regex]
# Run only specific detectors (default: all detectors enabled).
# Available: "connection-string", "odbc", "hardcoded-secret", "private-key",
#            "binary-keystore", "jwt", "aws-access-key", "github-pat"
# enabled_detectors = ["connection-string", "private-key", "jwt"]

# Skip files larger than this (bytes). Default: 1 000 000 (1 MB)
# max_file_size = 1000000

[plugins.structured_pii]
pii_dataset_threshold = 3          # PII columns needed for [pii-dataset] flag
name_confidence = 0.70             # Specific name columns (first_name, etc.)
name_ambiguous_confidence = 0.35   # Ambiguous 'name' column/key
address_confidence = 0.60          # Specific address columns
address_ambiguous_confidence = 0.20 # Ambiguous 'address', 'addr', etc.
dob_confidence = 0.65              # Date of birth columns
max_file_size = 16000000           # Skip files larger than 16 MB
sibling_boost_per_key = 0.05       # Boost per additional PII sibling key (JSON/YAML)
sibling_boost_cap = 0.30           # Maximum total sibling boost
# Suppress values containing these org-specific non-name terms (word-level, case-insensitive).
# Prefer using top-level false_positive_hints (outside any section) to apply hints to
# both structured_pii and presidio_pii at once. Use this section only for terms specific
# to structured_pii.
# false_positive_hints = ["acmecorp", "projectnova"]
```

### `secrets_regex` — what it detects

`secrets_regex` is an internal plugin that provides secret detection without any external dependencies. It ships enabled by default so that every Zeppelin install includes meaningful secret coverage. It is not a replacement for `gitleaks` — the two are designed to complement each other.

**What `secrets_regex` covers:**

| Detector | Rule ID | TLP |
|---|---|---|
| Database/broker URI connection strings (`postgres://`, `mysql://`, `redis://`, `mongodb://`, `amqp://`, `smtp://`, `ftp://`, `sftp://`, `ldap://`, `mssql://`) | `connection-string` | RED (+ AMBER for private/internal host) |
| Passwords in URLs of any other scheme: git remotes, package registries, webhooks, proxies (`https://user:password@host`, `ssh://`, `s3a://`, `rtsp://`, ...) | `connection-string` | RED (+ AMBER for the host) |
| Oracle JDBC connect strings (`jdbc:oracle:thin:user/password@host:1521/service`, `@//host`, connect descriptor) | `connection-string` | RED (+ AMBER for the host) |
| ODBC / ADO.NET key-value connection strings (`Server=...;Password=...`) | `odbc-connection-string` | RED (+ AMBER for private/internal host) |
| Context keyword + entropy (`password =`, `secret_key =`, `api_key =`, `access_token =`, `token =`) | `hardcoded-secret` | RED |
| PEM private keys — RSA, PKCS#8, OpenSSH, DSA, EC, encrypted variants | `private-key` | RED |
| Binary keystores by file extension (`.p12`, `.pfx`, `.jks`, `.keystore`) | `binary-keystore` | RED |
| JWTs (`eyJ...`) with header decode validation | `jwt` | RED |
| AWS access key IDs (`AKIA...`) | `aws-access-key` | RED |
| GitHub PATs (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`) | `github-pat` | RED |

**Dual findings for connection strings**

When a connection string contains a password AND a host that is private (RFC 1918) or internal (`.corp`, `.internal`, `.lan`, etc.), the plugin emits two findings from the same line:

- A SECRET finding for the password — category SECRET, TLP RED.
- An INFRASTRUCTURE finding for the host — category INFRASTRUCTURE, TLP AMBER.

The password may contain `/`, `@`, `:`, `?`, `#`, brackets or a quote: the credentials run up to the last `@` before the host. A URL without a password (`https://host/path@x`, `git@host`, `https://user@host`) is not a finding, and a URL outside the database/broker schemes reports its host only together with a password.

The SECRET finding does not name the host — not in its metadata, not in its description; the INFRASTRUCTURE finding on the same line does, as its (masked) match. Both can be allow-listed independently. This is useful when the password is a placeholder variable (`${DB_PASSWORD}`) but the host is a real internal address, or when the password is real but the host is already allow-listed. Localhost and documentation IP ranges (RFC 5737) do not produce an INFRASTRUCTURE finding.

**Placeholder handling**

The plugin suppresses findings when a value is clearly not a real secret. Three layers are applied in order:

1. **Exact blocklist**: `changeme`, `password`, `TODO`, `REPLACE_ME`, `example`, `admin`, `root`, and similar.
2. **Pattern detection**: `<your-api-key>`, `[placeholder]`, `XXXX`, `****`, `ALL_CAPS_WITH_UNDERSCORES`.
3. **Variable references**: `${VAR}`, `$VAR`, `{{ template }}`, `%(name)s`, `os.environ[...]`, `process.env[...]`.

In a database/broker connection string on a remote host only layers 2 and 3 apply: `postgres://root:password@prod-db.corp/` is reported, because a weak password is still a password. In a URL of any other scheme all three layers apply on every host, together with format templates (`%s`, `{}`, `$token`) and words that name a credential (`token`, `api_key`, `your-password-here`): `https://user:password@host` is how documentation writes the syntax. The price is that a weak real password there (`http://admin:admin@10.0.0.1/`) is not reported.

**Relationship to gitleaks**

`gitleaks` has a dedicated team maintaining many provider-specific prefix rules. `secrets_regex` does not try to replicate those. Instead, it covers patterns gitleaks handles poorly or not at all: full URI parsing that enables dual findings, context-aware keyword + entropy detection (gitleaks' `generic-api-key` rule produces many false positives), and structural PEM validation. If gitleaks is installed, both plugins run and the deduplication step merges any overlap.

### Scanning git history

With `scan_history = true` (see [Full example](#full-example)), gitleaks runs twice: once over the files on disk, as always, and once over every commit reachable in the repository. Files that are not committed yet are still scanned. A secret that was committed and later deleted or replaced is reported, even though the file is no longer there:

```
  SECRET github-pat [history] old/.env:1 CONFIRMED (95%) **************************************** (len=40)
```

- A finding from history is marked `[history]` in the terminal, plain output and TUI. In JSON its `commit` field holds the full commit SHA, and its description ends with `[found in git history, commit <first 12 characters of the SHA>; the file and line are as of that commit]`.
- A secret that is still in the same file in the working tree is reported once, as a working-tree finding; history only adds what the working tree no longer shows. A rotated value is reported twice: the current one from the working tree, the old one from history.
- `exclude_paths` (and the default excludes) apply to history findings by pattern. A history finding is kept even though its file no longer exists.
- A history finding in a file named `.zeppelin-allow` or `.zeppelin-cache.json` is dropped only when that file, as stored in the finding's commit, was a real allow file or a valid cache at the scan root (see [Zeppelin's own files](#zeppelins-own-files)). A cache that was committed in an older format is therefore reported from history.
- To accept a history finding (the secret was rotated and revoked, say), add an entry to `.zeppelin-allow` by `path` and `rule_id`, or by `match`; see [Allow-listing findings](#8-allow-listing-findings). An inline `# zeppelin: allow(...)` comment never accepts a history finding: its line number is that of an old commit, and today's line at that number may hold something else. For the same reason, the confidence adjustments that read the file (key names in `.env`, INI, JSON and YAML files, CSV columns) are not applied to history findings.
- When the scan root is a subdirectory of the repository, only history findings under that subdirectory are kept, with paths relative to it.
- A full scan (`zeppelin scan [PATH]`, and the TUI) scans all of the history. A diff scan (`--changed-since <base>`) scans the history of its own commits, `<base>..HEAD`: a secret added and removed again within a pull request is reported, marked `[history]`, also when the file it was in is gone. Scans of several paths and single-file scans cover the working tree only.
- A scan root with no `.git` in it or in any parent directory has no history: Zeppelin logs a warning and scans the working tree only. So does a repository without commits.
- Any other git problem fails the scan (exit 255) instead of reporting a result without history: git not installed, git refusing the repository, a `.git` file pointing at a missing directory, or a history git cannot read in full (a missing or corrupt object or packfile, a partial clone whose remote is gone). gitleaks itself reports such a history as clean, so Zeppelin runs the same `git log` walk gitleaks runs before the history run and fails if git does. A common case in CI containers is git refusing a checkout owned by another user ("dubious ownership"); the error then names the `git config --global --add safe.directory <path>` command that fixes it.
- Only the history in the clone is scanned. `actions/checkout` fetches one commit by default (`fetch-depth: 1`), and so do the checkout examples in [CI/CD integration](#12-cicd-integration); the composite action scans whatever checkout precedes it. The reusable `scan.yml` workflow fetches the full history for pull requests (`fetch-depth: 0`, needed for the diff) but only one commit for push, schedule and manual runs. On a shallow clone Zeppelin logs a warning that the history is incomplete and scans what is there; set `fetch-depth: 0` on the checkout to scan all of it.
- Only gitleaks scans history; the other plugins see the working tree only.
- The history of a nested repository or a submodule is not scanned from the outer repository's root (their current files are); scan it from its own root.
- gitleaks reads the changes `git log` shows for each commit, and by default git shows none for a merge commit. A secret introduced only in a merge commit's own changes (while resolving a conflict, for example) is therefore not seen by the history walk.

The history run reads every commit, and the check described above reads them once more with git (about a third to half of gitleaks' own history time), so a scan of a large or long-lived repository takes noticeably longer. The `timeout` option under `[plugins.gitleaks]` (300 seconds by default) applies to each of the three processes separately: the working-tree run, the git walk check and the history run. A full scan with history can therefore take about three times `timeout` before it fails, plus a few short git commands (up to 120 seconds each).

---

## 8. Allow-listing findings

Allow-listing suppresses a finding and marks it as reviewed. Every allow-list entry requires a mandatory justification — there are no silent suppressions.

A repository where all findings are allow-listed with justifications is classified as **GREEN**.

### Mechanism 1: Inline comments

Add a comment on the **same line** as the finding, or on the **line immediately above** it. Both placements are supported. This accommodates languages like HCL/Terraform where block-level comments must precede the value rather than trail it. Works in any file type that supports comments.

```python
# Python
TEST_BSN = "123456782"  # zeppelin: allow(bsn, reason="anonymized test fixture")
```

```javascript
// JavaScript / TypeScript
const API_KEY = "test-key-1234"  // zeppelin: allow(generic-api-key, reason="placeholder, rotated before deploy")
```

```terraform
# Terraform / HCL
# zeppelin: allow(private-ip, reason="VPC CIDR for dev environment, documented in RFC-42")
cidr_block = "10.0.0.0/16"
```

```markdown
<!-- Markdown / HTML -->
<!-- zeppelin: allow(email, reason="documentation example, RFC 2606 reserved domain") -->
Contact: user@example.com
```

For file types without comment syntax, use a `.zeppelin-allow` file instead.

### Mechanism 2: `.zeppelin-allow` files

Create a `.zeppelin-allow` TOML file in any directory. It applies to all findings in that directory and all subdirectories.

```toml
# src/tests/.zeppelin-allow

[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Anonymized test fixture — chosen to fail the 11-proef checksum"

[[allow]]
rule_id = "email"
match = "test@example.com"
reason = "RFC 2606 reserved domain, not a real email address"
```

Place `.zeppelin-allow` files close to the code they apply to. A root-level `.zeppelin-allow` covers the whole repository.

**An allow file holds `[[allow]]` entries and nothing else.** Comments are fine, and so is an empty file. Any other top-level key or table (`title = "..."`, `[settings]`), an `allow` that is not a list, or content that is not valid UTF-8 TOML makes the file *not an allow file*: none of its entries is used, and the file is scanned like any other file, because a file that merely has this name could hold anything. The scan says so on stderr, once per file:

```
Warning: sub/.zeppelin-allow is not a Zeppelin allow file, so its entries are not used: 1 top-level key other than 'allow'; an allow file holds only [[allow]] entries
```

The reason never repeats the file's text: other keys are counted, not shown, and invalid TOML is reported by line and column. The warning does not change the exit code. `zeppelin baseline` and the TUI refuse to add an entry to such a file, since it would not be used: fix or remove the file first. A real allow file is trusted, reviewed content: its `match` values, reasons and comments are not scanned. One invalid entry (see below) does not change that; it is reported on its own and the rest of the file applies.

**Rule fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `rule_id` | Yes | The rule ID from the finding (e.g., `bsn`, `github-pat`) |
| `match` | Optional | The exact matched text. Omit to create a **rule-scoped wildcard** (requires `path`) |
| `path` | Optional | Scope restriction: a file path, or a directory path ending in `/`. **Required when `match` is omitted** |
| `reason` | Yes | Justification for suppressing this finding |

Every field is a **quoted string**, and these four are the only keys an entry takes. Keep a note about an entry (a ticket reference, a review date) in its `reason` or in a `#` comment above it, not in a key of your own.

**Invalid entries are skipped, never guessed at.** An entry is invalid when it has a key other than the four above, no `rule_id`, no `reason` (one that is only whitespace counts as none), neither `match` nor `path`, or when any of the four fields holds something other than a string — an unquoted number (`match = 123456782`), `true`/`false`, a list, a table, or a date. An invalid entry suppresses nothing; every valid entry in the same file still applies. Zeppelin reports it on stderr, naming the file, the entry's position in it, and what is wrong:

```text
zeppelin.allowlist: /repo/.zeppelin-allow: allow entry 3 for 'bsn' has a non-string match (integer), skipping
zeppelin.allowlist: /repo/.zeppelin-allow: allow entry 4 for 'bsn' has an unknown key 'mach' (did you mean 'match'?), skipping
```

An unknown key is not ignored because ignoring it changes what the entry covers: with `mach = "123456782"` read as absent, an entry that also has `path = "data/"` would accept every `bsn` finding under `data/` instead of that one value. Key names are case-sensitive (`Match` is unknown too).

The same applies to org-level allow files. Fix the entry by correcting the key or quoting the value (`match = "123456782"`), or let `zeppelin clean` remove it — it lists such entries under *Invalid*. In the interactive UI, the allow-list management screen marks them `INVALID` and shows the reason in the detail bar.

**Rule-scoped wildcards.** When a single file or subtree contains many vetted findings of the same rule — for example, a Terraform file pinning reviewed public IPs, or a fixtures directory full of synthetic BSNs — you can omit `match` to allow every finding of that `rule_id` in the `path` scope with one entry:

```toml
# Allow every public-ip finding in this one Terraform file
[[allow]]
rule_id = "public-ip"
path = "terraform/dev/main.tf"
reason = "Reviewed infrastructure IPs, 2026-04-21"

# Allow every BSN finding anywhere under tests/fixtures/
[[allow]]
rule_id = "bsn"
path = "tests/fixtures/"
reason = "Synthetic BSNs in test fixtures"
```

Safety rails:

- `path` is **required** when `match` is omitted. An entry with neither is skipped with a warning — this prevents one line from accidentally suppressing a rule repo-wide (especially relevant for org-level allow files).
- When multiple entries match the same finding, **the first match in iteration order wins**. Within a file, that's the order of `[[allow]]` blocks. Across files, it's lexicographic file order. Exact-match entries do **not** automatically win over wildcards — if you want a specific reason for a specific value, place that exact-match entry *before* the wildcard in the file.

**Common pitfalls:**

- `path` must end with `/` for directory scoping. `path = "tests"` (no trailing slash) is treated as a *single file* named `tests`, not as the `tests/` directory — and since no file is literally named `tests`, the entry suppresses nothing silently. Always write `path = "tests/"` for directory scope.
- Use forward slashes (`/`) in `path` even on Windows; use them consistently.
- A file name that is not valid UTF-8 (common in archives extracted from older Windows systems) is scanned and reported with each undecodable byte written as `\xNN` — a file named with the Latin-1 byte for "ü" appears as `schl\xfcssel.jks`. Copy that name as reported: in a TOML basic string the backslash is doubled (`path = "schl\\xfcssel.jks"`), in a literal string it is not (`path = 'schl\xfcssel.jks'`). The same spelling works in `match` and in `exclude_paths`. Names that are valid UTF-8 are always reported and matched exactly as they are on disk, never Unicode-normalised.
- A file name with a control character is shown with that character escaped (`conf\x1b[2J.env`). That is how it is displayed, not how it is matched: an allow entry or exclude pattern needs the real character. Copy the `file_path` string from `zeppelin scan --format json` (`"conf\u001b[2J.env"`), which reads the same in a TOML basic string.
- In **org-level allow files**, a wildcard entry applies to every repository that consumes that config. Prefer the narrowest `path` that solves the problem — a specific file over a directory, a leaf directory over a parent.
- First-match-wins can surprise you. Given this file:

  ```toml
  [[allow]]
  rule_id = "public-ip"
  path = "terraform/"
  reason = "generic"

  [[allow]]
  rule_id = "public-ip"
  match = "203.0.113.5"
  reason = "specific: approved by net-ops 2026-04-21"
  ```

  A finding for `203.0.113.5` in `terraform/dev/main.tf` gets `allow_reason = "generic"` — not `"specific"` — because the wildcard appears first. If you want the specific reason to win, put the exact-match entry above the wildcard.

### Converting gitleaks suppressions

gitleaks' own suppressions in the scanned repository have no effect (see [Gitleaks for secret detection](#gitleaks-for-secret-detection)): a finding hidden by a `gitleaks:allow` comment, a `.gitleaksignore` entry or a `.gitleaks.toml` allow-list is reported. To keep accepting it, record it in Zeppelin:

- **`gitleaks:allow` on a line in the working tree**: replace it with a Zeppelin comment naming the rule ID from the report. A comment covers one rule; gitleaks often reports two rules on the same line (for example `github-pat` and `generic-api-key`), so put the second on the line above:

  ```python
  # zeppelin: allow(generic-api-key, reason="synthetic token in test fixture")
  TOKEN = "..."  # zeppelin: allow(github-pat, reason="synthetic token in test fixture")
  ```

- **A finding from git history, or a file without comments**: add a `.zeppelin-allow` entry. `rule_id` plus `path` accepts that rule in that file; add `match` to accept one value only.

  ```toml
  [[allow]]
  rule_id = "github-pat"
  path = "old/.env"
  reason = "Revoked on 2026-11-02; history not rewritten"
  ```

- In `zeppelin interactive`, press `a` on the finding to write the entry for you.

Remove the `.gitleaksignore` and `gitleaks:allow` comments once converted, unless the team's own gitleaks run still needs them. A `.gitleaks.toml` that should apply to every repository belongs in the org configuration (`extra_args = ["--config", "/absolute/path/gitleaks.toml"]`).

### Way of working for teams

An allow-list entry is a decision that a finding is acceptable, and anyone who can commit can make one. Zeppelin does not keep its own audit trail: git does. Make that trail worth something:

- Nobody commits directly to the main branch. Every change goes through a pull request with peer review.
- That review includes the Zeppelin allow-listings: new or changed `zeppelin: allow(...)` comments and every `.zeppelin-allow` change. Each acceptance is then seen by two people.
- Give a reason on every entry. A `.zeppelin-allow` entry without one is skipped; an inline comment without one is accepted and shown as "inline allow (no reason given)", so ask for a reason in review.
- Accepted findings stay visible: they are counted as "accepted" in the summary, listed with `zeppelin scan --show-allowed`, and shown in the TUI's allow-list screen.
- Run `zeppelin clean` now and then to remove `.zeppelin-allow` entries that no longer match anything.

Build this into the team's way of working, for example with branch protection that requires a review.

### Mechanism 3: `zeppelin baseline` command

See [Section 9](#9-the-baseline-command) for full details.

### Keeping `.zeppelin-allow` tidy: `zeppelin clean`

Allow files only grow under the three mechanisms above — nothing removes an entry once it stops doing anything. `zeppelin clean` prunes duplicate, subsumed, invalid, and stale entries without changing which findings stay suppressed. See [Section 10](#10-the-clean-command) for full details.

---

## 9. The baseline command

The `baseline` command scans a repository and writes all current findings as allow entries into the root `.zeppelin-allow` file. It is designed for **initial onboarding** of an existing repository that already has many findings you cannot resolve immediately.

### Usage

```bash
zeppelin baseline . --reason "Initial baseline — reviewed 2026-03-13 by team"
```

### Flags

| Flag | Description |
|------|-------------|
| `--reason TEXT` | **Required.** Justification written to every entry. A blank reason is refused. |
| `--dry-run` | Preview what would be written without modifying any file. |
| `--min-confidence FLOAT` | Only baseline findings at or above this confidence (default: scanner low threshold). |

### How it works

1. Runs a full scan (same as `zeppelin scan`).
2. Collects all active findings not already covered by an existing allow entry.
3. Optionally filters by `--min-confidence`.
4. Appends `[[allow]]` entries to `<root>/.zeppelin-allow`, creating the file if it does not exist.
5. Reports how many entries were added and how many were already covered.

The command is idempotent: running it a second time does not create duplicate entries.

If `<root>/.zeppelin-allow` exists and is [not an allow file](#mechanism-2-zeppelin-allow-files), the command stops before it scans, writes nothing and exits 1, also with `--dry-run`:

```
Error: .zeppelin-allow is not a Zeppelin allow file, so no entry can be added to it: 1 top-level key other than 'allow'; an allow file holds only [[allow]] entries. Fix or remove the file, then run baseline again.
```

Entries added to such a file would not be used, and since the file is scanned they would themselves be reported.

`.zeppelin-allow` is replaced through a new file next to it, so the repository directory has to be writable, not only the file. When the write fails the command adds nothing and exits 1:

```
Error: no entry can be added to .zeppelin-allow: Permission denied. The file and its directory must be writable; fix that, then run baseline again.
```

### Example output

```
Added 12 entries to .zeppelin-allow
  (3 already covered, skipped)
  [PII] bsn  data/seed.csv:12  (95%)
  [PII] email  tests/fixtures.py:5  (95%)
  [SECRET] github-pat  .env:1  (95%)
  ...

4 low-confidence finding(s) were not baselined (below threshold).
Use --min-confidence to include them.
```

### Preview before writing

```bash
zeppelin baseline . --reason "Initial baseline" --dry-run
```

```
DRY RUN — would add 12 entries to .zeppelin-allow
  (3 already covered, skipped)
  [PII] bsn  data/seed.csv:12  (95%)
  ...
```

### When to use the baseline command

The baseline command is appropriate when:

- You are adding Zeppelin to an existing repository for the first time and need CI/CD to pass while you work through the findings.
- You have a large test dataset that produces many expected findings you want to acknowledge in bulk.

### Warning: risks of the baseline command

**The baseline command suppresses all current findings in a single operation.** Before using it, understand the risks:

1. **Real issues get suppressed alongside false positives.** If your repository contains actual secrets or real PII, those will be baselined just like test fixtures. The entries acknowledge them but do not fix them.

2. **It does not fix anything.** After running the baseline, your repository still contains everything it contained before. The TLP level in CI/CD will be GREEN, but the underlying data has not changed.

3. **Entries need ongoing review.** Once committed, allow entries tend to be forgotten. Schedule time to review and remove entries as the underlying issues are resolved.

**Safer alternatives:**

- For test fixtures: use inline comments with specific justifications so reviewers understand each case.
- For a large number of findings: use `zeppelin interactive` (Phase 5) for guided bulk triage with per-finding review.
- For a gradual rollout: start with `--min-confidence 0.9` to baseline only high-confidence findings, then work through medium-confidence ones manually.

**Recommended workflow if you do use the baseline:**

```bash
# 1. Preview first
zeppelin baseline . --reason "Initial baseline — reviewed $(date +%Y-%m-%d)" --dry-run

# 2. Review the output carefully
# 3. Write the entries
zeppelin baseline . --reason "Initial baseline — reviewed $(date +%Y-%m-%d)"

# 4. Review the generated .zeppelin-allow entries before committing
git diff .zeppelin-allow

# 5. Commit with a clear message
git add .zeppelin-allow
git commit -m "Add initial Zeppelin baseline — to be resolved in subsequent sprints"
```

---

## 10. The clean command

The `clean` command removes noise from `.zeppelin-allow` files — entries that no longer do anything useful — without changing which findings stay suppressed. It never creates, widens, or relocates an entry; it only ever removes.

### Usage

```bash
zeppelin clean [PATH]
```

`PATH` defaults to `.` and locates the repository `clean` operates on — it does not bound the operation. See "The project root" below.

### Flags

| Flag | Description |
|------|-------------|
| `--dry-run` | Report what would be removed without modifying any `.zeppelin-allow` file. |
| `--no-cache` | Disable scan cache — full scan every time. |
| `--refresh-cache` | Force a full rescan and overwrite the cache (recovers poisoned/stale entries). |
| `--org-config PATH` | Directory holding an org-level `.zeppelin.toml` and `.zeppelin-allow`, matching the option on `scan`/`baseline`. Lets org-level entries act as read-only subsumers of repo-level entries. See "Org-level entries" below. |
| `--verbose` / `-v` | Enable verbose logging. |

`clean` does not accept `--enable-plugin`, `--disable-plugin`, or `--cache-readonly` (`--dry-run` already scans read-only). See "Cache flags" below for why `--cache-readonly` is unnecessary, and "Org-level entries" below for `--org-config`.

### What each removal class means

`clean` classifies every entry into exactly one of five removable states, or leaves it alone. The report groups removals under these headings:

| Reason | Meaning |
|--------|---------|
| **Invalid** | The allow-list engine already rejects this entry when resolving a scan: for example it has a misspelt key (`mach` for `match`), no `reason`, or neither `match` nor `path`. An entry like this suppresses nothing, so removing it cannot re-expose a finding. |
| **Duplicate** | Another retained entry has the identical `rule_id`, `match`, and effective scope. Two entries in *different* allow files can share a scope — a root entry scoped to `src/` and an unscoped entry in `src/.zeppelin-allow` cover exactly the same ground. Only the first in resolution order is kept; the rest were doing nothing extra. |
| **Subsumed** | A *different*, broader retained entry already covers everything this entry covers: same `rule_id`, a `match` constraint no narrower, and a scope that is a superset. For example, an exact-match entry for one BSN in `data/seed.csv` is subsumed once a wildcard entry allows every `bsn` finding under `data/`. |
| **Org-subsumed** | Only possible when `--org-config` is supplied: a broader entry in the *org-level* `.zeppelin-allow` file covers everything this repo-level entry covers, under the same predicate as **Subsumed**. See "Org-level entries" below. |
| **Stale** | This entry covers no finding at all in a full scan of the current codebase — the value it names is not (or no longer) present under any rule it could match. An entry whose `path` points into a tree the scan excludes covers nothing for the same reason, so it is removed too; narrow the exclude first if you want such an entry judged on its merits. |

An entry is reported under only one reason, in the order invalid, duplicate, subsumed, org-subsumed, stale — an invalid entry is never also reported as stale, for example.

### Dry-run first

Run `--dry-run` before a real `clean`. It scans and classifies exactly as a real run would and prints the same report, but writes nothing:

```bash
zeppelin clean --dry-run
```

Because stale detection depends on a full scan of the current codebase, and cleanup is destructive by default, `--dry-run` is the way to see exactly what a run would remove — including every affected `.zeppelin-allow` file under the resolved root — before anything checked into version control is touched.

### Example output

Given an allow file with a live entry, an exact duplicate of it, a wildcard entry with a narrower entry it subsumes, an entry for a value no longer in the codebase, and an entry with no `reason`:

```
$ zeppelin clean --dry-run
Root: /path/to/repo

Invalid (1) — rejected by the allow-list engine, suppresses nothing
  - email  ***********************  in .zeppelin-allow (entry 6) — has no reason (mandatory)

Duplicate (1) — same rule, match and scope as a retained entry
  - bsn  *********  in .zeppelin-allow (entry 2)
      kept: bsn  *********  in .zeppelin-allow (entry 1)

Subsumed (1) — a retained entry covers strictly more
  - bsn  *********  path=data/seed.csv  in .zeppelin-allow (entry 4)
      covered by: bsn  *********  in .zeppelin-allow (entry 1)

Stale (1) — covers no finding in this scan
  - bsn  *********  in .zeppelin-allow (entry 5)

DRY RUN — would remove 4 entries. 2 entries retained. No file was modified.
```

Matched values are always redacted, using the same convention as every other Zeppelin report. Drop `--dry-run` to apply the same removals for real — the report then describes what was actually removed:

```
$ zeppelin clean
...
Removed 4 entries. 2 entries retained.
```

### Cache flags

`clean` needs a full scan to judge staleness, and controls its cache the same way `scan` does:

```bash
zeppelin clean --no-cache        # full scan, cache neither read nor written
zeppelin clean --refresh-cache   # full scan, fresh results overwrite the cache
```

`--no-cache` and `--refresh-cache` are mutually exclusive — combining them is a usage error (exit 2) before any scanning starts. `clean` does not accept `--cache-readonly`, because `--dry-run` already scans read-only.

Reach for `--refresh-cache` when a stale-removal result looks wrong because you suspect the cache is misleading you — for example, results cached before a plugin's detection logic changed. `--no-cache` also forces a full scan, but it never writes the cache back, so the same misleading entries are still served to the next ordinary `zeppelin scan`. `--refresh-cache` repairs the cache in the same run that judges staleness, rather than requiring a separate priming scan that might not resolve to the same root or configuration.

**`--dry-run` never writes the cache.** A preview has to leave the working tree alone, and `.zeppelin-cache.json` is part of it — where a team has committed that file (possible, though not recommended), a preview that rewrote it would dirty a tracked file and fail a CI step gated on `git diff --exit-code`. Under `--dry-run`, `clean` reads the cache but does not write it, and `--dry-run --refresh-cache` reads nothing either, so it keeps refresh's "do not trust the cache" behaviour without the write. That also means **`--dry-run --refresh-cache` does not repair a poisoned cache** — run `zeppelin clean --refresh-cache` for real, or `zeppelin scan --refresh-cache`, when repair is what you want. A configured `cache = "off"` is never upgraded for a preview, so the dry run reads exactly what the real run would.

### When stale removal is skipped

Stale detection is only as trustworthy as the scan behind it. A scan that carries no real evidence — a detector that did not run, or a run that found nothing anywhere — makes every entry in the allow list look stale at once, and that is far more often a broken run than a repository that has genuinely outgrown its whole allow list. `clean` refuses to remove *any* stale entry in each of the following situations. Invalid, duplicate, and subsumed removal are unaffected in every one of them — those are static analyses of the allow files and do not depend on a scan.

**A plugin was absent anomalously** — the plugin raised an error during the scan, the plugin was named in the enabled set but is not present in the plugin registry (a typo, or a dependency that is not installed), the plugin's module raised an exception on import (this is reported even when `plugins_enabled` was never set — a broken import is never a normal opt-in absence), or the plugin was removed from the effective set by a per-run override rather than by the project's own configuration. This bucket also catches a plugin dropped only because `--org-config`'s `.zeppelin.toml` sets `plugins.enabled` and your repository's own configuration does not independently set it — that omission is a property of this invocation, not of the repository's committed configuration, even though nothing in your own `.zeppelin.toml` looks unusual. The report names the responsible plugin(s):

```
Stale removal skipped — a plugin was absent anomalously:
  - totally_unknown_plugin — not found in the registry
  - gitleaks — dropped by the org config's plugins.enabled for this run
  A detector that did not run makes every entry for its rules look stale,
  so no entry was removed as stale. Restore these plugins — install a
  missing dependency, correct a name in plugins_enabled, or drop the
  --org-config whose plugins.enabled dropped them — and run 'zeppelin
  clean' again to evaluate stale entries. Other removals were unaffected.
```

**Fix**: restore the plugin — install its dependency, correct its name in `plugins_enabled`, or, if an org-supplied `plugins.enabled` is the reason, either set `plugins.enabled` in your own repository's `.zeppelin.toml` too, or omit `--org-config` for this run — then run `zeppelin clean` again.

A separate, independent refusal catches a broader case: a plugin that *did* run this scan, but only under a per-plugin option — anything under `[plugins.<name>]` in `--org-config`'s `.zeppelin.toml` — that your repository's own configuration does not independently set for that same key. Per-plugin configuration merges one key at a time: a key your own `.zeppelin.toml` sets overrides the org layer's value for that key, but a key you never mention leaves the org layer's value standing for this invocation alone, with no record in your repository's own committed configuration that it was ever in effect. Zeppelin does not keep a list of which per-plugin options are safe to leave unset and which ones narrow what a plugin actually finds — a new option can ship on any plugin at any time — so any org-set, repo-silent option on a plugin that ran is treated the same way as that plugin being absent outright, whether or not the specific option happens to affect detection. `regex_pii.enabled_detectors` is one illustrative example (an org config narrowing which regexes run without your own config saying so); this is not a fixed list, and applies the same way to any per-plugin option on any plugin. It does not apply to a plugin that never ran for an unrelated reason — that plugin's absence is already covered above — nor to an option that accumulates across layers rather than replacing (such as `structured_pii.false_positive_hints`, covered separately below):

```
Stale removal skipped — the org config set options for plugins this repository's config leaves alone:
  - regex_pii
  Plugin options merge one key at a time, so a key this repository never
  mentions stands for this run alone. An option like enabled_detectors or
  enabled_entities decides which detectors run at all, so an entry for a
  detector the org config switched off covers nothing here while a plain
  'zeppelin scan' still finds it. Set the same option in this repository's
  own .zeppelin.toml, or run 'zeppelin clean' without --org-config, to
  evaluate stale entries. Other removals were unaffected.
```

**Fix**: set the same option in your own repository's `.zeppelin.toml`, or run `zeppelin clean` without `--org-config`, then run it again. `[plugins.gitleaks] binary` and `extra_args` cannot be set by a repository: run without `--org-config`, with `ZEPPELIN_GITLEAKS_BINARY` set if gitleaks is not on `PATH`.

**No plugin ran at all** — `plugins_enabled` resolved to an empty set, or no plugin module loaded, so nothing was there to run:

```
Stale removal skipped — no plugin ran at all:
  Nothing detected anything because nothing was there to detect, which makes
  every entry in the repository look stale at once. Check that plugins are
  installed and that plugins_enabled is not empty, then run 'zeppelin clean'
  again. Other removals were unaffected.
```

**Fix**: check that plugins are installed and that `plugins_enabled` in `.zeppelin.toml` is not empty, then run `zeppelin clean` again.

**The scan produced no findings at all** — every plugin ran, but the scan found nothing anywhere in the codebase. A repository whose allow list has outlived every one of its findings looks exactly like a scan that never reached them, so `clean` treats the two the same way rather than assume the repository is clean:

```
Stale removal skipped — the scan produced no findings at all:
  A repository whose allow list has outlived every one of its findings looks
  exactly like a scan that never reached them, so no entry was removed as
  stale. Run 'zeppelin scan' to confirm the repository really is clean, then
  remove the remaining entries by hand. Other removals were unaffected.
```

**Fix**: run `zeppelin scan` to confirm the repository really is clean. If it is, remove the remaining entries by hand — `clean` will not do it for you here.

**The scan kept no pre-deduplication findings** — findings were reported, but none of them survived for `clean` to judge entries against. This is a defect in Zeppelin, not a state of your repository:

```
Stale removal skipped — the scan kept no pre-deduplication findings:
  The scan reported findings but retained none for cleanup to judge entries
  against — a defect in Zeppelin, not a state of this repository. Please
  report it at https://github.com/schubergphilis/zeppelin/issues. Other removals were
  unaffected.
```

**Fix**: please report it at https://github.com/schubergphilis/zeppelin/issues — there is nothing to check on your end.

The next two situations are specific to `--org-config`, and are refused for the whole run regardless of what the scan found — they are a config-shape check, not a scan-outcome one.

**The org config contributed `exclude_paths` patterns** — `--org-config`'s `.zeppelin.toml` sets a non-empty `exclude_paths`, and `exclude_paths` accumulates across layers, so your repository's own configuration cannot cancel a pattern the org layer adds. A repo entry scoped under a newly-excluded tree would cover no finding for a reason that has nothing to do with the finding no longer existing:

```
Stale removal skipped — the org config contributed exclude_paths patterns:
  - vendor/
  Those trees were never scanned, so an entry scoped under one covers
  nothing for a reason that has nothing to do with the value being gone.
  Exclude patterns accumulate across config layers, so this repository
  cannot cancel one whatever its own exclude_paths says — run 'zeppelin
  clean' without --org-config to evaluate stale entries. Other removals
  were unaffected.
```

**Fix**: run `zeppelin clean` without `--org-config` to judge those entries against a scan that covers the whole repository, or ask whoever maintains the org config to narrow or remove the pattern.

**The org config added `structured_pii` false-positive hints** — `--org-config`'s `.zeppelin.toml` adds a `structured_pii.false_positive_hints` term your repository's own configuration does not independently carry. That option sets the finding of a matching cell aside as suppressed, and such a finding is not among the findings stale entries are judged from, so an org-only term here has the same effect as an excluded path — a real value can be masked from this run without your own configuration saying so:

```
Stale removal skipped — the org config added structured_pii false-positive hints:
  - structured_pii — acme
  A value matching one of these terms is set aside as suppressed and is not
  among the findings stale entries are judged from, so an entry covering it
  reads as stale while the value is still in the repository. The hint list
  accumulates across config layers, so this repository cannot take a term
  back — run 'zeppelin clean' without --org-config to evaluate stale entries.
  Other removals were unaffected.
```

**Fix**: run `zeppelin clean` without `--org-config`, or ask whoever maintains the org config to remove the term.

A plugin that your project's own configuration simply does not enable is a different situation — it is the repository's steady state, not an anomaly. Stale entries **are** evaluated in that case, and the report names the plugins that were not enabled so you can see the basis for the result:

```
Stale entries were judged without credential_files, gitleaks, infrastructure,
presidio_pii, secrets_regex, structured_pii — not enabled by configuration.
```

This distinction holds through `--org-config` too: if your repository's own `.zeppelin.toml` independently sets `plugins.enabled` — whether or not `--org-config` is also supplied — the plugins it omits remain standing configuration and are evaluated normally. Only a plugin dropped by the org layer alone, with your own configuration silent on the matter, counts as the anomalous case above.

A `presidio_pii.technical_terms` or `false_positive_hints` term contributed by `--org-config` does **not** trigger any guard above: that option only penalizes a finding's confidence, it does not set the finding aside, and staleness is judged from the pre-deduplication set, which already includes below-threshold findings. Of the hint and term lists, only `structured_pii.false_positive_hints` takes a finding out of that set. The gitleaks placeholder list does so too; when the org config sets `suppress_placeholder_values` and the repository does not, the per-plugin option guard above covers it.

### Org-level entries (`--org-config`)

Without `--org-config`, `clean` considers repo-level `.zeppelin-allow` entries only — those found under the resolved root — and never reads or writes any file in an org config directory. A repo-level entry that an org-level entry would also cover is **retained**, not removed, exactly as before this option existed.

With `--org-config <path>`, an org-level entry in that directory's `.zeppelin-allow` can act as a **read-only subsumer** of a repo-level entry: if the org entry has the same `rule_id`, a `match` no narrower, and a scope that is a superset of the repo entry's, the repo entry is removed and reported as **Org-subsumed** rather than **Subsumed**. This is the same predicate `clean` already uses for repo-on-repo subsumption — only the covering entry's location differs.

The org directory itself is never touched: cleanup never writes to `.zeppelin.toml` or `.zeppelin-allow` inside it, with or without `--org-config`. Org entries are only ever a subsumer source — never loaded as duplicates, never candidates for removal, and never themselves subsumed.

```
$ zeppelin clean --org-config ../org-config --dry-run
Root: /path/to/repo

Org-subsumed (1) — an org-level allow entry covers strictly more
  - aws-account-id  ************  path=src/  in .zeppelin-allow (entry 1)
      covered by: aws-account-id  ************  (repo-wide)  in the org allow list
  These findings are now suppressed only while --org-config is supplied:
  a 'zeppelin scan' without it has nothing left covering them.

DRY RUN — would remove 1 entry. 0 entries retained. No file was modified.
```

**This is the one case where `clean`'s "never changes what stays suppressed" guarantee has a condition attached.** Once a repo entry is removed as org-subsumed, that finding's suppression depends on `--org-config` pointing at the same org entry on every future run: a plain `zeppelin scan`, or a `clean` run that omits the flag, loads neither the org allow file (never requested) nor the removed repo entry (gone), so nothing suppresses that finding anymore. This is deliberate — it only happens because you passed `--org-config` — but it is worth knowing before adopting `--org-config` on `clean` in a CI job that does not pass the same flag to every `scan`.

`--org-config` on `clean` also feeds a stale-safety guard: if the org config's `.zeppelin.toml` narrows `plugins.enabled`, adds an `exclude_paths` pattern, or contributes a `structured_pii.false_positive_hints` term that your repository's own configuration does not independently carry, stale removal is refused for the whole run — see "When stale removal is skipped" above. Org-subsumed removal is unaffected by that refusal: it is structural, decided from the allow files alone, and needs no scan to justify it.

### The project root `clean` operates on

`PATH` locates the repository — it does not bound the operation. `clean` resolves a project root from `PATH` and then considers *every* `.zeppelin-allow` file under that root, including ones outside `PATH` itself. The report always names the resolved root, and `--dry-run` shows the full set of files a real run would touch, so nothing is a surprise before a write happens.

Root resolution:

- Inside a git repository: the nearest ancestor of `PATH` that holds a `.zeppelin.toml`, searching no higher than the git top level — or the git top level itself if none is found.
- Outside a git repository: `PATH` itself.

This matters because allow-entry `path` values are relative to the scan root. Invoking `clean` from a subdirectory of an ordinary repository still anchors to the repository root — not to the subdirectory you happened to run it from — unless that subdirectory holds its own `.zeppelin.toml`, in which case it is its own project and `clean` anchors there instead. A `.zeppelin-allow` file sitting in a subdirectory does not, by itself, make that subdirectory a root.

### Excluded paths are out of scope

`clean` ignores a `.zeppelin-allow` file inside any tree `scan` itself would never visit — the same default excludes (`.git/`, `.venv/`, `venv/`, `node_modules/`, `__pycache__/`) plus any `exclude_paths` pattern in `.zeppelin.toml` that covers a whole subtree — one ending in `**`, such as `fixtures/**`. A pattern like `fixtures/*` excludes a directory's own files but not its subdirectories, so it does not take `fixtures/.zeppelin-allow` out of scope. No scan ever produces a finding under an excluded tree, so every entry there would read as stale, and a vendored or virtualenv tree is not `clean`'s to rewrite in any case. Such a file is neither classified nor written — it is left exactly as it is, and `zeppelin clean` never creates or modifies anything inside `node_modules/`, `.venv/`, or any other excluded directory. If every `.zeppelin-allow` file under the resolved root happens to live inside an excluded tree, the report reads "No .zeppelin-allow files found." rather than listing entries it never considered.

### Files that are not allow files

A `.zeppelin-allow` that is [not an allow file](#mechanism-2-zeppelin-allow-files) (another top-level key or table, an `allow` that is not a list, invalid TOML) is never rewritten. The report lists it with the reason under "not a Zeppelin allow file — left unchanged", and none of its entries is classified. The same holds for the org allow file given with `--org-config`: none of its entries is used as a subsumer.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Completed — including when nothing was removed, `--dry-run`, and when stale removal was skipped. |
| 1 | A `.zeppelin-allow` file could not be rewritten. |
| 2 | A usage error — conflicting cache flags, or `PATH` does not exist or is not a directory. |
| 255 | A configuration error (the org or repo `.zeppelin.toml` is invalid), or a configured plugin aborted the scan (`FatalPluginError`) — the same signal `scan` and `baseline` use for "no scan result was produced." |

`clean` does not use the TLP-based exit codes (0/1/2 for GREEN/AMBER/RED) that `scan` uses — it reports allow-file maintenance, not repository classification. A repository with active RED findings and a freshly tidied allow file still exits 0.

---

## 11. Configuration reference

Zeppelin looks for `.zeppelin.toml` in the repository root. If the file does not exist, built-in defaults are used.

### Full example

```toml
# Paths to exclude from scanning (glob patterns, relative to repo root)
exclude_paths = ["test/fixtures/**", "docs/examples/**", "vendor/**"]

# Disable default excludes (.git/, .venv/, node_modules/, etc.)
# use_default_excludes = false

# Include git history in the scan (default: false)
# When true, gitleaks also scans all reachable git commits, in addition to the
# working tree (which, uncommitted files included, is always scanned).
# Useful because secrets removed from the current tree are still accessible in git history.
# A diff scan (--changed-since <base>) scans only <base>..HEAD; scans of several
# paths or a single file scan no history.
# Increases scan time significantly on large repositories.
# See "Scanning git history" in section 7 (Plugins).
# scan_history = false

# Scan cache mode (default: "auto")
# "auto"      — read cache, use hits, write updated cache after scan
# "read-only" — read cache and use hits, but never write updates
# "off"       — disable cache entirely (full scan every run)
# cache = "auto"

# Top-level false-positive hints: applied to ALL PII plugins at once.
# Use this when the same company names, codenames, or identifiers should be
# suppressed everywhere. Plugin-specific lists (under [plugins.presidio_pii]
# or [plugins.structured_pii]) are additive on top of this list.
# false_positive_hints = ["acmecorp", "widgetco", "projectnova"]

# Active plugins (omit to use all default-enabled plugins)
[plugins]
enabled = ["regex_pii", "gitleaks"]

# Confidence thresholds
[thresholds]
high   = 0.8   # >= this: CONFIRMED (trusted, applies natural TLP level)
medium = 0.6   # >= this: REVIEW (flagged, still applies natural TLP level)
low    = 0.4   # >= this: LOW (reported, no classification impact)
               # below:   SUPPRESSED (shown with --show-suppressed)

# Plugin-specific configuration
[plugins.gitleaks]
confidence = 0.92
# binary = "/usr/local/bin/gitleaks"                      # org config only
# extra_args = ["--config", "/etc/acme/gitleaks.toml"]    # org config only
# suppress_placeholder_values = ["REDACTED", "CHANGEME", "PLACEHOLDER"]
# (default list; replace entirely or set [] to disable)

[plugins.regex_pii]
enabled_detectors = ["bsn", "steuer_id", "iban", "email", "phone"]

# Context-aware confidence adjustment (all values shown are defaults)
# Most projects never need to touch these.
[context_adjustment]
# Co-occurrence boosting: how much to add when different findings cluster together
boost_same_line = 0.08   # different detectors on the same line
boost_adjacent  = 0.06   # adjacent lines (±1)
boost_nearby    = 0.04   # nearby lines (±2)
boost_cap       = 0.95   # maximum confidence after boosting

# Structured context lowering: reduce confidence for hardcoded-secret findings
# on lines that contain an AWS ARN (the keyword is a field separator, not a password)
structured_lowering_factor  = 0.5    # multiply confidence by this value
structured_lowering_enabled = true   # set to false to disable this pass entirely

# Test context flagging: mark findings in test files with [test] in output
test_context_enabled = true   # set to false to disable the flag

# File-type context adjustment: boost or lower confidence based on structured file context
# (.env key names, CSV column headers, JSON/YAML key names, credential filenames)
file_type_adjustment_enabled = true  # set to false to disable this pass entirely

# .env files: boost when a finding's category matches the .env key classification
env_boost_secret = 0.10  # SECRET finding on a SECRET key line (e.g., DATABASE_URL=...)
env_boost_other  = 0.08  # INFRASTRUCTURE or PII finding on a matching key line

# CSV files: boost PII findings in PII-classified columns; lower numeric-pattern
# findings in business-classified columns
csv_boost_pii        = 0.08  # PII finding in a column named "email", "ssn", etc.
csv_lowering_factor  = 0.6   # multiply confidence for numeric patterns in business columns

# JSON/YAML files: same keyword lists as .env, applied to the key name on the finding's line
json_yaml_boost_secret = 0.10
json_yaml_boost_other  = 0.08

# Credential files: blanket boost for all findings in files named "credentials",
# ".htpasswd", ".netrc", "_netrc", ".pgpass"
credential_file_boost_secret = 0.10
credential_file_boost_other  = 0.08

# Interactive TUI preferences (read only by the TUI — ignored by zeppelin scan)
[tui]
hide_allowed_after_action = true   # when true, accepted findings are hidden from the table
hide_low_trust = false             # when true, the LOW facet of the trust filter starts hidden
```

### `[tui]` section

User-interface preferences for the interactive TUI. These settings are read only by `zeppelin interactive`; they have no effect on `zeppelin scan` or any non-interactive output format.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `hide_allowed_after_action` | bool | `true` | When `true`, the scan-results screen hides accepted findings from the table after an allow-list action. When `false`, accepted findings remain visible with their `[accepted]` marker. Press `h` at runtime to toggle without changing this setting. |
| `hide_low_trust` | bool | `false` | When `true`, seeds the LOW facet of the scan-results screen's trust-level filter as hidden on mount, so findings whose trust level is `LOW` (confidence in the low band, between `thresholds.low` and `thresholds.medium`) start out of the table. `LOW`-trust findings are reported by the scanner but do not affect TLP classification — they are borderline matches that need human review. This setting defaults to `false` so those findings remain visible by default. Press `3` (or the `l` alias) at runtime to toggle without changing this setting. |

**Example**: to hide LOW-trust findings by default so the table shows only rows that drive the TLP outcome:

```toml
[tui]
hide_low_trust = true
```

**Example**: to configure both TUI view preferences together:

```toml
[tui]
hide_allowed_after_action = false  # show accepted findings (useful for audit)
hide_low_trust = true              # focus on TLP-driving findings only
```

The `[tui]` section participates in the standard layered merge: an org-level `.zeppelin.toml` can set a default, and individual repos can override it field-by-field. Unknown keys or incorrect types raise a configuration error identifying the file and the offending key.

### Validation

Every `.zeppelin.toml` — the repository's and the one in an `--org-config` directory — is checked when it is loaded. A value of the wrong type is an error, never converted: `scan_history = "false"` is a string, not a boolean, and `exclude_paths = "vendor/**"` is a string, not a list (read as a list it would become one exclude pattern per character). The error names the file and the key, and every command exits **255** without scanning. The same applies to a `.zeppelin.toml` that exists but cannot be read — no permission, a directory, FIFO, socket or dangling symlink at that path (Zeppelin never waits on a FIFO), bytes that are not UTF-8, or a repository `.zeppelin.toml` that is a symbolic link of any kind (see [Symbolic links](#zeppelintoml-and-zeppelin-allow-as-links)) — instead of the layer being skipped:

```
Configuration error: Invalid value for exclude_paths in /repo/.zeppelin.toml: expected a list of strings, got str
```

| Key | Must be |
|-----|---------|
| `exclude_paths`, `false_positive_hints`, `[plugins] enabled` | a list of strings |
| `scan_history`, `use_default_excludes` | `true` or `false` |
| `cache` | `"auto"`, `"read-only"` or `"off"` |
| `[thresholds]` `high` / `medium` / `low` | a finite number from 0.0 to 1.0, ordered `high > medium > low` |
| `[context_adjustment]` boosts (`boost_same_line`, `boost_adjacent`, `boost_nearby`, `env_boost_*`, `csv_boost_pii`, `json_yaml_boost_*`, `ini_boost_*`, `credential_file_boost_*`) | a finite number from 0.0 to 1.0 |
| `[context_adjustment]` lowering factors (`structured_lowering_factor`, `csv_lowering_factor`) | a finite number from 0.0 to 1.0 |
| `[context_adjustment]` `boost_cap` | a finite number from 0.0 to 1.0 |
| `[context_adjustment]` `structured_lowering_enabled`, `test_context_enabled`, `file_type_adjustment_enabled` | `true` or `false` |
| `[plugins]`, `[plugins.<name>]`, `[thresholds]`, `[context_adjustment]`, `[tui]` | a table |
| `[tui]` keys | see above; unknown keys are an error |

No number may be `nan`, `inf` or `-inf`. The `[context_adjustment]` ranges follow from what the values do: a boost is added to a confidence, so a negative boost would lower it; a lowering factor multiplies a confidence, so a factor above 1 would raise it; and `boost_cap` is the most a boost may raise a confidence to. A boost never lowers a confidence: a finding already at or above the cap keeps it.

Plugin options under `[plugins.<name>]` are checked against the options the plugin declares (the ones listed in [§7](#7-plugins) and on the TUI settings screen): the type, the allowed range (for example `min_score` between 0.0 and 1.0, `max_file_size` not negative) and, for `enabled_detectors`, that every name is one of the plugin's detectors. An option the plugin does not declare is an error in the repository's `.zeppelin.toml`, so a misspelt key such as `flag_common_default` is reported instead of silently doing nothing. In an `--org-config` file it is only a warning (`Ignoring unknown key(s) in [plugins.<name>] section of <file>`) and the key is ignored: one org file serves repositories pinned to different Zeppelin versions, and an option that only newer versions know must not fail the older ones. A wrong type or out-of-range value of a known option is an error in both files. Integers are accepted where a number is expected; `max_file_size` and the other integer options do not accept `1.5` or `true`. The gitleaks plugin still accepts its old `confidence` key as another name for `min_confidence`. Options for a plugin name Zeppelin does not know (or whose module could not be loaded) are not checked.

Unknown top-level keys and unknown keys under `[thresholds]` and `[context_adjustment]` are ignored.

### Configuration hierarchy

```
Built-in defaults
  └── org .zeppelin.toml (--org-config, optional; see §12.2)
        └── .zeppelin.toml (project config, checked into the repo)
              └── CLI flags (runtime overrides)
```

CLI flags always take precedence. `.zeppelin.toml` settings override built-in defaults.

The project `.zeppelin.toml` is written by whoever can commit to the repository, so it may not set options that choose a program Zeppelin runs or its arguments: `[plugins.gitleaks] binary` and `extra_args`. Set those in the org configuration or with `ZEPPELIN_GITLEAKS_BINARY` / `ZEPPELIN_GITLEAKS_EXTRA_ARGS`; a project file that sets them is a configuration error naming the key and the file.

---

## 12. CI/CD integration

Zeppelin integrates into CI/CD pipelines via exit codes and machine-readable output formats. For integration with AI coding agents, see also [Section 17: Claude Code integration](#17-claude-code-integration).

If you are setting up Zeppelin for one repository, see §12.1. If you are rolling it out organization-wide with a shared config and a central dashboard, see §12.2 — it builds on §12.1.

### 12.1 Single repository

### Exit codes

Zeppelin uses exit codes to communicate the scan result:

| Code | TLP Level | Meaning |
|------|-----------|---------|
| 0    | GREEN     | No findings |
| 1    | AMBER     | Findings detected, but no secrets / credentials or payment-card data |
| 2    | RED       | Secrets / credentials, or payment & cardholder (PCI) data detected |
| 255  | —         | No TLP classification was produced: a usage error (invalid option, conflicting flags, a path that does not exist), the configuration is invalid, a configured plugin could not start or complete (fatal plugin error), every PATH was refused as a symbolic link (see [Symbolic links](#symbolic-links)), the `--changed-since` base could not be resolved, `--summary-json-out` cannot be written, the scan output on stdout could not be written in full (for example piped into `head`, closed, or on a full disk), or Zeppelin crashed (the message names the crash report it saved) |
| 130  | —         | The scan was interrupted (Ctrl-C); no TLP classification was produced |

Exit codes follow the standard `0 = ok, 1 = warning, 2 = error` convention. Exit 255 is deliberately outside the TLP range: a CI gate that tolerates AMBER (`exit 1`) must not mistake "the scan aborted and a detector never ran" or "the invocation was invalid" for "findings present but reviewed".

> **Migration note:** a configuration error (invalid TOML, or a value rejected by [validation](#validation)) exits 255 in every command — `scan`, `baseline`, `clean`, `interactive` and `ui`. It used to exit 1, which `scan` also uses for AMBER. Scripts that treated exit 1 as "findings to review" no longer pass a run that scanned nothing. The same release starts validating configuration values, so a file that used to load can now fail. Plugin options that this version does not know only fail in the repository `.zeppelin.toml`; in a shared `--org-config` file they produce a warning, so an org file can carry options for newer versions.

> **Migration note:** the `baseline` command shares the 255 behaviour — a fatal plugin error during baseline generation also exits 255 (previously 1). `baseline` does not emit TLP codes, so 255 is its only non-zero scan-failure exit. Scripts that matched `baseline` exiting 1 on a plugin failure should now match 255.

> **Migration note:** a usage error of `scan` — a mistyped option, a path that does not exist, conflicting flags — exits 255 instead of Click's default 2. Exit 2 means RED, so a wrapper that matched exit 2 to detect a bad invocation must now match 255, and a gate that read exit 2 as "secrets found" no longer reports a classification no scan produced. `baseline`, `clean`, `interactive` and `ui` keep exit 2 for usage errors.

Any non-zero exit code fails the pipeline by default. Use `--non-interactive` for plain text output in CI/CD.

### GitHub Actions — reusable action (recommended)

Zeppelin ships a composite GitHub Action at `.github/actions/scan/` in the Zeppelin repository. It handles Python setup, dependency caching (~500MB of presidio + spaCy), gitleaks installation, and running the scan.

**Prerequisite:** In the Zeppelin repo, enable **Settings > Actions > General > Access > "Accessible from repositories in your organization"**.

#### Minimal workflow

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

`persist-credentials: false` keeps the job token out of the checked-out repository's `.git/config`. By default `actions/checkout` stores it there, where every later step can read it, including Zeppelin, gitleaks and the Python packages the action installs. The scan only reads the local checkout, so it does not need the token.

#### Action inputs

All inputs are optional — defaults give you full scanning out of the box.

| Input | Default | Description |
|-------|---------|-------------|
| `python-version` | `"3.13"` | Python version to use |
| `gitleaks-version` | `"8.30.0"` | Gitleaks version to install |
| `gitleaks-sha256` | digest of the 8.30.0 tarball | SHA-256 of `gitleaks_<version>_linux_x64.tar.gz`. Required when you change `gitleaks-version` |
| `spacy-model-version` | `"3.8.0"` | spaCy English NER model version |
| `spacy-model-sha256` | digest of the 3.8.0 wheel | SHA-256 of `en_core_web_lg-<version>-py3-none-any.whl`. Required when you change `spacy-model-version` |
| `presidio` | `"true"` | Install presidio for NER-based person name detection. When `"false"`, the spaCy model is not installed and `--disable-plugin presidio_pii` is passed automatically — the scan proceeds without aborting. Must be exactly `"true"` or `"false"`. |
| `gitleaks` | `"true"` | Install gitleaks for secret detection. When `"false"`, the binary is not installed and `--disable-plugin gitleaks` is passed automatically — the scan proceeds without aborting. Must be exactly `"true"` or `"false"`. |
| `scan-args` | `""` | Additional arguments for `zeppelin scan`. Bash evaluates them as written, so quotes and redirections work; never put untrusted text such as a PR title in them |

`presidio` and `gitleaks` accept only the lowercase strings `"true"` and `"false"`. Any other value, such as `"True"`, `"1"`, `"yes"` or an empty string, is rejected and the action fails at its first step with an error that names the input. Earlier versions silently read such values as `"false"` in some steps and as `"true"` in others, so a detector could be installed and then disabled in the scan.

The gitleaks tarball and the spaCy model wheel are downloaded from their GitHub releases and checked against a pinned SHA-256 before they are used; a download that does not match fails the job. The default digests belong to the default versions. If you set `gitleaks-version` or `spacy-model-version` to another version, also set the matching `-sha256` input, or the action fails at its first step with an error that names the file to hash. Take the digest from a download you trust, and for gitleaks compare it with the release's `gitleaks_<version>_checksums.txt`:

```bash
curl -sSfLO https://github.com/gitleaks/gitleaks/releases/download/v8.29.0/gitleaks_8.29.0_linux_x64.tar.gz
sha256sum gitleaks_8.29.0_linux_x64.tar.gz
```

#### Examples

```yaml
# Scan without presidio (faster, no NER-based name detection)
# Automatically passes --disable-plugin presidio_pii so the scan does not abort.
- uses: schubergphilis/zeppelin/.github/actions/scan@main
  with:
    presidio: "false"

# Scan without gitleaks (no provider-specific secret detection)
# Automatically passes --disable-plugin gitleaks so the scan does not abort.
- uses: schubergphilis/zeppelin/.github/actions/scan@main
  with:
    gitleaks: "false"

# Verbose output with allowed findings shown
- uses: schubergphilis/zeppelin/.github/actions/scan@main
  with:
    scan-args: "--verbose --show-allowed"

# Another gitleaks version needs its digest too
- uses: schubergphilis/zeppelin/.github/actions/scan@main
  with:
    gitleaks-version: "8.29.0"
    gitleaks-sha256: "<sha256 of gitleaks_8.29.0_linux_x64.tar.gz>"

# Pin to a specific Zeppelin version
- uses: schubergphilis/zeppelin/.github/actions/scan@v4.1.1
```

#### How the action works

1. Checks that `presidio` and `gitleaks` are exactly `"true"` or `"false"`, and that a changed tool version comes with its digest, and fails otherwise
2. Works out which Zeppelin to install: a release tag installs the action's own source at that version, a branch or commit installs from GitHub at that ref, and a local checkout with tags installs from the checkout
3. Sets up Python and restores a cached virtual environment, keyed on the runner OS, the exact Python patch version, Zeppelin's `pyproject.toml`, and the `presidio`, `spacy-model-version` and `spacy-model-sha256` inputs
4. On cache miss: installs presidio, spaCy model, and Zeppelin into a fresh venv; pip rejects a model wheel that does not match `spacy-model-sha256`
5. On cache hit: reinstalls only Zeppelin (fast — heavy deps are cached)
6. With `presidio: "true"`, checks that the venv holds exactly the pinned `en_core_web_lg` version and fails the job if it does not, rather than scanning with another model
7. Downloads gitleaks, checks the tarball against `gitleaks-sha256`, and only then extracts it
8. Runs `zeppelin scan . --non-interactive`, adding `--no-cache` unless `scan-args` holds `--changed-since` (a diff scan, which never uses the cache) or a cache flag of its own: a `.zeppelin-cache.json` in the checkout must not decide a CI result. The action never restores a scan cache, so with `--cache-readonly` in `scan-args` the only cache read is one committed to the checkout; the step then prints a warning that the result depends on that file. `--refresh-cache` serves no cached results, so it gets no warning
9. Saves the venv cache even if the scan fails (RED/AMBER), but only when the dependency install succeeded, so a half-built venv is never cached

Because the inputs are part of the key, jobs with different `presidio` or `spacy-model-version` values in one repository keep separate cache entries, and changing `spacy-model-version` installs the new model on the next run. If the model check fails on a cache hit, the cache entry is damaged: delete the `zeppelin-deps-…` entries under the repository's **Actions → Caches** (or with `gh cache delete`) and re-run.

The venv is stored in `$RUNNER_TEMP` (outside the workspace) so it is never included in the scan.

#### Standalone workflow (without the reusable action)

If you cannot use the composite action (e.g., cross-org access not available), see `docs/examples/github-actions-zeppelin-scan.yml` in the Zeppelin repository for a standalone workflow that uses a GitHub App token.

### GitHub Actions — SARIF upload

Upload findings to GitHub's Security tab:

```yaml
- uses: actions/checkout@v4
  with:
    persist-credentials: false
- uses: schubergphilis/zeppelin/.github/actions/scan@main
  with:
    scan-args: "--format sarif > results.sarif"
  continue-on-error: true

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

### Failing only on RED (allowing AMBER)

```bash
zeppelin scan . --non-interactive --no-cache
EXIT=$?
if [ $EXIT -eq 0 ] || [ $EXIT -eq 1 ]; then
  # GREEN (0) or AMBER (1) — continue
  exit 0
fi
# RED (2), or no result at all (255: invalid configuration, aborted scan)
echo "Scan returned exit $EXIT — aborting pipeline"
exit 1
```

### GitLab CI

```yaml
zeppelin:
  image: python:3.13
  variables:
    ZEPPELIN_VERSION: "v4.1.1"
    GITLEAKS_VERSION: "8.30.0"
    GITLEAKS_SHA256: "79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e"
    SPACY_MODEL_VERSION: "3.8.0"
    SPACY_MODEL_SHA256: "293e9547a655b25499198ab15a525b05b9407a75f10255e405e8c3854329ab63"
  script:
    - pip install "zeppelin-scanner @ git+https://github.com/schubergphilis/zeppelin@${ZEPPELIN_VERSION}"
    - pip install "https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-${SPACY_MODEL_VERSION}/en_core_web_lg-${SPACY_MODEL_VERSION}-py3-none-any.whl#sha256=${SPACY_MODEL_SHA256}"
    - curl -sSfL -o /tmp/gitleaks.tar.gz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    - echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c -
    - tar xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks
    - zeppelin scan . --non-interactive --no-cache
```

The job installs Zeppelin from a release tag, the spaCy model and gitleaks at the versions the [GitHub Action](#action-inputs) pins, and checks both downloads against their SHA-256: pip rejects a model wheel that does not match the `#sha256=` fragment, and `sha256sum -c` fails the job before the gitleaks tarball is extracted. When you change a version, change its digest too (see [Action inputs](#action-inputs) for how to obtain it). The gitleaks tarball is for x86-64 runners; on arm64 use `linux_arm64` and its digest.

The job fails on AMBER (exit 1) as well as on RED (exit 2) and on a scan without a result (exit 255). To let AMBER pass, wrap the scan line as in [Failing only on RED](#failing-only-on-red-allowing-amber).

To scan without one of the two detectors, drop its install lines and add `--disable-plugin presidio_pii` (no person-name detection) or `--disable-plugin gitleaks` (no provider-specific secret detection; `secrets_regex` still runs) to the scan line.

`python:3.13` is a moving tag that receives security updates. If your policy requires pinned images, pin it by digest (`python:3.13@sha256:…`) and keep the digest updated with Renovate or a similar tool.

### 12.2 Organization-wide

Central scan management lets your engineering team maintain a single dashboard showing the TLP classification of every onboarded repository, backed by org-wide configuration that individual repos inherit. It adds three things:

1. **Org-level config** — shared `.zeppelin.toml` and `.zeppelin-allow` that all onboarded repos receive at scan time.
2. **Reusable GitHub Actions workflow** — onboarded repos call the workflow rather than writing their own scan step. The reusable workflow uses the same composite action as §12.1, plus org-config fetch and result-json artifact.
3. **Dashboard** — a scheduled workflow collects scan results and publishes a static HTML table to GitHub Pages.

#### How it works

```
  Onboarded repos                         Central config repo (zeppelin-configs)
  ┌───────────────────┐                   ┌───────────────────────────────────┐
  │ PR:               │                   │ zeppelin/                         │
  │  diff / full scan │                   │  .zeppelin.toml   (org config)    │
  │  status check     │──reads org config─▶  .zeppelin-allow  (org allow list)│
  │                   │                   │  repos.toml       (onboarded list) │
  │ Push to main:     │                   │  results/         (one per repo)  │
  │  fetch org config │                   │  site/            (dashboard)     │
  │  merge + scan     │                   │  scripts/         (collect, gen)  │
  │  upload artifact  │                   │                                   │
  └───────────────────┘                   └──────────▲────────────────────────┘
                                                     │
                                         daily: fetch artifacts, store results,
                                                generate and deploy dashboard
```

**PR scans** run in **diff mode**: only files changed in the PR are scanned (using `--changed-since <pr-base-sha>`). The repository is checked out with `fetch-depth: 0` so the base commit is reachable, and with `persist-credentials: false`, so the job token is not left in the scanned tree's `.git/config`. Nothing after the checkout contacts the repository's remote: the diff and the onboarding check read only commits the checkout already fetched, which is also why this works unchanged for private repositories. Diff scans do not upload a result artifact to the dashboard. Like push scans, they merge org config when `org-config-repo` is set and the PAT is reachable; a fork PR has no access to the secret, so its org config fetch fails and the scan proceeds with local config only. Scanning a PR against a different rule set than the push scan that follows it would make the two disagree for reasons that have nothing to do with the code.

**The onboarding PR runs a full scan instead.** The PR that first adds your caller workflow has nothing to diff against — that workflow file is the only thing in the diff — so a diff scan would report GREEN for a repository nobody has ever scanned, and every pre-existing finding would surface after merge as a failing check on your default branch with no PR to discuss it in. The workflow detects this by checking whether your caller workflow existed at the PR base commit. When it did not, it omits `--changed-since`, scans the whole repository, and says so with a `notice` annotation on the run:

```
Zeppelin onboarding detected (no .github/workflows/zeppelin-scan.yml at the PR base) —
running a FULL scan instead of a diff scan so pre-existing findings are visible before merge.
```

So the onboarding PR is where you see and triage the repository's real state — allow-list what you accept, fix what you don't — before `main` ever goes red. It fires once per repository: every later PR finds the workflow at its base and diff-scans normally. It uploads no result artifact, so a pre-merge full scan never reaches the dashboard.

Two things worth knowing. A repository that renames or moves its caller workflow gets one more full scan on that PR, because the new path is also absent at the base; the annotation names the path it looked for, so the cause is visible. And if the PR base commit cannot be resolved at all — a checkout too shallow to contain it — the scan keeps `--changed-since` and fails loud with exit 255 rather than quietly scanning something other than what you asked for.

**Push-to-main scans** fetch the org config repo using a fine-grained PAT, merge org config with the local config, run a **full scan** of the entire repository, and upload a `zeppelin-result` artifact. If the org config fetch fails (expired PAT, unreachable repo), the scan proceeds with local config and records `"org_config_loaded": false` in the result JSON. Schedule and workflow_dispatch triggers also run full scans.

A full-scan job log shows the masked findings table, the same way a PR run does — the summary artifact is written with `--summary-json-out`, so it no longer consumes stdout. LOW-trust rows are absent because the reusable workflow passes `--hide-low-trust` (see the migration note in [§3.1](#31-diff-scan-mode)); the artifact's counts still describe the unfiltered scan. The artifact itself is unchanged: same `zeppelin-result` name, same path, same summary-only schema, and never any matched value, file path or line number. That split is deliberate — a job log is ephemeral and readable by whoever can already read the repository, while the artifact is retained for 90 days and aggregated across every onboarded repo.

If the summary file cannot be written, the scan exits 255 and the job fails. A scan that aborts before producing a result (exit 255 from a fatal plugin error) writes no file at all, so the upload step fails rather than shipping an empty artifact — the dashboard then honestly shows the repo as not scanned.

**Daily collection** — a scheduled workflow in the central config repo fetches the latest artifact from each onboarded repo, verifies artifact provenance, stores results under `results/`, and regenerates the dashboard.

#### Central config repo structure

```
zeppelin-configs/
  zeppelin/
    .zeppelin.toml       # org-wide scanner config (thresholds, enabled plugins, plugin settings)
    .zeppelin-allow      # org-wide allow entries (suppress findings across all repos)
    repos.toml           # explicit list of onboarded repos
    results/
      example-org--repo-a.json  # latest scan result per repo (/ replaced with --)
      example-org--repo-b.json
    site/
      index.html          # generated dashboard (private GitHub Pages)
    scripts/
      collect.py          # fetch and store artifacts
      generate_site.py    # generate HTML dashboard
```

See `docs/examples/central-config/` for working examples of each file.

#### Config merge behaviour

The `--org-config <path>` flag points to a directory. Zeppelin looks for `.zeppelin.toml` and `.zeppelin-allow` inside it, using the same file names as a repo root. The merge hierarchy is:

```
Built-in defaults → org .zeppelin.toml → repo .zeppelin.toml → CLI flags
```

| Config type | Merge behaviour |
|---|---|
| Scalars (`cache`, `scan_history`, `use_default_excludes`) | Later layer overrides |
| `exclude_paths` | Additive — later layers append to earlier layers (org + repo both contribute) |
| `plugins_enabled` | Later layer replaces entirely (not merged) |
| Nested sections (`thresholds`, `context_adjustment`) | Field-level merge — unset fields retain previous layer's value |
| `plugin_configs` | One-level merge per plugin — repo keys override org keys. `[plugins.gitleaks] binary` and `extra_args` are org-only: a repository that sets them gets a configuration error |
| `.zeppelin-allow` entries | Union — both org and repo entries apply |

**Example**: org sets `[thresholds] high = 0.9`, repo sets `[thresholds] low = 0.3`:

```
final: high=0.9 (org), medium=0.6 (default), low=0.3 (repo)
```

#### `--org-config` flag

```bash
# Scan with org-level config merged in
zeppelin scan . --org-config /path/to/zeppelin-configs/zeppelin

# In CI/CD (after checking out the org config repo to a temp directory)
zeppelin scan . --org-config "$RUNNER_TEMP/org-config/zeppelin"
```

The flag accepts a directory path. Zeppelin reads `.zeppelin.toml` and `.zeppelin-allow` from that directory. If the directory exists but contains no `.zeppelin.toml`, the org config layer is silently skipped. If the `.zeppelin.toml` contains invalid TOML, the scan fails with a clear error.

The `baseline` command also accepts `--org-config` so that baseline generation respects org-level allow entries:

```bash
zeppelin baseline . --reason "Initial baseline" --org-config /path/to/zeppelin-configs/zeppelin
```

#### Allow-list union and ORG_FILE source

Org allow entries and repo allow entries are combined with union semantics — both sets apply. A finding matched by either source is suppressed.

In JSON output, the `allow_source` field identifies which source matched:

| Value | Source |
|---|---|
| `"org_file"` | Matched an org-level `.zeppelin-allow` entry |
| `"file"` | Matched a repo-level `.zeppelin-allow` entry |
| `"inline"` | Matched an inline comment |

When both an org entry and a repo entry match the same finding, `allow_source` is `"org_file"`.

Org allow entries with `path` scoping resolve relative to the **scanned repo root**, not the org config directory:

```toml
# zeppelin-configs/zeppelin/.zeppelin-allow
# This suppresses aws-account-id in src/ of every onboarded repo

[[allow]]
rule_id = "aws-account-id"
match = "123456789012"
reason = "Our own AWS account ID — not sensitive"
path = "src/"
```

#### `repos.toml` format

The central config repo maintains an explicit list of onboarded repositories:

```toml
[[repos]]
name = "example-org/repo-a"

[[repos]]
name = "example-org/repo-b"
```

Repos not listed are not collected or shown on the dashboard. Adding a repo to this file opts it in; removing it opts it out. The security team controls this list via CODEOWNERS and branch protection.

#### Result JSON

On push to main, the reusable workflow produces a `zeppelin-result` artifact containing a JSON summary:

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
  "plugin_versions": {"regex_pii": "2.1.0", "gitleaks": "1.3.0"},
  "plugins_skipped": [],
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
  "by_category": {"SECRET": 0, "PII": 3, "INFRASTRUCTURE": 14, "CUSTOM": 0},
  "scan_coverage": {
    "files_not_read": {"total": 3, "by_reason": {"binary": 2, "too_large": 1, "unreadable": 0}},
    "narrowed_by_repo_config": {
      "narrowed": true,
      "files_excluded": 12,
      "plugins_disabled": ["gitleaks"],
      "detectors_disabled": {},
      "findings_suppressed": 0,
      "options": [
        {"option": "exclude_paths", "change": "added"},
        {"option": "plugins.enabled", "change": "removed"}
      ]
    }
  }
}
```

The result contains no finding-level detail — findings may contain sensitive matched values. The `allowed_by_org` / `allowed_by_repo` split makes org-level suppression visible on the dashboard.

The `scan_mode` field is always present and means, and only means, repository *coverage*: `"full"` states that the payload is an authoritative inventory of the repository named by its own `repo` / `ref` / `sha` fields. Anything less is `"diff"` or `"partial"`:

| Value | Emitted when |
|---|---|
| `"full"` | A full walk whose scan root is the repository root, or a full walk where no git repository could be identified for the scan root (there is then no repository claim to falsify — `repo`/`ref`/`sha` are empty). |
| `"diff"` | The scan was constrained by `--changed-since`. An additional `base_ref` field records the ref that was passed. |
| `"partial"` | The scanned file set was supplied explicitly rather than discovered — two or more named `PATH` arguments (see [Scanning multiple paths](#scanning-multiple-paths)), or a single-file scan — **or** the scan was a full walk whose scan root lies below the repository root (`zeppelin scan src/` from the repo root). No `base_ref` is present; `repo`/`ref`/`sha` still identify the repository, since the resolved scan root stays inside it. |

This corrects two invocation shapes that used to report `"full"`: a single-file scan and a scan of a directory below the repository root. Both previously asserted a whole-repository inventory on the evidence of one file or one subdirectory — the exact misreading `scan_mode` exists to prevent — and both now report `"partial"` and print the terminal partial-scan banner instead. Nothing else about those scans changes: the findings, TLP level, exit code, scan root, scanned file set, and cache behaviour are unaffected.

The dashboard only ever receives `scan_mode: "full"` results — PR diff scans do not upload a result artifact, and the reusable workflow always scans the checkout root with no PATH argument, so it never produces `"partial"` either. The field exists as defense-in-depth for any other consumer that produces result-json from a `--changed-since` run or a subset scan, making the non-authoritative nature machine-detectable. Adding `"partial"` is additive: `schema_version` stays 1. A consumer that gates on `scan_mode == "full"` before treating a payload as an authoritative inventory already rejects a `"partial"` or `"diff"` payload without any change — the fail-closed direction.

`plugins_skipped` is always present (empty array when nothing was skipped). `plugins_enabled` and `plugin_versions` reflect only the plugins that actually ran — a plugin disabled via `--disable-plugin` or configuration will not appear in either field but will appear in `plugins_skipped`. This field is additive: `schema_version` remains 1.

`plugin_errors` is also always present (empty array when no plugin raised). Each entry is `{"name": <str>}` — name only, never the exception message, since that text is free-form and can embed a file path or other repository detail. A plugin here still appears in `plugins_enabled`/`plugin_versions` (it was invoked, per `plugins_ran`) but contributed no findings for this run. This field is additive: `schema_version` remains 1.

`scan_coverage.files_not_read` is always present too: the number of [files that were not read](#files-that-were-not-read), in total and per reason. It holds no file names; `--format json` has the list. This field is additive: `schema_version` stays `1`.

`scan_coverage.narrowed_by_repo_config` is always present as well, the same object as in `--format json`: [what the repository's own configuration narrowed](#what-the-repositorys-configuration-narrowed). A dashboard can tell a GREEN repository that scanned everything from one that excluded most of its tree by `narrowed` and `files_excluded`, and show what was switched off from the names. It holds plugin names, detector names and setting paths, never a pattern, a hint or another value from the repository's file. This member is additive too: `schema_version` stays `1`.

##### Two ways to produce the summary

The payload above has two destinations, and they carry identical content:

| | Destination | Stdout |
|---|---|---|
| `--format result-json` | stdout | the summary payload, nothing else |
| `--summary-json-out PATH` | `PATH` | whatever `--format` selects — by default the masked findings table |

`--summary-json-out` is what CI wants. `--format result-json` has to spend stdout on the summary, so a job that redirects it into an artifact logs no findings at all; `--summary-json-out` writes the file directly and leaves stdout free for the findings table. The two can be combined, in which case the payload goes to both places.

The "no finding-level detail" guarantee belongs to the payload, not to the destination — the file never contains a matched value, file path or line number, even when stdout is rendering full finding detail via `--format json`. `--hide-low-trust` likewise never reaches the file: it filters the rendered table only, so the summary counts always describe the unfiltered scan.

A summary that cannot be written is a hard failure: Zeppelin exits **255**, not a TLP code. A missing file is indistinguishable from "this repository was never scanned" to the collection workflow, so it must never accompany a success exit code.

The destination is checked before scanning starts, so a bad path fails immediately rather than after a full scan: the parent directory must exist and be writable, `PATH` must not already be a directory (it takes a *file* path — unlike `--org-config`, which takes a directory), and an existing file there must be writable. That check cannot promise the write will succeed — it sees permission bits at one moment, not ACLs, a read-only mount, free space, or a destination that disappears mid-scan — so the write keeps its own 255 path for those.

#### Setting up a multi-repo deployment

**Step 1 — Create the central config repo**

Create a repo named `zeppelin-configs` (or another name of your choice). Add the directory structure from `docs/examples/central-config/`:

```bash
mkdir -p zeppelin
cp docs/examples/central-config/org.zeppelin.toml    zeppelin/.zeppelin.toml
cp docs/examples/central-config/org.zeppelin-allow   zeppelin/.zeppelin-allow
cp docs/examples/central-config/repos.toml           zeppelin/repos.toml
```

**Step 2 — Create a fine-grained PAT**

In GitHub, create a fine-grained personal access token scoped to your org:

- Resource owner: your GitHub org (not a personal account)
- Repository access: **All repositories** under the org — or, if you want to limit scope to specific orgs in a multi-org setup, select the orgs you want centrally scanned
- Permissions: `contents: read`, `actions: read`

Store it as an **org-level Actions secret** (Settings > Secrets and variables > Actions, at the organisation level, not the repo level) named `ZEPPELIN_CONFIG_PAT`. Set the secret's repository access to **All repositories** so that any repo running the caller workflow can consume the secret without further configuration.

With this setup, onboarding a new repo requires exactly two steps: add it to `repos.toml` and add the caller workflow. There is no third step to update PAT scoping.

One trade-off to be aware of: a PAT with org-wide read access means that if a workflow log or debug artifact in any onboarded repo ever leaks the secret value, the exposure covers all repositories in scope — not just the one repo. GitHub never passes secrets to pull requests from forks, but same-repository PRs do receive the PAT so that a PR check classifies against the same org rules as the push scan that follows it. Limit who can open branches in onboarded repos, keep workflow logs private, and do not print `CONFIG_PAT` in run steps.

**Step 3 — Protect the central config repo**

- Enable CODEOWNERS on the `zeppelin/` directory — require security/platform team approval for changes to org config, the allow list, and `repos.toml`.
- Enable branch protection on the default branch — require PR reviews, no direct pushes.

**Step 4 — Onboard a repo**

1. Add the repo to `repos.toml` in the central config repo.
2. Add the caller workflow to the repo (see `docs/examples/central-config/caller-workflow.yml`):

```yaml
# .github/workflows/zeppelin-scan.yml
name: Zeppelin Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  scan:
    uses: schubergphilis/zeppelin/.github/workflows/scan.yml@main
    with:
      org-config-repo: example-org/zeppelin-configs
      org-config-path: zeppelin
    secrets:
      CONFIG_PAT: ${{ secrets.ZEPPELIN_CONFIG_PAT }}
```

**Reusable workflow inputs**

| Input | Default | Description |
|-------|---------|-------------|
| `org-config-repo` | `""` | Central config repo in `owner/repo` form. Omit to scan with local config only. |
| `org-config-path` | `"zeppelin"` | Path within `org-config-repo` holding `.zeppelin.toml` and `.zeppelin-allow`. |
| `python-version` | `"3.13"` | Python version used to install and run Zeppelin. |
| `source-repo` | `""` | Repository the Zeppelin source is checked out from. Leave it empty: the workflow installs from the repository hosting it, whether that is the public repository or your own private fork. The checkout uses `CONFIG_PAT` when you pass one and your default token otherwise. |
| `source-ref` | `"main"` | Ref to check out for the Zeppelin source. Set this to the same ref as your `uses:` pin. |
| `runs-on` | `"ubuntu-24.04"` | Runner label for the scan job. |

**Choosing a runner**

The scan job runs on a standard GitHub-hosted runner unless you say otherwise, so a caller in any organization works with no runner setup. To use a larger or self-hosted pool, pass the label:

```yaml
    with:
      runs-on: my-larger-runner
```

Or keep it out of the workflow file by reading an Actions variable, which lets you change pools org-wide without touching any caller:

```yaml
    with:
      runs-on: ${{ vars.ZEPPELIN_CI_RUNNER || 'ubuntu-24.04' }}
```

**The variable must live on the calling repository or its organization** — a called reusable workflow does not read Actions variables from the repository that hosts it. That is why the runner is an input and not a `vars` lookup inside `scan.yml`: nothing about the shared workflow assumes access to a pool that only some orgs have. Set it at the repository level rather than the org level when other repos in the same org must not be routed to that pool (for example forks that lack access to the runner group — jobs targeting an unreachable label queue indefinitely rather than failing fast).

**Step 5 — Set up the collection workflow**

Copy the collection and dashboard generation scripts into the central config repo and add the scheduled workflow. See `docs/examples/central-config/` for templates.

**Step 6 — Enable GitHub Pages (private)**

In the central config repo settings, enable GitHub Pages from the `site/` directory. Set visibility to **private** (org members only). This requires GitHub Enterprise Cloud. If private Pages is not available, restrict dashboard access through an alternative mechanism — the dashboard exposes repo names, TLP classifications, and finding counts, which is reconnaissance-grade information that must not be public.

#### Running the TUI against org config

When working in a repo that is part of a central scan deployment, you can run the TUI with the org config loaded so your local view of findings matches what CI sees.

**Why bother**: the TUI will show findings suppressed by org-level allow entries as accepted (with source `ORG_FILE`), so you get the same CI-consistent view locally without waiting for a push-to-main run.

**How**:

```bash
git clone <central-config-repo-url> /tmp/zeppelin-configs
zeppelin interactive . --org-config /tmp/zeppelin-configs/zeppelin
```

**Caveat**: allow entries you accept in the TUI are written to the repo's own `.zeppelin-allow`, not to the org config repo. They will not be visible to other repos until someone opens a PR to the central config repo and adds them to `zeppelin/.zeppelin-allow` there.

#### Operational considerations

After an org-config change that affects plugin behavior, bump the affected plugin's `version` in the plugin source — the scan cache keys on plugin version, not config contents. See the `pipeline-cache/plugin-config-not-in-cache-key` spec for details on this known limitation.

#### Security model

**The central config repo is a privileged asset.** Write access to it is equivalent to security-team-level privilege: it controls the org allow-list (suppress findings across all repos), `repos.toml` (what is on the dashboard), org thresholds, and collection/generation scripts. Protect it accordingly.

**Fork PRs do not receive the PAT.** GitHub withholds secrets from pull requests opened from forks, so a fork cannot exfiltrate the PAT through a modified workflow file; its scan simply runs with local config. Same-repository PRs do receive it, on purpose: a PR check must classify against the same org rules as the push scan that follows it. Treat write access to an onboarded repo as access to the PAT's read scope.

**Artifact provenance is verified.** The collection workflow checks via the GitHub API that each artifact was produced by a run of the expected reusable workflow (`schubergphilis/zeppelin/.github/workflows/scan.yml`). Results from arbitrary workflows are rejected. This prevents a compromised repo from uploading a hand-crafted GREEN result.

**Artifact size is bounded.** The collector rejects an artifact download larger than 4 MiB, an archive with more than 16 entries, a result file compressed with anything other than stored or deflate (the format `upload-artifact` writes), or a result file that decompresses to more than 1 MiB (measured while decompressing, not taken from the zip headers). A rejected repo is recorded as "not scanned" with the reason, and collection continues with the other repos, so a zip bomb from one repo cannot exhaust the collector's memory.

**PAT rotation.** The fine-grained PAT must be rotated manually before it expires. The failure mode is defined and non-fatal: if the PAT is unavailable, the scan proceeds with local config and the result records `"org_config_loaded": false`. The dashboard flags those repos. Configure an expiry reminder in your team's calendar.

---

## 13. Scan cache

Zeppelin caches scan results per file so that unchanged files are not re-scanned on subsequent runs. This is transparent by default — no configuration is required.

### How it works

Before scanning a file, Zeppelin checks `.zeppelin-cache.json` for a matching entry keyed on the file's SHA-256 hash and the plugin's version string. If a match exists, the cached findings are replayed. Only files whose content has changed (or that have never been scanned) are passed to the plugin.

Findings are cached before allow-list resolution. The allow-list is applied fresh on every run, so changing a `.zeppelin-allow` file takes effect immediately without clearing the cache.

A cache entry also records that its plugin could not read the file (binary, or over the size limit), so the count of [files that were not read](#files-that-were-not-read) is the same with and without the cache.

### Cache modes

| Mode | When to use |
|------|-------------|
| `auto` | Default. Read from cache, use hits, write updated cache after the scan. |
| `read-only` | Use the cache but never modify it. Useful when the cache file is a read-only artifact. |
| `off` | Bypass the cache entirely. Forces a full re-scan. Never writes the cache file. |
| `refresh` | Force a full rescan and rewrite the cache — the recovery path for poisoned or stale entries. |

### CLI flags

```bash
# Full scan, ignoring and not updating the cache
zeppelin scan . --no-cache

# Use the cache but do not update it
zeppelin scan . --cache-readonly

# Force a full rescan and repair the cache
zeppelin scan . --refresh-cache
```

The three cache flags (`--no-cache`, `--cache-readonly`, `--refresh-cache`) are **mutually exclusive**. Combining any two is a usage error (exit code 255).

CLI flags override `cache` in `.zeppelin.toml`.

### `--refresh-cache` — repairing a poisoned or stale cache

Use `--refresh-cache` when you suspect the cache contains bad entries — for example, after discovering that a plugin was silently not running (a pre-strict-init plugin that returned `[]` instead of raising a `FatalPluginError`), or after rolling back a plugin version bump.

**How `--refresh-cache` works:** the cache file is loaded (to preserve entries for files outside the current scan scope), every lookup is bypassed so every file is rescanned fresh, new results overwrite stale entries, and the updated cache is written back after the scan.

**Why not just use `--no-cache`?** `--no-cache` sets cache mode to `off`, which never writes the cache file. After a `--no-cache` run the poisoned entries are still sitting in `.zeppelin-cache.json` — the next `auto` scan will serve them again. `--refresh-cache` writes back the fresh results, so the cache is clean for all future runs.

If you would rather wipe the cache entirely than repair it, delete `.zeppelin-cache.json` manually and let the next `auto` scan rebuild it from scratch.

### Config option

```toml
# .zeppelin.toml
cache = "auto"       # default — read and write
# cache = "read-only"
# cache = "off"
```

`refresh` is not a valid `cache` config-file value — it is a one-shot recovery action. Setting `cache = "refresh"` in `.zeppelin.toml` would permanently defeat the cache on every run. Use the `--refresh-cache` CLI flag instead.

### The cache file

The cache is stored in `.zeppelin-cache.json` at the repository root. A valid cache at the scan root is left out of the scan, so its stored matches are not reported a second time (see [Zeppelin's own files](#zeppelins-own-files) for what happens to any other file with this name). Running `zeppelin scan` on a subdirectory leaves a cache in that subdirectory, and a later scan of the parent directory scans it and reports the matches in it until you delete it. Add it to `.gitignore`, together with the temporary file a write can leave behind (`.zeppelin-cache.json.*.tmp`):

```gitignore
.zeppelin-cache.json
.zeppelin-cache.json.*.tmp
```

**The cache file holds unmasked findings.** To replay a finding, the cache needs its raw match: finding ids, allow-list entries and unmasking in the TUI all depend on it. Everything else is reduced to what a report prints (descriptions and metadata pass through the same redaction as every output format; the surrounding source lines are not stored). Treat the file like the secrets it lists: it is written with mode `0600`, and it should not leave the machine it was written on.

**Committing the cache is possible but not recommended.** It used to be suggested as a way to speed up CI/CD; pull requests are now scanned diff-only (`--changed-since`), which needs no cache. Two reasons not to commit it:

- *It is untrusted input.* Anyone who can commit can write the file, and a well-formed cache entry is replayed without rescanning its file — that is what a cache is for. An entry can claim no findings, fewer findings, a lower confidence (within 0–1), or a different rule for a file, and it can relabel or hide what a detector that never uses the cache (gitleaks) reports at the same place: a forged finding at that place can absorb it in deduplication, under a rule that an allow entry accepts. Zeppelin validates every entry when it loads the cache, and rejects an entry it could not have written itself (a malformed field, a finding attributed to another file or plugin, a confidence outside 0–1, metadata or a description that is not what a report would print), rescanning that file instead. That stops a cache from crashing a scan or inventing values, but no check can tell a forged claim from a real one without rescanning the file. A result read from a cache is only as trustworthy as everyone who can write that file — for a committed cache, everyone who can commit to the repository.
- *It holds unmasked findings* (see above), so committing it publishes every secret it lists to everyone who can read the repository and its history.

For the same reasons, CI/CD and any scan whose result is relied on should pass `--no-cache` (the composite GitHub Action does for full scans). Diff scans already run without the cache.

**Zeppelin never follows a link at the cache path.** If `.zeppelin-cache.json` is a symlink (or anything other than a regular file), it is neither read nor written: the scan warns and runs without the cache. A write goes to a new file in the same directory, which only then gets the cache's name, so a hard link at that path, or a symlink put there while the scan runs, is replaced rather than written through. On Linux that file has no name until it is complete, so a scan killed mid-write leaves nothing behind; elsewhere (or on a file system without `O_TMPFILE`) a hard kill can leave `.zeppelin-cache.json.<random>.tmp`, an ordinary file that the next scan scans and reports — delete it. A cache file in the format of an older Zeppelin version is discarded and rebuilt on the next `auto` scan.

### Plugin opt-out

The `gitleaks` plugin runs against the repository as a whole rather than file by file, so per-file caching does not apply to it. It always runs in full regardless of cache mode. Other internal plugins (`regex_pii`, `infrastructure`, `presidio_pii`) are fully cache-aware.

### Cache and plugin versions

The cache uses the plugin's `version` string as part of the cache key. When a plugin's detection logic changes, its version must be bumped — otherwise the cache will replay stale results. This is a concern for teams writing custom plugins or contributing to Zeppelin's built-in plugins, not for users running standard scans.

---

## 14. Default path exclusions

The following paths are excluded from scanning by default because they contain third-party or generated content:

| Pattern | Reason |
|---------|--------|
| `.git/**` | Git internals |
| `.venv/**` | Python virtual environment |
| `venv/**` | Python virtual environment (alternative name) |
| `**/node_modules/**` | npm / yarn / pnpm packages (at any depth) |
| `**/__pycache__/**` | Python bytecode cache (at any depth) |

Patterns use segment-aware glob matching. `*` matches within a single path segment (does not cross `/`). `**` matches zero or more segments, following `.gitignore` conventions.

To scan everything including these paths:

```bash
zeppelin scan . --no-default-excludes
```

### Zeppelin's own files

Two files are left out of a scan because of what they are, not because of a pattern:

| File | Left out only when |
|------|--------------------|
| `.zeppelin-allow` (any directory) | it is an allow file: `[[allow]]` entries and nothing else (see [Mechanism 2](#mechanism-2-zeppelin-allow-files)) |
| `.zeppelin-cache.json` (scan root only) | it is a valid cache in the current format: exactly what Zeppelin writes, with every entry valid |

A file with one of these names that is anything else is scanned as ordinary content, and a warning names it. A name alone would hide whatever is stored under it: a `sub/.zeppelin-allow` holding two credential lines is reported exactly as `sub/creds.toml` would be. `.zeppelin.toml` is never left out; it is scanned in every directory.

The rule applies wherever a directory is walked and to `--changed-since`. A file you name on the command line is always scanned, `--no-default-excludes` scans real allow files and caches as well, and an `exclude_paths` pattern that names such a file still excludes it. A symlink with one of these names is never scanned, like any symlink, and a `.zeppelin-allow` that is a symlink is never used as an allow file (see [Symbolic links](#zeppelintoml-and-zeppelin-allow-as-links)).

**When `.zeppelin-cache.json` shows up in your findings**, the file is not a valid cache for this version of Zeppelin or it is not at the scan root, and the raw matches it holds are being reported. The scan says so once, with the reason and what happens next:

```
Warning: .zeppelin-cache.json is not a cache this scan uses, so it is scanned as an ordinary file: older cache format; this scan rewrites it, and the findings in it are gone on the next scan
Warning: .zeppelin-cache.json is not a cache this scan uses, so it is scanned as an ordinary file: older cache format; delete it
Warning: sub/.zeppelin-cache.json is not a cache this scan uses, so it is scanned as an ordinary file: not a Zeppelin cache; delete it if it is a leftover of an earlier scan
Warning: sub/.zeppelin-cache.json is not a cache this scan uses, so it is scanned as an ordinary file: not at the scan root; delete it if it is a leftover of an earlier scan
```

The first line is what you see once after upgrading Zeppelin to a version with a new cache format; the second when nothing rewrites the cache (`--no-cache`, `--cache-readonly`); the last two for a file in another directory. The cases:

- a cache written in an older format. The cache at the scan root is rewritten by the next scan that writes the cache, so it is reported once; with `--no-cache` or `--cache-readonly` nothing rewrites it, so delete it;
- a leftover from an earlier `zeppelin scan sub/`, which wrote `sub/.zeppelin-cache.json`. Scans of the repository root never use or rewrite it: delete it;
- a cache written with a plugin that is not installed here, or that was edited by hand: delete it.

**What this does not catch.** A file at the scan root that is built to be a well-formed cache is left out, and the text of a cache entry (the file paths, the matches, the rule ids) is not checked against anything, so such a file can carry text that is not scanned. Zeppelin cannot tell a forged cache from a real one without a secret the writer does not have; this is the same limit as for the cache that is replayed (see [The cache file](#the-cache-file)). Keep the cache out of git.

To add additional exclusions without disabling the defaults, use `exclude_paths` in `.zeppelin.toml`:

```toml
exclude_paths = ["test/fixtures/**", "build/**"]
```

```bash
# Exclude additional paths from the command line
zeppelin scan . --exclude "build/**" --exclude "dist/**"
```

---

## 15. Common scenarios

### "I have test fixtures with realistic-looking data"

Suppress them with an inline comment and a clear justification:

```python
# Good: specific, reviewable
SAMPLE_BSN = "123456782"  # zeppelin: allow(bsn, reason="anonymized test fixture — fails 11-proef")

# Also acceptable: .zeppelin-allow file in the tests/ directory
```

Avoid using real PII or real secrets as test data — even in test fixtures. Generate anonymized data instead.

### "My scan produces hundreds of findings in existing code"

Use the baseline command to acknowledge them, then resolve them gradually:

```bash
# Preview first
zeppelin baseline . --reason "Initial baseline — 2026-03-13" --dry-run

# Write the baseline
zeppelin baseline . --reason "Initial baseline — 2026-03-13"

# Review and commit
git diff .zeppelin-allow
git add .zeppelin-allow && git commit -m "Add initial Zeppelin baseline"
```

Set a team goal to reduce the baseline size over time. Track the count in sprint reviews.

### "Gitleaks is not installed — what happens?"

If gitleaks is not installed and the plugin is in the active set (the default), **the scan aborts** with:

```
Error: plugin 'gitleaks' failed: gitleaks binary 'gitleaks' not found (only absolute PATH entries are searched); install gitleaks (https://github.com/gitleaks/gitleaks), or disable the gitleaks plugin to scan without secret detection (CLI: --disable-plugin gitleaks; TUI: Settings screen)
```

You have two options:

**Install gitleaks** (recommended for full coverage):

```bash
brew install gitleaks   # macOS
# Linux: https://github.com/gitleaks/gitleaks/releases
```

**Disable the plugin explicitly** (reduced coverage — visible in scan logs):

```bash
zeppelin scan . --disable-plugin gitleaks
```

When gitleaks is disabled, `secrets_regex` still runs and covers connection strings, passwords in URLs, private keys, JWTs, hardcoded passwords, AWS access keys, and GitHub PATs without any external dependencies. The two plugins are complementary — gitleaks adds extensive provider-specific prefix rules on top of what `secrets_regex` provides.

### "I want to scan only specific file types"

Use `exclude_paths` to exclude everything except what you want:

```toml
# Only scan Python files — exclude everything else
exclude_paths = ["**/*.toml", "**/*.md", "**/*.json", "**/*.yaml"]
```

Alternatively, accept the broad scan — AI agents see all files, so broad scanning reflects real risk.

### "The scan is slow on a large repository"

1. Locally, the scan cache handles this after the first run — only changed files are re-scanned. See [Section 13](#13-scan-cache). In CI/CD, scan pull requests diff-only with `--changed-since`.
2. Ensure `.venv/`, `node_modules/`, and build outputs are excluded (they are by default).
3. Add large generated directories to `exclude_paths` in `.zeppelin.toml`.
4. Disable plugins you do not need: `--disable-plugin presidio_pii` (the NER plugin is the slowest on first run).

### "I need AMBER to also fail CI"

```bash
zeppelin scan . --non-interactive --no-cache
EXIT=$?
if [ $EXIT -ne 0 ]; then
  echo "Scan returned non-GREEN result (exit $EXIT)"
  exit $EXIT
fi
```

Or simply:

```bash
zeppelin scan . --non-interactive --no-cache  # any non-zero exit fails the pipeline
```

### "Can I use Zeppelin as a library?"

Yes. The `Scanner` class and all models are public API:

```python
from pathlib import Path
from zeppelin.config import ZeppelinConfig
from zeppelin.plugins.base import discover_plugins
from zeppelin.scanner import Scanner

discover_plugins()
config = ZeppelinConfig(plugins_enabled=["regex_pii"])
result = Scanner(config).scan(Path("."))

print(f"TLP: {result.tlp_level}")
for finding in result.active_findings:
    print(f"  {finding.rule_id} in {finding.file_path}:{finding.line_number}")
```

---

## 16. Interactive TUI

The interactive TUI is a terminal UI for reviewing findings and managing allow-list entries. It is built with [Textual](https://textual.textualize.io/) and runs entirely in the terminal — no browser required.

### Installation

The TUI requires an additional dependency. Install it with the `tui` extra:

```bash
pip install "zeppelin-scanner[tui] @ git+https://github.com/schubergphilis/zeppelin@v4.1.1"
```

This adds Textual to the environment. The core `zeppelin scan` command is unaffected; the TUI dependency is only pulled in when you install the extra.

### Starting the TUI

```bash
zeppelin interactive             # scan the current directory
zeppelin interactive /path/to/repo
zeppelin ui /path/to/repo        # alias for zeppelin interactive
```

The path defaults to the current directory if not given.

### Main menu

The main menu is shown on startup. It displays the scan target so you always know what you are working with.

```
╭─ Zeppelin ──────────────────────────────────╮
│                                             │
│  Directory: /path/to/your-repo              │
│                                             │
│  [1] Scan & Review                          │
│  [2] Manage Allow-list                      │
│  [3] Settings                               │
│                                             │
│  [q] Quit                                   │
│                                             │
╰─────────────────────────────────────────────╯
```

| Option | Action |
|--------|--------|
| `[1]` | Run a scan and open the results view |
| `[2]` | Browse and manage existing allow-list entries |
| `[3]` | Edit configuration (thresholds, plugins, plugin options) |
| `q` | Quit |

### Settings screen

Select **[3] Settings** to open the configuration editor. This provides a visual way to edit `.zeppelin.toml` without hand-editing the file.

The screen has two panels: a navigation tree on the left and a settings panel on the right.

**Global settings** — confidence thresholds (high/medium/low), cache mode, scan history, default excludes, exclude paths, and context adjustment toggles (structured lowering, test context detection, file-type adjustment). Each setting shows a description explaining what it does.

**Plugin settings** — select "Plugins" to see all registered plugins with enable/disable toggles. Select a specific plugin to see its configurable options, rendered dynamically from the plugin's own schema. Options include detector selection (checkbox lists), file size limits, confidence thresholds, and plugin-specific parameters. Selecting all detectors where the org configuration restricts them writes the current list of detector IDs to `.zeppelin.toml`, so a detector added by a later Zeppelin release is not included until the list is saved again.

`[plugins.gitleaks] binary` and `extra_args` are shown with their current value, marked "(org config or environment only)", and cannot be edited here; a save never writes them.

Default values are shown dimmed with a "(default)" label. When you save, only values that differ from the default are added to `.zeppelin.toml`, keeping the file minimal; values the file already sets are kept unless you change them.

To reset a number or text option (or a threshold) to its built-in default, clear its input and press Enter; the input says `empty = default (...)` once it is empty, and the option then shows as "(default)". An empty input is never saved as an empty value. If the org configuration sets that option, your `.zeppelin.toml` now sets the built-in default and so overrides the org value; the save notification says so, naming the key and the org value. An option without a built-in value (shown as `unset`) cannot be written that way, so clearing it removes it from your file and the org value, if any, applies.

`presidio_pii` technical terms open a three-part editor: the shipped defaults and the org additions (read-only) and "Your additions", the terms your `.zeppelin.toml` lists. Editing "Your additions" changes only your terms: scans in the same session keep using the shipped and org terms as well, and a term you list that the org configuration also lists stays in your file.

When the TUI was started with `--org-config`, the screen shows the merged configuration, but saving writes only the repository's own values to the repository `.zeppelin.toml`. Values that come from the org configuration are not copied into it, so later changes to the org configuration keep applying. If you change an org value, your override is written; if you add an entry to a list such as exclude paths, only your entry is written. Values your `.zeppelin.toml` already sets are kept as long as you do not change them, even when they equal the org value or the built-in default. If you change such a value to what the org configuration (or the default) would give, the override is removed from the file, so later org changes apply again. List entries from the org configuration cannot be removed from the repository file: if you delete one in a list editor, the save shows a warning that it still applies. A hint that comes from the top-level `false_positive_hints` key of your own `.zeppelin.toml` is not removed by deleting it in a plugin's hint editor either; the warning then tells you to remove it from that top-level key.

"Inherited" means what this TUI session loaded. Without `--org-config` that is only the built-in defaults. So if you set a value back to the default in a local session, the key is removed from `.zeppelin.toml`, and wherever an org configuration is loaded (for example in CI) the org's value applies instead. The save tells you: the "Saved to .zeppelin.toml" notification names each key the save removed and says that its value is now inherited; when no org configuration was loaded, it adds that an org configuration used elsewhere may set a different value. To keep your value regardless of the org configuration, set it to something other than the inherited value, or start the TUI with `--org-config` so you see what the org sets. If you add a list entry that the org configuration (or the shipped defaults) already provides, it is not written, and the notification says it is already inherited and still applies. All of this appears in the one notification of that save, one line each, so nothing is pushed out of view.

A save keeps the order of the keys and tables already in `.zeppelin.toml`; new ones are added after them (a new top-level key goes before the first table, as TOML requires). Keys the screen does not manage, such as `[tui]` or settings for a plugin this installation does not have, are kept as they are. Comments, blank lines and your own formatting are not kept, because the file is rewritten.

When the TUI was started with `--enable-plugin` or `--disable-plugin`, those flags apply to the scans of this session only and are never saved. The plugin toggles show what the saved `.zeppelin.toml` does; a plugin a flag switches for this session is marked, for example `gitleaks: enabled (disabled this session by --disable-plugin; not saved)`, and the plugins list names the session's flags. Saving without touching the plugins leaves the plugin selection in `.zeppelin.toml` as it was, so the next session without flags runs the configured plugins again. If you do change the plugin selection, your selection is saved as shown by the toggles (without the flags), and for the rest of the session the flags still apply on top of it: a plugin disabled by `--disable-plugin` stays off even if you switch it on in the screen. Switching a flagged plugin off in the screen as well saves it as off, so it stays off in later sessions.

If `.zeppelin.toml` cannot be read or parsed when you save (for example after a hand edit while the TUI is open), the TUI shows an error and leaves the file untouched. A save that fails for any other reason also leaves the file as it was. A read-only `.zeppelin.toml` is not overwritten (the save reports "Permission denied"). If `.zeppelin.toml` has become a symlink, the save is refused and neither the link nor the file it points to is changed (see [Symbolic links](#zeppelintoml-and-zeppelin-allow-as-links)); a hard-linked file is updated in place, so every name sees the change. If that in-place update fails part-way, Zeppelin writes the old content back; this is best effort and can itself fail, for example on a full disk.

#### Keybindings

| Key | Action |
|-----|--------|
| `Up`/`Down` | Navigate items |
| `Tab` | Switch focus between the nav tree and settings panel |
| `Enter` | Select a section, or edit a string/number field |
| `Space` | Toggle a boolean, checkbox, or cycle through choices |
| `a` | Select all detectors (when on a detector list) |
| `n` | Select no detectors (when on a detector list) |
| `s` | Save to `.zeppelin.toml` |
| `Esc` | Go back (prompts if there are unsaved changes) |

The footer bar updates to show only the keys relevant to the current context.

### Scan and review flow

Selecting `[1]` runs a scan with a progress indicator showing files as they are processed. When the scan completes, the results view opens.

#### Status bar

A status bar is pinned at the top of the results view and stays visible while scrolling:

```
TLP: RED │ 12 active, 5 accepted, 3 suppressed │ Allowed: hidden │ Trust: all
```

The TLP level is color-coded (green/yellow/red). Counts cover all findings: active ones are in the table; accepted and suppressed ones are summarized in the bar. The `Allowed: hidden` / `Allowed: shown` indicator shows the current view mode for the hide-allowed filter, and the `Trust: …` indicator shows which trust levels the trust filter currently has visible (see [Hide-allowed view mode](#hide-allowed-view-mode) and [Trust-level filter](#trust-level-filter) below).

#### Results table

Findings are displayed in a table with the following columns:

| Column | Description |
|--------|-------------|
| Category | Colored: red for SECRET/PII, yellow for INFRASTRUCTURE |
| Rule | Rule ID. `[test]` flag shown inline when the finding is in a test file |
| File:Line | File path and line number. Long paths are truncated (see below) |
| Trust | `CONFIRMED`, `REVIEW`, or `LOW` |
| Confidence | Confidence percentage |
| Match | The matched value, masked by default (see [How much of a match is shown](#non-interactive---non-interactive)); `m` shows it in full |

The default sort order is Category ascending: RED-category findings (SECRET, PII) first, then AMBER (INFRASTRUCTURE), then by file path within each group. The Category column header shows `▲` from the moment the screen opens. To change the sort interactively, use sort mode (see [Sort mode](#sort-mode) below).

Accepted findings are not shown in the table by default. Their count appears in the status bar. This matches the behavior of `zeppelin scan`.

#### Keybindings

| Key | Action |
|-----|--------|
| `Up`/`Down` or `j`/`k` | Navigate findings |
| `Enter` | Open the finding inspector |
| `Space` | Toggle selection (for bulk operations) |
| `a` | Accept the current finding (or all selected findings if any are selected) |
| `A` | Accept all selected findings (same as `a` when a selection exists) |
| `h` | Toggle hide-allowed view mode (accepted findings hidden / shown) |
| `1` | Toggle the CONFIRMED facet of the trust filter (shown / hidden) |
| `2` | Toggle the REVIEW facet of the trust filter (shown / hidden) |
| `3` | Toggle the LOW facet of the trust filter (shown / hidden) |
| `m` | Toggle match masking on the current row |
| `M` | Toggle match masking on all visible rows |
| `p` | Toggle path display: truncated / full |
| `s` | Enter sort mode (column-based interactive sort) |
| `r` | Re-scan (full pipeline, including plugins) |
| `Esc` | Return to the main menu |
| `q` | Quit |

`l` is a retained alias for `3` — pressing it toggles the same LOW facet through the same code path, but it does not appear in the footer.

#### Path truncation

Long file paths in the File:Line column are truncated to keep the table compact:

```
src/[..]/services/auth/users.csv:42
```

The format shows the first path component, `[..]` for skipped segments, and the last two components before the filename. The full path is always visible in the status bar when the row is selected. Press `p` to toggle between truncated and full paths in the table.

#### Hide-allowed view mode

By default, findings that have been accepted (allow-listed) are hidden from the table. The status bar header shows `Allowed: hidden`. When you accept a finding via `a`, the row disappears immediately — no re-scan required.

Press `h` to toggle between views:

- **`Allowed: hidden`** (default) — accepted findings are excluded from the table. The accepted count in the status bar still increments so you always know the total. This is the natural triage flow: work through the list top to bottom; rows disappear as you handle them.
- **`Allowed: shown`** — accepted findings are included in the table, shown with their category cell in green and their `[accepted]` marker visible in the category column. Use this when you want to review what you have already accepted.

Pressing `h` is a runtime toggle and does not modify `.zeppelin.toml` or any `.zeppelin-allow` file. The preference resets to the configured default when you close and reopen the TUI.

To persist a preference, set `hide_allowed_after_action` in your project's `.zeppelin.toml` (see [Configuration reference](#11-configuration-reference)).

#### Trust-level filter

The `Trust` column in the results table shows each finding's trust level: `CONFIRMED`, `REVIEW`, or `LOW`. `LOW`-trust findings are those whose confidence score falls in the low band (between the `low` and `medium` thresholds) — they are reported for human review but do **not** affect TLP classification — `scanner._classify` skips them when computing the GREEN / AMBER / RED outcome (see [Confidence Thresholds](#how-the-scanning-pipeline-works)). On large repositories, `LOW`-trust findings can dominate the table, making it harder to focus on the rows that are actually driving the result.

The scan-results screen lets you show or hide each trust level independently. Press `1`, `2`, or `3` to toggle the CONFIRMED, REVIEW, or LOW facet respectively. Each press flips exactly one facet and redraws the table immediately — there is no sub-mode to enter and no confirmation step. `l` is retained as an alias for `3`: it toggles the same LOW facet through the same code path, but it carries no footer entry of its own — `3 LOW` is the canonical control for that facet.

The footer labels (`CONFIRMED`, `REVIEW`, `LOW`) are static and never change. Current visibility is reported instead by a `Trust:` indicator on the status bar, in the position the indicator has always occupied — right after `Allowed: …`:

| Visible facets | Indicator |
|---|---|
| all three | `Trust: all` (default) |
| none | `Trust: none` |
| any other combination | the visible facet names, upper-case, joined with `+` in severity order — e.g. `Trust: CONFIRMED+REVIEW`, `Trust: LOW` |

Findings the scanner could not assign a trust level to are **never hidden** by this filter, even when every facet is off (`Trust: none`). The filter can only hide a row whose facet you actively turned off — it never hides a row nobody made a decision about.

This is a **display-only filter**. It does not change the TLP score, the active/accepted/suppressed counts in the status bar, the exit code, or any output format (terminal, plain, JSON, SARIF, result-json). It does not affect allow-listing and does not modify any file on disk.

The trust filter and the hide-allowed filter (`h`) compose independently as a logical AND. When both are active, only non-accepted findings at a visible trust level are shown — for example, hiding the LOW facet while `h` also hides accepted findings leaves only non-accepted `CONFIRMED` and `REVIEW` rows, the ones actively pulling the repository's TLP rating.

The filter survives a re-scan (`r`) within the same TUI session, but it is never written to disk: closing and reopening the TUI resets it to the configured default.

To persist a preference across sessions, set `hide_low_trust` in your project's `.zeppelin.toml` (see [Configuration reference](#11-configuration-reference)) — it seeds the LOW facet as hidden on mount.

#### Sort mode

The scan-results table opens with the default sort applied: **Category ascending**, indicated by `Category ▲` on the column header from the moment the screen opens. To change the sort interactively, press `s` to enter sort mode.

Sort mode separates *moving the selection cursor* from *applying a sort change* — the active sort only changes when you press `Space`. This lets you browse the column list with the arrow keys without disrupting the table.

**Entering and exiting**

- Press `s` to enter sort mode. The footer replaces the normal bindings with the sort-mode controls. The selection cursor starts on the active sort column (so a single `Space` flips direction without prior movement).
- Press `s` again or `Esc` to exit sort mode. Whatever you committed via `Space` is kept; whatever the selection cursor was hovering over without committing is discarded.
- `q` in sort mode exits sort mode (one press). A second `q` then quits as normal.

**Controls inside sort mode**

| Key | Action |
|-----|--------|
| `←` / `→` | Move the selection cursor (highlighted in inverse video) across columns — Category → Rule → File:Line → Trust → Confidence → Match, wrapping. The active sort does not change. |
| `Space` | Apply the selection: flip direction if the cursor is on the active sort column; otherwise set the active sort to that column ascending. |
| `Esc` or `s` | Exit sort mode, keeping whatever you applied with `Space`. Cursor movement without `Space` has no effect. |

Navigation keys (`Up`, `Down`, `j`, `k`) are suspended while sort mode is active.

**Column ordering**

| Column | Ascending order |
|--------|-----------------|
| Category | RED → AMBER → GREEN (severity order, not alphabetical) |
| Rule | `rule_id` lexicographic |
| File:Line | File path lexicographic, then line number numeric |
| Trust | HIGH → MEDIUM → LOW → None last (severity order, not alphabetical) |
| Confidence | Numeric low-to-high (0.0 → 1.0) |
| Match | Lexicographic, case-insensitive |

Ties are broken by `(file_path, rule_id)` for stability, except File which uses `(file_path, line_number, rule_id)`.

**Visual indicators**

Two independent indicators on the column headers:

- **Active-sort arrow** (`▲` ascending, `▼` descending) — visible at all times, in and out of sort mode. Marks the column currently driving the row order. The default sort shows `Category ▲` from open.
- **Selection-cursor highlight** (inverse video) — visible only while sort mode is active. Marks the column the next `Space` press will act on. When the cursor sits on the active sort column, both indicators appear together on the same header.

**Behaviour across operations**

- Pressing `Space` on a column other than the active sort always sets that column to ascending, regardless of any prior direction. Press `Space` again to flip to descending.
- The row cursor stays at its current display-row index across sorts. The finding under the cursor changes as rows reshuffle.
- Selection state (`*`) and per-row mask state follow each finding to its new display row.
- Toggling hide-allowed (`h`) or any trust-filter facet (`1`, `2`, `3`, or the `l` alias) outside sort mode preserves the active sort.
- The active sort persists across rescans within the same TUI session. It is not written to disk or to any config file, and resets to Category ascending when you start a new TUI session.

**Empty table**

When there are no visible findings, `s` is hidden from the footer and sort mode cannot be entered. This matches the existing empty-state behaviour for `Inspect`, `Select`, `Allow-list`, and `Paths`.

#### Context-aware footer

The footer at the bottom of the scan-results screen displays only the actions that are meaningful in the current view state. When the visible-findings table is empty (a clean scan, or all findings filtered by `h` or the trust filter), `Inspect`, `Select`, `Allow-list row`, `Allow-list selected`, `Mask` / `Unmask` (single and "all"), `Paths`, and `Sort` are filtered out — they have nothing to act on. The footer leaves only `Show accepted` / `Hide accepted` (`h`), `CONFIRMED` (`1`), `REVIEW` (`2`), `LOW` (`3`), `Re-scan` (`r`), `Menu` (`Esc`), `Quit` (`q`), and `Help` (`?`).

`h` and the three trust-filter facets (`1` / `2` / `3`, plus the footer-less `l` alias) remain available even when the table is empty — this is the escape hatch that lets you restore visibility without leaving the screen.

The full footer reappears as soon as a visible finding is present (e.g. by toggling `h` or a trust-filter facet).

While sort mode is active, the footer shows only the sort-mode bindings (`←`, `→`, `Space Apply`, `Esc Done`) and hides the normal-mode bindings. Exiting sort mode restores the full footer.

`h` has a dynamic label that flips with state: it reads `Show accepted` while accepted findings are hidden, and `Hide accepted` while they are shown — the label describes what the next press will do. The trust-filter labels (`1 CONFIRMED`, `2 REVIEW`, `3 LOW`) are deliberately static and never change; current visibility is reported by the `Trust:` status-bar indicator instead (see [Trust-level filter](#trust-level-filter) above).

The `a` / `A` allow-list bindings are likewise scoped:

- `a` (`Allow-list row`) always targets the finding under the cursor — never the selection. It is always visible in the footer when the table is non-empty.
- `A` (`Allow-list selected`) operates on the selection set and is visible in the footer **only** when at least one row is selected. With no selection, it is filtered out so the footer cannot suggest a bulk action that has no target.

### Finding inspector

Press `Enter` on any finding to open the full-screen finding inspector. It shows:

- 5+ lines of source context with the matching line highlighted
- Full (unmasked) match value
- All details: category, rule ID, confidence (with original value if adjusted), trust level, severity, plugin, description
- Plugin metadata, in the same form as in JSON output: entries the plugin has not declared printable are shown as `[redacted-key-N]: [redacted]`, and the match and URL credentials are masked inside the others. A credential finding shows no host; the host is on its INFRASTRUCTURE sibling, where the inspector shows it in full as that finding's match and nowhere in its metadata. The inspector shows the match once, in full, in its own section — not a second time through metadata
- Allow-list status and reason (if accepted)

Press `a` from the inspector to open the allow-list dialog for that finding. Press `Esc` to return to the results table.

### Accepting findings (allow-listing)

Press `a` on any row in the results table to open the allow-list dialog for the finding under the cursor. If you have selected multiple findings with `Space`, press `A` (capital) to open the dialog and allow-list every selected finding at once. `a` always targets the cursor row only — it ignores any selection.

The dialog overlay looks like this:

```
┌─ Allow-list ──────────────────────────────────────┐
│                                                   │
│  Finding: bsn "12*******" in src/[..]/users.csv:3 │
│                                                   │
│  Reason (required):                               │
│    > Test fixture with synthetic data             │
│      False positive — not actually sensitive data │
│      Custom reason...                             │
│                                                   │
│  Scope:                                           │
│    > Entire project                               │
│      src/                                         │
│      src/data/users.csv                           │
│      Custom...                                    │
│                                                   │
│  Stored in: .zeppelin-allow (project root)   l    │
│                                                   │
│  Enter Confirm │ Esc Cancel                       │
└───────────────────────────────────────────────────┘
```

#### Reason suggestions

The dialog proposes reasons based on the finding's properties. Select a suggested reason with `Enter` to confirm immediately. Choose "Custom reason..." to type your own.

| Context | Suggested reason |
|---------|-----------------|
| File is in a test directory | "Test fixture with synthetic data" |
| PII dataset flag set | "Reviewed PII dataset — contains anonymized data" |
| INFRASTRUCTURE category | "Internal infrastructure reference — no external exposure risk" |
| Connection string rule | "Development/local connection string — not production" |
| Hardcoded secret rule | "Configuration key, not an actual secret" |
| Column or key-inferred PII | "Anonymized or synthetic sample data" |
| Email PII | "Generic or role-based email address, not personal" |
| Person name PII | "Not a person's name in this context" |
| Always present | "False positive — not actually sensitive data" |
| Always present | "Custom reason..." |

#### Scope selector

The scope controls which findings the allow entry covers by setting the `path` field in `.zeppelin-allow`:

| Scope option | `path` value written | What it covers |
|--------------|---------------------|----------------|
| Entire project | *(omitted)* | This finding in any file in the project |
| Parent directory (e.g. `src/`) | `path = "src/"` | This finding in files under `src/` |
| Exact file (e.g. `src/data/users.csv`) | `path = "src/data/users.csv"` | This finding only in that file |
| Custom... | *(user input)* | Any path you type |

"Entire project" is the default. For bulk operations with findings from multiple files, only "Entire project" and "Custom..." are offered.

#### Storage location

The allow entry is written to `.zeppelin-allow` in the project root by default. Press `l` in the dialog to specify a different location (for example, `src/tests/.zeppelin-allow` to keep entries close to the code they cover). The location has to stay inside the scanned directory and must not pass through a symbolic link: otherwise the dialog stays open and an error says why. If the entry cannot be written (the file is [not an allow file](#mechanism-2-zeppelin-allow-files), or the file or its directory is not writable), an error says so and the finding stays active.

#### After accepting

Once confirmed, the entry is appended to `.zeppelin-allow`:

```toml
[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "Test fixture with synthetic data"
path = "src/tests/"    # optional — omitted for entire-project scope
```

After the dialog confirms, the TUI re-resolves the allow-list against all in-memory findings without re-running plugins. Every finding whose `rule_id`, `match`, and path now match the new entry (or any existing entry) becomes accepted immediately. In the default hide-allowed view, the row disappears. In the show-allowed view, it turns green with an `[accepted]` marker. No re-scan is needed for this step; press `r` only when you need to pick up changes that require re-running plugins (e.g., file edits).

### Selection and bulk operations

Press `Space` to toggle the selection state of the current finding. Multiple findings can be selected. When at least one finding is selected, pressing `a` opens the allow-list dialog for all selected findings and writes a single allow entry that covers them all.

### Allow-list management screen

Select **[2] Manage Allow-list** from the main menu to open the allow-list management screen. If no scan has been run in the current session, a scan runs automatically first (stale detection requires scan results).

The screen lists all allow entries found in `.zeppelin-allow` files under the scan path, grouped by source file. Findings allowed via inline source comments are shown in a separate read-only section at the bottom:

```
┌─ Allow-list Management ─────────────────────────────────────────────────┐
│                                                                         │
│  12 entries across 3 files │ 2 stale │ 1 inline                         │
│                                                                         │
│  ▸ .zeppelin-allow  (project root)                         3 entries    │
│      bsn         *********  "Test fixture with syn..."     LOCAL        │
│      email       *********  "RFC 2606 reserved dom..."     LOCAL        │
│    ⚠ phone       *********  "Old test phone number"   LOCAL ⚠ STALE     │
│                                                                         │
│  ▸ src/tests/.zeppelin-allow                               2 entries    │
│      ssn         *********  "Anonymized test fixtu..."     LOCAL        │
│      bsn         *********  "Synthetic BSN for int..."     LOCAL        │
│                                                                         │
│  ▸ Inline source comments (read-only)                      1 entries    │
│      private-ip  *********  "VPC CIDR, dev only"   main.tf:2  INLINE   │
│                                                                         │
├─────────────────────────────────────────────────────────────────────────┤
│  Entry: bsn "*********" — reason: "Test fixture with synthetic data"    │
├─────────────────────────────────────────────────────────────────────────┤
│  ↑↓ Navigate │ Space Select │ R Same rule │ S Stale │ D Delete selected │
│  e Edit reason │ d Delete │ m Unmask │ r Re-scan │ Esc Menu │ q Quit    │
└─────────────────────────────────────────────────────────────────────────┘
```

#### Table columns

| Column | Description |
|--------|-------------|
| (icon) | `*` when the row is in the bulk-selection set, `⚠` for stale, `*⚠` when both |
| Rule | Rule ID of the allow entry |
| Match | Matched value, shown as asterisks only by default; `m` shows it in full |
| Reason | Truncated reason text |
| Scope | The `path` field if set, otherwise `—` (entire project). For inline entries: the source file and line number |
| Source | Origin of the entry: `LOCAL` for repo allow-list entries, `LOCAL ⚠ STALE` for local entries that no longer match any finding, `LOCAL ✗ INVALID` for local entries the scanner skips as invalid (the detail bar says why; they suppress nothing and count as stale for `S`; adding a missing reason with `e` makes the entry live and the label goes away, while an entry whose `reason` is not a quoted string must be fixed in the file by hand, and `e` refuses it), `ORG` for org-level entries, `INLINE` for inline source comments |

#### Detail bar

When the cursor is on an entry, the detail bar above the keybindings shows:
- Full rule ID and match (masked or unmasked)
- Full reason text (no truncation)
- Scope path if set
- Source file path
- How many findings in the current scan this entry covers

#### Stale entry detection

An entry is stale when no finding in the most recent scan matches its `(rule_id, match)` within its scope. Stale entries are marked with `⚠` and the `LOCAL ⚠ STALE` label in the Source column. They can be cleaned up individually or in bulk.

An entry that correctly suppresses a finding is not stale — it is doing its job.

#### Inline allow entries

Findings allowed via inline source comments (`# zeppelin: allow(...)`) appear in a separate section at the bottom of the table, labelled `INLINE`. These entries are **read-only** — they cannot be edited or deleted from the TUI. To change an inline allow, edit the source file directly.

Pressing `e` (edit) or `d` (delete) on an inline entry shows a warning notification. Mask toggling (`m`/`M`) works normally on inline entries.

The status bar includes the inline count alongside the file-based entry counts.

#### Keybindings

| Key | Action |
|-----|--------|
| `Up`/`Down` or `j`/`k` | Navigate entries (header rows are skipped) |
| `Space` | On an entry: toggle bulk selection and advance the cursor. On a local-file group header: collapse / expand the group. No-op on inline / org rows. |
| `R` | Smart-toggle every entry in the cursor row's group that shares the cursor row's rule. If all matching rows are already selected, deselect them; otherwise add the missing ones. |
| `S` | Smart-toggle every stale entry across all local groups. Auto-expands collapsed groups containing stale rows. |
| `D` | Delete every selected entry (with confirmation). Empty selection emits a warning notification — no dialog opens. |
| `e` | Edit the reason of the current entry |
| `d` | Delete the current entry (with confirmation) |
| `m` | Toggle match masking on the current row |
| `M` | Toggle match masking on all visible rows |
| `r` | Re-scan and refresh stale detection (clears selection and re-expands all groups) |
| `Esc` | Return to the main menu |
| `q` | Quit |

> **Note for existing users:** `D` previously meant "delete all stale entries" as a one-shot. It now means "delete selected entries". The equivalent stale cleanup flow is `S` (select all stale) then `D` (delete selected) — one extra keystroke, with the benefit that you can deselect individual stale entries before pulling the trigger, and the same `D` key is now used for every bulk-delete operation regardless of how the selection was built up.

#### Editing a reason

Press `e` on an entry to open the edit reason dialog. The input is pre-filled with the current reason. Press `Enter` to save. An empty reason is rejected — a reason is mandatory for every allow entry.

The reason in the file may be written in any TOML string style: double-quoted, single-quoted, or a multi-line string. The new reason is written as a double-quoted string, and everything else in the file — comments, blank lines, key order, line endings and the other entries — is left exactly as it was.

#### Bulk selection and delete

The status column shows `*` when a row is selected. The status bar appends `| N selected` while at least one row is in the selection. Selection is per-screen-instance — it is cleared by rescan and survives single-row deletes, mask toggles, and group fold/expand cycles.

Read-only rows (inline source comments and org-level allow entries) cannot be added to the selection — `Space`, `R`, and `S` skip them.

Press `D` to delete every selected entry. A confirmation dialog lists each entry as `<rule> "<masked match>" in <source-file>`; if the selection is larger than 20 entries the dialog shows the first 20 (in table order) followed by `… and N more`. On confirm, every selected entry is removed; if a `.zeppelin-allow` file becomes empty as a result, the file is deleted from disk.

#### Deleting a single entry

Press `d` on an entry to delete just that one row. A confirmation dialog shows the entry details, how many findings it currently covers, and a reminder that deletion cannot be undone (use git to restore).

#### When an edit or delete is refused

Zeppelin edits or removes an entry only when it can locate it in the file without doubt: each entry written as its own `[[allow]]` block (a comment after the header and spaces inside the brackets are fine). A file that writes its entries as an inline array (`allow = [ { ... } ]`), or that was changed on disk after the screen loaded it (for example because another table such as `[settings]` was added after its entries), is left untouched: a warning names the file and says why, and the entry stays in the list. A file that already holds another table or key when it is loaded is [not an allow file](#mechanism-2-zeppelin-allow-files): the screen shows a warning banner and none of its entries. Change such a file by hand, or press `r` to reload it after an outside edit. `zeppelin clean` applies the same rule and reports such a file as skipped.

#### Group fold

Press `Space` on a local-file group header (`▾` chevron) to collapse it (`▸`); press `Space` again to expand. Collapsed groups hide their child rows from the table without affecting the selection set — re-expanding restores any `*` markers. `R` and `S` automatically expand any group they target so newly-selected rows stay visible.

When all entries in a file are removed, the file is deleted and its group header disappears from the table.

### CLI output changes

#### Summary at bottom

For non-interactive `zeppelin scan` output, the summary line appears at the bottom of the output — after the findings table — so it is the last thing you see when the scan completes:

```
  Category  Rule         File                    Trust      Confidence  Match
  SECRET    conn-string  config/.env:5           CONFIRMED  92%         ****************
  PII       email        csv/users.csv:2         CONFIRMED  95%         jan.************
  PII       bsn          csv/users.csv:2         REVIEW     72%         12*******

  TLP: RED │ 12 active, 5 accepted, 3 suppressed
```

#### `--show-allowed` flag

Pass `--show-allowed` to include accepted findings in the output table. They appear tagged with `[accepted]` in green. This flag is off by default — CI/CD pipelines should see only actionable findings:

```bash
zeppelin scan . --show-allowed
```

### Running the TUI against org config

When your repo is part of a central scan deployment, you can load the org config in the TUI to get a CI-consistent view of findings. See [§12.2 — Organization-wide](#122-organization-wide) for instructions and caveats.

---

## 17. Claude Code integration

AI coding agents like [Claude Code](https://docs.anthropic.com/en/docs/claude-code) read your repository files and send them to a remote API for processing. Zeppelin can integrate directly into Claude Code via hooks to enforce two guardrails:

1. **Prompt gate** — scans files referenced with `@file` syntax in the user's prompt. If any referenced file has RED or AMBER findings, the prompt is blocked before it is sent to the API.
2. **Pre-read gate** — scans a file before Claude reads it via the Read tool. RED findings block the read entirely. AMBER findings prompt you to decide.

### Setup

The hooks are project-scoped — they apply only to the repository where you install them, not globally.

> **Start Claude Code in the directory that holds `.claude/settings.json`** (normally the repository root). Claude Code reads the shared project settings only from the directory it is started in. Started from a subdirectory, it does not load them, so **neither hook runs** and `@file` content and file reads reach the API unscanned, with no error. `onFailure` cannot catch this, because no hook is configured in that session.
>
> To cover sessions started anywhere, install the hooks in your user settings (`~/.claude/settings.json`) or, organisation-wide, in managed settings (`/etc/claude-code/managed-settings.json` on Linux, `/Library/Application Support/ClaudeCode/managed-settings.json` on macOS). Copy the scripts to a fixed location such as `~/.claude/hooks/` and use that absolute path in `command` instead of `${CLAUDE_PROJECT_DIR}`. The hooks then run in every project on the machine.

**Requirements:** Claude Code v2.1.295 or later (for `onFailure`, see below), and `python3` and `zeppelin` on the `PATH` of the shell Claude Code runs hooks in.

**Step 1: Copy the hook scripts**

```bash
mkdir -p .claude/hooks
cp docs/examples/claude-code/zeppelin-prompt-gate.sh .claude/hooks/
cp docs/examples/claude-code/zeppelin-pre-read.sh    .claude/hooks/
chmod +x .claude/hooks/zeppelin-*.sh
```

If you installed Zeppelin from a pip package (not a local clone), grab the scripts from the [Zeppelin repository](https://github.com/schubergphilis/zeppelin/tree/main/docs/examples/claude-code) instead.

**Step 2: Configure Claude Code**

Copy the example settings into `.claude/settings.json` in your project root (create the file if it doesn't exist, or merge the `hooks` key into your existing file):

```bash
cp docs/examples/claude-code/settings.json .claude/settings.json
```

See [`docs/examples/claude-code/settings.json`](../examples/claude-code/settings.json) for the full configuration. Each hook entry sets:

- **`"command": "\"${CLAUDE_PROJECT_DIR}\"/.claude/hooks/..."`** — an absolute path to the script. `CLAUDE_PROJECT_DIR` is the directory the session was started in, so the hook still starts after the working directory changes during the session. The quotes keep a project path with spaces intact.
- **`"onFailure": "block"`** — if a hook cannot start (script missing or not executable), times out, or exits with an unexpected code, Claude Code blocks the prompt or the read instead of letting it through. This field needs Claude Code v2.1.295 or later; older versions let the action proceed when a hook fails.
- **`"timeout": 120`** on the prompt gate — Claude Code's default for `UserPromptSubmit` hooks is 30 seconds, which a prompt with several `@file` references can exceed on the first scan of a session. With `onFailure` set, a timeout blocks the prompt.

**Step 3: Commit**

Commit `.claude/` to version control. This shares the hooks with your team — anyone using Claude Code on this repo gets the same guardrails.

```bash
git add .claude/
git commit -m "Add Zeppelin hooks for Claude Code"
```

### How it works

#### Prompt gate (UserPromptSubmit)

When you submit a prompt:

1. The hook extracts `@file` references from the prompt text
2. Each referenced file that exists on disk is scanned with Zeppelin
3. If any file is RED or AMBER, the prompt is blocked with a summary of findings
4. If all files are GREEN (or no `@file` references are present), the prompt proceeds normally

This catches the case where `@file` injects file content directly into the prompt, bypassing the Read tool entirely (Claude Code does not run `PreToolUse` hooks for `@` mentions).

References are resolved the way Claude Code resolves them, so every form that attaches a file is scanned:

| Prompt text | File scanned |
|---|---|
| `look at @app.env, then ...`, `what is in @app.env?` | `app.env` (trailing punctuation dropped) |
| `@"my notes.txt"` | `my notes.txt` (quoted path with spaces) |
| `@app.env#L1-5` | `app.env` (line range dropped) |
| `@~/project/app.env`, `@/abs/path/app.env` | home-relative and absolute paths |
| `@./config/../app.env` | `app.env` (`.` and `..` resolved lexically, as Claude Code does) |
| `@~name/app.env` | `~name/app.env` below the working directory (only `~` and `~/` mean the home directory) |

A reference that still does not match a file is retried with shorter forms (for example `@app.env's` scans `app.env`). Email addresses such as `jan@devries.nl` are not references. Directory references are not scanned: Claude Code attaches a file listing for them, not file content.

#### Pre-read gate (PreToolUse → Read)

When Claude attempts to read a file:

1. The hook runs `zeppelin scan <file>` in the background
2. **GREEN (exit 0)**: read proceeds normally
3. **RED (exit 2)**: read is blocked. Claude sees an error message and cannot access the file content. The user is told to run `zeppelin scan` or `zeppelin interactive` to review the findings
4. **AMBER (exit 1)**: Claude Code prompts the user to allow or deny the read. The hook returns `permissionDecision: "ask"` inside `hookSpecificOutput`, the shape Claude Code reads for `PreToolUse`. In non-interactive mode (`claude -p`) nobody can answer the prompt, so the read is denied
5. **Any other exit code** (no classification was produced — the scan failed, the configuration is invalid, or the invocation was invalid, all exit 255): read is blocked with a scan-failed message, not a RED one

The two gates treat AMBER differently: an AMBER `@file` in a prompt is blocked, while an AMBER `Read` asks you, because a `UserPromptSubmit` hook has no "ask" decision, only allow or block. Both hooks scan the file a symlink points to, not the link.

This is the strongest guardrail — it prevents file content from ever being sent to the Claude API.

### Performance

Both hooks scan individual files with all plugins enabled, including presidio NER for person name detection. The prompt gate may scan multiple files if the prompt contains several `@file` references. The first scan in a session may have a small delay while the spaCy model loads; subsequent scans use the cache and complete in well under a second. The example settings give the prompt gate 120 seconds; raise `timeout` if your prompts routinely reference many large files.

### Ensuring `zeppelin` is on the PATH

The hooks call `zeppelin` as a shell command. If `zeppelin` is installed in a Python environment managed by pyenv, uv, or a virtual environment, it must be accessible in the shell that Claude Code uses to run hooks.

**pyenv** — if you've set a global Python version that has Zeppelin installed (e.g., `pyenv global 3.13`), the `zeppelin` shim is on your PATH and hooks work out of the box. Make sure pyenv is initialized in `~/.zshenv` (not just `~/.zshrc`) so that non-interactive shells — which is how Claude Code runs hooks — also have pyenv on their PATH. Verify with:

```bash
which zeppelin  # should print a path like ~/.pyenv/shims/zeppelin
```

If `which zeppelin` works in your terminal but hooks silently do nothing, this is almost certainly the issue — pyenv is only in `.zshrc` (interactive shells) instead of `.zshenv` (all shells).

**Virtual environment** — if Zeppelin is installed in a project-local venv, the hooks won't find it unless the venv is activated. You can work around this by editing the hook scripts to use the full path:

```bash
# Simplest: put the venv first on the PATH near the top of each hook script
export PATH="/path/to/your/venv/bin:$PATH"
```

Keep the `command -v zeppelin` check in the scripts: it is what blocks the action when the path is wrong.

**Fail-closed behavior** — both hooks block the action with an error message when:

- `zeppelin` or `python3` is not on the PATH (the prompt gate then blocks every prompt, not only prompts with `@file` references, so a broken setup shows up immediately);
- the hook input cannot be parsed, or a scan exits with an unexpected code or unreadable output;
- the hook itself crashes, cannot start, or times out (the last two through `"onFailure": "block"` in the settings).

Once the hooks are loaded, a broken setup therefore never silently degrades to "no scanning". The one silent gap is a session in which the hooks are not loaded at all: Claude Code started outside the directory that holds `.claude/settings.json` (see [Setup](#setup)).

### Customization

**Use only one hook** — the prompt gate and pre-read gate are independent. Install either or both based on your needs.

**Disable specific plugins** — add `--disable-plugin` flags in the hook scripts if needed. For example, to skip gitleaks:

```bash
zeppelin scan "$FILE_PATH" --format json --non-interactive --disable-plugin gitleaks
```

**Use for the whole team vs. personal** — `.claude/settings.json` is project-scoped and shared via git. If you want hooks only for yourself (not the team), use `.claude/settings.local.json` instead — it is gitignored by Claude Code. Claude Code also reads that file from the repository root when started in a subdirectory, but `${CLAUDE_PROJECT_DIR}` is then the subdirectory, so the script is not found and `onFailure` blocks every prompt and read. Start at the repository root, or use an absolute script path there.

### Limitations

- **Not all read paths are gated.** The prompt gate covers `@file` references and the pre-read hook covers the Read tool, but other tools that may expose file content (Grep in content mode, Bash with `cat`, `git diff`) are not gated. For comprehensive protection, run a full `zeppelin scan` before starting a Claude Code session.
- **Writes are not gated.** Claude can write PII into files without being blocked. The pre-read hook will catch it on the next read, and a full scan will detect it in CI/CD.
- **Single-file scope.** The hooks scan individual files, not the full repository. A full scan (CI/CD or manual) remains the authoritative classification.

---

## 18. Debugging slow scans

### How to see timing

Pass `--timing` to get a structured view of where scan time goes:

```bash
zeppelin scan . --timing
```

After the findings table, Zeppelin prints a per-plugin timing table showing each plugin's wall-clock seconds and share of total, sorted by elapsed time descending:

```
Plugin            Time       % of total
─────────────────────────────────────────
presidio_pii      8.412s     72%
regex_pii         1.038s      9%
gitleaks          0.834s      7%
secrets_regex     0.291s      2%
infrastructure    0.187s      2%
structured_pii    0.055s      0%
─────────────────────────────────────────
Total             11.647s

Tip: re-run with --no-cache to time every plugin.
```

Plugins that did not produce timing data (see [Why some plugins show `cached/not run`](#why-some-plugins-show-cachednot-run) below) are shown as `cached/not run` in the Time column rather than zero, so an absent time is not mistaken for a fast run.

Below the plugin table, Zeppelin prints a **scan-phase breakdown** showing where time went across the whole pipeline — not just plugin execution. Phases are listed in pipeline order (not by duration):

```
Phase                   Time       % of total
──────────────────────────────────────────────
discovery               0.009s      0%
plugins                 3.052s     93%
deduplication           0.003s      0%
confidence_adjustment   0.018s      1%
allow_list              0.195s      6%
classification          0.001s      0%
```

The per-plugin times above are nested inside the `plugins` phase. The phases are a breakdown of `total_seconds`, not an exact partition — the small remainder is plugin loading and cache I/O. In single-file scans, file discovery does not run, so the `discovery` phase is shown as `n/a` rather than zero.

`--timing` with `--format result-json` adds an optional `timing` block to the output alongside the existing run metadata, carrying both the phase breakdown and the per-plugin map:

```json
{
  "timing": {
    "total_seconds": 11.647,
    "phases": {
      "discovery": 0.041,
      "plugins": 10.817,
      "deduplication": 0.012,
      "confidence_adjustment": 0.063,
      "allow_list": 0.701,
      "classification": 0.004
    },
    "plugins": {
      "presidio_pii": 8.412,
      "regex_pii": 1.038,
      "gitleaks": 0.834,
      "secrets_regex": 0.291,
      "infrastructure": 0.187,
      "structured_pii": 0.055
    }
  }
}
```

The `plugins` map contains only plugins that ran; cached plugins are omitted. The `phases` map contains only phases that executed (so single-file scans omit `discovery`).

**Format compatibility.** `--timing` is honored by the terminal (default) and `result-json` formats only. `--format json` and `--format sarif` never include timing — those formats are findings-shaped and timing is run-level diagnostics. Passing `--timing` with `--format json` or `--format sarif` has no effect on the output.

**`-v` / `--verbose`.** Verbose mode emits per-plugin elapsed times at INFO level to stderr as plugins complete. This gives you timing without `--timing`, but with no total and no formatted table. Use `--timing` when you want the structured summary; use `-v` when you are already running verbose for other reasons.

### Why some plugins show `cached/not run`

Zeppelin caches scan results per file in `.zeppelin-cache.json` (see [Section 13](#13-scan-cache)). When every file a plugin would scan is a cache hit, the plugin's `scan()` method does not run — the cached findings are replayed directly. Because no execution happened, there is no elapsed time to report. These plugins appear as `cached/not run` in the timing table rather than `0.000s`, which would be misleading.

To force every plugin to run and produce a complete timing picture, disable the cache:

```bash
zeppelin scan . --timing --no-cache
```

Note: `gitleaks` is cache-exempt and always runs in full regardless of cache mode, so it will always have a timing entry.

### Interpreting results

`total_seconds` is the wall-clock time for the entire scan, including file discovery, deduplication, context adjustment, classification, and cache I/O. Per-plugin seconds sum to less than or equal to `total_seconds` — the remainder is pipeline overhead outside plugin `scan()` calls.

In practice, `presidio_pii` is almost always the dominant cost. It runs Microsoft Presidio with a spaCy NER model — the model is loaded once per process, but inference across a large number of files accumulates quickly. If `presidio_pii` accounts for a large share of your scan time and you do not need NER-based person name detection, it can be disabled (see [Controlling plugins at runtime](#controlling-plugins-at-runtime)).

### Remedies for slow scans (especially in CI/CD)

**Scan pull requests diff-only.** `--changed-since <base>` scans only the files a pull request changed, which is what keeps CI/CD fast; the reusable workflow does this for pull requests. Full scans in CI/CD run with `--no-cache`. Committing `.zeppelin-cache.json` to speed them up is not recommended: the file holds unmasked findings and is untrusted input, see [The cache file](#the-cache-file). Locally, the cache makes every scan after the first incremental.

**Understand cache invalidation.** A cached entry is reused only when three things are unchanged: the file content (SHA-256 hash), the plugin's `version` string, and the plugin configuration. When a Zeppelin upgrade bumps plugin versions, the cache for those plugins is invalidated and the next run re-scans everything. This is correct behavior — new detection logic must run against all files — but it means the run immediately after an upgrade will be slower. Subsequent runs return to incremental speed.

**Disable plugins you do not need.** If a plugin dominates scan time and is not relevant to a given repository, disable it via `--disable-plugin` or config. See [Controlling plugins at runtime](#controlling-plugins-at-runtime) and [Configuration reference](#11-configuration-reference) for the available options.

