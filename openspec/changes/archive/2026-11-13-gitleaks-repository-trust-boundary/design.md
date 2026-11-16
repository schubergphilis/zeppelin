## Context

Configuration layers are: built-in defaults → org `.zeppelin.toml` (`--org-config`) → the scanned repository's `.zeppelin.toml` → command line. The repository layer comes from the content being scanned, so it is untrusted: anyone who can commit to the repository writes it. Everything else is chosen by whoever runs Zeppelin.

## Goals / Non-Goals

**Goals**: the scanned repository cannot choose a program Zeppelin runs or its arguments; no suppression the repository supplies changes what gitleaks reports; the rule is explicit in the specs.

**Non-Goals**: honouring `gitleaks:allow` as an accepted finding (Zeppelin has its own inline allow comment); a general trust model for every option (options that only tune detection stay repository-settable).

## Decisions

1. **Repository may not set `binary` or `extra_args`; error, not ignore.** A silently ignored key would leave a repository believing it configured something. The list lives in `config.py` (`TRUSTED_LAYER_ONLY_OPTIONS`), like the additive list fields, so the check does not depend on plugin discovery. The rule is checked on the raw repository file before merging.
2. **Environment overrides.** `ZEPPELIN_<PLUGIN>_<OPTION>`: `ZEPPELIN_GITLEAKS_BINARY`, `ZEPPELIN_GITLEAKS_EXTRA_ARGS` (`shlex.split`). Zeppelin had no configuration environment variables; the names follow the `ZEPPELIN_` prefix used in the CI examples. They are read by the plugin at scan time, so the Settings screen never mistakes them for repository values. They override the org layer, like a command-line flag.
3. **Binary lookup.** Two fixes proposed earlier do not work: `shutil.which(name, path=...)` still puts the current directory first on Windows, and refusing a binary under the scan root misses relative `PATH` entries and a working directory outside the scan root. The plugin walks `PATH` itself, skipping empty and relative entries, and asks `shutil.which` about `<entry>/<name>` only. A relative path with a directory part is an error from any layer: it resolves against the working directory, usually the scanned repository.
4. **gitleaks flags (verified against the 8.30.0 binary and source).**
   - `--ignore-gitleaks-allow` turns off inline comments.
   - `.gitleaksignore` is read from `--gitleaks-ignore-path` (default `.`, the working directory) and, unconditionally, from `<source>/.gitleaksignore`. `--gitleaks-ignore-path <empty dir>` handles the first; nothing turns off the second.
   - Config precedence is `--config`, `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`, `<source>/.gitleaks.toml`, built-in. A temporary file with `[extend] useDefault = true` gives exactly the built-in rules (same findings on both corpora) and blocks the repository file. A later `--config` in `extra_args` wins, so the org layer can still supply a configuration; so can the two gitleaks environment variables, which are trusted like ours.
5. **History run through `GIT_DIR`.** gitleaks runs `git -C <source> log -p`. With `--source` an empty temporary directory and `GIT_DIR` set to `git rev-parse --absolute-git-dir` of the scan root, `git log` reads the same repository and reports the same top-level-relative paths, while `<source>/.gitleaksignore` and `<source>/.gitleaks.toml` do not exist. As a side effect git reads `.gitattributes` from the empty directory, so a committed `-diff` attribute no longer hides a file's history.
6. **Working-tree run through a symbolic link.** In `--no-git` mode a finding's fingerprint is `<file>:<rule>:<line>` with `<file>` the walked path. The run's `--source` is `<private tmpdir>/tree/`, a link to the root; the trailing separator makes gitleaks walk the target (verified with 8.30.0; links inside the tree are still skipped). No repository line can name the random prefix. Reported paths are rebased from the link, and one outside it fails the scan. A canary run over a link to a directory holding a random token must report it under the link first, so a gitleaks that walks nothing through the link cannot give a clean scan. Only when the scan root has a `.gitleaksignore` (`lexists`, any file type): with none there is nothing to hide, so the root is scanned directly without the canary's extra gitleaks start (about 0.25 s); if the file appears before that run ends, the scan fails, since gitleaks may have read it. A file the repository's content holds cannot appear mid-scan; this guards against something else writing it. Fallback (no links, or the canary fails): scan the root directly and refuse a `.gitleaksignore` whose text contains the root path. The first version refused per line and was bypassed by a root name holding a character Python splits lines on and gitleaks does not (form feed, U+2028, ...); the fallback searches the whole text.
7. **git from absolute `PATH` entries only.** `gitutil`, the plugin's git calls and gitleaks (through a sanitised `PATH`) never run a `git` from a relative entry. Before this, a committed `tools/git` with `PATH=tools:...` ran for `rev-parse` and inside gitleaks' history walk (Go's lookup did not stop it).

## Risks / Trade-offs

- Repositories that configured `binary` or `extra_args` locally now fail with a configuration error until moved. Intended; the message says where to move them.
- Previously muted gitleaks findings appear. Intended; the manual shows how to accept them in Zeppelin.
- Without symbolic links, a repository whose `.gitleaksignore` names the absolute checkout path cannot be scanned with gitleaks until those entries are removed.
- One extra, small gitleaks run (the canary) per scan of a root that has a `.gitleaksignore`.
- `extra_args` paths are resolved against the working directory; the manual tells org configurations to use absolute paths.
- git does not apply its `safe.directory` ownership check to an explicit `GIT_DIR`. The history preflight (`git -C <root> rev-parse` for the top level and the git directory) still runs without it and fails loud on a repository owned by another user, before gitleaks starts.
