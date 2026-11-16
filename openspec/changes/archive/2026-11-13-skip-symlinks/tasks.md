## 1. Reproduce

- [x] 1.1 Reproduce with the real CLI on a temporary repository: a link to a file outside the repository holding a synthetic AWS key is reported RED; a committed link to `.git/config` yields a `github-pat` finding; `--changed-since` reports the key through a newly committed link; `zeppelin scan <link>` reports it under the target's name.
- [x] 1.2 Confirm a symlinked directory is not walked by discovery (no change needed there).
- [x] 1.3 Check gitleaks 8.30.0 in directory mode: links are skipped by default; with `--follow-symlinks` the out-of-tree findings are dropped by the in-scope filter. No gitleaks change.

## 2. Reader (`shared-fileutil`)

- [x] 2.1 Add `is_regular_file` and `open_regular` to `zeppelin.fileutil`; make `read_text` check with `lstat` and open with `O_NOFOLLOW | O_NONBLOCK` plus an `fstat` type check.
- [x] 2.2 Use `open_regular` for the inline-allow comment check and the TUI source view.

## 3. Pipeline (`pipeline-scanning`, `performance`)

- [x] 3.1 Discovery: `lstat` each non-excluded entry, keep regular files only, log skipped links (files and directories) at debug level.
- [x] 3.2 Diff mode: drop links and paths behind a linked directory.
- [x] 3.3 Explicit targets and single-file root: do not follow a link to a non-directory; warn.

## 4. Command line (`cli-interface`)

- [x] 4.1 Drop PATH arguments that are links to non-directories with a warning; exit 2 when none is left.

## 5. Verification

- [x] 5.1 Tests that fail on the unmodified code: discovery, `.git/config` route, diff mode (file link and linked directory), named targets, single-file root, inline-allow check, TUI source view, CLI (full, diff, single PATH, mixed PATHs), reader (link, TOCTOU swap, FIFO, loops).
- [x] 5.2 Run the in-repo corpus regression test and a `--no-cache` scan of the sample corpus before and after; findings unchanged.
- [x] 5.3 Update `docs/USERMANUAL.md` and `docs/design/ARCHITECTURE.md`.
