## Why

Discovery kept every path for which `Path.is_file()` was true, and `is_file()` follows symbolic links. A committed symlink was therefore read through to whatever it points at:

- a link to a file outside the repository (on a CI runner: the runner's own files) was read, scanned and reported, under the link's name;
- a link to `.git/config` got around the `.git/**` default exclude; on a CI checkout that file holds the persisted `GITHUB_TOKEN` header;
- diff mode (`--changed-since`) used the same `is_file()` filter, although its spec and a code comment said symlinks were already dropped;
- a symlink named on the command line was resolved and its target scanned.

Reproduced on the unmodified code with a repository holding `notes.txt -> ../outside/creds.txt` (a synthetic AWS key): `zeppelin scan` reported two RED findings in `notes.txt`; a committed `gitcfg -> .git/config` produced a `github-pat` finding in `gitcfg`; `--changed-since` reported the key through a newly committed link; `zeppelin scan notes.txt` reported it under `creds.txt`.

Output is redacted, so a second flaw would be needed to leak a value, but the scanner was reading outside the tree it was asked to scan, and a repository author controls those links.

## What Changes

- **No symlink inside the scanned tree is followed or read**, whether it points to a file or a directory, inside or outside the repository. This reverses the specified rule that "a symlink that resolves to a regular file is kept". A link to a file in the same repository loses nothing: the file is scanned under its real path.
- **Discovery** checks each entry with `lstat` and keeps regular files only; directory symlinks were already not descended. **Diff mode** applies the same check and also drops a path that lies behind a symlinked directory. **Explicit targets** drop a symlink that does not point to a directory.
- **Every read of a scanned file** (plugins via `read_text`, CSV column assignment, context adjustment, the inline-allow comment check, the TUI source view) goes through one no-follow reader: `lstat` type check, open with `O_NOFOLLOW` and `O_NONBLOCK` where the platform has them, and an `fstat` type check on the open descriptor.
- **Command line**: a PATH that is a symlink to a directory still works (scan root or named directory). A PATH that is a symlink to anything else is not scanned and a warning is printed; if no PATH is left, it is a usage error (exit 2) instead of a GREEN scan of nothing.
- **Visibility**: each skipped link is logged at debug level (`--verbose`), the same way oversized files are; nothing is added to default output.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pipeline-scanning`: symlinks are never followed; diff mode and explicit targets drop them.
- `performance`: `pruned-file-discovery` no longer keeps a symlink to a regular file.
- `shared-fileutil`: no-follow reading of scanned files.
- `cli-interface`: how a PATH argument that is a symlink is treated.

## Impact

- `src/zeppelin/scanner.py`, `src/zeppelin/fileutil.py`, `src/zeppelin/allowlist.py`, `src/zeppelin/tui/dialogs.py`, `src/zeppelin/cli.py`.
- No plugin's detection logic changes; no plugin version bump. The gitleaks plugin needs no change: gitleaks 8.30.0 does not follow symlinks in directory mode unless `--follow-symlinks` is passed, and even then its findings are trimmed to the scan's file set, which no longer contains links.
- Repositories that relied on a link to a file being scanned under the link's name now see that file only under its real path (if it is inside the repository).
