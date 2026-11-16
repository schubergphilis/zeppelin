## Context

Every place that lists or opens files of the scanned tree, before this change:

| Where | Behaviour |
|---|---|
| Discovery (`_discover_files`) | `os.walk` (does not descend directory links), then `is_file()`: a link to a file was kept |
| Diff mode (`changed_files`) | `is_file()`: a link to a file was kept; a path behind a linked directory was kept |
| Explicit targets | resolved before the scan: a link was replaced by its target |
| Single-file scan root | resolved: the target was scanned and framed by the target's directory |
| Plugins, CSV columns, context adjustment | `fileutil.read_text`: `stat()` and `open()` both follow links |
| Inline-allow check, TUI source view | `is_file()` and `read_text()`: follow links |
| gitleaks | `gitleaks detect --no-git` skips links unless `--follow-symlinks` is given; findings are trimmed to the scan's file set |
| Scan cache file hashing | `open()` follows links; hashes files of the scan set only |

## Goals / Non-Goals

**Goals**

- Nothing outside the scanned tree is read because of a link inside it, and an excluded file (`.git/config`) cannot be reached through a link.
- No crash on broken links, link loops, links to FIFOs or devices.
- Findings for repositories without symlinks are unchanged.

**Non-Goals**

- `.zeppelin.toml` and `.zeppelin-allow` that are symlinks. They are configuration, not scanned content: a repository author already controls their content, and their text is never echoed. Assessed and reported separately.
- The scan cache's own file path (hardened separately).
- Intermediate path components of PATH arguments typed by the operator.

## Decisions

### Decision 1: skip every symlink, rather than follow links that stay inside the root

Resolving each link and keeping it when the target is inside the root would still let `gitcfg -> .git/config` through (inside the root, but excluded), would need the exclude check repeated on the resolved path, and would report one file under two names. Skipping all links is one rule with no exceptions. An in-repository target is scanned anyway under its real path, so nothing is lost; a target outside the repository is not ours to scan.

### Decision 2: check with lstat, open with O_NOFOLLOW

Discovery and diff mode use `lstat` (never `stat`). The reader repeats the check at the point of use: `lstat` type and size, then `os.open` with `O_NOFOLLOW | O_NONBLOCK` (each flag only where the platform defines it), then `fstat` on the descriptor. A path swapped for a link between discovery and the read fails the open; a path swapped for a FIFO opens without blocking and fails the `fstat` check. On Windows there is no `O_NOFOLLOW`; the `lstat` check still applies, with the race window that implies.

Diff mode additionally compares the resolved parent directory with the unresolved one, because git can report a path whose parent became a link in the working tree. Full discovery does not need this: `os.walk` never descends a directory link.

### Decision 3: PATH arguments

A PATH that is a symlink to a file is not followed, because path lists are often derived from the repository (`git diff --name-only | xargs zeppelin scan`), which would bring back the `.git/config` route. It is reported on stderr, and when no PATH remains the command exits 255: a GREEN result for zero files would be a false negative created by scope resolution, and exit 2 (a click usage error) would read as RED.

A named path, file or directory, is also refused when it is, or the way to it passes through, a symlink that sits inside a project (a directory at or below one holding `.git`, `.zeppelin.toml` or `.zeppelin-allow`): `zeppelin scan linked/more.txt`, where `linked` is a repository link out of the tree, would otherwise read the outside file. The path is followed one component and one link hop at a time, so `..` and chains (an operator link into a repository link) are judged where they lead. A link outside every project, such as `~/checkout -> /data/repo`, is the operator's and stays followed; refusing every link on the way would break scanning a file through a symlinked checkout or home directory. Directories get the same rule: a committed `g2 -> .git` that appears in `git diff --name-only` must not be walked. `.zeppelin-cache.json` is not a boundary marker: Zeppelin writes it itself, so a single-file scan in a plain directory would otherwise change how the next scan of a path through an operator link is judged.

The scanner applies the same rule to its own root and targets (a warning and an empty result, no cache read or write), and the `baseline` and `clean` commands check their PATH the same way as `scan`. `interactive` and `ui` apply the CLI rule before the app starts, because the app resolves its path before the scanner sees it. A skipped single-file root is framed by the named path's own directory, so no cache file is written next to the target.

### Decision 4: visibility

Skipped files are logged at debug level today (oversized files). Skipped links follow that convention: `Skipping symbolic link: <path>` per link with `--verbose`, nothing by default. Links inside excluded trees are not logged; they were never considered.

## Risks / Trade-offs

- A repository that deliberately links shared files from outside the checkout (for example a monorepo tool that symlinks a common config) no longer has those files scanned. That content is not part of the repository an AI tool would be given from the checkout, and scanning it was the vulnerability.
- One `lstat` per directory entry replaces one `stat`; one extra `lstat` per file read. Negligible next to the read itself.
- `O_NOFOLLOW` covers the last path component only. A file replaced by a symlink after discovery is not read; a parent directory replaced by a symlink after discovery is followed. Closing that would need `openat` with a directory descriptor per level, not available through `pathlib`; it requires write access to the checkout during the scan.
- In a tree with no `.git` and no Zeppelin file at or above a link (an exported or unpacked copy), a link on the way to a named path is not recognised as repository content. Discovery and diff mode still skip it.
- `zeppelin scan .` in a directory reached through a link: the process sees only the physical working directory, so the link is invisible and the directory is scanned.
