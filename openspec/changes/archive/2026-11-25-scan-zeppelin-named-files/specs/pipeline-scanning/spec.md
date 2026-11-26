# Spec Delta

## ADDED Requirements

### Requirement: zeppelin-named-files

When `use_default_excludes` is True, the system SHALL leave a file named `.zeppelin-allow` in any directory, or the `.zeppelin-cache.json` in the scan root, out of the scanned file set only when it is what its name says: an allow file (`allow-file-recognition` in `pipeline-allow-list`) or a valid cache (`cache-file-excluded` in `pipeline-cache`). A `.zeppelin-cache.json` in any other directory is not used by the scan and SHALL be scanned, valid cache or not. Any other file with one of those names SHALL be scanned as ordinary content. No other file name is treated this way; `.zeppelin.toml` is scanned in every directory.

#### Rule: where the rule applies

The rule SHALL apply to a full scan, to a directory named as a target (`explicit-target-set-mode`), and to the changed-file set of a diff scan (`changed-file-set-mode`). A file named as the scan target or as an explicit target SHALL be scanned whatever it holds, as for an exclude pattern. With `use_default_excludes` False the rule SHALL NOT apply and every such file is scanned. A user-configured `exclude_paths` pattern that matches such a file SHALL exclude it like any other file.

#### Rule: judged by content, only for these names

The decision SHALL be made from the bytes of the file, read without following a symlink, and SHALL be made only for files with one of the two names: no other file is read during discovery. A symlink with one of the names is not a regular file and is never scanned (`symlinks-not-followed`). A file that cannot be read SHALL be kept in the scanned file set.

#### Rule: history findings

A finding from git history (one with a commit) in a file with one of the two names SHALL be dropped only when the content of that file in that commit is what its name says. When that content cannot be read (git fails, the object is missing, the reported name lost bytes), the finding SHALL be kept. A finding in a `.zeppelin-cache.json` outside the scan root SHALL be kept.

#### Rule: cache file that is not a valid cache

When a file named `.zeppelin-cache.json` is scanned as ordinary content, the scan result SHALL carry the file with a reason in a few words (an older or a newer cache format, not a Zeppelin cache, entries this version of Zeppelin did not write, or, for a valid cache in another directory, that it is not at the scan root so this scan does not use it) and what happens next: for the cache at the scan root in a mode that writes the cache, that this scan rewrites it and that the findings in it are gone on the next scan; for the cache at the scan root in any other mode, to delete it; for a file in another directory, to delete it if it is a leftover of an earlier scan. `zeppelin scan` and `zeppelin baseline` SHALL print it as one line on stderr: `Warning: <path> is not a valid Zeppelin cache file, so it is scanned as an ordinary file: <reason>; <what happens next>`. No log line repeats it: the cache loader reports the same file at informational level (`cache-file-excluded`). The warning for an allow file is specified in `allow-file-recognition`.

#### Rule: no stale cached result

A file's place in or out of the scanned file set SHALL depend only on its current content, the Zeppelin version and, for a cache file, the plugins registered for the scan (`cache-entry-validation` checks a finding's metadata against what its plugin declares). The decision SHALL be made with the same registered plugins the scan runs with. A skipped file SHALL NOT be looked up in the scan cache, so a result stored while it was scanned is never replayed after it becomes an allow file or a valid cache.

#### Scenario: valid TOML that is not an allow file is scanned

- GIVEN `sub/.zeppelin-allow` holding two quoted `key = "value"` credential lines and no `allow` key
- WHEN a full scan runs
- THEN the credentials are reported in `sub/.zeppelin-allow`, exactly as for the same bytes in `sub/creds.toml`

#### Scenario: malformed allow file is scanned

- GIVEN `sub/.zeppelin-allow` that is not valid TOML and holds a credential
- WHEN a full scan runs
- THEN the credential is reported in `sub/.zeppelin-allow`

#### Scenario: allow file is not scanned

- GIVEN a root `.zeppelin-allow` and a `sub/.zeppelin-allow`, each an allow file whose entries hold match values, reasons and comments a detector would report
- WHEN a full scan runs
- THEN neither file is in the scanned file set and no finding references them

#### Scenario: file named like a cache that is not one is scanned

- GIVEN `sub/.zeppelin-cache.json` holding a JSON object with a credential, or text that is not JSON
- WHEN a full scan runs
- THEN the credential is reported in `sub/.zeppelin-cache.json`
- AND one warning names the file and says it is not a valid Zeppelin cache

#### Scenario: valid cache outside the scan root is scanned

- GIVEN `sub/.zeppelin-cache.json` left behind by an earlier `zeppelin scan sub/`, holding raw matches
- WHEN a full scan of the repository runs, with or without `--no-cache`
- THEN the raw matches are reported in `sub/.zeppelin-cache.json`
- AND one warning names the file, says it is not at the scan root so this scan does not use it, and says to delete it if it is a leftover of an earlier scan

#### Scenario: diff scan applies the rule

- GIVEN a diff scan whose changed files are a `.zeppelin-allow` that is an allow file and a `sub/.zeppelin-allow` that is not
- WHEN the scan runs
- THEN only `sub/.zeppelin-allow` is scanned

#### Scenario: named file is scanned whatever it holds

- GIVEN a `.zeppelin-allow` that is an allow file
- WHEN it is named as the scan target or as an explicit target
- THEN it is scanned

#### Scenario: default excludes off scans every such file

- GIVEN `use_default_excludes` False and a `.zeppelin-allow` that is an allow file
- WHEN a full scan runs
- THEN the file is in the scanned file set

#### Scenario: zeppelin.toml is scanned in any directory

- GIVEN a root `.zeppelin.toml` and a `sub/.zeppelin.toml`, each holding a credential
- WHEN a full scan runs
- THEN both credentials are reported

#### Scenario: file that stops being an allow file is scanned on the next run

- GIVEN a scan with the cache in `auto` mode that skipped `sub/.zeppelin-allow` as an allow file
- AND the file is then replaced by content that is not an allow file and holds a credential, and later restored
- WHEN the scan runs after each change
- THEN the credential is reported after the first change and no finding references the file after the second

#### Scenario: history finding judged by the content in its commit

- GIVEN a history finding in `sub/.zeppelin-allow` from a commit in which that file held credentials and no `allow` key
- AND a history finding in `.zeppelin-allow` from a commit in which that file was an allow file
- WHEN the scan runs with `scan_history`
- THEN the first finding is reported and the second is dropped

#### Scenario: history finding kept when the content cannot be read

- GIVEN a history finding in `sub/.zeppelin-cache.json` whose commit object git cannot read
- WHEN the scan runs with `scan_history`
- THEN the finding is reported

## MODIFIED Requirements

### Requirement: file-discovery

The system SHALL recursively discover all files under a discovery start
directory, which is the scan root for a full scan and MAY be a directory below
the scan root when the caller supplied explicit targets
(`explicit-target-set-mode`).

The system SHALL exclude files matching user-configured `exclude_paths` glob patterns.

The system SHALL exclude files matching built-in default patterns (.git/**, .venv/**, venv/**, node_modules/**, __pycache__/**) when `use_default_excludes` is True.

The default patterns SHALL NOT name `.zeppelin-allow` or `.zeppelin-cache.json`: a file with one of those names is left out by its content, not by its name (see `zeppelin-named-files`).

The system SHALL NOT apply default exclude patterns when `use_default_excludes` is False.

The system SHALL return file paths relative to the **scan root**, and SHALL
match exclude patterns against those scan-root-relative paths, even when the
discovery start directory is below the scan root. Exclude patterns are written
against the project frame, so matching them against a path relative to a
subdirectory would silently change which files a pattern covers.

The system SHALL return the discovered paths in sorted order.

The scanner discovers files by recursively walking the discovery start directory, excluding paths that match default and user-configured patterns.

#### Scenario: user exclude pattern filters vendor directory

- GIVEN a scan root containing `app.py` and `vendor/lib.py`
- AND configuration with `exclude_paths=["vendor/*"]`
- WHEN file discovery runs
- THEN `vendor/lib.py` is excluded from the file list

#### Scenario: default excludes filter .git directory

- GIVEN a scan root containing `app.py` and `.git/objects/abc123`
- AND `use_default_excludes=True` (the default)
- WHEN file discovery runs
- THEN files under `.git/` are excluded
- AND `app.py` is included

#### Scenario: default excludes filter .venv directory

- GIVEN a scan root containing `app.py` and `.venv/lib/requests.py`
- AND `use_default_excludes=True`
- WHEN file discovery runs
- THEN files under `.venv/` are excluded

#### Scenario: default excludes filter node_modules directory

- GIVEN a scan root containing `index.js` and `node_modules/axios/index.js`
- AND `use_default_excludes=True`
- WHEN file discovery runs
- THEN files under `node_modules/` are excluded

#### Scenario: disabling default excludes includes .git directory

- GIVEN a scan root containing `app.py` and `.git/objects/abc123`
- AND `use_default_excludes=False`
- WHEN file discovery runs
- THEN files under `.git/` are included

#### Scenario: discovery below the scan root returns scan-root-relative paths

- GIVEN a scan root containing `src/sub/app.py`
- AND a discovery start directory of `src/sub`
- WHEN file discovery runs
- THEN the returned path is `src/sub/app.py`, not `app.py`

#### Scenario: exclude patterns match the scan-root frame below the root

- GIVEN a scan root with configuration excluding `src/vendor/*`
- AND a discovery start directory of `src`
- WHEN file discovery runs
- THEN `src/vendor/lib.py` is excluded
