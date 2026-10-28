## Why

The TUI allow-management screen's repo-level entry loader walks the scanned
path for `.zeppelin-allow` files with no awareness of `--org-config`. When
the org config directory lies inside the scanned path — or coincides with it
— its own `.zeppelin-allow` is loaded a second time as an ordinary,
editable repo-level file, alongside the read-only org-entries view the
screen already builds from the scan result. The screen's delete actions then
write straight through to that file, letting a session that should only
ever touch repo-level entries delete entries the org config's maintainer
owns. `zeppelin clean --org-config` had the identical bug and was fixed by
excluding the org directory's own allow file, by resolved path, from the
repo-level walk (reported as the same class of bug, deferred from the `clean-org-subsumption`
change that fixed the `clean` path). This closes the same gap on the TUI's
`ui`/`interactive` commands.

## What Changes

- The allow-management screen's repo-level entry load excludes the org
  config directory's own `.zeppelin-allow` file, identified by resolved file
  path, from the entries it treats as editable repo-level entries — whether
  that directory is nested inside the scanned path or coincides with it
  exactly.
- The exclusion targets only the org directory's own top-level allow file,
  not its subtree: an unrelated `.zeppelin-allow` nested elsewhere inside
  the org config directory is still loaded and treated as an ordinary
  repo-level file.
- No behavior changes when `--org-config` is not supplied, or when the org
  config directory lies outside the scanned path.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `tui`: the allow-management screen's repo-level entry set must exclude the
  org config directory's own `.zeppelin-allow` file so its read-only
  treatment (already specified for org-level entries) cannot be bypassed by
  the file also being discovered on the repo-level walk.

## Impact

- `src/zeppelin/tui/screens.py`: the allow-management screen's entry-loading
  path (`_load_and_populate`) gains the same resolved-path exclusion already
  used in `src/zeppelin/cli.py`'s `clean --org-config` path.
- No CLI, config, or scanning behavior changes — `zeppelin clean` is
  unaffected (already fixed).
- Tests covering the allow-management screen with a nested or
  root-coincident `--org-config`.
