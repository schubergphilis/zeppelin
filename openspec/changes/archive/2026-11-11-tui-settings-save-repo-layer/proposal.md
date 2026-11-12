## Why

The TUI settings screen (`zeppelin interactive`, menu item 3) edits the
**merged** configuration — built-in defaults, the optional org layer given with
`--org-config`, and the repository's own `.zeppelin.toml` — but saved it as if
every value belonged to the repository. `_config_to_toml_dict` in
`src/zeppelin/tui/settings.py` serialised everything that differed from the
built-in defaults, wherever it came from.

Reproduced with the real binary in a pseudo-terminal: an org `.zeppelin.toml`
that sets `exclude_paths`, `false_positive_hints`, `thresholds.low` and
`[plugins.infrastructure] flag_common_defaults`, a repository file that only
sets `exclude_paths = ["build/**"]`, then `zeppelin interactive repo
--org-config org`, `3`, `s`. The repository file came back with the org's
exclude pattern, the org's low threshold, the org's plugin option, and the
org's hint copied into both `[plugins.presidio_pii]` and
`[plugins.structured_pii]`.

After one such save the repository pins the org's values: a later change to the
org configuration no longer reaches it, and additive lists are contributed
twice. This hits exactly the central-scan setup, where every repository is
scanned with an org layer. On the same code path, a repository file that could
not be parsed at save time was treated as empty and overwritten, dropping its
hand-written content.

Two review passes over the first fix found further defects in the same save
path, each reproduced with the real binary and fixed here (see `design.md` for
the reasoning):

- A save with no changes dropped an explicit repository value that equalled the
  built-in default. When that value was the only thing keeping an org setting
  out, the org setting took over on the next scan — for a secret that only one
  plugin reports, the scan went from RED to GREEN.
- Selecting "all detectors" over an org restriction serialised `None`, which
  TOML cannot represent; the file had already been opened for writing, so the
  failed save left it truncated.
- Changing an override back to the org's value rewrote the org's value into the
  repository file instead of removing the override.
- The write did not go through a symlinked `.zeppelin.toml`, overwrote a
  read-only file, and detached a hard-linked one.
- A repository file with invalid UTF-8 crashed the TUI at save time.

## What Changes

- **Save writes repository-layer values only.** The screen compares the edited
  configuration against the configuration the repository *inherits* (built-in
  defaults plus the org layer, without the repository file) and against the
  repository file as it is on disk, using each key's merge kind:
  - overriding values (global scalars, thresholds, context-adjustment fields,
    `plugins.enabled`, plugin options): a key the file sets is kept while the
    screen still holds the file's value, whatever that value equals; any other
    value is written only when it differs from the inherited value, so a value
    the user changes to the inherited one removes the override;
  - additive lists (`exclude_paths` and the additive plugin list fields): only
    the entries the inherited layers do not contribute, plus entries the file
    already lists;
  - keys the screen does not manage (`[tui]`, the top-level
    `false_positive_hints` shorthand, unknown keys) are carried over unchanged.
- **"All detectors" over an inherited restriction is written as the full list
  of detector IDs**, and a file list that already contains every detector ID
  counts as equal to "all", so it is kept.
- **Warnings for removals a save cannot perform.** Deleting an inherited list
  entry warns that it still applies; deleting a hint that comes from the
  repository's own top-level `false_positive_hints` warns that it is still
  listed under that key in this file.
- **Safer write path.** An unreadable or unparseable repository file (including
  invalid UTF-8) is refused with an error and left untouched. The new content is
  serialised before the file is touched and replaces it atomically through a
  temporary file next to the real file. A symlink is followed (link kept,
  target updated), a read-only file is refused, and a hard-linked file is
  written in place so every name sees the change.
- **New `load_inherited_config(org_config_dir)`** in `src/zeppelin/config.py`.
  `load_config` now builds on it, so the screen's baseline and the real loader
  share one code path.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli-tui-shell`: ADDS nine requirements, one behaviour each:
  `settings-save-writes-repo-layer-only`, `settings-save-round-trip`,
  `settings-save-keeps-untouched-overrides`,
  `settings-save-reset-removes-override`,
  `settings-save-all-detectors-as-list`, `settings-save-additive-lists`,
  `settings-save-warns-unremovable-entries`,
  `settings-save-refuses-unreadable-file` and `settings-save-atomic-write`.
  The existing `settings-save-propagates-to-session` is unchanged.

## Impact

**Affected components**

- `src/zeppelin/tui/settings.py` — `SettingsScreen.action_save` and new
  Textual-free helpers (`_config_to_toml_dict` with `inherited=` / `existing=`,
  `_override_belongs_to_repo`, `_repo_list_entries`, `_detectors_all_value`,
  `_merge_into_existing`, `_uncleared_inherited_entries`,
  `_write_settings_file`).
- `src/zeppelin/config.py` — new `load_inherited_config`; `load_config`
  refactored onto it with unchanged behaviour.
- Docs: `docs/design/SETTINGS_SCREEN.md`, `docs/design/ARCHITECTURE.md`,
  `docs/USERMANUAL.md`, `docs/QUICKSTART.md`.

No plugin, scanner stage, classification rule, output format or CLI flag is
touched.

**Detection quality and false negatives.** No detector changes, so no plugin
`version` bump is needed and cached findings stay valid; a scan of the sample
corpus is identical before and after. The risk this change addresses is
indirect but real: the settings file decides which detectors run, which
thresholds apply and which paths are excluded. A save that silently pins org
values, drops a repository pin, or narrows the detector set changes what the
next scan can find without anyone editing a rule. Every decision in this change
resolves toward keeping what the repository explicitly said:

| Failure mode | Effect on detection | Resolution |
|---|---|---|
| Org values pinned into the repository file | A later org tightening (new exclude removed, threshold lowered, detector re-enabled) never reaches the repository | Only repository-layer values are written |
| Explicit repository value dropped on a save with no changes | An org setting takes over; in the reproduced case a secret went from RED to GREEN | Untouched explicit values are always kept |
| Saved "all detectors" list deleted in a session without the org layer | The org's detector restriction comes back; a secret went from RED to GREEN | A full list counts as "all" and is kept |
| Failed save truncates the file | Every repository setting lost at once | Serialise first, atomic replace |

**False positives.** Unchanged. Nothing here alters how a finding is scored or
suppressed; it only stops the settings screen from changing the configuration
behind the user's back.

**Behaviour changes a user will notice**

- After a save under `--org-config`, the repository file no longer contains org
  values. Repositories that already had org values pinned by an earlier save
  keep them until the user changes or removes them.
- Explicit repository values equal to the built-in default are kept on save.
  Previously, `[thresholds]`, scalars, `plugins.enabled` and plugin options were
  pruned in that case. A value the user changes back to the inherited value is
  still removed.
- Changing an override back to the org's value removes it from the file instead
  of writing the org's value.
- A repository's own top-level `false_positive_hints` is no longer copied into
  the plugin tables on save.
- A read-only `.zeppelin.toml` is no longer overwritten. A writable file in a
  read-only directory is now refused as well, because the temporary file cannot
  be created there; previously it was written in place.
- New warnings for list entries a save cannot remove.
