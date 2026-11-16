## Why

Saving `.zeppelin.toml` from the TUI settings screen had three problems.

1. **The save logic sat in the view.** Serialising the configuration, merging
   it into the existing repository file and writing the file lived in
   `src/zeppelin/tui/settings.py`, while `src/zeppelin/config.py` owns reading
   and merging the same file. The rules could only be exercised through
   Textual, and two modules held one file format.
2. **Editing the technical terms dropped the shipped and org terms.** The
   technical-terms editor returns only the repository's own entries, and the
   screen stored that as the whole `presidio_pii.technical_terms` list.
   Reproduced through `zeppelin interactive repo --org-config org` with an org
   layer that adds `orgterm` and an empty repository file: before the edit the
   effective list has 77 terms; after adding `newterm` and saving, the
   session's file and effective configuration both hold `['newterm']`, so
   rescans in that session run with one technical term instead of 78 (a fresh
   start gives 78). With a repository file that lists `orgterm` and
   `repoterm`, adding a term saved `["repoterm", "newterm"]`: the
   repository's own `orgterm` was dropped because the org layer also lists it.
3. **Clearing a numeric input stored `None`.** Clearing
   `structured_pii.pii_dataset_threshold` and pressing Enter left
   `{'pii_dataset_threshold': None}` in the configuration, and the save failed
   with `Object of type 'NoneType' is not TOML serializable`. On this base the
   file is no longer truncated (the archived change `tui-settings-save-repo-layer`
   already serialises first and replaces the file atomically), but the user
   cannot save until they type a number again, and nothing tells them that an
   empty input is not a value.

## What Changes

- **`save_repo_config()` in `config.py`.** New
  `save_repo_config(project_root, config, plugin_schemas, *, org_config_dir,
  original) -> RepoConfigSave` reads the repository file, loads the inherited
  configuration, builds the repository-layer document, serialises it and
  replaces the file atomically. It returns the written path and the details the
  screen reports (removed keys, entries not written, entries that still apply).
  The helpers it uses move from `tui/settings.py` unchanged. The screen keeps
  the threshold check, the call and the notification. No Textual import is
  needed to save.
- **Technical terms: effective list and repository entries are kept apart.**
  `ZeppelinConfig.repo_list_entries` records the repository file's own
  `presidio_pii.technical_terms` entries when the configuration is loaded. The
  merged list in `plugin_configs` stays the effective list. The editor's "yours"
  section edits `repo_list_entries`; the effective list becomes the inherited
  entries plus those, and the save writes the repository's entries from it.
- **An empty number or text input resets the option to its default.** For
  plugin `int`, `float` and `str` options and the thresholds, Enter on an empty
  input sets the built-in default, which the panel then shows with
  "(default)". The input's placeholder says so. `None` is never stored.
- Two small cleanups: `allowlist.load_org_allow_file` and
  `net_classify.EXCLUDED_NETWORKS` become public names, and the root resolution
  of `zeppelin clean` moves from `cli.py` to `config.resolve_clean_root`, next
  to `find_project_root`. No behaviour change.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `shared-config`: ADDS `repo-config-save` and
  `repo-technical-terms-tracked`.
- `cli-tui-shell`: ADDS `settings-technical-terms-edit-keeps-effective-list`
  and `settings-empty-input-resets-to-default`. The existing `settings-save-*`
  requirements are unchanged and still hold; they now describe behaviour that
  `save_repo_config` implements.

## Impact

**Affected components**

- `src/zeppelin/config.py`: `save_repo_config`, `RepoConfigSave`, the moved
  save helpers, `ZeppelinConfig.repo_list_entries`, `resolve_clean_root`.
- `src/zeppelin/tui/settings.py`: `action_save` calls `save_repo_config`; the
  technical-terms editor and its summary use `repo_list_entries`; empty inline
  inputs reset to the default.
- `src/zeppelin/cli.py`, `allowlist.py`, `allow_cleanup.py`,
  `net_classify.py`, `plugins/infrastructure.py`: renamed or moved names only.
- Docs: `docs/design/SETTINGS_SCREEN.md`, `docs/design/ARCHITECTURE.md`,
  `docs/USERMANUAL.md`.

No scanner stage, classification rule, output format or command-line option
changes. `plugins/infrastructure.py` only imports a renamed constant, so its
detection is unchanged and no plugin `version` bump is needed.

**Detection quality and false negatives.** The technical-terms bug lowered
confidence suppression for the rest of a session: shipped and org terms
stopped applying, so in-session rescans reported more person-name findings
than a fresh run. It never hid a finding. The fix restores the same effective
list a restart gives. The repository-entry part of the bug could silently drop
a term from the repository file, which only matters for false positives once
the org later removes the term. Clearing a number never reached a scan,
because the save failed.

**Behaviour changes a user will notice**

- After editing technical terms, in-session rescans use the shipped, org and
  repository terms, as a fresh start does.
- A repository term that the org also lists stays in the repository file and
  shows in the editor's "yours" section.
- Enter on an empty number or text input resets the option to its default
  instead of storing an empty value (numbers) or an empty string (text).
