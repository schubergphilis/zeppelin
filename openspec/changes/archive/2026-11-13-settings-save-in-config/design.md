## Context

Current state before this change, verified against the code:

- `src/zeppelin/tui/settings.py` held the whole save path: the repository-layer
  serialiser `_config_to_toml_dict`, `_merge_into_existing`, `_order_like`,
  `_write_settings_file` and the report helpers (`_removed_repo_overrides`,
  `_inherited_additions`, `_uncleared_inherited_entries`). `action_save` read
  the file, called `load_inherited_config`, ran those helpers and wrote. The
  helpers were already Textual-free (the archived change
  `tui-settings-save-repo-layer` left the move to `config.py` for later).
- `presidio_pii.technical_terms` is the one additive list with shipped
  defaults. `load_config` merges shipped, org and repository entries into
  `plugin_configs["presidio_pii"]["technical_terms"]` and stamps each term in
  `list_field_provenance` with the first layer that introduced it. The editor
  (`ProvenanceListEditorModal`) splits the list into shipped, org and "yours"
  by those stamps and returns only "yours". `_on_plugin_list_edited` stored
  that as the whole list.
- The inline number input turned an empty `int` input into `None`, which
  `_on_plugin_number_edited` stored unless the default was `None`. An empty
  `float` input was rejected with "Must be a number". An empty text input was
  stored as `""`.

## Goals / Non-Goals

**Goals**

- The rules for writing `.zeppelin.toml` live in `config.py`, next to the rules
  for reading it, and can be tested without Textual.
- After any edit of the technical terms, the session's effective list is what a
  restart would load, and the saved file keeps the repository's own entries.
- No input in the settings screen can put a value into the configuration that
  the save cannot write or the loader would reject.

**Non-Goals**

- Keeping comments and blank lines of a hand-written file. The file is still
  rewritten by a TOML writer (see "Hand-written content" below).
- Changing what the screen shows for org values (they still show as configured
  rather than inherited).

## Decisions

### Decision 1: one entry point, the same helpers

`save_repo_config(project_root, config, plugin_schemas, *, org_config_dir=None,
original=None) -> RepoConfigSave` does what `action_save` did between the
threshold check and the notification, in the same order. The helpers move
verbatim, keep their names and are tested where they were plus in a new
Textual-free test file. `RepoConfigSave` carries the written path and the four
lists the notification shows, plus whether an org layer was loaded, so the
screen formats exactly the messages it formatted before.

Errors keep their two kinds. `ZeppelinConfigError` means "nothing could be
decided" (the repository file cannot be read or parsed, or the org file is
invalid); the screen shows "Not saved: ...". Any other exception comes from
serialising or writing; the screen shows "Failed to save: ...". In both cases
the file is unchanged. A missing `tomli_w` raises `ModuleNotFoundError`, and
the screen shows the existing install hint.

Rejected: returning only a `Path`, as the issue suggested. The screen needs the
report lists, and recomputing them in the view would split the save rules
across modules again.

### Decision 2: track the repository's technical terms beside the merged list

`ZeppelinConfig.repo_list_entries` maps `("presidio_pii", "technical_terms")`
to the entries the repository file lists, as `load_config` reads them. It is
not read from or written to TOML directly and is recomputed on every load,
like `list_field_provenance`.

- The editor's "yours" section shows `repo_list_entries`, so a repository term
  that the org also lists appears there (and in the org section).
- After an edit, `repo_list_entries` holds the returned entries, and the
  effective list becomes the shipped and org entries of the current list (by
  provenance) followed by the repository entries, de-duplicated. That is the
  order and content `load_config` produces.
- The save uses `repo_list_entries` as the repository's entries for this field
  and applies the usual additive rule to it: entries the inherited layers do
  not contribute, plus entries the file already lists. An inherited term the
  user adds to "yours" is still not written and is reported as already
  inherited.

A configuration that did not come from `load_config` (tests, other hosts) has
no entry; the save then derives the repository entries from the merged list as
for every other additive field.

Rejected: deriving "yours" from `list_field_provenance`. It is
first-layer-wins, so a term both the org and the repository list is stamped
`org`, and that is exactly the term the old code dropped.

Rejected: tracking every additive field. The other additive fields
(`technical_terms_exclude`, both `false_positive_hints` fields,
`false_positive_hints_exclude`, `exclude_paths`) use the plain list editor,
which edits the merged list. Checked through the real `zeppelin interactive`
path with an org entry, a repository entry and an entry both list: after
adding an entry and saving, the session list equals a fresh load and the file
keeps all repository entries. Tracking them would add state that nothing edits.

### Decision 3: an empty input means "reset to default"

Enter on an empty inline input for a plugin `int`, `float` or `str` option, or
for a threshold, sets the built-in default. For plugin options the key is
removed from the in-memory plugin configuration, which is how every other
"back to default" edit in the screen works, so the panel shows the dimmed
value with "(default)". The input's placeholder says "empty = default (X)".

"Default" is the built-in default, not the inherited value, because that is
what "(default)" means everywhere in the screen. Under an org layer that sets
the option, the save therefore writes the built-in default explicitly (the
existing rule for overriding an org value with the default). To go back to the
org value, the user types it, and the save removes the override.

Text options are included because the only free-text option, gitleaks
`binary`, is useless empty: `shutil.which("")` finds nothing and the plugin
fails to start. Lists are not included: an empty list is a valid value and the
list editor already handles it.

Rejected: rejecting an empty input with an error. It leaves the user without a
way to say "default" except knowing and typing the value.

### Decision 4: the write path is unchanged

The serialise-first, temporary-file and atomic-replace write already exists
(`_write_settings_file`, from the archived change). It moves with the other
helpers. New tests drive failures at each step (serialisation, the temporary
file's write, `fsync`, `copymode`, `os.replace`) through `save_repo_config` and
check that the file and directory are as before.

### Hand-written content

What a save keeps of an existing `.zeppelin.toml`, verified by round trips:

- Kept: every key the save does not manage (`[tui]`, the top-level
  `false_positive_hints` shorthand, unknown top-level keys and tables, unknown
  keys in `[thresholds]` and `[context_adjustment]`, tables of plugins without
  a schema), the order of existing keys and tables at every level, and every
  untouched repository value.
- Not kept: comments, blank lines, quoting style and inline layout. TOML puts
  top-level keys before tables, so a new top-level key is written before the
  first table, not after the existing tables.

This is the same as before the change.

## Risks / Trade-offs

- **Two places to keep in step for technical terms.** Code that replaces
  `plugin_configs["presidio_pii"]["technical_terms"]` without updating
  `repo_list_entries` would make the save write stale entries. Only the
  settings screen edits it today.
- **Reset to the built-in default under an org layer pins it.** See Decision
  3; the save notification does not mention it, as it does not for any other
  value equal to the default.

## Open questions

None.
