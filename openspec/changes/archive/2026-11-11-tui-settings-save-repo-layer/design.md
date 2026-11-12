## Context

Current state before this change, verified against the code:

- `src/zeppelin/cli.py` — `_launch_tui` calls
  `load_config(path, org_config_dir=org_config)`, applies the
  `--enable-plugin` / `--disable-plugin` overrides, and hands the resulting
  merged `ZeppelinConfig` to `ZeppelinApp`. The main menu passes that object to
  `SettingsScreen`, which edits a deep copy.
- `src/zeppelin/config.py` — `load_config` merges three layers: built-in
  defaults (plus shipped plugin defaults such as `presidio_pii.technical_terms`),
  the org `.zeppelin.toml`, and the repository `.zeppelin.toml`. Keys merge in
  different ways:
  - scalars (`scan_history`, `use_default_excludes`, `cache`) and
    `plugins.enabled`: a later layer replaces the value;
  - `[thresholds]` and `[context_adjustment]`: per field, a later layer replaces
    the fields it sets;
  - plugin options: per key, a later layer replaces the keys it sets;
  - `exclude_paths` and the plugin fields in `_ADDITIVE_LIST_FIELDS`
    (`technical_terms`, `technical_terms_exclude`, `false_positive_hints`,
    `false_positive_hints_exclude`): additive — entries from every layer are
    concatenated and de-duplicated;
  - top-level `false_positive_hints` is a shorthand that the loader fans out
    into the two hint fields of `presidio_pii` and `structured_pii`.
- `src/zeppelin/tui/settings.py` — `_config_to_toml_dict` wrote every value that
  differed from the built-in defaults; `action_save` merged that into the parsed
  repository file (falling back to `{}` when the file did not parse) and wrote
  it with `tomli_w.dump` into the file opened for writing.

The merged object records the resulting values, not which layer supplied them
(apart from `list_field_provenance` for the additive plugin fields, which is
first-layer-wins). So the screen could not tell an org value from a repository
value, and wrote both.

## Goals / Non-Goals

**Goals**

- A save writes only what belongs to the repository layer: an org change keeps
  reaching the repository after a save, and additive lists are not contributed
  twice.
- Round trip: after a save, loading again with the same org layer gives the
  effective configuration the screen showed, and a second save with no changes
  leaves the file byte-identical.
- A save the user made no changes in never changes what a scan does — with or
  without the org layer loaded in that session.
- No save can leave the repository file truncated or partially written.

**Non-Goals**

- Moving the save logic out of the TUI into `config.py`. The new logic is plain
  functions with no Textual dependency so that move can follow separately.
- Rendering inherited values differently in the settings panel. The "(default)"
  styling still compares against built-in defaults, so org-supplied values show
  as configured.
- The items listed under "Out of scope" below.

## Decisions

### Decision 1: compare against the inherited configuration, per merge kind

"Repository-layer values" are computed against two references:

1. the **inherited configuration** — built-in defaults plus the org layer,
   without the repository file — loaded at save time by the new
   `load_inherited_config(org_config_dir)`. `load_config` now calls this and
   then applies the repository file, so the two cannot disagree about how the
   lower layers merge;
2. the **repository file as it is on disk** at save time.

The rule differs by merge kind, because "which part is mine" means something
different for each:

- **Overriding values** — the repository's value replaces the inherited one, so
  the question is whether the repository needs to say anything at all
  (Decision 2).
- **Additive lists** — the repository can only add entries, never remove
  inherited ones. The repository's own entries are the current entries the
  inherited layers do not contribute, plus any entry the file already lists
  (an explicit repository entry that the org also lists is kept). Entries that
  come from the repository's own top-level `false_positive_hints` shorthand are
  not copied into the plugin tables, because the preserved shorthand already
  contributes them.

Alternative rejected: **track which keys the user edited.** The screen changes
the configuration through many paths — inline edits, toggles, `a` / `n` on
detector lists, list editors that return the whole merged list, and the
technical-terms editor that returns only repository entries. Every path would
need a hook, and a missed hook silently loses a user edit. Additive lists need
the inherited baseline anyway, since a list editor returns the merged list and
only the baseline says which entries are the repository's. Comparing the
screen's value with the file's value (Decision 2) gives the one piece of
"edited or not" information the rule needs, without hooks.

Alternative rejected: **use `list_field_provenance`.** It covers only the
additive plugin fields, not `exclude_paths` or any overriding value, and it is
first-layer-wins, so it cannot tell a term the repository also lists from one
only the org supplies.

### Decision 2: keep what the user did not touch

For an overriding value:

- if the repository file sets the key **and** the screen still holds the file's
  value, the key is kept — whatever the value equals;
- otherwise the value is written only when it differs from the inherited value.

The first version of this change dropped an explicit repository value when it
equalled the built-in default (to keep the documented "reset to default removes
the key" behaviour). Review showed why that is wrong. A repository can set a
value equal to the default precisely to keep an org setting out — and the
settings screen may be opened in a session without `--org-config`, where the
org value is not even visible. Reproduced: the org turns off the file-type
confidence adjustment and raises the medium threshold; the repository turns the
adjustment back on explicitly. A save with no changes in a session without the
org layer emptied the repository file, and the next scan with the org layer lost
the `.env` file-type boost (0.10 in that example). A secret that gitleaks also
reports stayed RED at lower trust (CONFIRMED 88% / 83% → REVIEW 78% / 73%). A
secret that only `secrets_regex` reports went from REVIEW 75%, RED, exit 2 to
LOW 65%, GREEN, exit 0 — with the default plugins. The same pruning existed on
the main branch for thresholds, scalars, `plugins.enabled` and plugin options,
so the rule applies to every overriding key, not only the one the first version
touched.

The comparison uses equality with the file's value, not "was this key edited":
changing a value and changing it back counts as untouched, which is the outcome
the user expects.

### Decision 3: changing a value to the inherited one removes the override

When the file sets a key and the user changes the value to equal the inherited
value, the key is removed. Writing the new value instead would pin it: the
file would hold the org's current value, and a later org change would not
arrive — the very failure this change exists to fix. Reproduced in review for a
threshold, a plugin integer option, and `plugins.enabled` toggled back to the
org's plugin set.

Without an org layer the inherited value is the built-in default, so this
reduces to the existing "reset to default removes the key" behaviour.

The flip side: overriding an org value **with** the built-in default is written
explicitly, because leaving it out would bring the org value back.

"Inherited" means what this session loaded. Decision 7 covers what the user is
told when a save removes a key on that basis.

### Decision 4: "all detectors" is written as a list, and a full list counts as "all"

A detectors option uses `None` for "all detectors", and TOML has no null. When
"all" has to be written — because it overrides an inherited restriction — it is
written as the full list of detector IDs from the option's `choices`. The first
version serialised `None`; `tomli_w` raised, and because the file had already
been opened for writing, it was left with only the keys serialised before the
failure (Decision 6 fixes that class of failure independently).

Once a full list is in the file, the screen shows it as "All (N)". Pressing `a`,
or unticking and re-ticking one detector, sets the in-memory value back to
`None`. Compared naively, `None` differs from the file's list, so a session
without the org layer saw "all equals the inherited default" and removed the
key — and the org restriction came back on the next scan with the org layer
(a secret went from RED to GREEN). So a file list that contains every detector
ID is treated as equal to "all", and Decision 2 keeps it.

**Known limit.** A written list is a snapshot of the detector IDs at save time.
A detector added by a later release is not in it and stays off for that
repository until the list is saved again. The user manual says so. An explicit
"all detectors" value that would include future detectors is a separate piece of
work (see Out of scope).

### Decision 5: warn about removals a save cannot perform

The repository file cannot remove an entry an additive list inherits, so
deleting one in a list editor would come back on reload. Rather than pretend the
removal was saved, the save warns and names the entries. This includes the case
where the editor empties the list and the screen deletes the key; the first
version missed it because it skipped a missing key.

A hint that comes only from the repository's own top-level
`false_positive_hints` is different: it is removable, just not from the plugin
editor. It gets its own warning that names the top-level key in this file as the
place to remove it. Calling it inherited would send the user to the org
configuration, which does not contain it.

The technical-terms editor is skipped: it shows inherited entries read-only and
keeps only the repository's entries in memory, so there is nothing the user
could have removed.

### Decision 6: the write path

1. **Read first, refuse on failure.** The repository file is re-read at save
   time. If it cannot be read or parsed — invalid TOML, or bytes that are not
   valid UTF-8 — the save is refused with an error and the file is untouched.
   Previously invalid TOML was treated as empty and overwritten, and invalid
   UTF-8 raised out of the save handler and crashed the TUI.
2. **Serialise first.** The whole document is serialised to a string before
   anything on disk is touched, so a value TOML cannot represent fails the save
   cleanly.
3. **Replace atomically.** The content goes to a temporary file next to the
   real file (name includes the process id and a random suffix, so a stale file
   from a killed run cannot block the save), is flushed and fsynced, gets the
   existing file's mode, and replaces the file with `os.replace`. Readers see
   the old file or the complete new one; any failure removes the temporary file
   and leaves the old file as it was.
4. **Symlinks are followed.** The path is resolved first and the temporary file
   is created next to the real target, so a `.zeppelin.toml` that points at a
   shared file keeps pointing at it and the shared file is updated. Replacing
   the link itself would have turned it into a regular file and left the shared
   target stale.
5. **Read-only files are refused.** An existing file that is not writable is
   refused with "Permission denied", the same result as an in-place write.
   `os.replace` only needs write access to the directory, so without this check
   a `0444` file was silently replaced.
6. **Hard links are written in place.** A file with more than one hard link is
   written in place (still after serialising), so every name sees the new
   content, as before this change. Replacing it would silently detach this name
   from the others. This trades atomicity for keeping the link; the content is
   already serialised, so only an I/O error during the write itself could leave
   it partial.

**Behaviour change: read-only directory.** A writable `.zeppelin.toml` in a
directory that is not writable is now refused with "Permission denied", because
the temporary file cannot be created. Before this change it was written in
place. The file is unchanged and the user gets a clear error, so this was
accepted rather than adding an in-place fallback that would reintroduce partial
writes.

### Decision 7: say what a save removes or does not write

Decision 3 compares against what **this session** loaded. Without
`--org-config` that is only the built-in defaults. So a developer who sets
`[thresholds] low` back to the default in a local session removes the key, and
in CI, where the org layer is loaded, the org's value applies instead. Nothing
told them. For a threshold that decides what is suppressed, that must be
visible.

Two options were considered:

- **A. Keep the rule and report it.** On save, name each explicit repository
  key the save removes and say that its value is now inherited. When the
  session has no org layer, also say that an org configuration used elsewhere
  (for example in CI) may set a different value. The screen does not state that
  value, because it did not load it.
- **B. Keep the key when the session has no org layer.** A reset to the default
  without `--org-config` would write the default explicitly.

**Chosen: A.** B makes the file depend on how the session was started: the same
keystrokes remove the key with `--org-config` and pin it without. A pinned
default also stops later org changes from reaching the repository, which is
what this change exists to prevent, and the user would not be told about that
either. A keeps one rule, keeps org changes flowing, and puts the consequence
in front of the user at the moment they can still undo it. It applies to every
overriding key the screen manages: global scalars, thresholds,
context-adjustment fields, `plugins.enabled` and plugin options. The behaviour
is pinned by a key-driven test that saves without the org layer and reloads
with it.

A save also does not write an added list entry that an inherited layer already
provides (Decision 1), and used to drop it silently. The save now names such
entries as already inherited and still applied. An entry counts as added when
the list holds it more often than when the screen was opened or last saved; for
`presidio_pii.technical_terms`, whose editor returns the repository's entries
only, any inherited entry in an edited list counts.

**One notification per save.** Textual stacks toasts and scrolls the stack to
the newest, so on an 80x24 terminal five separate toasts (the "Saved" message,
removed keys, entries not written, inherited entries that still apply,
shorthand hints) pushed the first two out of view. All details of one save now
share the "Saved to .zeppelin.toml" notification, one line per kind, shown for
15 seconds instead of 5. It is a warning when the save removed a key or left a
deleted entry in effect. Markup is off, because the lines carry user values: an
entry such as `org-vendor/[a]**` was rendered as markup and lost its brackets.

### Decision 8: keep the order of the file

The screen used to rebuild the file in its own order: managed top-level keys
in a fixed order, unmanaged tables before managed ones, plugin tables sorted by
name, plugin keys in schema order, and `plugins.enabled` sorted. A save with no
changes therefore reordered a hand-written file, and even a file the screen had
written before when its keys were sorted.

The document is now reordered to follow the existing file at every table level:
keys the file already has keep their place, new keys follow in the screen's
order. An unchanged `plugins.enabled` set keeps the file's list. The file is
still rewritten by a TOML writer, so comments, blank lines and inline layout
are not kept; that limitation is unchanged. A file already in the writer's
layout survives a save with no changes byte for byte, whatever its order.

## Out of scope

Each of these was reproduced on the main branch and is tracked separately:

- **Command-line plugin flags.** `--enable-plugin` / `--disable-plugin` passed to
  `zeppelin interactive` are applied after the repository layer, so they end up
  in the screen's `plugins.enabled` and are written to the repository file on
  save. Comparing against the inherited configuration cannot exclude them,
  because they are not part of it.
- **Technical-terms editing.** After the technical-terms editor is used, the
  in-memory configuration holds only the repository's terms. In-session rescans
  lose the shipped and org terms until restart, and a repository term that the
  org also lists is dropped from the file.
- **Clearing a numeric option.** Clearing a numeric plugin option stores `None`,
  which cannot be saved. With this change the save fails cleanly and leaves the
  file intact; previously it truncated the file.
- **An explicit "all detectors" value** that includes detectors added in later
  releases (see the known limit in Decision 4).

## Risks / Trade-offs

- **Pins created by earlier saves stay.** A repository whose file already holds
  org values from a save before this change keeps them: they are explicit and
  untouched, so Decision 2 keeps them. Removing them silently would be the same
  kind of unannounced change this design avoids; the user removes them by
  changing the value to the inherited one (Decision 3) or by editing the file.
- **Explicit defaults accumulate.** Keeping untouched explicit values means a
  file may hold values equal to the built-in default. That is deliberate: the
  file is the repository's statement, and the screen cannot know which of those
  values guard against an org setting.
- **Hard links lose atomicity.** See Decision 6.
- **The inherited configuration is loaded at save time.** If the org file
  changed while the screen was open, the save compares against the new version
  — which is also what the next load will use.

## Open questions

- Should the settings panel show inherited values differently from built-in
  defaults, so a user can see which values come from the org layer before
  editing them?
