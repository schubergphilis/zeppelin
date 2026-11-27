# Settings Screen Design

**Status: Implemented** — All phases (A, B, C) are complete. See `src/zeppelin/tui/settings.py` for the screen and `save_repo_config` in `src/zeppelin/config.py` for writing `.zeppelin.toml`.

## Problem

The TUI main menu had a "Settings" placeholder. To make it functional, the TUI needed to render configuration options for both global settings and per-plugin settings. The critical gap: plugins declared no metadata about their configurable options. They accepted an opaque `dict[str, Any]` and parsed it internally with `config.get("key", default)`. This meant the TUI had no way to discover what options a plugin supports, what types they are, what their defaults are, or how to validate input -- without hardcoding knowledge of every plugin.

## Goal

A settings screen that is fully dynamic for plugin configuration. When a plugin author adds a new configurable option, they update the plugin's schema method. The TUI picks it up automatically. No TUI code changes required.

---

## 1. Plugin Config Schema Protocol

### 1.1 Schema method

Add an optional `config_schema` class method to the plugin protocol. Like `supports_cache`, it is checked via `getattr` -- not added to the `ScannerPlugin` Protocol definition itself. This keeps backward compatibility: existing plugins that do not implement it simply have no configurable options in the TUI (the user can still hand-edit TOML).

```python
@classmethod
def config_schema(cls) -> list[ConfigOption]:
    """Declare configurable options with types, defaults, and descriptions.

    Optional. Plugins that do not implement this method are shown in the
    settings screen with enable/disable only -- no per-plugin options.
    """
    ...
```

Why a classmethod: the schema is static metadata about the plugin class. It does not depend on instance state. The TUI can call it without instantiating the plugin (which matters for `presidio_pii`, where instantiation triggers model loading).

### 1.2 ConfigOption dataclass

```python
from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True, slots=True)
class ConfigOption:
    """Metadata for a single configurable plugin option."""

    key: str                              # TOML key name (e.g., "max_file_size")
    type: str                             # One of: "str", "int", "float", "bool",
                                          #         "list[str]", "detectors"
    default: Any                          # Default value when not configured
    description: str                      # One-line human-readable description
    min: float | int | None = None        # Minimum (inclusive) for int/float
    max: float | int | None = None        # Maximum (inclusive) for int/float
    choices: list[str] | None = None      # Valid values for str fields (enum-like)
    section: str = ""                     # Grouping label (empty = ungrouped)
```

Location: `src/zeppelin/plugins/base.py`, alongside `ScannerPlugin` and `PluginRegistry`.

### 1.3 Field types

| `type` value  | Python type         | TUI widget                    | Example                                    |
|---------------|---------------------|-------------------------------|--------------------------------------------|
| `"str"`       | `str`               | Text input                    | gitleaks `binary`                          |
| `"int"`       | `int`               | Text input with int validation| `max_file_size`                            |
| `"float"`     | `float`             | Text input with float + range | `min_confidence` (0.0-1.0)                 |
| `"bool"`      | `bool`              | Toggle (checkbox)             | `flag_common_defaults`                     |
| `"list[str]"` | `list[str]`         | Multi-line or tag editor      | `extra_args`, `internal_domains`           |
| `"detectors"` | `list[str]`         | Checkbox list from plugin     | `enabled_detectors`                        |

The `"detectors"` type is special: the available choices are not static -- they come from the plugin's own detector list. The schema entry uses `choices` to enumerate all available detector IDs. When the plugin builds its schema, it reads its own detector list:

```python
@classmethod
def config_schema(cls) -> list[ConfigOption]:
    return [
        ConfigOption(
            key="enabled_detectors",
            type="detectors",
            default=None,  # None means "all enabled"
            description="Detectors to enable (None = all)",
            choices=["private-ip", "cidr-range", "public-ip", ...],
        ),
        ...
    ]
```

The `None` default for detectors means "all enabled" -- the TUI displays all checkboxes as checked when the value is `None` (unconfigured). This matches the existing plugin behavior where `self._enabled_detectors is None` means "run all detectors".

### 1.4 Example: infrastructure plugin schema

```python
@classmethod
def config_schema(cls) -> list[ConfigOption]:
    return [
        ConfigOption(
            key="enabled_detectors",
            type="detectors",
            default=None,
            description="Which detectors to run (all if unset)",
            choices=[
                "private-ip", "cidr-range", "public-ip", "public-cidr",
                "aws-arn", "aws-account-id", "cloud-resource-id",
                "internal-hostname", "env-url", "internal-domain",
            ],
        ),
        ConfigOption(
            key="max_file_size",
            type="int",
            default=16_000_000,
            description="Skip files larger than this (bytes)",
            min=0,
        ),
        ConfigOption(
            key="internal_domains",
            type="list[str]",
            default=[],
            description="Glob patterns for internal domains (e.g., *.corp.acme.com)",
        ),
        ConfigOption(
            key="flag_common_defaults",
            type="bool",
            default=False,
            description="Flag common default IPs (192.168.1.1, 10.0.0.1, etc.)",
        ),
        ConfigOption(
            key="flag_well_known_dns",
            type="bool",
            default=False,
            description="Flag well-known public DNS resolvers (8.8.8.8, 1.1.1.1)",
        ),
    ]
```

### 1.5 Example: gitleaks plugin schema

```python
@classmethod
def config_schema(cls) -> list[ConfigOption]:
    return [
        ConfigOption(
            key="binary",
            type="str",
            default="gitleaks",
            description="Path to gitleaks binary",
        ),
        ConfigOption(
            key="min_confidence",
            type="float",
            default=0.1,
            description="Minimum confidence threshold for gitleaks findings",
            min=0.0,
            max=1.0,
        ),
        ConfigOption(
            key="extra_args",
            type="list[str]",
            default=[],
            description="Additional CLI arguments passed to gitleaks",
        ),
        ConfigOption(
            key="suppress_placeholder_values",
            type="list[str]",
            default=[
                "REDACTED", "CHANGEME", "PLACEHOLDER", "REPLACE_ME",
                "YOUR_PASSWORD_HERE", "TODO", "FIXME", "EXAMPLE",
                "DUMMY", "FAKE", "TEST", "SAMPLE",
            ],
            description="Placeholder values to suppress (replaces defaults when set)",
        ),
    ]
```

### 1.6 Schema retrieval helper

Add a method to `PluginRegistry`:

```python
def get_schema(self, name: str) -> list[ConfigOption]:
    """Get config schema for a plugin. Returns [] if plugin has no schema."""
    entry = self._plugins.get(name)
    if entry is None:
        return []
    plugin_cls = entry[0]
    schema_fn = getattr(plugin_cls, "config_schema", None)
    if schema_fn is None:
        return []
    return schema_fn()

def is_default_enabled(self, name: str) -> bool:
    """Check if a plugin is default-enabled."""
    entry = self._plugins.get(name)
    return entry[1] if entry else False
```

---

## 2. Settings Screen Structure

### 2.1 Layout

The settings screen uses a two-panel layout. The left panel is a navigation tree. The right panel shows the settings for the selected section. This is a standard pattern for settings UIs and maps well to a TUI.

```
╭─ Settings ────────────────────────────────────────────────────────────────╮
│                                                                           │
│  ┌─ Sections ──────┐  ┌─ Global Settings ───────────────────────────────┐ │
│  │                  │  │                                                 │ │
│  │  > Global        │  │  Confidence Thresholds                         │ │
│  │    Plugins       │  │    High:   0.80     ▸ edit                     │ │
│  │    ├ regex_pii   │  │    Medium: 0.60     ▸ edit                     │ │
│  │    ├ gitleaks    │  │    Low:    0.40     ▸ edit                     │ │
│  │    ├ infra...    │  │                                                 │ │
│  │    ├ presidio    │  │  Scanning                                      │ │
│  │    ├ secrets_r.. │  │    Cache mode:   auto  [auto|off|read-only]    │ │
│  │    ├ struct...   │  │    Scan history: off                           │ │
│  │    └ credential  │  │    Use default excludes: on                    │ │
│  │                  │  │                                                 │ │
│  │                  │  │  Exclude Paths                                  │ │
│  │                  │  │    (none configured)                            │ │
│  │                  │  │    + Add path                                   │ │
│  │                  │  │                                                 │ │
│  └──────────────────┘  └─────────────────────────────────────────────────┘ │
│                                                                           │
│  Tab Section  ↑↓ Navigate  Enter Edit  s Save  Esc Back  q Quit          │
╰───────────────────────────────────────────────────────────────────────────╯
```

When a plugin is selected in the left panel:

```
╭─ Settings ────────────────────────────────────────────────────────────────╮
│                                                                           │
│  ┌─ Sections ──────┐  ┌─ infrastructure (v0.2.0) ──────────────────────┐ │
│  │                  │  │                                                 │ │
│  │    Global        │  │  Enabled: [x]                                  │ │
│  │  > Plugins       │  │                                                 │ │
│  │    ├ regex_pii   │  │  Detectors                                     │ │
│  │    ├ gitleaks    │  │    [x] private-ip                              │ │
│  │  > ├ infra...    │  │    [x] cidr-range                              │ │
│  │    ├ presidio    │  │    [x] public-ip                               │ │
│  │    ├ secrets_r.. │  │    [x] public-cidr                             │ │
│  │    ├ struct...   │  │    [x] aws-arn                                 │ │
│  │    └ credential  │  │    [x] aws-account-id                          │ │
│  │                  │  │    [x] cloud-resource-id                       │ │
│  │                  │  │    [x] internal-hostname                       │ │
│  │                  │  │    [x] env-url                                 │ │
│  │                  │  │    [x] internal-domain                         │ │
│  │                  │  │                                                 │ │
│  │                  │  │  max_file_size: 16000000     ▸ edit             │ │
│  │                  │  │  internal_domains: []        ▸ edit             │ │
│  │                  │  │  flag_common_defaults: off                      │ │
│  │                  │  │  flag_well_known_dns: off                       │ │
│  │                  │  │                                                 │ │
│  └──────────────────┘  └─────────────────────────────────────────────────┘ │
│                                                                           │
│  Tab Section  ↑↓ Navigate  Space Toggle  Enter Edit  s Save  Esc Back    │
╰───────────────────────────────────────────────────────────────────────────╯
```

### 2.2 Navigation sections

| Section | Content |
|---------|---------|
| **Global** | Confidence thresholds, cache mode, scan_history, use_default_excludes, exclude_paths |
| **Plugins** | Collapsible parent node. Selecting it shows the plugin list with enable/disable toggles. Selecting a child plugin shows that plugin's settings. |

The Plugins section in the left nav lists all registered plugins (from `registry.available`). Each plugin name is a clickable/selectable item. The plugin list is built dynamically from the registry at screen initialization.

### 2.3 Plugin settings panel

When a plugin is selected in the left nav, the right panel shows:

1. **Plugin header**: name, version, categories (from the plugin class attributes).
2. **Enable/disable toggle**: a checkbox. Reflects whether the plugin is in the active `plugins_enabled` list (or None = defaults). Toggling this updates the in-memory config.
3. **Plugin options**: rendered dynamically from `config_schema()`. If the plugin has no schema method, show "No configurable options" below the toggle.
4. **Description**: each option's description is shown as a dim label below or beside the value.

### 2.4 Plugins without schema

Plugins that do not implement `config_schema()` (including third-party or early-stage plugins) show only the enable/disable toggle. A note says: "This plugin has no configurable options (or edit .zeppelin.toml directly)."

This is the backward-compatible path. Existing plugins work without changes. Adding `config_schema()` is incremental.

### 2.5 Default vs configured value styling

Values are styled to communicate whether they come from the defaults or from explicit configuration in `.zeppelin.toml`:

- **Default values** (not explicitly set in TOML): displayed in dimmed/grey text with a "(default)" label beside the value.
- **Configured values** (explicitly set in TOML, different from the default): displayed in normal/bright text with no label.

This reinforces the mental model that `.zeppelin.toml` only contains overrides. The user can see at a glance which settings they have actively chosen vs which are running on defaults.

When a user changes a value back to its default, it reverts to the dimmed style and the "(default)" label reappears immediately. On save, the key is removed from the TOML file -- it is not written as a redundant explicit entry -- unless an org layer sets a different value, in which case the default is written so it overrides the org value. A default value the file already sets explicitly and the user did not touch is kept. This keeps the config file minimal and consistent with section 4.5 ("only repository-layer values are written").

---

## 3. Editing Flows per Field Type

### 3.1 Boolean fields

**Widget**: inline toggle.
**Interaction**: press Space or Enter to toggle between on/off. The value flips immediately in the display. No modal needed.

### 3.2 String fields

**Widget**: inline text, press Enter to edit.
**Interaction**: pressing Enter on a string field opens an inline input (replaces the static display with an `Input` widget, pre-populated with the current value). Press Enter to confirm, Escape to cancel. Confirming an empty input resets the field to its default (the placeholder says `empty = default (...)`); an empty string is never stored. Validation: for `choices`-constrained fields, reject values not in the choices list and show an error.

### 3.3 Integer and float fields

**Widget**: same as string -- inline text input.
**Interaction**: press Enter to edit. Input is validated on confirm:
- Empty: resets the field to its default, which then shows dimmed with "(default)". The input's placeholder says `empty = default (...)` once it is cleared. This applies to the thresholds too. An empty input never stores `None`, which TOML cannot represent and the loader would reject.
- Otherwise it must parse as int (for `"int"`) or float (for `"float"`).
- Must be within `[min, max]` if bounds are set.
- On invalid input, show a red error message below the field and keep the input open.

"Default" is the built-in default, as everywhere in this screen. Under an org layer that sets the option, the save therefore writes the built-in default explicitly (section 4.5) and the save notification names the org value it now overrides; to return to the org value, type it. An option whose built-in default is unset (`None`) cannot be written that way, because TOML has no null: clearing it leaves the key out of the repository file, and the screen shows the inherited value a reload would give.

### 3.4 `list[str]` fields

**Widget**: displays the list as comma-separated values (or "(empty)" if empty). Short lists show inline; long lists truncate with a count.
**Interaction**: press Enter to open a list editor modal. The modal shows:
- Each item on its own line in a selectable list.
- `a` to add a new item (opens an input at the bottom).
- `d` to delete the highlighted item.
- `e` to edit the highlighted item inline.
- Enter to confirm the list, Escape to cancel.

This keeps simple cases simple (a short list of placeholder values) while handling long lists (internal domains for a large org).

`presidio_pii.technical_terms` uses a three-section editor: shipped defaults and org additions (read-only, collapsed) and "Your additions", the repository's own entries. "Your additions" shows `ZeppelinConfig.repo_list_entries`, which `load_config` fills from the repository file, so a term the repository lists that the org also lists appears there (and under the org section). The editor changes only those entries: the in-memory list that scans use stays the shipped and org terms plus the repository's, exactly as a restart would load it, and the save writes the repository's entries. An entry you add that the shipped or org list already has is not written; after the save it no longer counts as yours, as after a restart. `save_repo_config` also writes an entry of the effective list that no layer provides, so a term a caller added only to that list is not lost.

### 3.5 `detectors` fields

**Widget**: checkbox list.
**Interaction**: rendered as a vertical list of all available detectors (from `choices` in the schema). Each has a checkbox. Space toggles the highlighted detector. The value `None` (all enabled) shows all checkboxes checked. When the user unchecks any detector, the value becomes an explicit list of the remaining checked IDs.

A header line shows: "All (N)" or "M of N enabled". Press `a` to select all, `n` to select none.

### 3.6 Cache mode (global)

This is a special case: a string field with `choices=["auto", "off", "read-only"]`. Rendered as a cycle selector: press Space or Enter to cycle through the three options. No modal needed.

---

## 4. Persistence

### 4.1 Strategy: explicit save with `s`

Changes are accumulated in memory. Pressing `s` writes them to `.zeppelin.toml`. This is the right tradeoff for several reasons:

- **Discoverability**: the user can explore settings without fear of accidental changes. Escape discards.
- **Atomicity**: the TOML file is written once, not after every keystroke.
- **Feedback**: on save, display a notification ("Saved to .zeppelin.toml") and on discard (Escape from settings with unsaved changes), prompt "Discard unsaved changes? y/n". When the save removed a key, did not write an entry, or left a deleted entry in effect, those details are added to the same notification, one line each (section 4.6).

### 4.2 Dirty tracking

The settings screen tracks whether any value has changed from the on-disk state. Visual indicator: the save keybinding shows as `s Save*` (with asterisk) when there are unsaved changes. Changed values are highlighted in the right panel (bold or a color accent).

### 4.3 TOML writing

Do NOT attempt to preserve comments or formatting from the existing file. Rationale:

- Python's `tomllib` is read-only. Writing requires a third-party library.
- `tomli-w` writes clean TOML but does not preserve comments. This is acceptable: for a settings screen, the user is explicitly choosing to manage config via the TUI. They accept that the TUI owns the file format.

Use `tomli-w` for writing. It produces clean, readable TOML. Add it as a dependency in the `[tui]` extras group (alongside Textual).

The save is `save_repo_config(project_root, config, plugin_schemas, *, org_config_dir, original)` in `src/zeppelin/config.py`. It does not depend on Textual. The screen checks the thresholds, calls it, and shows the notification from the `RepoConfigSave` it returns; `ZeppelinConfigError` (file unreadable, org file invalid) is shown as "Not saved: ...", any other error as "Failed to save: ...".

Writing strategy:

1. Read the current `.zeppelin.toml` (if it exists) with `tomllib`. If it cannot be read or parsed (for example it was hand-edited into invalid TOML or non-UTF-8 content while the screen was open), show an error and write nothing — never treat it as empty and overwrite it.
2. Compute the repository-layer values of the in-memory config (section 4.5) and merge them into the parsed dict. Keys the screen does not manage (`[tui]`, the top-level `false_positive_hints` shorthand, unknown keys) are kept as they are.
3. Serialise the full dict with `tomli-w` first, then write it to a temporary file next to the real file and rename it over that file. A value that cannot be serialised fails the save before the file is touched, and no failure leaves a partial file. A `.zeppelin.toml` that is a symlink is refused: nothing is written to the link or to its target. An existing file that is not writable is refused with "Permission denied" instead of being replaced. A file with more than one hard link is written in place (after serialising), so every name sees the new content; the atomic rename would silently detach this name from the others. If that in-place write fails part-way, the old bytes, kept in memory, are written back. The restore is best effort (it can fail too, for example on a full disk) and is not atomic.

The document follows the order of the existing file at every table level: top-level keys, tables, plugin tables and the keys inside them keep their place, and new ones follow. An unchanged `plugins.enabled` list is written as the file has it. A file already in the `tomli-w` layout therefore survives a save with no changes byte for byte, whatever its order.

This means a round-trip through the TOML parser. Comments, blank lines and inline layout in the original file are lost. What is kept: every key the save does not manage, the order of existing keys and tables, and every untouched repository value. TOML puts top-level keys before tables, so a new top-level key lands before the first table. This is acceptable: Zeppelin already stores allow-list config in a separate file (`.zeppelin-allow`), so `.zeppelin.toml` is typically short and machine-managed.

### 4.4 File creation

If `.zeppelin.toml` does not exist, the save action creates it at the project root (the `scan_path` passed to the TUI). Only changed-from-default values are written. A fresh save for a project that only disables one plugin produces:

```toml
[plugins]
enabled = ["regex_pii", "gitleaks", "infrastructure", "secrets_regex", "structured_pii", "credential_files"]
```

### 4.5 What gets written

Only repository-layer values. The screen edits the merged configuration (built-in defaults, the optional org layer from `--org-config`, and the repository `.zeppelin.toml`), but the file it writes is the repository layer only. Org values must never be copied into it: that would pin them in the repository (later org changes would stop reaching it) and contribute additive lists twice.

On save the screen loads what the repository inherits — built-in defaults plus the org layer, without the repository file (`load_inherited_config`) — and compares against that, using the merge kind of each key:

- **Overriding values** (global scalars, thresholds, context adjustment, `plugins.enabled`, plugin options): a key the repository file sets is kept as long as the screen still holds the file's value — whatever it equals. An explicit repository value, even one equal to the built-in default, can be the only thing keeping an org value out (the org layer may not even be loaded in this session), so the screen never drops a key the user did not change. Any other value is written when it differs from the inherited value: overriding an org value with the built-in default is written explicitly, and a value the user changed to equal the inherited value removes the override, so later org changes reach the repository again. Selecting all detectors over an inherited restriction is written as the full list of detector IDs (`None`, "all", has no TOML form). A file list that already contains every detector ID counts as the same value as "all", so it is kept (not dropped) when the screen shows "all" — otherwise a session without the org layer would delete it and bring the org restriction back. Because the list is written out, a detector added by a later release is not included until the list is saved again.
- **Additive lists** (`exclude_paths`, `technical_terms`, `technical_terms_exclude`, `false_positive_hints`, `false_positive_hints_exclude`): only the entries the inherited layers do not contribute are written, plus entries the repository file already listed explicitly. Entries contributed by the repository's own top-level `false_positive_hints` shorthand are not repeated in the plugin tables. An inherited entry cannot be removed by the repository file; if the user deletes one in a list editor, the save shows a warning that it still applies after reload. An entry deleted from a hint list that comes only from the repository's own top-level `false_positive_hints` gets a separate warning that names that top-level key as the place to remove it.

Without an org layer the inherited configuration is the built-in defaults, so this reduces to "only non-default values, plus untouched values the file already sets". The settings screen knows the default for every field (from `ConfigOption.default` for plugin options, from the `ZeppelinConfig`/`ThresholdConfig`/`ContextAdjustmentConfig` dataclass defaults for global options).

When the user changes a value back to its inherited value, it is removed from the TOML output on next save (not left as an explicit redundant entry).

Saving is idempotent: reloading with the same org layer gives the same effective configuration, and saving again without changes leaves the file byte-for-byte unchanged.

### 4.6 What the save reports

"Inherited" is what this session loaded. Without `--org-config` that is only the built-in defaults, so a value set back to the default removes the key even if the org configuration used in CI sets something else. The rule stays (it keeps later org changes flowing), and the save says what it did. The "Saved to .zeppelin.toml" notification gets one extra line per kind:

- **Removed keys**: `Removed from .zeppelin.toml: thresholds.low. They now use the inherited value.` Without an org layer it adds: `This session loaded no org configuration, so here that is the built-in default; an org configuration used elsewhere (for example in CI) may set a different value.` With one: `..., from the org configuration loaded in this session or the built-in defaults.` This covers every overriding key the screen manages: global scalars, thresholds, context-adjustment fields, `plugins.enabled`, plugin options. The screen never states an org value it did not load.
- **Entries not written**: `Not added to .zeppelin.toml, already inherited and still applied: exclude_paths: org-vendor/**`, for an entry the user added to an additive list that an inherited layer already provides (it counts as added when the list holds it more often than at load or last save; for `presidio_pii.technical_terms` the repository's own entries are compared).
- **New overrides of org values**: `Now overrides the org configuration in .zeppelin.toml: plugins.structured_pii.name_confidence = 0.7 (org: 0.5)`, for each key whose saved value now differs from the value the org file sets and did not before (for example a reset to the built-in default under an org layer). Changing an existing override is not reported again.
- **Inherited entries the user deleted** and **shorthand hints**: the warnings from section 4.5.

All lines share one notification because Textual stacks toasts and scrolls to the newest: on an 80x24 terminal, separate toasts pushed the first ones out of view. The notification is a warning when it reports a removed key or a deleted entry that still applies, stays 15 seconds instead of 5 when it has details, and is shown without markup so entries such as `[a]` appear literally. A save that removes and drops nothing shows only "Saved to .zeppelin.toml".

### 4.7 Command-line overrides are never saved

`--enable-plugin` / `--disable-plugin` on `zeppelin interactive` / `zeppelin ui` are the command-line layer, above the repository file. They are the only options of those commands that change configuration (`PATH` selects the repository layer, `--org-config` adds the org layer, which section 4.5 already keeps out of the file). The CLI wraps them in a `CommandLineOverrides` object (`zeppelin.config`) and hands it to `ZeppelinApp` instead of applying it to the loaded configuration. The app keeps two configurations:

- `file_config` — defaults, org and repository layers, without command-line overrides. The settings screen opens on this one, edits it and saves it, so the section 4.5 rules compare the file's values with file-derived values and a flag can never be written.
- `config` — the effective configuration, `CommandLineOverrides.applied(file_config)` (a copy). Every scan, rescan and allow-list operation uses this one.

After a save the screen calls `app.set_file_config(...)`, which re-derives `config`, so the flags stay in force on top of the saved values for the rest of the session. A future command-line option of the interactive commands that changes configuration belongs in `CommandLineOverrides`; applying it to the loaded configuration in place would make it saveable again.

What the user sees: the plugin toggles show the file-derived state, which is what the saved file does. A plugin whose state in the session differs because of a flag carries a marker, `(disabled this session by --disable-plugin; not saved)` or `(enabled this session by --enable-plugin; not saved)`, on the plugins list and on the plugin's own "Enabled" row; the plugins list also names the session's plugin flags. A flag that changes nothing (disabling a plugin the configuration already disables) is not marked.

Editing the plugin selection while a flag is in effect: the save writes the user's selection, computed from the file-derived state without the flags; the session keeps applying the flags on top of it (a flag-disabled plugin stays off even when switched on in the screen). Switching off a plugin a flag also switches off is an explicit repository choice and is saved; from then on it is off by configuration, and the scanner reports it as skipped by configuration rather than by the flag.

---

## 5. In-memory Config Model

The settings screen operates on a copy of the file-derived `ZeppelinConfig` loaded at startup (`app.file_config`, without command-line overrides; see section 4.7). Changes update this copy in memory. On save, its repository-layer values are serialized to TOML and it replaces `app.file_config`, from which the app re-derives the effective `app.config` with the command-line overrides applied.

This means if the user saves settings and then re-scans (without restarting), the new settings take effect immediately. The effective config instance is shared across screens.

For plugin enable/disable specifically: the `plugins_enabled` field on `ZeppelinConfig` is `None` (meaning "use defaults") or an explicit list. The settings screen resolves this:

- On load: if `plugins_enabled is None`, show all default-enabled plugins as checked and non-default plugins as unchecked.
- On toggle: switch to an explicit list. If the user toggles a plugin, `plugins_enabled` becomes the explicit list of enabled plugin names.
- Special case: if the explicit list exactly matches the default-enabled set, revert to `None` (keep the TOML minimal).

---

## 6. Context Adjustment Settings

The `ContextAdjustmentConfig` has 17 fields. Only the 3 high-level boolean toggles are exposed in the TUI Global section:

- `structured_lowering_enabled`
- `test_context_enabled`
- `file_type_adjustment_enabled`

The 14 numeric calibration values (`boost_same_line`, `boost_adjacent`, `boost_nearby`, `boost_cap`, `structured_lowering_factor`, `env_boost_secret`, `env_boost_other`, `csv_boost_pii`, `csv_lowering_factor`, `json_yaml_boost_secret`, `json_yaml_boost_other`, `ini_boost_secret`, `ini_boost_other`, `credential_file_boost_secret`, `credential_file_boost_other`) are not exposed in the TUI. They are editable only by hand-editing `.zeppelin.toml`.

Rationale: these are expert-level calibration knobs where the defaults are carefully tuned. Anyone adjusting them is comfortable editing TOML directly. Exposing them in the TUI would clutter the settings screen for no practical benefit.

---

## 7. Key Bindings

The settings screen is fully navigable with a small set of standard keys. No shortcuts need to be memorized.

### Primary navigation (all you need)

| Key | Action |
|-----|--------|
| Arrow keys (Up/Down) | Navigate items in the left nav or right panel |
| Tab | Move focus between left nav and right panel |
| Enter | Select a section, open an editor for a field |
| Space | Toggle a boolean, checkbox, or cycle selector |
| Escape | Cancel an edit, close a modal, or go back (prompts if unsaved) |
| `s` | Save to `.zeppelin.toml` |

These six keys cover the entire workflow: browse, edit, save, leave.

### Contextual accelerators

These shortcuts are shown as hints in the footer bar only when they apply to the current context. They are never required -- the primary keys above always work.

| Key | Shown when | Action |
|-----|------------|--------|
| `a` | Detectors checkbox list or list editor modal | Select all |
| `n` | Detectors checkbox list or list editor modal | Select none |
| `d` | List editor modal | Delete highlighted item |
| `e` | List editor modal | Edit highlighted item inline |

### Dynamic footer bar

The footer bar at the bottom of the settings screen updates to show only the key bindings relevant to the current context. Examples:

- **Navigating the left nav**: `Arrow Navigate  Enter Select  s Save  Esc Back`
- **Editing a plugin's detector list**: `Arrow Navigate  Space Toggle  a All  n None  s Save  Esc Back`
- **Inside a list editor modal**: `Arrow Navigate  a Add  d Delete  e Edit  Enter Confirm  Esc Cancel`

This keeps the screen self-documenting without overwhelming the user with a full key reference.

---

## 8. Implementation Plan

All phases are complete.

### Phase A: Schema infrastructure ✓

1. `ConfigOption` dataclass in `src/zeppelin/plugins/base.py` with `get_schema()` and `is_default_enabled()` on `PluginRegistry`.
2. `config_schema()` classmethod on all 8 plugins.
3. 19 schema validation tests (`TestConfigSchema`).

### Phase B: Settings screen ✓

1. `SettingsScreen` in `src/zeppelin/tui/settings.py` with two-panel layout.
2. Global settings with descriptions, plugin list, per-plugin settings from schema.
3. Save/discard flow with `tomli-w`. Wired into main menu.

### Phase C: Polish ✓

1. Dirty tracking with `s Save*` indicator and unsaved-changes prompt.
2. Validation error display for out-of-range values.
3. Dynamic footer bar with contextual key hints.
4. 61 tests total: schema validation, TOML round-trip, helper functions, full UI flow.

---

## 9. Dependencies

| Dependency | Purpose | Install group |
|------------|---------|---------------|
| `tomli-w` | TOML writing (save config) | `[tui]` extras |

No other new dependencies. Textual is already in the `[tui]` extras.

---

## 10. Resolved Decisions

1. **`config_schema()` grouped/sectioned options**: The `section` field remains on `ConfigOption` as `str = ""` but the TUI does not render grouping. Current plugins have 3-5 options each — grouping adds no value. If a plugin ever grows complex enough to need it, rendering support can be added without breaking changes.

2. **`.zeppelin-allow` settings**: Not in scope. Allow-list management has its own dedicated screen. The settings screen covers `.zeppelin.toml` only.

3. **`plugins.enabled` list vs per-plugin toggles**: The TUI resolves `plugins.enabled` into per-plugin checkboxes. When saved, it writes back an explicit `plugins.enabled` list if it differs from defaults. If the explicit list matches the default-enabled set exactly, it reverts to `None` (omitted from TOML).

4. **Legacy config key aliasing (e.g., gitleaks `confidence` vs `min_confidence`)**: The schema declares the canonical key (`min_confidence`). The `configure()` method continues to accept both. The TUI always writes the canonical key. Legacy keys in existing TOML files are read correctly but replaced with the canonical key on next save.
