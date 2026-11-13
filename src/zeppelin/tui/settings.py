"""Settings screen for the Zeppelin TUI.

Two-panel layout: left navigation tree + right settings panel.
Renders global settings and per-plugin configuration dynamically
from plugin ``config_schema()`` metadata.
"""

from __future__ import annotations

import copy
import errno
import os
import secrets
import shutil
import tomllib
from dataclasses import fields as dataclass_fields
from pathlib import Path
from typing import Any, ClassVar

from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Container, Horizontal, VerticalScroll
from textual.markup import escape
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import (
    Footer,
    Input,
    Label,
    ListItem,
    ListView,
    Static,
    Tree,
)

from zeppelin.config import (
    _ADDITIVE_LIST_FIELDS,
    TRUSTED_LAYER_ONLY_OPTIONS,
    CommandLineOverrides,
    ContextAdjustmentConfig,
    ThresholdConfig,
    ZeppelinConfig,
    ZeppelinConfigError,
    load_inherited_config,
)
from zeppelin.plugins.base import ConfigOption, discover_plugins, registry
from zeppelin.tui.base import ZeppelinScreen

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_CACHE_MODES = ["auto", "off", "read-only"]

_GLOBAL_NODE_ID = "__global__"
_PLUGINS_NODE_ID = "__plugins__"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_default_value(value: Any, default: Any) -> bool:
    """Compare a value against its default, handling None and lists."""
    if value is None and default is None:
        return True
    if isinstance(value, list) and isinstance(default, list):
        return value == default
    return value == default


def _format_value(value: Any) -> str:
    """Format a config value for display."""
    if value is None:
        return "all"
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, list):
        if not value:
            return "(empty)"
        if len(value) <= 3:
            return ", ".join(str(v) for v in value)
        return f"{len(value)} items"
    return str(value)


# ---------------------------------------------------------------------------
# Save: which values belong to the repository layer
# ---------------------------------------------------------------------------
#
# The screen edits the *merged* configuration (built-in defaults, optional org
# layer, repository ``.zeppelin.toml``). Saving must write back only what
# belongs to the repository layer, otherwise org values get pinned in the
# repository file: later org changes stop reaching it, and additive lists are
# contributed twice. The functions below decide that per merge kind, against
# the *inherited* configuration (``load_inherited_config``: defaults plus org,
# no repository layer) and the repository file as it is on disk. They do not
# depend on Textual.

# Top-level keys and tables of ``.zeppelin.toml`` whose content the settings
# screen owns. Every other key in an existing file is carried over verbatim.
_MANAGED_TOP_LEVEL_KEYS = ("exclude_paths", "scan_history", "use_default_excludes", "cache")
_MANAGED_TABLES = ("thresholds", "context_adjustment", "plugins")
_THRESHOLD_FIELDS = ("high", "medium", "low")

# Top-level ``false_positive_hints`` is a shorthand the loader fans out into
# these additive plugin fields (see ``_apply_toml``).
_HINT_SHORTHAND_TARGETS = frozenset(
    {("presidio_pii", "false_positive_hints"), ("structured_pii", "false_positive_hints")}
)

_MISSING: Any = object()

# Seconds a save notification with details (removed keys, entries not
# written, entries that still apply) stays on screen; the default is 5.
_SAVE_DETAIL_TIMEOUT = 15.0


def _table(value: Any) -> dict[str, Any]:
    """*value* if it is a TOML table, else an empty dict."""
    return value if isinstance(value, dict) else {}


def _string_list(value: Any) -> list[Any]:
    """*value* if it is a list, else an empty list."""
    return value if isinstance(value, list) else []


def _override_belongs_to_repo(current: Any, inherited: Any, file_value: Any = _MISSING) -> bool:
    """Whether an overriding (non-additive) value must be written to the repo file.

    *file_value* is what the repository file on disk says for the key
    (``_MISSING`` when it does not set it).

    - The file sets the key and the screen still has that value: the user did
      not touch it, so it is kept, whatever it equals. An explicit repo value
      can be the only thing holding an org value out (also when it equals the
      built-in default), and dropping it would change the effective config.
    - Otherwise the value is written only when it differs from what the
      repository inherits. A value the user changed to equal the inherited one
      removes the override, so later org changes reach the repository again.
    """
    if file_value is not _MISSING and current == file_value:
        return True
    return current != inherited


def _repo_list_entries(
    current: list[Any],
    inherited: list[Any],
    explicit: list[Any],
    covered: frozenset[Any] | set[Any] = frozenset(),
) -> list[Any]:
    """The repository's own entries of an additive list.

    Additive lists accumulate across layers, so the repository contributes the
    current entries the inherited layers did not, plus any entry its file
    already lists explicitly (an explicit repo entry that the org also lists
    survives). *covered* entries are contributed by another repo key that is
    preserved as-is (the top-level ``false_positive_hints`` shorthand) and are
    not repeated. Order follows *current*.
    """
    inherited_set = set(inherited)
    explicit_set = set(explicit)
    out: list[Any] = []
    for entry in current:
        if entry in out:
            continue
        if entry in explicit_set or (entry not in inherited_set and entry not in covered):
            out.append(entry)
    return out


def _detectors_all_value(opt: ConfigOption, file_value: Any) -> Any:
    """The screen's "all detectors" (``None``) as the file would spell it.

    A file list that already enables every detector (for example one an
    earlier save wrote to override an org restriction) means the same as
    "all". Returning it lets the untouched-value rule keep the list; turning
    it into ``None`` would drop it, and an org restriction would come back.
    """
    if isinstance(file_value, list) and set(opt.choices or []) <= set(file_value):
        return file_value
    return None


def _config_to_toml_dict(
    config: ZeppelinConfig,
    plugin_schemas: dict[str, list[ConfigOption]],
    *,
    inherited: ZeppelinConfig | None = None,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the repository-layer values of *config* as a TOML-writable dict.

    *inherited* is the configuration the repository inherits (built-in
    defaults plus the org layer, see ``load_inherited_config``); ``None``
    means built-in defaults only. *existing* is the repository
    ``.zeppelin.toml`` as parsed from disk, used to recognise values the
    repository set explicitly. Rules per merge kind:

    - Overriding values (global scalars, thresholds, context adjustment,
      ``plugins.enabled``, plugin options): see ``_override_belongs_to_repo``.
    - Additive lists (``exclude_paths`` and the plugin fields in
      ``_ADDITIVE_LIST_FIELDS``): see ``_repo_list_entries``.

    Only keys this screen manages are returned; ``_merge_into_existing``
    carries the rest of the existing file over.
    """
    builtin = ZeppelinConfig()
    base = inherited if inherited is not None else builtin
    existing = existing or {}
    out: dict[str, Any] = {}

    # --- top level ---
    exclude = _repo_list_entries(
        config.exclude_paths, base.exclude_paths, _string_list(existing.get("exclude_paths"))
    )
    if exclude:
        out["exclude_paths"] = exclude
    for name in ("scan_history", "use_default_excludes", "cache"):
        current = getattr(config, name)
        if _override_belongs_to_repo(current, getattr(base, name), existing.get(name, _MISSING)):
            out[name] = current

    # --- thresholds ---
    existing_thr = _table(existing.get("thresholds"))
    thr: dict[str, Any] = {}
    for name in _THRESHOLD_FIELDS:
        current = getattr(config.thresholds, name)
        if _override_belongs_to_repo(
            current, getattr(base.thresholds, name), existing_thr.get(name, _MISSING)
        ):
            thr[name] = current
    if thr:
        out["thresholds"] = thr

    # --- context_adjustment (3 toggles edited here, numeric values hand-edited) ---
    existing_ca = _table(existing.get("context_adjustment"))
    ca: dict[str, Any] = {}
    for f in dataclass_fields(ContextAdjustmentConfig):
        current = getattr(config.context_adjustment, f.name)
        if _override_belongs_to_repo(
            current,
            getattr(base.context_adjustment, f.name),
            existing_ca.get(f.name, _MISSING),
        ):
            ca[f.name] = current
    if ca:
        out["context_adjustment"] = ca

    # --- plugins ---
    existing_plugins = _table(existing.get("plugins"))
    plugins_section: dict[str, Any] = {}

    # ``None`` means "the default-enabled set"; compare as sets.
    def _enabled_set(value: list[str] | None) -> set[str]:
        return set(registry.default_names) if value is None else set(value)

    current_enabled = _enabled_set(config.plugins_enabled)
    file_enabled = existing_plugins.get("enabled", _MISSING)
    if _override_belongs_to_repo(
        current_enabled,
        _enabled_set(base.plugins_enabled),
        set(file_enabled) if isinstance(file_enabled, list) else file_enabled,
    ):
        # An unchanged set keeps the file's own spelling (order) of the list.
        unchanged = isinstance(file_enabled, list) and set(file_enabled) == current_enabled
        plugins_section["enabled"] = file_enabled if unchanged else sorted(current_enabled)

    covered_hints = frozenset(_string_list(existing.get("false_positive_hints")))
    for plugin_name in sorted(set(plugin_schemas) | set(config.plugin_configs)):
        schema = {opt.key: opt for opt in plugin_schemas.get(plugin_name, [])}
        pconf = config.plugin_configs.get(plugin_name, {})
        bconf = base.plugin_configs.get(plugin_name, {})
        rconf = _table(existing_plugins.get(plugin_name))
        section: dict[str, Any] = {}
        # Schema keys first (stable order), then hand-edited keys.
        for key in [*schema, *(k for k in pconf if k not in schema)]:
            if (plugin_name, key) in TRUSTED_LAYER_ONLY_OPTIONS:
                continue
            default = schema[key].default if key in schema else _MISSING
            current = pconf.get(key, default)
            if current is _MISSING:
                continue
            inherited_value = bconf.get(key, default)
            file_value = rconf.get(key, _MISSING)
            if (plugin_name, key) in _ADDITIVE_LIST_FIELDS and isinstance(current, list):
                covered = covered_hints if (plugin_name, key) in _HINT_SHORTHAND_TARGETS else set()
                entries = _repo_list_entries(
                    current,
                    _string_list(inherited_value),
                    _string_list(file_value),
                    covered,
                )
                if entries:
                    section[key] = entries
                continue
            opt = schema.get(key)
            if current is None and opt is not None and opt.type == "detectors":
                current = _detectors_all_value(opt, file_value)
            if _override_belongs_to_repo(current, inherited_value, file_value):
                if current is None and opt is not None and opt.type == "detectors":
                    # ``None`` means "all detectors" and cannot be written to
                    # TOML; it is written here only to override an inherited
                    # restriction, so spell "all" out as the full choice list.
                    current = list(opt.choices or [])
                section[key] = current
        if section:
            plugins_section[plugin_name] = section

    if plugins_section:
        out["plugins"] = plugins_section

    return out


def _merge_into_existing(
    existing: dict[str, Any],
    managed: dict[str, Any],
    plugin_schemas: dict[str, list[ConfigOption]],
) -> dict[str, Any]:
    """Combine *managed* (from ``_config_to_toml_dict``) with the existing repo file.

    Keys the screen does not manage (``[tui]``, the ``false_positive_hints``
    shorthand, unknown keys) are kept verbatim, as are unknown keys inside
    ``[thresholds]`` and ``[context_adjustment]``, non-table entries under
    ``[plugins]``, and tables for plugins that have no schema and that
    *managed* does not mention. Everything the screen manages is replaced by
    *managed*: a managed key absent from it is removed from the file.
    """
    doc: dict[str, Any] = {
        key: value
        for key, value in existing.items()
        if key not in _MANAGED_TOP_LEVEL_KEYS and key not in _MANAGED_TABLES
    }
    for key in _MANAGED_TOP_LEVEL_KEYS:
        if key in managed:
            doc[key] = managed[key]

    known_fields = {
        "thresholds": set(_THRESHOLD_FIELDS),
        "context_adjustment": {f.name for f in dataclass_fields(ContextAdjustmentConfig)},
    }
    for table, known in known_fields.items():
        merged = {k: v for k, v in _table(existing.get(table)).items() if k not in known}
        merged.update(managed.get(table, {}))
        if merged:
            doc[table] = merged

    managed_plugins = managed.get("plugins", {})
    plugins: dict[str, Any] = {}
    for name, value in _table(existing.get("plugins")).items():
        if name == "enabled" or name in managed_plugins:
            continue
        if not isinstance(value, dict) or name not in plugin_schemas:
            plugins[name] = value
    plugins.update(managed_plugins)
    if plugins:
        doc["plugins"] = plugins

    return doc


def _write_settings_file(path: Path, data: bytes) -> None:
    """Write the already-serialised *data* to the settings file at *path*.

    - A symlink is followed: the real file is updated and the link is kept,
      so a ``.zeppelin.toml`` that points at a shared file keeps doing so.
    - An existing file that is not writable is refused with
      ``PermissionError``, as an in-place write would be.
    - A file with more than one hard link is written in place, so every
      name sees the new content (replacing it would silently detach this
      name from the others).
    - Otherwise the content goes to a temporary file next to the real file,
      which then replaces it atomically: readers see the old file or the
      complete new one, and a failure leaves the old file untouched. The
      temporary file is created with ``open(..., "xb")`` (umask-derived
      mode); an existing file's mode is copied over.
    """
    target = Path(os.path.realpath(path))
    if target.exists():
        if not os.access(target, os.W_OK):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        if target.is_file() and os.stat(target).st_nlink > 1:
            with open(target, "r+b") as f:
                f.write(data)
                f.truncate()
            return
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if target.exists():
            shutil.copymode(target, tmp)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _uncleared_inherited_entries(
    config: ZeppelinConfig,
    inherited: ZeppelinConfig,
    existing: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Additive-list entries the user removed that a save does not remove.

    Additive lists only ever grow across layers, so a deleted entry comes back
    on the next load when another source still contributes it. Two sources,
    reported separately because the fix differs:

    - *inherited*: contributed by the org layer or the shipped defaults. The
      repository file cannot remove these at all.
    - *shorthand*: contributed only by this file's own top-level
      ``false_positive_hints``, which the screen preserves as-is. Removing
      them from that key in this file works.

    Each entry is ``"<field>: <entry>"`` (shorthand entries name the plugin
    field the user edited). ``presidio_pii.technical_terms`` is skipped: its
    editor shows inherited entries read-only and keeps only the repository's
    own entries in memory.
    """
    lost: list[str] = []
    lost_shorthand: list[str] = []
    for entry in inherited.exclude_paths:
        if entry not in config.exclude_paths:
            lost.append(f"exclude_paths: {entry}")
    shorthand = _string_list(existing.get("false_positive_hints"))
    for plugin_name, key in sorted(_ADDITIVE_LIST_FIELDS):
        if (plugin_name, key) == ("presidio_pii", "technical_terms"):
            continue
        # A list editor that empties a list removes the key, so a missing key
        # means "no entries" here.
        current = config.plugin_configs.get(plugin_name, {}).get(key, [])
        if not isinstance(current, list):
            continue
        sources = _string_list(inherited.plugin_configs.get(plugin_name, {}).get(key))
        for entry in dict.fromkeys(sources):
            if entry not in current:
                lost.append(f"{plugin_name}.{key}: {entry}")
        if (plugin_name, key) in _HINT_SHORTHAND_TARGETS:
            for entry in dict.fromkeys(shorthand):
                if entry not in current and entry not in sources:
                    lost_shorthand.append(f"{plugin_name}.{key}: {entry}")
    return lost, lost_shorthand


def _has_org_layer(org_config_dir: Path | None) -> bool:
    """Whether this session loaded an org layer (as ``load_inherited_config`` does)."""
    return org_config_dir is not None and (org_config_dir / ".zeppelin.toml").is_file()


def _order_like(doc: dict[str, Any], existing: dict[str, Any]) -> dict[str, Any]:
    """*doc* with the key order of *existing*, at every table level.

    Keys the existing file already has keep their place; new keys follow in
    *doc*'s own order. A save therefore never reorders a hand-written file.
    """
    ordered: dict[str, Any] = {}
    for key in [*(k for k in existing if k in doc), *(k for k in doc if k not in existing)]:
        value = doc[key]
        old = existing.get(key)
        if isinstance(value, dict) and isinstance(old, dict):
            value = _order_like(value, old)
        ordered[key] = value
    return ordered


def _removed_repo_overrides(existing: dict[str, Any], doc: dict[str, Any]) -> list[str]:
    """Overriding keys the repository file sets that the new content *doc* drops.

    Each entry is the key's dotted path (``thresholds.low``,
    ``plugins.infrastructure.flag_common_defaults``). Additive lists are not
    listed: their entries are reported by the list-specific notifications.
    """
    removed: list[str] = []
    for key in ("scan_history", "use_default_excludes", "cache"):
        if key in existing and key not in doc:
            removed.append(key)
    known_fields = {
        "thresholds": _THRESHOLD_FIELDS,
        "context_adjustment": tuple(f.name for f in dataclass_fields(ContextAdjustmentConfig)),
    }
    for table, known in known_fields.items():
        old, new = _table(existing.get(table)), _table(doc.get(table))
        removed.extend(f"{table}.{k}" for k in old if k in known and k not in new)
    old_plugins, new_plugins = _table(existing.get("plugins")), _table(doc.get("plugins"))
    if "enabled" in old_plugins and "enabled" not in new_plugins:
        removed.append("plugins.enabled")
    for name, table_value in old_plugins.items():
        if name == "enabled" or not isinstance(table_value, dict):
            continue
        new_table = _table(new_plugins.get(name))
        removed.extend(
            f"plugins.{name}.{k}"
            for k in table_value
            if (name, k) not in _ADDITIVE_LIST_FIELDS and k not in new_table
        )
    return removed


def _inherited_additions(
    config: ZeppelinConfig,
    original: ZeppelinConfig,
    inherited: ZeppelinConfig,
    existing: dict[str, Any],
) -> list[str]:
    """Additive-list entries the user added that the inherited layers already provide.

    Such an entry is not written (it would only duplicate the inherited one)
    and still applies. *original* is the screen's config at load or last
    save; an entry counts as added when the list now holds it more often than
    then. ``presidio_pii.technical_terms`` is edited as the repository's own
    entries only, so there any inherited entry in an edited list was added.
    Each entry is ``"<field>: <entry>"``.
    """
    file_plugins = _table(existing.get("plugins"))
    fields: list[tuple[str, Any, Any, Any, Any]] = [
        (
            "exclude_paths",
            config.exclude_paths,
            original.exclude_paths,
            inherited.exclude_paths,
            existing.get("exclude_paths"),
        )
    ]
    for plugin_name, key in sorted(_ADDITIVE_LIST_FIELDS):
        fields.append(
            (
                f"{plugin_name}.{key}",
                config.plugin_configs.get(plugin_name, {}).get(key, []),
                original.plugin_configs.get(plugin_name, {}).get(key, []),
                inherited.plugin_configs.get(plugin_name, {}).get(key),
                _table(file_plugins.get(plugin_name)).get(key),
            )
        )
    found: list[str] = []
    for label, current, before, from_inherited, explicit in fields:
        if not isinstance(current, list):
            continue
        before = _string_list(before)
        repo_only = label == "presidio_pii.technical_terms"
        if repo_only and current == before:
            continue
        sources = set(_string_list(from_inherited))
        explicit_set = set(_string_list(explicit))
        for entry in dict.fromkeys(current):
            if entry not in sources or entry in explicit_set:
                continue
            if repo_only or current.count(entry) > before.count(entry):
                found.append(f"{label}: {entry}")
    return found


# ---------------------------------------------------------------------------
# List Editor Modal
# ---------------------------------------------------------------------------


class ListEditorModal(ModalScreen[list[str] | None]):
    """Modal for editing a list[str] value.

    Returns the edited list on confirm, or None on cancel.
    """

    CSS = """
    ListEditorModal {
        align: center middle;
    }

    #list-editor-box {
        width: 60;
        height: auto;
        max-height: 80%;
        border: thick $accent;
        padding: 1 2;
        background: $surface;
    }

    #list-editor-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #list-editor-items {
        height: auto;
        max-height: 14;
        margin-bottom: 1;
    }

    #list-editor-input {
        margin-bottom: 1;
    }

    #list-editor-keybindings {
        color: $text-muted;
        text-align: center;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
        Binding("enter", "confirm", "Confirm", show=False, priority=True),
        Binding("a", "add_item", "Add", show=False, priority=True),
        Binding("d", "delete_item", "Delete", show=False, priority=True),
        Binding("e", "edit_item", "Edit", show=False, priority=True),
    ]

    def __init__(self, title: str, items: list[str]) -> None:
        super().__init__()
        self._title = title
        self._items = list(items)
        self._editing_index: int | None = None

    def compose(self) -> ComposeResult:
        with Container(id="list-editor-box"):
            yield Label(self._title, id="list-editor-title")
            list_items = []
            for item in self._items:
                list_items.append(ListItem(Label(item)))
            if not list_items:
                list_items.append(ListItem(Label("[dim](empty)[/dim]")))
            yield ListView(*list_items, id="list-editor-items")
            yield Input(
                placeholder="New item (press Enter to add)",
                id="list-editor-input",
            )
            yield Static(
                "a Add \u2502 d Delete \u2502 e Edit \u2502 Enter Confirm \u2502 Esc Cancel",
                id="list-editor-keybindings",
            )

    def on_mount(self) -> None:
        self.query_one("#list-editor-input", Input).display = False

    def _rebuild_list(self) -> None:
        """Rebuild the ListView from the current items list."""
        lv = self.query_one("#list-editor-items", ListView)
        lv.clear()
        if not self._items:
            lv.append(ListItem(Label("[dim](empty)[/dim]")))
        else:
            for item in self._items:
                lv.append(ListItem(Label(item)))

    def action_add_item(self) -> None:
        inp = self.query_one("#list-editor-input", Input)
        inp.value = ""
        inp.display = True
        inp.placeholder = "New item (press Enter to add)"
        self._editing_index = None
        inp.focus()

    def action_delete_item(self) -> None:
        lv = self.query_one("#list-editor-items", ListView)
        idx = lv.index
        if idx is not None and 0 <= idx < len(self._items):
            self._items.pop(idx)
            self._rebuild_list()

    def action_edit_item(self) -> None:
        lv = self.query_one("#list-editor-items", ListView)
        idx = lv.index
        if idx is not None and 0 <= idx < len(self._items):
            inp = self.query_one("#list-editor-input", Input)
            inp.value = self._items[idx]
            inp.display = True
            inp.placeholder = "Edit item (press Enter to confirm)"
            self._editing_index = idx
            inp.focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        inp = self.query_one("#list-editor-input", Input)
        value = inp.value.strip()
        if value:
            if self._editing_index is not None:
                self._items[self._editing_index] = value
            else:
                self._items.append(value)
            self._rebuild_list()
        inp.display = False
        inp.value = ""
        self._editing_index = None
        self.query_one("#list-editor-items", ListView).focus()

    def action_confirm(self) -> None:
        """Confirm the list and dismiss the modal."""
        inp = self.query_one("#list-editor-input", Input)
        if inp.display:
            # Input is open — submit it instead of confirming the list
            self.on_input_submitted(Input.Submitted(inp, inp.value))
        else:
            self.dismiss(list(self._items))

    def action_cancel(self) -> None:
        inp = self.query_one("#list-editor-input", Input)
        if inp.display:
            # Cancel the current edit, not the whole modal
            inp.display = False
            inp.value = ""
            self._editing_index = None
            self.query_one("#list-editor-items", ListView).focus()
        else:
            self.dismiss(None)


# ---------------------------------------------------------------------------
# Provenance List Editor Modal — three-section (shipped / org / repo)
# ---------------------------------------------------------------------------


class ProvenanceListEditorModal(ListEditorModal):
    """Three-section editor for additive list fields with per-layer provenance.

    Used for ``technical_terms`` on ``presidio_pii``: the shipped-default
    list is large enough that users need to see it read-only while editing
    only their own additions. Renders three visually-separated sections in
    one modal:

      - "Shipped defaults (N)"  — read-only, collapsed by default.
      - "Org additions (N)"     — read-only, collapsed by default.
                                   Omitted entirely when empty.
      - "Your additions (N)"    — editable; a/d/e keybindings act here only.

    On confirm, dismisses with the edited repo list only. Shipped and org
    layers are never written back through this modal — they are recomputed
    at ``load_config`` time from the ``ConfigOption.default`` and the org
    TOML file respectively.

    Sections expand/collapse with Enter or Space when focused.
    """

    # Additional CSS layered onto ListEditorModal — inherited selectors
    # (#list-editor-box, #list-editor-title, etc.) keep working.
    CSS = (
        ListEditorModal.CSS
        + """
    .provenance-section-header {
        text-style: bold;
        color: $accent;
        margin-top: 1;
    }

    .provenance-section-readonly {
        color: $text-muted;
        max-height: 8;
        margin-bottom: 0;
    }
    """
    )

    # The parent class binds "e" globally — we want it to fire only when the
    # editable "Your additions" section is focused. We override the two
    # conflicting keybindings to keep behaviour predictable in the read-only
    # sections.
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
        Binding("enter", "activate", "Activate", show=False, priority=True),
        Binding("space", "toggle_section", "Toggle", show=False, priority=True),
        Binding("a", "add_item", "Add", show=False, priority=True),
        Binding("d", "delete_item", "Delete", show=False, priority=True),
        Binding("e", "edit_item", "Edit", show=False, priority=True),
    ]

    def __init__(
        self,
        shipped: list[str],
        org: list[str],
        repo: list[str],
        title: str = "Edit list",
    ) -> None:
        # Bypass the parent's __init__ — we need the repo-only list in
        # ``self._items`` (inherited add/delete/edit operate on that field).
        ModalScreen.__init__(self)
        self._title = title
        self._shipped = list(shipped)
        self._org = list(org)
        self._items = list(repo)  # repo layer — the only editable layer
        self._editing_index: int | None = None
        self._shipped_expanded = False
        self._org_expanded = False

    def compose(self) -> ComposeResult:
        with Container(id="list-editor-box"):
            yield Label(self._title, id="list-editor-title")

            # Shipped section (always present, collapsed by default).
            yield Label(
                self._shipped_header(),
                id="provenance-shipped-header",
                classes="provenance-section-header",
                name="prov-shipped-header",
            )
            yield ListView(
                *self._section_items(self._shipped),
                id="provenance-shipped-list",
                classes="provenance-section-readonly",
            )

            # Org section — entirely omitted when empty (task 4.2).
            if self._org:
                yield Label(
                    self._org_header(),
                    id="provenance-org-header",
                    classes="provenance-section-header",
                    name="prov-org-header",
                )
                yield ListView(
                    *self._section_items(self._org),
                    id="provenance-org-list",
                    classes="provenance-section-readonly",
                )

            # Editable "Your additions" section — reuses the parent
            # widget IDs so inherited handlers keep working unchanged.
            yield Label(
                self._repo_header(),
                id="provenance-repo-header",
                classes="provenance-section-header",
            )
            repo_items: list[ListItem] = []
            for item in self._items:
                repo_items.append(ListItem(Label(item)))
            if not repo_items:
                repo_items.append(ListItem(Label("[dim](empty)[/dim]")))
            yield ListView(*repo_items, id="list-editor-items")

            yield Input(
                placeholder="New item (press Enter to add)",
                id="list-editor-input",
            )
            yield Static(
                "a Add \u2502 d Delete \u2502 e Edit \u2502 "
                "Enter Confirm/Toggle \u2502 Esc Cancel",
                id="list-editor-keybindings",
            )

    def on_mount(self) -> None:
        self.query_one("#list-editor-input", Input).display = False
        # Collapse read-only sections by default.
        self._set_section_visible("provenance-shipped-list", False)
        if self._org:
            self._set_section_visible("provenance-org-list", False)

    # ------------------------------------------------------------------
    # Section rendering helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _section_items(values: list[str]) -> list[ListItem]:
        """Build read-only ListItems for a shipped/org section."""
        out: list[ListItem] = []
        for v in values:
            out.append(ListItem(Label(v), disabled=True))
        if not out:
            out.append(ListItem(Label("[dim](empty)[/dim]"), disabled=True))
        return out

    def _shipped_header(self) -> str:
        caret = "\u25bc" if self._shipped_expanded else "\u25b6"
        return f"{caret} Shipped defaults ({len(self._shipped)})"

    def _org_header(self) -> str:
        caret = "\u25bc" if self._org_expanded else "\u25b6"
        return f"{caret} Org additions ({len(self._org)})"

    def _repo_header(self) -> str:
        return f"Your additions ({len(self._items)})"

    def _set_section_visible(self, list_id: str, visible: bool) -> None:
        from textual.css.query import NoMatches

        try:
            lv = self.query_one(f"#{list_id}", ListView)
        except NoMatches:
            return
        lv.display = visible

    # ------------------------------------------------------------------
    # Editable repo section — rebuild reuses parent logic
    # ------------------------------------------------------------------

    def _rebuild_list(self) -> None:
        """Rebuild the editable repo ListView and refresh its header count."""
        super()._rebuild_list()
        try:
            header = self.query_one("#provenance-repo-header", Label)
        except Exception:
            return
        header.update(self._repo_header())

    # ------------------------------------------------------------------
    # Section toggling
    # ------------------------------------------------------------------

    def action_toggle_section(self) -> None:
        """Toggle expansion of the focused read-only section header."""
        self._toggle_focused_section()

    def action_activate(self) -> None:
        """Enter either toggles a section header or confirms the modal.

        Mirrors the parent's ``action_confirm``: when the inline input is
        open or when focus is on the editable list, Enter confirms. When
        focus sits on a read-only section header, Enter expands/collapses
        that section.
        """
        if self._toggle_focused_section():
            return
        # Fall through to the parent's confirm/submit behaviour.
        self.action_confirm()

    def _toggle_focused_section(self) -> bool:
        """Expand/collapse a read-only section if one is focused. Returns True on hit."""
        from textual.css.query import NoMatches

        focused = self.focused
        if focused is None:
            return False
        # Identify which header is focused via its id.
        widget_id = getattr(focused, "id", None)
        if widget_id == "provenance-shipped-header":
            self._shipped_expanded = not self._shipped_expanded
            self._set_section_visible("provenance-shipped-list", self._shipped_expanded)
            try:
                hdr = self.query_one("#provenance-shipped-header", Label)
                hdr.update(self._shipped_header())
            except NoMatches:
                pass
            return True
        if widget_id == "provenance-org-header":
            self._org_expanded = not self._org_expanded
            self._set_section_visible("provenance-org-list", self._org_expanded)
            try:
                hdr = self.query_one("#provenance-org-header", Label)
                hdr.update(self._org_header())
            except NoMatches:
                pass
            return True
        return False


# ---------------------------------------------------------------------------
# Discard Confirmation Modal
# ---------------------------------------------------------------------------


class DiscardConfirmModal(ModalScreen[bool]):
    """Prompt the user to discard unsaved changes."""

    CSS = """
    DiscardConfirmModal {
        align: center middle;
    }

    #discard-box {
        width: 48;
        height: auto;
        border: thick $accent;
        padding: 1 2;
        background: $surface;
    }

    #discard-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #discard-keybindings {
        color: $text-muted;
        text-align: center;
        margin-top: 1;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("y", "confirm", "Yes", show=False, priority=True),
        Binding("n", "cancel", "No", show=False, priority=True),
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
    ]

    def compose(self) -> ComposeResult:
        with Container(id="discard-box"):
            yield Label("Discard unsaved changes?", id="discard-title")
            yield Static("y Yes \u2502 n/Esc No", id="discard-keybindings")

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


# ---------------------------------------------------------------------------
# Settings Screen
# ---------------------------------------------------------------------------


class SettingsScreen(ZeppelinScreen):
    """Two-panel settings screen: nav tree + detail panel."""

    CSS = """
    SettingsScreen {
        layout: horizontal;
    }

    #settings-nav {
        width: 28;
        height: 1fr;
        border-right: solid $accent;
        padding: 0;
    }

    #settings-nav-tree {
        width: 1fr;
        height: 1fr;
    }

    #settings-detail {
        width: 1fr;
        height: 1fr;
        padding: 0 1;
    }

    #settings-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #settings-panel {
        height: 1fr;
    }

    .settings-section-header {
        text-style: bold;
        margin-top: 1;
        color: $accent;
    }

    .settings-row {
        height: auto;
        margin-left: 2;
    }

    .settings-label {
        width: auto;
    }

    .settings-value {
        width: auto;
    }

    .settings-value-default {
        color: $text-muted;
    }

    .settings-value-changed {
        text-style: bold;
        color: $text;
    }

    .settings-description {
        color: $text-muted;
        margin-left: 4;
        margin-bottom: 0;
    }

    .settings-error {
        color: red;
        margin-left: 4;
    }

    .settings-no-options {
        color: $text-muted;
        margin-top: 1;
        margin-left: 2;
    }

    #settings-notification {
        dock: bottom;
        height: 1;
        padding: 0 1;
        color: green;
    }

    .plugin-enable-row {
        height: auto;
        margin-left: 2;
        margin-bottom: 0;
    }

    .detector-row {
        height: auto;
        margin-left: 4;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        # Chrome bindings rendered by the Footer. Save is split into two
        # bindings (clean / dirty) and gated by check_action so that
        # exactly one is visible at any time and the dirty marker is
        # surfaced as the binding description rather than by mutating a
        # widget. The contextual hints that the old hand-typed bar used
        # to advertise (Enter Select, Enter Edit, Space Toggle, a All,
        # n None) are intentionally not bound at the screen level: those
        # keys are consumed by the focused Tree/ListView (Enter, Space)
        # or by the on_key dispatcher (a, n), and Textual's footer hides
        # bindings that the focused widget already owns.
        #
        # ``escape`` is redeclared here with ``priority=True`` so it
        # wins over Input/Tree widgets that would otherwise consume the
        # keypress. ``action_go_back`` is overridden below to prompt on
        # dirty state. ``q`` is inherited from :class:`ZeppelinScreen`;
        # ``action_quit_app`` is overridden below for the same reason.
        # ``?`` / ``F1`` help bindings are inherited too.
        Binding("escape", "go_back", "Back", priority=True),
        Binding("s", "save", "Save", priority=True),
        Binding("s", "save_dirty", "Save*", priority=True),
        Binding("tab", "switch_panel", "Switch panel"),
    ]

    def __init__(self, scan_path: Path, config: ZeppelinConfig) -> None:
        super().__init__()
        self.scan_path = scan_path
        # Work on a deep copy so we can discard changes
        self.config = copy.deepcopy(config)
        self._original_config = copy.deepcopy(config)
        self._dirty = False
        self._selected_node: str = _GLOBAL_NODE_ID
        self._plugin_names: list[str] = []
        self._plugin_schemas: dict[str, list[ConfigOption]] = {}
        self._focus_on_tree = True
        # Inline edit state (set by _edit_*_value, read by on_input_submitted)
        self._inline_edit_callback: Any = None
        self._inline_edit_type: str | None = None
        self._inline_edit_min: float | int | None = None
        self._inline_edit_max: float | int | None = None

    # -----------------------------------------------------------------------
    # Compose
    # -----------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        discover_plugins()
        self._plugin_names = sorted(registry.available)
        for name in self._plugin_names:
            self._plugin_schemas[name] = registry.get_schema(name)

        with Horizontal():
            with Container(id="settings-nav"):
                tree: Tree[str] = Tree("Settings", id="settings-nav-tree")
                tree.root.expand()
                tree.root.add_leaf("Global", data=_GLOBAL_NODE_ID)
                plugins_node = tree.root.add("Plugins", data=_PLUGINS_NODE_ID)
                plugins_node.expand()
                for name in self._plugin_names:
                    plugins_node.add_leaf(name, data=f"plugin:{name}")
                yield tree
            with Container(id="settings-detail"):
                yield Label("Settings", id="settings-title")
                yield VerticalScroll(id="settings-panel")

        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        self._render_global_panel()
        self.query_one("#settings-nav-tree", Tree).focus()

    # -----------------------------------------------------------------------
    # Navigation
    # -----------------------------------------------------------------------

    def on_tree_node_selected(self, event: Tree.NodeSelected[str]) -> None:
        """Handle tree node selection."""
        node_data = event.node.data
        if node_data is None:
            return
        self._selected_node = node_data
        self._render_selected_panel()

    def _render_selected_panel(self) -> None:
        """Render the right panel for the currently selected node."""
        if self._selected_node == _GLOBAL_NODE_ID:
            self._render_global_panel()
        elif self._selected_node == _PLUGINS_NODE_ID:
            self._render_plugins_list_panel()
        elif self._selected_node.startswith("plugin:"):
            plugin_name = self._selected_node.removeprefix("plugin:")
            self._render_plugin_panel(plugin_name)

    def action_switch_panel(self) -> None:
        """Toggle focus between the nav tree and the settings panel."""
        if self._focus_on_tree:
            panel = self.query_one("#settings-panel", VerticalScroll)
            focusable = list(panel.query("ListView, Input, Checkbox"))
            if focusable:
                focusable[0].focus()
                self._focus_on_tree = False
        else:
            self.query_one("#settings-nav-tree", Tree).focus()
            self._focus_on_tree = True

    def _on_detectors_panel(self) -> bool:
        """Whether the right panel is focused on a plugin with detectors.

        Drives the ``a``/``n`` shortcut: select-all / select-none only
        applies when the focus is on a detectors-typed plugin panel.
        """
        if self._focus_on_tree or not self._selected_node.startswith("plugin:"):
            return False
        plugin_name = self._selected_node.removeprefix("plugin:")
        schema = self._plugin_schemas.get(plugin_name, [])
        return any(opt.type == "detectors" for opt in schema)

    # -----------------------------------------------------------------------
    # Global settings panel
    # -----------------------------------------------------------------------

    def _render_global_panel(self) -> None:
        """Render global settings into the right panel."""
        panel = self.query_one("#settings-panel", VerticalScroll)
        panel.remove_children()

        title = self.query_one("#settings-title", Label)
        title.update("Global Settings")

        items: list[tuple[str, str, str, bool, str]] = []
        # (label, value_display, item_id, is_default, description)

        thr = self.config.thresholds
        thr_def = ThresholdConfig()
        items.append(
            (
                "High threshold",
                f"{thr.high:.2f}",
                "global_thresholds_high",
                thr.high == thr_def.high,
                "Findings at or above this are CONFIRMED trust level",
            )
        )
        items.append(
            (
                "Medium threshold",
                f"{thr.medium:.2f}",
                "global_thresholds_medium",
                thr.medium == thr_def.medium,
                "Findings at or above this are REVIEW trust level",
            )
        )
        items.append(
            (
                "Low threshold",
                f"{thr.low:.2f}",
                "global_thresholds_low",
                thr.low == thr_def.low,
                "Findings at or above this are LOW trust level; below is suppressed",
            )
        )

        defaults = ZeppelinConfig()
        items.append(
            (
                "Cache mode",
                self.config.cache,
                "global_cache",
                self.config.cache == defaults.cache,
                "auto: cache per file; off: rescan always; read-only: use but don't update",
            )
        )
        items.append(
            (
                "Scan history",
                "on" if self.config.scan_history else "off",
                "global_scan_history",
                self.config.scan_history == defaults.scan_history,
                "Scan git history for secrets in past commits (slower, more thorough)",
            )
        )
        items.append(
            (
                "Use default excludes",
                "on" if self.config.use_default_excludes else "off",
                "global_use_default_excludes",
                self.config.use_default_excludes == defaults.use_default_excludes,
                "Exclude .git, node_modules, __pycache__, and other common non-source directories",
            )
        )
        items.append(
            (
                "Exclude paths",
                _format_value(self.config.exclude_paths),
                "global_exclude_paths",
                self.config.exclude_paths == defaults.exclude_paths,
                "Additional glob patterns to exclude from scanning",
            )
        )

        ca = self.config.context_adjustment
        ca_def = ContextAdjustmentConfig()
        items.append(
            (
                "Structured lowering",
                "on" if ca.structured_lowering_enabled else "off",
                "global_context_structured_lowering_enabled",
                ca.structured_lowering_enabled == ca_def.structured_lowering_enabled,
                "Lower confidence for infra-like values in structured data (CSV, JSON)",
            )
        )
        items.append(
            (
                "Test context detection",
                "on" if ca.test_context_enabled else "off",
                "global_context_test_context_enabled",
                ca.test_context_enabled == ca_def.test_context_enabled,
                "Flag findings in test files/directories in metadata",
            )
        )
        items.append(
            (
                "File-type adjustment",
                "on" if ca.file_type_adjustment_enabled else "off",
                "global_context_file_type_adjustment_enabled",
                ca.file_type_adjustment_enabled == ca_def.file_type_adjustment_enabled,
                "Boost or lower confidence based on file type (.env, CSV, credential files, etc.)",
            )
        )

        # Render as a ListView with section headers

        def _add_items(target: list[ListItem], start: int, end: int) -> None:
            for i in range(start, end):
                label, value_display, item_id, is_default, desc = items[i]
                suffix = " [dim](default)[/dim]" if is_default else ""
                style = "dim" if is_default else "bold"
                text = f"  {label}: [{style}]{value_display}[/{style}]{suffix}"
                target.append(ListItem(Label(text), name=f"gs-{item_id}"))
                target.append(ListItem(Label(f"[dim]    {desc}[/dim]"), disabled=True))

        all_list_items: list[ListItem] = []
        # Section: Confidence Thresholds
        all_list_items.append(
            ListItem(
                Label("[bold $accent]Confidence Thresholds[/]"),
                disabled=True,
            )
        )
        _add_items(all_list_items, 0, 3)

        # Section: Scanning
        all_list_items.append(
            ListItem(
                Label("[bold $accent]Scanning[/]"),
                disabled=True,
            )
        )
        _add_items(all_list_items, 3, 7)

        # Section: Context Adjustments
        all_list_items.append(
            ListItem(
                Label("[bold $accent]Context Adjustments[/]"),
                disabled=True,
            )
        )
        _add_items(all_list_items, 7, 10)

        lv = ListView(*all_list_items)
        panel.mount(lv)

    # -----------------------------------------------------------------------
    # Plugin list panel (when "Plugins" parent node is selected)
    # -----------------------------------------------------------------------

    def _render_plugins_list_panel(self) -> None:
        """Render the plugin list with enable/disable toggles."""
        panel = self.query_one("#settings-panel", VerticalScroll)
        panel.remove_children()

        title = self.query_one("#settings-title", Label)
        title.update("Plugins")

        # Determine which plugins are enabled
        if self.config.plugins_enabled is None:
            enabled_set = set(registry.default_names)
        else:
            enabled_set = set(self.config.plugins_enabled)

        list_items: list[ListItem] = []
        for name in self._plugin_names:
            is_enabled = name in enabled_set
            is_default = registry.is_default_enabled(name)
            status = "[green]enabled[/green]" if is_enabled else "[red]disabled[/red]"
            default_marker = ""
            if is_enabled == is_default and self.config.plugins_enabled is None:
                default_marker = " [dim](default)[/dim]"
            session_marker = self._session_plugin_marker(name, is_enabled)
            text = f"  {name}: {status}{default_marker}{session_marker}"
            list_items.append(ListItem(Label(text), name=f"pt::{name}"))

        lv = ListView(*list_items)
        widgets: list[Widget] = [
            Static(
                "[dim]Space/Enter to toggle. Select a plugin in the tree for details.[/dim]",
                classes="settings-description",
            )
        ]
        flags = self._session_plugin_flags()
        if flags:
            widgets.append(
                Static(
                    f"[yellow]Command-line flags for this session: {escape(flags)}. "
                    "They apply to scans in this session only and are never saved; "
                    "the toggles show what the saved file does.[/yellow]",
                    classes="settings-description",
                )
            )
        panel.mount(*widgets, lv)

    # -----------------------------------------------------------------------
    # Command-line overrides (session only, never saved)
    # -----------------------------------------------------------------------

    def _cli_overrides(self) -> CommandLineOverrides:
        """The command-line overrides of this session (none outside ZeppelinApp)."""
        overrides = getattr(self.app, "cli_overrides", None)
        return overrides if isinstance(overrides, CommandLineOverrides) else CommandLineOverrides()

    def _session_plugin_marker(self, plugin_name: str, saved_enabled: bool) -> str:
        """Markup noting that a command-line flag changes *plugin_name* this session.

        ``self.config`` is the file-derived configuration, so the toggle shows
        what the saved file does. When a flag makes the session differ from
        that, say so; a flag that changes nothing is not marked.
        """
        effective, _ = self._cli_overrides().plugins_enabled(self.config.plugins_enabled)
        session_enabled = plugin_name in (
            set(registry.default_names) if effective is None else set(effective)
        )
        if session_enabled == saved_enabled:
            return ""
        if session_enabled:
            return " [yellow](enabled this session by --enable-plugin; not saved)[/yellow]"
        return " [yellow](disabled this session by --disable-plugin; not saved)[/yellow]"

    def _session_plugin_flags(self) -> str:
        """The plugin flags of this session as typed, e.g. ``--disable-plugin gitleaks``."""
        overrides = self._cli_overrides()
        parts = [f"--enable-plugin {name}" for name in overrides.enable_plugins]
        parts += [f"--disable-plugin {name}" for name in overrides.disable_plugins]
        return ", ".join(parts)

    # -----------------------------------------------------------------------
    # Per-plugin settings panel
    # -----------------------------------------------------------------------

    def _render_plugin_panel(self, plugin_name: str) -> None:
        """Render settings for a specific plugin."""
        panel = self.query_one("#settings-panel", VerticalScroll)
        panel.remove_children()

        title = self.query_one("#settings-title", Label)

        # Get plugin metadata
        meta = registry.get_metadata(plugin_name)
        if meta is None:
            title.update(plugin_name)
            panel.mount(Label("[red]Plugin not found[/red]"))
            return

        version = meta["version"]
        categories = meta["categories"]
        cat_str = ", ".join(c.value for c in categories) if categories else "?"

        title.update(f"{plugin_name} (v{version})")

        # Enable/disable toggle
        if self.config.plugins_enabled is None:
            enabled_set = set(registry.default_names)
        else:
            enabled_set = set(self.config.plugins_enabled)

        is_enabled = plugin_name in enabled_set

        list_items: list[ListItem] = []

        # Header info
        list_items.append(
            ListItem(
                Label(f"[dim]Categories: {cat_str}[/dim]"),
                disabled=True,
            )
        )

        # Enable toggle
        enable_label = "[green]enabled[/green]" if is_enabled else "[red]disabled[/red]"
        session_marker = self._session_plugin_marker(plugin_name, is_enabled)
        list_items.append(
            ListItem(
                Label(f"  Enabled: {enable_label}{session_marker}"),
                name=f"pp-enable::{plugin_name}",
            )
        )

        schema = self._plugin_schemas.get(plugin_name, [])
        pconf = self.config.plugin_configs.get(plugin_name, {})

        # Option keys grouped under the "False Positive Suppression" section
        # for presidio_pii. When the first such key is rendered, emit the
        # section header.
        _FP_SUPPRESSION_KEYS = {
            "technical_terms",
            "technical_terms_exclude",
            "false_positive_hints",
            "false_positive_hints_exclude",
            "hint_penalty_single",
            "hint_penalty_multiple",
        }
        fp_header_emitted = False

        if not schema:
            list_items.append(
                ListItem(
                    Label(
                        "[dim]  This plugin has no configurable options"
                        " (or edit .zeppelin.toml directly).[/dim]"
                    ),
                    disabled=True,
                )
            )
        else:
            for opt in schema:
                # Emit "False Positive Suppression" section header once, the
                # first time we hit one of the hint fields (presidio_pii only).
                if (
                    plugin_name == "presidio_pii"
                    and opt.key in _FP_SUPPRESSION_KEYS
                    and not fp_header_emitted
                ):
                    list_items.append(
                        ListItem(
                            Label("[bold $accent]False Positive Suppression[/]"),
                            disabled=True,
                        )
                    )
                    fp_header_emitted = True

                if opt.type == "detectors":
                    # Detectors get special rendering
                    current_val = pconf.get(opt.key, opt.default)
                    is_all = current_val is None
                    total = len(opt.choices or [])
                    if is_all:
                        count_text = f"All ({total})"
                    else:
                        count_text = f"{len(current_val)} of {total} enabled"

                    is_def = _is_default_value(current_val, opt.default)
                    suffix = " [dim](default)[/dim]" if is_def else ""
                    style = "dim" if is_def else "bold"

                    # Header for detectors
                    list_items.append(
                        ListItem(
                            Label(f"  {opt.key}: [{style}]{count_text}[/{style}]{suffix}"),
                            name=f"pp::{plugin_name}::{opt.key}",
                        )
                    )

                    # Individual detector checkboxes
                    all_dets = set(opt.choices or [])
                    enabled_detectors = all_dets if is_all else set(current_val or [])
                    for det in opt.choices or []:
                        checked = det in enabled_detectors
                        checkbox = "[green]\\[x][/green]" if checked else "\\[ ]"
                        list_items.append(
                            ListItem(
                                Label(f"    {checkbox} {det}"),
                                name=f"pp-det::{plugin_name}::{det}",
                            )
                        )
                else:
                    current_val = pconf.get(opt.key, opt.default)
                    is_def = _is_default_value(current_val, opt.default)
                    suffix = " [dim](default)[/dim]" if is_def else ""
                    style = "dim" if is_def else "bold"

                    # Custom summary for presidio_pii.technical_terms:
                    # show "N terms (M default + K yours)".
                    if (plugin_name, opt.key) == ("presidio_pii", "technical_terms"):
                        provenance = self.config.list_field_provenance.get(
                            (plugin_name, opt.key), {}
                        )
                        shipped_count = sum(
                            1 for layer in provenance.values() if layer == "shipped"
                        )
                        repo_count = sum(1 for layer in provenance.values() if layer == "repo")
                        total_terms = (
                            shipped_count
                            + sum(1 for layer in provenance.values() if layer == "org")
                            + repo_count
                        )
                        display_val = (
                            f"{total_terms} terms ({shipped_count} default + {repo_count} yours)"
                        )
                        suffix = ""
                        style = "dim" if repo_count == 0 else "bold"
                    else:
                        display_val = _format_value(current_val)

                    trusted_only = (plugin_name, opt.key) in TRUSTED_LAYER_ONLY_OPTIONS
                    if trusted_only:
                        suffix += " [dim](org config or environment only)[/dim]"
                    list_items.append(
                        ListItem(
                            Label(f"  {opt.key}: [{style}]{display_val}[/{style}]{suffix}"),
                            name=f"pp::{plugin_name}::{opt.key}",
                            disabled=trusted_only,
                        )
                    )
                    # Description
                    list_items.append(
                        ListItem(
                            Label(f"[dim]    {opt.description}[/dim]"),
                            name=f"pp-desc::{plugin_name}::{opt.key}",
                            disabled=True,
                        )
                    )

        lv = ListView(*list_items)
        panel.mount(lv)

    # -----------------------------------------------------------------------
    # Event handlers for editing values
    # -----------------------------------------------------------------------

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        """Handle Enter/click on a settings item."""
        item_id = event.item.name or ""

        # Global settings
        if item_id.startswith("gs-global_"):
            setting_key = item_id.removeprefix("gs-")
            self._edit_global_setting(setting_key)
        # Plugin toggle list
        elif item_id.startswith("pt::"):
            plugin_name = item_id.removeprefix("pt::")
            self._toggle_plugin(plugin_name)
        # Per-plugin enable
        elif item_id.startswith("pp-enable::"):
            plugin_name = item_id.removeprefix("pp-enable::")
            self._toggle_plugin(plugin_name)
        # Detector toggle
        elif item_id.startswith("pp-det::"):
            rest = item_id.removeprefix("pp-det::")
            # rest is "plugin_name-detector_id" but plugin_name may contain -
            # Find the plugin by checking known names
            self._toggle_detector(rest)
        # Plugin option
        elif item_id.startswith("pp::"):
            rest = item_id.removeprefix("pp::")
            self._edit_plugin_option(rest)

    def _edit_global_setting(self, key: str) -> None:
        """Edit a global setting based on its key."""
        if key == "global_cache":
            # Cycle through cache modes
            idx = _CACHE_MODES.index(self.config.cache)
            self.config.cache = _CACHE_MODES[(idx + 1) % len(_CACHE_MODES)]
            self._mark_dirty()
            self._render_global_panel()
        elif key == "global_scan_history":
            self.config.scan_history = not self.config.scan_history
            self._mark_dirty()
            self._render_global_panel()
        elif key == "global_use_default_excludes":
            self.config.use_default_excludes = not self.config.use_default_excludes
            self._mark_dirty()
            self._render_global_panel()
        elif key == "global_exclude_paths":
            self._edit_list_value(
                "Exclude Paths",
                self.config.exclude_paths,
                self._on_exclude_paths_edited,
            )
        elif key.startswith("global_thresholds_"):
            field_name = key.removeprefix("global_thresholds_")
            current = getattr(self.config.thresholds, field_name)
            self._edit_float_value(
                f"Threshold: {field_name}",
                current,
                min_val=0.0,
                max_val=1.0,
                callback=lambda v, fn=field_name: self._on_threshold_edited(fn, v),
            )
        elif key.startswith("global_context_"):
            field_name = key.removeprefix("global_context_")
            current = getattr(self.config.context_adjustment, field_name)
            if not isinstance(current, bool):
                return
            setattr(self.config.context_adjustment, field_name, not current)
            self._mark_dirty()
            self._render_global_panel()

    def _toggle_plugin(self, plugin_name: str) -> None:
        """Toggle a plugin's enabled state."""
        if self.config.plugins_enabled is None:
            # Switching from default to explicit list
            self.config.plugins_enabled = list(registry.default_names)

        if plugin_name in self.config.plugins_enabled:
            self.config.plugins_enabled.remove(plugin_name)
        else:
            self.config.plugins_enabled.append(plugin_name)

        # If explicit list matches defaults, revert to None
        if set(self.config.plugins_enabled) == set(registry.default_names):
            self.config.plugins_enabled = None

        self._mark_dirty()
        # Re-render whichever panel is currently showing
        self._render_selected_panel()

    def _toggle_detector(self, rest: str) -> None:
        """Toggle a detector checkbox. rest is 'plugin_name::detector_id'."""
        parts = rest.split("::", 1)
        if len(parts) != 2:
            return
        plugin_name, detector_id = parts

        if plugin_name not in self._plugin_schemas:
            return

        # Get current detectors value
        pconf = self.config.plugin_configs.setdefault(plugin_name, {})
        schema = self._plugin_schemas[plugin_name]
        det_opt = next(o for o in schema if o.type == "detectors")
        current_val = pconf.get(det_opt.key, det_opt.default)
        all_choices = det_opt.choices or []

        if current_val is None:
            # Was "all" -- create explicit list with this one removed
            enabled = set(all_choices) - {detector_id}
        else:
            enabled = set(current_val)
            if detector_id in enabled:
                enabled.discard(detector_id)
            else:
                enabled.add(detector_id)

        # If all are enabled, revert to None (default)
        if enabled == set(all_choices):
            if det_opt.key in pconf:
                del pconf[det_opt.key]
        else:
            pconf[det_opt.key] = sorted(enabled)

        self._mark_dirty()
        self._render_plugin_panel(plugin_name)

    def _edit_plugin_option(self, rest: str) -> None:
        """Edit a plugin option. rest is 'plugin_name::option_key'."""
        parts = rest.split("::", 1)
        if len(parts) != 2:
            return
        plugin_name, option_key = parts

        if (
            plugin_name not in self._plugin_schemas
            or (plugin_name, option_key) in TRUSTED_LAYER_ONLY_OPTIONS
        ):
            return

        schema = self._plugin_schemas[plugin_name]
        opt = next(o for o in schema if o.key == option_key)
        pconf = self.config.plugin_configs.setdefault(plugin_name, {})
        current_val = pconf.get(opt.key, opt.default)

        if opt.type == "bool":
            pconf[opt.key] = not current_val
            # If back to default, remove from config
            if pconf[opt.key] == opt.default:
                del pconf[opt.key]
            self._mark_dirty()
            self._render_plugin_panel(plugin_name)
        elif opt.type == "str":
            if opt.choices:
                # Cycle through choices
                choices = opt.choices
                idx = choices.index(current_val) if current_val in choices else -1
                new_val = choices[(idx + 1) % len(choices)]
                if new_val == opt.default:
                    if opt.key in pconf:
                        del pconf[opt.key]
                else:
                    pconf[opt.key] = new_val
                self._mark_dirty()
                self._render_plugin_panel(plugin_name)
            else:
                self._edit_string_value(
                    opt.key,
                    str(current_val) if current_val else "",
                    lambda v, pn=plugin_name, o=opt: self._on_plugin_string_edited(pn, o, v),
                )
        elif opt.type == "int":
            self._edit_int_value(
                opt.key,
                current_val,
                min_val=opt.min,
                max_val=opt.max,
                callback=lambda v, pn=plugin_name, o=opt: self._on_plugin_number_edited(pn, o, v),
            )
        elif opt.type == "float":
            self._edit_float_value(
                opt.key,
                current_val,
                min_val=opt.min,
                max_val=opt.max,
                callback=lambda v, pn=plugin_name, o=opt: self._on_plugin_number_edited(pn, o, v),
            )
        elif opt.type == "list[str]":
            # Special case: ``presidio_pii.technical_terms`` is the one field
            # with non-empty shipped defaults *and* additive merge across
            # config layers. Render it through the three-section provenance
            # editor so users do not confuse shipped/org entries with their
            # own additions.
            if (plugin_name, option_key) == ("presidio_pii", "technical_terms"):
                self._edit_provenance_list_value(
                    plugin_name,
                    opt,
                    current_val if isinstance(current_val, list) else [],
                )
            else:
                self._edit_list_value(
                    opt.key,
                    current_val if isinstance(current_val, list) else [],
                    lambda v, pn=plugin_name, o=opt: self._on_plugin_list_edited(pn, o, v),
                )
        elif opt.type == "detectors":
            # Handled by _toggle_detector via individual checkbox items
            pass

    # -----------------------------------------------------------------------
    # Inline editing helpers
    # -----------------------------------------------------------------------

    def _edit_float_value(
        self,
        label: str,
        current: float,
        *,
        min_val: float | int | None = None,
        max_val: float | int | None = None,
        callback: Any,
    ) -> None:
        """Open an inline input for editing a float value."""
        self._remove_inline_edit()
        panel = self.query_one("#settings-panel", VerticalScroll)
        # Mount a temporary input widget
        inp = Input(
            value=str(current),
            placeholder=f"{label} ({min_val}-{max_val})" if min_val is not None else label,
            id="inline-edit-input",
        )
        error_label = Label("", id="inline-edit-error", classes="settings-error")
        panel.mount(inp, error_label)
        inp.focus()

        # Store callback info for on_input_submitted
        self._inline_edit_callback = callback
        self._inline_edit_type = "float"
        self._inline_edit_min = min_val
        self._inline_edit_max = max_val

    def _edit_int_value(
        self,
        label: str,
        current: int | float | None,
        *,
        min_val: float | int | None = None,
        max_val: float | int | None = None,
        callback: Any,
    ) -> None:
        """Open an inline input for editing an int value."""
        self._remove_inline_edit()
        panel = self.query_one("#settings-panel", VerticalScroll)
        inp = Input(
            value=str(int(current)) if current is not None else "",
            placeholder=label,
            id="inline-edit-input",
        )
        error_label = Label("", id="inline-edit-error", classes="settings-error")
        panel.mount(inp, error_label)
        inp.focus()

        self._inline_edit_callback = callback
        self._inline_edit_type = "int"
        self._inline_edit_min = min_val
        self._inline_edit_max = max_val

    def _edit_string_value(
        self,
        label: str,
        current: str,
        callback: Any,
    ) -> None:
        """Open an inline input for editing a string value."""
        self._remove_inline_edit()
        panel = self.query_one("#settings-panel", VerticalScroll)
        inp = Input(value=current, placeholder=label, id="inline-edit-input")
        panel.mount(inp)
        inp.focus()

        self._inline_edit_callback = callback
        self._inline_edit_type = "str"
        self._inline_edit_min = None
        self._inline_edit_max = None

    def _edit_list_value(
        self,
        title: str,
        current: list[str],
        callback: Any,
    ) -> None:
        """Open the list editor modal."""

        def _on_result(result: list[str] | None) -> None:
            if result is not None:
                callback(result)

        self.app.push_screen(ListEditorModal(title, list(current)), callback=_on_result)

    def _edit_provenance_list_value(
        self,
        plugin_name: str,
        opt: ConfigOption,
        current: list[str],
    ) -> None:
        """Open the three-section provenance editor.

        Splits the flat merged list into shipped / org / repo buckets using
        ``ZeppelinConfig.list_field_provenance``, then opens
        ``ProvenanceListEditorModal``. On confirm, the modal returns the
        edited repo layer only — shipped and org entries never round-trip
        through this editor.
        """
        provenance = self.config.list_field_provenance.get((plugin_name, opt.key), {})

        shipped: list[str] = []
        org: list[str] = []
        repo: list[str] = []
        for term in current:
            layer = provenance.get(term, "repo")
            if layer == "shipped":
                shipped.append(term)
            elif layer == "org":
                org.append(term)
            else:
                repo.append(term)

        # Also surface shipped defaults that are not in the current merged
        # list (e.g. removed via ``technical_terms_exclude``) so the user
        # can still see what the shipped defaults are. Same for org.
        for term, layer in provenance.items():
            if term in current:
                continue
            if layer == "shipped" and term not in shipped:
                shipped.append(term)
            elif layer == "org" and term not in org:
                org.append(term)

        def _on_result(result: list[str] | None) -> None:
            if result is not None:
                self._on_plugin_list_edited(plugin_name, opt, result)

        self.app.push_screen(
            ProvenanceListEditorModal(
                shipped=shipped,
                org=org,
                repo=repo,
                title=f"Edit {opt.key}",
            ),
            callback=_on_result,
        )

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle Enter in an inline edit input."""
        if event.input.id != "inline-edit-input":
            return

        value_str = event.input.value.strip()
        edit_type = getattr(self, "_inline_edit_type", None)
        callback = getattr(self, "_inline_edit_callback", None)

        if edit_type == "float":
            try:
                val = float(value_str)
            except ValueError:
                self._show_inline_error("Must be a number")
                return
            min_v = self._inline_edit_min
            max_v = self._inline_edit_max
            if min_v is not None and val < float(min_v):
                self._show_inline_error(f"Must be >= {min_v}")
                return
            if max_v is not None and val > float(max_v):
                self._show_inline_error(f"Must be <= {max_v}")
                return
            self._remove_inline_edit()
            if callback:
                callback(val)
        elif edit_type == "int":
            if value_str == "":
                # Empty means None (revert to default)
                self._remove_inline_edit()
                if callback:
                    callback(None)
                return
            try:
                val = int(value_str)
            except ValueError:
                self._show_inline_error("Must be an integer")
                return
            min_v = self._inline_edit_min
            max_v = self._inline_edit_max
            if min_v is not None and val < int(min_v):
                self._show_inline_error(f"Must be >= {int(min_v)}")
                return
            if max_v is not None and val > int(max_v):
                self._show_inline_error(f"Must be <= {int(max_v)}")
                return
            self._remove_inline_edit()
            if callback:
                callback(val)
        elif edit_type == "str":
            self._remove_inline_edit()
            if callback:
                callback(value_str)

    def _show_inline_error(self, message: str) -> None:
        """Show an error message below the inline edit input."""
        from textual.css.query import NoMatches

        try:
            error = self.query_one("#inline-edit-error", Label)
            error.update(f"[red]{message}[/red]")
        except NoMatches:
            pass

    def _remove_inline_edit(self) -> None:
        """Remove the inline edit input and error label."""
        for widget in self.query("#inline-edit-input"):
            widget.remove()
        for widget in self.query("#inline-edit-error"):
            widget.remove()
        self._inline_edit_callback = None
        self._inline_edit_type = None

    def on_key(self, event) -> None:
        """Handle Escape to cancel inline edit, and Space for toggles."""
        if event.key == "escape":
            # If inline edit is open, cancel it
            inline_inputs = list(self.query("#inline-edit-input"))
            if inline_inputs:
                self._remove_inline_edit()
                event.stop()
                event.prevent_default()
                return
            # Otherwise handled by BINDINGS

        if event.key == "space" and not self._focus_on_tree:
            # Space toggles in global settings and plugin panels
            item_id = self._get_focused_list_item_name()
            if item_id:
                if item_id.startswith("gs-global_"):
                    setting_key = item_id.removeprefix("gs-")
                    if setting_key in (
                        "global_scan_history",
                        "global_use_default_excludes",
                        "global_cache",
                    ) or setting_key.startswith("global_context_"):
                        self._edit_global_setting(setting_key)
                        event.stop()
                        event.prevent_default()
                elif item_id.startswith("pt::"):
                    plugin_name = item_id.removeprefix("pt::")
                    self._toggle_plugin(plugin_name)
                    event.stop()
                    event.prevent_default()
                elif item_id.startswith("pp-enable::"):
                    plugin_name = item_id.removeprefix("pp-enable::")
                    self._toggle_plugin(plugin_name)
                    event.stop()
                    event.prevent_default()
                elif item_id.startswith("pp-det::"):
                    rest = item_id.removeprefix("pp-det::")
                    self._toggle_detector(rest)
                    event.stop()
                    event.prevent_default()
                elif item_id.startswith("pp::"):
                    # Check if it's a bool option
                    parts = item_id.removeprefix("pp::").split("::", 1)
                    if len(parts) == 2:
                        pname, opt_key = parts
                        schema = self._plugin_schemas.get(pname, [])
                        for opt in schema:
                            if opt.key == opt_key and opt.type == "bool":
                                pconf = self.config.plugin_configs.setdefault(pname, {})
                                current = pconf.get(opt.key, opt.default)
                                pconf[opt.key] = not current
                                if pconf[opt.key] == opt.default:
                                    del pconf[opt.key]
                                self._mark_dirty()
                                self._render_plugin_panel(pname)
                                event.stop()
                                event.prevent_default()
                                return

        # "a" = select all detectors, "n" = select none
        if event.key in ("a", "n") and self._on_detectors_panel():
            plugin_name = self._selected_node.removeprefix("plugin:")
            schema = self._plugin_schemas.get(plugin_name, [])
            det_opt = next((o for o in schema if o.type == "detectors"), None)
            if det_opt is not None:
                pconf = self.config.plugin_configs.setdefault(plugin_name, {})
                if event.key == "a":
                    # Select all: revert to None default (all enabled)
                    pconf.pop(det_opt.key, None)
                else:
                    # Select none: explicit empty list
                    pconf[det_opt.key] = []
                self._mark_dirty()
                self._render_plugin_panel(plugin_name)
                event.stop()
                event.prevent_default()

    def _get_focused_list_item_name(self) -> str | None:
        """Get the name of the currently highlighted ListView item."""
        for lv in self.query(ListView):
            if lv.has_focus or any(child.has_focus for child in lv.walk_children()):
                idx = lv.index
                if idx is not None and idx < len(lv.children):
                    child = lv.children[idx]
                    return child.name
        return None

    # -----------------------------------------------------------------------
    # Edit callbacks
    # -----------------------------------------------------------------------

    def _on_threshold_edited(self, field_name: str, value: float) -> None:
        setattr(self.config.thresholds, field_name, value)
        self._mark_dirty()
        self._render_global_panel()

    def _on_exclude_paths_edited(self, value: list[str]) -> None:
        self.config.exclude_paths = value
        self._mark_dirty()
        self._render_global_panel()

    def _on_plugin_string_edited(self, plugin_name: str, opt: ConfigOption, value: str) -> None:
        pconf = self.config.plugin_configs.setdefault(plugin_name, {})
        if value == opt.default:
            pconf.pop(opt.key, None)
        else:
            pconf[opt.key] = value
        self._mark_dirty()
        self._render_plugin_panel(plugin_name)

    def _on_plugin_number_edited(
        self, plugin_name: str, opt: ConfigOption, value: int | float
    ) -> None:
        pconf = self.config.plugin_configs.setdefault(plugin_name, {})
        if _is_default_value(value, opt.default):
            pconf.pop(opt.key, None)
        else:
            pconf[opt.key] = value
        self._mark_dirty()
        self._render_plugin_panel(plugin_name)

    def _on_plugin_list_edited(
        self, plugin_name: str, opt: ConfigOption, value: list[str]
    ) -> None:
        pconf = self.config.plugin_configs.setdefault(plugin_name, {})

        # Special case: the provenance editor returns only the repo layer
        # for ``presidio_pii.technical_terms``. Write it back verbatim (not
        # compared to ``opt.default`` — the default is the shipped list and
        # the repo layer is expected to be different) and update the
        # provenance stamps in-place.
        if (plugin_name, opt.key) == ("presidio_pii", "technical_terms"):
            provenance = self.config.list_field_provenance.setdefault((plugin_name, opt.key), {})
            # 1. Drop stale repo stamps for terms the user removed.
            for term in list(provenance):
                if provenance[term] == "repo" and term not in value:
                    del provenance[term]
            # 2. Stamp any new repo entries; shipped/org stamps are kept.
            for term in value:
                if term not in provenance:
                    provenance[term] = "repo"

            # Repo-only list is written as the TOML value. If empty, drop
            # the key entirely (diffing against the shipped default is not
            # meaningful here because we store repo-only, not merged).
            if value:
                pconf[opt.key] = list(value)
            else:
                pconf.pop(opt.key, None)

            self._mark_dirty()
            self._render_plugin_panel(plugin_name)
            return

        if _is_default_value(value, opt.default):
            pconf.pop(opt.key, None)
        else:
            pconf[opt.key] = value
        self._mark_dirty()
        self._render_plugin_panel(plugin_name)

    # -----------------------------------------------------------------------
    # Dirty tracking
    # -----------------------------------------------------------------------

    def _mark_dirty(self) -> None:
        """Mark the config as having unsaved changes."""
        if self._dirty:
            return
        self._dirty = True
        # Flip the Footer from "Save" to "Save*" via check_action.
        self.refresh_bindings()

    # -----------------------------------------------------------------------
    # Dynamic footer visibility (check_action)
    # -----------------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Filter footer bindings on dirty state.

        Returns:
            ``True``  -- the binding is visible and enabled.
            ``False`` -- the binding is hidden (filtered out of the footer
                         and the active key map).
            ``None``  -- the binding is visible but greyed out.
        """
        # Save / Save*: exactly one of the two save bindings is visible
        # at any time. The other is filtered out so the footer never
        # shows a duplicate "s" entry, and the dirty asterisk lives in
        # the binding's own description instead of mutating a widget.
        if action == "save":
            return not self._dirty
        if action == "save_dirty":
            return self._dirty

        # Everything else (escape, q, switch_panel, ...) is always on.
        return True

    def action_save_dirty(self) -> None:
        """Alias of action_save for the dirty-state binding."""
        self.action_save()

    # -----------------------------------------------------------------------
    # Save
    # -----------------------------------------------------------------------

    def action_save(self) -> None:
        """Save configuration to .zeppelin.toml."""
        try:
            import tomli_w
        except ImportError:
            self.notify(
                'tomli-w is required for saving. Install with: pip install "zeppelin[tui]"',
                severity="error",
            )
            return

        # Validate thresholds before saving
        try:
            self.config.thresholds.validate()
        except Exception as exc:
            self.notify(f"Invalid thresholds: {exc}", severity="error")
            return

        toml_path = self.scan_path / ".zeppelin.toml"

        # Read the repository file as it is on disk now. If it cannot be
        # parsed (for example it was hand-edited during this session), refuse
        # to save: treating it as empty would overwrite its content.
        existing: dict[str, Any] = {}
        if toml_path.is_file():
            try:
                with open(toml_path, "rb") as f:
                    existing = tomllib.load(f)
            except (OSError, ValueError) as exc:
                # ValueError covers TOMLDecodeError and UnicodeDecodeError.
                self.notify(
                    f"Not saved: {toml_path.name} could not be read ({exc}). "
                    "Fix the file, then save again.",
                    severity="error",
                )
                return

        # What the repository inherits (defaults plus the org layer this
        # session was launched with); only the difference is written.
        org_config_dir = getattr(self.app, "_org_config_dir", None)
        try:
            inherited = load_inherited_config(org_config_dir)
        except ZeppelinConfigError as exc:
            self.notify(f"Not saved: {exc}", severity="error")
            return

        managed = _config_to_toml_dict(
            self.config, self._plugin_schemas, inherited=inherited, existing=existing
        )
        toml_dict = _order_like(
            _merge_into_existing(existing, managed, self._plugin_schemas), existing
        )

        try:
            # Serialise before touching the file, and replace it atomically, so
            # a failure can never leave a truncated or partial file behind.
            _write_settings_file(toml_path, tomli_w.dumps(toml_dict).encode("utf-8"))
        except Exception as exc:
            self.notify(f"Failed to save: {exc}", severity="error")
            return

        removed = _removed_repo_overrides(existing, toml_dict)
        added_inherited = _inherited_additions(
            self.config, self._original_config, inherited, existing
        )
        uncleared, from_shorthand = _uncleared_inherited_entries(self.config, inherited, existing)
        self._dirty = False
        self._original_config = copy.deepcopy(self.config)
        # Flip the Footer back from "Save*" to "Save".
        self.refresh_bindings()
        self._notify_saved(
            toml_path.name,
            removed=removed,
            has_org=_has_org_layer(org_config_dir),
            added_inherited=added_inherited,
            uncleared=uncleared,
            from_shorthand=from_shorthand,
        )

        # Update the app's config so re-scans use the new settings. The
        # Zeppelin app re-applies its command-line overrides on top, so they
        # stay in force for the session without ever being saved.
        set_file_config = getattr(self.app, "set_file_config", None)
        if set_file_config is not None:
            set_file_config(copy.deepcopy(self.config))
        elif getattr(self.app, "config", None) is not None:
            self.app.config = copy.deepcopy(self.config)  # type: ignore[attr-defined]

    def _notify_saved(
        self,
        file_name: str,
        *,
        removed: list[str],
        has_org: bool,
        added_inherited: list[str],
        uncleared: list[str],
        from_shorthand: list[str],
    ) -> None:
        """Report a completed save as ONE notification, one line per kind of detail.

        Separate toasts stack, and on a small terminal the oldest scroll out
        of view, so the details go into the "Saved" notification itself. It is
        a warning when the save removed a key or left an entry that still
        applies, shown longer than the default when it has details, and has
        markup off because it carries user values (an entry such as ``[a]``
        must show literally).
        """
        lines = [f"Saved to {file_name}"]
        warn = False
        if removed:
            warn = True
            if has_org:
                tail = (
                    "They now use the inherited value, from the org configuration "
                    "loaded in this session or the built-in defaults."
                )
            else:
                tail = (
                    "They now use the inherited value. This session loaded no org "
                    "configuration, so here that is the built-in default; an org "
                    "configuration used elsewhere (for example in CI) may set a "
                    "different value."
                )
            lines.append(f"Removed from {file_name}: {', '.join(removed)}. {tail}")
        if added_inherited:
            lines.append(
                f"Not added to {file_name}, already inherited and still applied: "
                + ", ".join(added_inherited)
            )
        if uncleared:
            warn = True
            lines.append(
                "Inherited list entries cannot be removed from the repository file "
                "and still apply after reload: " + ", ".join(uncleared)
            )
        if from_shorthand:
            warn = True
            lines.append(
                f"Still listed under the top-level false_positive_hints key in "
                f"{file_name}, so they still apply after reload; remove them "
                "there: " + ", ".join(from_shorthand)
            )
        if len(lines) == 1:
            self.notify(lines[0])
            return
        self.notify(
            "\n".join(lines),
            severity="warning" if warn else "information",
            timeout=_SAVE_DETAIL_TIMEOUT,
            markup=False,
        )

    # -----------------------------------------------------------------------
    # Back / quit
    # -----------------------------------------------------------------------

    def action_go_back(self) -> None:
        """Go back to main menu, prompting if unsaved changes exist."""
        if self._dirty:
            self.app.push_screen(
                DiscardConfirmModal(),
                callback=self._on_discard_result,
            )
        else:
            self.app.pop_screen()

    def _on_discard_result(self, discard: bool) -> None:
        if discard:
            self.config = copy.deepcopy(self._original_config)
            self._dirty = False
            self.app.pop_screen()

    def action_quit_app(self) -> None:
        """Quit the app, prompting if unsaved changes exist."""
        if self._dirty:
            self.app.push_screen(
                DiscardConfirmModal(),
                callback=self._on_quit_discard_result,
            )
        else:
            self.app.exit()

    def _on_quit_discard_result(self, discard: bool) -> None:
        if discard:
            self.app.exit()
