"""Plugin interface and registry for Zeppelin.

Every scanner plugin — internal or external wrapper — implements the
ScannerPlugin protocol. The registry provides discovery and instantiation.
"""

import importlib
import logging
import pkgutil
from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

from zeppelin.models import Category, Finding, ScanContext

logger = logging.getLogger(__name__)

# Modules inside the plugins package that are infrastructure, not detectors.
# Shared by auto-discovery and the unregistered-module diff so a future helper
# module only has to be excluded in one place.
_NON_PLUGIN_MODULES = frozenset({"base"})


class FatalPluginError(Exception):
    """Base class for plugin failures that MUST abort the scan.

    A fatal plugin error carries the failing plugin's ``plugin_name`` and a
    human-readable message suitable for direct display to an end user. The
    scanner re-raises any ``FatalPluginError`` out of ``Scanner.scan()`` (rather
    than swallowing it like a per-file runtime error); the CLI and TUI catch it
    and render ``plugin_name``.

    Two concrete failure modes exist — see ``PluginInitError`` (cannot start)
    and ``PluginExecutionError`` (started but could not complete). Both share
    the strict-init contract: a plugin that did not actually run MUST raise the
    appropriate fatal error rather than degrade to empty results. Returning
    ``[]`` from a plugin that did not run is a contract violation (it silently
    poisons the scan cache).
    """

    def __init__(self, plugin_name: str, message: str) -> None:
        self.plugin_name = plugin_name
        super().__init__(message)


class PluginInitError(FatalPluginError):
    """A configured plugin cannot start.

    Raised by plugins that cannot proceed (missing models, broken NLP engine,
    spaCy auto-download failure, missing external binary, unimportable
    dependency, etc.). The CLI handles this at the top level and translates it
    into a non-zero exit; an init failure must not be silently skipped, since
    that would leave the user unaware that a configured detector did not run.

    This is the strict-init contract for the plugin system: a plugin unable to
    initialize MUST raise ``PluginInitError`` rather than degrade to empty
    results. Returning ``[]`` from a plugin that did not actually run is a
    contract violation (it silently poisons the scan cache).
    """


class PluginExecutionError(FatalPluginError):
    """A configured plugin started but could not complete.

    Raised when a detector began work but failed to produce a valid result —
    an external process timed out, exited with an error status, or crashed.
    Like ``PluginInitError`` this is fatal: returning an empty findings list
    from a plugin that did not actually finish is a contract violation (the
    scanner cannot tell "failed and returned nothing" from "ran and found
    nothing", so the empty result would be cached as valid).
    """


@dataclass(frozen=True, slots=True)
class ConfigOption:
    """Metadata for a single configurable plugin option.

    Used by plugins that implement the optional ``config_schema()``
    classmethod.  The TUI settings screen renders options dynamically
    from these descriptors without hard-coding knowledge of any plugin.
    """

    key: str  # TOML key name (e.g., "max_file_size")
    type: Literal["str", "int", "float", "bool", "list[str]", "detectors"]
    default: Any  # Default value when not configured
    description: str  # One-line human-readable description
    min: float | int | None = None  # Minimum (inclusive) for int/float
    max: float | int | None = None  # Maximum (inclusive) for int/float
    choices: list[str] | None = None  # Valid values for str/detectors fields
    section: str = ""  # Grouping label (reserved for future use)


@runtime_checkable
class ScannerPlugin(Protocol):
    """Protocol that all scanner plugins must satisfy.

    Plugins are free to use any implementation approach (class, wrapper,
    etc.) as long as they expose these attributes and methods.

    Optional attributes (NOT part of the Protocol — do not add here):
        supports_cache: bool
            Defaults to True if absent. Set to False on plugins that
            cannot be cached per-file (e.g., wrapper plugins that invoke
            an external CLI against the whole repo root). The scanner
            checks this via ``getattr(plugin, 'supports_cache', True)``.
        config_schema: classmethod -> list[ConfigOption]
            Declares the plugin's configurable options for the TUI
            settings screen. Checked via ``getattr`` on the class.
            Plugins without it show only an enable/disable toggle.
            All plugins should implement this — see CLAUDE.md.
        public_metadata_keys: frozenset[str]
            The ``Finding.metadata`` keys this plugin allows reports to print.
            Defaults to empty if absent: every value the plugin stores in
            ``metadata`` is then replaced by ``[redacted]`` in every output.
            List a key only when its value can never be, or contain, a
            credential or personal data taken from the scanned content — a
            flag, a score, a classification. Never the raw match or the text
            around it, and never a host on a credential finding: the host is
            a finding of its own. See ``zeppelin.redaction``.
    """

    name: str  # Unique plugin identifier (e.g., "regex_pii", "gitleaks")
    version: str  # Semver string (e.g., "0.1.0")
    categories: list[Category]  # What this plugin detects

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan the given context and return findings.

        Internal plugins iterate over ``context.files`` and read content.
        Wrapper plugins invoke an external CLI against ``context.root``.

        Must not raise on expected conditions (missing external tool, empty
        file list, etc.) — return an empty list instead. Unexpected errors
        should propagate so the pipeline can report them.
        """
        ...

    def configure(self, config: dict[str, Any]) -> None:
        """Apply plugin-specific configuration from ``.zeppelin.toml``.

        Called once before ``scan()``. The ``config`` dict contains only
        this plugin's section, e.g. for ``[plugins.gitleaks]`` the plugin
        receives ``{"extra_rules": "custom.toml"}``.
        """
        ...


class PluginRegistry:
    """Registry for discovering and instantiating scanner plugins.

    Plugins register themselves here. The scanner pipeline queries the
    registry for enabled plugins and instantiates them.
    """

    def __init__(self) -> None:
        self._plugins: dict[str, tuple[type[ScannerPlugin], bool]] = {}

    def register(
        self,
        plugin_cls: type[ScannerPlugin],
        *,
        default_enabled: bool = True,
    ) -> type[ScannerPlugin]:
        """Register a plugin class. Can be used as a decorator.

        Args:
            plugin_cls: The plugin class to register. Must have a ``name``
                class attribute.
            default_enabled: Whether the plugin is enabled when no explicit
                plugin list is configured. Defaults to True. Set to False
                for development/testing plugins.

        Usage::

            @registry.register
            class MyPlugin:
                name = "my_plugin"
                ...

            registry.register(TestPlugin, default_enabled=False)
        """
        self._plugins[plugin_cls.name] = (plugin_cls, default_enabled)
        return plugin_cls

    def get(self, name: str) -> ScannerPlugin | None:
        """Create a new instance of a registered plugin by name."""
        entry = self._plugins.get(name)
        if entry is None:
            return None
        return entry[0]()

    def get_all(self) -> list[ScannerPlugin]:
        """Create new instances of all registered plugins."""
        return [cls() for cls, _ in self._plugins.values()]

    def get_default(self) -> list[ScannerPlugin]:
        """Create new instances of all default-enabled plugins."""
        return [cls() for cls, default in self._plugins.values() if default]

    @property
    def available(self) -> list[str]:
        """Names of all registered plugins."""
        return list(self._plugins.keys())

    @property
    def default_names(self) -> list[str]:
        """Names of all default-enabled plugins."""
        return [name for name, (_, default) in self._plugins.items() if default]

    @property
    def unregistered_modules(self) -> set[str]:
        """Module names in the plugins package that never registered a plugin.

        A module whose import raised never reaches ``register()``, so it is
        invisible to every other accessor — the difference against
        ``available`` is the only way to see it at all. Callers get the module
        filename, which is the only name left once the class never loaded;
        every plugin's ``name`` matches its filename today.

        Recomputed per call (one directory walk) instead of cached, so it stays
        correct after a repeated ``discover_plugins()``.
        """
        return set(_plugin_module_names()) - set(self.available)

    def get_metadata(self, name: str) -> dict[str, Any] | None:
        """Get plugin class metadata without instantiating.

        Returns a dict with 'version', 'categories', and 'name', or None
        if the plugin is not registered.
        """
        entry = self._plugins.get(name)
        if entry is None:
            return None
        plugin_cls = entry[0]
        return {
            "name": getattr(plugin_cls, "name", name),
            "version": getattr(plugin_cls, "version", "?"),
            "categories": getattr(plugin_cls, "categories", []),
        }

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

    def option_schema(self, name: str) -> list[ConfigOption] | None:
        """Config schema for validating a plugin's options, or None if it cannot be checked.

        Unlike :meth:`get_schema`, tells "not registered" and "declares no
        ``config_schema()``" (None) apart from "declares no options" ([]).
        """
        entry = self._plugins.get(name)
        if entry is None or getattr(entry[0], "config_schema", None) is None:
            return None
        return entry[0].config_schema()

    def public_metadata_keys(self, name: str) -> frozenset[str]:
        """Metadata keys a plugin declares safe to print in reports.

        Returns an empty set for an unregistered plugin and for a plugin that
        declares nothing, so the default is that no plugin-supplied metadata
        value reaches an output. See ``zeppelin.redaction.public_metadata``.
        """
        entry = self._plugins.get(name)
        if entry is None:
            return frozenset()
        return frozenset(getattr(entry[0], "public_metadata_keys", ()))

    def is_default_enabled(self, name: str) -> bool:
        """Check if a plugin is default-enabled."""
        entry = self._plugins.get(name)
        return entry[1] if entry else False


# Global registry — plugins register on import
registry = PluginRegistry()


def _plugin_module_names() -> list[str]:
    """Names of the on-disk modules in the plugins package, excluding helpers."""
    # Imported lazily: zeppelin.plugins imports this module at package init.
    import zeppelin.plugins as plugins_pkg

    return [
        modname
        for _importer, modname, _ispkg in pkgutil.iter_modules(plugins_pkg.__path__)
        if modname not in _NON_PLUGIN_MODULES
    ]


def discover_plugins() -> None:
    """Import all plugin modules to trigger registration.

    Scans the ``zeppelin.plugins`` package for Python modules (excluding
    ``base``) and imports each one. Plugins register themselves with the
    global registry as a side effect of import.

    Safe to call multiple times — re-importing an already-imported module
    is a no-op in Python.
    """
    for modname in _plugin_module_names():
        try:
            importlib.import_module(f"zeppelin.plugins.{modname}")
        except Exception:
            logger.warning("Failed to load plugin module %r, skipping", modname, exc_info=True)
