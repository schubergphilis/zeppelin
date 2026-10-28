"""Tests for the plugin registry and auto-discovery.

Spec: openspec/specs/shared-plugin-system/spec.md
"""

import importlib
import logging
from dataclasses import FrozenInstanceError
from typing import Any, ClassVar
from unittest.mock import patch

import pytest

from zeppelin.models import Category, Finding, ScanContext
from zeppelin.plugins.base import (
    ConfigOption,
    PluginRegistry,
    ScannerPlugin,
    discover_plugins,
    registry,
)


class _DummyPlugin:
    """Minimal plugin for registry tests."""

    name = "dummy"
    version = "0.0.1"
    categories: ClassVar[list[Category]] = [Category.PII]

    def scan(self, context: ScanContext) -> list[Finding]:
        return []

    def configure(self, config: dict[str, Any]) -> None:
        pass


class _AnotherPlugin:
    name = "another"
    version = "0.0.1"
    categories: ClassVar[list[Category]] = [Category.SECRET]

    def scan(self, context: ScanContext) -> list[Finding]:
        return []

    def configure(self, config: dict[str, Any]) -> None:
        pass


class _PluginWithSchema:
    """Plugin that implements config_schema."""

    name = "with_schema"
    version = "1.0.0"
    categories: ClassVar[list[Category]] = [Category.PII]

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="threshold",
                type="float",
                default=0.8,
                description="Detection threshold",
                min=0.0,
                max=1.0,
            ),
        ]

    def scan(self, context: ScanContext) -> list[Finding]:
        return []

    def configure(self, config: dict[str, Any]) -> None:
        pass


class _NoCachePlugin:
    """Plugin that opts out of caching."""

    name = "no_cache"
    version = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False

    def scan(self, context: ScanContext) -> list[Finding]:
        return []

    def configure(self, config: dict[str, Any]) -> None:
        pass


# --- Requirement: scanner-plugin-protocol ---


class TestScannerPluginProtocol:
    """Spec: scanner-plugin-protocol — runtime-checkable structural protocol."""

    def test_conforming_class_is_recognized(self):
        """Conforming class is recognized as a plugin via isinstance."""
        assert isinstance(_DummyPlugin(), ScannerPlugin)

    def test_missing_scan_method_not_recognized(self):
        """Class without scan method is NOT a plugin."""

        class NoScan:
            name = "noscan"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

            def configure(self, config: dict[str, Any]) -> None:
                pass

        assert not isinstance(NoScan(), ScannerPlugin)

    def test_missing_configure_method_not_recognized(self):
        """Class without configure method is NOT a plugin."""

        class NoConfigure:
            name = "noconf"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

            def scan(self, context: ScanContext) -> list[Finding]:
                return []

        assert not isinstance(NoConfigure(), ScannerPlugin)

    def test_missing_name_attribute_not_recognized(self):
        """Class without name attribute is NOT a plugin."""

        class NoName:
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

            def scan(self, context: ScanContext) -> list[Finding]:
                return []

            def configure(self, config: dict[str, Any]) -> None:
                pass

        assert not isinstance(NoName(), ScannerPlugin)


# --- Requirement: plugin-registry-register ---


class TestPluginRegistryRegister:
    """Spec: plugin-registry-register."""

    def test_register_reads_class_name(self):
        """Register reads name from class attribute, not instance."""
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        assert "dummy" in reg.available

    def test_register_as_decorator_returns_class_unchanged(self):
        """Decorator returns the class unchanged (not wrapped)."""
        reg = PluginRegistry()

        @reg.register
        class InlinePlugin:
            name = "inline"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

            def scan(self, context: ScanContext) -> list[Finding]:
                return []

            def configure(self, config: dict[str, Any]) -> None:
                pass

        assert "inline" in reg.available
        assert InlinePlugin.name == "inline"

    def test_register_default_enabled_false(self):
        """Plugin registered with default_enabled=False excluded from defaults."""
        reg = PluginRegistry()
        reg.register(_AnotherPlugin, default_enabled=False)
        assert "another" in reg.available
        assert "another" not in reg.default_names

    def test_register_default_enabled_true_is_default(self):
        """Plugin registered without specifying default_enabled is default."""
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        assert "dummy" in reg.default_names


# --- Requirement: plugin-registry-get ---


class TestPluginRegistryGet:
    """Spec: plugin-registry-get."""

    def test_get_returns_instance(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        plugin = reg.get("dummy")
        assert plugin is not None
        assert plugin.name == "dummy"

    def test_get_unknown_returns_none(self):
        reg = PluginRegistry()
        assert reg.get("nonexistent") is None

    def test_get_returns_distinct_instances(self):
        """Repeated get calls return distinct objects."""
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        a = reg.get("dummy")
        b = reg.get("dummy")
        assert a is not b


# --- Requirement: plugin-registry-get-all ---


class TestPluginRegistryGetAll:
    """Spec: plugin-registry-get-all."""

    def test_get_all_includes_default_and_non_default(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        reg.register(_AnotherPlugin, default_enabled=False)
        plugins = reg.get_all()
        names = {p.name for p in plugins}
        assert names == {"dummy", "another"}

    def test_get_all_empty_registry(self):
        reg = PluginRegistry()
        assert reg.get_all() == []


# --- Requirement: plugin-registry-get-default ---


class TestPluginRegistryGetDefault:
    """Spec: plugin-registry-get-default."""

    def test_get_default_excludes_non_default(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)  # default_enabled=True
        reg.register(_AnotherPlugin, default_enabled=False)
        plugins = reg.get_default()
        names = {p.name for p in plugins}
        assert names == {"dummy"}

    def test_get_default_all_non_default_returns_empty(self):
        reg = PluginRegistry()
        reg.register(_AnotherPlugin, default_enabled=False)
        assert reg.get_default() == []


# --- Requirement: plugin-registry-available ---


class TestPluginRegistryAvailable:
    """Spec: plugin-registry-available."""

    def test_available_includes_all(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        reg.register(_AnotherPlugin, default_enabled=False)
        assert sorted(reg.available) == ["another", "dummy"]

    def test_available_empty_registry(self):
        reg = PluginRegistry()
        assert reg.available == []


# --- Requirement: plugin-registry-default-names ---


class TestPluginRegistryDefaultNames:
    """Spec: plugin-registry-default-names."""

    def test_default_names_excludes_non_default(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        reg.register(_AnotherPlugin, default_enabled=False)
        assert reg.default_names == ["dummy"]

    def test_default_names_empty_registry(self):
        reg = PluginRegistry()
        assert reg.default_names == []


# --- Requirement: plugin-registry-metadata ---


class TestPluginRegistryMetadata:
    """Spec: plugin-registry-metadata."""

    def test_get_metadata_returns_class_attributes(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        meta = reg.get_metadata("dummy")
        assert meta is not None
        assert meta["name"] == "dummy"
        assert meta["version"] == "0.0.1"
        assert meta["categories"] == [Category.PII]

    def test_get_metadata_unknown_returns_none(self):
        reg = PluginRegistry()
        assert reg.get_metadata("nonexistent") is None


# --- Requirement: plugin-registry-schema ---


class TestPluginRegistrySchema:
    """Spec: plugin-registry-schema."""

    def test_get_schema_with_config_schema(self):
        reg = PluginRegistry()
        reg.register(_PluginWithSchema)
        schema = reg.get_schema("with_schema")
        assert len(schema) == 1
        assert schema[0].key == "threshold"
        assert schema[0].type == "float"

    def test_get_schema_without_config_schema(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        assert reg.get_schema("dummy") == []

    def test_get_schema_unknown_plugin(self):
        reg = PluginRegistry()
        assert reg.get_schema("nonexistent") == []


# --- Requirement: plugin-registry-is-default-enabled ---


class TestPluginRegistryIsDefaultEnabled:
    """Spec: plugin-registry-is-default-enabled."""

    def test_is_default_enabled_true(self):
        reg = PluginRegistry()
        reg.register(_DummyPlugin)
        assert reg.is_default_enabled("dummy") is True

    def test_is_default_enabled_false(self):
        reg = PluginRegistry()
        reg.register(_AnotherPlugin, default_enabled=False)
        assert reg.is_default_enabled("another") is False

    def test_is_default_enabled_unknown(self):
        reg = PluginRegistry()
        assert reg.is_default_enabled("nonexistent") is False


# --- Requirement: auto-discovery ---


class TestAutoDiscovery:
    """Spec: auto-discovery — discovers and registers plugin modules."""

    def test_discover_plugins_registers_test_plugin(self):
        """Auto-discovery finds and registers the test_plugin module."""
        discover_plugins()
        assert "test_plugin" in registry.available

    def test_test_plugin_is_not_default_enabled(self):
        """test_plugin is registered but not in the default set."""
        discover_plugins()
        assert "test_plugin" in registry.available
        assert "test_plugin" not in registry.default_names


class TestDiscoverPluginsErrorHandling:
    """Spec: auto-discovery — broken modules are handled gracefully."""

    def _make_import_side_effect(self, broken_modname: str):
        """Return an import_module side-effect that raises ImportError for one module."""
        real_import = importlib.import_module

        def _side_effect(name: str, *args, **kwargs):
            if name == f"zeppelin.plugins.{broken_modname}":
                raise ImportError(f"Simulated broken import for {broken_modname!r}")
            return real_import(name, *args, **kwargs)

        return _side_effect

    def test_broken_plugin_is_skipped(self):
        """discover_plugins does not raise when a plugin module fails to import."""
        side_effect = self._make_import_side_effect("regex_pii")

        with patch("importlib.import_module", side_effect=side_effect):
            discover_plugins()

    def test_broken_plugin_logs_warning(self, caplog):
        """discover_plugins emits a WARNING (with exc_info) for a broken module."""
        side_effect = self._make_import_side_effect("regex_pii")

        with (
            patch("importlib.import_module", side_effect=side_effect),
            caplog.at_level(logging.WARNING, logger="zeppelin.plugins.base"),
        ):
            discover_plugins()

        warning_records = [
            r for r in caplog.records if r.levelno == logging.WARNING and "regex_pii" in r.message
        ]
        assert warning_records, "Expected a WARNING log mentioning the broken module"
        assert warning_records[0].exc_info is not None, (
            "WARNING record should include exc_info for debuggability"
        )

    def test_working_plugins_still_load_when_one_is_broken(self):
        """A broken module does not prevent other plugin modules from loading."""
        import sys

        good_module = "zeppelin.plugins.gitleaks"
        broken_module = "zeppelin.plugins.regex_pii"

        saved_good = sys.modules.pop(good_module, None)
        saved_broken = sys.modules.pop(broken_module, None)

        real_import = importlib.import_module

        def _side_effect(name: str, *args, **kwargs):
            if name == broken_module:
                raise ImportError("Simulated failure")
            return real_import(name, *args, **kwargs)

        try:
            with patch("importlib.import_module", side_effect=_side_effect):
                discover_plugins()

            assert "gitleaks" in registry.available, (
                "gitleaks plugin should load even though regex_pii is broken"
            )
        finally:
            if saved_good is not None:
                sys.modules[good_module] = saved_good
            if saved_broken is not None:
                sys.modules[broken_module] = saved_broken


# --- Requirement: plugin-registry-unregistered-modules ---


class TestUnregisteredModules:
    """Spec: plugin-registry-unregistered-modules.

    A module that failed to import is simulated by removing its registry entry,
    not by patching ``importlib.import_module``: ``registry`` is a process-wide
    singleton already populated by ``discover_plugins()`` at conftest import
    time, so patching the import afterwards cannot un-register a live plugin.
    Removing the entry reproduces the state that matters — the module is on
    disk, nothing registered under its name.
    """

    def test_empty_when_every_module_registers(self):
        """A healthy environment reports nothing unregistered."""
        discover_plugins()
        assert registry.unregistered_modules == set()

    def test_module_that_never_registered_is_reported(self):
        """The name of a module with no registered plugin appears in the diff."""
        discover_plugins()
        entry = registry._plugins.pop("regex_pii")
        try:
            assert "regex_pii" in registry.unregistered_modules
        finally:
            registry._plugins["regex_pii"] = entry

    def test_base_module_is_never_reported(self):
        """``base`` stays excluded even when the registry knows nothing."""
        discover_plugins()
        saved = dict(registry._plugins)
        registry._plugins.clear()
        try:
            unregistered = registry.unregistered_modules
            assert "base" not in unregistered
            assert "regex_pii" in unregistered, "expected real plugin modules to be reported"
        finally:
            registry._plugins.clear()
            registry._plugins.update(saved)


# --- Requirement: config-option-dataclass ---


class TestConfigOption:
    """Spec: config-option-dataclass."""

    def test_all_fields(self):
        opt = ConfigOption(
            key="threshold",
            type="float",
            default=0.8,
            description="Detection threshold",
            min=0.0,
            max=1.0,
            choices=["low", "high"],
            section="advanced",
        )
        assert opt.key == "threshold"
        assert opt.type == "float"
        assert opt.default == 0.8
        assert opt.description == "Detection threshold"
        assert opt.min == 0.0
        assert opt.max == 1.0
        assert opt.choices == ["low", "high"]
        assert opt.section == "advanced"

    def test_defaults(self):
        opt = ConfigOption(
            key="name",
            type="str",
            default="",
            description="A name",
        )
        assert opt.min is None
        assert opt.max is None
        assert opt.choices is None
        assert opt.section == ""

    def test_immutable(self):
        opt = ConfigOption(
            key="x",
            type="int",
            default=0,
            description="test",
        )
        with pytest.raises(FrozenInstanceError):
            opt.key = "y"  # type: ignore[misc]


# --- Requirement: supports-cache-opt-out ---


class TestSupportsCacheOptOut:
    """Spec: supports-cache-opt-out."""

    def test_plugin_without_supports_cache_defaults_to_true(self):
        plugin = _DummyPlugin()
        assert getattr(plugin, "supports_cache", True) is True

    def test_plugin_with_supports_cache_false(self):
        plugin = _NoCachePlugin()
        assert getattr(plugin, "supports_cache", True) is False


# --- Requirement: global-registry ---


class TestGlobalRegistry:
    """Spec: global-registry — singleton used by auto-discovery and pipeline."""

    def test_global_registry_is_plugin_registry_instance(self):
        assert isinstance(registry, PluginRegistry)

    def test_plugins_register_with_global_registry_on_import(self):
        """test_plugin registers with the global registry at import time."""
        discover_plugins()
        assert "test_plugin" in registry.available
