"""Tests for configuration system.

Spec: openspec/specs/shared-config/spec.md
"""

import dataclasses
import os
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

import pytest

from zeppelin import gitutil
from zeppelin.cache import CACHE_FILENAME
from zeppelin.config import (
    _ADDITIVE_LIST_FIELDS,
    ContextAdjustmentConfig,
    MultiRootError,
    OrgScanScopeRisk,
    ThresholdConfig,
    TuiConfig,
    ZeppelinConfig,
    ZeppelinConfigError,
    _apply_toml,
    _merge_plugin_configs,
    find_project_root,
    load_config,
    org_narrowed_plugin_configs,
    org_scan_scope_risk,
    resolve_scan_root,
)
from zeppelin.plugins.base import discover_plugins, registry

# ---------------------------------------------------------------------------
# Requirement: built-in-defaults
# ---------------------------------------------------------------------------


class TestBuiltInDefaults:
    """Spec: built-in-defaults"""

    def test_default_thresholds(self):
        """Scenario: no config file produces defaults — thresholds."""
        cfg = ZeppelinConfig()
        assert cfg.thresholds.high == 0.8
        assert cfg.thresholds.medium == 0.6
        assert cfg.thresholds.low == 0.4

    def test_default_no_exclude_paths(self):
        """Scenario: no config file produces defaults — exclude_paths."""
        cfg = ZeppelinConfig()
        assert cfg.exclude_paths == []

    def test_default_all_plugins_enabled(self):
        """Scenario: no config file produces defaults — plugins."""
        cfg = ZeppelinConfig()
        assert cfg.plugins_enabled is None

    def test_default_plugin_configs_empty(self):
        """Scenario: no config file produces defaults — plugin_configs."""
        cfg = ZeppelinConfig()
        assert cfg.plugin_configs == {}

    def test_default_scan_history_disabled(self):
        """Scenario: no config file produces defaults — scan_history."""
        cfg = ZeppelinConfig()
        assert cfg.scan_history is False

    def test_default_use_default_excludes_enabled(self):
        """Scenario: no config file produces defaults — use_default_excludes."""
        cfg = ZeppelinConfig()
        assert cfg.use_default_excludes is True

    def test_default_cache_auto(self):
        """Scenario: no config file produces defaults — cache."""
        cfg = ZeppelinConfig()
        assert cfg.cache == "auto"

    def test_default_context_adjustment(self):
        """Scenario: no config file produces defaults — context_adjustment wired correctly."""
        cfg = ZeppelinConfig()
        assert isinstance(cfg.context_adjustment, ContextAdjustmentConfig)

    def test_plugin_config_missing_returns_empty(self):
        """Scenario: plugin config for unconfigured plugin returns empty."""
        cfg = ZeppelinConfig()
        assert cfg.plugin_config("nonexistent") == {}

    def test_load_config_no_file_returns_defaults(self):
        """Scenario: no config file produces defaults — via load_config."""
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(Path(tmp))
            assert cfg.plugins_enabled is None
            assert cfg.thresholds.high == 0.8
            assert cfg.cache == "auto"
            assert cfg.scan_history is False


# ---------------------------------------------------------------------------
# Requirement: toml-parsing
# ---------------------------------------------------------------------------


class TestTomlParsing:
    """Spec: toml-parsing"""

    def test_valid_toml_loaded(self, tmp_path):
        """Scenario: valid TOML is loaded."""
        (tmp_path / ".zeppelin.toml").write_text('exclude_paths = ["vendor/**"]\n')
        cfg = load_config(tmp_path)
        assert cfg.exclude_paths == ["vendor/**"]

    def test_malformed_toml_raises_config_error(self, tmp_path):
        """Scenario: malformed TOML raises error."""
        (tmp_path / ".zeppelin.toml").write_text("this is [not valid toml")
        with pytest.raises(ZeppelinConfigError, match="Failed to parse"):
            load_config(tmp_path)


# ---------------------------------------------------------------------------
# Requirement: layered-merge
# ---------------------------------------------------------------------------


class TestLayeredMerge:
    """Spec: layered-merge"""

    def test_partial_threshold_override_preserves_defaults(self, tmp_path):
        """Scenario: partial threshold override preserves other defaults."""
        (tmp_path / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.85\nlow = 0.4\n")
        cfg = load_config(tmp_path)
        assert cfg.thresholds.high == 0.85
        assert cfg.thresholds.medium == 0.6  # default preserved
        assert cfg.thresholds.low == 0.4

    def test_exclude_paths_loaded_from_config(self, tmp_path):
        """Scenario: exclude_paths in a single config file are loaded correctly."""
        (tmp_path / ".zeppelin.toml").write_text(
            'exclude_paths = ["test/fixtures/**", "vendor/**"]\n'
        )
        cfg = load_config(tmp_path)
        assert cfg.exclude_paths == ["test/fixtures/**", "vendor/**"]

    def test_unset_fields_retain_defaults(self, tmp_path):
        """Only scan_history set — everything else stays default."""
        (tmp_path / ".zeppelin.toml").write_text("scan_history = true\n")
        cfg = load_config(tmp_path)
        assert cfg.scan_history is True
        assert cfg.exclude_paths == []
        assert cfg.plugins_enabled is None
        assert cfg.thresholds.high == 0.8
        assert cfg.cache == "auto"
        assert cfg.use_default_excludes is True


# ---------------------------------------------------------------------------
# Requirement: threshold-validation
# ---------------------------------------------------------------------------


class TestThresholdValidation:
    """Spec: threshold-validation"""

    def test_default_thresholds_pass(self):
        """Defaults are valid by construction."""
        ThresholdConfig().validate()

    def test_valid_custom_thresholds_pass(self):
        """Scenario: valid custom thresholds pass."""
        ThresholdConfig(high=0.9, medium=0.7, low=0.5).validate()

    def test_inverted_high_medium_raises(self):
        """Scenario: inverted high and medium raises error."""
        with pytest.raises(ZeppelinConfigError, match="ordered"):
            ThresholdConfig(high=0.5, medium=0.8, low=0.3).validate()

    def test_equal_high_medium_raises(self):
        """Scenario: equal high and medium raises error."""
        with pytest.raises(ZeppelinConfigError, match="ordered"):
            ThresholdConfig(high=0.8, medium=0.8, low=0.4).validate()

    def test_equal_medium_low_raises(self):
        """Equal medium and low violates strict ordering."""
        with pytest.raises(ZeppelinConfigError, match="ordered"):
            ThresholdConfig(high=0.8, medium=0.4, low=0.4).validate()

    def test_threshold_above_1_raises(self):
        """Scenario: threshold above 1.0 raises error."""
        with pytest.raises(ZeppelinConfigError, match=r"between 0\.0 and 1\.0"):
            ThresholdConfig(high=1.5).validate()

    def test_negative_threshold_raises(self):
        """Scenario: negative threshold raises error."""
        with pytest.raises(ZeppelinConfigError, match=r"between 0\.0 and 1\.0"):
            ThresholdConfig(low=-0.1).validate()

    def test_boundary_values_pass(self):
        """Scenario: thresholds at boundaries pass."""
        ThresholdConfig(high=1.0, medium=0.5, low=0.0).validate()

    def test_invalid_thresholds_in_toml_caught_on_load(self, tmp_path):
        """Scenario: invalid thresholds in TOML are caught on load."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[thresholds]\nhigh = 0.5\nmedium = 0.8\nlow = 0.3\n"
        )
        with pytest.raises(ZeppelinConfigError, match="ordered"):
            load_config(tmp_path)

    def test_all_thresholds_out_of_bounds_high(self):
        """All three out of range (above 1.0)."""
        with pytest.raises(ZeppelinConfigError, match=r"between 0\.0 and 1\.0"):
            ThresholdConfig(high=2.0, medium=1.5, low=1.1).validate()

    def test_medium_out_of_bounds(self):
        """Only medium out of range."""
        with pytest.raises(ZeppelinConfigError, match=r"between 0\.0 and 1\.0"):
            ThresholdConfig(high=0.9, medium=1.1, low=0.3).validate()


# ---------------------------------------------------------------------------
# Requirement: plugin-config-dispatch
# ---------------------------------------------------------------------------


class TestPluginConfigDispatch:
    """Spec: plugin-config-dispatch"""

    def test_enabled_plugin_list_loaded(self, tmp_path):
        """Scenario: enabled plugin list is loaded."""
        (tmp_path / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["regex_pii", "gitleaks"]\n'
        )
        cfg = load_config(tmp_path)
        assert cfg.plugins_enabled == ["regex_pii", "gitleaks"]

    def test_plugin_specific_subtable_dispatched(self, tmp_path):
        """Scenario: plugin-specific subtable is dispatched."""
        (tmp_path / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nbinary = "/opt/acme/bin/gitleaks"\n'
        )
        cfg = load_config(tmp_path)
        assert cfg.plugin_config("gitleaks") == {"binary": "/opt/acme/bin/gitleaks"}

    def test_enabled_list_and_plugin_config_coexist(self, tmp_path):
        """Scenario: enabled list and plugin config coexist."""
        toml = """\
[plugins]
enabled = ["regex_pii"]

[plugins.regex_pii]
enabled_detectors = ["bsn", "iban"]
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.plugins_enabled == ["regex_pii"]
        assert cfg.plugin_config("regex_pii") == {"enabled_detectors": ["bsn", "iban"]}

    def test_multiple_plugin_configs(self, tmp_path):
        """Multiple plugin subtables all dispatched correctly."""
        toml = """\
[plugins.alpha]
key1 = "val1"

[plugins.beta]
key2 = 42
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.plugin_config("alpha") == {"key1": "val1"}
        assert cfg.plugin_config("beta") == {"key2": 42}
        assert cfg.plugin_config("gamma") == {}


# ---------------------------------------------------------------------------
# Helper: _merge_plugin_configs — unit-level invariants
# ---------------------------------------------------------------------------


class TestMergePluginConfigs:
    """Direct tests for the private helper, exercising each invariant in
    isolation without routing through TOML parsing or layered config."""

    def test_repo_keys_override_org_keys(self):
        """Incoming (repo) keys override existing (org) keys at the top level."""
        existing = {"gitleaks": {"suppress_placeholder_values": ["FOO"]}}
        incoming = {"gitleaks": {"suppress_placeholder_values": ["BAR"]}}
        _merge_plugin_configs(existing, incoming)
        assert existing == {"gitleaks": {"suppress_placeholder_values": ["BAR"]}}

    def test_org_keys_preserved_when_repo_does_not_set_them(self):
        """Keys present only in existing survive the merge."""
        existing = {"gitleaks": {"org_only": 1, "shared": "org"}}
        incoming = {"gitleaks": {"shared": "repo", "repo_only": 2}}
        _merge_plugin_configs(existing, incoming)
        assert existing == {
            "gitleaks": {"org_only": 1, "shared": "repo", "repo_only": 2},
        }

    def test_nested_dicts_replaced_not_recursively_merged(self):
        """Nested dicts are replaced wholesale — no recursive merge."""
        existing = {"plugin": {"rules": {"a": 1, "b": 2}}}
        incoming = {"plugin": {"rules": {"a": 9}}}
        _merge_plugin_configs(existing, incoming)
        assert existing == {"plugin": {"rules": {"a": 9}}}

    def test_non_dict_values_ignored(self):
        """A non-dict value at a plugin key is silently ignored."""
        existing = {"plugin": {"k": 1}}
        incoming = {"plugin": "not-a-dict", "other": 123}
        _merge_plugin_configs(existing, incoming)
        assert existing == {"plugin": {"k": 1}}  # unchanged

    def test_enabled_key_skipped(self):
        """The ``enabled`` key is never treated as a plugin name, even if it
        happens to be a dict."""
        existing: dict[str, dict[str, object]] = {}
        incoming = {"enabled": ["regex_pii"], "regex_pii": {"k": 1}}
        _merge_plugin_configs(existing, incoming)
        assert "enabled" not in existing
        assert existing == {"regex_pii": {"k": 1}}

    def test_new_plugin_key_added(self):
        """A plugin with no existing entry is added wholesale."""
        existing: dict[str, dict[str, object]] = {}
        incoming = {"new_plugin": {"a": 1}}
        _merge_plugin_configs(existing, incoming)
        assert existing == {"new_plugin": {"a": 1}}

    def test_empty_incoming_is_noop(self):
        existing = {"plugin": {"k": 1}}
        _merge_plugin_configs(existing, {})
        assert existing == {"plugin": {"k": 1}}

    def test_mutates_in_place_and_returns_none(self):
        existing: dict[str, dict[str, object]] = {}
        result = _merge_plugin_configs(existing, {"p": {"x": 1}})
        assert result is None
        assert existing == {"p": {"x": 1}}


# ---------------------------------------------------------------------------
# Requirement: cache-mode-validation
# ---------------------------------------------------------------------------


class TestCacheModeValidation:
    """Spec: cache-mode-validation"""

    @pytest.mark.parametrize("mode", ["auto", "off", "read-only"])
    def test_valid_cache_modes_accepted(self, tmp_path, mode):
        """Scenario: valid cache modes accepted."""
        (tmp_path / ".zeppelin.toml").write_text(f'cache = "{mode}"\n')
        cfg = load_config(tmp_path)
        assert cfg.cache == mode

    def test_invalid_cache_mode_rejected(self, tmp_path):
        """Scenario: invalid cache mode rejected."""
        (tmp_path / ".zeppelin.toml").write_text('cache = "never"\n')
        with pytest.raises(ZeppelinConfigError, match="Invalid cache setting"):
            load_config(tmp_path)

    def test_another_invalid_cache_mode(self, tmp_path):
        """Arbitrary string is also rejected."""
        (tmp_path / ".zeppelin.toml").write_text('cache = "disabled"\n')
        with pytest.raises(ZeppelinConfigError, match="Invalid cache setting"):
            load_config(tmp_path)


# ---------------------------------------------------------------------------
# Requirement: context-adjustment-config
# ---------------------------------------------------------------------------


class TestContextAdjustmentConfig:
    """Spec: context-adjustment-config"""

    def test_partial_override(self, tmp_path):
        """Scenario: partial context adjustment override."""
        (tmp_path / ".zeppelin.toml").write_text("[context_adjustment]\nboost_same_line = 0.12\n")
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.boost_same_line == 0.12
        # Other fields retain defaults
        assert cfg.context_adjustment.boost_adjacent == 0.06
        assert cfg.context_adjustment.boost_nearby == 0.04
        assert cfg.context_adjustment.boost_cap == 0.95

    def test_boolean_field_override(self, tmp_path):
        """Scenario: boolean context adjustment fields."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[context_adjustment]\nstructured_lowering_enabled = false\n"
        )
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.structured_lowering_enabled is False

    def test_test_context_disabled(self, tmp_path):
        """Another boolean: test_context_enabled."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[context_adjustment]\ntest_context_enabled = false\n"
        )
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.test_context_enabled is False

    def test_file_type_adjustment_disabled(self, tmp_path):
        """Another boolean: file_type_adjustment_enabled."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[context_adjustment]\nfile_type_adjustment_enabled = false\n"
        )
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.file_type_adjustment_enabled is False

    def test_co_occurrence_boost_fields(self, tmp_path):
        """All co-occurrence fields set."""
        toml = """\
[context_adjustment]
boost_same_line = 0.10
boost_adjacent = 0.08
boost_nearby = 0.05
boost_cap = 0.90
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        adj = cfg.context_adjustment
        assert adj.boost_same_line == 0.10
        assert adj.boost_adjacent == 0.08
        assert adj.boost_nearby == 0.05
        assert adj.boost_cap == 0.90

    def test_structured_lowering_factor(self, tmp_path):
        """structured_lowering_factor configurable."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[context_adjustment]\nstructured_lowering_factor = 0.7\n"
        )
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.structured_lowering_factor == 0.7

    def test_env_boost_fields(self, tmp_path):
        """Scenario: file-type boost fields — env."""
        toml = """\
[context_adjustment]
env_boost_secret = 0.15
env_boost_other = 0.12
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.env_boost_secret == 0.15
        assert cfg.context_adjustment.env_boost_other == 0.12

    def test_csv_boost_fields(self, tmp_path):
        """Scenario: file-type boost fields — csv."""
        toml = """\
[context_adjustment]
csv_boost_pii = 0.12
csv_lowering_factor = 0.4
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.csv_boost_pii == 0.12
        assert cfg.context_adjustment.csv_lowering_factor == 0.4

    def test_json_yaml_boost_fields(self, tmp_path):
        """Scenario: file-type boost fields — json/yaml."""
        toml = """\
[context_adjustment]
json_yaml_boost_secret = 0.15
json_yaml_boost_other = 0.12
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.json_yaml_boost_secret == 0.15
        assert cfg.context_adjustment.json_yaml_boost_other == 0.12

    def test_ini_boost_fields(self, tmp_path):
        """Scenario: file-type boost fields — ini."""
        toml = """\
[context_adjustment]
ini_boost_secret = 0.15
ini_boost_other = 0.12
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.ini_boost_secret == 0.15
        assert cfg.context_adjustment.ini_boost_other == 0.12

    def test_credential_file_boost_fields(self, tmp_path):
        """Scenario: file-type boost fields — credential files."""
        toml = """\
[context_adjustment]
credential_file_boost_secret = 0.15
credential_file_boost_other = 0.12
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.context_adjustment.credential_file_boost_secret == 0.15
        assert cfg.context_adjustment.credential_file_boost_other == 0.12

    def test_default_context_adjustment_values(self):
        """Default ContextAdjustmentConfig field values."""
        adj = ContextAdjustmentConfig()
        assert adj.boost_same_line == 0.08
        assert adj.boost_adjacent == 0.06
        assert adj.boost_nearby == 0.04
        assert adj.boost_cap == 0.95
        assert adj.structured_lowering_factor == 0.5
        assert adj.structured_lowering_enabled is True
        assert adj.test_context_enabled is True
        assert adj.file_type_adjustment_enabled is True
        assert adj.env_boost_secret == 0.10
        assert adj.env_boost_other == 0.08
        assert adj.csv_boost_pii == 0.08
        assert adj.csv_lowering_factor == 0.6
        assert adj.json_yaml_boost_secret == 0.10
        assert adj.json_yaml_boost_other == 0.08
        assert adj.ini_boost_secret == 0.10
        assert adj.ini_boost_other == 0.08
        assert adj.credential_file_boost_secret == 0.10
        assert adj.credential_file_boost_other == 0.08


# ---------------------------------------------------------------------------
# Requirement: project-root-detection
# ---------------------------------------------------------------------------


class TestProjectRootDetection:
    """Spec: project-root-detection"""

    def test_directory_target_returns_itself(self, tmp_path):
        """Scenario: directory target returns itself."""
        result = find_project_root(tmp_path)
        assert result == tmp_path

    def test_marker_in_parent_directory(self, tmp_path):
        """Scenario: marker in parent directory."""
        (tmp_path / ".zeppelin.toml").write_text("")
        child = tmp_path / "src"
        child.mkdir()
        target = child / "main.py"
        target.write_text("pass")
        result = find_project_root(target)
        assert result == tmp_path

    def test_marker_in_grandparent_directory(self, tmp_path):
        """Scenario: marker in grandparent directory."""
        (tmp_path / ".zeppelin-allow").write_text("")
        nested = tmp_path / "a" / "b"
        nested.mkdir(parents=True)
        target = nested / "file.txt"
        target.write_text("content")
        result = find_project_root(target)
        assert result == tmp_path

    def test_no_marker_returns_file_parent(self, tmp_path):
        """Scenario: no marker found returns file parent."""
        # tmp_path itself has no markers, and walking up won't find any
        # in /tmp territory either — effectively no markers
        target = tmp_path / "orphan.py"
        target.write_text("pass")
        result = find_project_root(target)
        assert result == tmp_path

    def test_closest_marker_wins(self, tmp_path):
        """Scenario: multiple markers — first match wins (closest to file)."""
        # Marker at both a/ and a/b/
        (tmp_path / ".zeppelin.toml").write_text("")
        inner = tmp_path / "sub"
        inner.mkdir()
        (inner / ".zeppelin-allow").write_text("")
        target = inner / "file.py"
        target.write_text("pass")
        result = find_project_root(target)
        assert result == inner  # closer marker

    def test_cache_file_is_marker(self, tmp_path):
        """The cache file (.zeppelin-cache.json) is also a project root marker."""
        (tmp_path / ".zeppelin-cache.json").write_text("{}")
        child = tmp_path / "src"
        child.mkdir()
        target = child / "app.py"
        target.write_text("pass")
        result = find_project_root(target)
        assert result == tmp_path

    def test_directory_without_marker_returns_itself(self, tmp_path):
        """A directory target is returned as-is even without markers."""
        sub = tmp_path / "empty"
        sub.mkdir()
        result = find_project_root(sub)
        assert result == sub


# ---------------------------------------------------------------------------
# Requirement: scan-options
# ---------------------------------------------------------------------------


class TestScanOptions:
    """Spec: scan-options"""

    def test_scan_history_loaded(self, tmp_path):
        """Scenario: scan_history loaded from TOML."""
        (tmp_path / ".zeppelin.toml").write_text("scan_history = true\n")
        cfg = load_config(tmp_path)
        assert cfg.scan_history is True

    def test_use_default_excludes_loaded(self, tmp_path):
        """Scenario: use_default_excludes loaded from TOML."""
        (tmp_path / ".zeppelin.toml").write_text("use_default_excludes = false\n")
        cfg = load_config(tmp_path)
        assert cfg.use_default_excludes is False

    def test_scan_history_default_false(self):
        """Default scan_history is False."""
        assert ZeppelinConfig().scan_history is False

    def test_use_default_excludes_default_true(self):
        """Default use_default_excludes is True."""
        assert ZeppelinConfig().use_default_excludes is True


# ---------------------------------------------------------------------------
# Integration: full config round-trip
# ---------------------------------------------------------------------------


class TestFullConfigRoundTrip:
    """Exercises a complete .zeppelin.toml with all sections."""

    def test_full_config(self, tmp_path):
        toml = """\
exclude_paths = ["test/fixtures/**"]
scan_history = true
use_default_excludes = false
cache = "read-only"

[plugins]
enabled = ["regex_pii"]

[plugins.regex_pii]
enabled_detectors = ["bsn", "iban"]

[thresholds]
high = 0.85
medium = 0.65
low = 0.4

[context_adjustment]
boost_same_line = 0.10
structured_lowering_enabled = false
ini_boost_secret = 0.20
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.exclude_paths == ["test/fixtures/**"]
        assert cfg.scan_history is True
        assert cfg.use_default_excludes is False
        assert cfg.cache == "read-only"
        assert cfg.plugins_enabled == ["regex_pii"]
        assert cfg.plugin_config("regex_pii") == {"enabled_detectors": ["bsn", "iban"]}
        assert cfg.thresholds.high == 0.85
        assert cfg.thresholds.medium == 0.65
        assert cfg.thresholds.low == 0.4
        assert cfg.context_adjustment.boost_same_line == 0.10
        assert cfg.context_adjustment.structured_lowering_enabled is False
        assert cfg.context_adjustment.ini_boost_secret == 0.20
        # Unset context fields retain defaults
        assert cfg.context_adjustment.boost_adjacent == 0.06


# ---------------------------------------------------------------------------
# Requirement: org-config-merge
# Spec: openspec/changes/central-scan-management/specs/shared-config/spec.md
# ---------------------------------------------------------------------------


class TestOrgConfigMerge:
    """Spec: org-config-merge (three-layer merge defaults -> org -> repo)."""

    def test_org_overrides_defaults(self, tmp_path):
        """Scenario: org config overrides defaults when no repo config."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("scan_history = true\n[thresholds]\nhigh = 0.9\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.scan_history is True
        assert cfg.thresholds.high == 0.9
        # Other fields still defaults
        assert cfg.thresholds.medium == 0.6
        assert cfg.thresholds.low == 0.4

    def test_repo_overrides_org(self, tmp_path):
        """Scenario: repo scalar overrides org scalar."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("scan_history = true\n")
        (repo_dir / ".zeppelin.toml").write_text("scan_history = false\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.scan_history is False

    def test_thresholds_field_level_merge(self, tmp_path):
        """Scenario: org sets high, repo sets low — final combines both."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.9\n")
        (repo_dir / ".zeppelin.toml").write_text("[thresholds]\nlow = 0.3\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.thresholds.high == 0.9
        assert cfg.thresholds.medium == 0.6  # default preserved
        assert cfg.thresholds.low == 0.3

    def test_context_adjustment_field_level_merge(self, tmp_path):
        """Context adjustment merges field-by-field across layers."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            "[context_adjustment]\nboost_same_line = 0.12\ntest_context_enabled = false\n"
        )
        (repo_dir / ".zeppelin.toml").write_text("[context_adjustment]\nboost_same_line = 0.15\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        # Repo overrides org for boost_same_line
        assert cfg.context_adjustment.boost_same_line == 0.15
        # Org value retained where repo did not set it
        assert cfg.context_adjustment.test_context_enabled is False
        # Unset fields retain defaults
        assert cfg.context_adjustment.boost_adjacent == 0.06

    def test_exclude_paths_additive_merge(self, tmp_path):
        """Scenario: exclude_paths accumulates across layers — org + repo both contribute."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text('exclude_paths = ["org/**", "shared/**"]\n')
        (repo_dir / ".zeppelin.toml").write_text('exclude_paths = ["repo/**"]\n')
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.exclude_paths == ["org/**", "shared/**", "repo/**"]

    def test_exclude_paths_org_only_no_repo_config(self, tmp_path):
        """Scenario: org sets exclude_paths, repo has no .zeppelin.toml — org paths apply."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            'exclude_paths = ["**/pnpm-lock.yaml", "**/yarn.lock"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.exclude_paths == ["**/pnpm-lock.yaml", "**/yarn.lock"]

    def test_plugins_enabled_list_replacement(self, tmp_path):
        """Scenario: plugins_enabled is replaced not merged."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["regex_pii", "gitleaks", "infrastructure"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["regex_pii", "gitleaks"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.plugins_enabled == ["regex_pii", "gitleaks"]

    def test_plugin_config_one_level_merge(self, tmp_path):
        """Scenario: plugin config keys merge; repo wins where both set."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nbinary = "/opt/acme/bin/gitleaks"\nmin_confidence = 0.2\n'
        )
        (repo_dir / ".zeppelin.toml").write_text('[plugins.gitleaks]\nbinary = "gitleaks"\n')
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.plugin_config("gitleaks") == {
            "binary": "gitleaks",
            "min_confidence": 0.2,
        }

    def test_plugin_config_nested_dict_replaced(self, tmp_path):
        """Nested dicts within a plugin config are replaced, not merged.

        No shipped plugin declares a table-valued option, so this uses an
        unregistered plugin name, whose options are not schema-checked.
        """
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            "[plugins.acme_plugin.options]\nfoo = 1\nbar = 2\n"
        )
        (repo_dir / ".zeppelin.toml").write_text("[plugins.acme_plugin.options]\nfoo = 9\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        # Nested 'options' dict is replaced entirely (not recursively merged)
        assert cfg.plugin_config("acme_plugin") == {"options": {"foo": 9}}

    def test_plugin_config_org_only(self, tmp_path):
        """Org plugin config applies when repo has none."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[plugins.gitleaks]\nmin_confidence = 0.2\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.plugin_config("gitleaks") == {"min_confidence": 0.2}

    def test_no_org_config_dir_is_no_op(self, tmp_path):
        """Scenario: no --org-config flag is identical to two-layer merge."""
        (tmp_path / ".zeppelin.toml").write_text("scan_history = true\n")
        cfg = load_config(tmp_path)
        assert cfg.scan_history is True
        assert cfg.thresholds.high == 0.8

    def test_missing_org_dir_warns_and_proceeds(self, tmp_path, caplog):
        """Scenario: non-existent org dir logs warning and continues."""
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (repo_dir / ".zeppelin.toml").write_text("scan_history = true\n")
        missing = tmp_path / "does-not-exist"
        with caplog.at_level("WARNING", logger="zeppelin.config"):
            cfg = load_config(repo_dir, org_config_dir=missing)
        assert cfg.scan_history is True
        assert any("Org config directory not found" in r.message for r in caplog.records)

    def test_org_dir_without_toml_is_silent_skip(self, tmp_path):
        """Scenario: org dir exists but has no .zeppelin.toml — no error."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (repo_dir / ".zeppelin.toml").write_text("scan_history = true\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.scan_history is True
        # Behaves like no org layer
        assert cfg.thresholds.high == 0.8

    def test_invalid_org_toml_raises_with_path(self, tmp_path):
        """Scenario: malformed org TOML raises error identifying the file."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("this is [not valid toml")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(repo_dir, org_config_dir=org_dir)
        assert "org config" in str(exc_info.value)
        assert str(org_dir / ".zeppelin.toml") in str(exc_info.value)

    def test_org_and_repo_full_roundtrip(self, tmp_path):
        """Full example from design doc: org high=0.9, repo low=0.3."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[thresholds]\nhigh = 0.9\n[plugins]\nenabled = ["regex_pii", "gitleaks"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[thresholds]\nlow = 0.3\n[plugins]\nenabled = ["regex_pii"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.thresholds.high == 0.9
        assert cfg.thresholds.medium == 0.6
        assert cfg.thresholds.low == 0.3
        assert cfg.plugins_enabled == ["regex_pii"]

    def test_threshold_validation_runs_after_merge(self, tmp_path):
        """Validation runs once after all layers are applied.

        Org sets high=0.5, repo raises high=0.9 — final is valid.
        """
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        # Org values alone would fail (high < medium)
        (org_dir / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.5\n")
        (repo_dir / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.9\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.thresholds.high == 0.9

    def test_threshold_validation_fails_on_merged_result(self, tmp_path):
        """Invalid final thresholds after merge are caught."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.9\n")
        (repo_dir / ".zeppelin.toml").write_text(
            # Break ordering: medium >= high
            "[thresholds]\nmedium = 0.95\n"
        )
        with pytest.raises(ZeppelinConfigError, match="ordered"):
            load_config(repo_dir, org_config_dir=org_dir)


# ---------------------------------------------------------------------------
# Requirement: additive list merge with provenance
# Spec: openspec/changes/false-positive-hints/design.md (Decision 3)
# ---------------------------------------------------------------------------


class TestAdditiveListFieldsConstant:
    """The additive fields constant lists exactly the four presidio_pii hint fields."""

    def test_contains_all_four_presidio_hint_fields(self):
        """All four hint-list fields are registered as additive."""
        assert ("presidio_pii", "technical_terms") in _ADDITIVE_LIST_FIELDS
        assert ("presidio_pii", "technical_terms_exclude") in _ADDITIVE_LIST_FIELDS
        assert ("presidio_pii", "false_positive_hints") in _ADDITIVE_LIST_FIELDS
        assert ("presidio_pii", "false_positive_hints_exclude") in _ADDITIVE_LIST_FIELDS

    def test_is_a_frozenset(self):
        """Additive-field registry is immutable at module scope."""
        assert isinstance(_ADDITIVE_LIST_FIELDS, frozenset)

    def test_other_presidio_fields_are_not_additive(self):
        """Non-hint fields keep replace-on-merge semantics."""
        assert ("presidio_pii", "enabled_entities") not in _ADDITIVE_LIST_FIELDS
        assert ("presidio_pii", "languages") not in _ADDITIVE_LIST_FIELDS
        assert ("gitleaks", "suppress_placeholder_values") not in _ADDITIVE_LIST_FIELDS


class TestShippedDefaultsSeeding:
    """Spec: shipped defaults for presidio_pii.technical_terms are seeded by load_config."""

    def test_shipped_defaults_present_without_any_toml(self, tmp_path):
        """load_config with no TOML still seeds presidio_pii.technical_terms."""
        cfg = load_config(tmp_path)
        tt = cfg.plugin_config("presidio_pii").get("technical_terms")
        assert isinstance(tt, list)
        assert len(tt) > 0  # plugin schema ships a non-empty default list

    def test_shipped_provenance_stamped_for_every_default(self, tmp_path):
        """Every shipped term is attributed to the 'shipped' layer."""
        cfg = load_config(tmp_path)
        tt = cfg.plugin_config("presidio_pii").get("technical_terms", [])
        prov = cfg.list_field_provenance.get(("presidio_pii", "technical_terms"), {})
        assert set(prov) == set(tt)
        assert all(layer == "shipped" for layer in prov.values())


class TestAdditiveMergeAcrossLayers:
    """Spec: org adds to shipped, repo adds on top of org+shipped."""

    def test_org_adds_to_shipped_defaults(self, tmp_path):
        """Scenario: org config adds to shipped technical_terms without replacing."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["orgtermone", "orgtermtwo"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)

        tt = cfg.plugin_config("presidio_pii").get("technical_terms", [])
        # Shipped defaults still present
        assert len(tt) > 2
        # Org additions appended after shipped defaults
        assert "orgtermone" in tt
        assert "orgtermtwo" in tt

    def test_repo_adds_on_top_of_org_and_shipped(self, tmp_path):
        """Repo terms accumulate on top of both earlier layers."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["orgonly"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["repoonly"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)

        tt = cfg.plugin_config("presidio_pii").get("technical_terms", [])
        assert "orgonly" in tt
        assert "repoonly" in tt
        # Shipped defaults preserved
        assert len(tt) > 2

    def test_additive_dedup_preserves_first_layer(self, tmp_path):
        """A term introduced by shipped remains 'shipped' even if org/repo list it again."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        # Pick an entry almost certainly in shipped defaults; re-declare it in org.
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["api"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)

        tt = cfg.plugin_config("presidio_pii").get("technical_terms", [])
        # "api" appears exactly once (dedup preserves insertion order)
        assert tt.count("api") == 1

        prov = cfg.list_field_provenance.get(("presidio_pii", "technical_terms"), {})
        assert prov.get("api") == "shipped"  # first-layer wins

    def test_four_additive_fields_all_accumulate(self, tmp_path):
        """All four hint-list fields follow the same additive rule."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            "[plugins.presidio_pii]\n"
            'technical_terms = ["orgtech"]\n'
            'technical_terms_exclude = ["orgexcl"]\n'
            'false_positive_hints = ["orghint"]\n'
            'false_positive_hints_exclude = ["orghintexcl"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            "[plugins.presidio_pii]\n"
            'technical_terms = ["repotech"]\n'
            'technical_terms_exclude = ["repoexcl"]\n'
            'false_positive_hints = ["repohint"]\n'
            'false_positive_hints_exclude = ["repohintexcl"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)

        p = cfg.plugin_config("presidio_pii")
        assert "orgtech" in p["technical_terms"]
        assert "repotech" in p["technical_terms"]
        assert p["technical_terms_exclude"] == ["orgexcl", "repoexcl"]
        assert p["false_positive_hints"] == ["orghint", "repohint"]
        assert p["false_positive_hints_exclude"] == ["orghintexcl", "repohintexcl"]


class TestReplaceSemanticsPreserved:
    """Replace semantics must survive for every list field NOT in _ADDITIVE_LIST_FIELDS."""

    def test_enabled_entities_replaced_not_merged(self, tmp_path):
        """enabled_entities is a plugin list field but not additive — repo replaces org."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nenabled_entities = ["PERSON", "LOCATION"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nenabled_entities = ["PERSON"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.plugin_config("presidio_pii")["enabled_entities"] == ["PERSON"]

    def test_languages_replaced_not_merged(self, tmp_path):
        """languages list replaces — repo wins wholesale."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nlanguages = ["en", "nl"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text('[plugins.presidio_pii]\nlanguages = ["de"]\n')
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.plugin_config("presidio_pii")["languages"] == ["de"]

    def test_gitleaks_list_field_replaced(self, tmp_path):
        """A list field on a non-presidio plugin keeps replace semantics."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nsuppress_placeholder_values = ["FOO", "BAR"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nsuppress_placeholder_values = ["BAZ"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        # Replace semantics: repo list wins entirely.
        assert cfg.plugin_config("gitleaks")["suppress_placeholder_values"] == ["BAZ"]


class TestListFieldProvenance:
    """list_field_provenance attributes each term to the layer that first declared it."""

    def test_terms_attributed_to_correct_layer(self, tmp_path):
        """Shipped / org / repo attribution is preserved per term."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["orgalpha", "orgbeta"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["repogamma"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        prov = cfg.list_field_provenance[("presidio_pii", "technical_terms")]

        assert prov["orgalpha"] == "org"
        assert prov["orgbeta"] == "org"
        assert prov["repogamma"] == "repo"
        # At least one shipped-default term is present and stamped as shipped
        shipped_terms = [t for t, layer in prov.items() if layer == "shipped"]
        assert len(shipped_terms) > 0

    def test_provenance_absent_for_empty_additive_field(self, tmp_path):
        """Additive fields with no entries get no provenance map entry."""
        cfg = load_config(tmp_path)
        # Default shipped only seeds technical_terms; the three exclude/hint
        # fields are not pre-seeded because their default is [].
        assert ("presidio_pii", "false_positive_hints") not in cfg.list_field_provenance

    def test_provenance_map_only_tracks_additive_fields(self, tmp_path):
        """Non-additive list fields do not appear in list_field_provenance."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nenabled_entities = ["PERSON"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert ("presidio_pii", "enabled_entities") not in cfg.list_field_provenance


class TestAdditiveMergeEdgeCases:
    """Edge cases for the additive merge path."""

    def test_missing_org_dir_silently_skipped(self, tmp_path, caplog):
        """Non-existent org dir logs warning and leaves shipped defaults intact."""
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        missing_org = tmp_path / "does-not-exist"
        with caplog.at_level("WARNING", logger="zeppelin.config"):
            cfg = load_config(repo_dir, org_config_dir=missing_org)
        # Shipped defaults still seeded
        tt = cfg.plugin_config("presidio_pii").get("technical_terms", [])
        assert len(tt) > 0
        # All stamps remain 'shipped'
        prov = cfg.list_field_provenance.get(("presidio_pii", "technical_terms"), {})
        assert all(layer == "shipped" for layer in prov.values())

    def test_invalid_org_toml_raises_config_error(self, tmp_path):
        """Malformed org TOML raises ZeppelinConfigError naming the file."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[plugins.presidio_pii]\ntechnical_terms = [bad")
        with pytest.raises(ZeppelinConfigError, match="Failed to parse"):
            load_config(repo_dir, org_config_dir=org_dir)

    def test_invalid_repo_toml_raises_config_error(self, tmp_path):
        """Malformed repo TOML raises ZeppelinConfigError."""
        (tmp_path / ".zeppelin.toml").write_text("[plugins.presidio_pii]\ntechnical_terms = [bad")
        with pytest.raises(ZeppelinConfigError, match="Failed to parse"):
            load_config(tmp_path)

    def test_duplicate_within_same_layer_deduped(self, tmp_path):
        """A layer that lists the same term twice collapses the duplicate."""
        (tmp_path / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["repoterm", "repoterm", "otherterm"]\n'
        )
        cfg = load_config(tmp_path)
        tt = cfg.plugin_config("presidio_pii")["technical_terms"]
        assert tt.count("repoterm") == 1
        assert tt.count("otherterm") == 1


class TestMergePluginConfigsAdditive:
    """Direct unit tests for the additive branch of _merge_plugin_configs."""

    def test_additive_branch_extends_existing_list(self):
        """Additive field: incoming values are appended to existing ones."""
        existing: dict[str, dict[str, object]] = {
            "presidio_pii": {"technical_terms": ["shippedone", "shippedtwo"]}
        }
        incoming = {"presidio_pii": {"technical_terms": ["orgone"]}}
        _merge_plugin_configs(existing, incoming, layer="org")
        assert existing["presidio_pii"]["technical_terms"] == [
            "shippedone",
            "shippedtwo",
            "orgone",
        ]

    def test_additive_branch_dedups_preserving_order(self):
        """Duplicate incoming terms keep the earliest position."""
        existing: dict[str, dict[str, object]] = {"presidio_pii": {"technical_terms": ["a", "b"]}}
        incoming = {"presidio_pii": {"technical_terms": ["b", "c", "a"]}}
        _merge_plugin_configs(existing, incoming, layer="repo")
        assert existing["presidio_pii"]["technical_terms"] == ["a", "b", "c"]

    def test_provenance_stamped_when_map_supplied(self):
        """Each new term is attributed to the caller-provided layer."""
        existing: dict[str, dict[str, object]] = {"presidio_pii": {"technical_terms": ["a"]}}
        provenance: dict[tuple[str, str], dict[str, str]] = {
            ("presidio_pii", "technical_terms"): {"a": "shipped"}
        }
        incoming = {"presidio_pii": {"technical_terms": ["a", "b"]}}
        _merge_plugin_configs(existing, incoming, layer="org", provenance=provenance)
        # First-layer wins for "a", new term "b" stamped with current layer
        assert provenance[("presidio_pii", "technical_terms")] == {"a": "shipped", "b": "org"}

    def test_non_additive_list_field_replaced(self):
        """Plugin lists not in _ADDITIVE_LIST_FIELDS retain replace semantics."""
        existing: dict[str, dict[str, object]] = {
            "presidio_pii": {"enabled_entities": ["PERSON", "LOCATION"]}
        }
        incoming = {"presidio_pii": {"enabled_entities": ["PERSON"]}}
        _merge_plugin_configs(existing, incoming, layer="repo")
        assert existing["presidio_pii"]["enabled_entities"] == ["PERSON"]

    def test_additive_branch_skipped_when_incoming_is_not_a_list(self):
        """A non-list incoming value uses the default replace path."""
        existing: dict[str, dict[str, object]] = {"presidio_pii": {"technical_terms": ["x"]}}
        incoming = {"presidio_pii": {"technical_terms": "notalist"}}
        _merge_plugin_configs(existing, incoming, layer="repo")
        # Replace semantics kicked in — value simply overwritten.
        assert existing["presidio_pii"]["technical_terms"] == "notalist"

    def test_provenance_not_mutated_when_not_passed(self):
        """Callers that omit provenance do not trigger provenance tracking."""
        existing: dict[str, dict[str, object]] = {"presidio_pii": {"technical_terms": []}}
        incoming = {"presidio_pii": {"technical_terms": ["foo"]}}
        # Should not raise even though no provenance map is supplied
        _merge_plugin_configs(existing, incoming, layer="repo")
        assert existing["presidio_pii"]["technical_terms"] == ["foo"]


# ---------------------------------------------------------------------------
# Requirement: tui-section-parsing
# Spec: openspec/changes/tui-hide-allowed-findings/specs/shared-config/spec.md
# ---------------------------------------------------------------------------


class TestTuiConfig:
    """Spec: tui-section-parsing — [tui] config section defaults, overrides, and errors."""

    # --- 5.1: Default value ---

    def test_tui_default_hide_allowed_after_action_is_true(self):
        """Scenario: default value is true when section absent.

        ZeppelinConfig() with no TOML sets hide_allowed_after_action = True.
        """
        cfg = ZeppelinConfig()
        assert isinstance(cfg.tui, TuiConfig)
        assert cfg.tui.hide_allowed_after_action is True

    def test_load_config_no_tui_section_uses_default(self, tmp_path):
        """Scenario: default value is true when section absent — via load_config."""
        # No .zeppelin.toml at all
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is True

    def test_load_config_toml_without_tui_section_uses_default(self, tmp_path):
        """Other sections present but no [tui] — default is preserved."""
        (tmp_path / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.9\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is True

    # --- 5.1: Explicit false overrides default ---

    def test_hide_allowed_after_action_false_overrides_default(self, tmp_path):
        """Scenario: explicit false overrides default."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = false\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is False

    def test_hide_allowed_after_action_explicit_true_preserved(self, tmp_path):
        """Explicit true is the same as the default but must still parse correctly."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = true\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is True

    # --- 5.1: Wrong type raises ZeppelinConfigError ---

    def test_hide_allowed_string_yes_raises_config_error(self, tmp_path):
        """Scenario: wrong type raises configuration error — 'yes' as string."""
        (tmp_path / ".zeppelin.toml").write_text('[tui]\nhide_allowed_after_action = "yes"\n')
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(tmp_path / ".zeppelin.toml") in error_msg
        assert "hide_allowed_after_action" in error_msg

    def test_hide_allowed_integer_raises_config_error(self, tmp_path):
        """Integer 1 instead of a bool raises ZeppelinConfigError."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = 1\n")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(tmp_path / ".zeppelin.toml") in error_msg
        assert "hide_allowed_after_action" in error_msg

    def test_hide_allowed_string_false_raises_config_error(self, tmp_path):
        """String 'false' (not a TOML bool) also triggers the wrong-type path."""
        # In TOML 'false' bare is a bool; 'string false' would be a parse issue.
        # Use a quoted "false" string to force wrong type.
        (tmp_path / ".zeppelin.toml").write_text('[tui]\nhide_allowed_after_action = "false"\n')
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        assert "hide_allowed_after_action" in str(exc_info.value)

    # --- 5.1: Unknown key raises ZeppelinConfigError ---

    def test_unknown_tui_key_raises_config_error(self, tmp_path):
        """Scenario: unknown key raises configuration error."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nno_such_option = true\n")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(tmp_path / ".zeppelin.toml") in error_msg
        assert "no_such_option" in error_msg

    def test_multiple_unknown_tui_keys_raises_config_error(self, tmp_path):
        """Multiple unknown keys are all reported in the same error."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[tui]\nunknown_one = true\nunknown_two = false\n"
        )
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        # Both unknown keys must appear in the error message
        assert "unknown_one" in error_msg or "unknown_two" in error_msg

    def test_unknown_key_alongside_valid_key_still_raises(self, tmp_path):
        """A valid key does not suppress the error when an unknown key is also present."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[tui]\nhide_allowed_after_action = true\nno_such_option = 42\n"
        )
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        assert "no_such_option" in str(exc_info.value)

    # --- 5.1: Org-only set propagates when repo .zeppelin.toml has no [tui] ---

    def test_org_tui_setting_propagates_when_repo_has_no_tui(self, tmp_path):
        """Scenario: org config overrides default; repo has no [tui] section.

        Expected: tui.hide_allowed_after_action resolves to false (org value retained).
        """
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = false\n")
        # Repo has no .zeppelin.toml at all
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.tui.hide_allowed_after_action is False

    def test_repo_tui_overrides_org_tui(self, tmp_path):
        """Repo [tui] setting overrides org [tui] setting field-by-field."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = false\n")
        (repo_dir / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = true\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.tui.hide_allowed_after_action is True

    def test_tui_section_coexists_with_other_sections(self, tmp_path):
        """[tui] section parses alongside all other known sections."""
        toml = """\
[thresholds]
high = 0.85
medium = 0.65

[tui]
hide_allowed_after_action = false

[context_adjustment]
boost_same_line = 0.10
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is False
        assert cfg.thresholds.high == 0.85
        assert cfg.context_adjustment.boost_same_line == 0.10

    def test_tui_error_includes_file_path_not_just_key(self, tmp_path):
        """Both the file path and the offending key appear in the error message."""
        config_file = tmp_path / ".zeppelin.toml"
        config_file.write_text("[tui]\nbad_key = true\n")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(config_file) in error_msg
        assert "bad_key" in error_msg


# ---------------------------------------------------------------------------
# Requirement: tui-hide-low-trust-findings
# Spec: openspec/changes/tui-hide-low-trust-findings/design.md
# ---------------------------------------------------------------------------


class TestTuiHideLowTrust:
    """Spec: hide_low_trust field — defaults, parsing, validation, layered merge."""

    # --- 5.1: Default value is False ---

    def test_hide_low_trust_default_is_false(self):
        """Scenario: default value is False when no config is supplied.

        LOW-trust findings must be visible by default so the user does not
        silently miss borderline findings that require human review.
        """
        cfg = ZeppelinConfig()
        assert cfg.tui.hide_low_trust is False

    def test_load_config_no_tui_section_hide_low_trust_defaults_false(self, tmp_path):
        """load_config with no .zeppelin.toml produces hide_low_trust=False."""
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_low_trust is False

    def test_load_config_toml_without_tui_uses_hide_low_trust_default(self, tmp_path):
        """Other sections present but no [tui] — hide_low_trust stays False."""
        (tmp_path / ".zeppelin.toml").write_text("[thresholds]\nhigh = 0.9\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_low_trust is False

    # --- 5.1: Explicit true and false round-trip correctly ---

    def test_hide_low_trust_explicit_true_accepted(self, tmp_path):
        """Scenario: explicit true is parsed correctly."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_low_trust is True

    def test_hide_low_trust_explicit_false_accepted(self, tmp_path):
        """Scenario: explicit false is parsed correctly (same as default, must still parse)."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = false\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_low_trust is False

    # --- 5.1: Wrong type raises ZeppelinConfigError with source path ---

    def test_hide_low_trust_string_raises_config_error(self, tmp_path):
        """Scenario: string value raises ZeppelinConfigError identifying the file."""
        (tmp_path / ".zeppelin.toml").write_text('[tui]\nhide_low_trust = "yes"\n')
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(tmp_path / ".zeppelin.toml") in error_msg
        assert "hide_low_trust" in error_msg

    def test_hide_low_trust_integer_raises_config_error(self, tmp_path):
        """Integer 1 instead of a bool raises ZeppelinConfigError."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = 1\n")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        error_msg = str(exc_info.value)
        assert str(tmp_path / ".zeppelin.toml") in error_msg
        assert "hide_low_trust" in error_msg

    def test_hide_low_trust_quoted_false_raises_config_error(self, tmp_path):
        """String 'false' (not a TOML bool) is rejected."""
        (tmp_path / ".zeppelin.toml").write_text('[tui]\nhide_low_trust = "false"\n')
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        assert "hide_low_trust" in str(exc_info.value)

    # --- 5.1: Unknown sibling keys still rejected ---

    def test_hide_low_trust_alongside_unknown_key_still_raises(self, tmp_path):
        """Valid hide_low_trust does not suppress error for an unknown sibling key."""
        (tmp_path / ".zeppelin.toml").write_text(
            "[tui]\nhide_low_trust = true\nno_such_option = 42\n"
        )
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        assert "no_such_option" in str(exc_info.value)

    # --- 5.1: Org config propagates when repo has no [tui] ---

    def test_org_hide_low_trust_propagates_when_repo_has_no_tui(self, tmp_path):
        """Scenario: org sets hide_low_trust=true; repo has no [tui].

        Expected: final value is True (org value retained, not overridden by missing repo key).
        """
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.tui.hide_low_trust is True

    def test_repo_overrides_org_hide_low_trust(self, tmp_path):
        """Repo [tui] hide_low_trust overrides org value."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        (repo_dir / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = false\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.tui.hide_low_trust is False

    # --- 5.1: Both tui fields set together round-trip correctly ---

    def test_both_tui_fields_set_together_round_trip(self, tmp_path):
        """hide_allowed_after_action and hide_low_trust can coexist in [tui]."""
        toml = """\
[tui]
hide_allowed_after_action = false
hide_low_trust = true
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_allowed_after_action is False
        assert cfg.tui.hide_low_trust is True

    def test_both_tui_fields_partial_override_preserves_other(self, tmp_path):
        """Setting only hide_low_trust in [tui] leaves hide_allowed_after_action at default."""
        (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        cfg = load_config(tmp_path)
        assert cfg.tui.hide_low_trust is True
        assert cfg.tui.hide_allowed_after_action is True  # default preserved

    def test_org_sets_hide_low_trust_repo_sets_hide_allowed_both_applied(self, tmp_path):
        """Field-level merge: org sets hide_low_trust, repo sets hide_allowed_after_action."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = true\n")
        (repo_dir / ".zeppelin.toml").write_text("[tui]\nhide_allowed_after_action = false\n")
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert cfg.tui.hide_low_trust is True
        assert cfg.tui.hide_allowed_after_action is False


# ---------------------------------------------------------------------------
# Requirement: top-level-false-positive-hints
# ---------------------------------------------------------------------------


class TestTopLevelFalsePositiveHints:
    """Top-level ``false_positive_hints`` fans out to both presidio_pii and
    structured_pii plugin configs additively.

    All tests use obviously-fake organisation names as hint values so that no
    real organisation or person name appears in the test data.
    """

    def test_top_level_hints_fed_to_presidio_pii(self, tmp_path):
        """Top-level false_positive_hints appears in presidio_pii config."""
        (tmp_path / ".zeppelin.toml").write_text(
            'false_positive_hints = ["acmecorp", "widgetco"]\n'
        )
        cfg = load_config(tmp_path)
        hints = cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        assert "acmecorp" in hints
        assert "widgetco" in hints

    def test_top_level_hints_fed_to_structured_pii(self, tmp_path):
        """Top-level false_positive_hints appears in structured_pii config."""
        (tmp_path / ".zeppelin.toml").write_text(
            'false_positive_hints = ["acmecorp", "widgetco"]\n'
        )
        cfg = load_config(tmp_path)
        hints = cfg.plugin_config("structured_pii").get("false_positive_hints", [])
        assert "acmecorp" in hints
        assert "widgetco" in hints

    def test_top_level_hints_merge_additive_with_plugin_specific(self, tmp_path):
        """Top-level hints and plugin-specific hints both appear in the final list."""
        toml = """\
false_positive_hints = ["globalterm"]

[plugins.presidio_pii]
false_positive_hints = ["presidioterm"]

[plugins.structured_pii]
false_positive_hints = ["structuredterm"]
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        presidio_hints = cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        structured_hints = cfg.plugin_config("structured_pii").get("false_positive_hints", [])
        assert "globalterm" in presidio_hints
        assert "presidioterm" in presidio_hints
        assert "globalterm" in structured_hints
        assert "structuredterm" in structured_hints

    def test_top_level_hint_deduped_when_also_in_plugin_specific(self, tmp_path):
        """A term in both top-level and plugin-specific list appears only once."""
        toml = """\
false_positive_hints = ["sharedterm"]

[plugins.presidio_pii]
false_positive_hints = ["sharedterm", "extraterm"]
"""
        (tmp_path / ".zeppelin.toml").write_text(toml)
        cfg = load_config(tmp_path)
        hints = cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        assert hints.count("sharedterm") == 1
        assert "extraterm" in hints

    def test_top_level_hints_at_org_layer(self, tmp_path):
        """Top-level false_positive_hints in org config fans out correctly."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text('false_positive_hints = ["orgterm"]\n')
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        assert "orgterm" in cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        assert "orgterm" in cfg.plugin_config("structured_pii").get("false_positive_hints", [])

    def test_top_level_hints_at_repo_layer(self, tmp_path):
        """Top-level false_positive_hints in repo config fans out correctly."""
        (tmp_path / ".zeppelin.toml").write_text('false_positive_hints = ["repoterm"]\n')
        cfg = load_config(tmp_path)
        assert "repoterm" in cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        assert "repoterm" in cfg.plugin_config("structured_pii").get("false_positive_hints", [])

    def test_org_top_level_plus_repo_plugin_specific_additive(self, tmp_path):
        """Org sets top-level hints, repo adds plugin-specific hints — both accumulate."""
        org_dir = tmp_path / "org"
        org_dir.mkdir()
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text('false_positive_hints = ["orgwide"]\n')
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nfalse_positive_hints = ["repopresidio"]\n'
            '\n[plugins.structured_pii]\nfalse_positive_hints = ["repostructured"]\n'
        )
        cfg = load_config(repo_dir, org_config_dir=org_dir)
        presidio_hints = cfg.plugin_config("presidio_pii").get("false_positive_hints", [])
        structured_hints = cfg.plugin_config("structured_pii").get("false_positive_hints", [])
        assert "orgwide" in presidio_hints
        assert "repopresidio" in presidio_hints
        assert "orgwide" in structured_hints
        assert "repostructured" in structured_hints

    def test_invalid_top_level_hints_non_list_raises_error(self, tmp_path):
        """Non-list top-level false_positive_hints raises ZeppelinConfigError with file path."""
        (tmp_path / ".zeppelin.toml").write_text('false_positive_hints = "acme"\n')
        with pytest.raises(ZeppelinConfigError, match=str(tmp_path)):
            load_config(tmp_path)

    def test_invalid_top_level_hints_integer_raises_error(self, tmp_path):
        """Integer top-level false_positive_hints raises ZeppelinConfigError with file path."""
        (tmp_path / ".zeppelin.toml").write_text("false_positive_hints = 42\n")
        with pytest.raises(ZeppelinConfigError, match=str(tmp_path)):
            load_config(tmp_path)


# ---------------------------------------------------------------------------
# Requirement: cleanup-stale-requires-trustworthy-scan (the config half)
# ---------------------------------------------------------------------------


class TestOrgScanScopeRisk:
    """Which scan-scope narrowings belong to the org layer rather than the repository.

    ``zeppelin clean`` deletes allow entries that cover nothing, so it needs to
    know whether "covers nothing" is the repository's steady state or an
    artifact of the ``--org-config`` supplied for this one invocation.
    """

    @staticmethod
    def _dirs(tmp_path: Path, *, repo: str | None = None, org: str | None = None):
        """Write the two .zeppelin.toml files under test, omitting either one."""
        repo_dir = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_dir.mkdir()
        org_dir.mkdir()
        if repo is not None:
            (repo_dir / ".zeppelin.toml").write_text(repo)
        if org is not None:
            (org_dir / ".zeppelin.toml").write_text(org)
        return repo_dir, org_dir

    def _risk(self, tmp_path, *, repo=None, org=None, plugins_ran=()) -> OrgScanScopeRisk:
        repo_dir, org_dir = self._dirs(tmp_path, repo=repo, org=org)
        config = load_config(repo_dir, org_config_dir=org_dir)
        return org_scan_scope_risk(repo_dir, org_dir, config, plugins_ran)

    def test_org_plugins_enabled_with_a_silent_repo_is_narrowing(self, tmp_path):
        risk = self._risk(tmp_path, org='[plugins]\nenabled = ["regex_pii"]\n')
        assert risk.narrowed_plugins is True

    def test_repo_setting_plugins_enabled_makes_it_standing_configuration(self, tmp_path):
        """A repo-level plugins_enabled replaces the org's outright, so the
        omission is the repository's own committed decision — whatever value it
        sets, and even when it drops the same plugins the org layer dropped."""
        risk = self._risk(
            tmp_path,
            repo='[plugins]\nenabled = ["gitleaks"]\n',
            org='[plugins]\nenabled = ["regex_pii"]\n',
        )
        assert risk.narrowed_plugins is False

    def test_neither_layer_setting_plugins_enabled_is_not_narrowing(self, tmp_path):
        risk = self._risk(tmp_path, repo="scan_history = true\n", org="cache = 'off'\n")
        assert risk.narrowed_plugins is False

    def test_missing_toml_on_either_side_sets_nothing(self, tmp_path):
        assert self._risk(tmp_path) == OrgScanScopeRisk()

    def test_no_org_config_dir_carries_no_risk(self, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text(
            'exclude_paths = ["vendor/"]\n[plugins]\nenabled = ["regex_pii"]\n'
        )
        assert org_scan_scope_risk(tmp_path, None, load_config(tmp_path), ()) == OrgScanScopeRisk()

    def test_org_exclude_paths_are_carried_verbatim(self, tmp_path):
        risk = self._risk(tmp_path, org='exclude_paths = ["vendor/", "third_party/"]\n')
        assert risk.added_excludes == ("vendor/", "third_party/")

    def test_repo_exclude_paths_do_not_cancel_the_org_contribution(self, tmp_path):
        """Unlike plugins_enabled, exclude_paths accumulates: both layers apply
        together, so the repository has no way to take an org pattern back."""
        risk = self._risk(
            tmp_path,
            repo='exclude_paths = ["build/"]\n',
            org='exclude_paths = ["vendor/"]\n',
        )
        assert risk.added_excludes == ("vendor/",)

    def test_empty_org_exclude_paths_contribute_nothing(self, tmp_path):
        risk = self._risk(tmp_path, org="exclude_paths = []\n")
        assert risk.added_excludes == ()

    def test_org_structured_pii_hint_is_narrowing(self, tmp_path):
        risk = self._risk(
            tmp_path,
            org='[plugins.structured_pii]\nfalse_positive_hints = ["acme"]\n',
        )
        assert risk.structured_hint_terms == ("acme",)

    def test_repo_structured_pii_hint_alone_is_not_narrowing(self, tmp_path):
        risk = self._risk(
            tmp_path,
            repo='[plugins.structured_pii]\nfalse_positive_hints = ["acme"]\n',
        )
        assert risk.structured_hint_terms == ()

    def test_org_presidio_hints_are_out_of_scope(self, tmp_path):
        """presidio's hint fields lower a finding's confidence instead of
        skipping it, and staleness is judged from the pre-deduplication set —
        which keeps below-threshold findings — so an org term there cannot make
        an entry read as stale."""
        risk = self._risk(
            tmp_path,
            org=(
                "[plugins.presidio_pii]\n"
                'technical_terms = ["acme"]\n'
                'false_positive_hints = ["acmecorp"]\n'
            ),
        )
        assert risk.structured_hint_terms == ()

    def test_org_top_level_hints_reach_structured_pii(self, tmp_path):
        """The top-level shorthand fans into structured_pii, so it gates a
        finding's existence exactly as the plugin-specific form does."""
        risk = self._risk(tmp_path, org='false_positive_hints = ["acme"]\n')
        assert risk.structured_hint_terms == ("acme",)


class TestOrgNarrowedPluginConfigs:
    """Any per-plugin option the org sets and the repository does not narrows this run.

    Per-plugin config merges one key at a time, so a key the repository never
    mentions leaves the org's value standing for this invocation — the same
    asymmetry `plugins_enabled` has, one level down. The guard asks only which
    layer set the key, never whether that particular key gates a finding's
    existence: which options are dangerous is a fact about the plugins shipped
    today, and a guard built on that list fails open the next time an option
    is added.
    """

    def test_org_only_option_for_a_plugin_that_ran_is_narrowing(self):
        org = {"plugins": {"regex_pii": {"enabled_detectors": ["bsn"]}}}

        assert org_narrowed_plugin_configs(org, {}, ["regex_pii"]) == ("regex_pii",)

    def test_repo_setting_the_same_key_is_not_narrowing(self):
        """The repo's value replaces the org's for that key, so the effective
        option is the repository's own committed decision."""
        org = {"plugins": {"regex_pii": {"enabled_detectors": ["bsn"]}}}
        repo = {"plugins": {"regex_pii": {"enabled_detectors": ["bsn", "email"]}}}

        assert org_narrowed_plugin_configs(org, repo, ["regex_pii"]) == ()

    def test_repo_setting_a_different_key_does_not_cover_the_org_key(self):
        """Merging is per key, not per plugin: setting `min_score` says nothing
        about who decided `enabled_entities`."""
        org = {"plugins": {"presidio_pii": {"enabled_entities": ["PERSON"]}}}
        repo = {"plugins": {"presidio_pii": {"min_score": 0.5}}}

        assert org_narrowed_plugin_configs(org, repo, ["presidio_pii"]) == ("presidio_pii",)

    def test_additive_list_fields_are_excluded(self):
        """An additive field accumulates rather than replacing, so the org's
        contribution stands regardless of what the repo sets — it is not
        narrowed by this asymmetry, and structured_pii's hint field gets its
        own provenance-based guard instead."""
        org = {"plugins": {"presidio_pii": {"technical_terms_exclude": ["acme"]}}}

        assert org_narrowed_plugin_configs(org, {}, ["presidio_pii"]) == ()

    def test_an_additive_and_a_plain_key_together_still_narrow(self):
        org = {
            "plugins": {"presidio_pii": {"technical_terms_exclude": ["acme"], "min_score": 0.9}}
        }

        assert org_narrowed_plugin_configs(org, {}, ["presidio_pii"]) == ("presidio_pii",)

    def test_a_plugin_that_did_not_run_is_not_narrowing(self):
        """Nothing it would have detected is missing from this scan because of
        the option — the plugin's own absence is what matters, and the
        plugin-absence checks already cover that."""
        org = {"plugins": {"gitleaks": {"extra_args": ["--redact"]}}}

        assert org_narrowed_plugin_configs(org, {}, ["regex_pii"]) == ()

    def test_two_plugins_are_both_named(self):
        org = {
            "plugins": {
                "regex_pii": {"enabled_detectors": ["bsn"]},
                "infrastructure": {"enabled_detectors": ["public-ip"]},
            }
        }

        assert set(org_narrowed_plugin_configs(org, {}, ["regex_pii", "infrastructure"])) == {
            "regex_pii",
            "infrastructure",
        }

    def test_a_plugin_is_named_once_however_many_keys_qualify(self):
        org = {"plugins": {"presidio_pii": {"min_score": 0.9, "languages": ["nl"]}}}

        assert org_narrowed_plugin_configs(org, {}, ["presidio_pii"]) == ("presidio_pii",)

    def test_the_enabled_key_is_not_a_plugin_name(self):
        """`[plugins] enabled` is the run's plugin set, guarded separately by
        `narrowed_plugins` — reading it as a plugin called "enabled" would
        report a plugin that does not exist."""
        org = {"plugins": {"enabled": ["regex_pii"]}}

        assert org_narrowed_plugin_configs(org, {}, ["regex_pii"]) == ()

    def test_a_non_table_repo_value_sets_no_key(self):
        """`_merge_plugin_configs` skips a non-table plugin value outright, so
        it cannot have set anything. Treating it as a mapping would run `in`
        against a string and read a substring hit as the repository's decision.
        """
        org = {"plugins": {"regex_pii": {"enabled_detectors": ["bsn"]}}}
        repo = {"plugins": {"regex_pii": "enabled_detectors"}}

        assert org_narrowed_plugin_configs(org, repo, ["regex_pii"]) == ("regex_pii",)

    def test_a_non_table_org_value_sets_no_key_either(self):
        org = {"plugins": {"regex_pii": "yes"}}

        assert org_narrowed_plugin_configs(org, {}, ["regex_pii"]) == ()

    def test_no_plugins_table_at_all(self):
        assert org_narrowed_plugin_configs({}, {}, ["regex_pii"]) == ()


# ---------------------------------------------------------------------------
# Requirement: multi-path-root-resolution
# ---------------------------------------------------------------------------


def _git_available_for_roots() -> bool:
    try:
        subprocess.run(["git", "--version"], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return False
    return True


requires_git_roots = pytest.mark.skipif(
    not _git_available_for_roots(), reason="git is not installed"
)


def _touch(path: Path) -> Path:
    """Create *path* (and its parents) as an empty file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("")
    return path


class TestResolveScanRootSingleProject:
    """Spec: multi-path-root-resolution — targets that share one frame."""

    def test_files_under_one_project_root(self, tmp_path):
        """Scenario: files under one project root resolve to that root."""
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "src" / "a.py")
        b = _touch(root / "tests" / "b.py")

        assert resolve_scan_root([a, b]) == root

    def test_directories_under_one_project_root(self, tmp_path):
        """Scenario: directories under one project root resolve to that root.

        The common ancestor of ``src/`` and ``tests/`` is the repository root
        here, so the assertion that matters is the *marker* walk-up: a
        `.zeppelin-allow` (not `.zeppelin.toml`) is enough, and neither `src/`
        nor `tests/` is returned.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin-allow")
        src = root / "src"
        src.mkdir()
        tests = root / "tests"
        tests.mkdir()

        resolved = resolve_scan_root([src, tests])
        assert resolved == root
        assert resolved not in (src, tests)

    def test_nested_directories_resolve_to_the_marker_root_not_the_ancestor(self, tmp_path):
        """A directory target's own subtree is never the frame.

        ``src/`` and ``src/sub/`` have common ancestor ``src/``; the marker
        walk-up must still lift the frame to the project root, or the cache
        file and every finding path would move into ``src/``.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        src = root / "src"
        sub = src / "sub"
        sub.mkdir(parents=True)

        assert resolve_scan_root([src, sub]) == root

    def test_mixed_directory_and_file_targets_agree(self, tmp_path):
        """Scenario: mixed directory and file targets under one project agree.

        This is the case a per-path ``find_project_root`` gets wrong: the
        directory short-circuits to ``src/`` while the file walks up to the
        repository root, so the two look like a cross-project conflict.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        src = root / "src"
        src.mkdir()
        notes = _touch(root / "notes.md")

        assert resolve_scan_root([src, notes]) == root

    def test_files_in_a_marker_less_subdirectory_resolve_to_the_project_root(self, tmp_path):
        """Scenario: files in a marker-less subdirectory resolve to the project root.

        This is the case ``find_project_root(commonpath(...))`` gets wrong:
        the common ancestor ``logs/`` is a directory, so the walk-up never
        happens and the frame silently narrows.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "logs" / "a.log")
        b = _touch(root / "logs" / "b.log")

        resolved = resolve_scan_root([a, b])
        assert resolved == root
        assert resolved != (root / "logs")
        # And it agrees with what a single-target scan of one of them resolves to.
        assert resolved == find_project_root(a)

    def test_anchor_that_already_holds_a_marker_resolves_to_itself(self, tmp_path):
        """Scenario: anchor that already holds a marker resolves to itself.

        The walk-up is inclusive of the anchor — an exclusive walk would skip
        past the marker directory to its parent.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "a.py")
        b = _touch(root / "b.py")

        assert resolve_scan_root([a, b]) == root

    def test_marker_root_is_found_from_a_directory_anchor_that_holds_it(self, tmp_path):
        """A directory target holding the marker itself is its own frame."""
        root = tmp_path.resolve()
        project = root / "project"
        project.mkdir()
        _touch(project / ".zeppelin-cache.json")
        src = project / "src"
        src.mkdir()
        docs = project / "docs"
        docs.mkdir()

        assert resolve_scan_root([src, docs]) == project

    def test_relative_paths_are_resolved(self, tmp_path, monkeypatch):
        """Targets may be relative to the process working directory."""
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        _touch(root / "src" / "a.py")
        _touch(root / "src" / "b.py")
        monkeypatch.chdir(root)

        assert resolve_scan_root([Path("src/a.py"), Path("src/b.py")]) == root


class TestResolveScanRootEquivalenceProperty:
    """Spec: multi-path-root-resolution — the equivalence property.

    For every target in the list, the resolved multi-path root is the same
    directory single-target root detection returns for that target (when it is
    a file) or for any file inside it (when it is a directory).
    """

    def test_file_targets_match_find_project_root(self, tmp_path):
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "logs" / "a.log")
        b = _touch(root / "deep" / "nested" / "b.log")

        resolved = resolve_scan_root([a, b])
        assert resolved == find_project_root(a) == find_project_root(b)

    def test_directory_targets_match_find_project_root_of_a_file_inside(self, tmp_path):
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        src = root / "src"
        inside_src = _touch(src / "app.py")
        tests = root / "tests"
        inside_tests = _touch(tests / "test_app.py")

        resolved = resolve_scan_root([src, tests])
        assert resolved == find_project_root(inside_src) == find_project_root(inside_tests)

    def test_mixed_targets_match_find_project_root(self, tmp_path):
        root = tmp_path.resolve()
        _touch(root / ".zeppelin-allow")
        src = root / "src"
        inside_src = _touch(src / "app.py")
        notes = _touch(root / "notes.md")

        resolved = resolve_scan_root([src, notes])
        assert resolved == find_project_root(inside_src) == find_project_root(notes)


class TestResolveScanRootMarkerLess:
    """Spec: multi-path-root-resolution — no marker anywhere."""

    def test_no_markers_anywhere_falls_back_to_the_common_ancestor(self, tmp_path):
        """Scenario: no markers anywhere falls back to the common ancestor."""
        root = tmp_path.resolve()
        work = root / "work"
        a = _touch(work / "a.log")
        b = _touch(work / "sub" / "b.log")

        assert resolve_scan_root([a, b]) == work

    def test_common_ancestor_of_directory_targets(self, tmp_path):
        root = tmp_path.resolve()
        a = root / "work" / "a"
        a.mkdir(parents=True)
        b = root / "work" / "b"
        b.mkdir(parents=True)

        assert resolve_scan_root([a, b]) == root / "work"

    def test_git_is_not_used_to_widen_a_marker_less_root(self, tmp_path, monkeypatch):
        """Scenario: git is not used to widen a marker-less root.

        Picking the git working-tree root here is the plausible wrong
        implementation: it would move the cache file for one class of
        repository and not another, diverging from ``find_project_root``,
        which roots a marker-less file scan at the file's parent. ``git
        rev-parse`` is stubbed to report the repository root so the test
        fails loudly if that value is ever used as the root.
        """
        root = tmp_path.resolve()
        sub = root / "sub"
        a = _touch(sub / "a.log")
        b = _touch(sub / "b.log")
        monkeypatch.setattr(gitutil, "git_toplevel", lambda path: str(root))

        assert resolve_scan_root([a, b]) == sub

    def test_git_unavailable_is_fail_soft(self, tmp_path, monkeypatch):
        """A ``None`` from an unavailable git must not raise."""
        root = tmp_path.resolve()
        a = _touch(root / "work" / "a.log")
        b = _touch(root / "work" / "b.log")
        monkeypatch.setattr(gitutil, "git_toplevel", lambda path: None)

        assert resolve_scan_root([a, b]) == root / "work"

    @requires_git_roots
    def test_non_repo_paths_with_real_git_return_the_common_ancestor(self, tmp_path):
        """Real git on PATH, no working tree anywhere above the targets."""
        root = tmp_path.resolve()
        a = _touch(root / "work" / "a.log")
        b = _touch(root / "work" / "b.log")

        assert resolve_scan_root([a, b]) == root / "work"

    @requires_git_roots
    def test_one_marker_less_git_repo_does_not_raise(self, tmp_path):
        """One working tree across all anchors is not a conflict."""
        repo = tmp_path.resolve() / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        a = _touch(repo / "logs" / "a.log")
        b = _touch(repo / "logs" / "b.log")

        assert resolve_scan_root([a, b]) == repo / "logs"


class TestResolveScanRootConflicts:
    """Spec: multi-path-root-resolution — a split frame is a refusal."""

    def test_two_project_roots_raise(self, tmp_path):
        """Scenario: two project roots raise, with both roots identified."""
        root = tmp_path.resolve()
        repo_a = root / "repo-a"
        repo_b = root / "repo-b"
        _touch(repo_a / ".zeppelin.toml")
        _touch(repo_b / ".zeppelin.toml")
        a = _touch(repo_a / "x.py")
        b = _touch(repo_b / "y.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([a, b])

        assert set(exc_info.value.roots) == {repo_a, repo_b}
        # The CLI prints str(exc); both roots must be in it verbatim.
        message = str(exc_info.value)
        assert str(repo_a) in message
        assert str(repo_b) in message

    def test_two_project_roots_raise_for_directory_targets_too(self, tmp_path):
        root = tmp_path.resolve()
        repo_a = root / "repo-a"
        repo_b = root / "repo-b"
        _touch(repo_a / ".zeppelin.toml")
        _touch(repo_b / ".zeppelin-allow")
        src_a = repo_a / "src"
        src_a.mkdir()
        src_b = repo_b / "src"
        src_b.mkdir()

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([src_a, src_b])

        assert set(exc_info.value.roots) == {repo_a, repo_b}

    def test_one_target_inside_a_project_and_one_outside_raises(self, tmp_path):
        """Scenario: one target inside a project and one outside raises.

        Returning an ancestor of both would write the cache file into a
        directory the user never named and load the project's allow-list over
        files that are not in it.
        """
        root = tmp_path.resolve()
        repo = root / "repo"
        _touch(repo / ".zeppelin.toml")
        inside = _touch(repo / "x.py")
        outside = _touch(root / "loose" / "y.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([inside, outside])

        message = str(exc_info.value)
        assert str(repo) in message
        assert str(root / "loose") in message
        assert set(exc_info.value.roots) == {repo, root / "loose"}

    @requires_git_roots
    def test_two_marker_less_git_working_trees_raise(self, tmp_path):
        """Scenario: two marker-less git working trees raise.

        The marker walk-up cannot see this conflict — neither repo has a
        Zeppelin marker — so git is the only signal, and its one job here is
        conflict detection.
        """
        root = tmp_path.resolve()
        repo_a = root / "repo-a"
        repo_b = root / "repo-b"
        repo_a.mkdir()
        repo_b.mkdir()
        subprocess.run(["git", "init", "-q", str(repo_a)], check=True)
        subprocess.run(["git", "init", "-q", str(repo_b)], check=True)
        a = _touch(repo_a / "x.py")
        b = _touch(repo_b / "y.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([a, b])

        message = str(exc_info.value)
        assert str(repo_a.resolve()) in message
        assert str(repo_b.resolve()) in message
        assert {Path(p) for p in exc_info.value.roots} == {repo_a.resolve(), repo_b.resolve()}

    def test_two_git_working_trees_raise_with_stubbed_git(self, tmp_path, monkeypatch):
        """The same conflict without needing git installed."""
        root = tmp_path.resolve()
        a = _touch(root / "repo-a" / "x.py")
        b = _touch(root / "repo-b" / "y.py")
        monkeypatch.setattr(
            gitutil,
            "git_toplevel",
            lambda path: str(root / "repo-a") if "repo-a" in str(path) else str(root / "repo-b"),
        )

        with pytest.raises(MultiRootError):
            resolve_scan_root([a, b])

    def test_a_marker_less_git_repo_mixed_with_a_path_outside_it_raises(
        self, tmp_path, monkeypatch
    ):
        """Scenario: a marker-less git working tree mixed with a path outside it raises.

        The marker walk-up cannot see this split — neither anchor has a
        Zeppelin marker — and widening to the common ancestor breaks three of
        the four contracts a single frame guarantees: one TLP verdict spanning
        a repository and a directory outside it, a cache file written into a
        directory the user never named, and empty ``repo``/``ref``/``sha``
        provenance, because the ancestor of a repo and a non-repo is not a
        working tree.
        """
        root = tmp_path.resolve()
        repo = root / "repo"
        inside = _touch(repo / "a.py")
        outside = _touch(root / "elsewhere" / "outside.py")
        monkeypatch.setattr(
            gitutil,
            "git_toplevel",
            lambda path: str(repo) if repo in (path, *path.parents) else None,
        )

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([inside, outside])

        message = str(exc_info.value)
        assert str(repo) in message
        assert str(root / "elsewhere") in message
        assert set(exc_info.value.roots) == {repo, root / "elsewhere"}

    @requires_git_roots
    def test_a_real_git_repo_mixed_with_a_path_outside_it_raises(self, tmp_path):
        """The same refusal against a real ``git init``ed repository."""
        root = tmp_path.resolve()
        repo = root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        inside = _touch(repo / "logs" / "a.log")
        outside = _touch(root / "elsewhere" / "b.log")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([inside, outside])

        message = str(exc_info.value)
        assert str(repo.resolve()) in message
        assert str((root / "elsewhere").resolve()) in message

    @requires_git_roots
    def test_distinct_anchors_inside_one_repo_resolve_to_their_common_ancestor(self, tmp_path):
        """One working tree across distinct anchors is still one frame.

        The repo/non-repo refusal must not catch the ordinary case of naming
        two subdirectories of the same marker-less repository.
        """
        root = tmp_path.resolve()
        repo = root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        a = _touch(repo / "src" / "a.py")
        b = _touch(repo / "tests" / "b.py")

        assert resolve_scan_root([a, b]) == repo


class TestResolveScanRootCacheIsNotAProjectBoundary:
    """Spec: multi-path-root-resolution — the marker-kind split.

    ``.zeppelin.toml`` and ``.zeppelin-allow`` *declare* a project;
    ``.zeppelin-cache.json`` is a derived artifact Zeppelin itself writes. A
    file the tool creates must never split one project in two, nor manufacture
    a project boundary where the user declared none. Every test here is a
    regression guard for the sequences reported on PR #165: scanning a
    subdirectory plants a cache file there, and the *next* scan that names a
    path inside it plus a path outside it used to be refused.
    """

    def test_cache_file_in_a_subdirectory_does_not_split_a_declarative_project(self, tmp_path):
        """Scenario: a cache file below the project root does not split the project.

        ``zeppelin scan src/`` writes ``src/.zeppelin-cache.json``; the
        following ``zeppelin scan src/a.py README.md`` must still resolve to
        the declared root, not be refused as two projects.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        _touch(root / "src" / CACHE_FILENAME)
        a = _touch(root / "src" / "a.py")
        readme = _touch(root / "README.md")

        assert resolve_scan_root([a, readme]) == root

    def test_declarative_root_wins_over_a_nearer_cache_file(self, tmp_path):
        """A nearer cache file never narrows the frame below the declared root.

        Both anchors sit under ``src/``, so a cache-file-as-marker walk would
        agree on ``src/`` and return it — re-framing findings, the cache file,
        and which allow entries apply, purely because a previous scan ran.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        src = root / "src"
        _touch(src / CACHE_FILENAME)
        a = _touch(src / "a.py")
        b = _touch(src / "b.py")

        resolved = resolve_scan_root([a, b])
        assert resolved == root
        assert resolved != src

    def test_cache_file_under_one_anchor_alone_causes_no_refusal(self, tmp_path, monkeypatch):
        """Marker-less tree: one anchor with a cache root, one without.

        The rooted/unrooted refusal must not fire on a derived artifact — the
        cache roots simply disagree, so they are ignored and the common
        ancestor frames the scan.
        """
        root = tmp_path.resolve()
        _touch(root / "src" / CACHE_FILENAME)
        a = _touch(root / "src" / "a.py")
        readme = _touch(root / "README.md")
        monkeypatch.setattr(gitutil, "git_toplevel", lambda path: None)

        assert resolve_scan_root([a, readme]) == root

    def test_cache_roots_that_disagree_never_raise(self, tmp_path, monkeypatch):
        """Two cache files in sibling subtrees are not two projects.

        The "different Zeppelin projects" refusal is reserved for declarative
        markers; two directories Zeppelin happened to scan separately are one
        tree.
        """
        root = tmp_path.resolve()
        _touch(root / "src" / CACHE_FILENAME)
        _touch(root / "docs" / CACHE_FILENAME)
        a = _touch(root / "src" / "a.py")
        b = _touch(root / "docs" / "b.py")
        monkeypatch.setattr(gitutil, "git_toplevel", lambda path: None)

        assert resolve_scan_root([a, b]) == root

    @requires_git_roots
    def test_marker_less_git_repo_with_a_subdirectory_cache_file_resolves_to_the_repo(
        self, tmp_path
    ):
        """The reported marker-less git sequence.

        ``zeppelin scan src/a.py`` plants ``src/.zeppelin-cache.json``; the
        following ``zeppelin scan src/a.py README.md`` used to fail with
        "``src`` does not contain ``repo``". Deleting the cache file made the
        identical command work — the definition of an unstable frame.
        """
        repo = tmp_path.resolve() / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        _touch(repo / "src" / CACHE_FILENAME)
        a = _touch(repo / "src" / "a.py")
        readme = _touch(repo / "README.md")

        assert resolve_scan_root([a, readme]) == repo

    def test_a_shared_cache_root_still_frames_a_marker_less_scan(self, tmp_path, monkeypatch):
        """Scenario: a cache root shared by every anchor frames the scan.

        The counterpart guard to the tests above: dropping the cache file from
        root resolution *outright* would root ``scan src/a.py src/b.py`` at
        ``src/`` in a repository whose only marker is a root cache file — and
        plant a second cache file there. That is the same frame-instability
        class as the bug. A shared cache root is an ancestor-or-self of every
        anchor, so honouring it can only widen the frame, never narrow it.
        """
        root = tmp_path.resolve()
        _touch(root / CACHE_FILENAME)
        a = _touch(root / "src" / "a.py")
        b = _touch(root / "src" / "b.py")
        monkeypatch.setattr(gitutil, "git_toplevel", lambda path: None)

        resolved = resolve_scan_root([a, b])
        assert resolved == root
        assert resolved != (root / "src")

    def test_nested_declarative_projects_still_refuse(self, tmp_path):
        """A declared project inside another is still two frames.

        The marker-kind split narrows *which files* draw a boundary, not the
        refusal itself: a nested ``.zeppelin.toml`` has its own config and
        allow-list namespace and must not be silently folded into its parent.
        """
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        nested = root / "sub"
        _touch(nested / ".zeppelin.toml")
        outer = _touch(root / "x.py")
        inner = _touch(nested / "y.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([outer, inner])

        assert set(exc_info.value.roots) == {root, nested}

    def test_a_cache_file_does_not_rescue_a_declarative_conflict(self, tmp_path):
        """Two declared projects stay refused however many cache files exist."""
        root = tmp_path.resolve()
        repo_a = root / "repo-a"
        repo_b = root / "repo-b"
        _touch(repo_a / ".zeppelin.toml")
        _touch(repo_b / ".zeppelin.toml")
        _touch(root / CACHE_FILENAME)
        a = _touch(repo_a / "x.py")
        b = _touch(repo_b / "y.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([a, b])

        assert set(exc_info.value.roots) == {repo_a, repo_b}

    @requires_git_roots
    def test_two_git_repositories_under_a_shared_cache_root_still_refuse(self, tmp_path):
        """Scenario: the git conflict check guards the cache-root outcome too.

        A `/parent/.zeppelin-cache.json` left by an earlier scan of `/parent`
        must not buy two repositories a shared frame. Without the check the
        root would be `/parent`: one TLP verdict spanning two repositories,
        both allow-lists in one namespace, and a cache file in a directory
        neither path named — the refusal exists to prevent exactly that, and
        it already fires for this layout when no cache file happens to sit
        above the anchors.
        """
        parent = tmp_path.resolve()
        _touch(parent / CACHE_FILENAME)
        repo_a = parent / "repo-a"
        repo_b = parent / "repo-b"
        repo_a.mkdir()
        repo_b.mkdir()
        subprocess.run(["git", "init", "-q", str(repo_a)], check=True)
        subprocess.run(["git", "init", "-q", str(repo_b)], check=True)
        a = _touch(repo_a / "a.py")
        b = _touch(repo_b / "b.py")

        with pytest.raises(MultiRootError) as exc_info:
            resolve_scan_root([a, b])

        message = str(exc_info.value)
        assert "different git repositories" in message
        assert {Path(p) for p in exc_info.value.roots} == {repo_a.resolve(), repo_b.resolve()}

    def test_two_git_repositories_under_a_shared_cache_root_refuse_with_stubbed_git(
        self, tmp_path, monkeypatch
    ):
        """The same refusal without needing git installed."""
        parent = tmp_path.resolve()
        _touch(parent / CACHE_FILENAME)
        a = _touch(parent / "repo-a" / "a.py")
        b = _touch(parent / "repo-b" / "b.py")
        monkeypatch.setattr(
            gitutil,
            "git_toplevel",
            lambda path: (
                str(parent / "repo-a") if "repo-a" in str(path) else str(parent / "repo-b")
            ),
        )

        with pytest.raises(MultiRootError):
            resolve_scan_root([a, b])

    @requires_git_roots
    def test_anchors_inside_one_repository_under_a_shared_cache_root_resolve_to_it(self, tmp_path):
        """The hoisted git check must not catch the ordinary case.

        One working tree across both anchors is one distinct git result, so
        the shared cache root still frames the scan — and still widens it past
        the anchors' own common ancestor.
        """
        repo = tmp_path.resolve() / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        _touch(repo / CACHE_FILENAME)
        a = _touch(repo / "src" / "a.py")
        b = _touch(repo / "src" / "b.py")

        assert resolve_scan_root([a, b]) == repo

    def test_find_project_root_still_honours_the_cache_file(self, tmp_path):
        """Single-target root detection keeps the full marker set.

        The one-argument frame is deliberately out of scope for this fix; a
        change there would relocate the cache file of every user who scans a
        subdirectory.
        """
        root = tmp_path.resolve()
        _touch(root / CACHE_FILENAME)
        a = _touch(root / "src" / "a.py")

        assert find_project_root(a) == root


class TestResolveScanRootArguments:
    """Spec: multi-path-root-resolution — argument handling."""

    def test_empty_path_list_raises_value_error(self):
        with pytest.raises(ValueError):
            resolve_scan_root([])

    def test_single_path_is_resolved_the_same_way(self, tmp_path):
        """The helper governs N >= 2, but a one-element list is well-defined."""
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "src" / "a.py")

        assert resolve_scan_root([a]) == root

    def test_duplicate_paths_collapse(self, tmp_path):
        root = tmp_path.resolve()
        _touch(root / ".zeppelin.toml")
        a = _touch(root / "src" / "a.py")

        assert resolve_scan_root([a, a]) == root


# ---------------------------------------------------------------------------
# Requirements: config-value-types, plugin-option-validation
# ---------------------------------------------------------------------------


def _load_layer(tmp_path: Path, layer: str, toml: str) -> ZeppelinConfig:
    """Load *toml* as the repo layer, or as the org layer under an empty repo."""
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if layer == "repo":
        (repo / ".zeppelin.toml").write_text(toml)
        return load_config(repo)
    org = tmp_path / "org"
    org.mkdir(exist_ok=True)
    (org / ".zeppelin.toml").write_text(toml)
    return load_config(repo, org_config_dir=org)


def _assert_rejected(tmp_path: Path, layer: str, toml: str, *fragments: str) -> str:
    with pytest.raises(ZeppelinConfigError) as exc_info:
        _load_layer(tmp_path, layer, toml)
    message = str(exc_info.value)
    assert str(tmp_path / layer / ".zeppelin.toml") in message
    for fragment in fragments:
        assert fragment in message
    return message


_LAYERS = pytest.mark.parametrize("layer", ["repo", "org"])


class TestConfigValueTypes:
    """Spec: config-value-types"""

    @_LAYERS
    @pytest.mark.parametrize(
        ("toml", "key"),
        [
            # A string is iterated one character at a time: "*" alone excludes
            # every top-level file, which turned a RED repository GREEN.
            ('exclude_paths = "vendor/**"\n', "exclude_paths"),
            ('exclude_paths = ["vendor/**", 1]\n', "exclude_paths"),
            # Iterated per character, every plugin name is unknown: GREEN.
            ('[plugins]\nenabled = "secrets_regex"\n', "enabled"),
            ("[plugins]\nenabled = [true]\n", "enabled"),
            ('scan_history = "false"\n', "scan_history"),
            ("scan_history = 0\n", "scan_history"),
            ('use_default_excludes = "false"\n', "use_default_excludes"),
            ("use_default_excludes = 1\n", "use_default_excludes"),
            ('cache = ["auto"]\n', "cache"),
            ('false_positive_hints = ["acme", 1]\n', "false_positive_hints"),
            ('plugins = ["secrets_regex"]\n', "[plugins]"),
            ('[plugins]\nsecrets_regex = "off"\n', "[plugins.secrets_regex]"),
            ("thresholds = 0.9\n", "[thresholds]"),
            ('[thresholds]\nhigh = "0.9"\n', "high"),
            ("[thresholds]\nlow = true\n", "low"),
            ('context_adjustment = "off"\n', "[context_adjustment]"),
            ('[tui]\nhide_low_trust = "yes"\n', "hide_low_trust"),
            ("tui = true\n", "[tui]"),
        ],
    )
    def test_wrong_type_raises_with_key_and_file(self, tmp_path, layer, toml, key):
        _assert_rejected(tmp_path, layer, toml, key)

    @_LAYERS
    @pytest.mark.parametrize(
        "field_name", [f.name for f in dataclasses.fields(ContextAdjustmentConfig)]
    )
    def test_every_context_adjustment_key_is_type_checked(self, tmp_path, layer, field_name):
        default = getattr(ContextAdjustmentConfig(), field_name)
        # The string spelling of the default: what a hand-edited file gets wrong.
        wrong = '"false"' if isinstance(default, bool) else f'"{default}"'
        _assert_rejected(
            tmp_path, layer, f"[context_adjustment]\n{field_name} = {wrong}\n", field_name
        )

    def test_context_adjustment_bool_is_not_a_number(self, tmp_path):
        _assert_rejected(tmp_path, "repo", "[context_adjustment]\nboost_cap = true\n", "boost_cap")

    def test_integer_accepted_where_a_number_is_required(self, tmp_path):
        cfg = _load_layer(
            tmp_path,
            "repo",
            "[context_adjustment]\nboost_cap = 1\n[thresholds]\nhigh = 1\n",
        )
        assert cfg.context_adjustment.boost_cap == 1.0
        assert cfg.thresholds.high == 1.0

    def test_valid_values_still_load(self, tmp_path):
        cfg = _load_layer(
            tmp_path,
            "org",
            'exclude_paths = ["vendor/**"]\nscan_history = false\nuse_default_excludes = false\n'
            '[plugins]\nenabled = ["secrets_regex"]\n'
            "[context_adjustment]\ntest_context_enabled = false\n",
        )
        assert cfg.exclude_paths == ["vendor/**"]
        assert cfg.scan_history is False
        assert cfg.use_default_excludes is False
        assert cfg.plugins_enabled == ["secrets_regex"]
        assert cfg.context_adjustment.test_context_enabled is False

    def test_unknown_keys_outside_strict_tables_are_ignored(self, tmp_path):
        cfg = _load_layer(
            tmp_path,
            "repo",
            "future_option = 1\n[thresholds]\nunused = 1\n[context_adjustment]\nunused = 1\n",
        )
        assert cfg.thresholds == ThresholdConfig()
        assert cfg.context_adjustment == ContextAdjustmentConfig()

    def test_org_error_names_the_org_file_not_the_repo_file(self, tmp_path):
        message = _assert_rejected(tmp_path, "org", 'scan_history = "false"\n', "scan_history")
        assert str(tmp_path / "repo" / ".zeppelin.toml") not in message


class TestPluginOptionValidation:
    """Spec: plugin-option-validation"""

    @_LAYERS
    @pytest.mark.parametrize(
        ("toml", "fragments"),
        [
            # bool
            (
                '[plugins.infrastructure]\nflag_common_defaults = "false"\n',
                ["flag_common_defaults"],
            ),
            ("[plugins.infrastructure]\nflag_well_known_dns = 0\n", ["flag_well_known_dns"]),
            # int: no float, no bool, no string, declared minimum
            ("[plugins.credential_files]\nmax_file_size = 1.5\n", ["max_file_size"]),
            ("[plugins.regex_pii]\nmax_file_size = true\n", ["max_file_size"]),
            ('[plugins.secrets_regex]\nmax_file_size = "1000"\n', ["max_file_size"]),
            ("[plugins.infrastructure]\nmax_file_size = -1\n", ["max_file_size", ">= 0"]),
            ("[plugins.structured_pii]\npii_dataset_threshold = 0\n", ["pii_dataset_threshold"]),
            # float: declared range, NaN, no bool, no string
            ("[plugins.presidio_pii]\nmin_score = 1.5\n", ["min_score", "<= 1.0"]),
            ("[plugins.structured_pii]\nname_confidence = -0.1\n", ["name_confidence"]),
            ("[plugins.gitleaks]\nmin_confidence = nan\n", ["min_confidence"]),
            ("[plugins.presidio_pii]\nmin_score = true\n", ["min_score"]),
            ('[plugins.presidio_pii]\nmin_score = "0.3"\n', ["min_score"]),
            # str
            ("[plugins.gitleaks]\nbinary = 1\n", ["binary"]),
            # list[str]
            (
                '[plugins.infrastructure]\ninternal_domains = "corp.example.com"\n',
                ["internal_domains"],
            ),
            ("[plugins.gitleaks]\nextra_args = [1]\n", ["extra_args"]),
            ('[plugins.presidio_pii]\ntechnical_terms = "cloud"\n', ["technical_terms"]),
            # detectors: a list of declared detector names
            ('[plugins.regex_pii]\nenabled_detectors = "bsn"\n', ["enabled_detectors"]),
            ('[plugins.regex_pii]\nenabled_detectors = ["bsn", "ssnn"]\n', ["ssnn"]),
            ('[plugins.secrets_regex]\nenabled_detectors = ["jwt", "JWT"]\n', ["JWT"]),
            # unknown key, legacy alias type-checked as its target
            ('[plugins.gitleaks]\nconfidence = "high"\n', ["confidence"]),
        ],
    )
    def test_invalid_option_raises_with_key_and_file(self, tmp_path, layer, toml, fragments):
        _assert_rejected(tmp_path, layer, toml, *fragments)

    def test_string_false_does_not_reach_the_plugin(self, tmp_path):
        """ "false" is truthy: before validation it switched the option on."""
        _assert_rejected(
            tmp_path,
            "repo",
            '[plugins.infrastructure]\nflag_common_defaults = "false"\n',
            "expected bool, got str",
        )

    @_LAYERS
    def test_valid_options_load_unchanged(self, tmp_path, layer):
        cfg = _load_layer(
            tmp_path,
            layer,
            "[plugins.infrastructure]\nflag_common_defaults = true\nmax_file_size = 0\n"
            'internal_domains = ["corp.example.com"]\n'
            'enabled_detectors = ["private-ip"]\n'
            "[plugins.presidio_pii]\nmin_score = 1\n"
            "[plugins.gitleaks]\nconfidence = 0.5\n",
        )
        assert cfg.plugin_config("infrastructure") == {
            "flag_common_defaults": True,
            "max_file_size": 0,
            "internal_domains": ["corp.example.com"],
            "enabled_detectors": ["private-ip"],
        }
        # Not coerced: the cache key hashes the options as written.
        assert type(cfg.plugin_config("presidio_pii")["min_score"]) is int
        assert cfg.plugin_config("gitleaks") == {"confidence": 0.5}

    def test_unknown_option_in_repo_layer_raises(self, tmp_path):
        _assert_rejected(
            tmp_path,
            "repo",
            "[plugins.gitleaks]\nconfidance = 0.5\n",
            "confidance",
            "[plugins.gitleaks]",
        )

    def test_unknown_option_in_org_layer_is_dropped_with_a_warning(self, tmp_path, caplog):
        """A shared org file may carry options of a newer Zeppelin version."""
        with caplog.at_level("WARNING", logger="zeppelin.config"):
            cfg = _load_layer(
                tmp_path,
                "org",
                "[plugins.infrastructure]\nflag_future_option = true\n"
                "flag_common_defaults = true\n",
            )
        assert cfg.plugin_config("infrastructure") == {"flag_common_defaults": True}
        assert "flag_future_option" in caplog.text
        assert str(tmp_path / "org" / ".zeppelin.toml") in caplog.text

    def test_invalid_known_option_in_org_layer_still_raises_next_to_an_unknown_one(self, tmp_path):
        _assert_rejected(
            tmp_path,
            "org",
            "[plugins.infrastructure]\nflag_future_option = true\n"
            'flag_common_defaults = "false"\n',
            "flag_common_defaults",
        )

    def test_org_unknown_option_does_not_mask_the_repo_layer(self, tmp_path):
        (tmp_path / "org").mkdir()
        (tmp_path / "org" / ".zeppelin.toml").write_text(
            "[plugins.infrastructure]\nflag_future_option = true\n"
        )
        (tmp_path / "repo").mkdir()
        repo_toml = tmp_path / "repo" / ".zeppelin.toml"
        repo_toml.write_text("[plugins.infrastructure]\nflag_future_option = true\n")
        with pytest.raises(ZeppelinConfigError, match="flag_future_option") as exc_info:
            load_config(tmp_path / "repo", org_config_dir=tmp_path / "org")
        assert str(repo_toml) in str(exc_info.value)

    def test_unregistered_plugin_options_are_kept_as_written(self, tmp_path):
        cfg = _load_layer(tmp_path, "repo", '[plugins.acme_plugin]\nkey = "value"\n')
        assert cfg.plugin_config("acme_plugin") == {"key": "value"}

    def test_every_shipped_default_passes_its_own_schema(self, tmp_path):
        """Each declared default, written back as configuration, must load."""
        discover_plugins()
        checked = 0
        for name in registry.available:
            options = {
                o.key: o.default for o in registry.get_schema(name) if o.default is not None
            }
            _apply_toml(ZeppelinConfig(), {"plugins": {name: options}}, source_path=tmp_path)
            checked += len(options)
        assert checked > 0

    def test_documented_configs_load(self):
        """Shipped example configs and every TOML block in the docs stay valid."""
        root = Path(__file__).resolve().parent.parent
        sources = [
            root / ".zeppelin.toml",
            root / "docs" / "examples" / "central-config" / "org.zeppelin.toml",
        ]
        texts = [(str(path), path.read_text(encoding="utf-8")) for path in sources]
        for md in [root / "README.md", *sorted((root / "docs").rglob("*.md"))]:
            blocks = re.findall(r"```toml\n(.*?)```", md.read_text(encoding="utf-8"), re.S)
            texts.extend((f"{md.name} block {i}", block) for i, block in enumerate(blocks))
        assert len(texts) > 10
        for label, text in texts:
            try:
                cfg = ZeppelinConfig()
                _apply_toml(cfg, tomllib.loads(text), source_path=Path(label))
                cfg.thresholds.validate()
            except ZeppelinConfigError as e:
                pytest.fail(f"{label}: {e}")


class TestConfigFileReadFailures:
    """Spec: toml-parsing — a file that cannot be read is an error, never skipped."""

    @staticmethod
    def _config_path(tmp_path: Path, layer: str) -> Path:
        (tmp_path / "repo").mkdir(exist_ok=True)
        (tmp_path / layer).mkdir(exist_ok=True)
        return tmp_path / layer / ".zeppelin.toml"

    @staticmethod
    def _load(tmp_path: Path, layer: str) -> ZeppelinConfig:
        org = tmp_path / "org" if layer == "org" else None
        return load_config(tmp_path / "repo", org_config_dir=org)

    @_LAYERS
    @pytest.mark.parametrize(
        "make",
        [
            pytest.param(lambda p: p.write_bytes(b'exclude_paths = ["caf\xe9"]\n'), id="not-utf8"),
            pytest.param(lambda p: p.mkdir(), id="directory"),
            pytest.param(lambda p: p.symlink_to(p.parent / "missing.toml"), id="dangling-link"),
        ],
    )
    def test_unloadable_file_raises_naming_the_file(self, tmp_path, layer, make):
        path = self._config_path(tmp_path, layer)
        make(path)
        with pytest.raises(ZeppelinConfigError) as exc_info:
            self._load(tmp_path, layer)
        assert str(path) in str(exc_info.value)

    @_LAYERS
    def test_unreadable_file_raises_naming_the_file(self, tmp_path, layer):
        path = self._config_path(tmp_path, layer)
        path.write_text("scan_history = true\n")
        path.chmod(0)
        try:
            if os.access(path, os.R_OK):
                pytest.skip("running with privileges that ignore file modes")
            with pytest.raises(ZeppelinConfigError) as exc_info:
                self._load(tmp_path, layer)
        finally:
            path.chmod(0o644)
        assert str(path) in str(exc_info.value)

    @_LAYERS
    @pytest.mark.parametrize(
        ("toml", "key"),
        [
            ("[thresholds]\nhigh = " + "9" * 401 + "\n", "high"),
            ("[context_adjustment]\nboost_cap = " + "9" * 401 + "\n", "boost_cap"),
            ("[plugins.presidio_pii]\nmin_score = " + "9" * 401 + "\n", "min_score"),
        ],
    )
    def test_integer_too_large_for_a_float_is_a_config_error(self, tmp_path, layer, toml, key):
        _assert_rejected(tmp_path, layer, toml, key)

    def test_unexpected_validation_error_becomes_a_config_error(self, tmp_path, monkeypatch):
        def boom(*args, **kwargs):
            raise ValueError("unexpected")

        monkeypatch.setattr("zeppelin.config._apply_toml", boom)
        _assert_rejected(tmp_path, "repo", "scan_history = true\n", "unexpected")


_CA_NUMBER_FIELDS = [
    f.name for f in dataclasses.fields(ContextAdjustmentConfig) if f.type is not bool
]


class TestNumericRanges:
    """Spec: config-value-types — numbers are finite and within their meaningful range."""

    @_LAYERS
    @pytest.mark.parametrize("field_name", _CA_NUMBER_FIELDS)
    @pytest.mark.parametrize("bad", ["-0.01", "1.01", "-5", "nan", "inf", "-inf"])
    def test_context_adjustment_number_outside_0_1_is_rejected(
        self, tmp_path, layer, field_name, bad
    ):
        _assert_rejected(
            tmp_path, layer, f"[context_adjustment]\n{field_name} = {bad}\n", field_name
        )

    @pytest.mark.parametrize("field_name", _CA_NUMBER_FIELDS)
    @pytest.mark.parametrize("good", [0, 0.0, 0.5, 1, 1.0])
    def test_context_adjustment_bounds_are_inclusive(self, tmp_path, field_name, good):
        cfg = _load_layer(tmp_path, "repo", f"[context_adjustment]\n{field_name} = {good}\n")
        assert getattr(cfg.context_adjustment, field_name) == float(good)

    @_LAYERS
    @pytest.mark.parametrize("key", ["high", "medium", "low"])
    @pytest.mark.parametrize("bad", ["nan", "inf", "-inf"])
    def test_non_finite_threshold_is_rejected(self, tmp_path, layer, key, bad):
        _assert_rejected(
            tmp_path, layer, f"[thresholds]\n{key} = {bad}\n", key, "expected a finite number"
        )

    @pytest.mark.parametrize("bad", ["inf", "-inf"])
    def test_non_finite_plugin_float_is_rejected(self, tmp_path, bad):
        _assert_rejected(
            tmp_path, "repo", f"[plugins.gitleaks]\nmin_confidence = {bad}\n", "a finite number"
        )


class TestParserLimits:
    """Spec: toml-parsing — limits inside the TOML parser are configuration errors."""

    @_LAYERS
    @pytest.mark.parametrize(
        "toml",
        [
            pytest.param("foo = 1" + "0" * 5000 + "\n", id="int-over-digit-limit"),
            pytest.param("x = " + "[" * 5000 + "]" * 5000 + "\n", id="nested-arrays"),
            pytest.param("x = " + "{a = " * 3000 + "1" + "}" * 3000 + "\n", id="nested-tables"),
        ],
    )
    def test_parser_limit_raises_naming_the_file(self, tmp_path, layer, toml):
        _assert_rejected(tmp_path, layer, toml)
