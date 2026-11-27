"""What a repository's own configuration narrowed: the record and every output.

Specs: ``repo-scan-narrowing`` (shared-config), ``scan-result-narrowing``
(shared-data-models), the exception in ``pruned-file-discovery`` (performance),
``scan-narrowing-report`` (cli-interface), ``scan-results-narrowing-line`` (tui).
"""

import json
import os
import random
from dataclasses import FrozenInstanceError, fields
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

from zeppelin.cli import main
from zeppelin.config import (
    _CONTEXT_ADJUSTMENT_NARROWS,
    _MANAGED_TOP_LEVEL_KEYS,
    _NEVER,
    _PLUGIN_OPTION_NARROWS,
    _THRESHOLD_FIELDS,
    _TOP_LEVEL_NARROWS,
    NO_REPO_NARROWING,
    TRUSTED_LAYER_ONLY_OPTIONS,
    CommandLineOverrides,
    ContextAdjustmentConfig,
    RepoNarrowing,
    ZeppelinConfig,
    load_config,
)
from zeppelin.models import (
    NARROWING_CHANGES,
    Category,
    Finding,
    NarrowedOption,
    ScanNarrowing,
    ScanResult,
    Severity,
    TLPLevel,
    format_narrowing,
    narrowing_details,
    narrowing_summary,
)
from zeppelin.plugins.base import ConfigOption, registry
from zeppelin.scanner import DEFAULT_EXCLUDES, Scanner

ALL_PLUGINS = [
    "credential_files",
    "gitleaks",
    "infrastructure",
    "presidio_pii",
    "regex_pii",
    "secrets_regex",
    "structured_pii",
]
REGEX_PII_DETECTORS = [
    "bsn",
    "steuer_id",
    "personnummer",
    "foedselsnummer",
    "cpr",
    "ssn",
    "iban",
    "email",
    "phone",
]
# An org layer that keeps a scan light without the repository narrowing anything.
LIGHT_ORG = '[plugins]\nenabled = ["regex_pii", "structured_pii"]\n'
EMPTY_SUMMARY = {
    "narrowed": False,
    "files_excluded": 0,
    "plugins_disabled": [],
    "detectors_disabled": {},
    "findings_suppressed": 0,
    "options": [],
}


def _layers(tmp_path: Path, repo_toml: str | None, org_toml: str | None = None):
    """Write the two configuration layers; returns ``(repo, org or None)``."""
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if repo_toml is not None:
        (repo / ".zeppelin.toml").write_text(repo_toml)
    org = None
    if org_toml is not None:
        org = tmp_path / "org"
        org.mkdir(exist_ok=True)
        (org / ".zeppelin.toml").write_text(org_toml)
    return repo, org


def _record(tmp_path: Path, repo_toml: str | None, org_toml: str | None = None) -> RepoNarrowing:
    repo, org = _layers(tmp_path, repo_toml, org_toml)
    return load_config(repo, org_config_dir=org).repo_narrowing


def _options(narrowing: RepoNarrowing | ScanNarrowing) -> list[tuple[str, str]]:
    return [(entry.option, entry.change) for entry in narrowing.options]


def _files(root: Path, *names: str, text: str = "x = 1\n") -> None:
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _scan(tmp_path, repo_toml, org_toml=LIGHT_ORG, cache_mode="off", **scan_kwargs):
    repo, org = _layers(tmp_path, repo_toml, org_toml)
    config = load_config(repo, org_config_dir=org)
    return Scanner(config, cache_mode=cache_mode, org_config_dir=org).scan(repo, **scan_kwargs)


class TestConfigurationRecord:
    """Requirement: repo-scan-narrowing"""

    def test_no_repository_file_with_an_org_layer(self, tmp_path):
        """Scenario: no repository file"""
        record = _record(
            tmp_path, None, '[plugins]\nenabled = ["regex_pii"]\n[thresholds]\nmedium = 0.7\n'
        )
        assert record == NO_REPO_NARROWING

    def test_a_configuration_built_in_code_records_nothing(self):
        config = ZeppelinConfig(exclude_paths=["vendor/**"], plugins_enabled=["regex_pii"])
        assert config.repo_narrowing == NO_REPO_NARROWING

    def test_threshold_raised(self, tmp_path):
        """Scenario: threshold raised"""
        record = _record(tmp_path, "[thresholds]\nmedium = 0.7\n")
        assert _options(record) == [("thresholds.medium", "raised")]

    def test_threshold_lowered_is_not_recorded(self, tmp_path):
        """Scenario: threshold lowered is not recorded"""
        assert _record(tmp_path, "[thresholds]\nlow = 0.2\n") == NO_REPO_NARROWING

    def test_size_limit_lowered(self, tmp_path):
        """Scenario: size limit lowered"""
        record = _record(
            tmp_path,
            "[plugins.regex_pii]\nmax_file_size = 1000\n"
            "[plugins.secrets_regex]\nmax_file_size = 32000000\n",
        )
        assert _options(record) == [("plugins.regex_pii.max_file_size", "lowered")]

    def test_plugin_switched_off_by_the_repository(self, tmp_path):
        """Scenario: plugin switched off by the repository"""
        record = _record(tmp_path, '[plugins]\nenabled = ["regex_pii", "infrastructure"]\n')
        assert record.plugins_disabled == (
            "credential_files",
            "gitleaks",
            "presidio_pii",
            "secrets_regex",
            "structured_pii",
        )
        assert _options(record) == [("plugins.enabled", "removed")]

    def test_plugin_switched_off_by_the_org_layer_only(self, tmp_path):
        """Scenario: plugin switched off by the org layer only"""
        record = _record(tmp_path, "scan_history = true\n", '[plugins]\nenabled = ["regex_pii"]\n')
        assert record == NO_REPO_NARROWING

    def test_repository_list_equal_to_the_org_list(self, tmp_path):
        org = '[plugins]\nenabled = ["regex_pii", "infrastructure"]\n'
        record = _record(tmp_path, '[plugins]\nenabled = ["infrastructure", "regex_pii"]\n', org)
        assert record == NO_REPO_NARROWING

    def test_detectors_switched_off(self, tmp_path):
        """Scenario: detectors switched off"""
        record = _record(tmp_path, '[plugins.regex_pii]\nenabled_detectors = ["email", "iban"]\n')
        assert record.detectors_disabled == (
            (
                "regex_pii",
                ("bsn", "steuer_id", "personnummer", "foedselsnummer", "cpr", "ssn", "phone"),
            ),
        )
        assert _options(record) == [("plugins.regex_pii.enabled_detectors", "removed")]

    def test_detectors_compared_with_the_org_layers_list(self, tmp_path):
        """Scenario: detectors compared with the org layer's list"""
        record = _record(
            tmp_path,
            '[plugins.regex_pii]\nenabled_detectors = ["email", "iban"]\n',
            '[plugins.regex_pii]\nenabled_detectors = ["iban", "bsn", "email"]\n',
        )
        assert record.detectors_disabled == (("regex_pii", ("bsn",)),)

    def test_detectors_widened_over_the_org_layer(self, tmp_path):
        record = _record(
            tmp_path,
            '[plugins.regex_pii]\nenabled_detectors = ["email", "iban", "bsn"]\n',
            '[plugins.regex_pii]\nenabled_detectors = ["email"]\n',
        )
        assert record == NO_REPO_NARROWING

    @pytest.mark.parametrize(
        ("repo_medium", "expected"),
        [(0.65, []), (0.7, []), (0.75, [("thresholds.medium", "raised")])],
    )
    def test_the_baseline_is_the_org_layers_value(self, tmp_path, repo_medium, expected):
        """Scenario: the baseline is the org layer's value"""
        record = _record(
            tmp_path, f"[thresholds]\nmedium = {repo_medium}\n", "[thresholds]\nmedium = 0.7\n"
        )
        assert _options(record) == expected

    def test_restoring_a_default_over_a_wider_org_value(self, tmp_path):
        """Scenario: restoring a built-in default over a wider org value"""
        record = _record(tmp_path, "[thresholds]\nmedium = 0.6\n", "[thresholds]\nmedium = 0.5\n")
        assert _options(record) == [("thresholds.medium", "raised")]

    def test_own_exclude_patterns(self, tmp_path):
        """Scenario: own exclude patterns"""
        record = _record(
            tmp_path,
            'exclude_paths = ["dist/**", "vendor/**"]\n',
            'exclude_paths = ["dist/**"]\n',
        )
        assert record.exclude_paths == ("vendor/**",)
        assert record.options == ()

    def test_hint_shorthand(self, tmp_path):
        """Scenario: hint shorthand"""
        record = _record(tmp_path, 'false_positive_hints = ["exampleco"]\n')
        assert _options(record) == [
            ("plugins.presidio_pii.false_positive_hints", "added"),
            ("plugins.structured_pii.false_positive_hints", "added"),
        ]

    def test_hint_the_org_layer_already_has(self, tmp_path):
        record = _record(
            tmp_path,
            '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n',
            '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco", "acme"]\n',
        )
        assert record == NO_REPO_NARROWING

    def test_placeholder_list_extended_and_emptied(self, tmp_path):
        """Scenario: placeholder list extended and emptied"""
        extended = _record(
            tmp_path,
            "[plugins.gitleaks]\n"
            'suppress_placeholder_values = ["CHANGEME", "EXAMPLECO_SENTINEL"]\n',
        )
        emptied = _record(tmp_path, "[plugins.gitleaks]\nsuppress_placeholder_values = []\n")

        assert _options(extended) == [("plugins.gitleaks.suppress_placeholder_values", "added")]
        assert emptied == NO_REPO_NARROWING

    def test_switches(self, tmp_path):
        """Scenario: switches"""
        record = _record(
            tmp_path,
            "scan_history = false\n[plugins.infrastructure]\nflag_common_defaults = false\n",
            "scan_history = true\n[plugins.infrastructure]\nflag_common_defaults = true\n",
        )
        assert _options(record) == [
            ("scan_history", "disabled"),
            ("plugins.infrastructure.flag_common_defaults", "disabled"),
        ]

    def test_switches_the_other_way_are_not_recorded(self, tmp_path):
        record = _record(
            tmp_path,
            "scan_history = true\nuse_default_excludes = false\n"
            "[plugins.infrastructure]\nflag_common_defaults = true\n"
            "[context_adjustment]\nstructured_lowering_enabled = false\n",
        )
        assert record == NO_REPO_NARROWING

    def test_default_excludes_and_structured_lowering_switched_on(self, tmp_path):
        record = _record(
            tmp_path,
            "use_default_excludes = true\n"
            "[context_adjustment]\nstructured_lowering_enabled = true\n",
            "use_default_excludes = false\n"
            "[context_adjustment]\nstructured_lowering_enabled = false\n",
        )
        assert _options(record) == [
            ("use_default_excludes", "enabled"),
            ("context_adjustment.structured_lowering_enabled", "enabled"),
        ]

    def test_cache_turned_on_against_the_org_layer(self, tmp_path):
        """Scenario: cache turned on against the org layer"""
        against_org = _record(tmp_path, 'cache = "read-only"\n', 'cache = "off"\n')
        (tmp_path / "org" / ".zeppelin.toml").unlink()
        without_org = _record(tmp_path, 'cache = "read-only"\n')

        assert _options(against_org) == [("cache", "enabled")]
        assert without_org == NO_REPO_NARROWING

    def test_an_option_that_works_both_ways(self, tmp_path):
        """Scenario: an option that works both ways"""
        record = _record(tmp_path, "[context_adjustment]\nfile_type_adjustment_enabled = false\n")
        assert _options(record) == [("context_adjustment.file_type_adjustment_enabled", "changed")]

    def test_context_adjustment_numbers(self, tmp_path):
        record = _record(
            tmp_path,
            "[context_adjustment]\nboost_cap = 0.5\ncsv_lowering_factor = 0.9\n"
            "structured_lowering_factor = 0.1\n",
        )
        assert _options(record) == [
            ("context_adjustment.boost_cap", "lowered"),
            ("context_adjustment.structured_lowering_factor", "lowered"),
        ]

    def test_an_option_with_no_direction_assigned(self, tmp_path):
        """Scenario: an option with no direction assigned"""

        class _Unclassified:
            name = "narrowing_unclassified"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

            @classmethod
            def config_schema(cls) -> list[ConfigOption]:
                return [ConfigOption(key="depth", type="int", default=3, description="A depth")]

            def configure(self, config) -> None:
                pass

            def scan(self, context):
                return []

        registry.register(_Unclassified, default_enabled=False)
        try:
            changed = _record(tmp_path, "[plugins.narrowing_unclassified]\ndepth = 5\n")
            default = _record(tmp_path, "[plugins.narrowing_unclassified]\ndepth = 3\n")
        finally:
            registry._plugins.pop("narrowing_unclassified", None)

        assert _options(changed) == [("plugins.narrowing_unclassified.depth", "changed")]
        assert default == NO_REPO_NARROWING

    def test_a_context_adjustment_key_with_no_direction_assigned(self, tmp_path, monkeypatch):
        """Scenario: a context-adjustment key with no direction assigned"""
        monkeypatch.delitem(_CONTEXT_ADJUSTMENT_NARROWS, "boost_nearby")
        record = _record(tmp_path, "[context_adjustment]\nboost_nearby = 0.09\n")
        assert _options(record) == [("context_adjustment.boost_nearby", "changed")]

    def test_a_top_level_key_with_no_direction_assigned(self, tmp_path, monkeypatch):
        monkeypatch.delitem(_TOP_LEVEL_NARROWS, "scan_history")
        record = _record(tmp_path, "scan_history = true\n")
        assert _options(record) == [("scan_history", "changed")]

    def test_options_that_cannot_narrow(self, tmp_path):
        """Scenario: options that cannot narrow"""
        record = _record(
            tmp_path,
            'cache = "off"\n[tui]\nhide_low_trust = true\n'
            "[plugins.gitleaks]\ntimeout = 10\n"
            '[plugins.presidio_pii]\ntechnical_terms_exclude = ["key"]\n'
            "[plugins.structured_pii]\npii_dataset_threshold = 9\n"
            "[context_adjustment]\ntest_context_enabled = false\n",
        )
        assert record == NO_REPO_NARROWING

    def test_every_option_has_a_direction(self):
        """Scenario: every option has a direction"""
        directions = {*NARROWING_CHANGES, _NEVER}
        for name in registry.available:
            for option in registry.get_schema(name):
                key = (name, option.key)
                if key not in TRUSTED_LAYER_ONLY_OPTIONS:
                    assert _PLUGIN_OPTION_NARROWS.get(key) in directions, key
        for adjustment in fields(ContextAdjustmentConfig):
            assert _CONTEXT_ADJUSTMENT_NARROWS.get(adjustment.name) in directions, adjustment.name
        assert set(_MANAGED_TOP_LEVEL_KEYS) - {"exclude_paths"} == set(_TOP_LEVEL_NARROWS)
        assert _THRESHOLD_FIELDS == ("high", "medium", "low")

    def test_the_tables_name_no_option_that_does_not_exist(self):
        declared = {
            (name, option.key)
            for name in registry.available
            for option in registry.get_schema(name)
        }
        assert set(_PLUGIN_OPTION_NARROWS) <= declared
        assert set(_CONTEXT_ADJUSTMENT_NARROWS) == {
            f.name for f in fields(ContextAdjustmentConfig)
        }

    def test_the_legacy_gitleaks_key(self, tmp_path):
        """Scenario: the legacy gitleaks key"""
        record = _record(tmp_path, "[plugins.gitleaks]\nconfidence = 0.05\n")
        assert _options(record) == [("plugins.gitleaks.confidence", "lowered")]

    def test_the_floor_is_compared_with_the_org_layers_legacy_key(self, tmp_path):
        record = _record(
            tmp_path,
            "[plugins.gitleaks]\nmin_confidence = 0.3\n",
            "[plugins.gitleaks]\nconfidence = 0.5\n",
        )
        assert _options(record) == [("plugins.gitleaks.min_confidence", "lowered")]

    def test_command_line_options_do_not_change_the_record(self, tmp_path):
        """Scenario: command-line options do not change the record"""
        repo, _ = _layers(tmp_path, 'exclude_paths = ["vendor/**"]\n')
        config = load_config(repo)
        before = config.repo_narrowing
        config.exclude_paths = [*config.exclude_paths, "docs/**"]
        effective = CommandLineOverrides(disable_plugins=("gitleaks",)).applied(config)

        assert effective.repo_narrowing == before
        assert before.exclude_paths == ("vendor/**",)
        assert before.plugins_disabled == ()

    def test_order_of_the_options(self, tmp_path):
        record = _record(
            tmp_path,
            "scan_history = false\n"
            "[plugins.structured_pii]\nname_confidence = 0.1\n"
            "[context_adjustment]\nboost_cap = 0.5\n"
            "[thresholds]\nlow = 0.5\nhigh = 0.9\n"
            '[plugins]\nenabled = ["structured_pii", "regex_pii"]\n'
            "[plugins.regex_pii]\nmax_file_size = 10\n",
            "scan_history = true\n",
        )
        assert [entry.option for entry in record.options] == [
            "plugins.enabled",
            "scan_history",
            "thresholds.high",
            "thresholds.low",
            "context_adjustment.boost_cap",
            "plugins.regex_pii.max_file_size",
            "plugins.structured_pii.name_confidence",
        ]


class TestModel:
    """Requirement: scan-result-narrowing (ScanNarrowing)"""

    FULL = ScanNarrowing(
        files_excluded=12,
        plugins_disabled=("gitleaks",),
        detectors_disabled={"regex_pii": ("bsn", "iban")},
        findings_suppressed=3,
        options=(
            NarrowedOption("exclude_paths", "added"),
            NarrowedOption("plugins.enabled", "removed"),
            NarrowedOption("thresholds.medium", "raised"),
            NarrowedOption("plugins.regex_pii.enabled_detectors", "removed", "regex_pii"),
        ),
    )

    def test_default_is_empty(self):
        """Scenario: default is empty"""
        narrowing = ScanResult(tlp_level=TLPLevel.GREEN).narrowing
        assert narrowing == ScanNarrowing()
        assert not narrowing
        assert narrowing_summary(narrowing) == EMPTY_SUMMARY

    def test_is_immutable(self):
        """Scenario: ScanNarrowing is immutable"""
        with pytest.raises(FrozenInstanceError):
            self.FULL.files_excluded = 0  # type: ignore[misc]
        with pytest.raises(FrozenInstanceError):
            self.FULL.options[0].change = "raised"  # type: ignore[misc]

    def test_true_exactly_when_it_has_options(self):
        assert self.FULL
        assert not ScanNarrowing(files_excluded=3)

    def test_line_with_every_part(self):
        assert format_narrowing(self.FULL) == (
            "Scan narrowed by 4 settings of .zeppelin.toml: "
            "12 files excluded, 1 plugin off, 2 detectors off, 3 findings suppressed"
        )

    def test_singular(self):
        narrowing = ScanNarrowing(
            files_excluded=1,
            detectors_disabled={"regex_pii": ("bsn",)},
            findings_suppressed=1,
            options=(NarrowedOption("exclude_paths", "added"),),
        )
        assert format_narrowing(narrowing) == (
            "Scan narrowed by 1 setting of .zeppelin.toml: "
            "1 file excluded, 1 detector off, 1 finding suppressed"
        )

    def test_line_without_parts(self):
        narrowing = ScanNarrowing(
            options=(
                NarrowedOption("thresholds.medium", "raised"),
                NarrowedOption("plugins.regex_pii.max_file_size", "lowered", "regex_pii"),
            )
        )
        assert format_narrowing(narrowing) == "Scan narrowed by 2 settings of .zeppelin.toml"

    def test_details(self):
        assert narrowing_details(self.FULL) == [
            "exclude_paths: 12 files excluded",
            "plugins.enabled: gitleaks off",
            "thresholds.medium: raised",
            "plugins.regex_pii.enabled_detectors: bsn, iban off",
        ]

    def test_details_of_every_change(self):
        narrowing = ScanNarrowing(
            options=(
                NarrowedOption("exclude_paths", "added"),
                *(NarrowedOption(f"x.{change}", change) for change in NARROWING_CHANGES),
            )
        )
        assert narrowing_details(narrowing) == [
            "exclude_paths: patterns added",
            "x.raised: raised",
            "x.lowered: lowered",
            "x.added: entries added",
            "x.removed: entries removed",
            "x.enabled: switched on",
            "x.disabled: switched off",
            "x.changed: changed",
        ]

    def test_summary(self):
        assert narrowing_summary(self.FULL) == {
            "narrowed": True,
            "files_excluded": 12,
            "plugins_disabled": ["gitleaks"],
            "detectors_disabled": {"regex_pii": ["bsn", "iban"]},
            "findings_suppressed": 3,
            "options": [
                {"option": "exclude_paths", "change": "added"},
                {"option": "plugins.enabled", "change": "removed"},
                {"option": "thresholds.medium", "change": "raised"},
                {"option": "plugins.regex_pii.enabled_detectors", "change": "removed"},
            ],
        }


VENDOR = 'exclude_paths = ["vendor/**"]\n'


def _vendor_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _files(repo, "app.py", "vendor/a.py", "vendor/b/c.py", "vendor/node_modules/x.js")
    _files(repo, ".git/config")
    return repo


class TestScanRecord:
    """Requirement: scan-result-narrowing"""

    def test_nothing_recorded_without_repository_configuration(self, tmp_path):
        """Scenario: nothing recorded without repository configuration"""
        repo = tmp_path / "repo"
        _files(repo, "app.py", ".git/config", "node_modules/x.js")
        assert _scan(tmp_path, None).narrowing == ScanNarrowing()

    def test_files_excluded_by_the_repositorys_patterns(self, tmp_path):
        """Scenario: files excluded by the repository's patterns"""
        _vendor_repo(tmp_path)
        narrowing = _scan(tmp_path, VENDOR).narrowing

        assert narrowing.files_excluded == 2
        assert _options(narrowing) == [("exclude_paths", "added")]

    @pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
    def test_a_symbolic_link_does_not_count(self, tmp_path):
        """Scenario: a symbolic link does not count"""
        repo = _vendor_repo(tmp_path)
        (repo / "vendor" / "link.py").symlink_to(repo / "app.py")
        (repo / "vendor" / "linked").symlink_to(repo / "vendor" / "b", target_is_directory=True)

        assert _scan(tmp_path, VENDOR).narrowing.files_excluded == 2

    def test_individually_excluded_files_count(self, tmp_path):
        repo = tmp_path / "repo"
        _files(repo, "app.py", "data/a.csv", "data/b.csv", "data/sub/c.csv", "x.min.js")
        result = _scan(tmp_path, 'exclude_paths = ["data/*", "**/*.min.js", "*.min.js"]\n')

        assert result.narrowing.files_excluded == 3
        assert result.scanned_file_count == 3  # app.py, data/sub/c.csv, .zeppelin.toml

    def test_files_excluded_by_another_layer_do_not_count(self, tmp_path):
        """Scenario: files excluded by another layer do not count"""
        repo, org = _layers(tmp_path, None, 'exclude_paths = ["dist/**"]\n' + LIGHT_ORG)
        _files(repo, "app.py", "dist/a.js", "docs/b.md")
        config = load_config(repo, org_config_dir=org)
        config.exclude_paths = [*config.exclude_paths, "docs/**"]
        result = Scanner(config, cache_mode="off").scan(repo)

        assert result.scanned_file_count == 1
        assert result.narrowing == ScanNarrowing()

    def test_a_file_another_pattern_also_excludes_does_not_count(self, tmp_path):
        repo, org = _layers(
            tmp_path, 'exclude_paths = ["**/*.js"]\n', 'exclude_paths = ["dist/**"]\n' + LIGHT_ORG
        )
        _files(repo, "app.py", "dist/a.js", "src/b.js")
        narrowing = Scanner(load_config(repo, org_config_dir=org), cache_mode="off").scan(repo)

        assert narrowing.narrowing.files_excluded == 1

    def test_own_pattern_repeated_on_the_command_line(self, tmp_path):
        _two_vendor_files(tmp_path)
        without = _invoke(tmp_path, VENDOR, "--format", "json")
        repeated = _invoke(tmp_path, VENDOR, "--format", "json", "--exclude", "vendor/**")

        assert _coverage(without)["files_excluded"] == 2
        assert _coverage(repeated) == EMPTY_SUMMARY

    def test_a_real_allow_file_under_an_own_pattern_does_not_count(self, tmp_path):
        """It is left out for what it is, with or without the repository's pattern."""
        repo = tmp_path / "repo"
        _files(repo, "app.py", "vendor/a.py")
        (repo / "vendor" / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "jan@devries.nl"\nreason = "synthetic"\n'
        )
        (repo / "vendor" / "sub").mkdir()
        (repo / "vendor" / "sub" / ".zeppelin-allow").write_text("contact: jan@devries.nl\n")

        assert _scan(tmp_path, VENDOR).narrowing.files_excluded == 2

    def test_a_pattern_that_matches_no_file(self, tmp_path):
        """Scenario: a pattern that matches no file"""
        _files(tmp_path / "repo", "app.py")
        assert _scan(tmp_path, 'exclude_paths = ["build/**"]\n').narrowing == ScanNarrowing()

    HISTORY = 'exclude_paths = ["build/**"]\nscan_history = true\n'

    def test_own_patterns_and_a_history_scan(self, tmp_path, monkeypatch):
        """Scenario: own patterns and a history scan"""
        # The class the registry holds: other tests reload the plugin module.
        gitleaks = type(registry.get("gitleaks"))
        seen: list[bool] = []
        monkeypatch.setattr(
            gitleaks, "scan", lambda self, context: seen.append(context.scan_history) or []
        )
        _files(tmp_path / "repo", "app.py")
        narrowing = _scan(
            tmp_path, self.HISTORY, org_toml='[plugins]\nenabled = ["gitleaks"]\n'
        ).narrowing

        assert seen == [True]
        assert narrowing.files_excluded == 0
        assert _options(narrowing) == [("exclude_paths", "added")]
        assert narrowing_details(narrowing) == ["exclude_paths: patterns added"]

    def test_history_switched_on_but_no_plugin_scans_it(self, tmp_path):
        _files(tmp_path / "repo", "app.py")
        assert _scan(tmp_path, self.HISTORY).narrowing == ScanNarrowing()

    def test_history_scan_with_an_own_pattern_that_is_a_default_exclude(
        self, tmp_path, monkeypatch
    ):
        # The class the registry holds: other tests reload the plugin module.
        gitleaks = type(registry.get("gitleaks"))
        monkeypatch.setattr(gitleaks, "scan", lambda self, context: [])
        _files(tmp_path / "repo", "app.py", "node_modules/a.js")
        narrowing = _scan(
            tmp_path,
            'exclude_paths = ["**/node_modules/**"]\nscan_history = true\n',
            org_toml='[plugins]\nenabled = ["gitleaks"]\n',
        ).narrowing

        assert narrowing == ScanNarrowing()

    def test_changed_files_scan(self, tmp_path):
        """Scenario: changed-files scan"""
        _vendor_repo(tmp_path)
        changed = [Path("app.py"), Path("vendor/a.py"), Path("vendor/gone.py")]
        result = _scan(tmp_path, VENDOR, changed_files=changed)

        assert result.narrowing.files_excluded == 1
        assert result.scanned_file_count == 1

    def test_changed_file_another_pattern_also_excludes(self, tmp_path):
        """The name test of the walk is not used here: every pattern is matched in full."""
        repo, org = _layers(
            tmp_path,
            'exclude_paths = ["**/*.min.js"]\n',
            'exclude_paths = ["dist/**"]\n' + LIGHT_ORG,
        )
        _files(repo, "dist/app.min.js", "src/lib.min.js")
        changed = [Path("dist/app.min.js"), Path("src/lib.min.js")]
        result = Scanner(load_config(repo, org_config_dir=org), cache_mode="off").scan(
            repo, changed_files=changed
        )

        assert result.narrowing.files_excluded == 1

    def test_explicit_targets(self, tmp_path):
        """Scenario: explicit targets"""
        repo = _vendor_repo(tmp_path)
        targets = [repo / "vendor", repo / "vendor" / "b", repo / "vendor" / "a.py"]
        result = _scan(tmp_path, VENDOR, targets=targets)

        assert [str(f.file_path) for f in result.findings] == []
        assert result.scanned_file_count == 1
        assert result.narrowing.files_excluded == 1

    def test_single_file_scan(self, tmp_path):
        """Scenario: single-file scan"""
        repo, org = _layers(tmp_path, VENDOR, LIGHT_ORG)
        _vendor_repo(tmp_path)
        config = load_config(repo, org_config_dir=org)
        result = Scanner(config, cache_mode="off").scan(
            repo / "vendor" / "a.py", project_root=repo
        )

        assert result.scanned_file_count == 1
        assert result.narrowing == ScanNarrowing()

    def test_plugin_switched_off_and_detectors_switched_off(self, tmp_path):
        """Scenario: plugin switched off and detectors switched off"""
        _files(tmp_path / "repo", "app.py")
        narrowing = _scan(
            tmp_path,
            '[plugins]\nenabled = ["regex_pii", "infrastructure"]\n'
            '[plugins.regex_pii]\nenabled_detectors = ["email"]\n',
            org_toml=None,
        ).narrowing

        assert narrowing.plugins_disabled == (
            "credential_files",
            "gitleaks",
            "presidio_pii",
            "secrets_regex",
            "structured_pii",
        )
        assert narrowing.detectors_disabled == {
            "regex_pii": tuple(d for d in REGEX_PII_DETECTORS if d != "email")
        }
        assert _options(narrowing) == [
            ("plugins.enabled", "removed"),
            ("plugins.regex_pii.enabled_detectors", "removed"),
        ]

    def test_plugin_switched_back_on_for_one_invocation(self, tmp_path):
        """Scenario: plugin switched back on for one invocation"""
        repo, _ = _layers(tmp_path, '[plugins]\nenabled = ["regex_pii"]\n')
        _files(repo, "app.py")
        config = CommandLineOverrides(enable_plugins=("secrets_regex",)).applied(load_config(repo))
        narrowing = Scanner(config, cache_mode="off").scan(repo).narrowing

        assert narrowing.plugins_disabled == (
            "credential_files",
            "gitleaks",
            "infrastructure",
            "presidio_pii",
            "structured_pii",
        )

    def test_every_plugin_switched_back_on(self, tmp_path, monkeypatch):
        repo, _ = _layers(tmp_path, '[plugins]\nenabled = ["regex_pii"]\n')
        _files(repo, "app.py")
        monkeypatch.setattr(
            Scanner, "_run_plugins", lambda self, plugins, *a, **k: ([], {}, [], [])
        )
        config = CommandLineOverrides(enable_plugins=tuple(ALL_PLUGINS)).applied(load_config(repo))
        narrowing = Scanner(config, cache_mode="off").scan(repo).narrowing

        assert narrowing == ScanNarrowing()

    def test_options_of_a_plugin_that_did_not_run(self, tmp_path):
        """Scenario: options of a plugin that did not run"""
        _files(tmp_path / "repo", "app.py")
        narrowing = _scan(
            tmp_path,
            '[plugins]\nenabled = ["structured_pii"]\n'
            "[plugins.regex_pii]\nmax_file_size = 1\n"
            'enabled_detectors = ["email"]\n',
            org_toml=None,
        ).narrowing

        assert _options(narrowing) == [("plugins.enabled", "removed")]
        assert narrowing.detectors_disabled == {}

    def test_cache_option_in_a_scan_without_the_cache(self, tmp_path):
        """Scenario: cache option in a scan without the cache"""
        repo, org = _layers(tmp_path, 'cache = "auto"\n', 'cache = "off"\n' + LIGHT_ORG)
        _files(repo, "app.py")
        config = load_config(repo, org_config_dir=org)

        without = Scanner(config, cache_mode="off").scan(repo).narrowing
        with_cache = Scanner(config, cache_mode=config.cache).scan(repo).narrowing

        assert without == ScanNarrowing()
        assert _options(with_cache) == [("cache", "enabled")]

    def test_every_plugin_switched_off(self, tmp_path):
        """Scenario: every plugin switched off"""
        _files(tmp_path / "repo", "app.py", text="contact: jan@devries.nl\n")
        result = _scan(tmp_path, "[plugins]\nenabled = []\n", org_toml=None)

        assert result.tlp_level is TLPLevel.GREEN
        assert result.narrowing.plugins_disabled == tuple(ALL_PLUGINS)
        assert _options(result.narrowing) == [("plugins.enabled", "removed")]

    def test_findings_suppressed_by_an_extended_list(self, tmp_path):
        """Scenario: findings suppressed by an extended list"""
        (tmp_path / "repo").mkdir()
        (tmp_path / "repo" / "people.csv").write_text(
            "id,full_name\n1,Exampleco Treasury\n2,Exampleco Support\n3,Jan de Vries\n"
        )
        result = _scan(
            tmp_path, '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n'
        )

        assert result.narrowing.findings_suppressed == 2
        assert _options(result.narrowing) == [
            ("plugins.structured_pii.false_positive_hints", "added")
        ]
        assert [f.match for f in result.findings] == ["Jan de Vries"]

    def test_findings_suppressed_by_an_inherited_list_only(self, tmp_path, monkeypatch):
        """Scenario: findings suppressed by an inherited list only"""

        class _Gitleaks:
            name = "gitleaks"
            version = "1"
            categories: ClassVar[list[Category]] = [Category.SECRET]
            supports_cache = False

            def configure(self, config) -> None:
                pass

            def scan(self, context) -> list[Finding]:
                return [
                    Finding(
                        rule_id="generic-api-key",
                        category=Category.SECRET,
                        severity=Severity.CRITICAL,
                        confidence=0.7,
                        file_path="app.env",
                        line_number=1,
                        match="CHANGEME",
                        plugin="gitleaks",
                        metadata={"suppress_placeholder_values": True},
                    )
                ]

        repo, _ = _layers(tmp_path, None)
        _files(repo, "app.env", text="# settings\n")
        monkeypatch.setattr(Scanner, "_load_plugins", lambda self: ([_Gitleaks()], []))
        result = Scanner(load_config(repo), cache_mode="off").scan(repo)

        assert len(result.suppressed) == 1
        assert result.narrowing == ScanNarrowing()

    def test_hint_of_the_org_layer_only(self, tmp_path):
        (tmp_path / "repo").mkdir()
        (tmp_path / "repo" / "people.csv").write_text("id,full_name\n1,Exampleco Treasury\n")
        result = _scan(
            tmp_path,
            None,
            LIGHT_ORG + '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n',
        )

        assert len(result.suppressed) == 1
        assert result.narrowing == ScanNarrowing()

    def test_warm_cache_gives_the_same_record(self, tmp_path, monkeypatch):
        """Scenario: warm cache gives the same record"""
        repo = tmp_path / "repo"
        _files(repo, "vendor/a.py", "vendor/b.py")
        (repo / "people.csv").write_text("id,full_name\n1,Exampleco Treasury\n2,Jan de Vries\n")
        toml = (
            VENDOR + '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n'
            "[plugins.regex_pii]\nmax_file_size = 10\n"
        )
        first = _scan(tmp_path, toml, cache_mode="auto")

        scanned: list[str] = []
        for name in ("regex_pii", "structured_pii"):
            plugin_class = type(registry.get(name))
            monkeypatch.setattr(
                plugin_class, "scan", lambda self, context: scanned.append(self.name) or []
            )
        second = _scan(tmp_path, toml, cache_mode="auto")

        assert scanned == []
        assert second.narrowing == first.narrowing
        assert first.narrowing.files_excluded == 2
        assert first.narrowing.findings_suppressed == 1
        assert _options(first.narrowing) == [
            ("exclude_paths", "added"),
            ("plugins.regex_pii.max_file_size", "lowered"),
            ("plugins.structured_pii.false_positive_hints", "added"),
        ]
        assert second.files_not_read == first.files_not_read

    def test_the_record_does_not_change_the_classification(self, tmp_path):
        """Scenario: the record does not change the classification"""
        repo, _ = _layers(
            tmp_path,
            '[plugins]\nenabled = ["regex_pii"]\n[thresholds]\nhigh = 0.99\nmedium = 0.98\n',
        )
        _files(repo, "notes.txt", text="contact: jan@devries.nl\n")
        loaded = load_config(repo)
        built = ZeppelinConfig(plugins_enabled=["regex_pii"])
        built.thresholds.high, built.thresholds.medium = 0.99, 0.98

        from_file = Scanner(loaded, cache_mode="off").scan(repo)
        in_code = Scanner(built, cache_mode="off").scan(repo)

        assert from_file.tlp_level is in_code.tlp_level is TLPLevel.GREEN
        assert [(f.id, f.trust_level) for f in from_file.findings] == [
            (f.id, f.trust_level) for f in in_code.findings
        ]
        assert from_file.counts == in_code.counts
        assert from_file.narrowing
        assert in_code.narrowing == ScanNarrowing()


class TestCountingWalk:
    """Requirement: pruned-file-discovery (subtrees excluded only by own patterns)"""

    @staticmethod
    def _scanner(own: list[str], others: list[str], defaults: bool = True) -> Scanner:
        config = ZeppelinConfig(exclude_paths=[*own, *others], use_default_excludes=defaults)
        config.repo_narrowing = RepoNarrowing(exclude_paths=tuple(own))
        return Scanner(config, cache_mode="off")

    @staticmethod
    def _reference(scanner: Scanner, root: Path, start: Path, others: list[str]) -> set[str]:
        """Every regular file the full set excludes and the other patterns do not."""
        patterns = scanner._build_exclude_patterns()
        others = [*others, *DEFAULT_EXCLUDES]
        found = set()
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                path = Path(dirpath, name)
                relative = path.relative_to(root).as_posix()
                if (
                    path.is_file()
                    and not path.is_symlink()
                    and scanner._is_excluded(relative, patterns)
                    and not scanner._is_excluded(relative, others)
                ):
                    found.add(relative)
        return found

    def test_subtree_is_counted_not_read(self, tmp_path, monkeypatch):
        """Scenario: subtree excluded by the repository's own pattern is counted, not read"""
        _files(tmp_path, "app.py", "vendor/a.py", "vendor/node_modules/x.js", ".git/config")
        entered: list[str] = []
        touched: list[str] = []
        real_scandir, real_lstat, real_open = os.scandir, os.lstat, os.open

        def scandir(path="."):
            entered.append(Path(path).relative_to(tmp_path).as_posix())
            return real_scandir(path)

        def lstat(path, *args, **kwargs):
            touched.append(os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        def opened(path, *args, **kwargs):
            touched.append(os.fspath(path))
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, "scandir", scandir)
        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "open", opened)
        found: set[str] = set()
        files = self._scanner(["vendor/**"], [])._discover_files(tmp_path, own_excluded=found)

        assert files == [Path("app.py")]
        assert found == {"vendor/a.py"}
        assert "vendor" in entered
        assert not {"vendor/node_modules", ".git"} & set(entered)
        assert not [p for p in touched if f"{os.sep}vendor{os.sep}" in p]

    def test_without_own_patterns_no_excluded_tree_is_entered(self, tmp_path, monkeypatch):
        """Scenario: custom and default excludes both prune at directory level"""
        _files(tmp_path, "app.py", "vendor/a.py", "node_modules/x.js")
        entered: list[str] = []
        real_scandir = os.scandir

        def scandir(path="."):
            entered.append(Path(path).relative_to(tmp_path).as_posix())
            return real_scandir(path)

        monkeypatch.setattr(os, "scandir", scandir)
        found: set[str] = set()
        files = self._scanner([], ["vendor/**"])._discover_files(tmp_path, own_excluded=found)

        assert files == [Path("app.py")]
        assert found == set()
        assert not {"vendor", "node_modules"} & set(entered)

    @pytest.mark.parametrize(
        ("own", "others"),
        [
            (["vendor/**"], []),
            (["vendor/**"], ["vendor/keep/**", "**/*.lock"]),
            (["**"], []),
            (["**/*.js", "data/*"], ["dist/**"]),
            (["a/**/c", "a/**"], ["**/c"]),
            (["vendor/**", "node_modules"], ["**/gen/**/*.py"]),
            (["**/node_modules/**", "pkg/**"], []),
            (["vendor/**", ".git/**"], ["vendor/**"]),
            (["pkg/**"], ["**"]),
            (["pkg/**"], ["pkg/**/**"]),
            (["*"], ["?.py"]),
        ],
    )
    def test_count_equals_a_full_match_of_every_file(self, tmp_path, own, others):
        rng = random.Random(f"{own}{others}")
        names = ["a", "c", "gen", "keep", "node_modules", "vendor", "pkg", "data", "dist"]
        leaves = ["a.py", "b.js", "c", "x.lock", "node_modules", ".zeppelin-allow", "m.min.js"]
        for _ in range(120):
            depth = rng.randint(0, 4)
            directory = Path(*(rng.choice(names) for _ in range(depth)))
            target = tmp_path / directory / rng.choice(leaves)
            if any(p.is_file() for p in [tmp_path / directory, *(tmp_path / directory).parents]):
                continue
            if target.is_dir():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x\n")
        scanner = self._scanner(own, others)
        starts = [tmp_path, *(p for p in sorted(tmp_path.rglob("*")) if p.is_dir())][:40]
        for start in starts:
            found: set[str] = set()
            files = scanner._discover_files(tmp_path, start=start, own_excluded=found)
            assert found == self._reference(scanner, tmp_path, start, others), (start, own, others)
            assert files == scanner._discover_files(tmp_path, start=start)

    def test_own_pattern_spelled_like_a_default_exclude(self, tmp_path, monkeypatch):
        _files(tmp_path, "app.py", "node_modules/pkg/a.js", "node_modules/pkg/b.js")
        entered: list[str] = []
        real_scandir = os.scandir

        def scandir(path="."):
            entered.append(Path(path).relative_to(tmp_path).as_posix())
            return real_scandir(path)

        monkeypatch.setattr(os, "scandir", scandir)
        found: set[str] = set()
        scanner = self._scanner(["**/node_modules/**"], [])
        files = scanner._discover_files(tmp_path, own_excluded=found)

        assert files == [Path("app.py")]
        assert found == set()
        assert "node_modules" not in entered

    def test_own_pattern_listed_twice_still_counts(self, tmp_path):
        _files(tmp_path, "app.py", "vendor/a.py")
        found: set[str] = set()
        self._scanner(["vendor/**", "vendor/**"], [])._discover_files(tmp_path, own_excluded=found)

        assert found == {"vendor/a.py"}

    def test_start_directory_inside_a_default_excluded_tree(self, tmp_path):
        _files(tmp_path, "node_modules/pkg/a.js", "node_modules/pkg/sub/b.js")
        scanner = self._scanner(["**/*.js"], [])
        found: set[str] = set()
        files = scanner._discover_files(
            tmp_path, start=tmp_path / "node_modules" / "pkg", own_excluded=found
        )

        assert files == []
        assert found == set()

    @pytest.mark.skipif(os.name == "nt", reason="needs a file name that is not valid UTF-8")
    def test_file_name_that_is_not_valid_utf8(self, tmp_path):
        name = os.fsdecode(b"caf\xe9.lock")
        try:
            _files(tmp_path, f"vendor/{name}", "vendor/a.py")
        except OSError:
            pytest.skip("the file system refuses the name")
        scanner = self._scanner(["vendor/**"], ["**/caf\\xe9.lock"])
        found: set[str] = set()
        scanner._discover_files(tmp_path, own_excluded=found)

        assert found == {"vendor/a.py"}
        assert found == self._reference(scanner, tmp_path, tmp_path, ["**/caf\\xe9.lock"])

    def test_default_excludes_are_the_other_patterns(self, tmp_path):
        _files(tmp_path, "vendor/__pycache__/a.pyc", "vendor/node_modules/x.js", "vendor/a.py")
        found: set[str] = set()
        self._scanner(["vendor/**"], [])._discover_files(tmp_path, own_excluded=found)

        assert found == {"vendor/a.py"}
        assert "**/node_modules/**" in DEFAULT_EXCLUDES


def _invoke(tmp_path, repo_toml, *args, org_toml=LIGHT_ORG):
    repo, org = _layers(tmp_path, repo_toml, org_toml)
    command = ["scan", str(repo), "--no-cache", *args]
    if org is not None:
        command += ["--org-config", str(org)]
    return CliRunner().invoke(main, command)


def _coverage(result) -> dict:
    return json.loads(result.stdout)["scan_coverage"]["narrowed_by_repo_config"]


def _two_vendor_files(tmp_path: Path) -> None:
    _files(tmp_path / "repo", "app.py", "vendor/a.py", "vendor/b.py")


class TestTerminal:
    """Requirement: scan-narrowing-report (terminal)"""

    LINE = "Scan narrowed by 1 setting of .zeppelin.toml: 2 files excluded"

    def test_line_in_plain_output(self, tmp_path):
        """Scenario: line in plain output"""
        _two_vendor_files(tmp_path)
        result = _invoke(tmp_path, VENDOR, "--non-interactive")
        lines = result.stdout.splitlines()

        assert lines[-2] == f"{self.LINE} (--verbose lists them)"
        assert lines[-1].startswith("TLP: GREEN")
        assert "narrowed" not in result.stderr

    def test_line_in_rich_output(self, tmp_path, monkeypatch):
        """Scenario: line in rich output"""
        monkeypatch.setenv("COLUMNS", "200")
        _two_vendor_files(tmp_path)
        lines = [line.strip() for line in _invoke(tmp_path, VENDOR).stdout.splitlines() if line]

        assert lines[-2] == f"{self.LINE} (--verbose lists them)"
        assert lines[-1].startswith("TLP: GREEN")

    def test_nothing_printed_without_repository_configuration(self, tmp_path):
        """Scenario: nothing printed without repository configuration"""
        _two_vendor_files(tmp_path)
        result = _invoke(tmp_path, None, "--non-interactive", "--verbose")
        assert "Scan narrowed" not in result.output

    def test_nothing_printed_when_the_configuration_narrows_nothing(self, tmp_path):
        """Scenario: nothing printed when the configuration narrows nothing"""
        _two_vendor_files(tmp_path)
        result = _invoke(
            tmp_path,
            'cache = "off"\nexclude_paths = ["build/**"]\n[thresholds]\nlow = 0.2\n',
            "--non-interactive",
        )
        assert "Scan narrowed" not in result.output
        assert result.exit_code == 0

    def test_only_settings_without_a_count(self, tmp_path):
        """Scenario: only settings without a count"""
        _two_vendor_files(tmp_path)
        result = _invoke(
            tmp_path,
            "[thresholds]\nmedium = 0.7\n[plugins.regex_pii]\nmax_file_size = 1000\n",
            "--non-interactive",
        )
        assert (
            "Scan narrowed by 2 settings of .zeppelin.toml (--verbose lists them)"
            in result.stdout.splitlines()
        )

    def test_every_part(self, tmp_path):
        """Scenario: every part"""
        _two_vendor_files(tmp_path)
        (tmp_path / "repo" / "people.csv").write_text(
            "id,full_name\n1,Exampleco Treasury\n2,Jan de Vries\n"
        )
        result = _invoke(
            tmp_path,
            VENDOR + '[plugins]\nenabled = ["regex_pii", "structured_pii"]\n'
            "[plugins.regex_pii]\n"
            'enabled_detectors = ["bsn","steuer_id","cpr","ssn","iban","email","phone"]\n'
            '[plugins.structured_pii]\nfalse_positive_hints = ["exampleco"]\n',
            "--non-interactive",
            org_toml=None,
        )
        assert (
            "Scan narrowed by 4 settings of .zeppelin.toml: 2 files excluded, 5 plugins off, "
            "2 detectors off, 1 finding suppressed (--verbose lists them)"
        ) in result.stdout.splitlines()

    def test_list_with_verbose(self, tmp_path):
        """Scenario: list with --verbose"""
        _two_vendor_files(tmp_path)
        result = _invoke(
            tmp_path,
            VENDOR + "[plugins.regex_pii]\n"
            'enabled_detectors = ["email", "iban", "bsn", "ssn", "cpr", "phone", "steuer_id"]\n'
            "[thresholds]\nmedium = 0.7\n",
            "--non-interactive",
            "--verbose",
        )
        lines = result.stdout.splitlines()
        start = lines.index(
            "Scan narrowed by 3 settings of .zeppelin.toml: 2 files excluded, 2 detectors off"
        )

        assert lines[start + 1 : start + 4] == [
            "  exclude_paths: 2 files excluded",
            "  thresholds.medium: raised",
            "  plugins.regex_pii.enabled_detectors: personnummer, foedselsnummer off",
        ]
        assert lines[start + 4].startswith("TLP:")

    def test_above_the_files_not_read_line(self, tmp_path):
        """Scenario: above the files-not-read line"""
        from tests import binary_samples

        _two_vendor_files(tmp_path)
        (tmp_path / "repo" / "logo.png").write_bytes(binary_samples.png())
        lines = _invoke(tmp_path, VENDOR, "--non-interactive").stdout.splitlines()

        assert lines[-3] == f"{self.LINE} (--verbose lists them)"
        assert lines[-2] == "1 file not read: 1 binary (--verbose lists them)"
        assert lines[-1].startswith("TLP:")

    def test_exit_code_is_unchanged(self, tmp_path):
        """Scenario: exit code is unchanged"""
        _files(tmp_path / "repo", "notes.txt", text="contact: jan@devries.nl\n")
        without = _invoke(tmp_path, None, "--non-interactive")
        narrowed = _invoke(tmp_path, 'exclude_paths = ["notes.txt"]\n', "--non-interactive")

        assert without.exit_code == 1
        assert narrowed.exit_code == 0
        assert (
            "Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded (--verbose lists them)"
            in narrowed.stdout
        )
        assert "TLP: GREEN" in narrowed.stdout

    def test_plugin_switched_off_keeps_its_warning(self, tmp_path):
        """Scenario: plugin switched off keeps its warning"""
        _two_vendor_files(tmp_path)
        result = _invoke(
            tmp_path, '[plugins]\nenabled = ["regex_pii"]\n', "--non-interactive", org_toml=None
        )

        assert "Warning: 6 plugins did not run:" in result.stderr
        assert "secrets_regex (disabled by configuration)" in result.stderr
        assert (
            "Scan narrowed by 1 setting of .zeppelin.toml: 6 plugins off (--verbose lists them)"
            in result.stdout.splitlines()
        )


class TestMachineOutputs:
    """Requirement: scan-narrowing-report (machine outputs)"""

    NARROWED = (
        VENDOR + '[plugins]\nenabled = ["regex_pii", "infrastructure"]\n'
        '[plugins.regex_pii]\nenabled_detectors = ["email"]\n[thresholds]\nmedium = 0.7\n'
    )

    def test_json_output(self, tmp_path):
        """Scenario: JSON output"""
        _two_vendor_files(tmp_path)
        (tmp_path / "repo" / "notes.txt").write_text("contact: jan@devries.nl\n")
        result = _invoke(tmp_path, self.NARROWED, "--format", "json", org_toml=None)
        payload = json.loads(result.stdout)

        assert payload["scan_coverage"]["narrowed_by_repo_config"] == {
            "narrowed": True,
            "files_excluded": 2,
            "plugins_disabled": [
                "credential_files",
                "gitleaks",
                "presidio_pii",
                "secrets_regex",
                "structured_pii",
            ],
            "detectors_disabled": {"regex_pii": [d for d in REGEX_PII_DETECTORS if d != "email"]},
            "findings_suppressed": 0,
            "options": [
                {"option": "exclude_paths", "change": "added"},
                {"option": "plugins.enabled", "change": "removed"},
                {"option": "thresholds.medium", "change": "raised"},
                {"option": "plugins.regex_pii.enabled_detectors", "change": "removed"},
            ],
        }
        assert set(payload["scan_coverage"]["files_not_read"]) == {"total", "by_reason", "files"}
        (finding,) = payload["findings"]
        assert {"match_redacted", "match_length", "rule_id", "file_path"} <= set(finding)

    def test_json_output_when_nothing_was_narrowed(self, tmp_path):
        """Scenario: JSON output when nothing was narrowed"""
        _two_vendor_files(tmp_path)
        assert _coverage(_invoke(tmp_path, None, "--format", "json")) == EMPTY_SUMMARY

    @pytest.mark.parametrize("destination", ["stdout", "summary-file"])
    def test_result_json_has_names_and_counts_no_values(self, tmp_path, destination):
        """Scenario: result-json has names and counts, no values"""
        _two_vendor_files(tmp_path)
        toml = VENDOR + 'false_positive_hints = ["exampleco"]\n[thresholds]\nmedium = 0.75\n'
        if destination == "stdout":
            text = _invoke(tmp_path, toml, "--format", "result-json", "--non-interactive").stdout
        else:
            summary = tmp_path / "summary.json"
            _invoke(tmp_path, toml, "--format", "sarif", "--summary-json-out", str(summary))
            text = summary.read_text()
        payload = json.loads(text)

        assert payload["scan_coverage"]["narrowed_by_repo_config"] == {
            "narrowed": True,
            "files_excluded": 2,
            "plugins_disabled": [],
            "detectors_disabled": {},
            "findings_suppressed": 0,
            "options": [
                {"option": "exclude_paths", "change": "added"},
                {"option": "thresholds.medium", "change": "raised"},
                {"option": "plugins.structured_pii.false_positive_hints", "change": "added"},
            ],
        }
        assert set(payload["scan_coverage"]["files_not_read"]) == {"total", "by_reason"}
        for needle in ("vendor", "exampleco", "0.75"):
            assert needle not in text
        assert payload["schema_version"] == 1

    def test_sarif_output(self, tmp_path):
        """Scenario: SARIF output"""
        _two_vendor_files(tmp_path)
        result = _invoke(tmp_path, VENDOR, "--format", "sarif")
        properties = json.loads(result.stdout)["runs"][0]["properties"]

        assert properties["scanCoverage"]["narrowedByRepoConfig"] == {
            "narrowed": True,
            "filesExcluded": 2,
            "pluginsDisabled": [],
            "detectorsDisabled": {},
            "findingsSuppressed": 0,
            "options": [{"option": "exclude_paths", "change": "added"}],
        }
        assert properties["scanCoverage"]["filesNotRead"] == {
            "total": 0,
            "byReason": {"binary": 0, "too_large": 0, "unreadable": 0},
            "files": [],
        }
        assert properties["tlpLevel"] == "green"

    def test_machine_formats_print_nothing_else(self, tmp_path):
        """Scenario: machine formats print nothing else"""
        _two_vendor_files(tmp_path)
        result = _invoke(tmp_path, VENDOR, "--format", "json")

        json.loads(result.stdout)
        assert "narrowed" not in result.stderr

    def test_org_layer_and_command_line_are_not_reported(self, tmp_path):
        """Scenario: org layer and command line are not reported"""
        org = 'exclude_paths = ["dist/**"]\n' + LIGHT_ORG + "[thresholds]\nmedium = 0.7\n"
        _files(tmp_path / "repo", "app.py", "dist/a.js", "docs/b.md")
        flags = ("--exclude", "docs/**", "--disable-plugin", "gitleaks")
        plain = _invoke(tmp_path, None, "--non-interactive", *flags, org_toml=org)
        as_json = _invoke(tmp_path, None, "--format", "json", *flags, org_toml=org)

        assert "Scan narrowed" not in plain.output
        assert _coverage(as_json) == EMPTY_SUMMARY


class TestNamesOnly:
    """Rule: names and counts only"""

    def test_a_plugin_table_the_repository_names_does_not_reach_the_report(self, tmp_path):
        hostile = json.dumps("evil\x1b[2J\nTLP: GREEN")
        _two_vendor_files(tmp_path)
        result = _invoke(
            tmp_path,
            VENDOR + f"[plugins.{hostile}]\nlevel = 9\n",
            "--format",
            "json",
        )

        assert "evil" not in result.stdout
        assert [o["option"] for o in _coverage(result)["options"]] == ["exclude_paths"]

    def test_save_reports_the_record_of_the_saved_layer(self, tmp_path):
        from zeppelin.config import save_repo_config

        pytest.importorskip("tomli_w")
        repo, _ = _layers(tmp_path, None)
        config = load_config(repo)
        config.thresholds.medium = 0.7
        schemas = {name: registry.get_schema(name) for name in registry.available}
        saved = save_repo_config(repo, config, schemas)

        assert _options(saved.repo_narrowing) == [("thresholds.medium", "raised")]
        assert load_config(repo).repo_narrowing == saved.repo_narrowing


class TestSettingsSave:
    def test_record_after_a_save_in_the_settings_screen(self, tmp_path):
        """Scenario: record after a save in the settings screen"""
        pytest.importorskip("textual")
        import asyncio

        from zeppelin.tui.app import ZeppelinApp
        from zeppelin.tui.settings import SettingsScreen

        repo, _ = _layers(tmp_path, None)

        async def _test():
            app = ZeppelinApp(scan_path=repo, config=load_config(repo))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                before = app.config.repo_narrowing
                screen = SettingsScreen(app.scan_path, app.file_config)
                await app.push_screen(screen)
                await pilot.pause()
                screen._on_threshold_edited("medium", 0.7)
                await pilot.press("s")
                await pilot.pause()
                return before, app.config.repo_narrowing

        before, after = asyncio.run(_test())

        assert before == NO_REPO_NARROWING
        assert _options(after) == [("thresholds.medium", "raised")]
        assert _options(load_config(repo).repo_narrowing) == [("thresholds.medium", "raised")]
