"""Integration tests for scanner caching behavior.

Spec: pipeline-cache

These tests exercise the scanner's caching pipeline end-to-end: cache reads,
cache writes, invalidation on file change, and interactions with allow-list
resolution. All test data uses fake / anonymized values.

The Scanner is instantiated with ``cache_mode`` — a parameter added as part
of the scan cache feature. The tests assume the following interface:

    Scanner(config, cache_mode="auto")    # load, use, and write cache (default)
    Scanner(config, cache_mode="read-only")  # use but never write cache
    Scanner(config, cache_mode="off")     # ignore cache entirely

These tests will be skipped if the cache_mode parameter is not yet available,
allowing them to be written in parallel with the implementation.
"""

import json
from pathlib import Path

import pytest

from zeppelin.cache import CACHE_FILENAME
from zeppelin.config import ZeppelinConfig
from zeppelin.models import Category
from zeppelin.scanner import Scanner


def _make_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    """Create a temporary repository with the given file contents."""
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp_path


def _scanner(config: ZeppelinConfig, cache_mode: str) -> Scanner:
    """Construct a Scanner with cache_mode, skipping if not yet implemented."""
    try:
        return Scanner(config, cache_mode=cache_mode)
    except TypeError as exc:
        pytest.skip(f"cache_mode not yet implemented: {exc}")


class TestScannerCacheIntegration:
    def test_second_scan_uses_cache(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: auto mode serves cached results on second scan"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})  # Dutch BSN
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan — full, populates cache
        scanner1 = _scanner(config, "auto")
        result1 = scanner1.scan(repo)
        assert (repo / CACHE_FILENAME).exists()

        # Second scan — should serve results from cache
        scanner2 = _scanner(config, "auto")
        result2 = scanner2.scan(repo)

        # Findings must match — same data, same plugin, same file
        assert len(result1.findings) == len(result2.findings)

    def test_modified_file_rescanned(self, tmp_path):
        """SPEC pipeline-cache/cache-key: file content change invalidates entry (integration)"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        _scanner(config, "auto").scan(repo)

        # Overwrite with content that produces no findings
        (repo / "data.csv").write_text("no pii here", encoding="utf-8")
        result = _scanner(config, "auto").scan(repo)

        pii_findings = [f for f in result.findings if f.category == Category.PII]
        assert len(pii_findings) == 0

    def test_no_cache_mode(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: off mode does not create cache file"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        _scanner(config, "off").scan(repo)
        assert not (repo / CACHE_FILENAME).exists()

    def test_readonly_cache_not_updated(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: read-only mode does not modify cache file"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan in auto mode creates the cache
        _scanner(config, "auto").scan(repo)
        cache_path = repo / CACHE_FILENAME
        original_content = cache_path.read_text(encoding="utf-8")

        # Add a new file that would normally update the cache
        (repo / "new.py").write_text("new_email@test.com", encoding="utf-8")

        # Read-only scan must not modify the cache file
        _scanner(config, "read-only").scan(repo)
        assert cache_path.read_text(encoding="utf-8") == original_content

    def test_cache_file_not_scanned(self, tmp_path):
        """SPEC pipeline-cache/cache-file-excluded: cache file at root not scanned

        After the first scan the cache file is written to the repo root and
        contains serialized finding data (including matched text). A naive
        scanner would pick up those strings as new findings on the next run.
        """
        repo = _make_repo(tmp_path, {"app.py": "test@real.com"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan creates the cache (which contains the email match text)
        _scanner(config, "auto").scan(repo)
        assert (repo / CACHE_FILENAME).exists()

        # Second scan must not report findings whose file_path is the cache file
        result = _scanner(config, "auto").scan(repo)
        cache_findings = [f for f in result.findings if CACHE_FILENAME in f.file_path]
        assert cache_findings == []

    def test_cache_file_in_subdirectory_not_scanned(self, tmp_path):
        """SPEC pipeline-cache/cache-file-excluded: cache file in subdirectory not scanned

        When scanning from a parent directory, a .zeppelin-cache.json created
        in a child project (e.g., src/connectors/.zeppelin-cache.json) must not
        be picked up as a scannable file — its serialized finding data would
        produce false positives.
        """
        repo = _make_repo(
            tmp_path,
            {
                "app.py": "test@real.com",
                f"src/connectors/{CACHE_FILENAME}": (
                    '{"entries": {"data.csv": {"regex_pii": '
                    '{"file_hash": "abc", "plugin_version": "1.0.0", '
                    '"findings": [{"match": "secret@corp.com"}]}}}}'
                ),
            },
        )
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        result = _scanner(config, "auto").scan(repo)
        cache_findings = [f for f in result.findings if CACHE_FILENAME in f.file_path]
        assert cache_findings == []

    def test_allow_list_reapplied_to_cached_findings(self, tmp_path):
        """SPEC pipeline-cache/raw-findings-cached: allow-list applied to cached findings

        The cache stores raw (pre-allow-list) findings. The allow-list may
        change between scans, so allow-list resolution must always be applied
        to cached results — never persisted as part of the cache entry.
        """
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan — findings not allowed
        result1 = _scanner(config, "auto").scan(repo)
        bsn_findings = [f for f in result1.findings if f.rule_id == "bsn"]
        assert len(bsn_findings) >= 1
        assert not bsn_findings[0].allowed

        # Write an allow entry for this finding
        allow_file = repo / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "test fixture"\n',
            encoding="utf-8",
        )

        # Second scan — file unchanged, so result comes from cache; but the
        # allow-list has changed, so the finding should now be marked allowed
        result2 = _scanner(config, "auto").scan(repo)
        bsn_findings2 = [f for f in result2.findings if f.rule_id == "bsn"]
        assert len(bsn_findings2) >= 1
        assert bsn_findings2[0].allowed

    def test_deleted_file_evicted_from_cache(self, tmp_path):
        """SPEC pipeline-cache/eviction: deleted file evicted (integration)"""
        repo = _make_repo(
            tmp_path,
            {
                "a.py": "test@real.com",
                "b.py": "other@real.com",
            },
        )
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        _scanner(config, "auto").scan(repo)

        # Delete one file and re-scan
        (repo / "b.py").unlink()

        result = _scanner(config, "auto").scan(repo)
        # Findings from the deleted file must not appear
        assert all(f.file_path != "b.py" for f in result.findings)

    def test_single_file_scan_does_not_evict_other_cache_entries(self, tmp_path):
        """SPEC pipeline-cache/eviction: single-file scan does not evict other entries"""
        repo = _make_repo(
            tmp_path,
            {
                "a.py": "test@real.com",
                "b.py": "other@real.com",
            },
        )
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # Full scan to populate cache for both files
        _scanner(config, "auto").scan(repo)
        cache_path = repo / CACHE_FILENAME
        assert cache_path.exists()

        cache_before = json.loads(cache_path.read_text(encoding="utf-8"))["entries"]
        assert "a.py" in cache_before
        assert "b.py" in cache_before

        # Single-file scan of a.py — must NOT evict b.py from cache
        _scanner(config, "auto").scan(repo / "a.py")

        cache_after = json.loads(cache_path.read_text(encoding="utf-8"))["entries"]
        assert "a.py" in cache_after
        assert "b.py" in cache_after, "Single-file scan evicted unrelated cache entry"

    def test_auto_mode_creates_cache_file(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: auto mode creates cache file"""
        repo = _make_repo(tmp_path, {"app.py": "test@real.com"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        _scanner(config, "auto").scan(repo)
        assert (repo / CACHE_FILENAME).exists()

    def test_default_cache_mode_is_auto(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: default mode is auto (creates cache file)"""
        repo = _make_repo(tmp_path, {"app.py": "test@real.com"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # Construct Scanner without explicit cache_mode — should default to "auto"
        scanner = Scanner(config)
        scanner.scan(repo)
        assert (repo / CACHE_FILENAME).exists()

    def test_plugin_without_supports_cache_attr_uses_cache(self, tmp_path):
        """SPEC pipeline-cache/plugin-opt-out: plugin without supports_cache uses cache

        When a plugin does not define supports_cache at all, it defaults to
        True and its results should be cached normally.
        """
        repo = _make_repo(tmp_path, {"app.py": "test@real.com"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        from zeppelin.plugins.base import registry

        plugin = registry.get("regex_pii")
        # Temporarily remove supports_cache to test the default
        had_attr = hasattr(plugin, "supports_cache")
        original_val = getattr(plugin, "supports_cache", None)

        try:
            if had_attr:
                delattr(plugin, "supports_cache")

            # First scan — populates cache
            _scanner(config, "auto").scan(repo)
            assert (repo / CACHE_FILENAME).exists()

            # Verify cache has entries for our file
            cache_data = json.loads((repo / CACHE_FILENAME).read_text(encoding="utf-8"))
            assert "app.py" in cache_data["entries"]
        finally:
            if had_attr:
                plugin.supports_cache = original_val

    def test_off_mode_still_produces_findings(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: off mode performs a full scan and returns findings"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        result = _scanner(config, "off").scan(repo)
        # Should still find the BSN even without caching
        bsn_findings = [f for f in result.findings if f.rule_id == "bsn"]
        assert len(bsn_findings) >= 1

    def test_readonly_mode_uses_cached_results(self, tmp_path):
        """SPEC pipeline-cache/cache-modes: read-only mode serves results from cache"""
        repo = _make_repo(tmp_path, {"data.csv": "123456782"})
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # First scan in auto mode to populate cache
        result1 = _scanner(config, "auto").scan(repo)

        # Read-only scan should produce the same findings
        result2 = _scanner(config, "read-only").scan(repo)
        assert len(result1.findings) == len(result2.findings)

    def test_plugin_config_change_invalidates_cache(self, tmp_path):
        """SPEC pipeline-cache/cache-key: plugin config change invalidates cached entry

        A change to plugin configuration must cause a cache miss even when the
        file content and plugin version are unchanged. This ensures that config
        options like false_positive_hints take effect without a manual cache wipe.
        """
        repo = _make_repo(tmp_path, {"data.csv": "123456782,user@real.com"})  # BSN + email

        # First scan with default (empty) config — finds the BSN
        config1 = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result1 = _scanner(config1, "auto").scan(repo)
        bsn_before = [f for f in result1.findings if f.rule_id == "bsn"]
        assert len(bsn_before) >= 1, "BSN should be found on first scan"

        # Second scan with same config — cache hit, same findings
        result_cached = _scanner(config1, "auto").scan(repo)
        assert len(result_cached.findings) == len(result1.findings)

        # Third scan with a config that disables BSN detection — must be a cache miss
        # so the plugin re-runs with the new config and stops returning the BSN finding
        config2 = ZeppelinConfig(
            plugins_enabled=["regex_pii"],
            plugin_configs={"regex_pii": {"enabled_detectors": ["email"]}},
        )
        result2 = _scanner(config2, "auto").scan(repo)
        bsn_after = [f for f in result2.findings if f.rule_id == "bsn"]
        assert len(bsn_after) == 0, (
            "config change must invalidate cache and re-run plugin; "
            "BSN should not appear when enabled_detectors=['email']"
        )
        # Positive assertion: email detector ran, proving the plugin actually executed
        # (rules out a silent failure that returns [] and also passes the negative check)
        email_after = [f for f in result2.findings if f.rule_id == "email"]
        assert len(email_after) >= 1, (
            "email detector should have found findings after cache miss"
            " with enabled_detectors=['email']"
        )
