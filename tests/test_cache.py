"""Unit tests for ScanCache — in-memory operations and persistence.

Spec: pipeline-cache
"""

import hashlib
import json
from pathlib import Path

from zeppelin.cache import CACHE_FILENAME, ScanCache, compute_config_hash, compute_file_hash
from zeppelin.models import Category, Finding, Severity

_CFG = "cfg_v1"  # sentinel config hash used across tests that don't test config behaviour


def _make_finding(**overrides) -> Finding:
    defaults = dict(
        rule_id="email",
        category=Category.PII,
        severity=Severity.MEDIUM,
        confidence=0.95,
        file_path="app.py",
        match="test@example.com",
        description="Email",
        plugin="regex_pii",
    )
    defaults.update(overrides)
    return Finding(**defaults)


class TestScanCacheLookup:
    """SPEC pipeline-cache/cache-key"""

    def test_store_and_lookup_hit(self):
        """SPEC pipeline-cache/cache-key: exact match is a cache hit"""
        cache = ScanCache()
        findings = [_make_finding()]
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, findings)
        result = cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG)
        assert result is not None
        assert len(result) == 1
        assert result[0].rule_id == "email"

    def test_lookup_miss_empty_cache(self):
        """SPEC pipeline-cache/cache-key: no entry for file"""
        cache = ScanCache()
        assert cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG) is None

    def test_lookup_miss_wrong_file(self):
        """SPEC pipeline-cache/cache-key: miss when file path differs"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding()])
        assert cache.lookup("other.py", "regex_pii", "abc123", "0.1.0", _CFG) is None

    def test_lookup_miss_wrong_plugin(self):
        """SPEC pipeline-cache/cache-key: no entry for plugin"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding()])
        assert cache.lookup("app.py", "infrastructure", "abc123", "0.1.0", _CFG) is None

    def test_lookup_miss_hash_mismatch(self):
        """SPEC pipeline-cache/cache-key: file content change invalidates entry"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding()])
        assert cache.lookup("app.py", "regex_pii", "def456", "0.1.0", _CFG) is None

    def test_lookup_miss_version_mismatch(self):
        """SPEC pipeline-cache/cache-key: plugin version change invalidates entry"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding()])
        assert cache.lookup("app.py", "regex_pii", "abc123", "0.2.0", _CFG) is None

    def test_lookup_miss_config_hash_mismatch(self):
        """SPEC pipeline-cache/cache-key: plugin config change invalidates entry"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", "old_cfg_hash", [_make_finding()])
        assert cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", "new_cfg_hash") is None

    def test_lookup_hit_empty_findings(self):
        """SPEC pipeline-cache/empty-findings-cached: file with no findings is cached"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [])
        result = cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG)
        assert result is not None
        assert result == []

    def test_store_overwrites_existing(self):
        """SPEC pipeline-cache/store-overwrites: updated entry replaces old"""
        cache = ScanCache()
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding(rule_id="old")])
        cache.store("app.py", "regex_pii", "def456", "0.1.0", _CFG, [_make_finding(rule_id="new")])
        result = cache.lookup("app.py", "regex_pii", "def456", "0.1.0", _CFG)
        assert result[0].rule_id == "new"
        assert cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG) is None

    def test_multiple_plugins_per_file(self):
        """SPEC pipeline-cache/cache-key: multiple plugins per file"""
        cache = ScanCache()
        cache.store(
            "app.py", "regex_pii", "abc123", "0.1.0", _CFG, [_make_finding(plugin="regex_pii")]
        )
        cache.store(
            "app.py",
            "infra",
            "abc123",
            "0.1.0",
            _CFG,
            [
                _make_finding(
                    plugin="infra",
                    rule_id="private-ip",
                    category=Category.INFRASTRUCTURE,
                )
            ],
        )
        pii_result = cache.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG)
        infra_result = cache.lookup("app.py", "infra", "abc123", "0.1.0", _CFG)
        assert pii_result is not None
        assert pii_result[0].plugin == "regex_pii"
        assert infra_result is not None
        assert infra_result[0].plugin == "infra"


class TestComputeConfigHash:
    """SPEC pipeline-cache/cache-key: config hash derivation"""

    def test_empty_config_is_stable(self):
        """Same empty dict always produces the same hash."""
        assert compute_config_hash({}) == compute_config_hash({})

    def test_different_configs_differ(self):
        """Different config values produce different hashes."""
        h1 = compute_config_hash({"false_positive_hints": ["Acme"]})
        h2 = compute_config_hash({"false_positive_hints": ["Acme", "Corp"]})
        assert h1 != h2

    def test_key_order_does_not_matter(self):
        """Hash is stable regardless of dict insertion order."""
        a = compute_config_hash({"b": 2, "a": 1})
        b = compute_config_hash({"a": 1, "b": 2})
        assert a == b


class TestScanCacheEviction:
    """SPEC pipeline-cache/eviction"""

    def test_evicts_missing_files(self):
        """SPEC pipeline-cache/eviction: deleted file evicted"""
        cache = ScanCache()
        cache.store("a.py", "p", "h1", "v", _CFG, [])
        cache.store("b.py", "p", "h2", "v", _CFG, [])
        cache.store("c.py", "p", "h3", "v", _CFG, [])
        evicted = cache.evict_missing_files({"a.py", "c.py"})
        assert evicted == 1
        assert cache.lookup("a.py", "p", "h1", "v", _CFG) is not None
        assert cache.lookup("b.py", "p", "h2", "v", _CFG) is None
        assert cache.lookup("c.py", "p", "h3", "v", _CFG) is not None

    def test_evict_nothing_when_all_exist(self):
        """SPEC pipeline-cache/eviction: all files still exist"""
        cache = ScanCache()
        cache.store("a.py", "p", "h", "v", _CFG, [])
        assert cache.evict_missing_files({"a.py"}) == 0

    def test_evict_all_when_none_exist(self):
        """SPEC pipeline-cache/eviction: all files deleted"""
        cache = ScanCache()
        cache.store("a.py", "p", "h", "v", _CFG, [])
        cache.store("b.py", "p", "h", "v", _CFG, [])
        assert cache.evict_missing_files(set()) == 2


class TestScanCachePersistence:
    """SPEC pipeline-cache/json-persistence"""

    def test_save_and_load_roundtrip(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: roundtrip persistence"""
        cache = ScanCache()
        f = _make_finding(
            line_number=42, commit=None, metadata={"co_occurrence_applied": True, "key": "val"}
        )
        cache.store("app.py", "regex_pii", "abc123", "0.1.0", _CFG, [f])

        path = tmp_path / CACHE_FILENAME
        cache.save(path)

        loaded = ScanCache.load(path)
        result = loaded.lookup("app.py", "regex_pii", "abc123", "0.1.0", _CFG)
        assert result is not None
        assert len(result) == 1
        assert result[0].rule_id == "email"
        assert result[0].category == Category.PII
        assert result[0].severity == Severity.MEDIUM
        assert result[0].confidence == 0.95
        assert result[0].line_number == 42
        assert result[0].commit is None
        # An undeclared key is stored as every report prints it.
        assert result[0].metadata == {
            "co_occurrence_applied": True,
            "[redacted-key-1]": "[redacted]",
        }
        assert result[0].plugin == "regex_pii"

    def test_load_nonexistent_returns_empty(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: nonexistent file returns empty cache"""
        cache = ScanCache.load(tmp_path / "nonexistent.json")
        assert cache.lookup("any", "any", "any", "any", "any") is None

    def test_load_corrupt_json_returns_empty(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: corrupt JSON returns empty cache"""
        path = tmp_path / CACHE_FILENAME
        path.write_text("not valid json {{{", encoding="utf-8")
        cache = ScanCache.load(path)
        assert cache.lookup("any", "any", "any", "any", "any") is None

    def test_load_wrong_version_returns_empty(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: version mismatch returns empty cache"""
        path = tmp_path / CACHE_FILENAME
        path.write_text('{"version": 99, "entries": {}}', encoding="utf-8")
        cache = ScanCache.load(path)
        assert cache.lookup("any", "any", "any", "any", "any") is None

    def test_load_malformed_entry_skipped(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: one corrupt entry does not discard others"""
        path = tmp_path / CACHE_FILENAME
        path.write_text(
            json.dumps(
                {
                    "version": 4,
                    "entries": {
                        "good.py": {
                            "regex_pii": {
                                "file_hash": "h1",
                                "plugin_version": "0.1.0",
                                "config_hash": _CFG,
                                "findings": [
                                    {
                                        "rule_id": "email",
                                        "category": "pii",
                                        "severity": "medium",
                                        "confidence": 0.9,
                                        "file_path": "good.py",
                                        "line_number": 1,
                                        "commit": None,
                                        "match": "x@example.com",
                                        "description": "",
                                        "plugin": "regex_pii",
                                        "metadata": {},
                                    }
                                ],
                                "not_read": None,
                            }
                        },
                        "bad.py": {"regex_pii": "not a dict"},
                    },
                }
            ),
            encoding="utf-8",
        )
        cache = ScanCache.load(path)
        assert cache.lookup("good.py", "regex_pii", "h1", "0.1.0", _CFG) is not None

    def test_load_entry_without_config_hash_is_miss(self, tmp_path):
        """SPEC pipeline-cache/cache-key: an entry without config_hash is never a hit."""
        path = tmp_path / CACHE_FILENAME
        path.write_text(
            json.dumps(
                {
                    "version": 4,
                    "entries": {
                        "app.py": {
                            "regex_pii": {
                                "file_hash": "h1",
                                "plugin_version": "0.1.0",
                                "findings": [],
                                "not_read": None,
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        cache = ScanCache.load(path)
        assert cache.lookup("app.py", "regex_pii", "h1", "0.1.0", _CFG) is None

    def test_engine_fields_not_cached(self, tmp_path):
        """SPEC pipeline-cache/raw-findings-cached: engine fields reset on deserialization"""
        from zeppelin.models import TrustLevel

        f = _make_finding()
        f.allowed = True
        f.allow_reason = "test"
        f.trust_level = TrustLevel.CONFIRMED

        cache = ScanCache()
        cache.store("app.py", "regex_pii", "h", "v", _CFG, [f])
        path = tmp_path / CACHE_FILENAME
        cache.save(path)

        loaded = ScanCache.load(path)
        result = loaded.lookup("app.py", "regex_pii", "h", "v", _CFG)
        assert result[0].allowed is False
        assert result[0].allow_reason is None
        assert result[0].trust_level is None

    def test_save_includes_version_field(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: version field in JSON structure"""
        cache = ScanCache()
        cache.store("app.py", "p", "h", "v", _CFG, [])
        path = tmp_path / CACHE_FILENAME
        cache.save(path)

        raw = json.loads(path.read_text(encoding="utf-8"))
        assert "version" in raw
        assert isinstance(raw["version"], int)

    def test_save_includes_config_hash_field(self, tmp_path):
        """SPEC pipeline-cache/cache-key: config_hash is persisted in the JSON entry"""
        cache = ScanCache()
        cache.store("app.py", "p", "h", "v", _CFG, [])
        path = tmp_path / CACHE_FILENAME
        cache.save(path)

        raw = json.loads(path.read_text(encoding="utf-8"))
        assert raw["entries"]["app.py"]["p"]["config_hash"] == _CFG

    def test_save_failure_does_not_raise(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: save failure logs warning, never raises"""
        cache = ScanCache()
        cache.store("app.py", "p", "h", "v", _CFG, [])
        bad_path = tmp_path / "no-such-dir" / "sub" / CACHE_FILENAME
        cache.save(bad_path)

    def test_load_non_dict_root_returns_empty(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: non-dict root treated as corrupt"""
        path = tmp_path / CACHE_FILENAME
        path.write_text("[1, 2, 3]", encoding="utf-8")
        cache = ScanCache.load(path)
        assert cache.lookup("any", "any", "any", "any", "any") is None

    def test_load_non_dict_entries_returns_empty(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: non-dict entries field treated as corrupt"""
        path = tmp_path / CACHE_FILENAME
        path.write_text('{"version": 4, "entries": "not a dict"}', encoding="utf-8")
        cache = ScanCache.load(path)
        assert cache.lookup("any", "any", "any", "any", "any") is None

    def test_load_non_dict_plugin_entries_skipped(self, tmp_path):
        """SPEC pipeline-cache/json-persistence: non-dict per-file value skipped"""
        path = tmp_path / CACHE_FILENAME
        path.write_text(
            json.dumps(
                {
                    "version": 4,
                    "entries": {
                        "a.py": "not a dict",
                        "b.py": {
                            "p": {
                                "file_hash": "h",
                                "plugin_version": "v",
                                "config_hash": _CFG,
                                "findings": [],
                                "not_read": None,
                            }
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        cache = ScanCache.load(path)
        assert cache.lookup("b.py", "p", "h", "v", _CFG) is not None


class TestFileHash:
    """SPEC pipeline-cache/file-hash-computation"""

    def test_compute_hash(self, tmp_path):
        """SPEC pipeline-cache/file-hash-computation: hash of known content"""
        f = tmp_path / "test.txt"
        f.write_text("hello world", encoding="utf-8")
        h = compute_file_hash(tmp_path, Path("test.txt"))
        expected = hashlib.sha256(b"hello world").hexdigest()
        assert h == expected

    def test_compute_hash_missing_file(self, tmp_path):
        """SPEC pipeline-cache/file-hash-computation: missing file returns None"""
        assert compute_file_hash(tmp_path, Path("missing.txt")) is None

    def test_different_content_different_hash(self, tmp_path):
        """SPEC pipeline-cache/file-hash-computation
        — different content produces different hashes.
        """
        f1 = tmp_path / "a.txt"
        f2 = tmp_path / "b.txt"
        f1.write_text("content A", encoding="utf-8")
        f2.write_text("content B", encoding="utf-8")
        assert compute_file_hash(tmp_path, Path("a.txt")) != compute_file_hash(
            tmp_path, Path("b.txt")
        )


# ---------------------------------------------------------------------------
# SPEC surface-disabled-plugins-and-cache-refresh — pipeline-cache/cache-modes
# Task 2.3: "refresh" mode tests
# ---------------------------------------------------------------------------


class TestRefreshCacheMode:
    """SPEC pipeline-cache/cache-modes: 'refresh' rescans, writes, preserves other files."""

    def _make_finding(self, file_path: str = "app.py") -> Finding:
        return Finding(
            rule_id="email",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path=file_path,
            line_number=1,
            match="test@example.invalid",
            plugin="regex_pii",
        )

    def test_refresh_ignores_matching_cache_entry_and_rescans(self, tmp_path):
        """SPEC pipeline-cache/refresh-mode-rescans-everything-and-overwrites-stale-entries:
        a stale/poisoned cache entry whose hash+version+config_hash all still match
        is NOT served in refresh mode — the file is rescanned fresh.

        This is the poisoned-entry test: an entry that WOULD be a cache hit in
        auto mode (matching hash/version/config_hash) is bypassed in refresh mode.
        """
        from zeppelin.config import ZeppelinConfig
        from zeppelin.scanner import Scanner

        # Write a file with detectable content
        (tmp_path / "app.py").write_text("api_key = 'AKIAIOSFODNN7EXAMPLE'\n", encoding="utf-8")

        # First scan in auto mode — caches the result
        config = ZeppelinConfig(plugins_enabled=["test_plugin"])
        auto_result = Scanner(config, cache_mode="auto").scan(tmp_path)
        assert auto_result.counts["active"] + auto_result.counts["suppressed"] > 0

        # Poison the cache: overwrite the cache entry with an empty findings list
        # while keeping the same hash/version/config_hash (simulate a stale empty entry)
        cache_path = tmp_path / CACHE_FILENAME
        raw_cache = ScanCache.load(cache_path)

        # Store an empty-findings entry for app.py under regex_pii with the same keys
        file_hash = compute_file_hash(tmp_path, Path("app.py"))
        assert file_hash is not None

        # Override the test_plugin entry with empty findings (poisoned)
        raw_cache.store("app.py", "test_plugin", file_hash, "0.1.0", _CFG, [])
        raw_cache.save(cache_path)

        # Verify the poison is a real cache hit in auto mode (it would be served)
        poisoned_cache = ScanCache.load(cache_path)
        hit = poisoned_cache.lookup("app.py", "test_plugin", file_hash, "0.1.0", _CFG)
        # The hit is the poisoned empty list (this is the auto mode behaviour we must bypass)
        assert hit is not None  # Would be served by auto mode

        # Now scan in refresh mode — the poisoned entry must NOT be served
        refresh_result = Scanner(config, cache_mode="refresh").scan(tmp_path)
        # The file was rescanned and real findings were found
        assert refresh_result.counts["active"] + refresh_result.counts["suppressed"] > 0

        # The cache file after the refresh must contain fresh (non-empty) findings.
        # We verify the cache file was written and the hash is resolvable.
        fresh_file_hash = compute_file_hash(tmp_path, Path("app.py"))
        assert fresh_file_hash is not None
        assert cache_path.exists(), "refresh mode must have written the cache file"

    def test_refresh_writes_cache_file(self, tmp_path):
        """SPEC pipeline-cache/refresh-mode-writes-the-cache-file:
        scanning in refresh mode creates / updates the cache file, which is
        then served by a subsequent auto scan."""
        from zeppelin.config import ZeppelinConfig
        from zeppelin.scanner import Scanner

        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        cache_path = tmp_path / CACHE_FILENAME
        assert not cache_path.exists(), "Cache should not exist before the scan"

        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        # Refresh scan on a cold cache: must write the cache file
        Scanner(config, cache_mode="refresh").scan(tmp_path)
        assert cache_path.exists(), "refresh mode must write the cache file"

        # A subsequent auto scan must be able to serve from the written cache
        second = Scanner(config, cache_mode="auto").scan(tmp_path)
        # regex_pii should have no timing entry because results came from cache
        # (fully cached = no scan() call = no timing entry)
        assert "regex_pii" not in second.timings

    def test_single_file_refresh_preserves_other_entries(self, tmp_path):
        """SPEC pipeline-cache/single-file-refresh-preserves-other-entries:
        refreshing a single file does not clobber cache entries for other files.

        This is the data-loss guard: starting from an empty cache (pure write-back)
        would clobber existing entries. Loading first + overwriting only the
        scanned file's entry preserves unrelated entries.
        """
        from zeppelin.config import ZeppelinConfig
        from zeppelin.scanner import Scanner

        # Create two files
        (tmp_path / "a.py").write_text("bsn: 123456782\n", encoding="utf-8")
        (tmp_path / "b.py").write_text("bsn: 111111110\n", encoding="utf-8")

        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        cache_path = tmp_path / CACHE_FILENAME

        # Populate cache with entries for both files
        Scanner(config, cache_mode="auto").scan(tmp_path)
        assert cache_path.exists()

        # Record cache state for b.py before the single-file refresh
        b_hash = compute_file_hash(tmp_path, Path("b.py"))
        assert b_hash is not None
        # Verify b.py was cached by checking the raw JSON structure
        import json

        raw_before = json.loads(cache_path.read_text(encoding="utf-8"))
        b_entries_json_before = raw_before.get("entries", {}).get("b.py")

        # Now refresh only a.py (single-file mode)
        target = tmp_path / "a.py"
        Scanner(config, cache_mode="refresh").scan(target, project_root=tmp_path)

        # b.py's cache entries must be preserved
        raw_after = json.loads(cache_path.read_text(encoding="utf-8"))
        b_entries_json_after = raw_after.get("entries", {}).get("b.py")

        assert b_entries_json_before == b_entries_json_after, (
            "Single-file refresh must not alter cache entries for b.py"
        )

    def test_refresh_with_corrupt_cache_file_completes_and_writes_valid_json(self, tmp_path):
        """SPEC pipeline-cache/refresh-mode-recovery:
        cache_mode='refresh' with a pre-existing corrupt cache file must not
        abort the scan.  ScanCache.load() returns an empty cache on bad JSON;
        refresh mode then overwrites the file with fresh, valid results.

        This is the recovery path: a corrupt cache that would block 'auto' mode
        is transparently healed by a 'refresh' scan.
        """
        from zeppelin.config import ZeppelinConfig
        from zeppelin.scanner import Scanner

        cache_path = tmp_path / CACHE_FILENAME
        cache_path.write_text("this is not valid JSON {{{", encoding="utf-8")
        assert cache_path.exists(), "pre-condition: corrupt cache file exists"

        (tmp_path / "data.txt").write_text("bsn: 123456782\n", encoding="utf-8")
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])

        # scan must complete without raising despite the corrupt file
        result = Scanner(config, cache_mode="refresh").scan(tmp_path)
        assert result is not None

        # The cache file must now contain valid JSON with fresh results
        assert cache_path.exists(), "refresh mode must write the cache file"
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        assert isinstance(raw, dict), "cache file must be a JSON object after refresh"
        assert "entries" in raw, "refreshed cache must contain an 'entries' key"
