"""Scan cache for incremental scanning.

Caches plugin results per file so unchanged files can skip re-scanning.
Each entry is keyed by (file_path, plugin_name) and validated against the
file's SHA-256 hash, the plugin's version string, and a hash of the plugin's
effective configuration. A cache hit means the file content, plugin logic,
and plugin configuration have not changed since the last scan.

Cache modes:
    auto       Load cache, use hits, write updated cache after scan (default).
    read-only  Load cache and use hits, but never write updates.
    off        Ignore cache entirely — full scan every time.
    refresh    Load cache but serve no hits — rescan everything and write the
               rebuilt cache back. Recovery path for poisoned/stale entries.
"""

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zeppelin.fileutil import open_regular
from zeppelin.models import Category, Finding, Severity

logger = logging.getLogger(__name__)

_CACHE_VERSION = 1
CACHE_FILENAME = ".zeppelin-cache.json"


@dataclass(slots=True)
class CacheEntry:
    """A cached result for one (file, plugin) pair, validated on lookup by
    file_hash, plugin_version, and config_hash."""

    file_hash: str
    plugin_version: str
    config_hash: str
    findings: list[Finding]


def compute_config_hash(config: dict[str, Any]) -> str:
    """Return a SHA-256 hex digest of the user-supplied plugin config layer.

    Uses stable JSON encoding (sorted keys, default=str fallback) so the hash
    is deterministic regardless of insertion order or value type.
    """
    serialized = json.dumps(config, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(serialized.encode()).hexdigest()


class ScanCache:
    """In-memory scan cache backed by a JSON file on disk.

    Structure: ``_entries[file_path][plugin_name] = CacheEntry``.
    """

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, CacheEntry]] = {}

    def lookup(
        self,
        file_path: str,
        plugin_name: str,
        file_hash: str,
        plugin_version: str,
        config_hash: str,
    ) -> list[Finding] | None:
        """Return cached findings on hit, or None on miss.

        A hit requires matching file_hash, plugin_version, and config_hash.
        """
        file_entries = self._entries.get(file_path)
        if file_entries is None:
            return None
        entry = file_entries.get(plugin_name)
        if entry is None:
            return None
        if (
            entry.file_hash != file_hash
            or entry.plugin_version != plugin_version
            or entry.config_hash != config_hash
        ):
            return None
        return entry.findings

    def store(
        self,
        file_path: str,
        plugin_name: str,
        file_hash: str,
        plugin_version: str,
        config_hash: str,
        findings: list[Finding],
    ) -> None:
        """Store (or overwrite) a cache entry."""
        if file_path not in self._entries:
            self._entries[file_path] = {}
        self._entries[file_path][plugin_name] = CacheEntry(
            file_hash=file_hash,
            plugin_version=plugin_version,
            config_hash=config_hash,
            findings=findings,
        )

    def evict_missing_files(self, existing_files: set[str]) -> int:
        """Remove entries for files that no longer exist. Returns eviction count."""
        stale = [fp for fp in self._entries if fp not in existing_files]
        for fp in stale:
            del self._entries[fp]
        return len(stale)

    @staticmethod
    def load(cache_path: Path) -> "ScanCache":
        """Load a cache from JSON. Returns an empty cache on any error."""
        cache = ScanCache()
        if not cache_path.is_file():
            return cache
        try:
            raw = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            logger.warning("Could not read cache file %s — starting fresh", cache_path)
            return cache

        if not isinstance(raw, dict) or raw.get("version") != _CACHE_VERSION:
            logger.info("Cache version mismatch — starting fresh")
            return cache

        entries = raw.get("entries", {})
        if not isinstance(entries, dict):
            return cache

        for file_path, plugins in entries.items():
            if not isinstance(plugins, dict):
                continue
            for plugin_name, entry_data in plugins.items():
                if not isinstance(entry_data, dict):
                    continue
                try:
                    findings = [_finding_from_dict(fd) for fd in entry_data.get("findings", [])]
                    cache.store(
                        file_path,
                        plugin_name,
                        entry_data["file_hash"],
                        entry_data["plugin_version"],
                        # Empty string for entries written before config_hash was introduced.
                        # These will always be cache misses, forcing a rescan with proper hashing.
                        entry_data.get("config_hash", ""),
                        findings,
                    )
                except Exception:
                    logger.debug(
                        "Skipping corrupt cache entry %s/%s",
                        file_path,
                        plugin_name,
                    )
        return cache

    def save(self, cache_path: Path) -> None:
        """Write the cache to JSON. Warns on failure — never raises."""
        entries: dict[str, Any] = {}
        for file_path, plugins in self._entries.items():
            entries[file_path] = {}
            for plugin_name, entry in plugins.items():
                entries[file_path][plugin_name] = {
                    "file_hash": entry.file_hash,
                    "plugin_version": entry.plugin_version,
                    "config_hash": entry.config_hash,
                    "findings": [_finding_to_dict(f) for f in entry.findings],
                }

        data = {"version": _CACHE_VERSION, "entries": entries}
        # A file name that is not valid UTF-8 is held as a str with surrogate
        # escapes, and the cache must key it losslessly so the file is found
        # again. Inside a JSON string, json.dumps has already escaped every
        # backslash, so "backslashreplace" turns each surrogate into exactly
        # the JSON escape "\udcNN": the file stays valid UTF-8 and json.loads
        # restores the original name. Every other character is written as
        # before, so the cache of an ordinary repository is byte-identical.
        try:
            cache_path.write_bytes(
                json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8", "backslashreplace")
            )
        except Exception:
            logger.warning("Failed to write cache file %s", cache_path, exc_info=True)


def compute_file_hash(root: Path, relative_path: Path) -> str | None:
    """Return the SHA-256 hex digest of a file, or None on read error."""
    try:
        f = open_regular(root / relative_path)
        if f is None:
            return None
        h = hashlib.sha256()
        with f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Serialize a Finding to a JSON-safe dict.

    Only serializes plugin-set fields. Fields populated by the core engine
    (allowed, allow_reason, trust_level) are NOT cached — they are
    recomputed on every scan run.
    """
    return {
        "rule_id": finding.rule_id,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "commit": finding.commit,
        "match": finding.match,
        "context": finding.context,
        "description": finding.description,
        "plugin": finding.plugin,
        "metadata": finding.metadata,
    }


def _finding_from_dict(data: dict[str, Any]) -> Finding:
    """Deserialize a Finding from a cached dict."""
    return Finding(
        rule_id=data["rule_id"],
        category=Category(data["category"]),
        severity=Severity(data["severity"]),
        confidence=data["confidence"],
        file_path=data["file_path"],
        line_number=data.get("line_number"),
        commit=data.get("commit"),
        match=data.get("match", ""),
        context=data.get("context", ""),
        description=data.get("description", ""),
        plugin=data.get("plugin", ""),
        metadata=data.get("metadata", {}),
    )
