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

The cache file is untrusted input: whoever can write it (anyone who can commit
it) can make a cached plugin report any file as clean. Loading therefore only
guarantees that a cache cannot crash the scan, attribute findings to another
file or plugin, or carry values the scanner itself would never produce; it
cannot prove that an entry's findings are what the plugin would find.

What is stored is reduced to what replay needs: the raw match (finding ids,
allow-list matching and TUI unmasking depend on it), the printed projection of
the description and metadata, and no ``context``. The file is still as
sensitive as the secrets it lists, so it is written with mode 0600, atomically,
and never through a symlink.
"""

import hashlib
import json
import logging
import math
import os
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zeppelin.fileutil import BINARY, TOO_LARGE, open_regular
from zeppelin.models import Category, Finding, Severity
from zeppelin.redaction import public_description, public_metadata

logger = logging.getLogger(__name__)

_CACHE_VERSION = 4
CACHE_FILENAME = ".zeppelin-cache.json"

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_TMPFILE = getattr(os, "O_TMPFILE", 0)
_DIR_FD = os.open in os.supports_dir_fd and os.rename in os.supports_dir_fd

_FINDING_KEYS = frozenset(
    {
        "rule_id",
        "category",
        "severity",
        "confidence",
        "file_path",
        "line_number",
        "commit",
        "match",
        "description",
        "plugin",
        "metadata",
    }
)
_ENTRY_KEYS = frozenset({"file_hash", "plugin_version", "config_hash", "findings", "not_read"})
_TOP_LEVEL_KEYS = frozenset({"version", "entries"})
_CACHED_NOT_READ = (None, BINARY, TOO_LARGE)


@dataclass(slots=True)
class CacheEntry:
    """A cached result for one (file, plugin) pair, validated on lookup by
    file_hash, plugin_version, and config_hash.

    ``not_read`` is why the plugin could not read the file, or None if it did.
    """

    file_hash: str
    plugin_version: str
    config_hash: str
    findings: list[Finding]
    not_read: str | None = None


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
        entry = self.lookup_entry(file_path, plugin_name, file_hash, plugin_version, config_hash)
        return None if entry is None else entry.findings

    def lookup_entry(
        self,
        file_path: str,
        plugin_name: str,
        file_hash: str,
        plugin_version: str,
        config_hash: str,
    ) -> CacheEntry | None:
        """Return the whole entry on hit (see ``lookup``), or None on miss."""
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
        return entry

    def store(
        self,
        file_path: str,
        plugin_name: str,
        file_hash: str,
        plugin_version: str,
        config_hash: str,
        findings: list[Finding],
        not_read: str | None = None,
    ) -> None:
        """Store (or overwrite) a cache entry."""
        if file_path not in self._entries:
            self._entries[file_path] = {}
        self._entries[file_path][plugin_name] = CacheEntry(
            file_hash=file_hash,
            plugin_version=plugin_version,
            config_hash=config_hash,
            findings=findings,
            not_read=not_read,
        )

    def evict_missing_files(self, existing_files: set[str]) -> int:
        """Remove entries for files that no longer exist. Returns eviction count."""
        stale = [fp for fp in self._entries if fp not in existing_files]
        for fp in stale:
            del self._entries[fp]
        return len(stale)

    @staticmethod
    def load(cache_path: Path) -> "ScanCache":
        """Load a cache from JSON. Returns an empty cache on any error.

        What a cache is and which entries are valid is ``parse_cache_file``'s
        decision. A rejected entry is dropped whole, so its file is rescanned
        rather than replayed with some of its findings missing.
        """
        cache = ScanCache()
        try:
            data = _read_regular_file(cache_path)
        except Exception:
            logger.warning("Could not read cache file %s — starting fresh", cache_path)
            return cache
        if data is None:
            return cache
        # Info, not warning: the scan reports a file with this name that is
        # not a valid cache once, and a second line would say the same.
        parsed = parse_cache_file(data)
        if parsed is None:
            logger.info("%s is not a cache in the current format — starting fresh", cache_path)
            return cache
        cache._entries, rejected = parsed
        if rejected:
            logger.info(
                "Ignored %d invalid cache entries in %s; those files are rescanned",
                rejected,
                cache_path,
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
                    "not_read": entry.not_read,
                }

        data = {"version": _CACHE_VERSION, "entries": entries}
        # A file name that is not valid UTF-8 is held as a str with surrogate
        # escapes, and the cache must key it losslessly so the file is found
        # again. Inside a JSON string, json.dumps has already escaped every
        # backslash, so "backslashreplace" turns each surrogate into exactly
        # the JSON escape "\udcNN": the file stays valid UTF-8 and json.loads
        # restores the original name.
        try:
            _write_private_file(
                cache_path,
                json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8", "backslashreplace"),
            )
        except Exception:
            logger.warning("Failed to write cache file %s", cache_path, exc_info=True)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object, refusing a repeated key.

    ``json`` keeps the last value of a repeated key, so the first could hold
    anything and never be seen by validation.
    """
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("repeated key")
    return obj


def parse_cache_file(data: bytes) -> tuple[dict[str, dict[str, CacheEntry]], int] | None:
    """Return the valid entries of a cache in the current format and how many were rejected.

    ``None`` when *data* is not a cache in the current format: not UTF-8 JSON,
    a repeated key, a top level other than exactly ``version`` and
    ``entries``, or another version. This and ``_entry_from_dict`` are the one
    definition the loader and ``is_cache_file`` share.

    The file is untrusted: no content may crash the scan (deep nesting raises
    RecursionError, a huge file MemoryError), so anything that goes wrong
    while parsing means "not a cache".
    """
    try:
        raw = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
    except Exception:
        return None
    if not isinstance(raw, dict) or raw.keys() != _TOP_LEVEL_KEYS:
        return None
    version = raw["version"]
    if type(version) is not int or version != _CACHE_VERSION:
        return None
    if not isinstance(raw["entries"], dict):
        return None

    entries: dict[str, dict[str, CacheEntry]] = {}
    rejected = 0
    for file_path, plugins in raw["entries"].items():
        # The scanner never writes a file without an entry: an empty object
        # would be a key of free text that no validation looks at.
        if not isinstance(plugins, dict) or not plugins:
            rejected += 1
            continue
        for plugin_name, entry_data in plugins.items():
            try:
                entry = _entry_from_dict(file_path, plugin_name, entry_data)
            except Exception:
                entry = None
            if entry is None:
                rejected += 1
                continue
            entries.setdefault(file_path, {})[plugin_name] = entry
    return entries, rejected


def cache_file_problem(data: bytes) -> str | None:
    """Why *data* is not a valid Zeppelin cache, in a few words; ``None`` when it is one.

    Valid means the current format with no entry rejected. One rejected entry
    is enough for a problem: whatever made it invalid is content the scanner
    did not write. ``None`` is not proof the scanner wrote the file; a
    finding's ``match`` and the other strings of a well-formed entry are free
    text.

    Entry validation checks a finding's metadata against what its plugin
    declares, so call this with the plugins registered that the scan runs with.
    """
    parsed = parse_cache_file(data)
    if parsed is not None:
        return "entries this version of Zeppelin did not write" if parsed[1] else None
    try:
        raw = json.loads(data.decode("utf-8"))
    except Exception:
        return "not a Zeppelin cache"
    version = raw.get("version") if isinstance(raw, dict) else None
    if type(version) is int and version < _CACHE_VERSION:
        return "older cache format"
    if type(version) is int and version > _CACHE_VERSION:
        return "newer cache format"
    return "not a Zeppelin cache"


def is_cache_file(data: bytes) -> bool:
    """Whether *data* is a valid Zeppelin cache (see ``cache_file_problem``).

    The scan leaves a ``.zeppelin-cache.json`` out only when this says yes.
    """
    return cache_file_problem(data) is None


@contextmanager
def _directory(path: Path) -> Iterator[int | None]:
    """Yield a descriptor for ``path`` (None where ``dir_fd`` is unsupported).

    Every later step names the cache file relative to this descriptor, so the
    directory cannot be swapped for another one between the checks and the
    write.
    """
    if not _DIR_FD:
        yield None
        return
    fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        yield fd
    finally:
        os.close(fd)


def _name(directory: Path, name: str, dir_fd: int | None) -> str:
    return name if dir_fd is not None else str(directory / name)


def _read_regular_file(path: Path) -> bytes | None:
    """Return the file's bytes, or None if it is absent or not a regular file."""
    try:
        with _directory(path.parent) as dir_fd:
            name = _name(path.parent, path.name, dir_fd)
            try:
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if not stat.S_ISREG(st.st_mode):
                logger.warning("Ignoring cache file %s: not a regular file", path)
                return None
            fd = os.open(
                name,
                os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY,
                dir_fd=dir_fd,
            )
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    logger.warning("Ignoring cache file %s: not a regular file", path)
                    return None
                return f.read()
    except FileNotFoundError:
        return None


def _write_private_file(path: Path, data: bytes) -> None:
    """Replace ``path`` atomically with a new mode-0600 file holding ``data``.

    The data goes to a new file in the same directory, which only then gets
    the cache file's name; a rename replaces the directory entry itself, so a
    symlink or hard link at ``path`` is never written through. An existing
    ``path`` that is not a regular file (a symlink, say) is left alone and
    nothing is written.
    """
    with _directory(path.parent) as dir_fd:
        target = _name(path.parent, path.name, dir_fd)
        try:
            st = os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(st.st_mode):
                logger.warning("Not writing cache file %s: not a regular file", path)
                return
        if dir_fd is not None and _O_TMPFILE and _write_unnamed(path.name, dir_fd, data):
            return
        _write_named(path, dir_fd, data)


def _write_unnamed(name: str, dir_fd: int, data: bytes) -> bool:
    """Write through an unnamed ``O_TMPFILE`` inode, named only once complete.

    A process killed before that leaves nothing in the directory. Returns
    False where the platform or file system does not support it.
    """
    try:
        fd = os.open(".", _O_TMPFILE | os.O_WRONLY | _O_CLOEXEC, 0o600, dir_fd=dir_fd)
    except OSError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        # linkat(AT_SYMLINK_FOLLOW) on the /proc link needs no privileges;
        # AT_EMPTY_PATH would need CAP_DAC_READ_SEARCH.
        source = f"/proc/self/fd/{f.fileno()}"
        try:
            os.link(source, name, dst_dir_fd=dir_fd)
            return True
        except FileExistsError:
            pass
        except OSError:
            return False
        # linkat cannot replace an existing name: link to a unique name, then
        # rename over the cache file (the only moment a named copy exists).
        tmp = f"{name}.{secrets.token_hex(8)}.tmp"
        try:
            os.link(source, tmp, dst_dir_fd=dir_fd)
        except OSError:
            return False
        try:
            os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp, dir_fd=dir_fd)
            raise
        return True


def _write_named(path: Path, dir_fd: int | None, data: bytes) -> None:
    """Write to a named temporary file and rename it over ``path``.

    A hard kill can leave the temporary file behind; it is then an ordinary
    file, which the next scan scans like any other.
    """
    target = _name(path.parent, path.name, dir_fd)
    tmp = _name(path.parent, f"{path.name}.{secrets.token_hex(8)}.tmp", dir_fd)
    fd = os.open(
        tmp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC | _O_BINARY,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise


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

    The raw match is kept: finding ids, allow-list matching and TUI unmasking
    need it. The description and metadata are stored as every report prints
    them (see ``zeppelin.redaction``), which is what replay needs, and
    ``context`` is not stored: nothing reads it after the plugin returns.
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
        "description": public_description(finding),
        "plugin": finding.plugin,
        "metadata": public_metadata(finding),
    }


def _entry_from_dict(file_path: Any, plugin_name: Any, data: Any) -> CacheEntry | None:
    """Return the entry if every field has a value the scanner could have written."""
    if not isinstance(file_path, str) or not isinstance(plugin_name, str):
        return None
    if not isinstance(data, dict) or data.keys() != _ENTRY_KEYS:
        return None
    file_hash = data["file_hash"]
    plugin_version = data["plugin_version"]
    config_hash = data["config_hash"]
    raw_findings = data["findings"]
    if not (
        isinstance(file_hash, str)
        and isinstance(plugin_version, str)
        and isinstance(config_hash, str)
        and isinstance(raw_findings, list)
        and data["not_read"] in _CACHED_NOT_READ
    ):
        return None
    findings: list[Finding] = []
    for raw in raw_findings:
        finding = _finding_from_dict(raw, file_path, plugin_name)
        if finding is None:
            return None
        findings.append(finding)
    return CacheEntry(file_hash, plugin_version, config_hash, findings, data["not_read"])


def _finding_from_dict(data: Any, file_path: str, plugin_name: str) -> Finding | None:
    """Deserialize a cached finding, or None if it is not one this entry can hold.

    A finding must belong to the file and plugin its entry is keyed under, so a
    cache cannot place findings on another file or claim another plugin's
    published metadata keys. Its description and metadata must be exactly what
    a report prints for it, so they cannot carry a value a plugin never
    declared public, or a pipeline flag that is not a boolean.
    """
    if not isinstance(data, dict) or data.keys() != _FINDING_KEYS:
        return None
    confidence = data["confidence"]
    line_number = data["line_number"]
    try:
        category = Category(data["category"])
        severity = Severity(data["severity"])
    except ValueError:
        return None
    if not (
        isinstance(data["rule_id"], str)
        and data["rule_id"]
        and data["file_path"] == file_path
        and data["plugin"] == plugin_name
        and type(confidence) in (int, float)
        and math.isfinite(confidence)
        and 0.0 <= confidence <= 1.0
        and (line_number is None or (type(line_number) is int and line_number >= 1))
        and (data["commit"] is None or isinstance(data["commit"], str))
        and isinstance(data["match"], str)
        and isinstance(data["description"], str)
        and isinstance(data["metadata"], dict)
    ):
        return None
    finding = Finding(
        rule_id=data["rule_id"],
        category=category,
        severity=severity,
        confidence=float(confidence),
        file_path=file_path,
        line_number=line_number,
        commit=data["commit"],
        match=data["match"],
        description=data["description"],
        plugin=plugin_name,
        metadata=data["metadata"],
    )
    # The scanner only ever stores the printed projection, which is a fixed
    # point of the projection; anything else was not written by the scanner.
    if (
        public_metadata(finding) != finding.metadata
        or public_description(finding) != finding.description
    ):
        return None
    return finding
