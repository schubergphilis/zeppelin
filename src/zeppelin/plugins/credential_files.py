"""Positional credential file parser plugin for Zeppelin.

Parses well-defined credential file formats where the password/secret
occupies a known field position in a structured line or JSON key.

Supported formats:
    .pgpass          — PostgreSQL password file (colon-delimited, field 5)
    .docker/config.json — Docker registry auth (base64 user:password)

Confidence model:

.pgpass password: 0.95
    The format is unambiguous: 5 colon-delimited fields, field 5 is always
    the password.  No other file format uses this structure with this
    filename.  The only uncertainty is whether the file is actually in use,
    which is not our concern.

.pgpass host: delegated to net_classify.classify_host()
    PRIVATE 0.95, INTERNAL 0.90, PUBLIC 0.70 — consistent with the
    infrastructure plugin's confidence tiers for the same host classes.

.docker/config.json password: 0.90
    The ``auths`` → ``auth`` JSON structure with base64-encoded
    ``user:password`` is specific to Docker.  Slightly lower than .pgpass
    because we need to verify the base64 decodes and contains a colon —
    a malformed value could be a non-Docker config.json.

.docker/config.json registry host: 0.85 private/internal, 0.65 public
    Registry hostnames are less certain than .pgpass hosts because
    config.json could contain placeholder or template registries.  Public
    registries (docker.io, ghcr.io) are common defaults with low
    information value, hence 0.65.

Suppression:
    - Wildcard ``*`` passwords in .pgpass
    - Variable references: ``${VAR}``, ``$VAR``
    - Empty passwords
    - .docker/config.json auth that doesn't base64-decode or lacks a colon

Configuration::

    [plugins.credential_files]
    max_file_size = 1000000
"""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any, ClassVar

from zeppelin.fileutil import read_text
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.net_classify import HostClass, classify_host
from zeppelin.plugins.base import ConfigOption, registry
from zeppelin.redaction import credential_free_host, is_plain_host

logger = logging.getLogger(__name__)

_DEFAULT_MAX_FILE_SIZE = 1_000_000  # 1 MB

# Variable reference patterns — suppress passwords that are env var lookups.
_VARIABLE_REF_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\$\{.+\}"),  # ${VAR}
    re.compile(r"^\$[A-Z_][A-Z0-9_]*$"),  # $VAR (entire value is a reference)
]

# Host confidence tiers per HostClass.
_PGPASS_HOST_CONFIDENCE: dict[HostClass, float] = {
    HostClass.PRIVATE: 0.95,
    HostClass.INTERNAL: 0.90,
    HostClass.PUBLIC: 0.70,
}

_DOCKER_HOST_CONFIDENCE: dict[HostClass, float] = {
    HostClass.PRIVATE: 0.85,
    HostClass.INTERNAL: 0.85,
    HostClass.PUBLIC: 0.65,
}


def _is_variable_reference(value: str) -> bool:
    """Return True if *value* looks like a variable/template reference."""
    return any(pat.search(value) for pat in _VARIABLE_REF_PATTERNS)


def _should_suppress_password(value: str) -> bool:
    """Return True if *value* should be suppressed as a password finding.

    Suppresses:
    - Empty strings
    - Wildcard ``*`` (pgpass "match any")
    - Variable references (``${VAR}``, ``$VAR``)
    """
    if not value:
        return True
    if value == "*":
        return True
    return _is_variable_reference(value)


# ---------------------------------------------------------------------------
# .pgpass parser
# ---------------------------------------------------------------------------


def _parse_pgpass_line(raw_line: str) -> list[str] | None:
    """Split a .pgpass line into fields, respecting ``\\:`` escapes.

    Returns a list of 5 fields, or None if the line does not have
    exactly 5 fields (malformed).
    """
    fields: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(raw_line):
        if raw_line[i] == "\\" and i + 1 < len(raw_line) and raw_line[i + 1] == ":":
            # Escaped colon — literal ':'
            current.append(":")
            i += 2
        elif raw_line[i] == ":":
            fields.append("".join(current))
            current = []
            i += 1
        else:
            current.append(raw_line[i])
            i += 1
    fields.append("".join(current))

    if len(fields) != 5:
        return None
    return fields


def _scan_pgpass(text: str, file_path: str, plugin_name: str) -> list[Finding]:
    """Parse a .pgpass file and emit SECRET + INFRASTRUCTURE findings."""
    findings: list[Finding] = []

    for line_num, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()

        # Skip comments and blank lines.
        if not line or line.startswith("#"):
            continue

        fields = _parse_pgpass_line(line)
        if fields is None:
            continue

        host, _port, _database, _user, password = fields

        # --- SECRET finding for password ---
        if not _should_suppress_password(password):
            findings.append(
                Finding(
                    rule_id="pgpass-password",
                    category=Category.SECRET,
                    severity=Severity.CRITICAL,
                    confidence=0.95,
                    file_path=file_path,
                    line_number=line_num,
                    match=password,
                    description="Password in .pgpass file (field 5)",
                    plugin=plugin_name,
                    # The host field as written, but only when it is a host
                    # (or the "*" wildcard): metadata is printed in reports.
                    metadata={
                        **({"host": host} if host == "*" or is_plain_host(host) else {}),
                        "format": "pgpass",
                    },
                )
            )

        # --- INFRASTRUCTURE finding for host ---
        if host and host != "*":
            host_class = classify_host(host)
            confidence = _PGPASS_HOST_CONFIDENCE.get(host_class)
            if confidence is not None:
                findings.append(
                    Finding(
                        rule_id="pgpass-host",
                        category=Category.INFRASTRUCTURE,
                        severity=Severity.LOW,
                        confidence=confidence,
                        file_path=file_path,
                        line_number=line_num,
                        match=host,
                        description=f"Host in .pgpass file ({host_class})",
                        plugin=plugin_name,
                        metadata={
                            "host_class": str(host_class),
                            "format": "pgpass",
                        },
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# .docker/config.json parser
# ---------------------------------------------------------------------------


def _scan_docker_config(text: str, file_path: str, plugin_name: str) -> list[Finding]:
    """Parse a Docker config.json and emit SECRET + INFRASTRUCTURE findings."""
    findings: list[Finding] = []

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []

    if not isinstance(data, dict):
        return []

    auths = data.get("auths")
    if not isinstance(auths, dict):
        return []

    for registry_host, entry in auths.items():
        if not isinstance(entry, dict):
            continue

        # The key as written can carry credentials ("user:password@host", a
        # token in the path or query). Metadata is printed in reports, so only
        # its host[:port] is kept there — or nothing, when that is not certain.
        registry_location = (
            credential_free_host(registry_host) if isinstance(registry_host, str) else None
        )

        auth_value = entry.get("auth")
        if not isinstance(auth_value, str) or not auth_value:
            continue

        # Decode base64 auth.
        try:
            decoded = base64.b64decode(auth_value).decode("utf-8", errors="replace")
        except Exception:
            # Not valid base64 — suppress.
            continue

        # Must contain a colon separating user:password.
        if ":" not in decoded:
            continue

        _user, password = decoded.split(":", 1)

        # --- SECRET finding for password ---
        if not _should_suppress_password(password):
            findings.append(
                Finding(
                    rule_id="docker-auth-password",
                    category=Category.SECRET,
                    severity=Severity.CRITICAL,
                    confidence=0.90,
                    file_path=file_path,
                    line_number=None,  # JSON — no meaningful line number
                    match=password,
                    description="Password in Docker config.json (base64 auth)",
                    plugin=plugin_name,
                    metadata={
                        **({"registry": registry_location} if registry_location else {}),
                        "format": "docker-config",
                    },
                )
            )

        # --- INFRASTRUCTURE finding for registry host ---
        if registry_host:
            # Docker uses "https://index.docker.io/v1/" as default —
            # strip protocol and path to get the hostname.
            hostname = registry_host
            if "://" in hostname:
                hostname = hostname.split("://", 1)[1]
            hostname = hostname.split("/")[0]
            # Strip port if present.
            hostname = hostname.split(":")[0]

            if hostname:
                host_class = classify_host(hostname)
                confidence = _DOCKER_HOST_CONFIDENCE.get(host_class)
                if confidence is not None:
                    findings.append(
                        Finding(
                            rule_id="docker-auth-registry",
                            category=Category.INFRASTRUCTURE,
                            severity=Severity.LOW,
                            confidence=confidence,
                            file_path=file_path,
                            line_number=None,
                            match=hostname,
                            description=f"Docker registry host ({host_class})",
                            plugin=plugin_name,
                            metadata={
                                "host_class": str(host_class),
                                **(
                                    {"registry_key": registry_location}
                                    if registry_location
                                    else {}
                                ),
                                "format": "docker-config",
                            },
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Filename dispatch
# ---------------------------------------------------------------------------

# Map of (basename or path suffix) to parser function.
# Each parser takes (text, file_path, plugin_name) and returns findings.
_PARSERS: dict[str, Any] = {
    ".pgpass": _scan_pgpass,
    ".docker/config.json": _scan_docker_config,
}


def _match_parser(file_path: str) -> Any | None:
    """Return the parser function for *file_path*, or None if no match.

    Checks basename for simple filenames (.pgpass) and path suffix
    for compound paths (.docker/config.json).
    """
    # Normalize to forward slashes for matching.
    normalized = file_path.replace("\\", "/")

    # Check compound path suffixes first (more specific).
    if normalized.endswith(".docker/config.json"):
        return _PARSERS[".docker/config.json"]

    # Check basename.
    # Extract the last path component.
    basename = normalized.rsplit("/", 1)[-1] if "/" in normalized else normalized
    return _PARSERS.get(basename)


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------


@registry.register
class CredentialFilesPlugin:
    """Positional credential file parser.

    Parses structured credential files where secrets live at known field
    positions: .pgpass (field 5) and .docker/config.json (base64 auth).

    Emits dual findings: SECRET for passwords and INFRASTRUCTURE for
    hostnames classified as private, internal, or public.

    Configuration (all optional)::

        [plugins.credential_files]
        max_file_size = 1000000
    """

    name = "credential_files"
    # 0.1.1: metadata no longer stores the Docker ``auths`` key or the .pgpass
    # host field as written (``registry``, ``registry_key``, ``host``) — only a
    # verified host[:port]. Bumped so cached findings that still carry the raw
    # key are not replayed. Detection is unchanged.
    version = "0.1.1"
    categories: ClassVar[list[Category]] = [Category.SECRET, Category.INFRASTRUCTURE]
    # Values printed in reports (see zeppelin.redaction). ``host`` is a
    # verified bare host (or "*"); ``registry`` and ``registry_key`` are the
    # host[:port] of the registry key, never the key as written. ``format``
    # and ``host_class`` are fixed vocabularies.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {"format", "host", "host_class", "registry", "registry_key"}
    )

    def __init__(self) -> None:
        self._max_file_size = _DEFAULT_MAX_FILE_SIZE

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="max_file_size",
                type="int",
                default=1_000_000,
                description="Skip files larger than this (bytes, default 1MB)",
                min=0,
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        if "max_file_size" in config:
            self._max_file_size = int(config["max_file_size"])

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan credential files in context."""
        findings: list[Finding] = []

        for rel_path in context.files:
            file_str = str(rel_path)
            parser = _match_parser(file_str)
            if parser is None:
                continue

            text = read_text(context.root / rel_path, max_size=self._max_file_size)
            if text is None:
                continue

            findings.extend(parser(text, file_str, self.name))

        return findings
