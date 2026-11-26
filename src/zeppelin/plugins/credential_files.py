"""Positional credential file parser plugin for Zeppelin.

Parses well-defined credential file formats where the password/secret
occupies a known field position in a structured line or JSON key.

Supported formats:
    .pgpass          — PostgreSQL password file (colon-delimited, field 5)
    .docker/config.json — Docker registry auth (base64 user:password)
    .netrc, _netrc, .authinfo — auto-login file (token stream, ``password``
                       token)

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

.netrc password: 0.95
    Same grounds as .pgpass: the file name is specific to the format and the
    token after the ``password`` keyword is the password in every reader of
    the format, in whatever line layout.  The format has no checksum, so the
    structure is all the evidence there is, as for .pgpass.

.netrc account: 0.52
    ftp(1) defines the ``account`` token as "an additional account password",
    so the value is reported as a SECRET.  Readers other than ftp treat it as
    an account name (the FTP ACCT command identifies an account) or ignore
    it, so the finding is meant to end as REVIEW, not CONFIRMED, and never
    as LOW.  The pipeline adds the credential-file boost (+0.10) to every
    SECRET in the file and a co-occurrence boost per other detector nearby
    (+0.08 same line, +0.06 adjacent, +0.04 two lines away).  With the
    default thresholds (REVIEW from 0.60, CONFIRMED from 0.80) 0.52 gives
    0.62 for an account on its own, 0.70 next to the machine and 0.78 next
    to machine and password on one line.  A third detector on the same line
    (a login that is an e-mail address) lifts it to CONFIRMED.

.authinfo: the .netrc values, without the account
    Same token stream (Emacs auth-source, git-credential-netrc).  Both
    readers define ``account`` as a user name or ignore it, so its value is
    read and not reported.  Emacs takes the value of a ``secret`` keyword as
    the password, so it is reported as one.

.netrc machine: the .pgpass host tiers
    PRIVATE 0.95, INTERNAL 0.90, PUBLIC 0.70.  The ``default`` entry names no
    machine and gives no host finding.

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

_NETRC_HOST_CONFIDENCE = _PGPASS_HOST_CONFIDENCE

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
                    # No host here: a credential finding carries none. The
                    # host is reported by the pgpass-host finding below.
                    metadata={"format": "pgpass"},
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
                    metadata={"format": "docker-config"},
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
                            # The registry is this finding's match. Nothing
                            # of the key as written is stored: it can carry
                            # credentials, a token, or a port that is not one.
                            metadata={
                                "host_class": str(host_class),
                                "format": "docker-config",
                            },
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# .netrc parser
# ---------------------------------------------------------------------------

# A token is quoted (may hold spaces) or bare; a backslash makes the next
# character literal in both. A quoted token ends at its closing quote or at
# the end of the line, so a missing quote cannot swallow the entries below it.
_NETRC_TOKEN = re.compile(
    r'"(?P<quoted>(?:\\[^\r\n]|[^"\\\r\n])*)(?:"|\\?)'
    r"|(?P<bare>(?:\\[^\r\n]|[^ \t\r\n\\])+\\?|\\)"
)
_NETRC_ESCAPE = re.compile(r"\\(.?)")
# Lines end in LF, CRLF or a lone CR. A macro body runs to the first empty line.
_NETRC_LINE_END = re.compile(r"\r\n?|\n")
_NETRC_MACRO_END = re.compile(r"(?:\r\n|\r(?!\n)|\n)[ \t]*(?:\r\n?|\n)")
_NETRC_VALUE_KEYWORDS = frozenset({"machine", "login", "user", "password", "account"})
# Rule ids: netrc-password, netrc-account.
_NETRC_SECRET_CONFIDENCE: dict[str, float] = {"password": 0.95, "account": 0.52}


def _scan_netrc(
    text: str, file_path: str, plugin_name: str, *, authinfo: bool = False
) -> list[Finding]:
    """Parse a .netrc token stream and emit SECRET + INFRASTRUCTURE findings.

    Line layout carries no meaning in the format, so the file is read token
    by token. ``default`` and tokens no reader defines are skipped.
    """
    findings: list[Finding] = []
    password_words = ("password", "secret") if authinfo else ("password",)
    pos = 1 if text.startswith("\ufeff") else 0
    counted = 0
    line = 1

    def next_token() -> tuple[str, int] | None:
        nonlocal pos, counted, line
        m = _NETRC_TOKEN.search(text, pos)
        if m is None:
            pos = len(text)
            return None
        line += text.count("\n", counted, m.start())
        counted = m.start()
        pos = m.end()
        raw = m.group("quoted")
        if raw is None:
            raw = m.group("bare")
        return _NETRC_ESCAPE.sub(r"\1", raw), line

    while (token := next_token()) is not None:
        word = token[0]
        keyword = word.lower()
        if keyword in password_words:
            keyword = "password"

        if word.startswith("#"):
            end = _NETRC_LINE_END.search(text, pos)
            pos = len(text) if end is None else end.start()
            continue

        if keyword == "macdef":
            next_token()
            body_end = _NETRC_MACRO_END.search(text, pos)
            pos = len(text) if body_end is None else body_end.end()
            continue

        if keyword not in _NETRC_VALUE_KEYWORDS:
            continue

        before_value = (pos, counted, line)
        token = next_token()
        if token is None:
            break
        value, value_line = token

        # A keyword left without a value must not consume the ``password``
        # keyword as its value: the password after it would go unreported.
        if keyword != "password" and value.lower() in password_words:
            pos, counted, line = before_value
            continue

        if keyword == "password" or (keyword == "account" and not authinfo):
            if not _should_suppress_password(value):
                findings.append(
                    Finding(
                        rule_id=f"netrc-{keyword}",
                        category=Category.SECRET,
                        severity=Severity.CRITICAL,
                        confidence=_NETRC_SECRET_CONFIDENCE[keyword],
                        file_path=file_path,
                        line_number=value_line,
                        match=value,
                        description=f"Password in netrc file ({keyword} token)",
                        plugin=plugin_name,
                        metadata={"format": "netrc"},
                    )
                )
        elif keyword == "machine":
            host_class = classify_host(value)
            confidence = _NETRC_HOST_CONFIDENCE.get(host_class)
            if confidence is not None:
                findings.append(
                    Finding(
                        rule_id="netrc-host",
                        category=Category.INFRASTRUCTURE,
                        severity=Severity.LOW,
                        confidence=confidence,
                        file_path=file_path,
                        line_number=value_line,
                        match=value,
                        description=f"Machine in netrc file ({host_class})",
                        plugin=plugin_name,
                        metadata={
                            "host_class": str(host_class),
                            "format": "netrc",
                        },
                    )
                )

    return findings


def _scan_authinfo(text: str, file_path: str, plugin_name: str) -> list[Finding]:
    """Parse a .authinfo file: netrc tokens as its readers define them."""
    return _scan_netrc(text, file_path, plugin_name, authinfo=True)


# ---------------------------------------------------------------------------
# Filename dispatch
# ---------------------------------------------------------------------------

# Map of (basename or path suffix) to parser function.
# Each parser takes (text, file_path, plugin_name) and returns findings.
_PARSERS: dict[str, Any] = {
    ".pgpass": _scan_pgpass,
    ".docker/config.json": _scan_docker_config,
    ".netrc": _scan_netrc,
    "_netrc": _scan_netrc,
    ".authinfo": _scan_authinfo,
}


def _match_parser(file_path: str) -> Any | None:
    """Return the parser function for *file_path*, or None if no match.

    Checks basename for simple filenames (.pgpass, .netrc, _netrc, .authinfo)
    and path suffix for compound paths (.docker/config.json).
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
    positions: .pgpass (field 5), .docker/config.json (base64 auth) and
    .netrc / _netrc / .authinfo (the ``password`` and ``account`` tokens).

    Emits dual findings: SECRET for passwords and INFRASTRUCTURE for
    hostnames classified as private, internal, or public.

    Configuration (all optional)::

        [plugins.credential_files]
        max_file_size = 1000000
    """

    name = "credential_files"
    # 0.2.0: .netrc, _netrc and .authinfo files are parsed (netrc-password,
    # netrc-account, netrc-host). Bumped so cached results of these files are
    # not replayed.
    version = "0.2.0"
    categories: ClassVar[list[Category]] = [Category.SECRET, Category.INFRASTRUCTURE]
    # Values printed in reports (see zeppelin.redaction): two fixed
    # vocabularies. ``host_class`` is on the host / registry (INFRASTRUCTURE)
    # findings only; a SECRET finding carries no host, and no finding stores
    # the host, the key or anything else as written.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset({"format", "host_class"})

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
