"""Internal secret detection plugin for Zeppelin.

Zero-dependency secret detection that complements gitleaks rather than
replicating its 222 prefix rules.  Focuses on detectors where Zeppelin
offers genuine differentiation: connection string parsing with dual
findings, context-aware password detection, structural PEM validation,
JWT decode with claim extraction, and a minimal set of prefix-validated
tokens (AWS AKIA, GitHub PATs).

Confidence model (rationale for each score):

Connection string (URI)
  0.90 — Database/service scheme, userinfo found, password present, not a
         placeholder, not a variable reference.  The scheme narrows false
         positives dramatically: such a URL exists to carry a login.
  0.85 — Any other scheme (``https://``, ``ssh://``, ``s3a://``, ...) with
         a password.  Same structural evidence, but the scheme says nothing
         about a login being expected, and ``https://user:password@host`` is
         how documentation spells the syntax.  Hence one notch lower, and a
         stricter placeholder test on every host: the full placeholder
         list, printf/shell/format templates, and words that name a
         credential (``token``, ``pwd``, ``secret_access_key``).  A weak but
         real password such as ``admin:admin`` or ``deploy-key`` is missed on
         these schemes; on a database/service scheme it is reported.
  0.75 — Localhost with a real password, any scheme.  The password is
         real, but localhost context reduces leak severity.
  Which ``@`` ends the userinfo, and what is not read as credentials at
  all, is decided in ``zeppelin.url_credentials``.

Oracle JDBC (``jdbc:oracle:thin:user/password@target``)
  0.90 / 0.75 — as for a database/service URI.  The prefix is unique to
         Oracle JDBC, and ``user/password@`` before a host, ``//host`` or a
         connect descriptor is its login syntax.

ODBC/ADO.NET connection string
  0.85 — Key-value parse succeeded, password present, not a placeholder.
         The ``Server=...;Password=...`` format is distinctive enough to
         warrant medium-high confidence even without checksum validation.

Context keyword + entropy (hardcoded-secret)
  0.80 — HIGH keyword + entropy >= 4.0.  The keyword is unambiguous
         (``password``, ``secret_key``), and high entropy means the value
         looks random/generated rather than a word.
  0.70 — MEDIUM keyword + entropy >= 4.0.  Keywords like ``token`` are
         slightly more ambiguous than HIGH keywords.
  0.65 — HIGH keyword + entropy 3.0-4.0.  Lower entropy means the value
         could be a word or short phrase, but the keyword is specific.
  0.60 — MEDIUM keyword + entropy 3.0-4.0.  Weakest signal that still
         passes the suppression threshold.
  Below 3.0 entropy — suppressed entirely.  Values like ``true``,
  ``admin``, ``12345`` are overwhelmingly not secrets.

Private key (PEM)
  0.95 — PEM header+footer matched with valid base64 body of sufficient
         length.  The ``-----BEGIN ... PRIVATE KEY-----`` structure is
         essentially unique to actual private keys; false positives are
         nearly impossible once structural validation passes.

Binary keystore
  0.85 — File extension match (``.p12``, ``.pfx``, ``.jks``, ``.keystore``).
         These extensions are strongly associated with keystores, but
         extension-only detection cannot confirm contents, hence 0.85
         rather than 0.95.

JWT
  0.80 — Three-part structure, header decodes to JSON with ``alg`` and
         ``typ`` fields, payload decodes to valid JSON.  This is about
         as certain as we can get without signature verification.
  0.75 — Header + payload decode, ``alg`` present but no ``typ``.  Still
         very likely a JWT, slightly less certainty.
  0.70 — Only header decodes with ``alg``.  Could theoretically be a
         random base64 string that happens to decode, but ``alg`` field
         makes this unlikely.
  Header decode fails — suppressed.  Random ``eyJ`` strings that do not
  decode to JSON are not JWTs.

AWS AKIA
  0.92 — The ``AKIA`` prefix followed by exactly 16 uppercase
         alphanumeric characters is structurally unique to AWS access key
         IDs.  No known format collision.  Not 0.95 because we cannot
         verify the key is active.

GitHub PAT
  0.92 — The ``gh[pousr]_`` prefix followed by 36 alphanumeric characters
         is GitHub's documented token format.  Same rationale as AKIA.
         Tokens with all-same-character bodies (e.g. ``ghp_XXX…``) are
         suppressed as placeholders.

Configuration::

    [plugins.secrets_regex]
    enabled_detectors = ["connection-string", "private-key", "jwt"]
    max_file_size = 1000000
"""

from __future__ import annotations

import base64
import json
import logging
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar

from zeppelin.fileutil import line_index, line_number, read_text
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.net_classify import HostClass, classify_host
from zeppelin.plugins.base import ConfigOption, registry
from zeppelin.redaction import is_plain_host
from zeppelin.url_credentials import (
    ORACLE_PREFIX,
    UrlCredentials,
    host_is_certain,
    parse_oracle,
    parse_url,
)

logger = logging.getLogger(__name__)

# Files larger than this are skipped (configurable via max_file_size).
_DEFAULT_MAX_FILE_SIZE = 16_000_000  # 16 MB

# Binary keystore extensions that trigger file-level detection.
_KEYSTORE_EXTENSIONS = frozenset({".p12", ".pfx", ".jks", ".keystore"})


# ---------------------------------------------------------------------------
# Placeholder detection
# ---------------------------------------------------------------------------

# Layer 1 — Exact blocklist (case-insensitive).
_PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "todo",
        "fixme",
        "xxx",
        "placeholder",
        "replace_me",
        "replace-me",
        "replaceme",
        "password",
        "passwd",
        "pass",
        "example",
        "sample",
        "demo",
        "test",
        "dummy",
        "fake",
        "mock",
        "default",
        "temp",
        "tmp",
        "secret",
        "mysecret",
        "my-secret",
        "my_secret",
        "yoursecret",
        "your-secret",
        "your_secret",
        "insert_here",
        "insert-here",
        "none",
        "null",
        "nil",
        "undefined",
        "empty",
        "blank",
        "nopassword",
        "nopass",
        "admin",
        "root",
        "user",
        "guest",
        "postgres",
        "mysql",
        "redis",
    }
)

# Layer 2 — Pattern detection.
_PLACEHOLDER_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^<.+>$"),  # <your-api-key>
    re.compile(r"^\{(?!\$).+\}$"),  # {placeholder} but NOT ${VAR}
    re.compile(r"^\[.+\]$"),  # [placeholder]
    re.compile(r"^x{3,}$", re.IGNORECASE),  # xxxx
    re.compile(r"^\*{3,}$"),  # ****
    re.compile(r"^#{3,}$"),  # ####
    re.compile(r"^\.{3,}$"),  # ....
    re.compile(r"^[A-Z][A-Z_]{2,}$"),  # ALL_CAPS_PLACEHOLDER
    re.compile(r"^(?:your|my|the|a|an)[_-]", re.IGNORECASE),  # your-api-key
    re.compile(r"[_-](?:here|placeholder|example|sample|test)$", re.IGNORECASE),  # insert-here
]

# Layer 3 — Variable references.
_VARIABLE_REFERENCE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\$\{.+\}"),  # ${VAR}
    re.compile(r"\$[A-Z_][A-Z0-9_]*"),  # $VAR
    re.compile(r"\{\{.+\}\}"),  # {{ template }}
    re.compile(r"%\(.+\)s"),  # %(name)s
    re.compile(r"#\{.+\}"),  # #{ruby}
    re.compile(r"@\{.+\}"),  # @{ARM}
    re.compile(r"(?:os\.environ|process\.env|ENV)\b"),  # runtime env lookups
]


def _is_placeholder(value: str) -> bool:
    """Return True if *value* looks like a placeholder or template variable.

    Applies three layers of detection in order:
    1. Exact match against a case-insensitive blocklist of common placeholders
    2. Structural pattern match (angle brackets, repeated chars, ALL_CAPS, etc.)
    3. Variable reference patterns (``${VAR}``, ``$VAR``, ``{{ template }}``, etc.)
    """
    if not value:
        return True

    # Layer 1 — exact blocklist
    if value.lower() in _PLACEHOLDER_EXACT:
        return True

    # Layer 2 — structural patterns
    for pat in _PLACEHOLDER_PATTERNS:
        if pat.search(value):
            return True

    # Layer 3 — variable references
    return any(pat.search(value) for pat in _VARIABLE_REFERENCE_PATTERNS)


def _is_structural_placeholder(value: str) -> bool:
    """Return True if *value* has a structural placeholder pattern.

    Uses only layers 2 (pattern detection) and 3 (variable references) —
    NOT the exact blocklist (layer 1).  This is intentional for connection
    string passwords where common weak passwords like "password", "admin",
    "root" ARE real credentials that must not be suppressed.
    """
    if not value:
        return True
    # Layer 2 — structural patterns
    for pat in _PLACEHOLDER_PATTERNS:
        if pat.search(value):
            return True
    # Layer 3 — variable references
    return any(pat.search(value) for pat in _VARIABLE_REFERENCE_PATTERNS)


def _is_variable_reference(value: str) -> bool:
    """Return True if *value* is a variable/template reference.

    Subset of placeholder detection, used specifically by the connection
    string detector to suppress SECRET findings for passwords like
    ``${DB_PASSWORD}`` while potentially still emitting INFRASTRUCTURE
    findings for the host.
    """
    return any(pat.search(value) for pat in _VARIABLE_REFERENCE_PATTERNS)


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy (bits per character) of string *s*.

    Returns 0.0 for empty strings.  High entropy (>= 4.0) suggests a
    random/generated value; low entropy (< 3.0) suggests a dictionary
    word or simple pattern.
    """
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


# ---------------------------------------------------------------------------
# Function-call detection for keyword detector
# ---------------------------------------------------------------------------

# Matches values that look like code references rather than string literals:
#   get_password(), os.environ["KEY"], config.get("x"), settings.SECRET_KEY
_FUNC_CALL_PATTERN = re.compile(
    r"^[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*\s*[\(\[]"
    r"|^[a-zA-Z_]\w*\.[a-zA-Z_]"
)


def _looks_like_code(value: str) -> bool:
    """Return True if *value* looks like a function call or attribute access."""
    return bool(_FUNC_CALL_PATTERN.match(value.strip()))


# ---------------------------------------------------------------------------
# Detector dataclass
# ---------------------------------------------------------------------------


@dataclass
class _Detector:
    """A single regex-based secret detection rule.

    ``pattern`` extracts candidates.  ``emit`` (if set) receives the raw
    regex match, full file text, and file path, and returns a list of
    Finding-kwargs dicts (or empty list to suppress).  This is used by
    detectors that produce multiple findings per match (e.g., connection
    strings emit both SECRET and INFRASTRUCTURE).

    ``validate_with_context`` receives ``(matched_text, line_text)`` and
    returns a confidence score or ``None`` to suppress.

    ``validate`` receives just the matched text and returns a confidence
    score or ``None``.

    ``base_confidence`` is the fallback when no validator is set.

    Dispatch order in ``_run_detector``: emit > validate_with_context >
    validate > base_confidence.
    """

    rule_id: str
    severity: Severity
    category: Category
    pattern: re.Pattern[str]
    description: str
    validate: Callable[[str], float | None] | None = None
    validate_with_context: Callable[[str, str], float | None] | None = None
    emit: Callable[[re.Match[str], str, str], list[dict[str, Any]]] | None = None
    base_confidence: float = 0.85
    multiline: bool = False


# ---------------------------------------------------------------------------
# Connection string schemes
# ---------------------------------------------------------------------------

# Database and service schemes: a URL with one of these exists to carry a
# login, so its host is reported with or without a password.
_URI_SCHEMES = (
    "postgres",
    "postgresql",
    "mongodb",
    "mongodb+srv",
    "mysql",
    "redis",
    "rediss",
    "amqp",
    "amqps",
    "mssql",
    "ldap",
    "ldaps",
    "smtp",
    "ftp",
    "sftp",
)
_URI_SCHEMES_LONGEST_FIRST = tuple(sorted(_URI_SCHEMES, key=len, reverse=True))

# Every other scheme is detected too, when it carries a password: the userinfo
# syntax is the same for all of them. These are the ones named in reports;
# anything else is reported as "other", so that ``scheme`` stays a vocabulary.
_GENERAL_SCHEMES = frozenset(
    {
        # web, APIs, git remotes over HTTP, package registries, webhooks, proxies
        "http",
        "https",
        "ws",
        "wss",
        "socks",
        "socks4",
        "socks4a",
        "socks5",
        "socks5h",
        # version control and remote shells
        "git",
        "ssh",
        "svn",
        # file transfer, shares, object stores
        "ftps",
        "scp",
        "rsync",
        "smb",
        "cifs",
        "dav",
        "davs",
        "s3",
        "s3a",
        "s3n",
        # mail
        "smtps",
        "imap",
        "imaps",
        "pop3",
        "pop3s",
        # messaging, streaming, cameras
        "mqtt",
        "mqtts",
        "nats",
        "stomp",
        "kafka",
        "rtsp",
        "rtsps",
        "rtmp",
        # databases outside the service list
        "mariadb",
        "oracle",
        "sqlserver",
        "cockroachdb",
        "clickhouse",
        "cassandra",
        "couchbase",
        "neo4j",
        "bolt",
        "snowflake",
        "redshift",
        "db2",
        "influxdb",
        "memcached",
    }
)

# A password that is a template for one: printf verbs, "{}" / "{0}", a
# lower-case "$var", "$(VAR)", "%VAR%".
_TEMPLATE_PASSWORD = re.compile(r"%[sdvq]|%\d+\$s|\{\w*\}|\$\w+|\$\(.+\)|%\w+%")

# A password that is a word for one: "token", "apikey", "github_token",
# "secret_access_key", "your-password-here". Lower case only: an upper-case
# one is a structural placeholder already, and mixed case is a password.
_CREDENTIAL_LABEL = re.compile(
    r"(?:[a-z]+[_\-. ])*"
    r"(?:your|my|the|api|app|auth|access|secret|private|master)*"
    r"(?:password|passwd|passphrase|pass|pwd|pw|secret|token|pat|apikey|key|credentials?)"
    r"(?:[_\-. ]?(?:id|here|value))?"
)


# ---------------------------------------------------------------------------
# Connection string emitter
# ---------------------------------------------------------------------------


def _service_scheme(scheme: str) -> str | None:
    """The database/service scheme of ``scheme``, if it has one.

    Either the name that directly precedes ``://`` (a suffix test, as it has
    always been: ``jdbc:postgresql://``, and ``mysql://`` in
    ``mysql+pymysql://``), or the dialect of a ``dialect+driver`` scheme
    (``postgresql+asyncpg://``).
    """
    suffix = next((name for name in _URI_SCHEMES_LONGEST_FIRST if scheme.endswith(name)), None)
    dialect, plus, _driver = scheme.partition("+")
    return suffix or (dialect if plus and dialect in _URI_SCHEMES else None)


def _scheme_label(scheme: str) -> str:
    """``scheme`` as a word from a fixed vocabulary (it is printed in reports)."""
    for name in (scheme, scheme.rpartition("+")[2], scheme.partition("+")[0]):
        if name in _GENERAL_SCHEMES or name in _URI_SCHEMES:
            return name
    return "other"


def _names_a_credential(password: str) -> bool:
    """Whether ``password`` is a word for a credential rather than one."""
    return _CREDENTIAL_LABEL.fullmatch(password[:1].lower() + password[1:]) is not None


def _is_real_password(password: str, *, service: bool, is_local: bool, templates: bool) -> bool:
    """Whether a URL password is reported, per the model in the module docstring."""
    if not password or _is_variable_reference(password):
        return False
    if templates and _TEMPLATE_PASSWORD.fullmatch(password):
        return False
    if service:
        # On a remote host only structural placeholders are suppressed: weak
        # passwords like "password" or "admin" ARE real credentials there.
        return not (
            _is_placeholder(password) if is_local else _is_structural_placeholder(password)
        )
    return not (_is_placeholder(password) or _names_a_credential(password))


def _is_local(url: UrlCredentials) -> bool:
    return bool(url.hosts) and classify_host(url.hosts[0]) == HostClass.LOCALHOST


def _reported_reading(
    url: UrlCredentials, *, service: bool, templates: bool
) -> tuple[int, int] | None:
    """``(index of the "@", end of the URL)`` of the reading that is reported.

    The chosen "@" may lie in the path, with the real password ending at an
    earlier one: the first reading that holds a real password is the finding,
    the chosen one first. ``None`` when no reading does.
    """
    is_local = _is_local(url)
    readings = ((url.password, url.userinfo_end, url.end), *url.readings)
    return next(
        (
            (at, end)
            for password, at, end in readings
            if _is_real_password(password, service=service, is_local=is_local, templates=templates)
        ),
        None,
    )


def _password_span(
    url: UrlCredentials, *, service: bool, templates: bool
) -> tuple[int, int] | None:
    """What ``url_password_spans`` returns for one URL."""
    if not url.password:
        return None
    reported = _reported_reading(url, service=service, templates=templates)
    first = url.readings[0][1] if url.readings else url.userinfo_end
    return url.password_start, reported[0] if reported else first


def url_password_spans(text: str) -> list[tuple[int, int]]:
    """Where an "@" in ``text`` belongs to a URL's credentials, for the e-mail detector.

    One sorted ``(first character of the password, index of an "@")`` per URL
    or Oracle connect string with a password. The "@" is the one that ends the
    password this plugin reports for it. When it reports none (a placeholder,
    a variable), it is the first "@" that can end the userinfo: what follows
    that one in the URL is a path, and an address there is an address.
    """
    spans = []
    sep = text.find("://")
    while sep != -1:
        url = parse_url(text, sep)
        if url is not None:
            service = _service_scheme(url.scheme) is not None
            spans.append(_password_span(url, service=service, templates=not service))
        sep = text.find("://", sep + 3)
    for prefix in ORACLE_PREFIX.finditer(text):
        url = parse_oracle(text, prefix)
        if url is not None:
            spans.append(_password_span(url, service=True, templates=True))
    return sorted(span for span in spans if span is not None)


def _connection_findings(
    url: UrlCredentials,
    full_text: str,
    start: int,
    *,
    scheme: str,
    service: bool,
    templates: bool,
) -> list[dict[str, Any]]:
    """SECRET + INFRASTRUCTURE finding kwargs for one parsed URL.

    The SECRET finding carries no host and nothing derived from one: the
    host is reported by the INFRASTRUCTURE finding, where it is the match and
    therefore masked. That finding's metadata is the scheme and, for a
    certain host, its class — no source URL and no port, so nothing in it is
    text from the scanned line.

    A database/service URL reports its host with or without a password. Any
    other URL reports it only next to a password: a host finding for every
    ``https://`` link would be noise.
    """
    findings: list[dict[str, Any]] = []
    classes = [(host, classify_host(host)) for host in url.hosts]
    is_local = _is_local(url)

    reported = _reported_reading(url, service=service, templates=templates)
    if reported is not None:
        confidence = 0.75 if is_local else (0.90 if service else 0.85)
        findings.append(
            {
                "rule_id": "connection-string",
                "category": Category.SECRET,
                "severity": Severity.CRITICAL,
                "confidence": confidence,
                # The URL as the reported reading delimits it.
                "match": full_text[start : reported[1]],
                "description": (
                    "Database/service connection string with embedded password"
                    if service
                    else "URL with embedded password"
                ),
                # No host, no host class: see the docstring.
                "metadata": {"scheme": scheme},
            }
        )

    if not service and reported is None:
        return findings

    certain = host_is_certain(full_text, url)
    for host, host_class in classes:
        if host_class not in (HostClass.PRIVATE, HostClass.INTERNAL, HostClass.PUBLIC):
            continue
        host_metadata = {"host_class": str(host_class)} if certain else {}
        findings.append(
            {
                "rule_id": "connection-string-host",
                "category": Category.INFRASTRUCTURE,
                "severity": Severity.LOW,
                "confidence": 0.70 if host_class == HostClass.PUBLIC else 0.90,
                "match": host,
                "description": (
                    f"Host in connection string ({host_class})"
                    if service
                    else f"Host in URL with embedded password ({host_class})"
                ),
                "metadata": {"scheme": scheme, **host_metadata},
            }
        )

    return findings


def _emit_connection_string(
    match: re.Match[str],
    full_text: str,
    file_path: str,
) -> list[dict[str, Any]]:
    """Emit the findings for the URL whose ``://`` is ``match``.

    Returns a list of Finding-kwargs dicts.  Each dict will be merged
    with ``file_path``, ``line_number``, and ``plugin`` by the caller.
    """
    url = parse_url(full_text, match.start())
    if url is None:
        return []
    service = _service_scheme(url.scheme)
    start = url.start
    if service is not None and url.scheme.endswith(service):
        start = match.start() - len(service)
        if full_text[max(0, start - 5) : start].lower() == "jdbc:":
            start -= 5
    return _connection_findings(
        url,
        full_text,
        start,
        scheme=service or _scheme_label(url.scheme),
        service=service is not None,
        templates=service is None,
    )


def _emit_oracle_connection_string(
    match: re.Match[str],
    full_text: str,
    file_path: str,
) -> list[dict[str, Any]]:
    """Emit the findings for an Oracle JDBC connect string with credentials."""
    url = parse_oracle(full_text, match)
    if url is None:
        return []
    # "%s/%s@%s" and "user/$pw@host" are templates, not credentials.
    return _connection_findings(
        url, full_text, url.start, scheme="oracle", service=True, templates=True
    )


# ---------------------------------------------------------------------------
# ODBC/ADO.NET emitter
# ---------------------------------------------------------------------------

# Case-insensitive key aliases for ODBC/ADO.NET connection string fields.
_ODBC_PASSWORD_KEYS = frozenset({"password", "pwd"})
_ODBC_SERVER_KEYS = frozenset({"server", "data source", "host", "addr", "address"})
_ODBC_TRUSTED_KEYS = frozenset({"trusted_connection", "integrated security"})
_ODBC_TRUSTED_VALUES = frozenset({"true", "yes", "sspi"})


def _is_plain_odbc_server(server: str) -> bool:
    """Whether an ODBC server value is a bare host, optionally ``host\\INSTANCE``."""
    host, sep, instance = server.partition("\\")
    if sep and not re.fullmatch(r"[A-Za-z0-9_$#]+", instance):
        return False
    return is_plain_host(host)


def _parse_odbc_kvpairs(raw: str) -> dict[str, str]:
    """Parse ``Key=Value;...`` pairs from an ODBC/ADO.NET connection string."""
    result: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        key, _, val = part.partition("=")
        result[key.strip().lower()] = val.strip()
    return result


def _emit_odbc_connection_string(
    match: re.Match[str],
    full_text: str,
    file_path: str,
) -> list[dict[str, Any]]:
    """Parse an ODBC/ADO.NET connection string and emit findings."""
    raw = match.group(0)
    kvpairs = _parse_odbc_kvpairs(raw)
    findings: list[dict[str, Any]] = []

    # Check for Windows integrated authentication (no password needed)
    for tkey in _ODBC_TRUSTED_KEYS:
        if kvpairs.get(tkey, "").lower() in _ODBC_TRUSTED_VALUES:
            return []

    # Extract password
    password = ""
    for pkey in _ODBC_PASSWORD_KEYS:
        if pkey in kvpairs:
            password = kvpairs[pkey]
            break

    # Extract server/host
    hostname = ""
    server_value = ""
    for skey in _ODBC_SERVER_KEYS:
        if skey in kvpairs:
            server_value = kvpairs[skey]
            # Strip port suffix if present (e.g. "myserver,1433" or "myserver:1433")
            hostname = re.split(r"[,:]", server_value)[0].strip()
            break

    # The INFRASTRUCTURE finding records its host class only when the server
    # value is a plain host: "Data Source=user/password@host" (Oracle easy
    # connect) and similar forms put credentials in that value. It records no
    # source, and the SECRET finding records nothing about the host at all.
    host_is_plain = "@" not in server_value and _is_plain_odbc_server(hostname)

    host_class = classify_host(hostname) if hostname else HostClass.UNKNOWN
    is_local = host_class == HostClass.LOCALHOST

    # --- SECRET finding for password ---
    _suppress = (
        _is_variable_reference(password)
        or (is_local and _is_placeholder(password))
        or (not is_local and _is_structural_placeholder(password))
    )
    if password and not _suppress:
        confidence = 0.75 if is_local else 0.85

        findings.append(
            {
                "rule_id": "odbc-connection-string",
                "category": Category.SECRET,
                "severity": Severity.CRITICAL,
                "confidence": confidence,
                "match": raw,
                "description": "ODBC/ADO.NET connection string with embedded password",
                "metadata": {},
            }
        )

    # --- INFRASTRUCTURE finding for host ---
    if hostname and host_class in (HostClass.PRIVATE, HostClass.INTERNAL, HostClass.PUBLIC):
        host_confidence = 0.70 if host_class == HostClass.PUBLIC else 0.85
        findings.append(
            {
                "rule_id": "odbc-connection-string-host",
                "category": Category.INFRASTRUCTURE,
                "severity": Severity.LOW,
                "confidence": host_confidence,
                "match": hostname,
                "description": f"Host in ODBC connection string ({host_class})",
                "metadata": {"host_class": str(host_class)} if host_is_plain else {},
            }
        )

    return findings


# ---------------------------------------------------------------------------
# Context keyword + entropy validator
# ---------------------------------------------------------------------------

_HIGH_KEYWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "private_key",
        "access_token",
        "auth_token",
        "client_secret",
        "encryption_key",
        "signing_key",
        "database_url",
        "database_password",
        "db_password",
        "db_pass",
        "master_key",
        "aws_secret_access_key",
    }
)

_MEDIUM_KEYWORDS: frozenset[str] = frozenset(
    {
        "token",
        "credential",
        "credentials",
        "auth",
        "authorization",
        "connection_string",
        "passphrase",
    }
)


def _classify_keyword(keyword: str) -> str | None:
    """Classify a keyword as HIGH, MEDIUM, or None (not a secret keyword).

    Checks the full keyword first (e.g. ``aws_secret_access_key``), then
    progressively strips leading underscore/dot-separated segments to find
    the base keyword (e.g. ``admin_password`` → ``password``).
    """
    normalized = keyword.replace("-", "_")
    # Check full keyword first
    if normalized in _HIGH_KEYWORDS:
        return "high"
    if normalized in _MEDIUM_KEYWORDS:
        return "medium"
    # Strip prefix segments (both . and _) and retry
    for sep in (".", "_"):
        if sep in normalized:
            base = normalized.rsplit(sep, 1)[-1]
            if base in _HIGH_KEYWORDS:
                return "high"
            if base in _MEDIUM_KEYWORDS:
                return "medium"
    return None


def _validate_hardcoded_secret(matched: str, line: str) -> float | None:
    """Validate a keyword=value match as a potential hardcoded secret.

    The regex captures the entire ``keyword <op> value`` expression.
    This validator:
    1. Extracts the keyword and value from the match
    2. Classifies keyword as HIGH or MEDIUM
    3. Checks that value is not a function call, placeholder, or variable ref
    4. Computes Shannon entropy and maps to confidence
    """
    # The regex groups: (1) keyword, (2) operator, (3) quoted value or (4) unquoted value
    # But since we receive the full match text, we re-parse here.
    # The pattern is: keyword <op> [quote] value [quote]
    # We use the line context to detect function calls in surrounding code.

    # Parse keyword and value from the matched text
    kv_match = re.match(
        r"""
        ((?:\w+\.)*\w+)       # keyword (may contain dots for nested keys: db.password)
        ["']?                 # optional closing quote (JSON "key":, Python dict 'KEY':)
        \s*                   # optional whitespace
        (?:=>?|:=?)\s*        # operator: =, ==, :, :=, =>
        (?:                   # value alternatives:
            "((?:[^"\\]|\\.)*)"   # double-quoted value
          | '((?:[^'\\]|\\.)*)'   # single-quoted value
          | `((?:[^`\\]|\\.)*)`   # backtick-quoted value
          | (\S+)                 # unquoted value
        )
        """,
        matched,
        re.VERBOSE,
    )
    if not kv_match:
        return None

    keyword = kv_match.group(1).lower().replace("-", "_")

    # Classify keyword — check full form first, then strip prefixes.
    # "aws_secret_access_key" matches directly; "admin_password" matches
    # after stripping "admin_" prefix to reveal "password".
    keyword_tier = _classify_keyword(keyword)
    if keyword_tier is None:
        return None

    # Extract value (first non-None group from alternatives)
    value = kv_match.group(2) or kv_match.group(3) or kv_match.group(4) or kv_match.group(5) or ""

    if not value:
        return None

    # Length check: 4-120 characters
    if len(value) < 4 or len(value) > 120:
        return None

    # Suppress function calls and code references
    if _looks_like_code(value):
        return None

    # Suppress placeholders and variable references
    if _is_placeholder(value):
        return None

    # Suppress well-known example/documentation values
    if value in _EXAMPLE_SECRET_VALUES:
        return None

    # Compute entropy and assign confidence
    entropy = _shannon_entropy(value)

    if entropy < 3.0:
        return None  # Too low entropy — likely a word, not a secret

    if keyword_tier == "high":
        return 0.80 if entropy >= 4.0 else 0.65
    else:  # medium
        return 0.70 if entropy >= 4.0 else 0.60


# ---------------------------------------------------------------------------
# Private key (PEM) validator
# ---------------------------------------------------------------------------


def _validate_private_key(matched: str) -> float | None:
    """Validate a PEM private key block.

    Checks that the body between BEGIN/END markers contains at least 40
    characters of valid base64 content.  This filters out empty or
    truncated key blocks that would be false positives.
    """
    # Extract body between the BEGIN and END lines
    lines = matched.strip().splitlines()
    if len(lines) < 3:
        return None

    # Body is everything between the first and last line
    body_lines = lines[1:-1]
    body = "".join(line.strip() for line in body_lines)

    # Must have meaningful content
    if len(body) < 40:
        return None

    # Validate base64 character set (standard base64 + padding)
    if not re.match(r"^[A-Za-z0-9+/=\s]+$", body):
        return None

    return 0.95


# ---------------------------------------------------------------------------
# JWT validator
# ---------------------------------------------------------------------------


def _base64url_decode(s: str) -> bytes | None:
    """Decode a base64url-encoded string, adding padding as needed."""
    # Add padding
    s = s.replace("-", "+").replace("_", "/")
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    try:
        return base64.b64decode(s)
    except Exception:
        return None


# JOSE "alg" values (IANA JSON Web Signature and Encryption Algorithms registry).
_JWT_ALGORITHMS: frozenset[str] = frozenset(
    name.lower()
    for name in [
        "none",
        "HS256",
        "HS384",
        "HS512",
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES256K",
        "ES384",
        "ES512",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
        "Ed25519",
        "Ed448",
        "RSA1_5",
        "RSA-OAEP",
        "RSA-OAEP-256",
        "RSA-OAEP-384",
        "RSA-OAEP-512",
        "A128KW",
        "A192KW",
        "A256KW",
        "dir",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A192KW",
        "ECDH-ES+A256KW",
        "A128GCMKW",
        "A192GCMKW",
        "A256GCMKW",
        "PBES2-HS256+A128KW",
        "PBES2-HS384+A192KW",
        "PBES2-HS512+A256KW",
    ]
)

# Common JOSE "typ" values, compared without an "application/" prefix.
_JWT_TYPES: frozenset[str] = frozenset(
    name.lower()
    for name in [
        "JWT",
        "JWS",
        "JWE",
        "JOSE",
        "JOSE+JSON",
        "at+jwt",
        "dpop+jwt",
        "secevent+jwt",
        "logout+jwt",
        "kb+jwt",
        "token-introspection+jwt",
        "oauth-authz-req+jwt",
        "entity-statement+jwt",
        "sd-jwt",
        "vc+sd-jwt",
        "jwk+json",
        "jwk-set+json",
    ]
)

_UNKNOWN_HEADER_VALUE = "other"


def _known_header_value(value: Any, vocabulary: frozenset[str]) -> str:
    """Return a JWT header value if it is a known name, else ``"other"``.

    Matching ignores case and an ``application/`` prefix; the value is
    returned as written, which is safe because it then equals a known name.
    """
    if isinstance(value, str):
        name = value.lower().removeprefix("application/")
        if name in vocabulary:
            return value
    return _UNKNOWN_HEADER_VALUE


def _emit_jwt(
    match: re.Match[str],
    full_text: str,
    file_path: str,
) -> list[dict[str, Any]]:
    """Decode and validate a JWT token, emitting a finding with metadata.

    Confidence tiers:
    - 0.80: header + payload valid JSON, header has ``alg`` and ``typ``
    - 0.75: header + payload valid JSON, header has ``alg`` (no ``typ``)
    - 0.70: only header valid JSON with ``alg``
    - Suppressed: header does not decode to JSON with ``alg``
    """
    token = match.group(0)
    parts = token.split(".")
    if len(parts) < 3:
        return []

    header_b64 = parts[0]
    payload_b64 = parts[1]

    # Decode header
    header_bytes = _base64url_decode(header_b64)
    if header_bytes is None:
        return []
    try:
        header = json.loads(header_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return []

    if not isinstance(header, dict):
        return []

    # Header must have 'alg' field to be a real JWT
    if "alg" not in header:
        return []

    has_typ = "typ" in header

    # Decode payload
    payload_valid = False
    payload_data: dict[str, Any] = {}
    payload_bytes = _base64url_decode(payload_b64)
    if payload_bytes is not None:
        try:
            payload_data = json.loads(payload_bytes)
            if isinstance(payload_data, dict):
                payload_valid = True
        except (json.JSONDecodeError, UnicodeDecodeError):
            pass

    # Determine confidence
    if payload_valid and has_typ:
        confidence = 0.80
    elif payload_valid:
        confidence = 0.75
    else:
        confidence = 0.70

    # Extract structural metadata. The header is decoded from the token, so
    # its values are scanned content: only a recognised algorithm / type name
    # is kept, anything else is recorded as "other".
    metadata: dict[str, Any] = {
        "alg": _known_header_value(header.get("alg"), _JWT_ALGORITHMS),
    }
    if has_typ:
        metadata["typ"] = _known_header_value(header.get("typ"), _JWT_TYPES)
    if payload_valid:
        metadata["has_exp"] = "exp" in payload_data
        metadata["has_sub"] = "sub" in payload_data
        metadata["has_iss"] = "iss" in payload_data
        metadata["claim_count"] = len(payload_data)

    return [
        {
            "rule_id": "jwt",
            "category": Category.SECRET,
            "severity": Severity.HIGH,
            "confidence": confidence,
            "match": token,
            "description": "JSON Web Token (JWT)",
            "metadata": metadata,
        }
    ]


# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Connection string (URI): every "://" is a candidate; the emitter looks back
# for the scheme. A pattern that starts with the scheme would rescan each run
# of letters from every position.
_PAT_CONNECTION_STRING = re.compile(r"://")

# ODBC/ADO.NET: key-value pairs with at least Server/Data Source AND Password/Pwd.
# Matches a sequence of Key=Value; pairs.  We require at minimum a server
# key and a password key for the match to be interesting.
#
# [^;\n] (not [^;]) bounds each value to a single line.  Using [^;] lets the
# trailing `(?:[^;\n]+;)*` clause span newlines when the last value has no
# trailing `;`, causing the match to consume the rest of the file.
_PAT_ODBC = re.compile(
    r"(?:(?:Server|Data\s*Source|Host)\s*=[^;\n]+;)"  # must have server key
    r"(?:[^;\n]+;)*?"  # any intervening keys
    r"(?:(?:Password|Pwd)\s*=[^;\n]*;?)"  # must have password key
    r"(?:[^;\n]+;)*",  # trailing keys
    re.IGNORECASE,
)

# Also match when password comes before server
_PAT_ODBC_REVERSED = re.compile(
    r"(?:(?:Password|Pwd)\s*=[^;\n]+;)"  # password key first
    r"(?:[^;\n]+;)*?"  # any intervening keys
    r"(?:(?:Server|Data\s*Source|Host)\s*=[^;\n]*;?)"  # then server key
    r"(?:[^;\n]+;)*",  # trailing keys
    re.IGNORECASE,
)

# Context keyword + entropy: keyword <operator> "value"
# Operators: =, :, =>, :=
# Values: quoted (single, double, backtick) or unquoted (to end of token)
_ALL_KEYWORDS = sorted(_HIGH_KEYWORDS | _MEDIUM_KEYWORDS, key=len, reverse=True)
_KEYWORD_PATTERN = "|".join(re.escape(kw) for kw in _ALL_KEYWORDS)
_PAT_HARDCODED_SECRET = re.compile(
    rf"""
    (?:^|[^\w])                              # not preceded by a word char
    (                                        # capture full keyword=value
        [._]*(?:[^\W_]+[._]+)*               # optional prefix (db.password, __password)
        # NOTE: the segment class [^\W_] is "word char except underscore"
        # (Unicode letters + digits) and MUST stay disjoint from the [._]
        # separator class.  Do NOT use \w+ here: \w includes "_", which is
        # also in [._], so a snake_case run (a_b_c_d_...) has ~2^k ambiguous
        # partitions and the engine backtracks catastrophically when the
        # keyword fails to match (ReDoS — hung full-repo scans).
        # Disjoint classes make the partition unique, so matching is linear.
        # Do NOT narrow to [A-Za-z0-9] either: that is also ReDoS-safe but
        # drops real prefixes with leading/doubled underscores (__password,
        # self.__password) and non-ASCII segments (café_password,
        # passwörter_secret) — relevant to DE/NL/Nordic data.
        (?:{_KEYWORD_PATTERN})               # keyword
        ["']?                                # optional closing quote (JSON/dict)
        \s*                                 # optional whitespace
        (?:=>?|:=?)\s*                      # operator: =, ==, :, :=, =>
        (?:                                 # value alternatives:
            "(?:[^"\\]|\\.)*"               # double-quoted
          | '(?:[^'\\]|\\.)*'               # single-quoted
          | `(?:[^`\\]|\\.)*`               # backtick-quoted
          | \S+                             # unquoted (non-whitespace run)
        )
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Private key (PEM): all variants with backreference to match BEGIN/END labels
_PAT_PRIVATE_KEY = re.compile(
    r"(-----BEGIN\s+"
    r"(?:RSA\s+PRIVATE\s+KEY|PRIVATE\s+KEY|ENCRYPTED\s+PRIVATE\s+KEY"
    r"|OPENSSH\s+PRIVATE\s+KEY|DSA\s+PRIVATE\s+KEY|EC\s+PRIVATE\s+KEY)"
    r"-----"
    r"[\s\S]*?"  # non-greedy body
    r"-----END\s+"
    r"(?:RSA\s+PRIVATE\s+KEY|PRIVATE\s+KEY|ENCRYPTED\s+PRIVATE\s+KEY"
    r"|OPENSSH\s+PRIVATE\s+KEY|DSA\s+PRIVATE\s+KEY|EC\s+PRIVATE\s+KEY)"
    r"-----)",
    re.DOTALL,
)

# JWT: three base64url-encoded segments separated by dots
_PAT_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")

# AWS Access Key ID: AKIA prefix + 16 uppercase alphanumeric chars
_PAT_AWS_AKIA = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")

# AWS-documented example keys that appear in tutorials and .env.example files.
# These are not real credentials — suppress to reduce false positives.
_AWS_EXAMPLE_KEYS: frozenset[str] = frozenset(
    {
        "AKIAIOSFODNN7EXAMPLE",
        "AKIAI44QH8DHBEXAMPLE",
    }
)

# Well-known example secret values from vendor documentation.
# These appear in tutorials, getting-started guides, and .env.example files.
# They are not real credentials — suppress to reduce false positives.
_EXAMPLE_SECRET_VALUES: frozenset[str] = frozenset(
    {
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # AWS docs example secret key
    }
)

# GitHub PAT: ghp_, gho_, ghu_, ghs_, ghr_ + 36 alphanumeric chars
_PAT_GITHUB_PAT = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b")


# ---------------------------------------------------------------------------
# GitHub PAT validator
# ---------------------------------------------------------------------------


def _validate_github_pat(token: str) -> float | None:
    """Suppress placeholder GitHub PATs while preserving real token detection.

    Rejects tokens whose 36-character body (after the ``gh[pousr]_`` prefix)
    consists of a single repeated character — the dominant pattern used in
    documentation and ``.env.example`` files (``ghp_XXXX...``, ``ghp_0000...``).
    """
    body = token[4:]  # strip "ghX_" prefix
    if len(set(body)) == 1:
        # All-same character: ghp_XXXX..., ghp_0000..., etc.
        return None
    return 0.92


# ---------------------------------------------------------------------------
# AWS AKIA validator
# ---------------------------------------------------------------------------


def _validate_aws_akia(key: str) -> float | None:
    """Suppress known AWS example keys from documentation."""
    if key in _AWS_EXAMPLE_KEYS:
        return None
    return 0.92


# ---------------------------------------------------------------------------
# Detector list builder
# ---------------------------------------------------------------------------


def _build_detectors() -> list[_Detector]:
    """Build the list of secret detectors."""
    return [
        _Detector(
            rule_id="connection-string",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_CONNECTION_STRING,
            description="Database/service connection string with embedded credentials",
            emit=_emit_connection_string,
            base_confidence=0.90,
        ),
        _Detector(
            rule_id="connection-string",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=ORACLE_PREFIX,
            description="Oracle JDBC connection string with embedded credentials",
            emit=_emit_oracle_connection_string,
            base_confidence=0.90,
        ),
        _Detector(
            rule_id="odbc-connection-string",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_ODBC,
            description="ODBC/ADO.NET connection string with embedded credentials",
            emit=_emit_odbc_connection_string,
            base_confidence=0.85,
        ),
        _Detector(
            rule_id="odbc-connection-string-reversed",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_ODBC_REVERSED,
            description="ODBC/ADO.NET connection string with embedded credentials",
            emit=_emit_odbc_connection_string,
            base_confidence=0.85,
        ),
        _Detector(
            rule_id="hardcoded-secret",
            severity=Severity.HIGH,
            category=Category.SECRET,
            pattern=_PAT_HARDCODED_SECRET,
            description="Hardcoded secret (keyword + high-entropy value)",
            validate_with_context=_validate_hardcoded_secret,
            base_confidence=0.80,
        ),
        _Detector(
            rule_id="private-key",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_PRIVATE_KEY,
            description="Private key (PEM format)",
            validate=_validate_private_key,
            base_confidence=0.95,
            multiline=True,
        ),
        _Detector(
            rule_id="jwt",
            severity=Severity.HIGH,
            category=Category.SECRET,
            pattern=_PAT_JWT,
            description="JSON Web Token (JWT)",
            emit=_emit_jwt,
            base_confidence=0.80,
        ),
        _Detector(
            rule_id="aws-access-key-id",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_AWS_AKIA,
            description="AWS access key ID (AKIA prefix)",
            validate=_validate_aws_akia,
            base_confidence=0.92,
        ),
        _Detector(
            rule_id="github-pat",
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            pattern=_PAT_GITHUB_PAT,
            description="GitHub Personal Access Token",
            validate=_validate_github_pat,
            base_confidence=0.92,
        ),
    ]


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------


@registry.register
class SecretsRegexPlugin:
    """Internal secret detection plugin using regex, entropy, and structural validation.

    Detects connection strings (URI, Oracle JDBC and ODBC), passwords in
    URLs of any other scheme, hardcoded secrets (keyword + entropy), private
    keys (PEM), JWTs, AWS access keys, and GitHub PATs.  Emits dual findings
    for connection strings: SECRET for embedded passwords and INFRASTRUCTURE
    for private/internal hosts.

    Configuration (all optional)::

        [plugins.secrets_regex]
        # Limit to specific detectors
        enabled_detectors = ["connection-string", "private-key", "jwt"]
        # Skip files larger than this many bytes (default: 1 MB)
        max_file_size = 1000000
    """

    name = "secrets_regex"
    version = "0.2.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    # Values printed in reports (see zeppelin.redaction). Connection strings:
    # the scheme on both findings, and the host class on the INFRASTRUCTURE
    # finding only — a SECRET finding carries no host, and no finding carries
    # a source or a port. JWT: a known ``alg`` / ``typ`` name and structural
    # facts about the payload — never a claim value, never the token.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {
            "alg",
            "claim_count",
            "has_exp",
            "has_iss",
            "has_sub",
            "host_class",
            "scheme",
            "typ",
        }
    )

    def __init__(self) -> None:
        self._detectors = _build_detectors()
        self._enabled_detectors: set[str] | None = None
        self._max_file_size = _DEFAULT_MAX_FILE_SIZE

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="enabled_detectors",
                type="detectors",
                default=None,
                description="Detectors to enable (all if unset)",
                choices=[
                    "connection-string",
                    "odbc-connection-string",
                    "hardcoded-secret",
                    "private-key",
                    "jwt",
                    "aws-access-key-id",
                    "github-pat",
                    "binary-keystore",
                ],
            ),
            ConfigOption(
                key="max_file_size",
                type="int",
                default=16_000_000,
                description="Skip files larger than this (bytes)",
                min=0,
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        if "enabled_detectors" in config:
            self._enabled_detectors = set(config["enabled_detectors"])
        if "max_file_size" in config:
            self._max_file_size = int(config["max_file_size"])

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan all files in context, applying each enabled detector."""
        # Filter to enabled detectors.  The ODBC reversed-order detector
        # shares the "odbc-connection-string" rule_id for configuration
        # purposes.
        active = [
            d
            for d in self._detectors
            if self._enabled_detectors is None
            or d.rule_id in self._enabled_detectors
            # Allow the reversed ODBC pattern when "odbc-connection-string" is enabled
            or (
                d.rule_id == "odbc-connection-string-reversed"
                and "odbc-connection-string" in (self._enabled_detectors or set())
            )
        ]
        run_keystore = (
            self._enabled_detectors is None or "binary-keystore" in self._enabled_detectors
        )

        findings: list[Finding] = []
        for rel_path in context.files:
            file_str = str(rel_path)

            # Binary keystore detection (extension-only, no content reading)
            if run_keystore:
                findings.extend(self._check_keystore(file_str))

            text = read_text(context.root / rel_path, max_size=self._max_file_size)
            if text is None:
                continue

            for detector in active:
                findings.extend(self._run_detector(detector, text, file_str))

        return findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _check_keystore(self, file_path: str) -> list[Finding]:
        """Check if a file has a binary keystore extension."""
        # Check the full suffix chain for .keystore, but use simple suffix
        # for the shorter extensions
        lower_path = file_path.lower()
        for ext in _KEYSTORE_EXTENSIONS:
            if lower_path.endswith(ext):
                return [
                    Finding(
                        rule_id="binary-keystore",
                        category=Category.SECRET,
                        severity=Severity.CRITICAL,
                        confidence=0.85,
                        file_path=file_path,
                        line_number=None,
                        match=file_path,
                        description=f"Binary keystore file ({ext})",
                        plugin=self.name,
                    )
                ]
        return []

    def _run_detector(self, detector: _Detector, text: str, file_path: str) -> list[Finding]:
        """Run a single detector against file text and return findings.

        Dispatch order:
        1. ``emit`` — receives the raw match, returns a list of Finding-kwargs
        2. ``validate_with_context`` — receives (matched_text, line_text),
           returns confidence or None
        3. ``validate`` — receives matched_text, returns confidence or None
        4. ``base_confidence`` — used as-is
        """
        findings: list[Finding] = []
        seen_spans: set[tuple[int, int]] = set()
        idx: list[int] | None = None

        for m in detector.pattern.finditer(text):
            # Deduplicate overlapping matches from the same detector
            span = (m.start(), m.end())
            if span in seen_spans:
                continue
            seen_spans.add(span)

            # Use the start of group 1 (the actual content) when present,
            # not group 0 which may include a non-word prefix character
            # (e.g. the \n matched by [^\w] in _PAT_HARDCODED_SECRET).
            content_start = m.start(1) if m.lastindex and m.lastindex >= 1 else m.start()
            if idx is None:
                idx = line_index(text)
            line_num = line_number(idx, content_start)

            if detector.emit is not None:
                # Emit-style detector: returns a list of finding-kwargs dicts
                finding_dicts = detector.emit(m, text, file_path)
                for fd in finding_dicts:
                    # Each finding dict from the emitter may override line_number
                    findings.append(
                        Finding(
                            rule_id=fd.get("rule_id", detector.rule_id),
                            category=fd.get("category", detector.category),
                            severity=fd.get("severity", detector.severity),
                            confidence=fd.get("confidence", detector.base_confidence),
                            file_path=file_path,
                            line_number=fd.get("line_number", line_num),
                            match=fd.get("match", m.group(0)),
                            description=fd.get("description", detector.description),
                            plugin=self.name,
                            metadata=fd.get("metadata", {}),
                        )
                    )
            elif detector.validate_with_context is not None:
                matched = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                # Extract the full line for context — use content_start (group 1)
                # not m.start() (group 0) which may point to the preceding \n.
                line_start = text.rfind("\n", 0, content_start) + 1
                line_end = text.find("\n", m.end())
                if line_end == -1:
                    line_end = len(text)
                line_text = text[line_start:line_end]
                confidence = detector.validate_with_context(matched, line_text)
                if confidence is None:
                    continue
                findings.append(
                    Finding(
                        rule_id=detector.rule_id,
                        category=detector.category,
                        severity=detector.severity,
                        confidence=confidence,
                        file_path=file_path,
                        line_number=line_num,
                        match=matched,
                        description=detector.description,
                        plugin=self.name,
                    )
                )
            elif detector.validate is not None:
                matched = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                confidence = detector.validate(matched)
                if confidence is None:
                    continue
                findings.append(
                    Finding(
                        rule_id=detector.rule_id,
                        category=detector.category,
                        severity=detector.severity,
                        confidence=confidence,
                        file_path=file_path,
                        line_number=line_num,
                        match=matched,
                        description=detector.description,
                        plugin=self.name,
                    )
                )
            else:
                matched = m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)
                findings.append(
                    Finding(
                        rule_id=detector.rule_id,
                        category=detector.category,
                        severity=detector.severity,
                        confidence=detector.base_confidence,
                        file_path=file_path,
                        line_number=line_num,
                        match=matched,
                        description=detector.description,
                        plugin=self.name,
                    )
                )

        return findings
