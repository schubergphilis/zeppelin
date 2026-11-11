"""Output boundary for the free-form data a plugin attaches to a finding.

``Finding.match`` is masked by ``Finding.redacted_match()``. The other two
fields a plugin fills with free text — ``metadata`` and ``description`` — used
to be printed verbatim, so a value derived from the raw match (a connection
URL with its password, say) reached the report in clear next to a masked match.

Every renderer therefore prints the *projection* built here instead of the raw
field. The projection is default-deny:

1. A metadata key is printed only when it is declared public — by the plugin
   that produced the finding (``public_metadata_keys`` on the plugin class) or
   by the pipeline (``PIPELINE_METADATA_KEYS``). Any other entry is printed as
   ``"[redacted-key-N]": "[redacted]"``: neither its value nor its name, but
   still one entry per key, so the omission is noticed.
2. The value of a declared key, and the description, still pass through
   ``scrub_text``: every occurrence of the finding's own raw match is masked,
   and so are the credential positions of any URL (userinfo and query string).
   Declaring a key public is a statement about what the plugin *intends* to
   store there; the scrub covers the two ways that intent is most easily
   broken.

``Finding.metadata`` itself is left untouched by the projection: the pipeline
reads flags from it (``co_occurrence_applied``, ``test_context``,
``pii_dataset``) and the scan cache round-trips it.

The projection is the last line. The first is that a plugin does not store
credential-bearing text in the first place. Two rules do most of that work:
a credential finding carries no host (the host is a finding of its own, an
INFRASTRUCTURE one, where it is the match and therefore masked), and what an
INFRASTRUCTURE finding records about its host is reduced with
``credential_free_host`` / ``is_plain_host``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable
from typing import Any, NamedTuple

from zeppelin.models import Finding

# What an undeclared metadata value is replaced with in every report.
REDACTED_VALUE = "[redacted]"

# What a credential position inside a URL is replaced with.
_URL_MASK = "***"

# What the name of an undeclared metadata key is replaced with (N counts the
# undeclared keys of one finding, from 1, in insertion order).
REDACTED_KEY_TEMPLATE = "[redacted-key-{}]"

# Metadata keys only the pipeline writes (context adjustment), on findings of
# any plugin. Their values are flags, numbers, fixed sentences, or the *name*
# of the key / column / file that triggered an adjustment — never the value
# stored under that name. They are reserved: the scanner discards whatever a
# plugin stored under them before the pipeline runs (``discard_reserved``), so
# a value printed under one of these names was written by the pipeline.
PIPELINE_RESERVED_KEYS: frozenset[str] = frozenset(
    {
        "boost_reason",
        "confidence_boost",
        "confidence_lowered",
        "file_type",
        "file_type_adjustment",
        "file_type_context",
        "lowering_reason",
        "test_context",
    }
)

# Flags that plugins and the pipeline both write, and the pipeline reads. They
# are public for every plugin, but only as what they are: a boolean.
PIPELINE_FLAG_KEYS: frozenset[str] = frozenset({"co_occurrence_applied", "pii_dataset"})

# Everything the pipeline declares public.
PIPELINE_METADATA_KEYS: frozenset[str] = PIPELINE_RESERVED_KEYS | PIPELINE_FLAG_KEYS

# A bare DNS name (or IPv4 literal): letters, digits, "_", "-" and ".", nothing
# that could separate a user name, a password, a path or a query from a host.
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.\-]{0,251}[A-Za-z0-9_])?")

# A URL-shaped token is a scheme, "://", then everything up to whitespace or a
# quote. Deliberately loose — it has to recognise URLs whose password contains
# characters that are illegal there ("@", "/", ":"), which a strict parser
# splits in the wrong place. The scheme is the run of scheme characters before
# "://", from its first letter.
_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_SCHEME_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_URL_REST_RE = re.compile(r"[^\s\"'`<>]+")

# Largest valid TCP/UDP port.
_MAX_PORT = 65535


def mask(text: str, visible_chars: int = 4) -> str:
    """Mask ``text`` the way ``Finding.redacted_match`` masks a match.

    For call sites that hold matched text but no ``Finding`` yet (a plugin
    logging a candidate it is about to reject).
    """
    if len(text) <= visible_chars:
        return "*" * len(text)
    return text[:visible_chars] + "*" * (len(text) - visible_chars)


def is_plain_host(host: str) -> bool:
    """Return whether ``host`` is a bare host name or IP literal and nothing else.

    A plugin may keep a host in metadata; this is the check that what it is
    about to keep really is one. It rejects anything containing a character
    that separates credentials, paths or queries from a host (``@``, ``/``,
    ``:`` outside an IPv6 literal, ``?``, ``=``, whitespace, ...).
    """
    if _HOSTNAME_RE.fullmatch(host):
        return True
    # An IPv6 literal: hex digits, ":" and "." only. A zone id ("%eth0") is
    # free text and is not accepted.
    if ":" in host and "%" not in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        return True
    return False


class HostPort(NamedTuple):
    """A host that is safe to keep, and its port.

    ``host`` is a bare name or IP literal as written (no brackets); ``port``
    is decimal digits or empty. ``str()`` gives ``host[:port]``, with an IPv6
    literal bracketed.
    """

    host: str
    port: str

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" if self.port else host


def parse_credential_free_host(location: str) -> HostPort | None:
    """Reduce a URL-like location to its host and port, or ``None`` if unsure.

    ``location`` is a URL or a scheme-less ``[user[:password]@]host[:port][/path]``
    string as found in scanned content. The result is the only part of it that
    is safe to keep in finding metadata — on an INFRASTRUCTURE finding; a
    credential finding carries no host at all. ``None`` means the host cannot
    be determined unambiguously, and the caller must then keep nothing derived
    from it:

    - an ``@`` after the authority (in the path, query or fragment) means a
      password with an unencoded ``/``, ``?`` or ``#`` may have ended the
      authority early, in which case the apparent host is a piece of the
      password (or the user name);
    - a host that is not a bare name or IP literal, or a port that is not a
      valid port number, means the text was not a host in the first place;
    - an IPv6 literal without brackets cannot be told from ``host:port``.

    Within the authority the host is what follows the *last* ``@``, so an
    unencoded ``@`` in the password cannot move it.

    This sees only the string it is given. A caller that cut ``location`` out
    of a larger text must also make sure the cut did not fall inside the
    userinfo — see ``secrets_regex``, which refuses any ``@`` in the rest of
    the line.
    """
    rest = location.partition("://")[2] if "://" in location else location
    cut = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    authority, tail = rest[:cut], rest[cut:]
    if "@" in tail:
        return None
    hostport = authority.rpartition("@")[2]

    if hostport.startswith("["):
        host, closed, after = hostport[1:].partition("]")
        if not closed or ":" not in host or (after and not after.startswith(":")):
            return None
        port = after[1:]
        if after and not port:
            return None
    else:
        host, colon, port = hostport.partition(":")
        if colon and not port:
            return None
    if port and not (port.isdigit() and len(port) <= 5 and int(port) <= _MAX_PORT):
        return None
    if not is_plain_host(host):
        return None
    return HostPort(host, port)


def credential_free_host(location: str) -> str | None:
    """``parse_credential_free_host`` as a ``host[:port]`` string, or ``None``."""
    parsed = parse_credential_free_host(location)
    return None if parsed is None else str(parsed)


def discard_reserved(findings: Iterable[Finding]) -> None:
    """Drop what plugins stored under keys reserved for the pipeline.

    Called by the scanner on the findings plugins return (fresh or replayed
    from the cache), before any pipeline pass writes those keys itself. Without
    it a plugin could get an arbitrary string printed by storing it under, say,
    ``boost_reason`` — a key the projection lets through for every plugin.
    """
    for finding in findings:
        for key in PIPELINE_RESERVED_KEYS.intersection(finding.metadata):
            del finding.metadata[key]


def scrub_url_credentials(text: str) -> str:
    """Mask the credential positions of every URL found in ``text``.

    Two positions are masked: the userinfo (everything between ``://`` and the
    *last* ``@`` of the token) and the query string or fragment (everything
    from the first ``?`` or ``#``). Scheme, host, port and path are kept.

    Taking the last ``@`` rather than the first one in the authority is what
    makes this safe for an unencoded ``@`` or ``/`` inside a password; the
    price is that a URL with an ``@`` in its path loses the part before it,
    which is the right way round for a report.

    Runs in time linear in ``len(text)``: URLs are located by their ``://``
    rather than by trying a pattern at every position, so a long run of
    letters (an encoded blob, say) costs one pass.
    """
    sep = text.find("://")
    if sep < 0:
        return text

    out: list[str] = []
    done = 0  # everything before this index is already in ``out``
    while sep >= 0:
        start = sep
        while start > done and text[start - 1] in _SCHEME_CHARS:
            start -= 1
        while start < sep and text[start] not in _SCHEME_START_CHARS:
            start += 1
        rest_match = _URL_REST_RE.match(text, sep + 3)
        if start == sep or rest_match is None:
            # No scheme before "://", or nothing after it: not a URL.
            sep = text.find("://", sep + 3)
            continue

        rest = rest_match.group(0)
        _userinfo, at, tail = rest.rpartition("@")
        if at:
            rest = f"{_URL_MASK}@{tail}"
        cut = re.search(r"[?#]", rest)
        if cut is not None:
            rest = f"{rest[: cut.start()]}{cut.group(0)}{_URL_MASK}"
        out.append(text[done : sep + 3])
        out.append(rest)
        done = rest_match.end()
        sep = text.find("://", done)

    out.append(text[done:])
    return "".join(out)


def scrub_text(text: str, finding: Finding) -> str:
    """Return ``text`` safe to print in a report about ``finding``.

    Masks every occurrence of the finding's raw match (to its redacted form)
    and the credential positions of every URL. Applied to the description and
    to every string that the metadata projection lets through.
    """
    if finding.match and finding.match in text:
        text = text.replace(finding.match, finding.redacted_match())
    return scrub_url_credentials(text)


def public_description(finding: Finding) -> str:
    """The finding's description as it may appear in a report."""
    return scrub_text(finding.description, finding)


def public_metadata(
    finding: Finding,
    public_keys: Collection[str] | None = None,
) -> dict[str, Any]:
    """The finding's metadata as it may appear in a report.

    ``public_keys`` defaults to the keys declared by the finding's plugin plus
    ``PIPELINE_METADATA_KEYS``. A finding whose plugin is not registered (or
    declares nothing) therefore exposes pipeline keys only. A pipeline flag
    (``PIPELINE_FLAG_KEYS``) is public only while its value is a boolean.
    """
    if public_keys is None:
        public_keys = declared_public_keys(finding.plugin)
    projected: dict[str, Any] = {}
    withheld = 0
    for key, value in finding.metadata.items():
        is_flag = key in PIPELINE_FLAG_KEYS
        if key in public_keys and (not is_flag or isinstance(value, bool)):
            # A declared key is a literal from the plugin's (or pipeline's)
            # own code, so its name is printed as it is.
            projected[key] = _scrub_value(value, finding)
        else:
            # Neither the value nor the name: an undeclared name is as
            # untrusted as its value (a plugin may build it from content).
            withheld += 1
            projected[REDACTED_KEY_TEMPLATE.format(withheld)] = REDACTED_VALUE
    return projected


def declared_public_keys(plugin_name: str) -> frozenset[str]:
    """Keys that may be printed for findings of ``plugin_name``."""
    # Imported lazily: zeppelin.plugins.base imports zeppelin.models, and this
    # module must stay importable from plugins without a cycle.
    from zeppelin.plugins.base import registry

    return PIPELINE_METADATA_KEYS | registry.public_metadata_keys(plugin_name)


def _scrub_value(value: Any, finding: Finding) -> Any:
    """Scrub one declared metadata value, recursing into containers.

    Booleans, numbers and ``None`` are emitted as they are. Anything that is
    neither a JSON scalar nor a container is rendered with ``str()`` first, so
    an object's text form gets the same scrub as a string.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_text(value, finding)
    if isinstance(value, dict):
        return {scrub_text(str(k), finding): _scrub_value(v, finding) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_scrub_value(v, finding) for v in value]
    return scrub_text(str(value), finding)
