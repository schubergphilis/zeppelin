"""Output boundary for the free-form data a plugin attaches to a finding.

``Finding.match`` is masked by ``Finding.redacted_match()``. The other two
fields a plugin fills with free text — ``metadata`` and ``description`` — used
to be printed verbatim, so a value derived from the raw match (a connection
URL with its password, say) reached the report in clear next to a masked match.

Every renderer therefore prints the *projection* built here instead of the raw
field. The projection is default-deny:

1. A metadata key is printed only when it is declared public — by the plugin
   that produced the finding (``public_metadata_keys`` on the plugin class) or
   by the pipeline (``PIPELINE_METADATA_KEYS``). The value of any other key is
   replaced by ``REDACTED_VALUE``; the key stays visible so the omission is
   noticed.
2. The value of a declared key, and the description, still pass through
   ``scrub_text``: every occurrence of the finding's own raw match is masked,
   and so are the credential positions of any URL (userinfo and query string).
   Declaring a key public is a statement about what the plugin *intends* to
   store there; the scrub covers the two ways that intent is most easily
   broken.

``Finding.metadata`` itself is left untouched: the pipeline reads flags from
it (``co_occurrence_applied``, ``test_context``, ``pii_dataset``) and the scan
cache round-trips it.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Any

from zeppelin.models import Finding

# What an undeclared metadata value is replaced with in every report.
REDACTED_VALUE = "[redacted]"

# What a credential position inside a URL is replaced with.
_URL_MASK = "***"

# Metadata keys written by the pipeline itself (context adjustment), on
# findings of any plugin. Their values are flags, numbers, fixed sentences, or
# the *name* of the key / column / file that triggered an adjustment — never
# the value stored under that name.
PIPELINE_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "boost_reason",
        "co_occurrence_applied",
        "confidence_boost",
        "confidence_lowered",
        "file_type",
        "file_type_adjustment",
        "file_type_context",
        "lowering_reason",
        "pii_dataset",
        "test_context",
    }
)

# A URL-shaped token: a scheme, "://", then everything up to whitespace or a
# quote. Deliberately loose — it has to recognise URLs whose password contains
# characters that are illegal there ("@", "/", ":"), which a strict parser
# splits in the wrong place.
_URL_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<rest>[^\s\"'`<>]+)")


def mask(text: str, visible_chars: int = 4) -> str:
    """Mask ``text`` the way ``Finding.redacted_match`` masks a match.

    For call sites that hold matched text but no ``Finding`` yet (a plugin
    logging a candidate it is about to reject).
    """
    if len(text) <= visible_chars:
        return "*" * len(text)
    return text[:visible_chars] + "*" * (len(text) - visible_chars)


def scrub_url_credentials(text: str) -> str:
    """Mask the credential positions of every URL found in ``text``.

    Two positions are masked: the userinfo (everything between ``://`` and the
    *last* ``@`` of the token) and the query string or fragment (everything
    from the first ``?`` or ``#``). Scheme, host, port and path are kept.

    Taking the last ``@`` rather than the first one in the authority is what
    makes this safe for an unencoded ``@`` or ``/`` inside a password; the
    price is that a URL with an ``@`` in its path loses the part before it,
    which is the right way round for a report.
    """

    def _scrub(m: re.Match[str]) -> str:
        rest = m.group("rest")
        _userinfo, at, tail = rest.rpartition("@")
        if at:
            rest = f"{_URL_MASK}@{tail}"
        cut = re.search(r"[?#]", rest)
        if cut is not None:
            rest = f"{rest[: cut.start()]}{cut.group(0)}{_URL_MASK}"
        return m.group("scheme") + rest

    return _URL_RE.sub(_scrub, text)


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
    declares nothing) therefore exposes pipeline keys only.
    """
    if public_keys is None:
        public_keys = declared_public_keys(finding.plugin)
    projected: dict[str, Any] = {}
    for key, value in finding.metadata.items():
        safe_key = scrub_text(str(key), finding)
        if key in public_keys:
            projected[safe_key] = _scrub_value(value, finding)
        else:
            projected[safe_key] = REDACTED_VALUE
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
