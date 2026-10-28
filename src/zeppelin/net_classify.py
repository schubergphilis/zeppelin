"""Shared network host classification for Zeppelin.

Classifies hostnames and IP addresses as localhost, private (RFC 1918),
internal (organizational hostname suffixes), public, or excluded
(documentation ranges, link-local, broadcast).  Used by the
infrastructure plugin and the upcoming secrets_regex plugin to make
consistent decisions about network-related findings.
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum


class HostClass(StrEnum):
    """Classification of a network host."""

    LOCALHOST = "localhost"
    PRIVATE = "private"  # RFC 1918 IP
    INTERNAL = "internal"  # Internal hostname suffix
    PUBLIC = "public"
    UNKNOWN = "unknown"


# Hostname suffixes that indicate an internal/organizational network.
INTERNAL_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".local",
    ".corp",
    ".lan",
    ".private",
    ".intranet",
    ".svc.cluster.local",
)

# ---------------------------------------------------------------------------
# Precomputed network objects
# ---------------------------------------------------------------------------

# Strings that resolve to localhost — not IPs, handled separately.
_LOCALHOST_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
    }
)

# IPs that count as localhost.
_LOCALHOST_IPS = frozenset(
    {
        "127.0.0.1",
        "::1",
        "0.0.0.0",
    }
)

# RFC 5737 documentation ranges + IETF test ranges.
_EXCLUDED_NETWORKS = [
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("192.0.0.0/24"),
]

# RFC 1918 private ranges.
_PRIVATE_NETWORKS = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def is_localhost(host: str) -> bool:
    """Return True if *host* is a localhost address or name.

    Matches ``localhost``, ``localhost.localdomain``, the full
    ``127.0.0.0/8`` loopback range, ``::1``, and ``0.0.0.0``.
    """
    lower = host.strip().lower()
    if lower in _LOCALHOST_NAMES:
        return True
    if lower in _LOCALHOST_IPS:
        return True
    # Any 127.x.x.x address is also localhost (loopback).
    try:
        addr = ipaddress.IPv4Address(lower)
        if addr.is_loopback:
            return True
    except ValueError:
        pass
    # IPv6 loopback — only ::1 but handle full form too.
    try:
        addr6 = ipaddress.IPv6Address(lower)
        if addr6.is_loopback:
            return True
    except ValueError:
        pass
    return False


def is_private_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is an RFC 1918 private address.

    Does NOT consider loopback (127.x) as private — use :func:`is_localhost`
    for that.  Returns False for unparseable input.
    """
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_NETWORKS)


def is_excluded_ip(ip_str: str) -> bool:
    """Return True if *ip_str* should be excluded from infrastructure findings.

    This is a superset of localhost for IPs: loopback, link-local,
    broadcast, ``0.0.0.0``, and RFC 5737 documentation ranges.  Returns
    True for unparseable input (fail-closed for exclusion checks that
    guard further processing).
    """
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True

    if addr.is_loopback:
        return True
    if ip_str in ("0.0.0.0", "255.255.255.255"):
        return True
    if addr.is_link_local:
        return True
    return any(addr in net for net in _EXCLUDED_NETWORKS)


def is_internal_hostname(hostname: str) -> bool:
    """Return True if *hostname* ends with a known internal suffix."""
    lower = hostname.strip().lower()
    return any(lower.endswith(suffix) for suffix in INTERNAL_HOSTNAME_SUFFIXES)


# Well-known public DNS resolvers and services — not org-specific infrastructure.
_WELL_KNOWN_PUBLIC_IPS = frozenset(
    {
        "8.8.8.8",
        "8.8.4.4",  # Google DNS
        "1.1.1.1",
        "1.0.0.1",  # Cloudflare DNS
        "9.9.9.9",
        "149.112.112.112",  # Quad9
        "208.67.222.222",
        "208.67.220.220",  # OpenDNS
    }
)


def is_well_known_public_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is a well-known public service IP (DNS resolvers, etc.)."""
    return ip_str in _WELL_KNOWN_PUBLIC_IPS


def is_multicast_or_reserved(ip_str: str) -> bool:
    """Return True if *ip_str* is in multicast (224/4) or reserved (240/4) range."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return addr.is_multicast or addr.is_reserved
    except ValueError:
        return True


def classify_host(host: str) -> HostClass:
    """Classify *host* into a :class:`HostClass` category.

    Decision order:

    1. Localhost (names and IPs)
    2. IP address path: excluded -> private -> public
    3. Hostname path: internal suffix -> public
    4. UNKNOWN for empty/unparseable input
    """
    stripped = host.strip()
    if not stripped:
        return HostClass.UNKNOWN

    # 1. Localhost check (covers names and IPs).
    if is_localhost(stripped):
        return HostClass.LOCALHOST

    # 2. Try to parse as IPv4.
    try:
        addr = ipaddress.IPv4Address(stripped)
        if is_excluded_ip(stripped):
            return HostClass.LOCALHOST  # Excluded IPs are non-routable / docs
        if any(addr in net for net in _PRIVATE_NETWORKS):
            return HostClass.PRIVATE
        return HostClass.PUBLIC
    except ValueError:
        pass

    # 3. Try to parse as IPv6.
    try:
        ipaddress.IPv6Address(stripped)
        # For IPv6 we only distinguish localhost (already handled) vs public.
        return HostClass.PUBLIC
    except ValueError:
        pass

    # 4. Hostname path.
    if is_internal_hostname(stripped):
        return HostClass.INTERNAL

    # 5. If it looks like a hostname (has at least one dot), call it public.
    if "." in stripped:
        return HostClass.PUBLIC

    # 6. Bare word with no dots — could be a short hostname, but we can't tell.
    return HostClass.UNKNOWN
