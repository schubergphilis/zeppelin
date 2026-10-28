"""Unit tests for the net_classify shared module.

Covers every public function and the classify_host decision tree.
All IP addresses and hostnames are synthetic.
"""

from __future__ import annotations

import pytest

from zeppelin.net_classify import (
    INTERNAL_HOSTNAME_SUFFIXES,
    HostClass,
    classify_host,
    is_excluded_ip,
    is_internal_hostname,
    is_localhost,
    is_multicast_or_reserved,
    is_private_ip,
    is_well_known_public_ip,
)

# ---------------------------------------------------------------------------
# is_localhost
# ---------------------------------------------------------------------------


class TestIsLocalhost:
    """Localhost detection covers names, IPv4 loopback, and IPv6 loopback."""

    @pytest.mark.parametrize(
        "host",
        [
            "localhost",
            "LOCALHOST",
            "Localhost",
            "localhost.localdomain",
            "127.0.0.1",
            "127.0.0.0",
            "127.255.255.255",
            "::1",
            "0.0.0.0",
        ],
    )
    def test_true(self, host: str):
        """Recognizes localhost names, 127.x/8 range, ::1, and 0.0.0.0.

        SPEC: shared-net-classify/localhost-detection
        """
        assert is_localhost(host) is True

    @pytest.mark.parametrize(
        "host",
        [
            "10.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "example.com",
            "server.internal",
            "",
        ],
    )
    def test_false(self, host: str):
        """SPEC shared-net-classify/localhost-detection: rejects non-localhost addresses"""
        assert is_localhost(host) is False

    def test_whitespace_stripped(self):
        """Leading/trailing whitespace is stripped before classification.

        SPEC: shared-net-classify/host-classification
        """
        assert is_localhost("  127.0.0.1  ") is True


# ---------------------------------------------------------------------------
# is_private_ip
# ---------------------------------------------------------------------------


class TestIsPrivateIp:
    """RFC 1918 range detection."""

    @pytest.mark.parametrize(
        "ip",
        [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.255",
        ],
    )
    def test_rfc1918_true(self, ip: str):
        """SPEC shared-net-classify/private-ip-detection: recognizes all three RFC 1918 ranges"""
        assert is_private_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "172.15.255.255",
            "192.169.0.1",
            "11.0.0.1",
        ],
    )
    def test_public_false(self, ip: str):
        """Public IPs and boundary addresses are not private.

        SPEC: shared-net-classify/private-ip-detection
        """
        assert is_private_ip(ip) is False

    def test_loopback_is_not_private(self):
        """Loopback addresses are not classified as private — 127.x is loopback, not RFC 1918.

        SPEC: shared-net-classify/private-ip-detection
        """
        assert is_private_ip("127.0.0.1") is False
        assert is_private_ip("127.0.0.0") is False

    def test_invalid_input(self):
        """SPEC shared-net-classify/private-ip-detection: unparseable input returns false"""
        assert is_private_ip("not-an-ip") is False
        assert is_private_ip("") is False

    def test_link_local_not_private(self):
        """Link-local range is not RFC 1918 private.

        SPEC: shared-net-classify/private-ip-detection
        """
        assert is_private_ip("169.254.1.1") is False


# ---------------------------------------------------------------------------
# is_excluded_ip
# ---------------------------------------------------------------------------


class TestIsExcludedIp:
    """Excluded IPs are a superset of localhost IPs plus doc/link-local ranges."""

    @pytest.mark.parametrize(
        "ip",
        [
            # Loopback
            "127.0.0.1",
            "127.255.255.255",
            # Broadcast and unspecified
            "0.0.0.0",
            "255.255.255.255",
            # Link-local
            "169.254.0.1",
            "169.254.255.255",
            # RFC 5737 documentation ranges
            "192.0.2.1",
            "198.51.100.50",
            "203.0.113.200",
            # IETF
            "192.0.0.1",
        ],
    )
    def test_excluded(self, ip: str):
        """Loopback, broadcast, link-local, and RFC 5737 ranges are excluded.

        SPEC: shared-net-classify/excluded-ip-detection
        """
        assert is_excluded_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "10.0.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "1.1.1.1",
        ],
    )
    def test_not_excluded(self, ip: str):
        """Private and public IPs are not excluded.

        SPEC: shared-net-classify/excluded-ip-detection
        """
        assert is_excluded_ip(ip) is False

    def test_invalid_returns_true(self):
        """Unparseable input is excluded (fail-closed).

        SPEC: shared-net-classify/excluded-ip-detection
        """
        assert is_excluded_ip("garbage") is True
        assert is_excluded_ip("") is True

    def test_superset_of_localhost_ips(self):
        """Loopback IPs classified as localhost are also excluded.

        Every IP that is_localhost considers true must also be excluded.
        SPEC: shared-net-classify/excluded-ip-detection
        """
        for ip in ("127.0.0.1", "0.0.0.0"):
            assert is_excluded_ip(ip) is True


# ---------------------------------------------------------------------------
# is_internal_hostname
# ---------------------------------------------------------------------------


class TestIsInternalHostname:
    @pytest.mark.parametrize(
        "hostname",
        [
            "server01.internal",
            "db.corp",
            "cache.svc.cluster.local",
            "app.staging.private",
            "host.intranet",
            "printer.office.lan",
            "web.my.local",
        ],
    )
    def test_internal(self, hostname: str):
        """Recognizes all internal hostname suffixes.

        SPEC: shared-net-classify/internal-hostname-detection
        """
        assert is_internal_hostname(hostname) is True

    @pytest.mark.parametrize(
        "hostname",
        [
            "example.com",
            "google.com",
            "github.io",
            "localhost",
            "",
        ],
    )
    def test_not_internal(self, hostname: str):
        """Public hostnames and non-suffixed names are not internal.

        SPEC: shared-net-classify/internal-hostname-detection
        """
        assert is_internal_hostname(hostname) is False

    def test_case_insensitive(self):
        """Suffix matching is case-insensitive.

        SPEC: shared-net-classify/internal-hostname-detection
        """
        assert is_internal_hostname("Server.INTERNAL") is True

    def test_suffixes_exported(self):
        """The constant should be a tuple of strings starting with dots."""
        assert isinstance(INTERNAL_HOSTNAME_SUFFIXES, tuple)
        assert all(s.startswith(".") for s in INTERNAL_HOSTNAME_SUFFIXES)
        assert ".internal" in INTERNAL_HOSTNAME_SUFFIXES
        assert ".svc.cluster.local" in INTERNAL_HOSTNAME_SUFFIXES


# ---------------------------------------------------------------------------
# classify_host
# ---------------------------------------------------------------------------


class TestClassifyHost:
    """Full decision tree: localhost -> excluded -> private -> internal -> public -> unknown."""

    # Localhost
    @pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", "0.0.0.0"])
    def test_localhost(self, host: str):
        """Localhost detection wins over all other classifications.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host(host) == HostClass.LOCALHOST

    # Excluded IPs that are not localhost (doc ranges, link-local)
    @pytest.mark.parametrize("host", ["192.0.2.1", "169.254.1.1", "255.255.255.255"])
    def test_excluded_ips(self, host: str):
        """Excluded non-routable IPs are classified as LOCALHOST.

        SPEC: shared-net-classify/host-classification
        """
        # Excluded non-routable IPs classified as LOCALHOST (non-routable bucket)
        assert classify_host(host) == HostClass.LOCALHOST

    # Private (RFC 1918)
    @pytest.mark.parametrize("host", ["10.5.6.7", "172.16.0.1", "192.168.10.50"])
    def test_private(self, host: str):
        """RFC 1918 private IPs are classified as PRIVATE after localhost check.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host(host) == HostClass.PRIVATE

    # Public IPs
    @pytest.mark.parametrize("host", ["8.8.8.8", "1.1.1.1", "93.184.216.34"])
    def test_public_ip(self, host: str):
        """Non-private, non-excluded IPs are classified as PUBLIC.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host(host) == HostClass.PUBLIC

    # Internal hostnames
    @pytest.mark.parametrize(
        "host", ["server01.corp.internal", "db.corp", "redis.default.svc.cluster.local"]
    )
    def test_internal_hostname(self, host: str):
        """Internal hostnames are classified as INTERNAL after IP checks.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host(host) == HostClass.INTERNAL

    # Public hostnames
    @pytest.mark.parametrize("host", ["example.com", "api.github.com"])
    def test_public_hostname(self, host: str):
        """Hostnames with dots not matching internal suffixes are PUBLIC.

        SPEC: shared-net-classify/public-hostname-detection
        """
        assert classify_host(host) == HostClass.PUBLIC

    # Unknown
    @pytest.mark.parametrize("host", ["", "   ", "singleword"])
    def test_unknown(self, host: str):
        """Bare words, empty strings, and whitespace-only inputs are UNKNOWN.

        SPEC: shared-net-classify/unknown-classification
        """
        assert classify_host(host) == HostClass.UNKNOWN

    # IPv6 public
    def test_ipv6_public(self):
        """Non-loopback IPv6 addresses are classified as PUBLIC.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host("2001:db8::1") == HostClass.PUBLIC

    def test_whitespace_handling(self):
        """Whitespace is stripped before classification.

        SPEC: shared-net-classify/host-classification
        """
        assert classify_host("  10.5.6.7  ") == HostClass.PRIVATE


# ---------------------------------------------------------------------------
# is_well_known_public_ip
# ---------------------------------------------------------------------------


class TestIsWellKnownPublicIp:
    """Well-known public service IPs are excluded from infra findings."""

    def test_google_dns(self):
        """Google DNS resolvers are recognized as well-known.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("8.8.8.8") is True
        assert is_well_known_public_ip("8.8.4.4") is True

    def test_cloudflare_dns(self):
        """Cloudflare DNS resolvers are recognized as well-known.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("1.1.1.1") is True
        assert is_well_known_public_ip("1.0.0.1") is True

    def test_quad9(self):
        """Quad9 DNS resolver is recognized as well-known.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("9.9.9.9") is True

    def test_opendns(self):
        """OpenDNS resolver is recognized as well-known.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("208.67.222.222") is True

    def test_random_public_ip_not_well_known(self):
        """Arbitrary public IPs are not recognized as well-known.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("13.84.33.231") is False

    def test_private_ip_not_well_known(self):
        """Private IPs are not recognized as well-known public.

        SPEC: shared-net-classify/well-known-public-ip
        """
        assert is_well_known_public_ip("10.0.0.1") is False


# ---------------------------------------------------------------------------
# is_multicast_or_reserved
# ---------------------------------------------------------------------------


class TestIsMulticastOrReserved:
    """Multicast (224/4) and reserved (240/4) ranges are excluded from infra findings."""

    def test_multicast_range(self):
        """Multicast range 224.0.0.0/4 is recognized.

        SPEC: shared-net-classify/multicast-and-reserved
        """
        assert is_multicast_or_reserved("224.0.0.1") is True
        assert is_multicast_or_reserved("239.255.255.255") is True

    def test_reserved_range(self):
        """Reserved range 240.0.0.0/4 is recognized.

        SPEC: shared-net-classify/multicast-and-reserved
        """
        assert is_multicast_or_reserved("240.0.0.1") is True
        assert is_multicast_or_reserved("255.255.255.254") is True

    def test_public_ip_not_multicast(self):
        """Public IPs are not in multicast or reserved ranges.

        SPEC: shared-net-classify/multicast-and-reserved
        """
        assert is_multicast_or_reserved("13.84.33.231") is False

    def test_private_ip_not_multicast(self):
        """Private IPs are not in multicast or reserved ranges.

        SPEC: shared-net-classify/multicast-and-reserved
        """
        assert is_multicast_or_reserved("10.0.0.1") is False

    def test_invalid_ip(self):
        """Unparseable input is treated as excluded (fail-closed).

        SPEC: shared-net-classify/multicast-and-reserved
        """
        # Unparseable input is treated as excluded — fail-closed
        assert is_multicast_or_reserved("not-an-ip") is True
