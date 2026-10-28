"""Infrastructure detection plugin for Zeppelin.

Detects sensitive infrastructure details: private IPs, public IPs, CIDR ranges,
AWS ARNs, AWS account IDs, cloud resource IDs, internal hostnames,
environment-specific URLs, and custom internal domain patterns.

Confidence model (post-validation -- these reflect certainty after all checks pass):
- Private IP                     -> 0.95  (validated RFC 1918 after all exclusions)
- CIDR range (private)           -> 0.95  (parsed and validated private CIDR)
- Public IP                      -> 0.70  (routable IP after excluding well-known services,
                                           multicast, reserved; REVIEW trust level)
- Public CIDR                    -> 0.75  (routable CIDR; notation is stronger signal
                                           than bare IP)
- AWS ARN                        -> 0.95  (structurally unique with partition+service check)
- Cloud resource ID              -> 0.92  (prefix + hex format nearly unique to cloud)
- AWS account ID (with context)  -> 0.85  (context keyword suggestive, not definitive)
- Internal hostname              -> 0.85  (internal TLD match after exclusions, some FP risk)
- Internal domain (from config)  -> 0.85  (user-configured pattern match)
- Environment URL                -> 0.75  (weakest signal, subdomain keyword only)

Configuration::

    [plugins.infrastructure]
    enabled_detectors = ["private-ip", "cidr-range", "public-ip", "public-cidr", "aws-arn"]
    max_file_size = 16000000
    internal_domains = ["*.corp.acme.com", "*.internal.acme.com"]
    flag_common_defaults = false
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar

from zeppelin.fileutil import line_index, line_number, read_text
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.net_classify import (
    INTERNAL_HOSTNAME_SUFFIXES,
    is_excluded_ip,
    is_localhost,
    is_multicast_or_reserved,
    is_private_ip,
    is_well_known_public_ip,
)
from zeppelin.plugins.base import ConfigOption, registry

logger = logging.getLogger(__name__)

# Files larger than this are skipped (configurable via max_file_size).
_DEFAULT_MAX_FILE_SIZE = 16_000_000  # 16 MB


# ---------------------------------------------------------------------------
# Detector dataclass
# ---------------------------------------------------------------------------


@dataclass
class _Detector:
    """A single regex-based infrastructure detection rule.

    ``pattern`` extracts candidates. Group 1 is always the matched value.
    ``validate`` refines candidates, returning a confidence score or ``None``
    to suppress the match entirely.
    ``validate_with_context`` receives ``(match, line_text)`` for detectors
    that need surrounding line context to decide.
    ``base_confidence`` is used when neither validator is set.
    """

    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    validate: Callable[[str], float | None] | None = None
    validate_with_context: Callable[[str, str], float | None] | None = None
    base_confidence: float = 0.85


# Common default IPs that are not sensitive
_COMMON_DEFAULT_IPS = frozenset(
    {
        "10.0.0.0",
        "10.0.0.1",
        "192.168.0.0",
        "192.168.0.1",
        "192.168.1.1",
    }
)


def _make_validate_private_ip(flag_common_defaults: bool) -> Callable[[str], float | None]:
    """Create a private IP validator with the given common-defaults setting."""

    def _validate(ip_str: str) -> float | None:
        if is_excluded_ip(ip_str):
            return None
        if not is_private_ip(ip_str):
            return None
        if not flag_common_defaults and ip_str in _COMMON_DEFAULT_IPS:
            return None
        return 0.95

    return _validate


def _make_validate_cidr(flag_common_defaults: bool) -> Callable[[str], float | None]:
    """Create a CIDR range validator."""

    # Import here to access the excluded networks for CIDR overlap checks.
    from zeppelin.net_classify import _EXCLUDED_NETWORKS

    def _validate(cidr_str: str) -> float | None:
        # Split into IP and prefix length
        try:
            network = ipaddress.IPv4Network(cidr_str, strict=False)
        except ValueError:
            return None

        ip_str = cidr_str.split("/")[0]

        if is_excluded_ip(ip_str):
            return None
        if not is_private_ip(ip_str):
            return None
        # Common defaults suppression does not apply to CIDR notation —
        # 10.0.0.0/16 is a real network range, not a placeholder IP.

        # Also exclude doc ranges in CIDR form
        for excluded_net in _EXCLUDED_NETWORKS:
            if network.subnet_of(excluded_net) or network.supernet_of(excluded_net):
                return None

        return 0.95

    return _validate


def _make_validate_public_ip(
    flag_well_known_dns: bool,
) -> Callable[[str], float | None]:
    """Create a public IP validator — catches routable IPs not covered by private-ip."""

    def _validate(ip_str: str) -> float | None:
        if is_excluded_ip(ip_str):
            return None
        if is_private_ip(ip_str):
            return None  # Handled by the private-ip detector
        if is_localhost(ip_str):
            return None
        if not flag_well_known_dns and is_well_known_public_ip(ip_str):
            return None  # DNS resolvers etc. — zero information value
        if is_multicast_or_reserved(ip_str):
            return None  # 224.x multicast, 240.x reserved — not routable infra
        return 0.70

    return _validate


def _make_validate_public_cidr(
    flag_well_known_dns: bool,
) -> Callable[[str], float | None]:
    """Create a public CIDR validator — catches routable CIDR ranges not covered by cidr-range."""
    from zeppelin.net_classify import _EXCLUDED_NETWORKS

    def _validate(cidr_str: str) -> float | None:
        try:
            network = ipaddress.IPv4Network(cidr_str, strict=False)
        except ValueError:
            return None

        ip_str = cidr_str.split("/")[0]

        if is_excluded_ip(ip_str):
            return None
        if is_private_ip(ip_str):
            return None  # Handled by the cidr-range detector
        if is_localhost(ip_str):
            return None
        if is_multicast_or_reserved(ip_str):
            return None
        if not flag_well_known_dns and is_well_known_public_ip(ip_str):
            return None

        # Exclude doc ranges in CIDR form
        for excluded_net in _EXCLUDED_NETWORKS:
            if network.subnet_of(excluded_net) or network.supernet_of(excluded_net):
                return None

        return 0.75

    return _validate


_VALID_AWS_PARTITIONS = frozenset({"aws", "aws-cn", "aws-us-gov"})

_VAR_PATTERN = re.compile(r"\$\{[^}]+\}|\{\{[^}]+\}\}|\$\([^)]+\)")


def _validate_aws_arn(arn: str) -> float | None:
    """Validate an AWS ARN has a valid partition and service name.

    Only ARNs that uniquely identify an organisation's infrastructure are
    flagged: ARNs with a real account ID, and S3 ARNs (whose bucket names are
    globally unique across AWS).  Non-S3 ARNs without an account ID are
    account-scoped service references (e.g. ``arn:aws:states:::aws-sdk:...``)
    and do not reveal organisation-specific resources.
    """
    raw_parts = arn.split(":")
    is_s3_no_account = len(raw_parts) >= 6 and not raw_parts[4] and raw_parts[2] == "s3"
    if is_s3_no_account and _VAR_PATTERN.search(":".join(raw_parts[5:])):
        return None  # template S3 ARN — no real bucket name exposed

    if len(raw_parts) < 6:
        return None
    partition = raw_parts[1]
    if partition not in _VALID_AWS_PARTITIONS:
        return None
    service = raw_parts[2]
    if not service or not re.match(r"^[a-z0-9-]+$", service):
        return None
    account_id = raw_parts[4]
    if account_id:
        return 0.95  # real account ID present — always flag
    if service != "s3":
        return None  # non-S3 resources are account-scoped; not globally unique without account ID
    return 0.95  # real S3 bucket name — globally unique, flag it


_AWS_CONTEXT_KEYWORDS = re.compile(
    r"\b(?:account|aws|arn|Account|ACCOUNT|AWS|ARN|account.id|account_id|AccountId)\b",
    re.IGNORECASE,
)


def _validate_aws_account_id(match: str, line: str) -> float | None:
    """Only flag 12-digit numbers when the line has AWS context keywords."""
    if _AWS_CONTEXT_KEYWORDS.search(line):
        return 0.85
    return None


_INTERNAL_HOSTNAME_SUFFIXES = INTERNAL_HOSTNAME_SUFFIXES


def _validate_internal_hostname(hostname: str) -> float | None:
    """Validate an internal hostname, excluding localhost variants."""
    lower = hostname.lower()
    if is_localhost(lower):
        return None
    # Also exclude "localhost.local" which is a common mDNS alias.
    if lower == "localhost.local":
        return None
    return 0.85


# RFC 2606 reserved TLDs and example domains. Used to exclude documentation
# URLs from env-url findings.
#
# A near-duplicate list lives in regex_pii.py. The two answer different
# questions and legitimately diverge on the mDNS `.local` namespace:
#   - Here (infrastructure): `.local` is OUT — a multi-label mDNS hostname
#     in code is a LAN-topology reveal and should still be flagged as an
#     internal hostname.
#   - regex_pii.py: `.local` is IN — an mDNS name cannot be the domain of
#     a real email address.
# Both lists are stable: the underlying RFCs are 13-25 years old and the
# reservations don't change. If you do ever add an entry, look at the other
# file and decide consciously whether it belongs there too.
_RESERVED_TLDS = frozenset({".test", ".example", ".invalid", ".localhost"})
_RESERVED_DOMAINS = frozenset({"example.com", "example.org", "example.net"})

_ENV_KEYWORDS = frozenset(
    {
        "staging",
        "dev",
        "development",
        "test",
        "preprod",
        "uat",
        "acceptance",
        "sandbox",
    }
)


def _validate_env_url(url: str) -> float | None:
    """Validate an environment URL, excluding reserved domains."""
    # Extract hostname from URL
    m = re.match(r"https?://([^/:]+)", url, re.IGNORECASE)
    if not m:
        return None
    hostname = m.group(1).lower()

    # Exclude reserved TLDs
    for tld in _RESERVED_TLDS:
        if hostname.endswith(tld):
            return None

    # Exclude reserved domains
    for domain in _RESERVED_DOMAINS:
        if hostname == domain or hostname.endswith("." + domain):
            return None

    return 0.75


# ---------------------------------------------------------------------------
# Regex patterns — group 1 always captures the value
# ---------------------------------------------------------------------------

# Private IP: matches any dotted quad, validator filters to RFC 1918
_PAT_PRIVATE_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")

# CIDR range: IP/prefix
_PAT_CIDR = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\b")

# AWS ARN
_PAT_AWS_ARN = re.compile(r"\b(arn:aws(?:-[a-z]+)*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:\S+)")

# AWS account ID: 12-digit number (context-validated)
_PAT_AWS_ACCOUNT_ID = re.compile(r"\b(\d{12})\b")

# Cloud resource IDs: common AWS prefixes followed by hex
_RESOURCE_PREFIXES = "i-|sg-|vpc-|subnet-|ami-|vol-|snap-|eni-|igw-|rtb-|acl-|nat-"
_PAT_CLOUD_RESOURCE_ID = re.compile(rf"\b((?:{_RESOURCE_PREFIXES})[0-9a-f]{{8,17}})\b")

# Internal hostnames: FQDNs ending in known internal suffixes.
# Requires at least one label before the suffix to avoid matching code references
# like "pkg.local" or "node.internal" — real hostnames are "server01.corp.internal".
_INTERNAL_SUFFIX_PATTERN = r"\.(?:internal|local|corp|lan|private|intranet|svc\.cluster\.local)"
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
_PAT_INTERNAL_HOSTNAME = re.compile(rf"\b({_LABEL}(?:\.{_LABEL})+{_INTERNAL_SUFFIX_PATTERN})\b")

# Environment URLs — keyword must be a complete dot-separated subdomain label
# e.g. "dev.myapp.com" matches but "developer.mozilla.org" does not
_ENV_KEYWORD_PATTERN = "|".join(_ENV_KEYWORDS)
_PAT_ENV_URL = re.compile(
    rf"(https?://(?:[a-zA-Z0-9-]+\.)*(?:{_ENV_KEYWORD_PATTERN})\.(?:[a-zA-Z0-9-]+\.)*[a-zA-Z]{{2,}}(?::\d+)?(?:/\S*)?)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Detector list builder
# ---------------------------------------------------------------------------


def _build_detectors(
    *,
    internal_domains: list[str] | None = None,
    flag_common_defaults: bool = False,
    flag_well_known_dns: bool = False,
) -> list[_Detector]:
    """Build the list of infrastructure detectors.

    Args:
        internal_domains: Glob patterns for org-specific internal domains.
        flag_common_defaults: Whether to flag common default IPs like
            10.0.0.1 and 192.168.1.1.
        flag_well_known_dns: Whether to flag well-known public DNS resolvers
            like 8.8.8.8 and 1.1.1.1.
    """
    detectors = [
        _Detector(
            rule_id="private-ip",
            severity=Severity.LOW,
            pattern=_PAT_PRIVATE_IP,
            description="Private IP address (RFC 1918)",
            validate=_make_validate_private_ip(flag_common_defaults),
            base_confidence=0.95,
        ),
        _Detector(
            rule_id="cidr-range",
            severity=Severity.MEDIUM,
            pattern=_PAT_CIDR,
            description="Private CIDR range",
            validate=_make_validate_cidr(flag_common_defaults),
            base_confidence=0.95,
        ),
        _Detector(
            rule_id="public-ip",
            severity=Severity.LOW,
            pattern=_PAT_PRIVATE_IP,
            description="Public IP address",
            validate=_make_validate_public_ip(flag_well_known_dns),
            base_confidence=0.70,
        ),
        _Detector(
            rule_id="public-cidr",
            severity=Severity.LOW,
            pattern=_PAT_CIDR,
            description="Public CIDR range",
            validate=_make_validate_public_cidr(flag_well_known_dns),
            base_confidence=0.75,
        ),
        _Detector(
            rule_id="aws-arn",
            severity=Severity.MEDIUM,
            pattern=_PAT_AWS_ARN,
            description="AWS ARN (Amazon Resource Name)",
            validate=_validate_aws_arn,
            base_confidence=0.95,
        ),
        _Detector(
            rule_id="aws-account-id",
            severity=Severity.MEDIUM,
            pattern=_PAT_AWS_ACCOUNT_ID,
            description="AWS account ID (12-digit, context-validated)",
            validate_with_context=_validate_aws_account_id,
            base_confidence=0.85,
        ),
        _Detector(
            rule_id="cloud-resource-id",
            severity=Severity.LOW,
            pattern=_PAT_CLOUD_RESOURCE_ID,
            description="Cloud resource ID (AWS EC2, VPC, etc.)",
            base_confidence=0.92,
        ),
        _Detector(
            rule_id="internal-hostname",
            severity=Severity.LOW,
            pattern=_PAT_INTERNAL_HOSTNAME,
            description="Internal hostname/FQDN",
            validate=_validate_internal_hostname,
            base_confidence=0.85,
        ),
        _Detector(
            rule_id="env-url",
            severity=Severity.LOW,
            pattern=_PAT_ENV_URL,
            description="Environment-specific URL (staging, dev, test, etc.)",
            validate=_validate_env_url,
            base_confidence=0.75,
        ),
    ]

    # Dynamic internal-domain detector from user configuration
    if internal_domains:
        regex_parts = []
        for glob_pattern in internal_domains:
            # Convert glob pattern to regex: *.corp.acme.com → .*\.corp\.acme\.com
            regex_part = fnmatch.translate(glob_pattern)
            # fnmatch.translate wraps in \Z and (?s:...) — extract the inner part
            # We just need a pattern that matches the domain
            regex_parts.append(regex_part)

        # Build a combined pattern that matches FQDNs against the configured globs
        domain_pattern = re.compile(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-.])*\.(?:[a-zA-Z]{2,}))\b")

        compiled_globs = [re.compile(p, re.IGNORECASE) for p in regex_parts]

        def _validate_internal_domain(hostname: str) -> float | None:
            lower = hostname.lower()
            for pat in compiled_globs:
                if pat.match(lower):
                    return 0.85
            return None

        detectors.append(
            _Detector(
                rule_id="internal-domain",
                severity=Severity.LOW,
                pattern=domain_pattern,
                description="Internal domain (matches configured pattern)",
                validate=_validate_internal_domain,
                base_confidence=0.85,
            )
        )

    return detectors


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------


@registry.register
class InfrastructurePlugin:
    """Infrastructure detector using regex patterns and validation.

    Detects private IPs, public IPs, CIDR ranges (private and public),
    AWS ARNs, AWS account IDs, cloud resource IDs, internal hostnames,
    environment-specific URLs, and custom internal domain patterns.

    Configuration (all optional)::

        [plugins.infrastructure]
        # Limit to specific detectors
        enabled_detectors = ["private-ip", "cidr-range", "public-ip", "public-cidr", "aws-arn"]
        # Skip files larger than this many bytes (default: 16 MB)
        max_file_size = 16000000
        # Org-specific internal domain glob patterns
        internal_domains = ["*.corp.acme.com", "*.internal.acme.com"]
        # Flag common default IPs like 10.0.0.1 (default: false)
        flag_common_defaults = false
        # Flag well-known public DNS resolvers like 8.8.8.8 (default: false)
        flag_well_known_dns = false
    """

    name = "infrastructure"
    version = "0.2.3"
    categories: ClassVar[list[Category]] = [Category.INFRASTRUCTURE]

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
                description="Which detectors to run (all if unset)",
                choices=[
                    "private-ip",
                    "cidr-range",
                    "public-ip",
                    "public-cidr",
                    "aws-arn",
                    "aws-account-id",
                    "cloud-resource-id",
                    "internal-hostname",
                    "env-url",
                    "internal-domain",
                ],
            ),
            ConfigOption(
                key="max_file_size",
                type="int",
                default=16_000_000,
                description="Skip files larger than this (bytes)",
                min=0,
            ),
            ConfigOption(
                key="internal_domains",
                type="list[str]",
                default=[],
                description="Glob patterns for internal domains (e.g., *.corp.acme.com)",
            ),
            ConfigOption(
                key="flag_common_defaults",
                type="bool",
                default=False,
                description="Flag common default IPs (192.168.1.1, 10.0.0.1, etc.)",
            ),
            ConfigOption(
                key="flag_well_known_dns",
                type="bool",
                default=False,
                description="Flag well-known public DNS resolvers (8.8.8.8, 1.1.1.1)",
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        internal_domains = config.get("internal_domains", [])
        flag_common_defaults = config.get("flag_common_defaults", False)
        flag_well_known_dns = config.get("flag_well_known_dns", False)
        self._detectors = _build_detectors(
            internal_domains=internal_domains,
            flag_common_defaults=flag_common_defaults,
            flag_well_known_dns=flag_well_known_dns,
        )
        if "enabled_detectors" in config:
            self._enabled_detectors = set(config["enabled_detectors"])
        if "max_file_size" in config:
            self._max_file_size = int(config["max_file_size"])

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan all files in context, applying each enabled detector."""
        active = [
            d
            for d in self._detectors
            if self._enabled_detectors is None or d.rule_id in self._enabled_detectors
        ]
        findings: list[Finding] = []
        for rel_path in context.files:
            text = read_text(context.root / rel_path, max_size=self._max_file_size)
            if text is None:
                continue
            file_str = str(rel_path)
            for detector in active:
                findings.extend(self._run_detector(detector, text, file_str))
        return findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _run_detector(self, detector: _Detector, text: str, file_path: str) -> list[Finding]:
        findings: list[Finding] = []
        idx: list[int] | None = None
        for m in detector.pattern.finditer(text):
            matched = m.group(1)

            # Determine confidence: validate_with_context > validate > base_confidence
            if detector.validate_with_context is not None:
                # Extract the full line for context
                line_start = text.rfind("\n", 0, m.start()) + 1
                line_end = text.find("\n", m.end())
                if line_end == -1:
                    line_end = len(text)
                line_text = text[line_start:line_end]
                confidence = detector.validate_with_context(matched, line_text)
                if confidence is None:
                    continue
            elif detector.validate is not None:
                confidence = detector.validate(matched)
                if confidence is None:
                    continue
            else:
                confidence = detector.base_confidence

            if idx is None:
                idx = line_index(text)
            line_num = line_number(idx, m.start())
            # Trim trailing non-word characters so stored match strings are
            # consistent across quoting contexts (equivalent to a trailing \b
            # without restricting what the regex captures for validation).
            stored_match = re.sub(r"\W+$", "", matched)
            findings.append(
                Finding(
                    rule_id=detector.rule_id,
                    category=Category.INFRASTRUCTURE,
                    severity=detector.severity,
                    confidence=confidence,
                    file_path=file_path,
                    line_number=line_num,
                    match=stored_match,
                    description=detector.description,
                    plugin=self.name,
                )
            )
        return findings
