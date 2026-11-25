"""Structured PII detection plugin for Zeppelin.

Detects nationally-issued ID numbers, financial identifiers, email addresses,
and phone numbers using regex patterns and checksum validation.

Confidence model:
- Regex match + passing checksum  → 0.95 (HIGH, triggers RED for PII)
- Regex match + date validation (CPR with mod-11) → 0.92
- Regex match + date validation (CPR without mod-11) → 0.75
- SSN range validation → 0.85 (no checksum exists for SSN)
- Email (RFC 5321 compliant, via email-validator library) → 0.95
- Email (broad regex match only, not RFC 5321 compliant) → 0.85
- ``password@host`` in a URL or an Oracle JDBC connect string is not an
  e-mail address and is not reported: up to the "@" that ends the password
  ``secrets_regex`` reports for that URL, or, when it reports none, up to the
  "@" that ends its userinfo. An address further on in the URL is reported.
- Phone (validated by phonenumbers library) → 0.95

Detectors can be filtered per project:

    [plugins.regex_pii]
    enabled_detectors = ["bsn", "iban", "email"]
"""

from __future__ import annotations

import bisect
import contextlib
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import phonenumbers
from email_validator import EmailNotValidError, validate_email

from zeppelin.fileutil import line_index, line_number, read_text
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import ConfigOption, registry

logger = logging.getLogger(__name__)

# Files larger than this are skipped (configurable via max_file_size).
_DEFAULT_MAX_FILE_SIZE = 16_000_000  # 16 MB


# ---------------------------------------------------------------------------
# Detector dataclass
# ---------------------------------------------------------------------------


@dataclass
class _Detector:
    """A single regex-based PII detection rule.

    ``pattern`` extracts candidates. Group 1 is always the PII value.
    ``validate`` refines candidates, returning a confidence score or ``None``
    to suppress the match entirely.
    ``base_confidence`` is used when ``validate`` is ``None``.
    """

    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    validate: Callable[[str], float | None] | None = None
    base_confidence: float = 0.85


# ---------------------------------------------------------------------------
# Checksum / validation functions
# ---------------------------------------------------------------------------


def _validate_bsn(digits: str) -> float | None:
    """Dutch burgerservicenummer — 11-proef checksum.

    Weights 9, 8, 7, 6, 5, 4, 3, 2, -1 applied to 9 digits.
    Sum must be divisible by 11. Both BSN 0 and checksum-fail are suppressed.
    """
    if len(digits) != 9 or not digits.isdigit():
        return None
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum(w * int(d) for w, d in zip(weights, digits, strict=True))
    return 0.95 if total % 11 == 0 and int(digits) != 0 else None


def _validate_steuer_id(digits: str) -> float | None:
    """German Steuerliche Identifikationsnummer.

    11 digits. First digit 1-9. Positions 1-10 must contain exactly one digit
    that appears 2 or 3 times (others at most once, none more than 3 times).
    Check digit (11th) computed via iterative Mod-11,10 algorithm.
    """
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return None

    # Digit frequency constraint on positions 1-10
    from collections import Counter

    freq = Counter(digits[:10])
    counts = sorted(freq.values())
    # Exactly one digit must appear 2 or 3 times; no digit more than 3 times
    repeated = [c for c in counts if c >= 2]
    if len(repeated) != 1 or repeated[0] > 3:
        return None

    # Iterative Mod-11,10 check digit
    product = 10
    for ch in digits[:10]:
        total = (int(ch) + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11
    expected = (11 - product) % 10
    return 0.95 if expected == int(digits[10]) else None


def _validate_personnummer(raw: str) -> float | None:
    """Swedish personnummer — Luhn check digit over the 9-digit base.

    Accepts YYMMDD-NNNN, YYMMDD+NNNN (born 100+ years ago), and the
    12-digit YYYYMMDD-NNNN form.
    """
    digits = re.sub(r"[-+]", "", raw)
    if len(digits) == 12:
        digits = digits[2:]  # strip century digits
    if len(digits) != 10 or not digits.isdigit():
        return None

    # Luhn over first 9 digits
    total = 0
    for i, ch in enumerate(digits[:9]):
        n = int(ch) * (2 - i % 2)
        total += n - 9 if n > 9 else n
    expected = (10 - total % 10) % 10
    return 0.95 if expected == int(digits[9]) else None


def _validate_foedselsnummer(digits: str) -> float | None:
    """Norwegian fødselsnummer — two iterative check digits.

    11 digits: DDMMYYXXXK1K2.
    K1 = 11 - ((3*d1 + 7*d2 + 6*d3 + 1*d4 + 8*d5 + 9*d6 + 4*d7 + 5*d8 + 2*d9) mod 11)
    K2 = 11 - ((5*d1 + 4*d2 + ... + 2*K1) mod 11)
    K = 0 when remainder is 0; K = 10 means the number is invalid.
    """
    if len(digits) != 11 or not digits.isdigit():
        return None
    d = [int(c) for c in digits]

    r1 = (
        3 * d[0]
        + 7 * d[1]
        + 6 * d[2]
        + d[3]
        + 8 * d[4]
        + 9 * d[5]
        + 4 * d[6]
        + 5 * d[7]
        + 2 * d[8]
    ) % 11
    k1 = 0 if r1 == 0 else 11 - r1
    if k1 == 10 or k1 != d[9]:
        return None

    r2 = (
        5 * d[0]
        + 4 * d[1]
        + 3 * d[2]
        + 2 * d[3]
        + 7 * d[4]
        + 6 * d[5]
        + 5 * d[6]
        + 4 * d[7]
        + 3 * d[8]
        + 2 * d[9]
    ) % 11
    k2 = 0 if r2 == 0 else 11 - r2
    if k2 == 10 or k2 != d[10]:
        return None

    return 0.95


def _validate_cpr(raw: str) -> float | None:
    """Danish CPR — date validity + optional modulus-11.

    Format: DDMMYY-XXXX (10 digits, optional separator).
    Modulus-11 has been retired for numbers issued after ~2007, so a failing
    mod-11 is not treated as invalid — it just lowers confidence.
    """
    digits = re.sub(r"[-\s]", "", raw)
    if len(digits) != 10 or not digits.isdigit():
        return None
    day, month = int(digits[:2]), int(digits[2:4])
    if not (1 <= day <= 31 and 1 <= month <= 12):
        return None

    weights = (4, 3, 2, 7, 6, 5, 4, 3, 2, 1)
    total = sum(w * int(ch) for w, ch in zip(weights, digits, strict=True))
    return 0.92 if total % 11 == 0 else 0.75


def _validate_ssn(raw: str) -> float | None:
    """US Social Security Number — range validation.

    Invalid: area 000, 666, 900-999; group 00; serial 0000.
    No checksum exists; confidence is medium even for valid-range numbers.
    """
    digits = raw.replace("-", "")
    if len(digits) != 9 or not digits.isdigit():
        return None
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    if area == 0 or area == 666 or area >= 900:
        return None
    if group == 0 or serial == 0:
        return None
    return 0.85


def _validate_iban(raw: str) -> float | None:
    """IBAN — ISO 13616 modulus-97 validation.

    Rearranges to move first 4 chars to end, replaces letters with their
    ordinal values (A=10 … Z=35), then checks that the result mod 97 == 1.
    """
    iban = re.sub(r"\s", "", raw).upper()
    if len(iban) < 15:  # shortest valid IBAN is 15 chars (Norway)
        return None
    rearranged = iban[4:] + iban[:4]
    numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return 0.95 if int(numeric_str) % 97 == 1 else None
    except ValueError:
        return None


# RFC 2606 / RFC 6761 / RFC 6762 reserved domains. Anything ending in one of
# these TLDs is guaranteed by the IETF to never resolve to a real host, so it
# cannot be real PII. Exact-match list is kept minimal — only the RFC 2606
# second-level reservations plus bare "localhost".
#
# A near-duplicate list lives in infrastructure.py (_RESERVED_TLDS /
# _RESERVED_DOMAINS). The two answer different questions and legitimately
# diverge on the mDNS `.local` namespace:
#   - Here (PII): `.local` is IN — an mDNS hostname cannot be the domain of
#     a real email, so an `@<host>.local` address cannot be real PII.
#   - infrastructure.py: `.local` is OUT — an mDNS name in code IS a LAN
#     topology reveal, so a multi-label `<host>.<role>.local` should be
#     flagged as an internal hostname.
# Both lists are stable: the underlying RFCs are 13-25 years old and the
# reservations don't change. If you do ever add an entry, look at the other
# file and decide consciously whether it belongs there too.
_RESERVED_TLDS = frozenset({"test", "example", "invalid", "localhost", "local"})
_RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org", "localhost"})


def _is_reserved_domain(domain: str) -> bool:
    domain = domain.lower()
    if domain in _RESERVED_DOMAINS:
        return True
    tld = domain.rsplit(".", 1)[-1]
    return tld in _RESERVED_TLDS


def _validate_email(email: str) -> float | None:
    """Two-tier email confidence.

    Emails at RFC 2606 / RFC 6761 / RFC 6762 reserved domains are suppressed
    regardless of tier — they are guaranteed not to resolve to real hosts.
    RFC 5321 compliant (via email-validator) → 0.95.
    Broad regex match only → 0.85.
    """
    domain = email.rsplit("@", 1)[-1]
    if _is_reserved_domain(domain):
        return None
    with contextlib.suppress(EmailNotValidError):
        validate_email(email, check_deliverability=False)
        return 0.95
    return 0.85


# ---------------------------------------------------------------------------
# Regex patterns — group 1 always captures the PII value
# ---------------------------------------------------------------------------

# BSN: 9 consecutive digits at a word boundary
_PAT_BSN = re.compile(r"\b(\d{9})\b")

# Steuer-ID: 11 digits, first digit 1-9
_PAT_STEUER_ID = re.compile(r"\b([1-9]\d{10})\b")

# Swedish personnummer: YYMMDD[+-]NNNN or YYYYMMDD-NNNN (century form)
_PAT_PERSONNUMMER = re.compile(r"\b(\d{6}[+-]\d{4}|\d{8}-\d{4})\b")

# Norwegian fødselsnummer: 11 consecutive digits
_PAT_FOEDSELSNUMMER = re.compile(r"\b(\d{11})\b")

# Danish CPR: DDMMYY-XXXX (separator required to reduce false positives)
_PAT_CPR = re.compile(r"\b(\d{6}-\d{4})\b")

# US SSN: NNN-NN-NNNN (dashes required — distinguishes from other 9-digit IDs)
_PAT_SSN = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")

# IBAN: country code + 2 check digits + BBAN (spaced or compact, case-insensitive)
_IBAN_CC = (
    "(?:AD|AE|AL|AT|AZ|BA|BE|BG|BH|BR|BY|CH|CR|CY|CZ|DE|DK|DO|"
    "EE|EG|ES|FI|FO|FR|GB|GE|GI|GL|GR|GT|HR|HU|IE|IL|IQ|IS|IT|"
    "JO|KW|KZ|LB|LC|LI|LT|LU|LV|LY|MC|MD|ME|MK|MR|MT|MU|NL|NO|"
    "PK|PL|PS|PT|QA|RO|RS|SA|SC|SD|SE|SI|SK|SM|SV|TL|TN|TR|UA|VG|XK)"
)
_PAT_IBAN = re.compile(
    rf"\b({_IBAN_CC}\d{{2}}\s?[A-Z0-9][A-Z0-9 ]{{2,37}}[A-Z0-9])\b",
    re.IGNORECASE,
)

# Email: practical pattern (not full RFC 5321 — by design)
_PAT_EMAIL = re.compile(r"\b([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\b")


def _in_url_password(spans: list[tuple[int, int]], at: int) -> bool:
    """Whether the "@" at index ``at`` lies in, or ends, the password of a URL."""
    pos = bisect.bisect_right(spans, (at, at)) - 1
    return pos >= 0 and spans[pos][0] <= at <= spans[pos][1]


# ---------------------------------------------------------------------------
# Detector list
# ---------------------------------------------------------------------------


def _build_detectors() -> list[_Detector]:
    return [
        _Detector(
            rule_id="bsn",
            severity=Severity.HIGH,
            pattern=_PAT_BSN,
            description="Dutch burgerservicenummer (BSN) — 11-proef validated",
            validate=_validate_bsn,
        ),
        _Detector(
            rule_id="steuer_id",
            severity=Severity.HIGH,
            pattern=_PAT_STEUER_ID,
            description="German Steuerliche Identifikationsnummer — Mod-11,10 validated",
            validate=_validate_steuer_id,
        ),
        _Detector(
            rule_id="personnummer",
            severity=Severity.HIGH,
            pattern=_PAT_PERSONNUMMER,
            description="Swedish personnummer — Luhn validated",
            validate=_validate_personnummer,
        ),
        _Detector(
            rule_id="foedselsnummer",
            severity=Severity.HIGH,
            pattern=_PAT_FOEDSELSNUMMER,
            description="Norwegian fødselsnummer — double check digit validated",
            validate=_validate_foedselsnummer,
        ),
        _Detector(
            rule_id="cpr",
            severity=Severity.HIGH,
            pattern=_PAT_CPR,
            description="Danish CPR — date and modulus-11 validated",
            validate=_validate_cpr,
        ),
        _Detector(
            rule_id="ssn",
            severity=Severity.HIGH,
            pattern=_PAT_SSN,
            description="US Social Security Number — range validated",
            validate=_validate_ssn,
        ),
        _Detector(
            rule_id="iban",
            severity=Severity.HIGH,
            pattern=_PAT_IBAN,
            description="IBAN — ISO 13616 modulus-97 validated",
            validate=_validate_iban,
        ),
        _Detector(
            rule_id="email",
            severity=Severity.MEDIUM,
            pattern=_PAT_EMAIL,
            description="Email address",
            validate=_validate_email,
        ),
    ]


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------


@registry.register
class RegexPiiPlugin:
    """Structured PII detector using regex patterns and checksum validation.

    Detects Dutch BSN, German Steuer-ID, Swedish personnummer, Norwegian
    fødselsnummer, Danish CPR, US SSN, IBAN, email addresses, and
    international phone numbers.

    Configuration (all optional)::

        [plugins.regex_pii]
        # Limit to specific detectors
        enabled_detectors = ["bsn", "iban", "ssn"]
        # Skip files larger than this many bytes (default: 16 MB)
        max_file_size = 16000000
    """

    name = "regex_pii"
    # Bump together with secrets_regex when its verdict on URL passwords changes.
    version = "0.2.1"
    categories: ClassVar[list[Category]] = [Category.PII]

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
                    "bsn",
                    "steuer_id",
                    "personnummer",
                    "foedselsnummer",
                    "cpr",
                    "ssn",
                    "iban",
                    "email",
                    "phone",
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
        active = [
            d
            for d in self._detectors
            if self._enabled_detectors is None or d.rule_id in self._enabled_detectors
        ]
        run_phones = self._enabled_detectors is None or "phone" in self._enabled_detectors

        findings: list[Finding] = []
        for rel_path in context.files:
            text = self._read_file(context.root / rel_path)
            if text is None:
                continue
            file_str = str(rel_path)
            for detector in active:
                findings.extend(self._run_detector(detector, text, file_str))
            if run_phones:
                findings.extend(self._run_phone_detector(text, file_str))

        return findings

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _read_file(self, path: Any) -> str | None:
        """Read a file as text, skipping binary and oversized files."""
        return read_text(Path(path), max_size=self._max_file_size)

    def _run_detector(self, detector: _Detector, text: str, file_path: str) -> list[Finding]:
        findings: list[Finding] = []
        idx: list[int] | None = None
        url_passwords: list[tuple[int, int]] | None = None
        for m in detector.pattern.finditer(text):
            matched = m.group(1)
            if detector.validate is not None:
                confidence = detector.validate(matched)
                if confidence is None:
                    continue
            else:
                confidence = detector.base_confidence
            if detector.rule_id == "email":
                if url_passwords is None:
                    # Imported here: importing a plugin registers it, out of order.
                    from zeppelin.plugins.secrets_regex import url_password_spans

                    url_passwords = url_password_spans(text)
                if _in_url_password(url_passwords, m.start(1) + matched.index("@")):
                    continue
            if idx is None:
                idx = line_index(text)
            line_num = line_number(idx, m.start())
            findings.append(
                Finding(
                    rule_id=detector.rule_id,
                    category=Category.PII,
                    severity=detector.severity,
                    confidence=confidence,
                    file_path=file_path,
                    line_number=line_num,
                    match=matched,
                    description=detector.description,
                    plugin=self.name,
                )
            )
        return findings

    def _run_phone_detector(self, text: str, file_path: str) -> list[Finding]:
        """Find phone numbers using the phonenumbers library."""
        findings: list[Finding] = []
        idx: list[int] | None = None
        for match in phonenumbers.PhoneNumberMatcher(text, None):
            number = match.number
            if not phonenumbers.is_valid_number(number):
                continue
            formatted = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
            if idx is None:
                idx = line_index(text)
            line_num = line_number(idx, match.start)
            findings.append(
                Finding(
                    rule_id="phone",
                    category=Category.PII,
                    severity=Severity.MEDIUM,
                    confidence=0.95,
                    file_path=file_path,
                    line_number=line_num,
                    match=formatted,
                    description="Phone number — validated by phonenumbers library",
                    plugin=self.name,
                )
            )
        return findings
