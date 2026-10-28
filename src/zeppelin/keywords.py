"""Shared keyword registry for field/column/key classification.

Single source of truth for all keywords used to classify structured data keys
(.env, JSON/YAML) and tabular column headers (CSV). Consumed by:

- ``format_parsers.py`` — segment matching for .env/JSON/YAML keys,
  exact matching for CSV headers (Pass 1.5 confidence adjustment)
- ``structured_pii`` plugin — exact matching with ``pii_subtype`` to
  determine what kind of finding to generate
- Future structural parsers

Two matching modes exist because structured key names and tabular column
headers have different naming conventions:

- **Segment matching** splits a key on ``_`` and checks for a contiguous
  subsequence (e.g., ``MY_APP_DATABASE_URL`` matches keyword ``DATABASE_URL``).
  This is appropriate for .env, JSON, and YAML keys where compound prefixes
  are common.

- **Exact matching** compares the full normalized header string
  (e.g., ``first_name``, ``geboortedatum``). This is appropriate for CSV
  column headers where the header *is* the name, not a compound key.

Keywords with ``MatchMode.BOTH`` participate in both modes.
"""

import re
from dataclasses import dataclass
from enum import StrEnum

from zeppelin.models import Category


class MatchMode(StrEnum):
    """How a keyword should be matched against input."""

    SEGMENT = "segment"  # .env, JSON, YAML keys — split on "_", match contiguous segment slice
    EXACT = "exact"  # CSV headers — whole-string match after normalization
    BOTH = "both"  # Works in either context


@dataclass(frozen=True, slots=True)
class Keyword:
    """A single classification keyword.

    Attributes:
        term: The keyword string (e.g., ``"FIRST_NAME"``, ``"firstname"``).
            SEGMENT and BOTH keywords use uppercase; EXACT keywords use lowercase.
        category: What category of sensitive data this keyword indicates.
        match_mode: Whether the keyword is used for segment matching, exact
            matching, or both.
        pii_subtype: For PII keywords, the specific subtype of PII. Used by
            the ``structured_pii`` plugin to generate appropriately typed
            findings. Empty string for non-PII keywords.
    """

    term: str
    category: Category
    match_mode: MatchMode
    pii_subtype: str = ""


# ---------------------------------------------------------------------------
# Header normalization
# ---------------------------------------------------------------------------

# Matches a lowercase letter followed by an uppercase letter for camelCase
# splitting: "firstName" -> "first_Name" -> "first_name".
_CAMEL_RE = re.compile(r"([a-z])([A-Z])")


def normalize_header(raw: str) -> str:
    """Normalize a CSV/JSON/YAML header for keyword matching.

    Steps:
        1. Strip leading/trailing whitespace
        2. Split camelCase by inserting ``_`` before uppercase letters
           that follow a lowercase letter
        3. Replace spaces with underscores
        4. Lowercase the result

    Examples::

        >>> normalize_header("firstName")
        'first_name'
        >>> normalize_header("lastName")
        'last_name'
        >>> normalize_header("LAST_NAME")
        'last_name'
        >>> normalize_header("streetAddress")
        'street_address'
        >>> normalize_header("zipCode")
        'zip_code'
        >>> normalize_header("  Email Address  ")
        'email_address'
    """
    s = raw.strip()
    s = _CAMEL_RE.sub(r"\1_\2", s)
    s = s.replace(" ", "_")
    return s.lower()


# ---------------------------------------------------------------------------
# Keyword registry
# ---------------------------------------------------------------------------


class KeywordRegistry:
    """Pre-indexed keyword lookup for segment and exact matching.

    Constructed once from a list of :class:`Keyword` entries and a set of
    business header strings. Provides fast lookup for both matching modes.

    Not intended to be subclassed or modified after construction. Use
    :func:`default_registry` to get the standard instance.
    """

    def __init__(
        self,
        keywords: list[Keyword],
        business_headers: set[str],
    ) -> None:
        # Segment matching: list of (segments_tuple, category) for SEGMENT/BOTH keywords
        self._segment_entries: list[tuple[tuple[str, ...], Category]] = []
        # Exact matching: dict of normalized_term -> Keyword for EXACT/BOTH keywords
        self._exact_entries: dict[str, Keyword] = {}
        # Business headers: set of normalized strings
        self._business_headers: set[str] = {h.lower() for h in business_headers}

        for kw in keywords:
            if kw.match_mode in (MatchMode.SEGMENT, MatchMode.BOTH):
                segments = tuple(kw.term.upper().split("_"))
                self._segment_entries.append((segments, kw.category))

            if kw.match_mode in (MatchMode.EXACT, MatchMode.BOTH):
                # BOTH keywords are stored uppercase (e.g., "FIRST_NAME");
                # lower them for exact lookup. EXACT keywords are already
                # lowercase by convention.
                normalized = kw.term.lower()
                self._exact_entries[normalized] = kw

    def segment_match(self, key: str) -> set[Category]:
        """Classify a key using segment-based matching.

        Splits *key* on ``_`` into segments, then checks whether any
        registered SEGMENT/BOTH keyword's segment sequence appears as a
        contiguous slice within the key's segments.

        Returns the set of matching categories (may be empty).

        Examples::

            >>> reg = default_registry()
            >>> Category.SECRET in reg.segment_match("MY_APP_DATABASE_URL")
            True
            >>> reg.segment_match("PASSPORT_NUMBER")  # PASSPORT != PASS
            set()
        """
        key_segments = tuple(key.upper().split("_"))
        key_len = len(key_segments)
        categories: set[Category] = set()

        for kw_segments, category in self._segment_entries:
            kw_len = len(kw_segments)
            if kw_len > key_len:
                continue
            for i in range(key_len - kw_len + 1):
                if key_segments[i : i + kw_len] == kw_segments:
                    categories.add(category)
                    break

        return categories

    def exact_match(self, header: str) -> str | None:
        """Classify a normalized header as ``"pii"``, ``"business"``, or ``None``.

        PII takes precedence over business if both match (should not happen
        in practice since the keyword and business lists are disjoint).

        The *header* should already be normalized via :func:`normalize_header`.

        Returns string values to maintain compatibility with
        ``CsvContext.header_categories`` used by ``context_adjustment.py``.
        """
        if header in self._exact_entries:
            return "pii"
        if header in self._business_headers:
            return "business"
        return None

    def exact_match_detail(self, header: str) -> Keyword | None:
        """Look up the full :class:`Keyword` for a normalized header.

        Returns the matching :class:`Keyword` including ``pii_subtype``,
        or ``None`` if the header is not a PII keyword. Business headers
        are not returned.

        Used by the ``structured_pii`` plugin to determine what kind of
        finding to generate.
        """
        return self._exact_entries.get(header)

    def is_pii_header(self, header: str) -> bool:
        """Return ``True`` if exact_match classifies *header* as ``"pii"``."""
        return self.exact_match(header) == "pii"

    def is_business_header(self, header: str) -> bool:
        """Return ``True`` if exact_match classifies *header* as ``"business"``."""
        return self.exact_match(header) == "business"

    def pii_header_count(self, headers: list[str]) -> int:
        """Count how many normalized headers classify as PII.

        Each header in *headers* should already be normalized via
        :func:`normalize_header`.
        """
        return sum(1 for h in headers if self.is_pii_header(h))


# ---------------------------------------------------------------------------
# Default keyword data
# ---------------------------------------------------------------------------

_SECRET_KEYWORDS: list[Keyword] = [
    Keyword(term, Category.SECRET, MatchMode.SEGMENT)
    for term in [
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PWD",
        "SECRET",
        "SECRET_KEY",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "PRIVATE_KEY",
        "SIGNING_KEY",
        "ENCRYPTION_KEY",
        "CLIENT_SECRET",
        "APP_SECRET",
        "MASTER_KEY",
        "DATABASE_URL",
        "DB_URL",
        "DB_PASSWORD",
        "DB_PASS",
        "REDIS_URL",
        "REDIS_PASSWORD",
        "MONGO_URL",
        "MONGO_URI",
        "SMTP_PASSWORD",
        "MAIL_PASSWORD",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "GITHUB_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "STRIPE_SECRET_KEY",
        "SENDGRID_API_KEY",
        "TWILIO_AUTH_TOKEN",
        "JWT_SECRET",
        "SESSION_SECRET",
        "COOKIE_SECRET",
    ]
]

_INFRASTRUCTURE_KEYWORDS: list[Keyword] = [
    Keyword(term, Category.INFRASTRUCTURE, MatchMode.SEGMENT)
    for term in [
        "HOST",
        "HOSTNAME",
        "SERVER",
        "ENDPOINT",
        "BASE_URL",
        "DOMAIN",
        "DB_HOST",
        "REDIS_HOST",
        "CACHE_HOST",
        "RABBITMQ_HOST",
        "KAFKA_HOST",
        "SSH_HOST",
        "BASTION_HOST",
        "PROXY_HOST",
        "AWS_ACCOUNT_ID",
        "AWS_REGION",
    ]
]

# PII keywords with MatchMode.BOTH: participate in both segment matching
# (for .env/JSON/YAML keys like MY_FIRST_NAME_HERE) and exact matching
# (for CSV headers like "first_name" after normalization).
_PII_BOTH_KEYWORDS: list[Keyword] = [
    Keyword("NAME", Category.PII, MatchMode.BOTH, pii_subtype="name_ambiguous"),
    Keyword("FIRST_NAME", Category.PII, MatchMode.BOTH, pii_subtype="name"),
    Keyword("LAST_NAME", Category.PII, MatchMode.BOTH, pii_subtype="name"),
    Keyword("FULL_NAME", Category.PII, MatchMode.BOTH, pii_subtype="name"),
    Keyword("EMAIL", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    Keyword("PHONE", Category.PII, MatchMode.BOTH, pii_subtype="phone"),
    Keyword("SSN", Category.PII, MatchMode.BOTH, pii_subtype="national_id"),
    Keyword("BSN", Category.PII, MatchMode.BOTH, pii_subtype="national_id"),
    Keyword("ADDRESS", Category.PII, MatchMode.BOTH, pii_subtype="address_ambiguous"),
    Keyword("USER_EMAIL", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    Keyword("ADMIN_EMAIL", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    Keyword("CONTACT_EMAIL", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    # Dutch BOTH-mode keywords — segment matching catches compound forms like
    # Emailadres_werk, Telefoonnummer_prive in JSON/YAML keys.
    Keyword("EMAILADRES", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    Keyword("E-MAILADRES", Category.PII, MatchMode.BOTH, pii_subtype="email"),
    Keyword("TELEFOONNUMMER", Category.PII, MatchMode.BOTH, pii_subtype="phone"),
]

# PII keywords with MatchMode.EXACT: CSV-only headers that don't exist as
# segment keywords. Stored lowercase because they are matched after
# normalize_header() lowercases the input.
_PII_EXACT_KEYWORDS: list[Keyword] = [
    # Name subtype
    Keyword("firstname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("lastname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("middlename", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("mname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("fname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("lname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("maiden_name", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("middle_name", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("fullname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    # Name subtype — compound forms common in enterprise exports
    Keyword("customer_name", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("contact_name", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("employee_name", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    # Name subtype — non-English
    Keyword("naam", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("achternaam", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("vorname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("nachname", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    # Name subtype — Dutch (JSON/YAML field names from HRM exports like AFAS)
    Keyword("voornaam", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("roepnaam", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("tussenvoegsel", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    # Name subtype — Nordic
    Keyword("fornavn", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("etternavn", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("efternamn", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    Keyword("fornamn", Category.PII, MatchMode.EXACT, pii_subtype="name"),
    # Email subtype
    Keyword("email_address", Category.PII, MatchMode.EXACT, pii_subtype="email"),
    Keyword("emailaddress", Category.PII, MatchMode.EXACT, pii_subtype="email"),
    Keyword("e_mail", Category.PII, MatchMode.EXACT, pii_subtype="email"),
    Keyword("mail", Category.PII, MatchMode.EXACT, pii_subtype="email"),
    # Phone subtype
    Keyword("phone_number", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("phonenumber", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("mobile", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("cell", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("telephone", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("tel", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    # Phone subtype — compound forms
    Keyword("mobile_phone", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("home_phone", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("work_phone", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("cell_phone", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("mobile_number", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    # Phone subtype — non-English
    Keyword("telefoon", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("telefon", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("mobiel", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    Keyword("handy", Category.PII, MatchMode.EXACT, pii_subtype="phone"),
    # National ID subtype
    Keyword("social_security", Category.PII, MatchMode.EXACT, pii_subtype="national_id"),
    Keyword("burgerservicenummer", Category.PII, MatchMode.EXACT, pii_subtype="national_id"),
    Keyword("steuer_id", Category.PII, MatchMode.EXACT, pii_subtype="national_id"),
    Keyword("personnummer", Category.PII, MatchMode.EXACT, pii_subtype="national_id"),
    # Financial subtype
    Keyword("iban", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("bank_account", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("rekening", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("cc_number", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("credit_card", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("creditcard", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    Keyword("cc_num", Category.PII, MatchMode.EXACT, pii_subtype="financial"),
    # Address subtype
    Keyword("street", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("street_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("city", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("zip", Category.PII, MatchMode.EXACT, pii_subtype="address_ambiguous"),
    Keyword("zipcode", Category.PII, MatchMode.EXACT, pii_subtype="address_postal"),
    Keyword("zip_code", Category.PII, MatchMode.EXACT, pii_subtype="address_postal"),
    Keyword("postal_code", Category.PII, MatchMode.EXACT, pii_subtype="address_postal"),
    Keyword("postcode", Category.PII, MatchMode.EXACT, pii_subtype="address_postal"),
    Keyword("plz", Category.PII, MatchMode.EXACT, pii_subtype="address_ambiguous"),
    # Address subtype — compound forms
    Keyword("shipping_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("billing_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("home_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("work_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("mailing_address", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("addr", Category.PII, MatchMode.EXACT, pii_subtype="address_ambiguous"),
    Keyword("addr1", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("addr2", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("address_1", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("address_2", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("address_line_1", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("address_line_2", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    # Address subtype — Dutch (JSON/YAML field names from HRM exports)
    Keyword("straatnaam", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("woonplaats", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("huisnummer", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    Keyword("huisnummertoevoeging", Category.PII, MatchMode.EXACT, pii_subtype="address"),
    # NOTE: "state" is intentionally omitted from PII — it is ambiguous
    # (could be US state or status/state machine) and a standalone "state"
    # finding at 0.60 confidence is too noisy. It appears in the business
    # headers set instead.
    # DOB subtype
    Keyword("date_of_birth", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("dob", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("birthdate", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("birthday", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("bday", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("geboortedatum", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("geburtsdatum", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    # DOB subtype — Nordic
    Keyword("fodelsedatum", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    Keyword("foedselsdato", Category.PII, MatchMode.EXACT, pii_subtype="dob"),
    # General subtype — these count as PII siblings (for co-occurrence
    # boosting and pii_dataset threshold) but do not generate findings
    # on their own because the values are too short or ambiguous.
    Keyword("national_id", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("id_number", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    # Initials
    Keyword("initialen", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("initials", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("initialer", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    # Nationality
    Keyword("nationaliteit", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("nationality", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("nationalitat", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("nationalitet", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    # Gender / sex (GDPR personal data)
    Keyword("geslacht", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("gender", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("sex", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("geschlecht", Category.PII, MatchMode.EXACT, pii_subtype="general"),
    Keyword("kon", Category.PII, MatchMode.EXACT, pii_subtype="general"),
]

_BUSINESS_HEADERS: set[str] = {
    "order_id",
    "transaction_id",
    "invoice_id",
    "reference_id",
    "tracking_id",
    "record_id",
    "row_id",
    "line_id",
    "entry_id",
    "amount",
    "price",
    "total",
    "subtotal",
    "quantity",
    "count",
    "timestamp",
    "created_at",
    "updated_at",
    "date",
    "datetime",
    "status",
    "state",
    "type",
    "category",
    "code",
    "product_id",
    "item_id",
    "sku",
    "barcode",
    "version",
    "revision",
    "sequence",
    "batch",
    "lot",
    "cc_type",
    "cc_cvc",
    "cc_expiredate",
    "expiry",
    "expiry_date",
    "expire_date",
    # NOTE: gender and sex moved to PII keywords (GDPR personal data)
    "description",
    "notes",
    "comment",
    "comments",
    "remarks",
}


# ---------------------------------------------------------------------------
# Factory and singleton
# ---------------------------------------------------------------------------


def default_registry() -> KeywordRegistry:
    """Build the default keyword registry with all built-in keywords.

    This is the standard registry used across Zeppelin. It includes:
    - SECRET keywords for .env/JSON/YAML key classification
    - INFRASTRUCTURE keywords for .env/JSON/YAML key classification
    - PII keywords for both segment matching and exact CSV header matching
    - Business headers for CSV column classification
    """
    all_keywords = (
        _SECRET_KEYWORDS + _INFRASTRUCTURE_KEYWORDS + _PII_BOTH_KEYWORDS + _PII_EXACT_KEYWORDS
    )
    return KeywordRegistry(all_keywords, _BUSINESS_HEADERS)


#: Module-level singleton — use this for all keyword lookups.
REGISTRY: KeywordRegistry = default_registry()
