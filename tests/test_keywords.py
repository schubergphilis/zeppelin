"""Unit tests for keywords.py — the keyword registry module.

Spec: openspec/specs/shared-keywords/spec.md

Tests cover normalize_header(), KeywordRegistry.segment_match(),
KeywordRegistry.exact_match(), KeywordRegistry.exact_match_detail(),
KeywordRegistry.is_pii_header(), KeywordRegistry.is_business_header(),
KeywordRegistry.pii_header_count(), BOTH-mode keywords, PII subtype
completeness, business header coverage, normalization round-trips,
and registry construction.

All header values used here are synthetic — no real PII or secrets.
"""

from __future__ import annotations

from typing import ClassVar

import pytest

from zeppelin.keywords import (
    REGISTRY,
    Keyword,
    KeywordRegistry,
    MatchMode,
    default_registry,
    normalize_header,
)
from zeppelin.models import Category

# ---------------------------------------------------------------------------
# TestNormalizeHeader — Spec: header-normalization
# ---------------------------------------------------------------------------


class TestNormalizeHeader:
    """normalize_header(raw) -> str

    Strips whitespace, splits camelCase, replaces spaces with underscores,
    then lowercases the result.

    Spec: header-normalization
    """

    # --- camelCase splitting ---

    def test_first_name_camel_case(self):
        """Scenario: camelCase is split into snake_case"""
        assert normalize_header("firstName") == "first_name"

    def test_last_name_camel_case(self):
        """Scenario: camelCase is split into snake_case"""
        assert normalize_header("lastName") == "last_name"

    def test_street_address_camel_case(self):
        """Scenario: multi-word camelCase is split"""
        assert normalize_header("streetAddress") == "street_address"

    def test_mobile_phone_camel_case(self):
        """Scenario: multi-word camelCase is split"""
        assert normalize_header("mobilePhone") == "mobile_phone"

    def test_zip_code_camel_case(self):
        """Scenario: multi-word camelCase is split"""
        assert normalize_header("zipCode") == "zip_code"

    # --- All-uppercase with underscores ---

    def test_uppercase_with_underscore_lowercased(self):
        """Scenario: all-uppercase with underscores is lowercased"""
        assert normalize_header("LAST_NAME") == "last_name"

    # --- All-uppercase without underscores (no split) ---

    def test_uppercase_no_underscore_lowercased_only(self):
        """Scenario: all-uppercase without underscores is lowercased only"""
        assert normalize_header("LASTNAME") == "lastname"

    # --- Already normalized ---

    def test_already_normalized_unchanged(self):
        """Scenario: already normalized input passes through unchanged"""
        assert normalize_header("last_name") == "last_name"

    # --- Space to underscore ---

    def test_spaces_become_underscores(self):
        """Scenario: spaces become underscores"""
        assert normalize_header("Email Address") == "email_address"

    # --- Whitespace stripping ---

    def test_leading_trailing_whitespace_stripped(self):
        """Scenario: leading and trailing whitespace is stripped"""
        assert normalize_header("  firstName  ") == "first_name"

    # --- Edge cases ---

    def test_empty_string_returns_empty(self):
        """Scenario: empty string normalizes to empty string"""
        assert normalize_header("") == ""

    def test_short_all_uppercase(self):
        """Scenario: short all-uppercase tokens are lowercased"""
        assert normalize_header("ID") == "id"

    def test_single_lowercase_word_passes_through(self):
        """Scenario: single lowercase word passes through"""
        assert normalize_header("email") == "email"

    def test_hyphens_are_preserved(self):
        """Scenario: hyphens are preserved"""
        assert normalize_header("e-mail") == "e-mail"

    def test_multiple_consecutive_spaces(self):
        """Scenario: multiple consecutive spaces become multiple underscores"""
        assert normalize_header("First  Name") == "first__name"


# ---------------------------------------------------------------------------
# TestSegmentMatch — Spec: segment-matching
# ---------------------------------------------------------------------------


class TestSegmentMatch:
    """REGISTRY.segment_match(key) -> set[Category]

    Splits key on "_", checks whether any registered keyword's segment
    sequence appears as a contiguous slice of the key's segments.

    Spec: segment-matching
    """

    # --- SECRET segment matches ---

    def test_database_url_returns_secret(self):
        """Scenario: exact keyword match"""
        assert Category.SECRET in REGISTRY.segment_match("DATABASE_URL")

    def test_prefixed_database_url_returns_secret(self):
        """Scenario: keyword as contiguous subsequence with prefix"""
        assert Category.SECRET in REGISTRY.segment_match("MY_APP_DATABASE_URL")

    def test_db_password_returns_secret(self):
        """Scenario: exact keyword match (DB_PASSWORD)"""
        assert Category.SECRET in REGISTRY.segment_match("DB_PASSWORD")

    def test_multi_segment_keyword_at_end_of_key(self):
        """Scenario: multi-segment keyword at end of key"""
        assert Category.SECRET in REGISTRY.segment_match("MY_SECRET_KEY")

    # --- INFRASTRUCTURE segment matches ---

    def test_host_returns_infrastructure(self):
        """Scenario: single-segment key matches single-segment keyword"""
        assert Category.INFRASTRUCTURE in REGISTRY.segment_match("HOST")

    def test_hostname_returns_infrastructure(self):
        """Scenario: multi-segment keyword matches exactly"""
        assert Category.INFRASTRUCTURE in REGISTRY.segment_match("HOSTNAME")

    # --- PII segment matches ---

    def test_email_returns_pii(self):
        """Scenario: PII keyword matches via segment"""
        assert Category.PII in REGISTRY.segment_match("EMAIL")

    def test_user_email_returns_pii(self):
        """Scenario: PII keyword matches via segment"""
        assert Category.PII in REGISTRY.segment_match("USER_EMAIL")

    # --- Case insensitivity ---

    def test_case_insensitive_matching(self):
        """Scenario: case-insensitive matching"""
        assert Category.SECRET in REGISTRY.segment_match("my_app_database_url")

    # --- Multiple categories ---

    def test_key_matches_multiple_categories(self):
        """Scenario: key matches multiple categories"""
        result = REGISTRY.segment_match("DB_PASSWORD_HOST")
        assert Category.SECRET in result
        assert Category.INFRASTRUCTURE in result

    # --- Boundary / false-positive prevention ---

    def test_passport_number_does_not_match_pass(self):
        """Scenario: keyword substring inside a segment does not match"""
        result = REGISTRY.segment_match("PASSPORT_NUMBER")
        assert Category.SECRET not in result

    def test_ghost_config_does_not_match_host(self):
        """Scenario: HOST keyword does not match inside GHOST segment"""
        result = REGISTRY.segment_match("GHOST_CONFIG")
        assert Category.INFRASTRUCTURE not in result

    # --- BOTH-mode keywords in segment matching ---

    def test_both_mode_first_name_segment_match(self):
        """Scenario: BOTH-mode PII keyword matches via segment"""
        assert Category.PII in REGISTRY.segment_match("MY_FIRST_NAME")

    def test_app_name_contains_pii(self):
        """Scenario: NAME keyword matches as segment"""
        assert Category.PII in REGISTRY.segment_match("APP_NAME")

    def test_table_name_contains_pii(self):
        """Scenario: NAME keyword matches as segment"""
        assert Category.PII in REGISTRY.segment_match("TABLE_NAME")

    # --- Unclassified keys ---

    def test_log_level_returns_empty(self):
        """Scenario: unrecognized key returns empty set"""
        assert REGISTRY.segment_match("LOG_LEVEL") == set()

    def test_empty_string_returns_empty(self):
        """Scenario: empty string returns empty set"""
        assert REGISTRY.segment_match("") == set()


# ---------------------------------------------------------------------------
# TestExactMatch — Spec: exact-matching
# ---------------------------------------------------------------------------


class TestExactMatch:
    """REGISTRY.exact_match(header) -> "pii" | "business" | None

    Header must already be normalized via normalize_header().
    PII takes precedence over business if both match (should not happen).

    Spec: exact-matching
    """

    @pytest.mark.parametrize(
        "header",
        ["first_name", "lastname", "email"],
    )
    def test_pii_headers_return_pii(self, header):
        """Scenario: PII header recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    def test_order_id_returns_business(self):
        """Scenario: business header recognized"""
        assert REGISTRY.exact_match("order_id") == "business"

    def test_unknown_header_returns_none(self):
        """Scenario: unknown header returns null"""
        assert REGISTRY.exact_match("foobar") is None

    def test_empty_string_returns_none(self):
        """Scenario: empty string returns null"""
        assert REGISTRY.exact_match("") is None

    def test_name_returns_pii(self):
        """Scenario: BOTH-mode keyword accessible via exact match"""
        assert REGISTRY.exact_match("name") == "pii"

    def test_state_is_business(self):
        """Scenario: state is classified as business, not PII"""
        assert REGISTRY.exact_match("state") == "business"

    # --- Multi-language PII headers ---

    @pytest.mark.parametrize(
        "header",
        ["geboortedatum", "achternaam", "voornaam"],
    )
    def test_dutch_pii_headers(self, header):
        """Scenario: Dutch PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    @pytest.mark.parametrize(
        "header",
        ["vorname", "nachname", "geburtsdatum"],
    )
    def test_german_pii_headers(self, header):
        """Scenario: German PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    @pytest.mark.parametrize(
        "header",
        ["fornavn", "etternavn", "efternamn"],
    )
    def test_nordic_pii_headers(self, header):
        """Scenario: Nordic PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    @pytest.mark.parametrize(
        "header",
        ["iban", "credit_card", "bank_account"],
    )
    def test_financial_pii_headers(self, header):
        """Scenario: financial PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    @pytest.mark.parametrize(
        "header",
        ["street", "postal_code", "city"],
    )
    def test_address_pii_headers(self, header):
        """Scenario: address PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    @pytest.mark.parametrize(
        "header",
        ["gender", "nationality", "initials"],
    )
    def test_general_pii_headers(self, header):
        """Scenario: general PII headers recognized"""
        assert REGISTRY.exact_match(header) == "pii"

    # --- Business header coverage ---

    @pytest.mark.parametrize(
        "header",
        ["transaction_id", "amount", "status", "timestamp"],
    )
    def test_multiple_business_headers(self, header):
        """Scenario: multiple business headers recognized"""
        assert REGISTRY.exact_match(header) == "business"

    @pytest.mark.parametrize(
        "header",
        ["order_id", "transaction_id", "invoice_id", "product_id"],
    )
    def test_identifier_business_headers(self, header):
        """Scenario: identifier headers are business"""
        assert REGISTRY.exact_match(header) == "business"

    @pytest.mark.parametrize(
        "header",
        ["timestamp", "created_at", "updated_at", "date"],
    )
    def test_temporal_business_headers(self, header):
        """Scenario: temporal headers are business"""
        assert REGISTRY.exact_match(header) == "business"

    @pytest.mark.parametrize(
        "header",
        ["status", "type", "category", "description"],
    )
    def test_metadata_business_headers(self, header):
        """Scenario: metadata headers are business"""
        assert REGISTRY.exact_match(header) == "business"


# ---------------------------------------------------------------------------
# TestExactMatchDetail — Spec: exact-match-detail
# ---------------------------------------------------------------------------


class TestExactMatchDetail:
    """REGISTRY.exact_match_detail(header) -> Keyword | None

    Returns the full Keyword including pii_subtype, or None for business
    and unknown headers. Normalized headers only.

    Spec: exact-match-detail
    """

    def test_first_name_has_subtype_name(self):
        """Scenario: name subtype returned for name keywords"""
        kw = REGISTRY.exact_match_detail("first_name")
        assert kw is not None
        assert kw.pii_subtype == "name"

    def test_lastname_has_subtype_name(self):
        """Scenario: name subtype returned for name keywords"""
        kw = REGISTRY.exact_match_detail("lastname")
        assert kw is not None
        assert kw.pii_subtype == "name"

    def test_email_has_subtype_email(self):
        """Scenario: email subtype returned"""
        kw = REGISTRY.exact_match_detail("email")
        assert kw is not None
        assert kw.pii_subtype == "email"

    def test_phone_number_has_subtype_phone(self):
        """Scenario: phone subtype returned"""
        kw = REGISTRY.exact_match_detail("phone_number")
        assert kw is not None
        assert kw.pii_subtype == "phone"

    def test_date_of_birth_has_subtype_dob(self):
        """Scenario: dob subtype returned"""
        kw = REGISTRY.exact_match_detail("date_of_birth")
        assert kw is not None
        assert kw.pii_subtype == "dob"

    def test_city_has_subtype_address(self):
        """Scenario: address subtype returned"""
        kw = REGISTRY.exact_match_detail("city")
        assert kw is not None
        assert kw.pii_subtype == "address"

    def test_ssn_has_subtype_national_id(self):
        """Scenario: national_id subtype returned"""
        kw = REGISTRY.exact_match_detail("ssn")
        assert kw is not None
        assert kw.pii_subtype == "national_id"

    def test_iban_has_subtype_financial(self):
        """Scenario: financial subtype returned"""
        kw = REGISTRY.exact_match_detail("iban")
        assert kw is not None
        assert kw.pii_subtype == "financial"

    def test_name_has_subtype_name_ambiguous(self):
        """Scenario: name_ambiguous subtype returned"""
        kw = REGISTRY.exact_match_detail("name")
        assert kw is not None
        assert kw.pii_subtype == "name_ambiguous"

    def test_address_has_subtype_address_ambiguous(self):
        """Scenario: address_ambiguous subtype returned"""
        kw = REGISTRY.exact_match_detail("address")
        assert kw is not None
        assert kw.pii_subtype == "address_ambiguous"

    def test_postal_code_has_subtype_address_postal(self):
        """Scenario: address_postal subtype returned"""
        kw = REGISTRY.exact_match_detail("postal_code")
        assert kw is not None
        assert kw.pii_subtype == "address_postal"

    def test_gender_has_subtype_general(self):
        """Scenario: general subtype returned"""
        kw = REGISTRY.exact_match_detail("gender")
        assert kw is not None
        assert kw.pii_subtype == "general"

    def test_business_header_returns_none(self):
        """Scenario: business header returns null"""
        assert REGISTRY.exact_match_detail("order_id") is None

    def test_unknown_header_returns_none(self):
        """Scenario: unknown header returns null"""
        assert REGISTRY.exact_match_detail("foobar") is None


# ---------------------------------------------------------------------------
# TestPiiSubtypeCompleteness — Spec: pii-subtype-classification
# ---------------------------------------------------------------------------


class TestPiiSubtypeCompleteness:
    """Every PII subtype in the canonical set must be represented.

    Spec: pii-subtype-classification
    """

    CANONICAL_SUBTYPES: ClassVar[set[str]] = {
        "name",
        "name_ambiguous",
        "email",
        "phone",
        "national_id",
        "financial",
        "address",
        "address_ambiguous",
        "address_postal",
        "dob",
        "general",
    }

    def test_all_subtypes_represented(self):
        """Scenario: all PII subtypes are represented"""
        # Collect all subtypes from the exact entries
        subtypes: set[str] = set()
        # Access the internal _exact_entries to enumerate all registered keywords
        for kw in REGISTRY._exact_entries.values():
            if kw.pii_subtype:
                subtypes.add(kw.pii_subtype)
        assert subtypes >= self.CANONICAL_SUBTYPES, (
            f"Missing subtypes: {self.CANONICAL_SUBTYPES - subtypes}"
        )


# ---------------------------------------------------------------------------
# TestIsHeaderHelpers — Spec: helper-predicates
# ---------------------------------------------------------------------------


class TestIsHeaderHelpers:
    """is_pii_header() and is_business_header() are thin wrappers over
    exact_match(). Verify they delegate correctly.

    Spec: helper-predicates
    """

    def test_email_is_pii_header(self):
        """Scenario: PII header predicate returns true"""
        assert REGISTRY.is_pii_header("email") is True

    def test_first_name_is_pii_header(self):
        """Scenario: PII header predicate returns true"""
        assert REGISTRY.is_pii_header("first_name") is True

    def test_order_id_is_not_pii_header(self):
        """Scenario: unknown header returns false for both predicates (pii side)"""
        assert REGISTRY.is_pii_header("order_id") is False

    def test_order_id_is_business_header(self):
        """Scenario: business header predicate returns true"""
        assert REGISTRY.is_business_header("order_id") is True

    def test_email_is_not_business_header(self):
        """Scenario: PII header is not business"""
        assert REGISTRY.is_business_header("email") is False

    def test_unknown_is_not_pii_header(self):
        """Scenario: unknown header returns false for both predicates"""
        assert REGISTRY.is_pii_header("foobar") is False

    def test_unknown_is_not_business_header(self):
        """Scenario: unknown header returns false for both predicates"""
        assert REGISTRY.is_business_header("foobar") is False


# ---------------------------------------------------------------------------
# TestPiiHeaderCount — Spec: pii-header-counting
# ---------------------------------------------------------------------------


class TestPiiHeaderCount:
    """pii_header_count(headers) -> int

    Headers are already normalized (output of normalize_header()).

    Spec: pii-header-counting
    """

    def test_mixed_pii_and_business_columns(self):
        """Scenario: mixed PII and business columns"""
        headers = ["first_name", "last_name", "email", "order_id", "amount"]
        assert REGISTRY.pii_header_count(headers) == 3

    def test_no_pii_columns(self):
        """Scenario: no PII columns"""
        assert REGISTRY.pii_header_count(["order_id", "amount", "status"]) == 0

    def test_empty_list(self):
        """Scenario: empty list"""
        assert REGISTRY.pii_header_count([]) == 0

    def test_all_pii_columns(self):
        """Scenario: all PII columns"""
        assert REGISTRY.pii_header_count(["first_name", "last_name", "email"]) == 3

    def test_single_pii_column(self):
        """Scenario: single PII column"""
        assert REGISTRY.pii_header_count(["email"]) == 1


# ---------------------------------------------------------------------------
# TestBothModeKeywords — Spec: segment-matching + exact-matching
# ---------------------------------------------------------------------------


class TestBothModeKeywords:
    """Keywords with MatchMode.BOTH must work in both segment_match() and
    exact_match(). EMAIL and FIRST_NAME are the canonical examples.

    Spec: segment-matching (BOTH-mode PII keyword matches via segment)
          exact-matching (BOTH-mode keyword accessible via exact match)
    """

    def test_email_segment_match_via_user_email(self):
        """BOTH keyword EMAIL matches via segment in USER_EMAIL"""
        assert Category.PII in REGISTRY.segment_match("USER_EMAIL")

    def test_email_exact_match(self):
        """BOTH keyword EMAIL accessible via exact match"""
        assert REGISTRY.exact_match("email") == "pii"

    def test_first_name_segment_match(self):
        """BOTH keyword FIRST_NAME matches via segment in MY_FIRST_NAME"""
        assert Category.PII in REGISTRY.segment_match("MY_FIRST_NAME")

    def test_first_name_exact_match(self):
        """BOTH keyword FIRST_NAME accessible via exact match"""
        assert REGISTRY.exact_match("first_name") == "pii"

    def test_both_mode_keyword_detail_available(self):
        """exact_match_detail returns Keyword for BOTH-mode entries"""
        kw = REGISTRY.exact_match_detail("first_name")
        assert kw is not None
        assert kw.pii_subtype == "name"

    def test_ssn_segment_match(self):
        """BOTH keyword SSN matches via segment"""
        assert Category.PII in REGISTRY.segment_match("SSN")

    def test_ssn_exact_match(self):
        """BOTH keyword SSN accessible via exact match"""
        assert REGISTRY.exact_match("ssn") == "pii"

    def test_bsn_segment_and_exact(self):
        """BOTH keyword BSN works in both modes"""
        assert Category.PII in REGISTRY.segment_match("BSN")
        assert REGISTRY.exact_match("bsn") == "pii"

    def test_address_segment_and_exact(self):
        """BOTH keyword ADDRESS works in both modes"""
        assert Category.PII in REGISTRY.segment_match("MAILING_ADDRESS")
        assert REGISTRY.exact_match("address") == "pii"

    def test_phone_segment_and_exact(self):
        """BOTH keyword PHONE works in both modes"""
        assert Category.PII in REGISTRY.segment_match("WORK_PHONE")
        assert REGISTRY.exact_match("phone") == "pii"


# ---------------------------------------------------------------------------
# TestNormalizationRoundTrip — Spec: normalization-then-match-roundtrip
# ---------------------------------------------------------------------------


class TestNormalizationRoundTrip:
    """normalize_header() + exact_match() round-trips must classify correctly
    regardless of the original casing or formatting convention.

    Spec: normalization-then-match-roundtrip
    """

    def test_camel_case_round_trips_to_pii(self):
        """Scenario: camelCase header round-trips to PII"""
        normalized = normalize_header("firstName")
        assert REGISTRY.exact_match(normalized) == "pii"

    def test_space_separated_round_trips_to_pii(self):
        """Scenario: space-separated header round-trips to PII"""
        normalized = normalize_header("Last Name")
        assert REGISTRY.exact_match(normalized) == "pii"

    def test_uppercase_underscore_round_trips_to_pii(self):
        """Scenario: uppercase-underscore header round-trips to PII"""
        normalized = normalize_header("LAST_NAME")
        assert REGISTRY.exact_match(normalized) == "pii"

    def test_camel_case_round_trips_to_business(self):
        """Scenario: camelCase header round-trips to business"""
        normalized = normalize_header("orderId")
        assert REGISTRY.exact_match(normalized) == "business"

    def test_uppercase_business_round_trip(self):
        """Uppercase business header normalizes and matches"""
        normalized = normalize_header("ORDER_ID")
        assert REGISTRY.exact_match(normalized) == "business"


# ---------------------------------------------------------------------------
# TestRegistrySingleton — Spec: registry-singleton
# ---------------------------------------------------------------------------


class TestRegistrySingleton:
    """Module-level singleton and factory function.

    Spec: registry-singleton
    """

    def test_singleton_and_factory_produce_equivalent_results(self):
        """Scenario: singleton and factory produce equivalent results"""
        reg = default_registry()
        # They are independent objects (not the same instance)
        assert reg is not REGISTRY
        # But must behave identically
        assert reg.exact_match("email") == REGISTRY.exact_match("email")
        assert reg.segment_match("DATABASE_URL") == REGISTRY.segment_match("DATABASE_URL")

    def test_custom_registry_with_subset(self):
        """Scenario: custom registry can be constructed with a subset of keywords"""
        custom_kw = [Keyword("MY_TERM", Category.SECRET, MatchMode.SEGMENT)]
        reg = KeywordRegistry(custom_kw, set())
        # The custom keyword matches
        assert Category.SECRET in reg.segment_match("MY_TERM")
        # A keyword from the default set that was not included does not match
        assert reg.segment_match("DATABASE_URL") == set()

    def test_custom_registry_exact_match(self):
        """Custom registry with exact-only keywords"""
        custom_kw = [Keyword("test_header", Category.PII, MatchMode.EXACT, pii_subtype="name")]
        reg = KeywordRegistry(custom_kw, {"biz_header"})
        assert reg.exact_match("test_header") == "pii"
        assert reg.exact_match("biz_header") == "business"
        assert reg.exact_match("other") is None

    def test_custom_registry_business_headers(self):
        """Custom registry with business headers (case-insensitive storage)"""
        reg = KeywordRegistry([], {"MyHeader"})
        assert reg.exact_match("myheader") == "business"


# ---------------------------------------------------------------------------
# TestEdgeCases — Spec: various requirements
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Edge cases and design decisions worth making explicit."""

    def test_state_is_business_not_pii(self):
        """state is intentionally a business header (see keywords.py comment)"""
        assert REGISTRY.exact_match("state") == "business"

    def test_state_is_not_pii_header(self):
        assert REGISTRY.is_pii_header("state") is False

    def test_state_is_business_header(self):
        assert REGISTRY.is_business_header("state") is True

    def test_pii_precedence_over_business(self):
        """If a header appears in both PII and business sets, PII wins."""
        # Construct a registry where one header exists in both sets
        kw = [Keyword("overlap", Category.PII, MatchMode.EXACT, pii_subtype="general")]
        reg = KeywordRegistry(kw, {"overlap"})
        assert reg.exact_match("overlap") == "pii"

    def test_segment_match_does_not_use_exact_only_keywords(self):
        """EXACT-only keywords must not participate in segment matching."""
        # "geboortedatum" is EXACT-only; it should not match as a segment
        result = REGISTRY.segment_match("GEBOORTEDATUM")
        assert Category.PII not in result

    def test_exact_match_does_not_use_segment_only_keywords(self):
        """SEGMENT-only keywords must not participate in exact matching."""
        # "database_url" is SEGMENT-only; it should not match as exact
        assert REGISTRY.exact_match("database_url") is None

    def test_exact_match_detail_returns_none_for_business(self):
        """exact_match_detail never returns business headers."""
        assert REGISTRY.exact_match_detail("order_id") is None
        assert REGISTRY.exact_match_detail("state") is None
        assert REGISTRY.exact_match_detail("timestamp") is None
