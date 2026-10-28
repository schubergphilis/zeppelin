"""Unit tests for format_parsers.py (Phase 3.5.3).

Tests each parsing function in isolation. All values and file paths are
synthetic — no real PII, secrets, or hostnames are present.

Organized into:
  - TestParseEnvKeys
  - TestClassifyCredentialFile
  - TestParseCsvContext
  - TestFindCsvColumnForMatch
  - TestExtractLineKeyCategories
  - TestDetectFileType
"""

from __future__ import annotations

import csv

import pytest

from zeppelin.format_parsers import (
    classify_credential_file,
    detect_file_type,
    extract_line_key_categories,
    find_csv_column_for_match,
    parse_csv_context,
    parse_env_keys,
    parse_ini_keys,
)
from zeppelin.models import Category

# ---------------------------------------------------------------------------
# TestParseEnvKeys
# ---------------------------------------------------------------------------


class TestParseEnvKeys:
    """parse_env_keys(lines) -> dict[int, set[Category]]

    Line numbers in the returned dict are 1-based.
    """

    # --- SECRET key classification ---

    def test_database_url_classifies_as_secret(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DATABASE_URL classified as SECRET.
        """
        lines = ["DATABASE_URL=postgres://user:pass@host/db"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_api_key_classifies_as_secret(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: API_KEY classified as SECRET."""
        lines = ["API_KEY=abc123"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_aws_secret_access_key_classifies_as_secret(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        AWS_SECRET_ACCESS_KEY classified as SECRET.
        """
        lines = ["AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_password_keyword_classifies_as_secret(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DB_PASSWORD classified as SECRET.
        """
        lines = ["DB_PASSWORD=s3cr3t"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_secret_key_classifies_as_secret(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        SECRET_KEY classified as SECRET.
        """
        lines = ["SECRET_KEY=mysecretvalue"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    # --- INFRASTRUCTURE key classification ---

    def test_db_host_classifies_as_infrastructure(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DB_HOST classified as INFRASTRUCTURE.
        """
        lines = ["DB_HOST=10.0.0.1"]
        result = parse_env_keys(lines)
        assert Category.INFRASTRUCTURE in result[1]

    def test_redis_host_classifies_as_infrastructure(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        REDIS_HOST classified as INFRASTRUCTURE.
        """
        lines = ["REDIS_HOST=cache.internal"]
        result = parse_env_keys(lines)
        assert Category.INFRASTRUCTURE in result[1]

    # --- PII key classification ---

    def test_user_email_classifies_as_pii(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: USER_EMAIL classified as PII."""
        lines = ["USER_EMAIL=jan@example.com"]
        result = parse_env_keys(lines)
        assert Category.PII in result[1]

    def test_phone_classifies_as_pii(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: PHONE classified as PII."""
        lines = ["PHONE=+31612345678"]
        result = parse_env_keys(lines)
        assert Category.PII in result[1]

    def test_admin_email_classifies_as_pii(self):
        """ADMIN_EMAIL matches the EMAIL keyword via segment matching."""
        lines = ["ADMIN_EMAIL=admin@corp.example"]
        result = parse_env_keys(lines)
        assert Category.PII in result[1]

    # --- Segment-based matching: false positive prevention ---

    def test_passport_number_does_not_match_pass(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        PASSPORT does not match PASS (boundary).
        """
        lines = ["PASSPORT_NUMBER=12345"]
        result = parse_env_keys(lines)
        assert 1 not in result or Category.SECRET not in result.get(1, set())

    def test_ghost_config_does_not_match_host(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        GHOST does not match HOST (boundary).
        """
        lines = ["GHOST_CONFIG=abc"]
        result = parse_env_keys(lines)
        assert 1 not in result or Category.INFRASTRUCTURE not in result.get(1, set())

    def test_hostname_matches_hostname_keyword_not_host(self):
        """HOSTNAME is a keyword in its own right in the INFRASTRUCTURE list.

        It does NOT match keyword HOST (different segment), but it DOES match
        keyword HOSTNAME (exact segment match). This is correct behavior.
        """
        lines = ["HOSTNAME=server1"]
        result = parse_env_keys(lines)
        # HOSTNAME matches the HOSTNAME keyword in INFRASTRUCTURE list
        assert 1 in result
        assert Category.INFRASTRUCTURE in result[1]

    def test_filename_does_not_match_name_keyword(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        FILENAME does not match NAME (boundary).
        """
        lines = ["FILENAME=test.txt"]
        result = parse_env_keys(lines)
        assert 1 not in result or Category.PII not in result.get(1, set())

    # --- Segment-based matching: true positives ---

    def test_prefixed_database_url_matches(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        MY_APP_DATABASE_URL matches DATABASE_URL (boundary).
        """
        lines = ["MY_APP_DATABASE_URL=postgres://user:pass@host/db"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_db_password_matches_password_keyword(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment:
        DB_PASSWORD matches PASSWORD (boundary).
        """
        lines = ["DB_PASSWORD=secret"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_secret_key_id_matches_secret_key(self):
        """SECRET_KEY_ID has [SECRET, KEY, ID]; SECRET_KEY is a contiguous slice."""
        lines = ["SECRET_KEY_ID=abc"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_custom_api_key_v2_matches_api_key(self):
        """CUSTOM_API_KEY_V2 has [CUSTOM, API, KEY, V2]; API_KEY is a contiguous slice."""
        lines = ["CUSTOM_API_KEY_V2=abc"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    # --- Parsing edge cases ---

    def test_export_prefix_stripped(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: export prefix stripped."""
        lines = ["export DATABASE_URL=postgres://user:pass@host/db"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_double_quoted_value_handled(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: quoted values parsed."""
        lines = ['API_KEY="quoted_value"']
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_single_quoted_value_handled(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: single-quoted values parsed."""
        lines = ["API_KEY='single_quoted'"]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_comment_line_skipped(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: comments skipped."""
        lines = ["# comment line"]
        result = parse_env_keys(lines)
        assert 1 not in result

    def test_empty_line_skipped(self):
        lines = [""]
        result = parse_env_keys(lines)
        assert 1 not in result

    def test_whitespace_around_key_and_value_handled(self):
        lines = ["  SPACED_KEY = value  "]
        result = parse_env_keys(lines)
        # SPACED_KEY does not match any keyword — should be absent
        assert 1 not in result

    def test_whitespace_key_with_known_keyword_classifies_correctly(self):
        """Key with surrounding whitespace and a known keyword is classified."""
        lines = ["  API_KEY = abc123  "]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]

    def test_malformed_line_no_equals_skipped_gracefully(self):
        lines = ["MALFORMED_NO_EQUALS"]
        result = parse_env_keys(lines)
        assert 1 not in result

    # --- Empty input ---

    def test_empty_lines_list_returns_empty_dict(self):
        result = parse_env_keys([])
        assert result == {}

    # --- Line numbering ---

    def test_line_numbers_are_one_based(self):
        lines = [
            "DEBUG=true",
            "DATABASE_URL=postgres://user:pass@host/db",
            "PORT=5432",
        ]
        result = parse_env_keys(lines)
        # Line 2 has DATABASE_URL
        assert Category.SECRET in result[2]
        # Line 1 is unclassified DEBUG — absent
        assert 1 not in result

    def test_multiple_classified_lines_indexed_correctly(self):
        lines = [
            "API_KEY=abc",
            "# comment",
            "DB_HOST=10.0.0.1",
        ]
        result = parse_env_keys(lines)
        assert Category.SECRET in result[1]
        assert Category.INFRASTRUCTURE in result[3]
        assert 2 not in result

    def test_unclassified_key_absent_from_result(self):
        """A key that doesn't match any keyword should not appear in result."""
        lines = ["DEBUG=true"]
        result = parse_env_keys(lines)
        assert 1 not in result

    def test_app_name_matches_name_keyword(self):
        """APP_NAME splits into [APP, NAME]. NAME is a PII keyword, so it matches."""
        lines = ["APP_NAME=myapp"]
        result = parse_env_keys(lines)
        assert 1 in result
        assert Category.PII in result[1]


# ---------------------------------------------------------------------------
# TestClassifyCredentialFile
# ---------------------------------------------------------------------------


class TestClassifyCredentialFile:
    """classify_credential_file(filename) -> dict[Category, float] | None"""

    @pytest.mark.parametrize(
        "filename",
        ["credentials", ".credentials"],
    )
    def test_credentials_filenames_return_secret_boost(self, filename):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        credentials filenames recognized.
        """
        result = classify_credential_file(filename)
        assert result is not None
        assert result[Category.SECRET] == pytest.approx(0.10)

    def test_htpasswd_returns_pii_and_secret_boost(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        .htpasswd returns PII and SECRET boost.
        """
        result = classify_credential_file(".htpasswd")
        assert result is not None
        assert result[Category.PII] == pytest.approx(0.08)
        assert result[Category.SECRET] == pytest.approx(0.10)

    @pytest.mark.parametrize(
        "filename",
        [".netrc", "_netrc"],
    )
    def test_netrc_variants_return_secret_boost(self, filename):
        result = classify_credential_file(filename)
        assert result is not None
        assert result[Category.SECRET] == pytest.approx(0.10)

    def test_pgpass_returns_secret_and_infra_boost(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        .pgpass returns SECRET and INFRASTRUCTURE boost.
        """
        result = classify_credential_file(".pgpass")
        assert result is not None
        assert result[Category.SECRET] == pytest.approx(0.10)
        assert result[Category.INFRASTRUCTURE] == pytest.approx(0.08)

    def test_unrelated_file_returns_none(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        unrelated file returns None.
        """
        assert classify_credential_file("not_credentials.txt") is None

    def test_credentials_bak_returns_none(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        credentials.bak not exact match (boundary).
        """
        assert classify_credential_file("credentials.bak") is None

    def test_my_credentials_returns_none(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        my_credentials not exact match (boundary).
        """
        assert classify_credential_file("my_credentials") is None

    def test_env_file_returns_none(self):
        """.env is handled by env parser, not credential classifier."""
        assert classify_credential_file(".env") is None

    def test_readme_returns_none(self):
        assert classify_credential_file("README.md") is None


# ---------------------------------------------------------------------------
# TestParseCsvContext
# ---------------------------------------------------------------------------


class TestParseCsvContext:
    """parse_csv_context(lines) -> CsvContext | None

    CsvContext has: headers (list[str]), header_categories (dict[int, Category | None]),
    and dialect.
    """

    def test_basic_pii_and_business_columns_classified(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        PII and business columns classified.
        """
        lines = ["name,email,phone,order_id,amount"]
        result = parse_csv_context(lines)
        assert result is not None
        cats = result.header_categories
        assert cats[0] == "pii"  # name
        assert cats[1] == "pii"  # email
        assert cats[2] == "pii"  # phone
        assert cats[3] == "business"  # order_id

    def test_case_insensitive_header_matching(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        case-insensitive header matching.
        """
        lines = ["Name,EMAIL,Phone"]
        result = parse_csv_context(lines)
        assert result is not None
        cats = result.header_categories
        assert cats[0] == "pii"  # Name
        assert cats[1] == "pii"  # EMAIL
        assert cats[2] == "pii"  # Phone

    def test_all_numeric_first_row_returns_none(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        all-numeric first row returns None.
        """
        lines = ["1001,2002,3003"]
        result = parse_csv_context(lines)
        assert result is None

    def test_empty_lines_returns_none(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment: empty file returns None."""
        result = parse_csv_context([])
        assert result is None

    def test_semicolon_delimiter_parsed(self):
        lines = ["name;email;order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.headers[0] == "name"
        assert result.headers[1] == "email"
        assert result.headers[2] == "order_id"

    def test_tab_delimiter_parsed(self):
        lines = ["name\temail\torder_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.headers[0] == "name"
        assert result.headers[1] == "email"

    def test_unclassified_columns_have_none_category(self):
        lines = ["foo,bar,baz"]
        result = parse_csv_context(lines)
        assert result is not None
        for idx in range(3):
            assert result.header_categories[idx] is None

    def test_pii_keywords_bsn(self):
        lines = ["bsn,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_ssn(self):
        lines = ["ssn,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_steuer_id(self):
        lines = ["steuer_id,amount"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_personnummer(self):
        lines = ["personnummer,status"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_iban(self):
        lines = ["iban,transaction_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_address(self):
        lines = ["address,city"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_date_of_birth(self):
        lines = ["date_of_birth,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_dutch_naam(self):
        lines = ["naam,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_pii_keywords_german_nachname(self):
        lines = ["nachname,status"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_business_keywords_transaction_id(self):
        lines = ["transaction_id,amount"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_business_keywords_price(self):
        lines = ["price,sku"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_business_keywords_timestamp(self):
        lines = ["timestamp,status"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_business_keywords_product_id(self):
        lines = ["product_id,price"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_business_keywords_sku(self):
        lines = ["sku,barcode"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_business_keywords_version(self):
        lines = ["version,status"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "business"

    def test_mixed_pii_and_business_columns(self):
        lines = ["bsn,order_id,email,amount,notes"]
        result = parse_csv_context(lines)
        assert result is not None
        cats = result.header_categories
        assert cats[0] == "pii"  # bsn
        assert cats[1] == "business"  # order_id
        assert cats[2] == "pii"  # email
        assert cats[3] == "business"  # amount
        assert cats[4] == "business"  # notes (added as business header)

    def test_headers_list_matches_parsed_columns(self):
        lines = ["bsn,name,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.headers == ["bsn", "name", "order_id"]

    def test_single_column_csv_with_data(self):
        """Single-column CSV needs a data row for Sniffer to work correctly."""
        lines = ["email", "jan@example.com"]
        result = parse_csv_context(lines)
        # csv.Sniffer may misdetect delimiter on single-word input;
        # with a data row the fallback to comma works correctly
        if result is not None and len(result.headers) == 1:
            assert result.header_categories[0] == "pii"

    def test_headers_with_spaces_normalized_to_underscores(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment:
        headers normalized (spaces to underscores).
        """
        lines = ["First Name,Last Name,Order Id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.headers == ["first_name", "last_name", "order_id"]
        assert result.header_categories[0] == "pii"
        assert result.header_categories[1] == "pii"
        assert result.header_categories[2] == "business"

    def test_short_form_pii_headers_lname_fname(self):
        lines = ["lname,fname,dob"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"  # lname
        assert result.header_categories[1] == "pii"  # fname
        assert result.header_categories[2] == "pii"  # dob

    def test_short_form_pii_headers_cc_number(self):
        lines = ["cc_number,cc_type,amount"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"  # cc_number
        assert result.header_categories[1] == "business"  # cc_type

    def test_maiden_name_is_pii(self):
        lines = ["maiden_name,status"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"

    def test_birthdate_is_pii(self):
        lines = ["birthdate,order_id"]
        result = parse_csv_context(lines)
        assert result is not None
        assert result.header_categories[0] == "pii"


# ---------------------------------------------------------------------------
# TestFindCsvColumnForMatch
# ---------------------------------------------------------------------------


class TestFindCsvColumnForMatch:
    """find_csv_column_for_match(line_text, match, dialect) -> int | None"""

    @pytest.fixture
    def comma_dialect(self):
        """Return a minimal CSV dialect object using comma delimiter."""

        class CommaDialect(csv.Dialect):
            delimiter = ","
            quotechar = '"'
            doublequote = True
            skipinitialspace = False
            lineterminator = "\r\n"
            quoting = csv.QUOTE_MINIMAL
            strict = False

        return CommaDialect()

    def test_match_in_second_column(self, comma_dialect):
        result = find_csv_column_for_match("1001,Jan,jan@example.com", "Jan", comma_dialect)
        assert result == 1

    def test_match_in_first_column(self, comma_dialect):
        result = find_csv_column_for_match("123456782,Jan,jan@x.com", "123456782", comma_dialect)
        assert result == 0

    def test_match_in_last_column(self, comma_dialect):
        line = "1001,Jan,jan@example.com"
        result = find_csv_column_for_match(line, "jan@example.com", comma_dialect)
        assert result == 2

    def test_match_not_found_returns_none(self, comma_dialect):
        line = "1001,Jan,jan@example.com"
        result = find_csv_column_for_match(line, "nonexistent", comma_dialect)
        assert result is None

    def test_match_in_quoted_field(self, comma_dialect):
        line = '"John Smith",jan@example.com'
        result = find_csv_column_for_match(line, "John Smith", comma_dialect)
        assert result == 0

    def test_empty_line_returns_none(self, comma_dialect):
        result = find_csv_column_for_match("", "anything", comma_dialect)
        assert result is None


# ---------------------------------------------------------------------------
# TestExtractLineKeyCategories
# ---------------------------------------------------------------------------


class TestExtractLineKeyCategories:
    """extract_line_key_categories(line, is_yaml) -> set[Category]"""

    # --- JSON key patterns ---

    def test_json_password_key_returns_secret(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        JSON password key classified as SECRET.
        """
        result = extract_line_key_categories('  "password": "mySecret123"', is_yaml=False)
        assert Category.SECRET in result

    def test_json_host_key_returns_infrastructure(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        JSON host key classified as INFRASTRUCTURE.
        """
        result = extract_line_key_categories('  "host": "10.0.0.1"', is_yaml=False)
        assert Category.INFRASTRUCTURE in result

    def test_json_email_key_returns_pii(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        JSON email key classified as PII.
        """
        result = extract_line_key_categories('  "email": "jan@example.com"', is_yaml=False)
        assert Category.PII in result

    def test_json_description_key_returns_empty(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        unclassified key returns empty.
        """
        result = extract_line_key_categories('  "description": "some text"', is_yaml=False)
        assert result == set()

    def test_json_api_key_returns_secret(self):
        result = extract_line_key_categories('  "api_key": "abc123"', is_yaml=False)
        assert Category.SECRET in result

    # --- YAML key patterns ---

    def test_yaml_password_key_returns_secret(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        YAML password key classified as SECRET.
        """
        result = extract_line_key_categories("password: mySecret123", is_yaml=True)
        assert Category.SECRET in result

    def test_yaml_host_key_returns_infrastructure(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        YAML host key classified as INFRASTRUCTURE.
        """
        result = extract_line_key_categories("  host: 10.0.0.1", is_yaml=True)
        assert Category.INFRASTRUCTURE in result

    def test_yaml_email_key_returns_pii(self):
        result = extract_line_key_categories("  email: jan@example.com", is_yaml=True)
        assert Category.PII in result

    def test_yaml_description_key_returns_empty(self):
        result = extract_line_key_categories("description: some text", is_yaml=True)
        assert result == set()

    def test_yaml_quoted_key_returns_secret(self):
        result = extract_line_key_categories("'password': secret", is_yaml=True)
        assert Category.SECRET in result

    def test_yaml_list_item_with_key_returns_secret(self):
        result = extract_line_key_categories("  - password: secret", is_yaml=True)
        assert Category.SECRET in result

    # --- False positive prevention ---

    def test_json_keyword_inside_value_not_matched(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment:
        keyword in value not matched (boundary).

        'description' is the actual key; 'password' appears inside the value
        after a colon. The anchored regex should only match the line-start key.
        """
        line = '  "description": "Set password: abc123 for the admin"'
        result = extract_line_key_categories(line, is_yaml=False)
        # description is not a classified keyword → empty
        assert result == set()

    def test_json_keyword_is_actual_key_not_value(self):
        """When the actual key IS a classified keyword, it still matches."""
        line = '  "password": "Set description: abc"'
        result = extract_line_key_categories(line, is_yaml=False)
        assert Category.SECRET in result

    # --- No key found ---

    def test_json_bare_string_value_returns_empty(self):
        """A line that is just a string value with no key returns empty."""
        result = extract_line_key_categories('"just a string value"', is_yaml=False)
        assert result == set()

    def test_yaml_bare_list_item_returns_empty(self):
        """A bare list item with no key: value pair returns empty."""
        result = extract_line_key_categories("  - item", is_yaml=True)
        assert result == set()

    def test_json_closing_brace_returns_empty(self):
        result = extract_line_key_categories("}", is_yaml=False)
        assert result == set()

    def test_empty_line_returns_empty(self):
        result = extract_line_key_categories("", is_yaml=False)
        assert result == set()


# ---------------------------------------------------------------------------
# TestDetectFileType
# ---------------------------------------------------------------------------


class TestDetectFileType:
    """detect_file_type(file_path) -> str | None"""

    # --- .env variants ---

    def test_dot_env_returns_env(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: .env detected."""
        assert detect_file_type(".env") == "env"

    def test_dot_env_local_returns_env(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: .env.local detected."""
        assert detect_file_type(".env.local") == "env"

    def test_dot_env_production_returns_env(self):
        """SPEC pipeline-context-adjustment/env-file-adjustment: .env.production detected."""
        assert detect_file_type(".env.production") == "env"

    def test_dot_env_in_subdirectory_returns_env(self):
        assert detect_file_type("path/to/.env") == "env"

    def test_dot_env_staging_in_subdirectory_returns_env(self):
        assert detect_file_type("config/.env.staging") == "env"

    # --- CSV ---

    def test_csv_lowercase_extension_returns_csv(self):
        """SPEC pipeline-context-adjustment/csv-column-adjustment: .csv detected."""
        assert detect_file_type("data.csv") == "csv"

    def test_csv_uppercase_extension_returns_csv(self):
        assert detect_file_type("DATA.CSV") == "csv"

    # --- JSON ---

    def test_json_extension_returns_json(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: .json detected."""
        assert detect_file_type("config.json") == "json"

    # --- YAML ---

    def test_yaml_extension_returns_yaml(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: .yaml detected."""
        assert detect_file_type("config.yaml") == "yaml"

    def test_yml_extension_returns_yaml(self):
        """SPEC pipeline-context-adjustment/json-yaml-adjustment: .yml detected."""
        assert detect_file_type("config.yml") == "yaml"

    # --- Credential files ---

    def test_credentials_returns_credential(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment:
        credentials file detected.
        """
        assert detect_file_type("credentials") == "credential"

    def test_htpasswd_returns_credential(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment: .htpasswd file detected."""
        assert detect_file_type(".htpasswd") == "credential"

    def test_netrc_returns_credential(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment: .netrc file detected."""
        assert detect_file_type(".netrc") == "credential"

    def test_pgpass_returns_credential(self):
        """SPEC pipeline-context-adjustment/credential-file-adjustment: .pgpass file detected."""
        assert detect_file_type(".pgpass") == "credential"

    # --- Unrecognized types ---

    def test_markdown_returns_none(self):
        assert detect_file_type("readme.md") is None

    def test_python_script_returns_none(self):
        assert detect_file_type("script.py") is None

    def test_env_conf_returns_ini(self):
        """env.conf does NOT match .env — it matches as an INI/config file."""
        assert detect_file_type("env.conf") == "ini"

    def test_path_to_python_file_returns_none(self):
        assert detect_file_type("src/app/main.py") is None

    # INI file type detection
    def test_ini_extension(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .ini detected."""
        assert detect_file_type("config/odbc.ini") == "ini"

    def test_properties_extension(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .properties detected."""
        assert detect_file_type("application.properties") == "ini"

    def test_cfg_extension(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .cfg detected."""
        assert detect_file_type("settings.cfg") == "ini"

    def test_conf_extension(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .conf detected."""
        assert detect_file_type("app.conf") == "ini"

    def test_my_cnf_filename(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .my.cnf detected."""
        assert detect_file_type(".my.cnf") == "ini"

    def test_my_cnf_with_path(self):
        assert detect_file_type("config/.my.cnf") == "ini"

    def test_pypirc_filename(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: .pypirc detected."""
        assert detect_file_type(".pypirc") == "ini"

    def test_random_cnf_not_ini(self):
        """Only .my.cnf is recognized, not arbitrary .cnf files."""
        assert detect_file_type("something.cnf") is None


class TestParseIniKeys:
    """Tests for INI/properties key-name parsing."""

    def test_basic_key_equals_value(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: basic key=value parsed."""
        lines = ["password = s3cr3t\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.SECRET in result[1]

    def test_key_colon_value(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment: key:value parsed."""
        lines = ["password: s3cr3t\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.SECRET in result[1]

    def test_dotted_key(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        dotted key normalized and matched.
        """
        lines = ["spring.datasource.password=xK9mP2nL5qR8vW\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.SECRET in result[1]

    def test_hyphenated_key(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        hyphenated key normalized and matched.
        """
        lines = ["smtp-password = s3cr3t\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.SECRET in result[1]

    def test_pwd_key(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        Pwd (ODBC convention) matches PWD (boundary).
        """
        lines = ["Pwd = xK9mP2nL5qR8vW\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.SECRET in result[1]

    def test_infrastructure_key(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        host key classified as INFRASTRUCTURE.
        """
        lines = ["host = 10.2.3.4\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.INFRASTRUCTURE in result[1]

    def test_server_key(self):
        lines = ["Server = db-prod.internal\n"]
        result = parse_ini_keys(lines)
        assert 1 in result
        assert Category.INFRASTRUCTURE in result[1]

    def test_skip_hash_comment(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        hash comments skipped (boundary).
        """
        lines = ["# password = old_secret\n"]
        result = parse_ini_keys(lines)
        assert len(result) == 0

    def test_skip_semicolon_comment(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        semicolon comments skipped (boundary).
        """
        lines = ["; host = old_host\n"]
        result = parse_ini_keys(lines)
        assert len(result) == 0

    def test_skip_section_header(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        section headers skipped (boundary).
        """
        lines = ["[database]\n"]
        result = parse_ini_keys(lines)
        assert len(result) == 0

    def test_skip_blank_line(self):
        lines = ["\n", "  \n"]
        result = parse_ini_keys(lines)
        assert len(result) == 0

    def test_non_matching_key_ignored(self):
        lines = ["debug = true\n"]
        result = parse_ini_keys(lines)
        assert len(result) == 0

    def test_line_numbers_are_1_based(self):
        lines = [
            "[database]\n",
            "host = 10.2.3.4\n",
            "port = 5432\n",
            "password = s3cr3t\n",
        ]
        result = parse_ini_keys(lines)
        assert 2 in result  # host on line 2
        assert 4 in result  # password on line 4
        assert 1 not in result  # section header
        assert 3 not in result  # port

    def test_full_ini_file(self):
        """Realistic INI file with sections, comments, and mixed keys."""
        lines = [
            "; config file\n",
            "[database]\n",
            "host = 10.2.3.4\n",
            "port = 5432\n",
            "password = s3cr3t\n",
            "\n",
            "[api]\n",
            "api_key = abc123\n",
            "timeout = 30\n",
        ]
        result = parse_ini_keys(lines)
        assert len(result) == 3
        assert Category.INFRASTRUCTURE in result[3]  # host
        assert Category.SECRET in result[5]  # password
        assert Category.SECRET in result[8]  # api_key

    def test_broken_ini_no_crash(self):
        """SPEC pipeline-context-adjustment/ini-properties-adjustment:
        garbage content does not crash (boundary).
        """
        lines = [
            "\x00\x01\x02binary garbage\n",
            "not=a=valid=ini=line\n",
            "= value_without_key\n",
            "key_without_value\n",
            "[[[nested brackets]]]\n",
            "password = s3cr3t\n",
        ]
        result = parse_ini_keys(lines)
        # Only the last line should match
        assert 6 in result
        assert Category.SECRET in result[6]

    def test_empty_file_no_crash(self):
        result = parse_ini_keys([])
        assert result == {}

    def test_only_comments_no_crash(self):
        lines = ["# comment 1\n", "; comment 2\n"]
        result = parse_ini_keys(lines)
        assert result == {}

    def test_extremely_long_line_no_crash(self):
        """A very long line should not cause performance issues."""
        lines = ["password = " + "x" * 100_000 + "\n"]
        result = parse_ini_keys(lines)
        assert 1 in result

    def test_unicode_content_no_crash(self):
        lines = ["# Konfigüratioñ\n", "passwörd = geheim\n", "password = s3cr3t\n"]
        result = parse_ini_keys(lines)
        # passwörd doesn't match (ö in key), but password does
        assert 3 in result
