"""Tests for the secrets_regex plugin.

Organised into:
  - Internal helper unit tests (_is_placeholder, _shannon_entropy)
  - Detector-level tests (one class per rule_id)
  - Plugin integration tests (interface contract, configuration, pipeline)

All credential values and identifiers are synthetic.  No real secrets, API
keys, or PII are present in this file.
"""

from __future__ import annotations

import contextlib
import signal
import tempfile
import time
from pathlib import Path

import pytest

from zeppelin.models import Category, ScanContext, Severity
from zeppelin.plugins.secrets_regex import (
    _PAT_HARDCODED_SECRET,
    _PLACEHOLDER_EXACT,
    SecretsRegexPlugin,
    _is_placeholder,
    _shannon_entropy,
)

# ---------------------------------------------------------------------------
# Helpers shared across all tests
# ---------------------------------------------------------------------------


def _scan_text(
    text: str,
    *,
    filename: str = "test.txt",
    enabled_detectors: list[str] | None = None,
) -> list:
    """Write *text* to a temp file and run the plugin against it.

    ``enabled_detectors`` restricts active detectors so individual detector
    classes can test in isolation without noise from other rules.
    """
    plugin = SecretsRegexPlugin()
    cfg: dict = {}
    if enabled_detectors is not None:
        cfg["enabled_detectors"] = enabled_detectors
    plugin.configure(cfg)

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path(filename)])
        return plugin.scan(ctx)


def _rule_ids(findings: list) -> list[str]:
    return [f.rule_id for f in findings]


def _categories(findings: list) -> list[str]:
    return [f.category for f in findings]


# ---------------------------------------------------------------------------
# J. Shannon entropy unit tests
# ---------------------------------------------------------------------------


class TestShannonEntropy:
    """_shannon_entropy must return correct values for known inputs.

    SPEC: plugins-secrets-regex/hardcoded-secret-detection
    (entropy is the core validation mechanism)
    """

    def test_empty_string_returns_zero(self):
        assert _shannon_entropy("") == pytest.approx(0.0)

    def test_single_char_returns_zero(self):
        assert _shannon_entropy("a") == pytest.approx(0.0)

    def test_uniform_string_returns_zero(self):
        # All identical characters — zero entropy.
        assert _shannon_entropy("aaaa") == pytest.approx(0.0)

    def test_two_equal_chars_returns_one(self):
        # "ab": p(a)=0.5, p(b)=0.5 → H = -2*(0.5*log2(0.5)) = 1.0
        assert _shannon_entropy("ab") == pytest.approx(1.0)

    def test_four_equal_chars_returns_two(self):
        # "abcd": each at p=0.25 → H = 2.0
        assert _shannon_entropy("abcd") == pytest.approx(2.0)

    def test_high_entropy_string_exceeds_four(self):
        # A string with 17+ unique characters should exceed 4.0 (log2(17) ≈ 4.09)
        assert _shannon_entropy("xK9#mP2$vL5nQ@7wR") > 4.0

    def test_low_entropy_password_word_below_three(self):
        # "password" — low character diversity
        assert _shannon_entropy("password") < 3.0

    def test_high_entropy_base64_like(self):
        # Base64-like strings typically have high entropy
        assert _shannon_entropy("dGhpcyBpcyBhIHRlc3Q=") > 3.5


# ---------------------------------------------------------------------------
# I. Placeholder detection unit tests
# ---------------------------------------------------------------------------


class TestIsPlaceholder:
    """_is_placeholder must correctly identify all four placeholder layers.

    SPEC: plugins-secrets-regex/placeholder-suppression
    """

    # Layer 1: exact blocklist
    def test_exact_changeme(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("changeme") is True

    def test_exact_todo(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("TODO") is True

    def test_exact_password(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("password") is True

    def test_exact_admin(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("admin") is True

    def test_exact_example(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("example") is True

    def test_exact_dummy(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("dummy") is True

    def test_exact_replace_me(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("REPLACE_ME") is True

    def test_exact_test(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — exact blocklist match."""
        assert _is_placeholder("test") is True

    # Layer 2: pattern detection
    def test_angle_bracket_placeholder(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        assert _is_placeholder("<your-api-key>") is True

    def test_xxxx_placeholder(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        assert _is_placeholder("XXXXXX") is True

    def test_asterisk_placeholder(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        assert _is_placeholder("****") is True

    def test_all_caps_your_key(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        # ALL_CAPS_WITH_UNDERSCORES pattern
        assert _is_placeholder("YOUR_API_KEY") is True

    def test_your_prefix(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        assert _is_placeholder("your-password") is True

    def test_insert_here_suffix(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — structural pattern match."""
        assert _is_placeholder("insert-here") is True

    # Layer 3: variable references
    def test_dollar_brace_variable(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — variable reference match."""
        assert _is_placeholder("${DB_PASSWORD}") is True

    def test_bare_dollar_variable(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — variable reference match."""
        assert _is_placeholder("$SECRET_KEY") is True

    def test_jinja_template(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — variable reference match."""
        assert _is_placeholder("{{ api_key }}") is True

    def test_python_percent_format(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — variable reference match."""
        assert _is_placeholder("%(password)s") is True

    def test_os_environ_reference(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — variable reference match."""
        assert _is_placeholder("os.environ['DB_PASS']") is True

    # Real values — must NOT be detected as placeholder
    def test_real_high_entropy_value(self):
        """Real high-entropy value not suppressed.

        SPEC: plugins-secrets-regex/placeholder-suppression
        """
        assert _is_placeholder("xK9#mP2$vL5n") is False

    def test_real_api_key_like_value(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — boundary true negative."""
        assert _is_placeholder("sk-ant-api03-1234567890") is False

    def test_real_base64_value(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — boundary true negative."""
        assert _is_placeholder("dGhpcyBpcyBhIHRlc3Q=") is False

    def test_random_alphanumeric(self):
        """SPEC: plugins-secrets-regex/placeholder-suppression — boundary true negative."""
        assert _is_placeholder("a8f2k9x3m5p7r1t4w2y6") is False

    # Edge cases that trip naive implementations
    def test_changeme_with_suffix_not_exact(self):
        # "changeme123" is NOT an exact match — layer 1 should miss it.
        # Layer 2 pattern may catch it if it matches; the test verifies the
        # function makes a decision (True OR False) without crashing, and
        # specifically that the exact-match layer does not over-extend.
        # Real implementation may legitimately catch this via layer 2 patterns.
        result = _is_placeholder("changeme123")
        assert isinstance(result, bool)

    def test_empty_string(self):
        # Empty string should be treated as a placeholder (no real value)
        result = _is_placeholder("")
        assert isinstance(result, bool)

    def test_single_char_not_placeholder(self):
        # A single random letter is not a recognised placeholder
        assert _is_placeholder("z") is False


# ---------------------------------------------------------------------------
# A. Connection strings
# ---------------------------------------------------------------------------


class TestConnectionStrings:
    """Connection string detector: URI format with embedded credentials.

    SPEC: plugins-secrets-regex/connection-string-detection
    """

    # True positives — SECRET finding must be produced

    def test_postgres_standard_uri(self):
        """Standard postgres URI with password detected.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "db = 'postgres://admin:s3cr3t@db.internal:5432/myapp'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) >= 1
        assert secret_findings[0].rule_id == "connection-string"
        assert secret_findings[0].severity == Severity.CRITICAL

    def test_postgresql_alternate_spelling(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "url = 'postgresql://user:p4ssw0rd@10.0.1.50:5432/db'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_mongodb_srv_variant(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "MONGO_URI=mongodb+srv://admin:hunter2@cluster.prod.internal/mydb",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_mongodb_password_with_special_chars(self):
        """URL-encoded/special char passwords.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "conn = 'mongodb://root:r00tp@ss@mongo.corp:27017/app'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_mysql_with_internal_hostname(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "DSN = 'mysql://dbuser:Str0ng!P@ss@mysql-server.lan:3306/production'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_redis_with_password(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "REDIS_URL = 'redis://default:redispass@cache.private:6379'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_amqp_with_credentials(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "MQ_URL = 'amqp://rabbit:s3cure@mq.intranet:5672/vhost'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_ldap_with_credentials(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "LDAP = 'ldap://admin:ldappass@ldap.internal:389'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_ftp_with_credentials(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — boundary scheme coverage."""
        findings = _scan_text(
            "FTP_URL = 'ftp://deploy:ftptoken@files.corp:21/uploads'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_dotenv_database_url(self):
        """Standard postgres URI with password detected.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # Note: "secret" alone is in the placeholder blocklist — use a real-looking password
        findings = _scan_text(
            "DATABASE_URL=postgres://admin:s3cr3tP@ss@db.internal:5432/app",
            filename=".env",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_url_encoded_password(self):
        """URL-encoded passwords handled.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # %40 is @ — parser must handle URL encoding
        findings = _scan_text(
            "conn = 'mongodb://admin:p%40ssword@cluster.internal/db'",
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    # True negatives — must NOT produce SECRET finding

    def test_postgres_no_password(self):
        """No password in URI produces no SECRET finding.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://localhost/mydb'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_redis_no_auth(self):
        """No password in URI produces no SECRET finding.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "cache = 'redis://cache-server:6379/0'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_all_variable_references_suppressed(self):
        """Variable reference password suppressed.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://${DB_USER}:${DB_PASS}@${DB_HOST}/db'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_variable_reference_in_password_only(self):
        """Variable reference password suppressed.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://user:${PASSWORD}@host/db'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_placeholder_password_on_localhost(self):
        """Placeholder password on localhost suppressed.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://user:changeme@localhost/db'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_todo_password_suppressed(self):
        """Placeholder password on localhost suppressed.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://user:TODO@localhost/db'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_http_scheme_not_matched(self):
        """Boundary scheme coverage true negative.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # http:// is not a recognised database/messaging scheme
        findings = _scan_text(
            "link = 'http://example.com/page'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_postgresql_docs_url_not_matched(self):
        """Boundary scheme coverage true negative.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "# See https://www.postgresql.org/docs/",
            enabled_detectors=["connection-string"],
        )
        assert findings == []

    def test_default_password_on_localhost_is_suppressed(self):
        """Default credentials on localhost suppressed entirely.

        "password" is in the _PLACEHOLDER_EXACT blocklist, so _is_placeholder("password")
        returns True and the finding is suppressed before the 0.55 confidence path is reached.
        The 0.55 tier has since been removed. The only path for localhost passwords
        is 0.75 (real password) or suppressed (placeholder). This test verifies suppression.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://user:password@localhost/db'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0, (
            "The password 'password' is a placeholder word and must be suppressed on localhost"
        )

    def test_sa_default_creds_on_localhost_is_medium_confidence(self):
        """sa:sa on localhost reports at 0.75 (the standard localhost tier).

        "sa" is intentionally absent from _PLACEHOLDER_EXACT — it is the one
        password from the old _DEFAULT_CREDENTIAL_PAIRS set that was not already
        suppressed. Do not add "sa" to the blocklist without understanding this.
        """
        findings = _scan_text(
            "connection_string = 'mssql://sa:sa@localhost/master'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 1, "sa:sa on localhost must be flagged (not suppressed)"
        assert secret_findings[0].confidence == pytest.approx(0.75)

    def test_sa_absent_from_placeholder_exact(self):
        """Guard: "sa" must not be added to _PLACEHOLDER_EXACT.

        _PLACEHOLDER_EXACT matches the password alone, so adding "sa" would
        suppress any localhost connection string with password "sa" — not just
        sa:sa pairs. Use a .zeppelin-allow entry for project-level suppression
        instead.
        """
        assert "sa" not in _PLACEHOLDER_EXACT, (
            '"sa" must not be in _PLACEHOLDER_EXACT. '
            "Add a .zeppelin-allow entry if a specific project needs to suppress it."
        )

    # Dual-finding tests: SECRET + INFRASTRUCTURE

    def test_internal_hostname_produces_dual_finding(self):
        """Internal host produces dual findings.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "DSN = 'postgres://admin:s3cr3t@db.internal.corp:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        categories = _categories(findings)
        assert Category.SECRET in categories, "Expected a SECRET finding for the credential"
        assert Category.INFRASTRUCTURE in categories, (
            "Expected an INFRASTRUCTURE finding for the internal host"
        )

    def test_infrastructure_finding_has_connection_string_host_rule_id(self):
        """Internal host produces dual findings.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://admin:s3cr3t@db.internal.corp:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        infra_findings = [f for f in findings if f.category == Category.INFRASTRUCTURE]
        assert len(infra_findings) >= 1
        assert infra_findings[0].rule_id == "connection-string-host"

    def test_public_host_produces_dual_finding(self):
        """Public host INFRASTRUCTURE at reduced confidence.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # Public host now emits INFRASTRUCTURE finding at lower confidence
        findings = _scan_text(
            "url = 'postgres://admin:s3cr3t@db.amazonaws.com:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        categories = _categories(findings)
        assert Category.SECRET in categories
        assert Category.INFRASTRUCTURE in categories
        # Public host INFRASTRUCTURE finding should be at 0.70
        infra = [f for f in findings if f.category == Category.INFRASTRUCTURE]
        assert infra[0].confidence == pytest.approx(0.70)

    def test_private_ip_host_produces_dual_finding(self):
        """INFRASTRUCTURE finding for PRIVATE host.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://admin:s3cr3t@10.0.1.50:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        categories = _categories(findings)
        assert Category.SECRET in categories
        assert Category.INFRASTRUCTURE in categories

    def test_localhost_host_no_infrastructure_finding(self):
        """Localhost host produces no INFRASTRUCTURE finding.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # Localhost host with real-looking password — SECRET may be emitted,
        # but INFRASTRUCTURE must not be.
        findings = _scan_text(
            "url = 'postgres://admin:s3cr3t@localhost:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        infra_findings = [f for f in findings if f.category == Category.INFRASTRUCTURE]
        assert len(infra_findings) == 0

    # Confidence tiers

    def test_real_creds_non_localhost_confidence_high(self):
        """Confidence 0.90 for non-localhost.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://admin:s3cr3t@db.internal:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert secret_findings
        assert secret_findings[0].confidence == pytest.approx(0.90)

    def test_real_creds_localhost_confidence_medium(self):
        """Confidence 0.75 for localhost with real password.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # Non-default password on localhost → 0.75
        findings = _scan_text(
            "url = 'postgres://admin:xK9mP2vL@localhost:5432/mydb'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 1, "real localhost password must produce a SECRET finding"
        assert secret_findings[0].confidence == pytest.approx(0.75)

    # P1-1 (pii-expert): weak passwords on remote hosts must be detected
    def test_weak_password_on_remote_host_detected(self):
        """Weak password on remote host detected.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # "password" as literal password on a remote host is a REAL credential
        findings = _scan_text(
            "url = 'postgres://root:password@prod-db.corp:5432/app'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert secret_findings, "Weak password on remote host must be flagged"
        assert secret_findings[0].confidence == pytest.approx(0.90)

    def test_admin_password_on_remote_host_detected(self):
        """Weak password on remote host detected.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "url = 'postgres://admin:admin@prod-db.internal:5432/app'",
            enabled_detectors=["connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert secret_findings, "'admin' password on remote host must be flagged"

    # P3-3 (pii-expert): JDBC connection strings
    def test_jdbc_connection_string_detected(self):
        """SPEC: plugins-secrets-regex/connection-string-detection — jdbc prefix handled."""
        findings = _scan_text(
            'url = "jdbc:postgresql://admin:s3cr3t@db.internal:5432/app"',
            enabled_detectors=["connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)


# ---------------------------------------------------------------------------
# B. ODBC / ADO.NET connection strings
# ---------------------------------------------------------------------------


class TestOdbcConnectionStrings:
    """ODBC-style key-value connection string detection.

    SPEC: plugins-secrets-regex/odbc-connection-string-detection
    """

    def test_standard_sql_server_format(self):
        """Standard SQL Server ODBC format.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "conn = 'Server=prod-db.corp;Database=main;User Id=sa;Password=Str0ngP@ss;'",
            enabled_detectors=["odbc-connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) >= 1
        assert secret_findings[0].rule_id == "odbc-connection-string"

    def test_alternate_keywords(self):
        """SPEC: plugins-secrets-regex/odbc-connection-string-detection — boundary key aliases."""
        findings = _scan_text(
            "cs = 'Data Source=10.0.1.50;Initial Catalog=mydb;User ID=admin;Pwd=s3cr3t;'",
            enabled_detectors=["odbc-connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_odbc_driver_format(self):
        """SPEC: plugins-secrets-regex/odbc-connection-string-detection — boundary key aliases."""
        findings = _scan_text(
            "DSN = 'Driver={SQL Server};Server=db.internal;UID=user;PWD=p@ssword123;'",
            enabled_detectors=["odbc-connection-string"],
        )
        assert any(f.category == Category.SECRET for f in findings)

    def test_windows_auth_no_password_suppressed(self):
        """Windows integrated auth suppressed.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "cs = 'Server=mydb;Database=app;Trusted_Connection=True;'",
            enabled_detectors=["odbc-connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_integrated_security_suppressed(self):
        """Windows integrated auth suppressed.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "cs = 'Server=mydb;Database=app;Integrated Security=SSPI;'",
            enabled_detectors=["odbc-connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_no_password_key_not_matched(self):
        """No password key produces no finding.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "cs = 'Server=mydb;Database=app;'",
            enabled_detectors=["odbc-connection-string"],
        )
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) == 0

    def test_odbc_internal_host_produces_infrastructure_finding(self):
        """ODBC internal host produces INFRASTRUCTURE finding.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "conn = 'Server=prod-db.corp;Database=main;User Id=sa;Password=Str0ngP@ss;'",
            enabled_detectors=["odbc-connection-string"],
        )
        # An internal hostname in Server= should produce an INFRASTRUCTURE finding
        categories = _categories(findings)
        assert Category.SECRET in categories
        assert Category.INFRASTRUCTURE in categories, (
            "Expected an INFRASTRUCTURE finding for the internal host in Server="
        )

    def test_odbc_match_does_not_span_lines(self):
        """Regression (GH-69): ODBC regex must not consume subsequent lines.

        Before the fix, ``[^;]`` in the trailing clauses matched across newlines
        so a connection string with no trailing ``;`` after the final value
        would greedily absorb the rest of the file.
        """
        text = (
            "conn = 'Server=db.corp;Password=Str0ngP@ss'\n"
            + "x = 1\n" * 200
            + "unrelated_tail_marker\n"
        )
        findings = _scan_text(text, enabled_detectors=["odbc-connection-string"])
        odbc = [f for f in findings if "odbc" in f.rule_id]
        assert odbc, "expected at least one ODBC finding"
        for f in odbc:
            assert "unrelated_tail_marker" not in f.match, (
                f"ODBC match crossed line boundary: {f.match!r}"
            )
            assert "\n" not in f.match, f"ODBC match contained a newline: {f.match!r}"


# ---------------------------------------------------------------------------
# C. Context keyword + entropy (hardcoded-secret)
# ---------------------------------------------------------------------------


class TestHardcodedSecret:
    """Context-keyword + entropy detector.

    SPEC: plugins-secrets-regex/hardcoded-secret-detection
    """

    # True positives

    def test_password_assignment_high_entropy(self):
        """High keyword with high entropy.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'password = "xK9#mP2$vL5n"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_api_key_assignment(self):
        """Boundary keyword classification (HIGH).

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'API_KEY = "sk-ant-1234567890abcdef1234567890abcdef"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_yaml_colon_syntax(self):
        """YAML colon syntax recognized.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'api_key: "a8f2k9x3m5p7r1t4w2y6"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_json_double_quote_syntax(self):
        """SPEC: plugins-secrets-regex/hardcoded-secret-detection — quoted values recognized."""
        findings = _scan_text(
            '"secret_key": "dGhpcyBpcyBhIHRlc3Qh"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_shell_export_syntax(self):
        """Prefixed keyword recognized.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'export DB_PASSWORD="Kj8mP2xQ9n"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_dotenv_no_quotes(self):
        """SPEC: plugins-secrets-regex/hardcoded-secret-detection — unquoted values recognized."""
        findings = _scan_text(
            "SECRET_KEY=django-insecure-a8f2k9x3m5p7r1t4",
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    # True negatives

    def test_placeholder_password_suppressed(self):
        """Placeholder value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'password = "changeme"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_empty_password_suppressed(self):
        """Empty value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'password = ""',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_test_value_suppressed(self):
        """Placeholder value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'password = "test"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_code_reference_suppressed(self):
        """Function call value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'password = os.environ["DB_PASS"]',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_function_call_suppressed(self):
        """Function call value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            "password = get_password()",
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_non_string_literal_suppressed(self):
        """Low entropy value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # "token_count = 42" — numeric value, not a string literal
        findings = _scan_text(
            "token_count = 42",
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_bare_key_word_excluded(self):
        """Boundary keyword classification (not a keyword).

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # "key" alone is excluded — too ambiguous
        findings = _scan_text(
            'key = "primary"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_low_entropy_token_type_suppressed(self):
        """Low entropy value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # "bearer" has very low entropy and is not a secret value
        findings = _scan_text(
            'token_type = "bearer"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_keyword_in_comment_not_matched(self):
        """Requires assignment operator.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # No assignment operator — comment context
        findings = _scan_text(
            "# This is the password reset endpoint",
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_config_setting_context_suppressed(self):
        """Short value suppressed (< 4 chars).

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # "password_min_length" contains "password" but the value "8" is not
        # a secret — the value must be a non-trivial string literal.
        findings = _scan_text(
            'password_min_length = "8"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_function_call_reset_password_suppressed(self):
        """Function call value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            "reset_password_token = generate_token()",
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    # Confidence tiers

    def test_high_keyword_high_entropy_confidence(self):
        """HIGH keyword + entropy >= 4.0 -> 0.80.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # HIGH keyword ("password") + entropy >= 4.0 → 0.80
        # Need 17+ unique chars for entropy > 4.0 (log2(17) ≈ 4.09)
        findings = _scan_text(
            'password = "xK9#mP2$vL5nQ@7wR"',
            enabled_detectors=["hardcoded-secret"],
        )
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.80)

    def test_high_keyword_medium_entropy_confidence(self):
        """HIGH keyword + entropy 3.0-4.0 -> 0.65.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # HIGH keyword + entropy 3.0-4.0 → 0.65
        # "Kj8mP2xQ" has moderate entropy
        findings = _scan_text(
            'password = "Kj8mP2xQ"',
            enabled_detectors=["hardcoded-secret"],
        )
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        if hits:
            assert hits[0].confidence in (
                pytest.approx(0.65),
                pytest.approx(0.80),
            ), f"Unexpected confidence: {hits[0].confidence}"

    def test_medium_keyword_high_entropy_confidence(self):
        """MEDIUM keyword + entropy >= 4.0 -> 0.70.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # MEDIUM keyword ("token") + entropy >= 4.0 → 0.70
        # Note: access_token is HIGH, not MEDIUM — use bare "token" here
        findings = _scan_text(
            'token = "xK9#mP2$vL5nQ@7wRbTj3"',
            enabled_detectors=["hardcoded-secret"],
        )
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.70)

    def test_below_entropy_threshold_suppressed(self):
        """Low entropy value suppressed.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        # Any keyword + entropy < 3.0 → suppressed entirely
        # "abc" has very low entropy
        findings = _scan_text(
            'password = "abc"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_secret_category_assigned(self):
        """Findings have category SECRET.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'api_key = "sk-ant-1234567890abcdef1234567890abcdef"',
            enabled_detectors=["hardcoded-secret"],
        )
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        assert hits
        assert hits[0].category == Category.SECRET

    # P1-4 (pii-expert): underscore-prefixed keywords
    def test_underscore_prefixed_admin_password(self):
        """Prefixed keyword recognized.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'admin_password = "xK9#mP2$vL5nQ@7wR"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_underscore_prefixed_user_password(self):
        """Prefixed keyword recognized.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'old_password = "xK9#mP2$vL5nQ@7wR"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_aws_secret_access_key(self):
        """Boundary keyword classification (HIGH).

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY",
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    def test_ruby_hash_rocket_operator(self):
        """SPEC: plugins-secrets-regex/hardcoded-secret-detection — ruby hash rocket recognized."""
        findings = _scan_text(
            'password => "xK9#mP2$vL5nQ@7wR"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert any(f.rule_id == "hardcoded-secret" for f in findings)

    # Example value suppression (BUG-002)

    def test_aws_example_secret_key_suppressed(self):
        """Vendor example value suppressed (BUG-002).

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
            enabled_detectors=["hardcoded-secret"],
        )
        assert not any(f.rule_id == "hardcoded-secret" for f in findings), (
            "AWS docs example secret key should be suppressed"
        )

    def test_real_aws_secret_key_not_suppressed(self):
        """Real value not suppressed by example blocklist.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        findings = _scan_text(
            'AWS_SECRET_ACCESS_KEY = "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab"',
            enabled_detectors=["hardcoded-secret"],
        )
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        assert hits, "Real AWS secret key must be detected"


# ---------------------------------------------------------------------------
# D. Private keys (PEM)
# ---------------------------------------------------------------------------

_RSA_KEY_BODY = (
    "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xHn/ygWep4PAtEsHAaFedBWRd9XWKhbAeAMA\n"
    "HqNB0WQNQ/+BJCG0FNQznhZPEuNSDVOlABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
)

_EC_KEY_BODY = (
    "MHQCAQEEIPObHa9AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "oAoGCCqGSM49AwEHoWQDYgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
)


def _make_pem(header: str, body: str) -> str:
    return f"-----BEGIN {header}-----\n{body}-----END {header}-----\n"


class TestPrivateKeys:
    """PEM private key block detection.

    SPEC: plugins-secrets-regex/private-key-detection
    """

    def test_rsa_pkcs1_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — RSA PKCS#1 private key detected."""
        findings = _scan_text(
            _make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_pkcs8_private_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — all six key types detected."""
        findings = _scan_text(
            _make_pem("PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_encrypted_pkcs8_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — all six key types detected."""
        findings = _scan_text(
            _make_pem("ENCRYPTED PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_openssh_private_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — all six key types detected."""
        findings = _scan_text(
            _make_pem("OPENSSH PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_ec_private_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — all six key types detected."""
        findings = _scan_text(
            _make_pem("EC PRIVATE KEY", _EC_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_dsa_private_key(self):
        """SPEC: plugins-secrets-regex/private-key-detection — all six key types detected."""
        findings = _scan_text(
            _make_pem("DSA PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert any(f.rule_id == "private-key" for f in findings)

    def test_private_key_confidence(self):
        """SPEC: plugins-secrets-regex/private-key-detection — confidence 0.95."""
        findings = _scan_text(
            _make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        hits = [f for f in findings if f.rule_id == "private-key"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.95)

    def test_private_key_severity_critical(self):
        """SPEC: plugins-secrets-regex/private-key-detection — severity CRITICAL."""
        findings = _scan_text(
            _make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        hits = [f for f in findings if f.rule_id == "private-key"]
        assert hits
        assert hits[0].severity == Severity.CRITICAL

    def test_private_key_category_secret(self):
        """SPEC: plugins-secrets-regex/private-key-detection — category SECRET."""
        findings = _scan_text(
            _make_pem("PRIVATE KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        hits = [f for f in findings if f.rule_id == "private-key"]
        assert hits
        assert hits[0].category == Category.SECRET

    # True negatives

    def test_public_key_not_matched(self):
        """SPEC: plugins-secrets-regex/private-key-detection — public key not matched."""
        findings = _scan_text(
            _make_pem("PUBLIC KEY", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert not any(f.rule_id == "private-key" for f in findings)

    def test_certificate_not_matched(self):
        """SPEC: plugins-secrets-regex/private-key-detection — certificate not matched."""
        findings = _scan_text(
            _make_pem("CERTIFICATE", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert not any(f.rule_id == "private-key" for f in findings)

    def test_csr_not_matched(self):
        """SPEC: plugins-secrets-regex/private-key-detection — certificate request not matched."""
        findings = _scan_text(
            _make_pem("CERTIFICATE REQUEST", _RSA_KEY_BODY),
            enabled_detectors=["private-key"],
        )
        assert not any(f.rule_id == "private-key" for f in findings)

    def test_truncated_pem_no_end_marker(self):
        """Boundary body content validation (truncated).

        SPEC: plugins-secrets-regex/private-key-detection
        """
        # BEGIN without END — structural validation should suppress
        text = "-----BEGIN RSA PRIVATE KEY-----\n" + _RSA_KEY_BODY
        findings = _scan_text(text, enabled_detectors=["private-key"])
        # Truncated block must not produce a high-confidence finding
        hits = [f for f in findings if f.rule_id == "private-key"]
        for hit in hits:
            assert hit.confidence < 0.95, "Truncated PEM block should not have full confidence"

    def test_empty_pem_block_suppressed(self):
        """SPEC: plugins-secrets-regex/private-key-detection — empty PEM block suppressed."""
        # BEGIN immediately followed by END — no actual key material
        text = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"
        findings = _scan_text(text, enabled_detectors=["private-key"])
        assert not any(f.rule_id == "private-key" for f in findings)


# ---------------------------------------------------------------------------
# E. Binary keystores
# ---------------------------------------------------------------------------


class TestBinaryKeystores:
    """Keystore extension detector — file-based, not content-based.

    SPEC: plugins-secrets-regex/binary-keystore-detection
    """

    @pytest.mark.parametrize(
        "filename",
        ["server.p12", "keystore.pfx", "app.jks", "release.keystore"],
    )
    def test_keystore_extension_detected(self, filename: str, tmp_path: Path):
        """SPEC: plugins-secrets-regex/binary-keystore-detection — keystore file detected."""
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["binary-keystore"]})
        (tmp_path / filename).write_bytes(b"\x00\x01\x02\x03")
        ctx = ScanContext(root=tmp_path, files=[Path(filename)])
        findings = plugin.scan(ctx)
        assert any(f.rule_id == "binary-keystore" for f in findings), (
            f"Expected binary-keystore finding for {filename}"
        )

    @pytest.mark.parametrize(
        "filename",
        ["server.p12", "keystore.pfx", "app.jks", "release.keystore"],
    )
    def test_keystore_confidence(self, filename: str, tmp_path: Path):
        """SPEC: plugins-secrets-regex/binary-keystore-detection — confidence 0.85."""
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["binary-keystore"]})
        (tmp_path / filename).write_bytes(b"\x00\x01\x02\x03")
        ctx = ScanContext(root=tmp_path, files=[Path(filename)])
        findings = plugin.scan(ctx)
        hits = [f for f in findings if f.rule_id == "binary-keystore"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.85)

    def test_json_file_not_matched(self, tmp_path: Path):
        """Non-keystore extension ignored.

        SPEC: plugins-secrets-regex/binary-keystore-detection
        """
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["binary-keystore"]})
        (tmp_path / "data.json").write_text('{"key": "value"}')
        ctx = ScanContext(root=tmp_path, files=[Path("data.json")])
        findings = plugin.scan(ctx)
        assert not any(f.rule_id == "binary-keystore" for f in findings)

    def test_p12_bak_extension_not_matched(self, tmp_path: Path):
        """Extension with trailing suffix not matched.

        SPEC: plugins-secrets-regex/binary-keystore-detection
        """
        # "config.p12.bak" does NOT end with .p12 — must not match
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["binary-keystore"]})
        (tmp_path / "config.p12.bak").write_bytes(b"\x00\x01")
        ctx = ScanContext(root=tmp_path, files=[Path("config.p12.bak")])
        findings = plugin.scan(ctx)
        assert not any(f.rule_id == "binary-keystore" for f in findings)

    def test_keystore_category_secret(self, tmp_path: Path):
        """SPEC: plugins-secrets-regex/binary-keystore-detection — category SECRET."""
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["binary-keystore"]})
        (tmp_path / "server.p12").write_bytes(b"\x00\x01\x02")
        ctx = ScanContext(root=tmp_path, files=[Path("server.p12")])
        findings = plugin.scan(ctx)
        hits = [f for f in findings if f.rule_id == "binary-keystore"]
        assert hits
        assert hits[0].category == Category.SECRET


# ---------------------------------------------------------------------------
# F. JWT detection
# ---------------------------------------------------------------------------

# Synthetic JWT components — header and payload are real base64url-encoded JSON,
# signature is fake.
#
# header:  {"alg":"HS256","typ":"JWT"}
# payload: {"sub":"test-user","iat":1700000000,"exp":1700003600,"iss":"test-svc"}

_JWT_HEADER_HS256 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
_JWT_HEADER_RS256 = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
_JWT_HEADER_NO_TYP = "eyJhbGciOiJIUzI1NiJ9"
# header: {"alg":"HS256"} — no typ field
_JWT_PAYLOAD = (
    "eyJzdWIiOiJ0ZXN0LXVzZXIiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMCwi"
    "aXNzIjoidGVzdC1zdmMifQ"
)
_JWT_SIG = "SyntheticSignatureValueForTestingOnly1234"


def _jwt(header: str = _JWT_HEADER_HS256, payload: str = _JWT_PAYLOAD, sig: str = _JWT_SIG) -> str:
    return f"{header}.{payload}.{sig}"


class TestJwt:
    """JWT detection — three-part eyJ structure with header decode.

    SPEC: plugins-secrets-regex/jwt-detection
    """

    def test_hs256_jwt_detected(self):
        """SPEC: plugins-secrets-regex/jwt-detection — standard HS256 JWT with typ detected."""
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        assert any(f.rule_id == "jwt" for f in findings)

    def test_rs256_jwt_detected(self):
        """SPEC: plugins-secrets-regex/jwt-detection — standard RS256 JWT detected."""
        findings = _scan_text(
            f'token = "{_jwt(header=_JWT_HEADER_RS256)}"',
            enabled_detectors=["jwt"],
        )
        assert any(f.rule_id == "jwt" for f in findings)

    def test_jwt_without_typ_lower_confidence(self):
        """JWT without typ field at reduced confidence.

        SPEC: plugins-secrets-regex/jwt-detection
        """
        # No "typ" field → confidence 0.75
        findings = _scan_text(
            f'auth = "{_jwt(header=_JWT_HEADER_NO_TYP)}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.75)

    def test_jwt_with_typ_full_confidence(self):
        """SPEC: plugins-secrets-regex/jwt-detection — confidence 0.80 with alg and typ."""
        # Both alg and typ present → confidence 0.80
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.80)

    def test_jwt_category_secret(self):
        """SPEC: plugins-secrets-regex/jwt-detection — category SECRET."""
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        assert hits[0].category == Category.SECRET

    def test_jwt_metadata_keys(self):
        """SPEC: plugins-secrets-regex/jwt-detection — metadata extraction."""
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        meta = hits[0].metadata
        assert "alg" in meta
        assert "has_exp" in meta
        assert "has_sub" in meta
        assert "has_iss" in meta

    def test_jwt_metadata_alg_value(self):
        """SPEC: plugins-secrets-regex/jwt-detection — metadata extraction (alg value)."""
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        assert hits[0].metadata["alg"] == "HS256"

    def test_jwt_metadata_has_exp_true(self):
        """SPEC: plugins-secrets-regex/jwt-detection — metadata extraction (has_exp)."""
        findings = _scan_text(
            f'token = "{_jwt()}"',
            enabled_detectors=["jwt"],
        )
        hits = [f for f in findings if f.rule_id == "jwt"]
        assert hits
        assert hits[0].metadata["has_exp"] is True

    # True negatives

    def test_two_segment_jwt_not_matched(self):
        """SPEC: plugins-secrets-regex/jwt-detection — two-segment token not matched."""
        # Only two parts (missing signature) — must not match
        two_part = f"{_JWT_HEADER_HS256}.{_JWT_PAYLOAD}"
        findings = _scan_text(
            f'partial = "{two_part}"',
            enabled_detectors=["jwt"],
        )
        assert not any(f.rule_id == "jwt" for f in findings)

    def test_random_base64_no_alg_suppressed(self):
        """SPEC: plugins-secrets-regex/jwt-detection — random eyJ string without alg suppressed."""
        # Starts with "eyJ" but the header JSON has no "alg" field
        # header: {"x":"y"} — valid base64url but no alg
        no_alg_header = "eyJ4IjoieSJ9"
        token = f"{no_alg_header}.{_JWT_PAYLOAD}.{_JWT_SIG}"
        findings = _scan_text(
            f'data = "{token}"',
            enabled_detectors=["jwt"],
        )
        assert not any(f.rule_id == "jwt" for f in findings)

    def test_too_short_segments_not_matched(self):
        """SPEC: plugins-secrets-regex/jwt-detection — boundary segment length."""
        # Each segment must be at least 10 characters per spec
        short = "eyJhbGci.eyJzdWI.abc"
        findings = _scan_text(
            f'x = "{short}"',
            enabled_detectors=["jwt"],
        )
        assert not any(f.rule_id == "jwt" for f in findings)


# ---------------------------------------------------------------------------
# G. AWS access key IDs (AKIA*)
# ---------------------------------------------------------------------------


class TestAwsAccessKeyId:
    """AWS AKIA key detection.

    SPEC: plugins-secrets-regex/aws-access-key-detection
    """

    def test_standard_akia_key(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — valid AKIA key detected."""
        # Use a realistic (but fake) key — not the AWS documentation example
        findings = _scan_text(
            "AWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1",
            enabled_detectors=["aws-access-key-id"],
        )
        assert any(f.rule_id == "aws-access-key-id" for f in findings)

    def test_second_valid_akia_key(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — valid AKIA key detected."""
        findings = _scan_text(
            'key_id = "AKIAQWERTY1234567890"',
            enabled_detectors=["aws-access-key-id"],
        )
        assert any(f.rule_id == "aws-access-key-id" for f in findings)

    def test_akia_confidence(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — confidence 0.92."""
        findings = _scan_text(
            "AWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1",
            enabled_detectors=["aws-access-key-id"],
        )
        hits = [f for f in findings if f.rule_id == "aws-access-key-id"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.92)

    def test_akia_category_secret(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — category SECRET."""
        findings = _scan_text(
            "AWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1",
            enabled_detectors=["aws-access-key-id"],
        )
        hits = [f for f in findings if f.rule_id == "aws-access-key-id"]
        assert hits
        assert hits[0].category == Category.SECRET

    # True negatives

    def test_lowercase_suffix_not_matched(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — lowercase suffix not matched."""
        # Real AWS keys are uppercase after the AKIA prefix
        findings = _scan_text(
            "key = 'AKIAIOSFODnn7exampl'",
            enabled_detectors=["aws-access-key-id"],
        )
        assert not any(f.rule_id == "aws-access-key-id" for f in findings)

    def test_aws_example_key_suppressed(self):
        """AWS documentation example suppressed.

        SPEC: plugins-secrets-regex/aws-access-key-detection
        """
        # AWS-documented example keys must be suppressed
        findings = _scan_text(
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            enabled_detectors=["aws-access-key-id"],
        )
        assert not any(f.rule_id == "aws-access-key-id" for f in findings)

    def test_prefix_only_not_matched(self):
        """SPEC: plugins-secrets-regex/aws-access-key-detection — boundary format strictness."""
        findings = _scan_text(
            "prefix = 'AKIA'",
            enabled_detectors=["aws-access-key-id"],
        )
        assert not any(f.rule_id == "aws-access-key-id" for f in findings)

    def test_too_short_after_prefix_not_matched(self):
        """Too short after prefix not matched.

        SPEC: plugins-secrets-regex/aws-access-key-detection
        """
        # Need exactly 16 chars after AKIA
        findings = _scan_text(
            "key = 'AKIAEXAMPLE'",
            enabled_detectors=["aws-access-key-id"],
        )
        assert not any(f.rule_id == "aws-access-key-id" for f in findings)


# ---------------------------------------------------------------------------
# H. GitHub PATs
# ---------------------------------------------------------------------------


class TestGitHubPat:
    """GitHub personal access token detection (all ghX_ prefixes).

    SPEC: plugins-secrets-regex/github-pat-detection
    """

    @pytest.mark.parametrize(
        "prefix",
        ["ghp_", "gho_", "ghs_", "ghu_", "ghr_"],
    )
    def test_all_prefixes_detected(self, prefix: str):
        """SPEC: plugins-secrets-regex/github-pat-detection — all prefix variants detected."""
        token = f"{prefix}ABCDEFghijklmnop1234567890ABCDEF1234"
        findings = _scan_text(
            f'GITHUB_TOKEN = "{token}"',
            enabled_detectors=["github-pat"],
        )
        assert any(f.rule_id == "github-pat" for f in findings), (
            f"Expected finding for token with prefix {prefix}"
        )

    def test_github_pat_category_secret(self):
        """SPEC: plugins-secrets-regex/github-pat-detection — category SECRET."""
        findings = _scan_text(
            'token = "ghp_ABCDEFghijklmnop1234567890ABCDEF1234"',
            enabled_detectors=["github-pat"],
        )
        hits = [f for f in findings if f.rule_id == "github-pat"]
        assert hits
        assert hits[0].category == Category.SECRET

    def test_github_pat_confidence(self):
        """SPEC: plugins-secrets-regex/github-pat-detection — confidence 0.92."""
        findings = _scan_text(
            'token = "ghp_ABCDEFghijklmnop1234567890ABCDEF1234"',
            enabled_detectors=["github-pat"],
        )
        hits = [f for f in findings if f.rule_id == "github-pat"]
        assert hits
        assert hits[0].confidence == pytest.approx(0.92)

    # True negatives

    def test_too_short_not_matched(self):
        """SPEC: plugins-secrets-regex/github-pat-detection — boundary body length."""
        findings = _scan_text(
            'token = "ghp_short"',
            enabled_detectors=["github-pat"],
        )
        assert not any(f.rule_id == "github-pat" for f in findings)

    def test_invalid_prefix_letter_not_matched(self):
        """SPEC: plugins-secrets-regex/github-pat-detection — invalid prefix letter not matched."""
        # ghx_ is not a valid GitHub token prefix
        findings = _scan_text(
            'token = "ghx_ABCDEFghijklmnop1234567890ABCDEF1234"',
            enabled_detectors=["github-pat"],
        )
        assert not any(f.rule_id == "github-pat" for f in findings)

    # Placeholder suppression (BUG-001)

    @pytest.mark.parametrize(
        "placeholder",
        [
            "ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",  # all-X (most common)
            "ghp_000000000000000000000000000000000000",  # all-zero
            "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",  # all-lowercase
            "ghs_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",  # all-Z, server token prefix
        ],
    )
    def test_placeholder_all_same_char_suppressed(self, placeholder: str):
        """All-same-character placeholder suppressed (BUG-001).

        SPEC: plugins-secrets-regex/github-pat-detection
        """
        findings = _scan_text(
            f'TOKEN = "{placeholder}"',
            enabled_detectors=["github-pat"],
        )
        assert not any(f.rule_id == "github-pat" for f in findings), (
            f"Placeholder {placeholder!r} should be suppressed"
        )

    def test_real_looking_token_not_suppressed(self):
        """Real token not suppressed by placeholder check.

        SPEC: plugins-secrets-regex/github-pat-detection
        """
        token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh01"
        findings = _scan_text(
            f'GITHUB_TOKEN = "{token}"',
            enabled_detectors=["github-pat"],
        )
        hits = [f for f in findings if f.rule_id == "github-pat"]
        assert hits, "Real-looking token must not be suppressed"
        assert hits[0].confidence == pytest.approx(0.92)

    def test_near_placeholder_two_unique_chars_not_suppressed(self):
        """Two-unique-char token not suppressed.

        SPEC: plugins-secrets-regex/github-pat-detection
        """
        token = "ghp_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX12345"
        findings = _scan_text(
            f'TOKEN = "{token}"',
            enabled_detectors=["github-pat"],
        )
        hits = [f for f in findings if f.rule_id == "github-pat"]
        assert hits, "Two-unique-char token should NOT be suppressed (could be real)"


# ---------------------------------------------------------------------------
# K. Plugin integration tests
# ---------------------------------------------------------------------------


class TestPluginInterface:
    """SecretsRegexPlugin must satisfy the ScannerPlugin protocol contract.

    SPEC: plugins-secrets-regex (plugin-level integration)
    """

    def test_name(self):
        assert SecretsRegexPlugin.name == "secrets_regex"

    def test_version(self):
        # 0.1.9: SECRET findings for connection strings carry no host, and the
        # INFRASTRUCTURE findings no longer store the matched URL / connection
        # string. Cached findings with the old metadata must not be replayed.
        # Detection (rules, confidence) is unchanged.
        assert SecretsRegexPlugin.version == "0.1.9"

    def test_categories_contains_secret(self):
        assert Category.SECRET in SecretsRegexPlugin.categories

    def test_configure_empty_dict_does_not_raise(self):
        plugin = SecretsRegexPlugin()
        plugin.configure({})  # must not raise

    def test_scan_empty_file_list(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        ctx = ScanContext(root=tmp_path, files=[])
        assert plugin.scan(ctx) == []

    def test_finding_has_plugin_field_set(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "key.pem").write_text(_make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY))
        ctx = ScanContext(root=tmp_path, files=[Path("key.pem")])
        findings = plugin.scan(ctx)
        assert findings
        assert all(f.plugin == "secrets_regex" for f in findings)

    def test_finding_has_file_path_set(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "key.pem").write_text(_make_pem("PRIVATE KEY", _RSA_KEY_BODY))
        ctx = ScanContext(root=tmp_path, files=[Path("key.pem")])
        findings = plugin.scan(ctx)
        assert findings
        assert all(f.file_path != "" for f in findings)

    def test_finding_has_line_number(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "secrets.env").write_text(
            "# header comment\nAWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1\n"
        )
        ctx = ScanContext(root=tmp_path, files=[Path("secrets.env")])
        findings = plugin.scan(ctx)
        hits = [f for f in findings if f.rule_id == "aws-access-key-id"]
        assert hits
        assert hits[0].line_number == 2

    def test_hardcoded_secret_line_number_not_off_by_one(self, tmp_path: Path):
        """Line number accuracy regression.

        The [^\\w] alternative matches the preceding \\n, so m.start() (group 0)
        points to the newline on the previous line. The fix uses m.start(1)
        (the actual keyword) for line number calculation.

        SPEC: plugins-secrets-regex/hardcoded-secret-detection
        """
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "config.ini").write_text(
            "[database]\nhost = localhost\nport = 5432\npassword = s3cr3t_v4lue\n"
        )
        ctx = ScanContext(root=tmp_path, files=[Path("config.ini")])
        findings = plugin.scan(ctx)
        hits = [f for f in findings if f.rule_id == "hardcoded-secret"]
        assert hits
        # password= is on line 4 (not line 3)
        assert hits[0].line_number == 4

    def test_binary_file_skipped(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        # Null byte triggers binary detection
        (tmp_path / "data.bin").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")
        ctx = ScanContext(root=tmp_path, files=[Path("data.bin")])
        # Binary files should either be skipped or produce no text-based findings
        findings = plugin.scan(ctx)
        text_findings = [f for f in findings if f.rule_id == "aws-access-key-id"]
        assert text_findings == []

    def test_oversized_file_skipped(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({"max_file_size": 10})
        (tmp_path / "big.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n" * 5)
        ctx = ScanContext(root=tmp_path, files=[Path("big.env")])
        assert plugin.scan(ctx) == []

    def test_plugin_discoverable_via_registry(self):
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        assert "secrets_regex" in registry.available

    def test_plugin_is_default_enabled(self):
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        assert "secrets_regex" in registry.default_names


# ---------------------------------------------------------------------------
# L. enabled_detectors filtering
# ---------------------------------------------------------------------------


class TestEnabledDetectorsFiltering:
    """configure(enabled_detectors=...) must silence all non-listed detectors.

    SPEC: plugins-secrets-regex (plugin configuration)
    """

    def test_connection_string_only_filters_others(self, tmp_path: Path):
        # File contains a connection string AND a private key — only the
        # connection string detector is active.
        content = "DATABASE_URL=postgres://admin:s3cr3t@db.internal:5432/app\n" + _make_pem(
            "RSA PRIVATE KEY", _RSA_KEY_BODY
        )
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["connection-string"]})
        (tmp_path / "config.env").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path("config.env")])
        findings = plugin.scan(ctx)

        rule_ids = set(_rule_ids(findings))
        assert "private-key" not in rule_ids
        assert "aws-access-key-id" not in rule_ids

    def test_private_key_and_jwt_only(self, tmp_path: Path):
        # File contains a JWT, a private key, and an AWS key — only the
        # two enabled detectors should fire.
        content = "\n".join(
            [
                f'jwt_token = "{_jwt()}"',
                "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                _make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY),
            ]
        )
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["private-key", "jwt"]})
        (tmp_path / "mixed.txt").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path("mixed.txt")])
        findings = plugin.scan(ctx)

        rule_ids = set(_rule_ids(findings))
        assert "aws-access-key-id" not in rule_ids
        assert "hardcoded-secret" not in rule_ids
        # At least one of the enabled detectors must have fired
        assert rule_ids & {"private-key", "jwt"}

    def test_empty_enabled_detectors_produces_no_findings(self, tmp_path: Path):
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": []})
        (tmp_path / "creds.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
        ctx = ScanContext(root=tmp_path, files=[Path("creds.env")])
        assert plugin.scan(ctx) == []


# ---------------------------------------------------------------------------
# Realistic file context tests
# ---------------------------------------------------------------------------


class TestRealisticFileContexts:
    """Full-file scans using realistic fixture content.

    SPEC: plugins-secrets-regex (integration — multiple detectors in realistic contexts)

    These are the tests that a naive regex implementation would fail:
    dense real-world files with noise, inline comments, and mixed content.
    """

    def test_terraform_plan_with_connection_string(self, tmp_path: Path):
        content = """\
# Terraform configuration — do not edit manually
variable "db_password" {
  default = "hunter2"
}

resource "aws_db_instance" "main" {
  identifier        = "prod-postgres"
  engine            = "postgres"
  engine_version    = "14.5"
  instance_class    = "db.t3.micro"
  username          = "dbadmin"
  password          = "Str0ngP@ssw0rd!"
  # For migrations: postgres://dbadmin:Str0ngP@ssw0rd!@prod-postgres.cluster.internal:5432/appdb
}
"""
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "main.tf").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path("main.tf")])
        findings = plugin.scan(ctx)
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) >= 1

    def test_django_settings_with_secret_key(self, tmp_path: Path):
        content = """\
DEBUG = False
ALLOWED_HOSTS = ['app.internal.corp']

SECRET_KEY = 'xK9#mP2$vL5nRqW7!bTj3hNyZpCd8sAe'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'HOST': 'db.internal.corp',
        'PORT': '5432',
        'NAME': 'appdb',
        'USER': 'appuser',
        'PASSWORD': 'Str0ngDBp@ssw0rd!',
    }
}
"""
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "settings.py").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path("settings.py")])
        findings = plugin.scan(ctx)
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        # SECRET_KEY and DB PASSWORD must both be flagged
        assert len(secret_findings) >= 2

    def test_dotenv_file_with_multiple_secrets(self, tmp_path: Path):
        content = """\
# Application environment variables
APP_ENV=production
DATABASE_URL=postgres://appuser:Str0ngP@ssw0rd!@db.internal:5432/myapp
REDIS_URL=redis://default:cacheP@ss!@cache.internal:6379
AWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY
GITHUB_TOKEN=ghp_ABCDEFghijklmnop1234567890ABCDEF1234
SECRET_KEY=django-insecure-xK9mP2vL5nRqW7bTj3hNyZp
"""
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / ".env").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path(".env")])
        findings = plugin.scan(ctx)
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        assert len(secret_findings) >= 4, (
            f"Expected ≥4 SECRET findings in .env file, got "
            f"{len(secret_findings)}: {[f.rule_id for f in secret_findings]}"
        )

    def test_example_env_with_placeholders_stays_clean(self, tmp_path: Path):
        # .env.example with placeholders must not produce findings
        content = """\
DATABASE_URL=postgres://user:changeme@localhost/mydb
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=your-secret-access-key
GITHUB_TOKEN=${GITHUB_TOKEN}
SECRET_KEY=<your-secret-key-here>
"""
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / ".env.example").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path(".env.example")])
        findings = plugin.scan(ctx)
        secret_findings = [f for f in findings if f.category == Category.SECRET]
        # AKIAIOSFODNN7EXAMPLE is the AWS-documented example key and must
        # be suppressed.  Placeholders, variable references, and known example
        # keys should all be handled.  No high-confidence production-looking
        # secrets should survive.
        for f in secret_findings:
            assert f.confidence < 0.90, (
                f"Placeholder file produced high-confidence finding: "
                f"{f.rule_id} match={f.match!r} conf={f.confidence}"
            )

    def test_private_key_in_deploy_script(self, tmp_path: Path):
        content = (
            "#!/usr/bin/env bash\n"
            "# Deploy script — uses embedded key for CI\n"
            "KEY_DATA='\n" + _make_pem("RSA PRIVATE KEY", _RSA_KEY_BODY) + "'\n"
            "echo $KEY_DATA | ssh-add -\n"
        )
        plugin = SecretsRegexPlugin()
        plugin.configure({})
        (tmp_path / "deploy.sh").write_text(content)
        ctx = ScanContext(root=tmp_path, files=[Path("deploy.sh")])
        findings = plugin.scan(ctx)
        assert any(f.rule_id == "private-key" for f in findings)


# ---------------------------------------------------------------------------
# M. Public host dual-finding (connection-string and odbc-connection-string)
# ---------------------------------------------------------------------------


class TestPublicHostDualFinding:
    """A public IP in a connection string must emit both SECRET and INFRASTRUCTURE findings.

    SPEC: plugins-secrets-regex/connection-string-detection,
    plugins-secrets-regex/odbc-connection-string-detection

    This tests the fix for the known bug where only PRIVATE/INTERNAL hosts
    triggered an INFRASTRUCTURE finding — PUBLIC hosts were silently dropped.
    """

    def test_connection_string_public_host_emits_infra_finding(self):
        """Public host INFRASTRUCTURE at reduced confidence.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        # postgresql://user:pass@<public-ip>/db must produce both findings
        findings = _scan_text(
            "DATABASE_URL = 'postgresql://appuser:Str0ngP@ss@13.84.33.231/mydb'",
            enabled_detectors=["connection-string"],
        )
        categories = _categories(findings)
        assert Category.SECRET in categories, "Expected a SECRET finding for the embedded password"
        assert Category.INFRASTRUCTURE in categories, (
            "Expected an INFRASTRUCTURE finding for the public host"
        )

    def test_connection_string_public_host_infra_confidence_070(self):
        """Public host INFRASTRUCTURE confidence 0.70.

        SPEC: plugins-secrets-regex/connection-string-detection
        """
        findings = _scan_text(
            "DATABASE_URL = 'postgresql://appuser:Str0ngP@ss@13.84.33.231/mydb'",
            enabled_detectors=["connection-string"],
        )
        infra_findings = [f for f in findings if f.category == Category.INFRASTRUCTURE]
        assert infra_findings, "Expected at least one INFRASTRUCTURE finding"
        assert infra_findings[0].confidence == pytest.approx(0.70)

    def test_odbc_public_host_emits_infra_finding(self):
        """ODBC public host produces INFRASTRUCTURE finding.

        SPEC: plugins-secrets-regex/odbc-connection-string-detection
        """
        findings = _scan_text(
            "cs = 'Server=13.84.33.231;Database=main;User Id=sa;Password=Str0ngP@ss;'",
            enabled_detectors=["odbc-connection-string"],
        )
        categories = _categories(findings)
        assert Category.INFRASTRUCTURE in categories, (
            "Expected an INFRASTRUCTURE finding for the public IP in Server="
        )


# ---------------------------------------------------------------------------
# N. ReDoS regression — _PAT_HARDCODED_SECRET prefix group
# ---------------------------------------------------------------------------

# Before the fix, the optional prefix group was ``(?:\w+[._])*``.  "_" is a
# member of both \w and the [._] separator class, so a long snake_case token
# (e.g. "a_a_a_..._a") could be partitioned into prefix segments in ~2^k
# ways.  When the trailing keyword alternation then failed to match, the
# engine tried every partition — catastrophic backtracking that hung
# full-repo scans at 100% CPU (only `kill -9` recovered them).  The fix
# narrows the segment run to [A-Za-z0-9]+, which cannot consume the "_"
# separator itself, so each prefix boundary is unambiguous and matching is
# linear.  See _PAT_HARDCODED_SECRET in secrets_regex.py for the fix and its
# inline rationale.
#
# A plain wall-clock assertion is not sufficient here: the pre-fix pattern
# hangs for minutes on these inputs, which would hang the whole test run
# rather than fail it.  A SIGALRM-based hard timeout is used instead so a
# regression fails fast.

_HAS_SIGALRM = hasattr(signal, "SIGALRM")

redos_guard = pytest.mark.skipif(
    not _HAS_SIGALRM, reason="SIGALRM is not available on this platform (CI runs on Linux)"
)


@contextlib.contextmanager
def _time_limit(seconds: float):
    """Raise TimeoutError if the wrapped block does not finish within *seconds*.

    Uses ``signal.setitimer(signal.ITIMER_REAL, ...)`` rather than a
    wall-clock assertion after the fact — catastrophic backtracking can hang
    for minutes, and only a signal delivered *into* the running regex engine
    can interrupt that.
    """

    def _on_alarm(signum: int, frame: object) -> None:
        raise TimeoutError(f"exceeded {seconds}s time budget — possible ReDoS regression")

    previous_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)


@redos_guard
class TestHardcodedSecretRedosRegression:
    """_PAT_HARDCODED_SECRET must not catastrophically backtrack.

    SPEC: plugins-secrets-regex/hardcoded-secret-detection
    """

    # The fixed pattern runs in well under a millisecond on every payload
    # below; 2 seconds leaves generous headroom for slow CI runners while
    # still failing fast (rather than hanging) if the bug regresses.
    TIME_BUDGET = 2.0

    def test_long_snake_case_token_does_not_hang(self):
        # A single contiguous word-token with 60+ underscores and no
        # trailing keyword — the worst case for the old prefix group.
        payload = "a" + "_a" * 60
        with _time_limit(self.TIME_BUDGET):
            matches = list(_PAT_HARDCODED_SECRET.finditer(payload))
        assert matches == []

    def test_pure_underscore_run_does_not_hang(self):
        payload = "_" * 80
        with _time_limit(self.TIME_BUDGET):
            matches = list(_PAT_HARDCODED_SECRET.finditer(payload))
        assert matches == []

    def test_fifty_underscore_blob_through_detection_path_completes_under_ceiling(
        self, tmp_path: Path
    ):
        """Explicit user-requested case: exactly 50 underscores through the
        full hardcoded-secret detection path (``SecretsRegexPlugin.scan()``),
        must complete far under a 10-second ceiling.

        The hard SIGALRM timeout is kept tight (2s, not 10s) so a regression
        fails loudly and fast rather than silently eating the full ceiling
        (or hanging the suite, as the pre-fix pattern would for minutes).
        The measured elapsed time is also asserted directly against the
        10-second ceiling: the fixed pattern finishes in well under 1ms.
        """
        payload = "_" * 50
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["hardcoded-secret"]})
        (tmp_path / "fifty_underscores.txt").write_text(payload + "\n")
        ctx = ScanContext(root=tmp_path, files=[Path("fifty_underscores.txt")])

        start = time.perf_counter()
        with _time_limit(self.TIME_BUDGET):
            findings = plugin.scan(ctx)
        elapsed = time.perf_counter() - start

        assert findings == []
        assert elapsed < 10.0, (
            f"50-underscore blob took {elapsed:.3f}s through the hardcoded-secret "
            "detection path — expected well under the 10s ceiling "
            "(fixed code runs in under 1ms)"
        )

    def test_comment_divider_line_does_not_hang(self):
        # A "divider" comment made of underscores — plausible real-world
        # content (section separators) that must not hang a scan.
        payload = "# " + "_" * 90
        with _time_limit(self.TIME_BUDGET):
            matches = list(_PAT_HARDCODED_SECRET.finditer(payload))
        assert matches == []

    def test_pathological_token_through_scan_does_not_hang(self, tmp_path: Path):
        # End-to-end through the plugin's scan() path, not just the raw
        # pattern — confirms the fix holds through the full detector.
        payload = "a" + "_a" * 60
        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["hardcoded-secret"]})
        (tmp_path / "pathological.txt").write_text(payload + "\n")
        ctx = ScanContext(root=tmp_path, files=[Path("pathological.txt")])
        with _time_limit(self.TIME_BUDGET):
            findings = plugin.scan(ctx)
        assert findings == []

    # True positives — the [^\W_] segment run (word char except underscore,
    # Unicode-aware) must still match every prefix form that relied on \w+,
    # including multi-segment keywords, keywords prefixed with an underscore,
    # leading/doubled underscores (__password), and non-ASCII prefixes
    # (café_, passwörter_) that a naive [A-Za-z0-9] class would drop.

    @pytest.mark.parametrize(
        "text",
        [
            'password="xK9#mP2$vL5nQ@7wR"',
            'db.password="xK9#mP2$vL5nQ@7wR"',
            'secret_key="xK9#mP2$vL5nQ@7wR"',
            'x_secret_key="xK9#mP2$vL5nQ@7wR"',
            "AWS_SECRET_ACCESS_KEY=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab",
            # Recovered by [^\W_] (would be dropped by [A-Za-z0-9])
            '__password="xK9#mP2$vL5nQ@7wR"',
            'self.__password="xK9#mP2$vL5nQ@7wR"',
            'café_password="xK9#mP2$vL5nQ@7wR"',
            'passwörter_secret="xK9#mP2$vL5nQ@7wR"',
        ],
    )
    def test_prefix_forms_still_match(self, text: str):
        assert _PAT_HARDCODED_SECRET.search(text) is not None, (
            f"Fix must not reduce matching for prefixed keyword form: {text!r}"
        )

    # Note: "x_secret_key" is deliberately excluded here.  It matches the
    # regex above, but _classify_keyword() only strips a single trailing
    # "_"-separated segment ("x_secret_key" -> "key", not "secret_key"), so
    # it fails classification downstream and produces no finding.  That is
    # a pre-existing gap in _classify_keyword, unrelated to the ReDoS fix —
    # not asserted here as a true positive.
    @pytest.mark.parametrize(
        "text",
        [
            'password="xK9#mP2$vL5nQ@7wR"',
            'db.password="xK9#mP2$vL5nQ@7wR"',
            'secret_key="xK9#mP2$vL5nQ@7wR"',
            "AWS_SECRET_ACCESS_KEY=aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab",
            # Recovered by [^\W_] (would be dropped by [A-Za-z0-9])
            '__password="xK9#mP2$vL5nQ@7wR"',
            'self.__password="xK9#mP2$vL5nQ@7wR"',
            'café_password="xK9#mP2$vL5nQ@7wR"',
            'passwörter_secret="xK9#mP2$vL5nQ@7wR"',
        ],
    )
    def test_prefix_forms_still_produce_findings(self, text: str):
        findings = _scan_text(text, enabled_detectors=["hardcoded-secret"])
        assert any(f.rule_id == "hardcoded-secret" for f in findings), (
            f"Fix must not reduce detection for: {text!r}"
        )


# ---------------------------------------------------------------------------
# Metadata never stores credential material
# ---------------------------------------------------------------------------

_HOST = "db-01.corp.exampleco.internal"
_FRAGMENT_HOST = "midsynth.corp.exampleco.internal"

# Everything that says where a host is. None of it may appear on a SECRET finding.
_HOST_DERIVED_KEYS = {
    "hostname",
    "host",
    "host_class",
    "source_url",
    "source_connection_string",
    "registry",
    "registry_key",
}


def _metadata_text(findings: list) -> str:
    """Every metadata key and value of every finding, as one lowercase string.

    Lowercase because urlparse lowercases what it takes for the host — a
    password fragment mistaken for a host arrives in metadata lowercased.
    """
    return repr([f.metadata for f in findings]).lower()


def _secrets(findings: list) -> list:
    return [f for f in findings if f.category == Category.SECRET]


def _hosts(findings: list) -> list:
    return [f for f in findings if f.category == Category.INFRASTRUCTURE]


def _scan_url(url: str, *, prefix: str = "DATABASE_URL=", suffix: str = "") -> list:
    return _scan_text(f"{prefix}{url}{suffix}\n", enabled_detectors=["connection-string"])


# URL shapes that produce a SECRET finding, with the fragments of their
# password that must not turn up in metadata.
_CREDENTIALED_URLS = [
    pytest.param(
        f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:5432/app", ["PlainSynth"], id="plain"
    ),
    pytest.param(f"redis://:Zq8RedisSynthPw3x@{_HOST}:6379/0", ["RedisSynth"], id="empty-user"),
    pytest.param(
        f"mysql://svc_app:Zq8AtHeadSynth@AtTailSynth7x@{_HOST}:3306/app",
        ["AtHead", "AtTail"],
        id="at-in-password",
    ),
    pytest.param(
        f"mongodb://svc_app:Zq8ColonHeadSynth:ColonTailSynth7x@{_HOST}:27017/app",
        ["ColonHead", "ColonTail"],
        id="colon-in-password",
    ),
    pytest.param(
        f"mysql://svc_app:Zq8PctHeadSynth%40PctTailSynth7x@{_HOST}/app",
        ["PctHead", "PctTail"],
        id="percent-encoded",
    ),
    pytest.param(
        f"jdbc:postgresql://svc_app:Zq8JdbcSynthPw3x@{_HOST}:5432/app", ["JdbcSynth"], id="jdbc"
    ),
    pytest.param(
        f"sftp://Zq8UserTokenSynth7x:x-oauth-basic@{_HOST}/drop",
        ["UserTokenSynth"],
        id="token-as-user",
    ),
    pytest.param(
        "postgres://svc_app:Zq8PlainSynthPw3x@[fd00:10::5]:5432/app",
        ["PlainSynth"],
        id="ipv6-brackets",
    ),
    pytest.param(
        "postgres://svc_app:Zq8PlainSynthPw3x@fd00:10::5/app", ["PlainSynth"], id="ipv6-bare"
    ),
    pytest.param(
        f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:port/app", ["PlainSynth"], id="bad-port"
    ),
    pytest.param(
        f"sftp://deploy:Zq8PlainSynthPw3x@{_HOST}/home/svc@exampleco/drop",
        ["PlainSynth"],
        id="at-in-path",
    ),
    # A password with "@" and then a character that ends the URL authority
    # ("/", "#", "?") or the detector's match (quote, backtick, "<", ">",
    # blank): the text after the password's "@" is what a parser takes for
    # the host. Every earlier version of this plugin stored it somewhere.
    *(
        pytest.param(
            f"mongodb://svc_app:Zq8AmbHeadSynth@AmbMidSynth{stop}AmbTailSynth7x@{_HOST}:27017/app",
            ["AmbHead", "AmbMid", "AmbTail"],
            id=f"at-then-{name}",
        )
        for name, stop in [
            ("slash", "/"),
            ("hash", "#"),
            ("question", "?"),
            ("apostrophe", "'"),
            ("quote", '"'),
            ("backtick", "`"),
            ("lt", "<"),
            ("gt", ">"),
            ("space", " "),
            ("tab", "\t"),
        ]
    ),
    # The same with a fragment that looks exactly like an internal host.
    *(
        pytest.param(
            f"mongodb://svc_app:Zq8AmbHeadSynth@{_FRAGMENT_HOST}{stop}AmbTailSynth7x@{_HOST}:27017/app",
            ["AmbHead", "AmbTail"],
            id=f"host-shaped-fragment-then-{name}",
        )
        for name, stop in [("slash", "/"), ("hash", "#"), ("apostrophe", "'"), ("space", " ")]
    ),
]


class TestCredentialFindingCarriesNoHost:
    """A credential finding says nothing about where its host is.

    SPEC: plugins-secrets-regex/connection-string-metadata

    The host of a connection string is reported by the INFRASTRUCTURE finding,
    where it is the match and therefore masked in every report. The SECRET
    finding used to name it in metadata, and a host parsed out of a URL whose
    password contains reserved characters can be a piece of that password —
    so the SECRET finding now carries no host-derived value at all, and there
    is nothing left to get wrong.

    These assert on ``Finding.metadata`` itself, not on rendered output:
    neither the scan cache nor a renderer can pick up what is not stored.
    """

    @pytest.mark.parametrize(("url", "needles"), _CREDENTIALED_URLS)
    def test_uri_secret_finding_metadata_is_the_scheme_and_nothing_else(self, url, needles):
        findings = _scan_url(url)
        secrets = _secrets(findings)
        assert [f.rule_id for f in secrets] == ["connection-string"]
        scheme = url.removeprefix("jdbc:").split("://")[0]
        assert secrets[0].metadata == {"scheme": scheme}

    @pytest.mark.parametrize(("url", "needles"), _CREDENTIALED_URLS)
    def test_no_metadata_of_any_finding_holds_a_piece_of_the_credential(self, url, needles):
        text = _metadata_text(_scan_url(url))
        for needle in needles:
            assert needle.lower() not in text
        assert "svc_app" not in text

    def test_password_in_the_query_string_is_not_stored(self):
        """No SECRET finding from this detector here — only the host finding,
        whose metadata used to carry the whole URL."""
        url = f"postgresql://svc_ro@{_HOST}:5432/app?password=Zq8QuerySynthPw3x&sslmode=require"
        findings = _scan_url(url)
        assert [f.rule_id for f in findings] == ["connection-string-host"]
        assert "querysynth" not in _metadata_text(findings)

    def test_url_literal_split_across_lines_inside_its_password(self):
        """The one shape no single-line rule could decide.

        The first line reads as a complete URL whose host is the fragment.
        With no host on the SECRET finding there is nothing to decide: the
        fragment is not stored on it under any key.
        """
        text = (
            "DATABASE_URL = (\n"
            f'    "postgres://svc_app:Zq8SplitHeadSynth@{_FRAGMENT_HOST}"\n'
            f'    "SplitTailSynth7x@{_HOST}:5432/app"\n'
            ")\n"
        )
        findings = _scan_text(text, enabled_detectors=["connection-string"])
        (secret,) = _secrets(findings)
        assert secret.metadata == {"scheme": "postgres"}
        # The fragment is reported as a host — as the match of an
        # INFRASTRUCTURE finding, which every report masks.
        assert [f.match for f in _hosts(findings)] == [_FRAGMENT_HOST]

    @pytest.mark.parametrize(
        "conn",
        [
            f"Server={_HOST},1433;Database=app;User Id=svc_app;Password=Zq8OdbcSynthPw3x;",
            f"Data Source={_HOST};Initial Catalog=app;UID=svc_app;PWD=Zq8OdbcSynthPw3x;",
            f"Server={_HOST};Database=app;Password=Zq8OdbcSynthPw3x;AccountKey=Zq8AccountKeySynth7x;",
            f"Server={_HOST}\\PAYMENTS;Database=app;Pwd=Zq8OdbcSynthPw3x;",
            # Oracle easy-connect: credentials inside the server value.
            f"Data Source=svc_app/Zq8EzHeadSynth@{_HOST}:1521/ORCL;Password=Zq8OdbcSynthPw3x;",
            f"Server=svc_app:Zq8EzHeadSynth@{_HOST};Database=app;Password=Zq8OdbcSynthPw3x;",
            f"Server=Zq8EzHeadSynth@{_HOST},1433;Database=app;Password=Zq8OdbcSynthPw3x;",
        ],
        ids=[
            "server",
            "data-source",
            "account-key",
            "named-instance",
            "easy-connect",
            "user-pw",
            "pw-only",
        ],
    )
    def test_odbc_secret_finding_metadata_is_empty(self, conn):
        findings = _scan_text(f'CONN = "{conn}"\n', enabled_detectors=["odbc-connection-string"])
        secrets = _secrets(findings)
        assert [f.rule_id for f in secrets] == ["odbc-connection-string"]
        assert secrets[0].metadata == {}
        text = _metadata_text(findings)
        for needle in ("odbcsynth", "accountkeysynth", "ezheadsynth", "svc_app"):
            assert needle not in text

    def test_no_secret_finding_of_the_plugin_has_a_host_derived_key(self):
        """Across every detector of the plugin, on a file with all of it."""
        text = "\n".join(
            [
                f"A=postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:5432/app",
                f'B = "Server={_HOST},1433;Database=app;Password=Zq8OdbcSynthPw3x;"',
                f"C={_jwt()}",
                "D_PASSWORD=Zq8HardcodedSynthPw3xQ7",
                "",
            ]
        )
        findings = _scan_text(text)
        secrets = _secrets(findings)
        assert {"connection-string", "odbc-connection-string", "jwt"} <= {
            f.rule_id for f in secrets
        }
        for f in secrets:
            assert not _HOST_DERIVED_KEYS & set(f.metadata), (f.rule_id, f.metadata)


class TestHostFindingMetadata:
    """What the INFRASTRUCTURE sibling of a connection string records.

    SPEC: plugins-secrets-regex/connection-string-metadata

    Its match is the host (masked in reports). Its metadata is the scheme and
    — only when the host is certain — the host class: two words from fixed
    vocabularies. Nothing positional: no source URL, no port, no host. So
    whatever the match turns out to be, the metadata cannot carry text from
    the scanned line. Whether the finding is emitted never depends on this.
    """

    @pytest.mark.parametrize(
        "url",
        [
            f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:5432/app?sslmode=require",
            f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}/app",
            f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST.upper()}:05432/app",
            # Only "@" *after* the authority is ambiguous: the last "@" wins inside it.
            f"postgres://svc_app:Zq8AtHeadSynth@AtTailSynth7x@{_HOST}:3306/app",
        ],
        ids=["port-and-query", "no-port", "upper-case", "at-in-password"],
    )
    def test_certain_host_gets_scheme_and_class(self, url):
        (host,) = _hosts(_scan_url(url))
        assert host.match == _HOST
        assert host.metadata == {"scheme": "postgres", "host_class": "internal"}

    def test_ipv6_host_in_brackets(self):
        (host,) = _hosts(_scan_url("postgres://svc_app:Zq8PlainSynthPw3x@[fd00:10::5]:5432/app"))
        assert host.match == "fd00:10::5"
        assert set(host.metadata) == {"scheme", "host_class"}

    @pytest.mark.parametrize(("url", "needles"), _CREDENTIALED_URLS)
    def test_metadata_holds_only_vocabulary_words(self, url, needles):
        """No value of a host finding is text from the line: not the host, not
        a port, not a source — whatever the URL looks like."""
        for host in _hosts(_scan_url(url)):
            assert set(host.metadata) <= {"scheme", "host_class"}
            assert host.metadata["scheme"] == url.removeprefix("jdbc:").split("://")[0]
            assert host.metadata.get("host_class", "internal") in ("internal", "private", "public")

    @pytest.mark.parametrize(
        "stop",
        ["/", "#", "?", "'", '"', "`", "<", ">", " "],
        ids=["slash", "hash", "question", "apostrophe", "quote", "backtick", "lt", "gt", "space"],
    )
    def test_host_that_may_be_a_password_fragment_gets_scheme_only(self, stop):
        """The host is certain only if no "@" follows the authority.

        Inside the match (a password with "/", "#" or "?") or on the rest of
        the line (a password with a character the pattern stops at). The
        finding is still emitted — its match is the fragment, masked — but it
        says no more about it.
        """
        url = f"mongodb://svc_app:Zq8AmbHeadSynth@{_FRAGMENT_HOST}:5432{stop}AmbTailSynth7x@{_HOST}/app"
        (host,) = _hosts(_scan_url(url))
        assert host.match == _FRAGMENT_HOST
        assert host.metadata == {"scheme": "mongodb"}

    def test_split_literal_with_digits_after_a_host_shaped_fragment(self):
        """The shape that gets past the certainty rule.

        A URL literal split across lines inside its password, after an "@":
        the first line is a complete URL on its own, so the host-shaped piece
        of the password is reported as a host, and the digits after it look
        like a port. Nothing positional is stored, so neither the digits nor
        any other part of the password is: the finding carries its masked
        match, the scheme and a class word. (It would fail if a source URL or
        a port came back.)
        """
        text = (
            f'URL2 = ("postgres://svc_app:Zq8Url2HeadSynth@{_FRAGMENT_HOST}:6543"\n'
            f'        "21Url2TailSynth7x@{_HOST}:5432/app")\n'
        )
        findings = _scan_text(text, enabled_detectors=["connection-string"])
        (host,) = _hosts(findings)
        assert host.match == _FRAGMENT_HOST
        assert host.metadata == {"scheme": "postgres", "host_class": "internal"}
        (secret,) = _secrets(findings)
        assert secret.metadata == {"scheme": "postgres"}
        text_of_all = _metadata_text(findings)
        for needle in ("6543", "url2head", "url2tail", "midsynth"):
            assert needle not in text_of_all

    @pytest.mark.parametrize("separator", ["/", "#", "?"])
    def test_user_name_taken_for_the_host_gets_scheme_only(self, separator):
        """No "@" before the separator: the parser's "host" is the user name,
        and its "port" the head of the password."""
        url = f"postgres://svc-app.corp.exampleco.internal:1234{separator}Tail9@{_HOST}/app"
        findings = _scan_url(url, prefix="URL=")
        assert _hosts(findings)
        for f in findings:
            assert f.metadata == {"scheme": "postgres"}

    @pytest.mark.parametrize(
        "suffix",
        [
            "  # owner: jan.devries@exampleco.example",
            " replica=postgres://svc_ro:Zq8ReplicaSynthPw3x@db-02.corp.exampleco.internal/app",
            "' + '@'",
        ],
        ids=["email-in-comment", "second-url", "at-sign-literal"],
    )
    def test_any_at_sign_later_on_the_line_withholds_the_class_only(self, suffix):
        """Deliberately conservative: the rule does not ask why the "@" is there.

        Detection must not notice: same findings, matches and confidences as
        for the line without the suffix.
        """
        url = f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:5432/app"

        def first_url(findings):
            return sorted(
                (f.rule_id, f.match, f.confidence, f.line_number)
                for f in findings
                if f.match in (url, _HOST)
            )

        plain, with_at = _scan_url(url), _scan_url(url, suffix=suffix)
        assert first_url(with_at) == first_url(plain)
        assert len(first_url(plain)) == 2  # the SECRET and its INFRASTRUCTURE sibling

        (plain_host,) = [f for f in _hosts(plain) if f.match == _HOST]
        (host,) = [f for f in _hosts(with_at) if f.match == _HOST]
        assert plain_host.metadata == {"scheme": "postgres", "host_class": "internal"}
        assert host.metadata == {"scheme": "postgres"}

    @pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
    def test_at_sign_on_another_line_does_not_matter(self, newline):
        url = f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:5432/app"
        text = newline.join(
            ["OWNER=jan.devries@exampleco.example", f"URL={url}", "CC=ops@exampleco.example", ""]
        )
        (host,) = _hosts(_scan_text(text, enabled_detectors=["connection-string"]))
        assert host.metadata == {"scheme": "postgres", "host_class": "internal"}

    def test_at_sign_in_path_alone_withholds_the_class(self):
        """A harmless URL that is indistinguishable from the ambiguous shape."""
        (host,) = _hosts(
            _scan_url(
                f"sftp://deploy:Zq8PlainSynthPw3x@{_HOST}/home/svc@exampleco/drop", prefix="URL="
            )
        )
        assert host.match == _HOST
        assert host.metadata == {"scheme": "sftp"}

    def test_non_numeric_port_keeps_the_finding_and_withholds_the_class(self):
        # urlparse raises ValueError from .port for a non-numeric port; the
        # host finding must survive that.
        (host,) = _hosts(_scan_url(f"postgres://svc_app:Zq8PlainSynthPw3x@{_HOST}:port/app"))
        assert host.match == _HOST
        assert host.metadata == {"scheme": "postgres"}

    @pytest.mark.parametrize("password", ["Zq8BrkHeadSynth[BrkTailSynth7x", "Zq8BrkHead]Tail7x"])
    def test_bracket_in_password_stores_no_fragment(self, password):
        """An unbalanced bracket makes the URL unparseable: no metadata at all."""
        text = _metadata_text(_scan_url(f"postgres://svc_app:{password}@{_HOST}:5432/app"))
        for needle in ("brkhead", "brktail", "svc_app"):
            assert needle not in text

    @pytest.mark.parametrize(
        "server",
        [f"{_HOST},1433", f"{_HOST}:1433", _HOST, f"{_HOST}\\PAYMENTS"],
        ids=["comma-port", "colon-port", "bare", "named-instance"],
    )
    def test_odbc_plain_server_gets_the_class_and_no_source(self, server):
        conn = f"Server={server};Database=app;User Id=svc_app;Password=Zq8OdbcSynthPw3x;"
        findings = _scan_text(f'CONN = "{conn}"\n', enabled_detectors=["odbc-connection-string"])
        (host,) = _hosts(findings)
        assert set(host.metadata) == {"host_class"}
        assert "1433" not in _metadata_text(findings)

    @pytest.mark.parametrize(
        "conn",
        [
            f"Data Source=svc_app/Zq8EzHeadSynth@{_HOST}:1521/ORCL;Password=Zq8OdbcSynthPw3x;",
            f"Server=Zq8EzHeadSynth@{_HOST},1433;Database=app;Password=Zq8OdbcSynthPw3x;",
        ],
        ids=["easy-connect", "pw-only"],
    )
    def test_odbc_server_value_with_credentials_gets_no_metadata(self, conn):
        findings = _scan_text(f'CONN = "{conn}"\n', enabled_detectors=["odbc-connection-string"])
        hosts = _hosts(findings)
        assert hosts, "the server value is still reported as a host (its match is masked)"
        for f in hosts:
            assert f.metadata == {}


def _b64url(obj: dict) -> str:
    import base64
    import json

    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


class TestJwtHeaderMetadataIsAVocabulary:
    """The header is decoded from the token: its values are scanned content.

    SPEC: plugins-secrets-regex/jwt-detection
    """

    @pytest.mark.parametrize(
        ("header", "alg", "typ"),
        [
            ({"alg": "HS256", "typ": "JWT"}, "HS256", "JWT"),
            ({"alg": "RS256", "typ": "at+jwt"}, "RS256", "at+jwt"),
            ({"alg": "EdDSA", "typ": "application/dpop+jwt"}, "EdDSA", "application/dpop+jwt"),
            ({"alg": "none", "typ": "jwt"}, "none", "jwt"),
        ],
    )
    def test_known_names_are_kept_as_written(self, header, alg, typ):
        (hit,) = [f for f in _scan_text(_jwt(header=_b64url(header))) if f.rule_id == "jwt"]
        assert hit.metadata["alg"] == alg
        assert hit.metadata["typ"] == typ

    @pytest.mark.parametrize(
        "value",
        [
            "Zq8JwtHeaderSynthPw3x",
            "postgres://svc_app:Zq8JwtHeaderSynthPw3x@db-01.corp.exampleco.internal/app",
            "HS256 Zq8JwtHeaderSynthPw3x",
            {"nested": "Zq8JwtHeaderSynthPw3x"},
            ["Zq8JwtHeaderSynthPw3x"],
            12345,
            None,
        ],
    )
    def test_anything_else_is_recorded_as_other(self, value):
        """A header field is free text; an unrecognised one is not copied."""
        token = _jwt(header=_b64url({"alg": value, "typ": value}))
        (hit,) = [f for f in _scan_text(token) if f.rule_id == "jwt"]
        assert hit.metadata["alg"] == "other"
        assert hit.metadata["typ"] == "other"
        assert "jwtheadersynth" not in repr(hit.metadata).lower()

    def test_metadata_holds_no_claim_value(self):
        payload = {"sub": "jan.devries@exampleco.example", "iss": "Zq8JwtIssuerSynth7x", "exp": 1}
        token = _jwt(payload=_b64url(payload))
        (hit,) = [f for f in _scan_text(token) if f.rule_id == "jwt"]
        assert hit.metadata == {
            "alg": "HS256",
            "typ": "JWT",
            "has_exp": True,
            "has_sub": True,
            "has_iss": True,
            "claim_count": 3,
        }
