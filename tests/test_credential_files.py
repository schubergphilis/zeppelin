"""Tests for the credential_files plugin.

Spec: openspec/specs/plugins-credential-files/spec.md

Organised into:
  - Internal helper unit tests (_should_suppress_password, _parse_pgpass_line,
    _match_parser)
  - .pgpass parser tests
  - .docker/config.json parser tests
  - Plugin-level integration tests (interface, configuration, filename dispatch)

All credential values, hostnames, and identifiers are synthetic.
No real secrets, passwords, or PII are present in this file.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from zeppelin.models import Category, ScanContext, Severity
from zeppelin.plugins.base import ScannerPlugin
from zeppelin.plugins.credential_files import (
    CredentialFilesPlugin,
    _match_parser,
    _parse_pgpass_line,
    _should_suppress_password,
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _make_context(tmp_path: Path, files: dict[str, str]) -> ScanContext:
    """Write files under tmp_path and return a ScanContext for them."""
    rel_paths: list[Path] = []
    for name, content in files.items():
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        rel_paths.append(Path(name))
    return ScanContext(root=tmp_path, files=rel_paths)


def _scan_files(tmp_path: Path, files: dict[str, str]) -> list:
    """Write files and run a default-configured plugin against them."""
    plugin = CredentialFilesPlugin()
    plugin.configure({})
    ctx = _make_context(tmp_path, files)
    return plugin.scan(ctx)


def _rule_ids(findings: list) -> list[str]:
    return [f.rule_id for f in findings]


def _categories(findings: list) -> list[str]:
    return [f.category for f in findings]


def _b64_auth(username: str, password: str) -> str:
    """Return a base64-encoded ``user:password`` string for Docker config."""
    return base64.b64encode(f"{username}:{password}".encode()).decode()


def _docker_config(auths: dict) -> str:
    """Return a JSON-serialised Docker config.json for the given auths dict."""
    return json.dumps({"auths": auths})


# ---------------------------------------------------------------------------
# Unit tests: _should_suppress_password
# ---------------------------------------------------------------------------


class TestShouldSuppressPassword:
    """Suppression logic for password values.

    Spec: suppression-rules
    """

    def test_empty_string_suppressed(self):
        assert _should_suppress_password("") is True

    def test_wildcard_suppressed(self):
        assert _should_suppress_password("*") is True

    def test_dollar_brace_variable_suppressed(self):
        assert _should_suppress_password("${DB_PASSWORD}") is True

    def test_bare_dollar_variable_suppressed(self):
        assert _should_suppress_password("$SECRET_KEY") is True

    def test_real_password_not_suppressed(self):
        # Synthetic high-entropy credential value.
        assert _should_suppress_password("xK9#mP2$vL5nQ@7wR") is False

    def test_plain_word_not_suppressed(self):
        # Not a variable reference; would be caught as a weak secret elsewhere.
        assert _should_suppress_password("hunter2") is False


# ---------------------------------------------------------------------------
# Unit tests: _parse_pgpass_line
# ---------------------------------------------------------------------------


class TestParsePgpassLine:
    """Field splitting with escape handling.

    Spec: pgpass-detection
    """

    def test_five_fields_returned(self):
        fields = _parse_pgpass_line("db.example.com:5432:mydb:appuser:s3cr3t!")
        assert fields == ["db.example.com", "5432", "mydb", "appuser", "s3cr3t!"]

    def test_four_fields_returns_none(self):
        assert _parse_pgpass_line("db.example.com:5432:mydb:appuser") is None

    def test_six_fields_returns_none(self):
        assert _parse_pgpass_line("a:b:c:d:e:f") is None

    def test_escaped_colon_in_host(self):
        # Host contains a literal colon via \: escape.
        fields = _parse_pgpass_line(r"host\:name:5432:mydb:appuser:p4ssw0rd!")
        assert fields is not None
        assert fields[0] == "host:name"

    def test_escaped_colon_in_password(self):
        # Password contains a literal colon — still exactly 5 logical fields.
        fields = _parse_pgpass_line(r"db.example.com:5432:mydb:appuser:p4ss\:word")
        assert fields is not None
        assert fields[4] == "p4ss:word"

    def test_wildcard_host(self):
        fields = _parse_pgpass_line("*:5432:mydb:appuser:s3cr3t!")
        assert fields is not None
        assert fields[0] == "*"

    def test_wildcard_password(self):
        fields = _parse_pgpass_line("db.example.com:5432:mydb:appuser:*")
        assert fields is not None
        assert fields[4] == "*"

    def test_empty_password_field(self):
        fields = _parse_pgpass_line("db.example.com:5432:mydb:appuser:")
        assert fields is not None
        assert fields[4] == ""


# ---------------------------------------------------------------------------
# Unit tests: _match_parser
# ---------------------------------------------------------------------------


class TestMatchParser:
    """Filename dispatch returns the right parser or None.

    Spec: plugin-configuration
    """

    def test_pgpass_basename(self):
        assert _match_parser(".pgpass") is not None

    def test_pgpass_with_path(self):
        assert _match_parser("/home/alice/.pgpass") is not None

    def test_docker_config_json(self):
        assert _match_parser("/home/alice/.docker/config.json") is not None

    def test_docker_config_json_relative(self):
        assert _match_parser(".docker/config.json") is not None

    def test_unknown_filename_returns_none(self):
        assert _match_parser("passwords.txt") is None

    def test_config_json_without_docker_prefix_returns_none(self):
        assert _match_parser("config.json") is None

    def test_windows_style_path_pgpass(self):
        # Backslash separators must be normalised.
        assert _match_parser(r"C:\Users\alice\.pgpass") is not None


# ---------------------------------------------------------------------------
# .pgpass parser tests — exercised via the plugin scan() API
# ---------------------------------------------------------------------------


class TestPgpassBasicParsing:
    """Standard .pgpass content produces correct SECRET and INFRASTRUCTURE findings.

    Spec: pgpass-detection
    """

    def test_two_line_pgpass_secret_findings(self, tmp_path):
        content = (
            "db-prod.internal:5432:appdb:appuser:Str0ng!Pass#1\n"
            "10.2.3.4:5432:reportdb:reporter:An0ther$ecret\n"
        )
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret_finds = [f for f in findings if f.rule_id == "pgpass-password"]
        assert len(secret_finds) == 2
        matches = {f.match for f in secret_finds}
        assert "Str0ng!Pass#1" in matches
        assert "An0ther$ecret" in matches

    def test_two_line_pgpass_infrastructure_findings(self, tmp_path):
        content = (
            "db-prod.internal:5432:appdb:appuser:Str0ng!Pass#1\n"
            "10.2.3.4:5432:reportdb:reporter:An0ther$ecret\n"
        )
        findings = _scan_files(tmp_path, {".pgpass": content})
        infra_finds = [f for f in findings if f.rule_id == "pgpass-host"]
        assert len(infra_finds) == 2
        hosts = {f.match for f in infra_finds}
        assert "db-prod.internal" in hosts
        assert "10.2.3.4" in hosts

    def test_secret_finding_category_and_severity(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        assert secret.category == Category.SECRET
        assert secret.severity == Severity.CRITICAL

    def test_secret_finding_confidence(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        assert secret.confidence == pytest.approx(0.95)

    def test_line_number_is_set(self, tmp_path):
        content = "# comment line\n\n10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        # Line 3 — comments and blanks are skipped but line numbers count from 1.
        assert secret.line_number == 3

    def test_secret_metadata_is_the_format_only(self, tmp_path):
        # No host on the credential finding: the pgpass-host finding reports it.
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        assert secret.metadata == {"format": "pgpass"}
        host = next(f for f in findings if f.rule_id == "pgpass-host")
        assert host.match == "10.2.3.4"

    def test_plugin_name_on_findings(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        for f in findings:
            assert f.plugin == "credential_files"


class TestPgpassCommentsAndBlanks:
    """Comment and blank lines produce no findings.

    Spec: pgpass-detection
    """

    def test_comment_line_skipped(self, tmp_path):
        content = "# This is a comment\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert findings == []

    def test_blank_line_skipped(self, tmp_path):
        content = "\n\n   \n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert findings == []

    def test_mixed_comments_blanks_and_data(self, tmp_path):
        content = (
            "# pgpass file\n\n10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n# another comment\n\n"
        )
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert len([f for f in findings if f.rule_id == "pgpass-password"]) == 1


class TestPgpassWildcardSuppression:
    """Wildcard values are suppressed appropriately.

    Spec: suppression-rules, dual-finding-behavior
    """

    def test_wildcard_password_no_secret_finding(self, tmp_path):
        content = "db.example.com:5432:mydb:appuser:*\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-password" for f in findings)

    def test_wildcard_password_host_still_detected(self, tmp_path):
        # Even though password is suppressed, the host may still produce a finding.
        content = "db-prod.internal:5432:mydb:appuser:*\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert any(f.rule_id == "pgpass-host" for f in findings)

    def test_wildcard_host_no_infrastructure_finding(self, tmp_path):
        content = "*:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-host" for f in findings)

    def test_wildcard_host_secret_still_detected(self, tmp_path):
        # Wildcard host is suppressed, but the password is still a SECRET.
        content = "*:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert any(f.rule_id == "pgpass-password" for f in findings)


class TestPgpassEscapedColons:
    """Escaped colons in field values are correctly handled.

    Spec: pgpass-detection
    """

    def test_escaped_colon_in_host_preserved(self, tmp_path):
        # \: in the host field becomes a literal colon in the parsed value.
        # "host:alias" has no dot so classify_host returns UNKNOWN — no infra finding.
        # The important thing is the line is parsed correctly and the password IS found.
        content = r"host\:alias:5432:mydb:appuser:Str0ng!Pass#1" + "\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-host" for f in findings)
        secret = next((f for f in findings if f.rule_id == "pgpass-password"), None)
        assert secret is not None
        assert secret.match == "Str0ng!Pass#1"

    def test_escaped_colon_in_password(self, tmp_path):
        # \: in the password field becomes a literal colon.
        content = r"10.2.3.4:5432:mydb:appuser:p4ss\:w0rd" + "\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        assert secret.match == "p4ss:w0rd"


class TestPgpassVariableReferences:
    """Variable references in the password field are suppressed.

    Spec: suppression-rules
    """

    def test_dollar_brace_variable_suppressed(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:${DB_PASSWORD}\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-password" for f in findings)

    def test_bare_dollar_variable_suppressed(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:$DB_PASSWORD\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-password" for f in findings)


class TestPgpassMalformedLines:
    """Malformed lines (wrong field count) are skipped without error.

    Spec: pgpass-detection
    """

    def test_three_fields_skipped(self, tmp_path):
        content = "db.example.com:5432:mydb\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert findings == []

    def test_four_fields_skipped(self, tmp_path):
        content = "db.example.com:5432:mydb:appuser\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert findings == []

    def test_six_fields_skipped(self, tmp_path):
        content = "a:b:c:d:e:f\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert findings == []

    def test_malformed_mixed_with_valid(self, tmp_path):
        content = (
            "db.example.com:5432:mydb\n"  # 3 fields — skipped
            "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        )
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert len([f for f in findings if f.rule_id == "pgpass-password"]) == 1


class TestPgpassEmptyPassword:
    """Empty password field produces no SECRET finding.

    Spec: suppression-rules
    """

    def test_empty_password_no_secret(self, tmp_path):
        content = "db.example.com:5432:mydb:appuser:\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-password" for f in findings)


class TestPgpassHostConfidenceTiers:
    """Host confidence values match the documented tiers.

    Spec: pgpass-detection
    """

    def test_private_ip_host_confidence(self, tmp_path):
        # 10.x.x.x is RFC 1918 private — confidence 0.95.
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        infra = next(f for f in findings if f.rule_id == "pgpass-host")
        assert infra.confidence == pytest.approx(0.95)

    def test_internal_hostname_confidence(self, tmp_path):
        # .internal suffix → INTERNAL class → confidence 0.90.
        content = "db-prod.internal:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        infra = next(f for f in findings if f.rule_id == "pgpass-host")
        assert infra.confidence == pytest.approx(0.90)

    def test_public_ip_host_confidence(self, tmp_path):
        # 93.184.216.34 is a routable public IP → confidence 0.70.
        content = "93.184.216.34:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        infra = next(f for f in findings if f.rule_id == "pgpass-host")
        assert infra.confidence == pytest.approx(0.70)

    def test_localhost_host_no_infrastructure_finding(self, tmp_path):
        # localhost → HostClass.LOCALHOST → no entry in _PGPASS_HOST_CONFIDENCE.
        content = "localhost:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-host" for f in findings)

    def test_infrastructure_finding_category(self, tmp_path):
        content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        infra = next(f for f in findings if f.rule_id == "pgpass-host")
        assert infra.category == Category.INFRASTRUCTURE
        assert infra.severity == Severity.LOW


# ---------------------------------------------------------------------------
# .docker/config.json parser tests
# ---------------------------------------------------------------------------


class TestDockerConfigBasicParsing:
    """Valid Docker config with registries emits SECRET and INFRASTRUCTURE findings.

    Spec: docker-config-detection
    """

    def test_two_registries_two_secrets(self, tmp_path):
        content = _docker_config(
            {
                "registry.internal.corp": {"auth": _b64_auth("deploy", "Str0ng!Pass#1")},
                "ghcr.io": {"auth": _b64_auth("ci-bot", "gh_tok3nVal!")},
            }
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secrets = [f for f in findings if f.rule_id == "docker-auth-password"]
        assert len(secrets) == 2
        matches = {f.match for f in secrets}
        assert "Str0ng!Pass#1" in matches
        assert "gh_tok3nVal!" in matches

    def test_two_registries_two_infra_findings(self, tmp_path):
        content = _docker_config(
            {
                "registry.internal.corp": {"auth": _b64_auth("deploy", "Str0ng!Pass#1")},
                "ghcr.io": {"auth": _b64_auth("ci-bot", "gh_tok3nVal!")},
            }
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = [f for f in findings if f.rule_id == "docker-auth-registry"]
        assert len(infra) == 2
        hosts = {f.match for f in infra}
        assert "registry.internal.corp" in hosts
        assert "ghcr.io" in hosts

    def test_secret_finding_category_and_severity(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secret = next(f for f in findings if f.rule_id == "docker-auth-password")
        assert secret.category == Category.SECRET
        assert secret.severity == Severity.CRITICAL

    def test_secret_finding_confidence(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secret = next(f for f in findings if f.rule_id == "docker-auth-password")
        assert secret.confidence == pytest.approx(0.90)

    def test_secret_line_number_is_none(self, tmp_path):
        # JSON files have no meaningful line number.
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secret = next(f for f in findings if f.rule_id == "docker-auth-password")
        assert secret.line_number is None

    def test_secret_metadata_is_the_format_only(self, tmp_path):
        # No registry on the credential finding: docker-auth-registry reports it.
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secret = next(f for f in findings if f.rule_id == "docker-auth-password")
        assert secret.metadata == {"format": "docker-config"}
        registry = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert registry.match == "ghcr.io"

    def test_plugin_name_on_findings(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        for f in findings:
            assert f.plugin == "credential_files"


class TestDockerConfigInvalidAuth:
    """Malformed auth values are suppressed without raising.

    Spec: suppression-rules
    """

    def test_invalid_base64_no_finding(self, tmp_path):
        content = json.dumps({"auths": {"ghcr.io": {"auth": "!!!notbase64!!!"}}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_no_colon_in_decoded_auth_no_finding(self, tmp_path):
        # Encodes cleanly but has no colon — not a valid user:password pair.
        auth_no_colon = base64.b64encode(b"justaplainvalue").decode()
        content = json.dumps({"auths": {"ghcr.io": {"auth": auth_no_colon}}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_empty_auths_no_crash(self, tmp_path):
        content = json.dumps({"auths": {}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_missing_auths_key_no_crash(self, tmp_path):
        content = json.dumps({"foo": "bar"})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_invalid_json_no_crash(self, tmp_path):
        findings = _scan_files(tmp_path, {".docker/config.json": "this is not json at all"})
        assert findings == []

    def test_empty_file_no_crash(self, tmp_path):
        findings = _scan_files(tmp_path, {".docker/config.json": ""})
        assert findings == []


class TestDockerConfigVariableReferences:
    """Variable references in the decoded password field are suppressed.

    Spec: suppression-rules, dual-finding-behavior
    """

    def test_dollar_brace_variable_suppressed(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "${DOCKER_PASSWORD}")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert not any(f.rule_id == "docker-auth-password" for f in findings)

    def test_infrastructure_still_emitted_when_password_suppressed(self, tmp_path):
        # Even if password is suppressed, the registry host should still be detected.
        content = _docker_config(
            {"registry.internal.corp": {"auth": _b64_auth("user", "${DOCKER_PASSWORD}")}}
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert any(f.rule_id == "docker-auth-registry" for f in findings)


class TestDockerConfigHostConfidenceTiers:
    """Registry host confidence values match the documented tiers.

    Spec: docker-config-detection
    """

    def test_internal_registry_host_confidence(self, tmp_path):
        # .corp suffix → INTERNAL class → confidence 0.85.
        content = _docker_config(
            {"registry.internal.corp": {"auth": _b64_auth("u", "Str0ng!Pass#1")}}
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert infra.confidence == pytest.approx(0.85)

    def test_public_registry_host_confidence(self, tmp_path):
        # ghcr.io is a public registry → confidence 0.65.
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("u", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert infra.confidence == pytest.approx(0.65)

    def test_url_key_hostname_stripped(self, tmp_path):
        # Docker's default registry uses a URL key — plugin strips protocol/path.
        content = _docker_config(
            {"https://index.docker.io/v1/": {"auth": _b64_auth("u", "Str0ng!Pass#1")}}
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next((f for f in findings if f.rule_id == "docker-auth-registry"), None)
        assert infra is not None
        # Hostname extracted should be "index.docker.io", not the full URL key.
        assert infra.match == "index.docker.io"

    def test_registry_with_port_port_stripped(self, tmp_path):
        # Port suffix on the registry key should be stripped for classification.
        content = _docker_config(
            {"registry.internal.corp:5000": {"auth": _b64_auth("u", "Str0ng!Pass#1")}}
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert infra.match == "registry.internal.corp"

    def test_infrastructure_finding_category(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("u", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert infra.category == Category.INFRASTRUCTURE
        assert infra.severity == Severity.LOW


# ---------------------------------------------------------------------------
# Plugin-level integration tests
# ---------------------------------------------------------------------------


class TestPluginInterface:
    """The plugin must satisfy the ScannerPlugin protocol.

    Spec: plugin-configuration
    """

    def test_satisfies_protocol(self):
        assert isinstance(CredentialFilesPlugin(), ScannerPlugin)

    def test_name(self):
        assert CredentialFilesPlugin().name == "credential_files"

    def test_version_is_semver(self):
        version = CredentialFilesPlugin().version
        parts = version.split(".")
        assert len(parts) == 3
        assert all(p.isdigit() for p in parts)

    def test_version(self):
        # 0.1.2: the SECRET findings carry no host, and the registry finding
        # stores host[:port] instead of the Docker auths key as written.
        # Cached findings with the old metadata must not be replayed, so the
        # version is pinned here. Detection is unchanged.
        assert CredentialFilesPlugin().version == "0.1.2"

    def test_categories(self):
        plugin = CredentialFilesPlugin()
        assert Category.SECRET in plugin.categories
        assert Category.INFRASTRUCTURE in plugin.categories


class TestPluginConfiguration:
    """configure() applies settings without raising.

    Spec: plugin-configuration
    """

    def test_empty_config_no_raise(self):
        plugin = CredentialFilesPlugin()
        plugin.configure({})  # must not raise

    def test_max_file_size_applied(self):
        plugin = CredentialFilesPlugin()
        plugin.configure({"max_file_size": 512})
        assert plugin._max_file_size == 512

    def test_max_file_size_as_string_coerced(self):
        # Config values may arrive as strings from TOML parsing.
        plugin = CredentialFilesPlugin()
        plugin.configure({"max_file_size": "2048"})
        assert plugin._max_file_size == 2048


class TestPluginFilenameDispatch:
    """Files with non-matching names produce no findings.

    Spec: plugin-configuration
    """

    def test_passwords_txt_skipped(self, tmp_path):
        # A plaintext file named "passwords.txt" is not a structured credential file.
        content = "db.example.com:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {"passwords.txt": content})
        assert findings == []

    def test_config_json_without_docker_prefix_skipped(self, tmp_path):
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("u", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {"config.json": content})
        assert findings == []

    def test_mixed_files_only_matching_scanned(self, tmp_path):
        pgpass_content = "10.2.3.4:5432:mydb:appuser:Str0ng!Pass#1\n"
        docker_content = _docker_config({"ghcr.io": {"auth": _b64_auth("u", "gh_tok3nVal!")}})
        findings = _scan_files(
            tmp_path,
            {
                ".pgpass": pgpass_content,
                ".docker/config.json": docker_content,
                "readme.txt": "not a credential file\n",
            },
        )
        rule_ids = _rule_ids(findings)
        assert "pgpass-password" in rule_ids
        assert "docker-auth-password" in rule_ids

    def test_empty_file_list_no_crash(self, tmp_path):
        plugin = CredentialFilesPlugin()
        plugin.configure({})
        ctx = ScanContext(root=tmp_path, files=[])
        assert plugin.scan(ctx) == []


# ---------------------------------------------------------------------------
# Gap-filling tests — spec scenarios not covered by the original suite
# ---------------------------------------------------------------------------


class TestPluginConfigSchema:
    """config_schema() returns correct ConfigOption descriptors.

    Spec: plugin-configuration
    """

    def test_config_schema_returns_max_file_size_option(self):
        schema = CredentialFilesPlugin.config_schema()
        assert len(schema) == 1
        opt = schema[0]
        assert opt.key == "max_file_size"
        assert opt.type == "int"
        assert opt.default == 1_000_000
        assert opt.min == 0


class TestDockerConfigEdgeCases:
    """Edge cases in Docker config parsing not covered elsewhere.

    Spec: suppression-rules, docker-config-detection
    """

    def test_non_dict_entry_in_auths_skipped(self, tmp_path):
        # If a registry value is a string instead of a dict, skip it.
        content = json.dumps({"auths": {"ghcr.io": "not-a-dict"}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_entry_missing_auth_key_skipped(self, tmp_path):
        # An entry with no "auth" key — e.g., only "email".
        content = json.dumps({"auths": {"ghcr.io": {"email": "user@example.com"}}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_empty_auth_string_skipped(self, tmp_path):
        # An empty string for "auth" should be skipped.
        content = json.dumps({"auths": {"ghcr.io": {"auth": ""}}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_non_dict_top_level_no_crash(self, tmp_path):
        # JSON array at top level — not a valid Docker config.
        content = json.dumps([{"auths": {}}])
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []

    def test_auth_value_is_integer_skipped(self, tmp_path):
        # Non-string auth value.
        content = json.dumps({"auths": {"ghcr.io": {"auth": 12345}}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert findings == []


class TestDockerConfigPrivateHostConfidence:
    """Docker registry with a private IP host.

    Spec: docker-config-detection
    """

    def test_private_ip_registry_confidence(self, tmp_path):
        # A private IP as a Docker registry host — confidence 0.85.
        content = _docker_config(
            {"10.0.1.50:5000": {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}}
        )
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        infra = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert infra.confidence == pytest.approx(0.85)
        assert infra.match == "10.0.1.50"


class TestPgpassUnknownHost:
    """Host that classify_host returns UNKNOWN for produces no infra finding.

    Spec: pgpass-detection
    """

    def test_bare_word_host_no_infrastructure_finding(self, tmp_path):
        # A bare word without dots → UNKNOWN classification → no entry in
        # _PGPASS_HOST_CONFIDENCE → no infrastructure finding.
        content = "dbhost:5432:mydb:appuser:Str0ng!Pass#1\n"
        findings = _scan_files(tmp_path, {".pgpass": content})
        assert not any(f.rule_id == "pgpass-host" for f in findings)
        # But the password should still be detected.
        assert any(f.rule_id == "pgpass-password" for f in findings)


class TestDockerConfigEmptyPassword:
    """Empty password in decoded Docker auth is suppressed.

    Spec: suppression-rules
    """

    def test_empty_password_after_colon_suppressed(self, tmp_path):
        # base64("user:") — empty password after colon.
        content = _docker_config({"ghcr.io": {"auth": _b64_auth("user", "")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        assert not any(f.rule_id == "docker-auth-password" for f in findings)
        # But the registry host should still produce an infra finding.
        assert any(f.rule_id == "docker-auth-registry" for f in findings)


# ---------------------------------------------------------------------------
# Credential findings carry no host; the registry finding stores host[:port]
# ---------------------------------------------------------------------------

_REG = "registry.corp.exampleco.internal"

# Everything that says where a host is. None of it may appear on a SECRET finding.
_HOST_DERIVED_KEYS = {"host", "host_class", "hostname", "registry", "registry_key"}


def _metadata_text(findings: list) -> str:
    return repr([f.metadata for f in findings]).lower()


# Docker ``auths`` keys, as people write them — including with credentials.
_DOCKER_KEYS = [
    _REG,
    f"{_REG}:5000",
    f"https://{_REG}/v2/",
    "https://index.docker.io/v1/",
    f"https://deploy:Zq8RegKeySynthPw3x@{_REG}",
    f"deploy:Zq8RegKeySynthPw3x@{_REG}",
    f"deploy:Zq8RegKey@SynthPw3x@{_REG}:5000",
    f"https://{_REG}/v2/Zq8RegKeySynthPw3x/",
    f"{_REG}/?token=Zq8RegKeySynthPw3x",
    f"deploy:Zq8RegKey/SynthPw3x@{_REG}",
    f"https://deploy:Zq8RegKey@midsynth.corp.exampleco.internal#SynthPw3x@{_REG}",
    f"deploy Zq8RegKeySynthPw3x {_REG}",
]


class TestCredentialFindingCarriesNoHost:
    """A credential finding says nothing about where its host is.

    Spec: pgpass-detection, docker-config-detection (metadata)

    The host is reported by the INFRASTRUCTURE finding of the same entry,
    where it is the match and therefore masked in every report. These assert
    on ``Finding.metadata`` itself: what is not stored cannot be printed, or
    picked up from the cache.
    """

    @pytest.mark.parametrize("key", _DOCKER_KEYS)
    def test_docker_password_finding_metadata_is_the_format_only(self, tmp_path, key):
        content = _docker_config({key: {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        secret = next(f for f in findings if f.rule_id == "docker-auth-password")
        assert secret.match == "Str0ng!Pass#1"
        assert secret.metadata == {"format": "docker-config"}

    @pytest.mark.parametrize("key", _DOCKER_KEYS)
    def test_no_metadata_of_any_finding_holds_a_credential_from_the_key(self, tmp_path, key):
        content = _docker_config({key: {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}})
        text = _metadata_text(_scan_files(tmp_path, {".docker/config.json": content}))
        for needle in ("regkey", "synthpw3x", "midsynth", "deploy"):
            assert needle not in text

    @pytest.mark.parametrize(
        "host",
        [
            "db-04.corp.exampleco.internal",
            "10.2.3.4",
            "localhost",
            "*",
            "/var/run/postgresql",
            "svc_app@db-04.corp.exampleco.internal",
            "Zq8PgHost SynthPw3x",
        ],
    )
    def test_pgpass_password_finding_metadata_is_the_format_only(self, tmp_path, host):
        findings = _scan_files(tmp_path, {".pgpass": f"{host}:5432:app:svc_app:Str0ng!Pass#1\n"})
        secret = next(f for f in findings if f.rule_id == "pgpass-password")
        assert secret.match == "Str0ng!Pass#1"
        assert secret.metadata == {"format": "pgpass"}

    def test_no_secret_finding_of_the_plugin_has_a_host_derived_key(self, tmp_path):
        findings = _scan_files(
            tmp_path,
            {
                ".pgpass": "db-04.corp.exampleco.internal:5432:app:svc_app:Str0ng!Pass#1\n",
                ".docker/config.json": _docker_config(
                    {f"{_REG}:5000": {"auth": _b64_auth("deploy", "Str0ng!Pass#2")}}
                ),
            },
        )
        secrets = [f for f in findings if f.category == Category.SECRET]
        assert {f.rule_id for f in secrets} == {"pgpass-password", "docker-auth-password"}
        for f in secrets:
            assert not _HOST_DERIVED_KEYS & set(f.metadata), (f.rule_id, f.metadata)
        # ...and the hosts are reported, by the siblings.
        hosts = {f.rule_id: f.match for f in findings if f.category == Category.INFRASTRUCTURE}
        assert hosts == {
            "pgpass-host": "db-04.corp.exampleco.internal",
            "docker-auth-registry": _REG,
        }


class TestDockerRegistryFindingMetadata:
    """The registry (INFRASTRUCTURE) finding stores host[:port], never the key.

    Spec: docker-config-detection (metadata)
    """

    @pytest.mark.parametrize(
        ("key", "expected"),
        [
            (_REG, _REG),
            (f"{_REG}:5000", f"{_REG}:5000"),
            (f"https://{_REG}/v2/", _REG),
            ("https://index.docker.io/v1/", "index.docker.io"),
            # A token in the path or the query string of the key.
            (
                f"https://{_REG}:5000/v2/Zq8RegKeySynthPw3x/?token=Zq8RegKeySynthPw3x",
                f"{_REG}:5000",
            ),
            (f"{_REG}/?token=Zq8RegKeySynthPw3x", _REG),
        ],
    )
    def test_registry_key_is_host_and_port(self, tmp_path, key, expected):
        content = _docker_config({key: {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        registry = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert registry.metadata["registry_key"] == expected
        assert registry.metadata["format"] == "docker-config"
        assert "regkey" not in _metadata_text(findings)

    def test_registry_key_is_omitted_when_the_host_is_not_certain(self, tmp_path):
        # "@" after the authority: the host cannot be told from a piece of a
        # password. The finding is still emitted; it just says no more.
        key = f"{_REG}:5000/v2/Zq8RegKey@SynthPw3x/"
        content = _docker_config({key: {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        registry = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert registry.match == _REG
        assert registry.metadata == {"host_class": "internal", "format": "docker-config"}
