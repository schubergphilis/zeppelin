"""Tests for the credential_files plugin.

Spec: openspec/specs/plugins-credential-files/spec.md

Organised into:
  - Internal helper unit tests (_should_suppress_password, _parse_pgpass_line,
    _match_parser)
  - .pgpass parser tests
  - .docker/config.json parser tests
  - .netrc parser tests
  - Plugin-level integration tests (interface, configuration, filename dispatch)

All credential values, hostnames, and identifiers are synthetic.
No real secrets, passwords, or PII are present in this file.
"""

from __future__ import annotations

import base64
import json
import netrc
from pathlib import Path

import pytest
from click.testing import CliRunner

from tests import binary_samples
from zeppelin.cli import main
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

    @pytest.mark.parametrize(
        "path",
        [".netrc", "_netrc", "home/alice/.netrc", "ci/_netrc", r"C:\Users\alice\_netrc"],
    )
    def test_netrc_names_matched(self, path):
        assert _match_parser(path) is not None

    @pytest.mark.parametrize(
        "path",
        ["notes.netrc.md", "netrc", ".netrc.bak", "docs/netrc.txt", "my.netrc", ".netrc/readme"],
    )
    def test_names_that_only_mention_netrc_not_matched(self, path):
        assert _match_parser(path) is None

    @pytest.mark.parametrize(
        "path", [".authinfo", "home/alice/.authinfo", r"C:\Users\alice\.authinfo"]
    )
    def test_authinfo_matched(self, path):
        assert _match_parser(path) is not None

    @pytest.mark.parametrize(
        "path",
        [
            ".authinfo.gpg",
            "authinfo.md",
            "authinfo",
            "_authinfo",
            ".authinfo.bak",
            "docs/authinfo.txt",
        ],
    )
    def test_encrypted_and_look_alike_authinfo_names_not_matched(self, path):
        assert _match_parser(path) is None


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
        # Pinned: cached results of .netrc files scanned before the plugin
        # parsed them must not be replayed.
        assert CredentialFilesPlugin().version == "0.2.0"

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
    """The registry (INFRASTRUCTURE) finding stores nothing of the Docker key.

    Spec: docker-config-detection (metadata)

    Its match is the registry host. Its metadata is a class word and the
    format: the key as written can carry credentials, a token, or a "port"
    that is not one, so none of it is copied.
    """

    @pytest.mark.parametrize(
        "key",
        [
            _REG,
            f"{_REG}:5000",
            f"https://{_REG}/v2/",
            f"https://{_REG}:5000/v2/Zq8RegKeySynthPw3x/?token=Zq8RegKeySynthPw3x",
            f"{_REG}/?token=Zq8RegKeySynthPw3x",
            f"{_REG}:5000/v2/Zq8RegKey@SynthPw3x/",
            # A "port" that is the numeric head of something else.
            f"{_REG}:65432",
        ],
    )
    def test_registry_finding_metadata_is_class_and_format(self, tmp_path, key):
        content = _docker_config({key: {"auth": _b64_auth("deploy", "Str0ng!Pass#1")}})
        findings = _scan_files(tmp_path, {".docker/config.json": content})
        registry = next(f for f in findings if f.rule_id == "docker-auth-registry")
        assert registry.match == _REG
        assert registry.metadata == {"host_class": "internal", "format": "docker-config"}
        text = _metadata_text(findings)
        for needle in ("regkey", "5000", "65432", _REG):
            assert needle not in text

    def test_pgpass_host_finding_metadata_is_class_and_format(self, tmp_path):
        findings = _scan_files(tmp_path, {".pgpass": f"{_REG}:6543:app:svc_app:Str0ng!Pass#1\n"})
        host = next(f for f in findings if f.rule_id == "pgpass-host")
        assert host.match == _REG
        assert host.metadata == {"host_class": "internal", "format": "pgpass"}
        assert "6543" not in _metadata_text(findings)


# ---------------------------------------------------------------------------
# .netrc parser tests — exercised via the plugin scan() API
# ---------------------------------------------------------------------------

NETRC_PW = "Zr7NetrcHeadSynthNetrcTailSynth7x"
NETRC_ONE_LINE = f"machine api.exampleco.nl login svc_app password {NETRC_PW}\n"


def _netrc(tmp_path: Path, content: str, name: str = ".netrc") -> list:
    return _scan_files(tmp_path, {name: content})


def _secrets(findings: list) -> list[tuple[str, int | None, str]]:
    return [(f.rule_id, f.line_number, f.match) for f in findings if f.category == Category.SECRET]


def _hosts(findings: list) -> list[tuple[int | None, str]]:
    return [(f.line_number, f.match) for f in findings if f.rule_id == "netrc-host"]


class TestNetrcLineLayouts:
    """The format is a token stream: line layout carries no meaning.

    Spec: netrc-detection
    """

    def test_one_line_entry(self, tmp_path):
        findings = _netrc(tmp_path, NETRC_ONE_LINE)
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_one_keyword_per_line(self, tmp_path):
        content = f"machine api.exampleco.nl\n  login svc_app\n  password {NETRC_PW}\n"
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 3, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_one_token_per_line_reports_the_line_of_the_value(self, tmp_path):
        # A regex per line sees "password" and the value on different lines.
        content = f"machine\napi.exampleco.nl\nlogin\nsvc_app\npassword\n{NETRC_PW}\n"
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 6, NETRC_PW)]
        assert _hosts(findings) == [(2, "api.exampleco.nl")]

    def test_password_before_login(self, tmp_path):
        content = f"machine api.exampleco.nl password {NETRC_PW} login svc_app\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, NETRC_PW)]

    def test_tabs_blank_lines_and_crlf(self, tmp_path):
        content = (
            f"machine\tapi.exampleco.nl\r\n\r\n\tlogin\tsvc_app\r\n\tpassword\t{NETRC_PW}\r\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 4, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_lone_cr_line_endings(self, tmp_path):
        content = (
            "# work credentials\r"
            f"machine db-01.corp.exampleco.internal login svc_app password {NETRC_PW}\r"
            "macdef init\r  password MacroBodySynth1x\r\r"
            "machine api.exampleco.nl login deploy password AfterMacroSynth2x\r"
        )
        findings = _netrc(tmp_path, content)
        assert [m for _, _, m in _secrets(findings)] == [NETRC_PW, "AfterMacroSynth2x"]
        assert [m for _, m in _hosts(findings)] == [
            "db-01.corp.exampleco.internal",
            "api.exampleco.nl",
        ]

    def test_crlf_macro_body_ends_at_the_empty_line_only(self, tmp_path):
        content = (
            "macdef init\r\n  password MacroBodySynth1x\r\n\r\n"
            f"machine api.exampleco.nl login svc_app password {NETRC_PW}\r\n"
        )
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 4, NETRC_PW)]

    def test_mixed_layouts_and_several_machines(self, tmp_path):
        content = (
            "# deploy credentials\n"
            "machine registry.corp.exampleco.internal login deploy password FirstSynthPw1x\n"
            "\n"
            "machine 10.20.30.40\n"
            "  login backup\n"
            "  password SecondSynthPw2x\n"
            "machine api.exampleco.nl login svc_app\n"
            "  password\n"
            "    ThirdSynthPw3x\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 2, "FirstSynthPw1x"),
            ("netrc-password", 6, "SecondSynthPw2x"),
            ("netrc-password", 9, "ThirdSynthPw3x"),
        ]
        assert _hosts(findings) == [
            (2, "registry.corp.exampleco.internal"),
            (4, "10.20.30.40"),
            (7, "api.exampleco.nl"),
        ]

    def test_two_entries_on_one_line(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login u password FirstSynthPw1x "
            "machine db-04.corp.exampleco.internal login u password SecondSynthPw2x\n"
        )
        findings = _netrc(tmp_path, content)
        assert [m for _, _, m in _secrets(findings)] == ["FirstSynthPw1x", "SecondSynthPw2x"]
        assert len(_hosts(findings)) == 2

    def test_default_entry_has_a_password_and_no_host(self, tmp_path):
        content = (
            f"machine api.exampleco.nl login svc_app password {NETRC_PW}\n"
            "default login anonymous password FallbackSynthPw9x\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 1, NETRC_PW),
            ("netrc-password", 2, "FallbackSynthPw9x"),
        ]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_windows_file_name(self, tmp_path):
        findings = _netrc(tmp_path, NETRC_ONE_LINE, name="_netrc")
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]

    def test_keywords_in_upper_case(self, tmp_path):
        content = f"MACHINE api.exampleco.nl LOGIN svc_app PASSWORD {NETRC_PW}\n"
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_byte_order_mark_does_not_hide_the_first_machine(self, tmp_path):
        findings = _netrc(tmp_path, "\ufeff" + NETRC_ONE_LINE, name="_netrc")
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_tokens_no_reader_defines_are_skipped(self, tmp_path):
        content = (
            f"machine api.exampleco.nl port 8443 login svc_app password {NETRC_PW} force yes\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]


class TestNetrcFindingShape:
    """Rule ids, confidence and metadata follow the .pgpass findings.

    Spec: netrc-detection
    """

    def test_password_finding(self, tmp_path):
        secret = next(f for f in _netrc(tmp_path, NETRC_ONE_LINE) if f.rule_id == "netrc-password")
        assert secret.category == Category.SECRET
        assert secret.severity == Severity.CRITICAL
        assert secret.confidence == pytest.approx(0.95)
        assert secret.plugin == "credential_files"
        assert secret.metadata == {"format": "netrc"}
        assert "api.exampleco.nl" not in secret.description

    @pytest.mark.parametrize(
        "machine, host_class, confidence",
        [
            ("10.20.30.40", "private", 0.95),
            ("registry.corp.exampleco.internal", "internal", 0.90),
            ("api.exampleco.nl", "public", 0.70),
        ],
    )
    def test_host_finding_and_confidence_tiers(self, tmp_path, machine, host_class, confidence):
        content = f"machine {machine} login svc_app password {NETRC_PW}\n"
        host = next(f for f in _netrc(tmp_path, content) if f.rule_id == "netrc-host")
        assert host.category == Category.INFRASTRUCTURE
        assert host.severity == Severity.LOW
        assert host.match == machine
        assert host.confidence == pytest.approx(confidence)
        assert host.metadata == {"host_class": host_class, "format": "netrc"}

    @pytest.mark.parametrize("machine", ["localhost", "127.0.0.1", "buildhost"])
    def test_localhost_and_bare_word_machine_give_no_host_finding(self, tmp_path, machine):
        findings = _netrc(tmp_path, f"machine {machine} login svc_app password {NETRC_PW}\n")
        assert _hosts(findings) == []
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]

    def test_machine_without_password_still_gives_the_host(self, tmp_path):
        findings = _netrc(tmp_path, "machine registry.corp.exampleco.internal login anonymous\n")
        assert _secrets(findings) == []
        assert _hosts(findings) == [(1, "registry.corp.exampleco.internal")]


class TestNetrcAccount:
    """ftp(1) defines ``account`` as an additional account password.

    Spec: netrc-detection
    """

    def test_account_is_a_second_secret_at_lower_confidence(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login svc_app\n"
            f"  password {NETRC_PW}\n"
            "  account AcctSynthPw4x\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 2, NETRC_PW),
            ("netrc-account", 3, "AcctSynthPw4x"),
        ]
        account = next(f for f in findings if f.rule_id == "netrc-account")
        assert account.category == Category.SECRET
        assert account.confidence == pytest.approx(0.52)
        assert account.metadata == {"format": "netrc"}

    def test_account_variable_reference_suppressed(self, tmp_path):
        content = "machine db-01.corp.exampleco.internal login svc_app account ${FTP_ACCOUNT}\n"
        assert _secrets(_netrc(tmp_path, content)) == []


class TestNetrcQuotedTokens:
    """Quoted tokens hold spaces; a backslash makes the next character literal.

    Spec: netrc-detection
    """

    def test_quoted_password_with_spaces(self, tmp_path):
        content = 'machine api.exampleco.nl login svc_app password "Synth pass phrase 7x"\n'
        assert _secrets(_netrc(tmp_path, content)) == [
            ("netrc-password", 1, "Synth pass phrase 7x")
        ]

    def test_escaped_quote_and_backslash_inside_quotes(self, tmp_path):
        content = 'machine api.exampleco.nl login svc_app password "Syn\\"th \\\\ 7x" account a\n'
        findings = _netrc(tmp_path, content)
        assert _secrets(findings)[0] == ("netrc-password", 1, 'Syn"th \\ 7x')
        # The token ended at the right quote: the account token is still read.
        assert _secrets(findings)[1] == ("netrc-account", 1, "a")

    def test_backslash_escape_in_a_bare_token(self, tmp_path):
        content = "machine api.exampleco.nl login svc_app password Synth\\ pass\\\\7x\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, "Synth pass\\7x")]

    def test_quoted_keyword_like_words_are_part_of_the_value(self, tmp_path):
        content = 'machine api.exampleco.nl login svc_app password "machine login password x"\n'
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 1, "machine login password x")]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_quoted_machine_and_empty_quoted_password(self, tmp_path):
        content = 'machine "registry.corp.exampleco.internal" login svc_app password ""\n'
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == []
        assert _hosts(findings) == [(1, "registry.corp.exampleco.internal")]

    def test_missing_closing_quote_does_not_swallow_the_next_entry(self, tmp_path):
        content = (
            'machine db-01.corp.exampleco.internal login u password "FirstSynthPw1x\n'
            "machine db-04.corp.exampleco.internal login u password SecondSynthPw2x\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 1, "FirstSynthPw1x"),
            ("netrc-password", 2, "SecondSynthPw2x"),
        ]
        assert len(_hosts(findings)) == 2


class TestNetrcAgreesWithTheStandardLibrary:
    """On a well-formed file the values are the ones Python's ``netrc`` reads.

    Spec: netrc-detection
    """

    @pytest.mark.parametrize(
        "content",
        [
            NETRC_ONE_LINE,
            "machine a.exampleco.nl\n\tlogin u\n\tpassword FirstSynthPw1x\n"
            "machine b.exampleco.nl\n\tlogin u\n\taccount AcctSynthPw4x\n"
            "\tpassword SecondSynthPw2x\n",
            'machine a.exampleco.nl login "Jan de Vries" password "Syn\\"th \\\\ pass 7x"\n',
            "machine a.exampleco.nl login u password Synth\\ pass\\#7x\n",
            "# header\nmachine a.exampleco.nl login u password #HashSynthPw5x\n"
            "default login anonymous password FallbackSynthPw9x\n",
            "machine a.exampleco.nl login u password FirstSynthPw1x\n"
            "macdef init\ncd /pub\npassword MacroBodySynth1x\n\n"
            "machine b.exampleco.nl login u password SecondSynthPw2x\n",
            "machine\na.exampleco.nl\nlogin\nu\npassword\nFirstSynthPw1x\n",
            "machine a.exampleco.nl login login password password account account\n",
            "# header\rmachine a.exampleco.nl login u password FirstSynthPw1x\r"
            "macdef init\rpassword MacroBodySynth1x\r\r"
            "machine b.exampleco.nl login u password SecondSynthPw2x\r",
        ],
    )
    def test_same_passwords_and_accounts(self, tmp_path, content):
        findings = _netrc(tmp_path, content)
        entries = netrc.netrc(tmp_path / ".netrc").hosts.values()
        by_rule = {
            rule: sorted(m for r, _, m in _secrets(findings) if r == rule)
            for rule in ("netrc-password", "netrc-account")
        }
        assert by_rule["netrc-password"] == sorted(pw for _, _, pw in entries if pw)
        assert by_rule["netrc-account"] == sorted(acct for _, acct, _ in entries if acct)


class TestNetrcMacdef:
    """A macro body runs to the next blank line and holds no tokens.

    Spec: netrc-detection
    """

    def test_macro_body_is_not_parsed(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login svc_app\n"
            f"  password {NETRC_PW}\n"
            "macdef init\n"
            "  cd /pub\n"
            "  quote site password MacroBodySynth1x\n"
            "  machine db-09.corp.exampleco.internal\n"
            "\n"
            "machine registry.corp.exampleco.internal login deploy password AfterMacroSynth2x\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 2, NETRC_PW),
            ("netrc-password", 8, "AfterMacroSynth2x"),
        ]
        assert _hosts(findings) == [
            (1, "db-01.corp.exampleco.internal"),
            (8, "registry.corp.exampleco.internal"),
        ]

    def test_empty_macro_body(self, tmp_path):
        content = f"macdef noop\n\nmachine api.exampleco.nl login svc_app password {NETRC_PW}\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 3, NETRC_PW)]

    @pytest.mark.parametrize("blank", ["\n \t\n", "\r\n \r\n", "\r \t\r"])
    def test_whitespace_only_line_ends_the_macro(self, tmp_path, blank):
        content = (
            f"macdef init{blank[0]}  password MacroBodySynth1x{blank}"
            f"machine api.exampleco.nl login svc_app password {NETRC_PW}\n"
        )
        assert [m for _, _, m in _secrets(_netrc(tmp_path, content))] == [NETRC_PW]

    def test_macro_without_closing_blank_line_runs_to_the_end(self, tmp_path):
        content = "macdef init\n  cd /pub\n  password MacroBodySynth1x\n"
        assert _netrc(tmp_path, content) == []

    def test_macdef_at_end_of_file(self, tmp_path):
        content = f"machine api.exampleco.nl login svc_app password {NETRC_PW}\nmacdef"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, NETRC_PW)]


class TestNetrcComments:
    """A ``#`` where a keyword is expected starts a comment to the end of the line.

    Spec: netrc-detection
    """

    def test_the_word_password_in_a_comment_is_not_a_password(self, tmp_path):
        content = (
            "# password rotation is due monthly\n"
            "#password NotARealSynth1x\n"
            "machine registry.corp.exampleco.internal login deploy  # password is in the vault\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == []
        assert _hosts(findings) == [(3, "registry.corp.exampleco.internal")]

    def test_comment_between_entries_keeps_line_numbers(self, tmp_path):
        content = (
            "# first\n"
            "machine db-01.corp.exampleco.internal login u password FirstSynthPw1x # rotated\n"
            "   # second, password SkippedSynth0x\n"
            "machine db-04.corp.exampleco.internal login u password SecondSynthPw2x\n"
        )
        assert _secrets(_netrc(tmp_path, content)) == [
            ("netrc-password", 2, "FirstSynthPw1x"),
            ("netrc-password", 4, "SecondSynthPw2x"),
        ]

    def test_password_that_starts_with_a_hash_is_a_password(self, tmp_path):
        content = "machine api.exampleco.nl login svc_app password #HashSynthPw5x\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, "#HashSynthPw5x")]

    def test_hash_inside_a_password_is_kept(self, tmp_path):
        content = "machine api.exampleco.nl login svc_app password Hash#SynthPw5x\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, "Hash#SynthPw5x")]


class TestNetrcPlaceholders:
    """Password values pass through the suppression rules shared with .pgpass.

    Spec: suppression-rules
    """

    @pytest.mark.parametrize("value", ["${NETRC_PASSWORD}", "$NETRC_PASSWORD", '""', "*"])
    def test_suppressed_values(self, tmp_path, value):
        content = f"machine registry.corp.exampleco.internal login deploy password {value}\n"
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == []
        assert _hosts(findings) == [(1, "registry.corp.exampleco.internal")]

    @pytest.mark.parametrize("value", ["changeme", "<password>", "xxxx", "xK9#mP2$vL5nQ@7wR"])
    def test_values_reported_as_in_pgpass(self, tmp_path, value):
        netrc = _netrc(tmp_path, f"machine db.exampleco.nl login u password {value}\n")
        pgpass = _scan_files(tmp_path, {".pgpass": f"db.exampleco.nl:5432:app:u:{value}\n"})
        assert _secrets(netrc) == [("netrc-password", 1, value)]
        assert _secrets(pgpass) == [("pgpass-password", 1, value)]


class TestNetrcMalformedInput:
    """Broken files give what can be read, without an error.

    Spec: netrc-detection
    """

    @pytest.mark.parametrize(
        "content",
        [
            "",
            "\n\n",
            "machine",
            "machine registry.corp.exampleco.internal login deploy password",
            "machine registry.corp.exampleco.internal login deploy password\n",
            'machine registry.corp.exampleco.internal login deploy password "',
            "machine registry.corp.exampleco.internal login deploy password \\",
            "password",
            "account",
            "macdef init",
            "\\",
            '"',
        ],
    )
    def test_truncated_file_gives_no_secret(self, tmp_path, content):
        assert _secrets(_netrc(tmp_path, content)) == []

    def test_file_cut_inside_the_password_reports_what_is_there(self, tmp_path):
        content = "machine registry.corp.exampleco.internal login deploy password CutSyn"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 1, "CutSyn")]

    def test_keyword_without_value_does_not_consume_the_password_keyword(self, tmp_path):
        # Read strictly, "password" would be the login and the secret a stray token.
        content = f"machine api.exampleco.nl\nlogin\npassword {NETRC_PW}\n"
        assert _secrets(_netrc(tmp_path, content)) == [("netrc-password", 3, NETRC_PW)]

    def test_value_that_equals_a_keyword_is_still_the_value(self, tmp_path):
        content = f"machine api.exampleco.nl login login password machine account {NETRC_PW}\n"
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [
            ("netrc-password", 1, "machine"),
            ("netrc-account", 1, NETRC_PW),
        ]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]

    def test_password_without_value_recovers_on_the_next_entry(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login u password\n"
            f"machine db-04.corp.exampleco.internal login u password {NETRC_PW}\n"
        )
        assert ("netrc-password", 2, NETRC_PW) in _secrets(_netrc(tmp_path, content))

    def test_binary_junk_does_not_raise(self, tmp_path):
        junk = bytes(range(1, 256)) * 40
        (tmp_path / ".netrc").write_bytes(b"machine " + junk + b" password " + junk)
        plugin = CredentialFilesPlugin()
        plugin.configure({})
        findings = plugin.scan(ScanContext(root=tmp_path, files=[Path(".netrc")]))
        assert all(f.plugin == "credential_files" for f in findings)

    def test_binary_file_is_skipped(self, tmp_path):
        entry = "machine a.corp login u password x\n"
        (tmp_path / ".netrc").write_bytes(binary_samples.png(entry))
        plugin = CredentialFilesPlugin()
        plugin.configure({})
        assert plugin.scan(ScanContext(root=tmp_path, files=[Path(".netrc")])) == []

    @pytest.mark.parametrize(
        "encode",
        [
            lambda text: b"\x00" + text.encode(),
            lambda text: text.encode("utf-16"),
            lambda text: text.encode("utf-16-le"),
            lambda text: text.encode("utf-16-be"),
        ],
        ids=["leading NUL", "utf-16 with mark", "utf-16-le", "utf-16-be"],
    )
    def test_file_with_nul_bytes_that_is_text_is_parsed(self, tmp_path, encode):
        entry = "machine a.corp login u password x\n"
        plugin = CredentialFilesPlugin()
        plugin.configure({})
        results = []
        for name, data in (("plain", entry.encode()), ("encoded", encode(entry))):
            root = tmp_path / name
            root.mkdir()
            (root / ".netrc").write_bytes(data)
            findings = plugin.scan(ScanContext(root=root, files=[Path(".netrc")]))
            results.append(sorted((f.rule_id, f.line_number, f.match) for f in findings))
        plain, encoded = results
        assert "netrc-password" in {rule for rule, _line, _match in plain}
        assert encoded == plain

    def test_one_megabyte_of_entries_is_parsed(self, tmp_path):
        entries = []
        size = 0
        while True:
            i = len(entries)
            entry = f"machine h{i}.corp.exampleco.internal login u password Synth{i}Pw\n"
            if size + len(entry) > 1_000_000:
                break
            entries.append(entry)
            size += len(entry)
        findings = _netrc(tmp_path, "".join(entries))
        assert len(_secrets(findings)) == len(_hosts(findings)) == len(entries) > 10_000
        assert findings[-1].line_number == len(entries)

    @pytest.mark.parametrize(
        "unit",
        ["password ", "login password ", '"', "\\", "#\n", "macdef m\n\n", 'password "a\\'],
    )
    def test_one_megabyte_of_one_repeated_token_is_parsed(self, tmp_path, unit):
        content = unit * (1_000_000 // len(unit))
        assert all(f.rule_id == "netrc-password" for f in _netrc(tmp_path, content))


class TestNetrcTrueNegatives:
    """Only a file named .netrc or _netrc is parsed as one.

    Spec: plugin-configuration
    """

    def test_notes_about_netrc_are_not_parsed(self, tmp_path):
        notes = (
            "# Using a netrc file\n\n"
            "Put one entry per host in `~/.netrc`:\n\n"
            "    machine api.exampleco.nl login svc_app password <your token>\n\n"
            "Never commit the password.\n"
        )
        assert _scan_files(tmp_path, {"notes.netrc.md": notes, "docs/netrc.txt": notes}) == []

    def test_prose_in_a_netrc_file_gives_nothing(self, tmp_path):
        content = "This file is kept empty on purpose.\nAsk Jan de Vries for access.\n"
        assert _netrc(tmp_path, content) == []


class TestAuthinfo:
    """.authinfo holds the netrc token stream; its ``account`` is a user name.

    Spec: netrc-detection
    """

    def test_one_line_entry_with_port(self, tmp_path):
        content = f"machine api.exampleco.nl login svc_app password {NETRC_PW} port 443\n"
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]
        assert _hosts(findings) == [(1, "api.exampleco.nl")]
        secret = next(f for f in findings if f.rule_id == "netrc-password")
        assert secret.confidence == pytest.approx(0.95)
        assert secret.metadata == {"format": "netrc"}

    def test_several_entries_in_mixed_layouts(self, tmp_path):
        content = (
            "# mail\n"
            "machine imap.exampleco.nl login jan port imaps password FirstSynthPw1x\n"
            "machine registry.corp.exampleco.internal\n"
            "  login deploy\n"
            '  password "Second Synth Pw2x"\n'
            "default login anonymous password FallbackSynthPw9x\n"
        )
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == [
            ("netrc-password", 2, "FirstSynthPw1x"),
            ("netrc-password", 5, "Second Synth Pw2x"),
            ("netrc-password", 6, "FallbackSynthPw9x"),
        ]
        assert _hosts(findings) == [
            (2, "imap.exampleco.nl"),
            (3, "registry.corp.exampleco.internal"),
        ]

    def test_account_is_a_user_name_and_is_not_reported(self, tmp_path):
        content = f"machine imap.exampleco.nl account svc_mail password {NETRC_PW} port 993\n"
        authinfo = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(authinfo) == [("netrc-password", 1, NETRC_PW)]
        # The same line in a .netrc file, where ftp(1) defines the token.
        assert ("netrc-account", 1, "svc_mail") in _secrets(_netrc(tmp_path, content))

    def test_secret_keyword_is_the_password(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login svc_app secret Kq8vAuthSynthValue51x\n"
        )
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == [("netrc-password", 1, "Kq8vAuthSynthValue51x")]
        assert _hosts(findings) == [(1, "db-01.corp.exampleco.internal")]
        secret = next(f for f in findings if f.rule_id == "netrc-password")
        assert secret.confidence == pytest.approx(0.95)

    def test_secret_keyword_in_a_netrc_file_is_an_unknown_token(self, tmp_path):
        content = (
            "machine db-01.corp.exampleco.internal login svc_app secret Kq8vAuthSynthValue51x\n"
            f"machine db-04.corp.exampleco.internal login secret password {NETRC_PW}\n"
        )
        findings = _netrc(tmp_path, content)
        assert _secrets(findings) == [("netrc-password", 2, NETRC_PW)]
        assert len(_hosts(findings)) == 2

    def test_login_without_value_does_not_consume_the_secret_keyword(self, tmp_path):
        content = "machine db-01.corp.exampleco.internal\nlogin\nsecret Kq8vAuthSynthValue51x\n"
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == [("netrc-password", 3, "Kq8vAuthSynthValue51x")]

    def test_account_value_is_still_consumed(self, tmp_path):
        # "machine" is the account name here, not the start of an entry.
        content = f"machine imap.exampleco.nl account machine password {NETRC_PW}\n"
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == [("netrc-password", 1, NETRC_PW)]
        assert _hosts(findings) == [(1, "imap.exampleco.nl")]

    def test_placeholder_password_follows_the_shared_rules(self, tmp_path):
        content = "machine registry.corp.exampleco.internal login deploy password ${AUTHINFO_PW}\n"
        findings = _netrc(tmp_path, content, name=".authinfo")
        assert _secrets(findings) == []
        assert _hosts(findings) == [(1, "registry.corp.exampleco.internal")]

    def test_encrypted_and_look_alike_files_are_not_parsed(self, tmp_path):
        content = f"machine api.exampleco.nl login svc_app password {NETRC_PW} port 443\n"
        files = {".authinfo.gpg": content, "authinfo.md": content, "docs/authinfo": content}
        assert _scan_files(tmp_path, files) == []


def _scan_cli_json(repo: Path) -> dict:
    # NER adds nothing to these paths and is slow to load.
    result = CliRunner().invoke(
        main,
        [
            "scan",
            str(repo),
            "--no-cache",
            "--non-interactive",
            "--format",
            "json",
            "--disable-plugin",
            "presidio_pii",
        ],
    )
    payload = json.loads(result.stdout)
    assert NETRC_PW not in result.stdout
    return payload


class TestNetrcEndToEnd:
    """The finding survives the pipeline and decides the classification."""

    @pytest.mark.parametrize("name", [".netrc", ".authinfo"])
    def test_one_line_entry_scans_red(self, tmp_path, name):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / name).write_text(NETRC_ONE_LINE, encoding="utf-8")
        payload = _scan_cli_json(repo)
        assert payload["tlp_level"] == "red"
        active = {(f["rule_id"], f["line_number"], f["trust_level"]) for f in payload["findings"]}
        assert ("netrc-password", 1, "confirmed") in active

    def test_account_ends_as_review_after_the_pipeline_boosts(self, tmp_path):
        """0.52 plus the credential-file and co-occurrence boosts stays below
        CONFIRMED next to machine and password, and above LOW on its own."""
        entry = "machine ftp.exampleco.nl login svc_ftp"
        layouts = {
            "one-line": f"{entry} account billing\n",
            "one-line-with-both": f"{entry} password {NETRC_PW} account AcctSynthPw4x\n",
            "keyword-per-line-last": (
                f"machine ftp.exampleco.nl\n  login svc_ftp\n  password {NETRC_PW}\n"
                "  account AcctSynthPw4x\n"
            ),
            "keyword-per-line-third": (
                "machine ftp.exampleco.nl\n  login svc_ftp\n  account AcctSynthPw4x\n"
                f"  password {NETRC_PW}\n"
            ),
            "on-its-own": f"{entry}\n\n\n\naccount AcctSynthPw4x\n",
        }
        repo = tmp_path / "repo"
        for directory, content in layouts.items():
            (repo / directory).mkdir(parents=True)
            (repo / directory / ".netrc").write_text(content, encoding="utf-8")
        payload = _scan_cli_json(repo)
        accounts = {
            f["file_path"].split("/")[0]: (f["confidence"], f["trust_level"])
            for f in payload["findings"]
            if f["rule_id"] == "netrc-account"
        }
        assert accounts == {
            "one-line": (pytest.approx(0.70), "review"),
            "one-line-with-both": (pytest.approx(0.78), "review"),
            "keyword-per-line-last": (pytest.approx(0.68), "review"),
            "keyword-per-line-third": (pytest.approx(0.72), "review"),
            "on-its-own": (pytest.approx(0.62), "review"),
        }
        assert payload["tlp_level"] == "red"

    def test_account_alone_still_decides_the_classification(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".netrc").write_text("default login anonymous account AcctSynthPw4x\n")
        payload = _scan_cli_json(repo)
        assert payload["tlp_level"] == "red"
        assert [(f["rule_id"], f["trust_level"]) for f in payload["findings"]] == [
            ("netrc-account", "review")
        ]
