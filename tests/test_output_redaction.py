"""End-to-end guarantee: no output carries unmasked secret-derived material.

Bound to:
- openspec/specs/cli-interface/spec.md (no-unmasked-finding-data-in-output)
- openspec/specs/shared-data-models/spec.md (finding-report-projection)

Every test here asserts on the *whole* of what a run produced — stdout, stderr
and every file it wrote — and never on a single field, so a new field that
starts carrying the value fails the test without anyone having to think of it.

The scan cache is the one artefact left out on purpose: it stores raw matches
by design (it has to replay them) and is covered by its own requirement. All
runs here use ``--no-cache``.

All credentials, hosts and names are synthetic.
"""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

import zeppelin
from zeppelin.cli import EXIT_CODES, _output_json, main
from zeppelin.models import Category, Finding, ScanResult, Severity, TLPLevel, TrustLevel
from zeppelin.plugins.base import registry

# ---------------------------------------------------------------------------
# Fixture repository
# ---------------------------------------------------------------------------

# Each password is written so that a *fragment* leak is caught too: the parts
# on either side of a reserved character carry their own distinctive word.
PW_PLAIN = "Zq8PlainSynthPw3x"
PW_AT = "Zq8AtHeadSynth@AtTailSynth7x"
PW_COLON = "Zq8ColonHeadSynth:ColonTailSynth7x"
PW_SLASH = "Zq8SlashHeadSynth/SlashTailSynth7x"
PW_BOTH = "Zq8BothHeadSynth@BothMidSynth/BothTailSynth7x"
PW_PERCENT = "Zq8PctHeadSynth%40PctTailSynth7x"
PW_QUERY = "Zq8QuerySynthPw3x"
PW_TOKEN = "Zq8TokenSynthPw3x"
PW_FTP = "Zq8FtpSynthPw3x"
PW_JSON = "Zq8JsonSynthPw3x"
PW_YAML = "Zq8YamlSynthPw3x"
PW_ODBC = "Zq8OdbcSynthPw3x"
PW_DOCKER = "Zq8DockerSynthPw3x"
PW_REGISTRY = "Zq8RegistrySynthPw3x"
PW_PGPASS = "Zq8PgpassSynthPw3x"
# "@" followed by a character that ends the URL authority: the text between
# them is what a URL parser takes for the host.
PW_AT_HASH = "Zq8HashHeadSynth@HashMidSynth#HashTailSynth7x"
PW_AT_QM = "Zq8QmHeadSynth@QmMidSynth?QmTailSynth7x"
PW_AT_SLASH_HOSTLIKE = "Zq8HlkHeadSynth@hlkmidsynth.corp.exampleco.internal/HlkTailSynth7x"
PW_BRACKET_OPEN = "Zq8BrkHeadSynth[BrkTailSynth7x"
PW_BRACKET_CLOSE = "Zq8BrcHeadSynth]BrcTailSynth7x"
# "@" followed by a character the URL pattern stops at: the match is cut off
# inside the password and the truncated URL looks complete. One per character.
CUT_CHARS = {"Apos": "'", "Quote": '"', "Tick": "`", "Lt": "<", "Gt": ">", "Space": " "}
PW_CUT = {
    name: f"Zq8Cut{name}HeadSynth@Cut{name}MidSynth{char}Cut{name}TailSynth7x"
    for name, char in CUT_CHARS.items()
}
PW_BARE_V6 = "Zq8BareV6SynthPw3x"
# A URL literal split across two lines inside its password, after an "@": the
# first line reads as a complete URL whose host is the middle part.
PW_SPLIT = ("Zq8SplitHeadSynth@SplitMidSynth", "SplitTailSynth7x")
# The same, with a *host-shaped* fragment followed by digits: the first line
# reads as a complete URL with a host and a port, so the fragment is reported
# as a host finding. Its two parts are joined to give the real password.
PW_URL2 = ("Zq8Url2HeadSynth@frag2.zq9synthhost.lan:64999", "77Url2TailSynth7x")
# Oracle easy-connect: credentials inside the ODBC server value.
PW_EZ = "Zq8EzHeadSynth7x"
PW_EZ_PASSWORD = "Zq8EzPwSynth7x"
PW_ODBC_PUBLIC = "Zq8OdbcPubSynthPw3x"
# Docker registry keys written with a credential in them.
PW_REG_BARE = "Zq8RegBareSynthPw3x"
PW_REG_PATH = "Zq8RegPathSynthPw3x"
PW_REG_QUERY = "Zq8RegQuerySynthPw3x"
# A JSON key that is itself a credentialed URL.
PW_KEY_URL = "Zq8KeyUrlSynthPw3x"
PW_KEY_VALUE = "Zq8KeyValSynthPw3x"
# A JWT whose header carries free text where the algorithm name belongs.
PW_JWT_ALG = "Zq8JwtAlgSynthPw3x"
JWT_SIG = "Zq8JwtSigSynthValueForTestingOnly7x1234"

DOCKER_AUTH = base64.b64encode(f"deploy:{PW_DOCKER}".encode()).decode()


def _docker_auth(n: int) -> str:
    """A distinct base64 ``auth`` per registry, so the findings do not merge."""
    return base64.b64encode(f"deploy:Zq8Docker{n}SynthPw3x".encode()).decode()


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


JWT_PAYLOAD = _b64url({"sub": "svc-payments", "iss": "exampleco", "exp": 1700003600})
JWT_PLAIN = f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}.{JWT_PAYLOAD}.{JWT_SIG}"
JWT_ODD_HEADER = f"{_b64url({'alg': PW_JWT_ALG, 'typ': PW_JWT_ALG})}.{JWT_PAYLOAD}.{JWT_SIG}"

# What must never appear, anywhere. Masking shows at most the first four
# characters of a match that is not a credential, so each needle is the part
# *after* a possible visible prefix — long enough that no masked value can
# contain it. That no credential shows a prefix either is asserted on its own
# (``PASSWORD_HEAD``).
NEEDLES = [
    "PlainSynthPw3x",
    "AtHeadSynth",
    "AtTailSynth",
    "ColonHeadSynth",
    "ColonTailSynth",
    "SlashHeadSynth",
    "SlashTailSynth",
    "BothHeadSynth",
    "BothMidSynth",
    "BothTailSynth",
    "PctHeadSynth",
    "PctTailSynth",
    "QuerySynthPw3x",
    "TokenSynthPw3x",
    "FtpSynthPw3x",
    "JsonSynthPw3x",
    "YamlSynthPw3x",
    "OdbcSynthPw3x",
    "DockerSynthPw3x",
    "RegistrySynthPw3x",
    "PgpassSynthPw3x",
    DOCKER_AUTH[4:],
    "HashHeadSynth",
    "HashMidSynth",
    "HashTailSynth",
    "QmHeadSynth",
    "QmMidSynth",
    "QmTailSynth",
    "HlkHeadSynth",
    "HlkMidSynth",
    "HlkTailSynth",
    "BrkHeadSynth",
    "BrkTailSynth",
    "BrcHeadSynth",
    "BrcTailSynth",
    "EzHeadSynth",
    "EzPwSynth",
    "OdbcPubSynthPw3x",
    "RegBareSynth",
    "RegPathSynth",
    "RegQuerySynth",
    "KeyUrlSynth",
    "KeyValSynth",
    "JwtAlgSynth",
    "JwtSigSynthValue",
    "Docker1SynthPw3x",
    "Docker2SynthPw3x",
    "Docker3SynthPw3x",
    _docker_auth(1)[4:],
    "BareV6SynthPw3x",
    "SplitHeadSynth",
    "SplitMidSynth",
    "SplitTailSynth",
    *(f"Cut{name}{part}Synth" for name in CUT_CHARS for part in ("Head", "Mid", "Tail")),
]

PERSON_NEEDLES = ["Mueller", "de Vries", "Pieter"]

# Every synthetic password of this module starts with these characters.
PASSWORD_HEAD = "Zq8"


def _write_repo(root: Path) -> None:
    """A small repository with credentials in every place the brief names."""
    host = "corp.exampleco.internal"
    (root / ".env").write_text(
        "\n".join(
            [
                f"DATABASE_URL=postgres://svc_app:{PW_PLAIN}@db-01.{host}:5432/app",
                f"REDIS_URL=redis://:{PW_AT}@cache-01.{host}:6379/0",
                f"MONGO_URL=mongodb://svc_app:{PW_COLON}@mongo-01.{host}:27017/app",
                f"AMQP_URL=amqp://svc_app:{PW_SLASH}@mq-01.{host}:5672/vhost",
                f"LDAP_URL=ldap://svc_app:{PW_BOTH}@ldap-01.{host}:389/dc=exampleco",
                f"MYSQL_URL=mysql://svc_app:{PW_PERCENT}@mysql-01.{host}:3306/app",
                f"REPLICA_URL=postgresql://svc_ro@db-02.{host}:5432/app"
                f"?password={PW_QUERY}&sslmode=require",
                f"EXPORT_URL=https://api.{host}/v1/export?token={PW_TOKEN}",
                f"DROP_URL=ftp://deploy:{PW_FTP}@files.{host}/drop",
                f"HASH_URL=postgres://svc_app:{PW_AT_HASH}@db-05.{host}:5432/app",
                f"QM_URL=postgres://svc_app:{PW_AT_QM}@db-06.{host}:5432/app",
                f"HLK_URL=postgres://svc_app:{PW_AT_SLASH_HOSTLIKE}@db-07.{host}:5432/app",
                f"BRK_URL=postgres://svc_app:{PW_BRACKET_OPEN}@db-08.{host}:5432/app",
                f"BRC_URL=postgres://svc_app:{PW_BRACKET_CLOSE}@db-09.{host}:5432/app",
                f"SESSION_JWT={JWT_PLAIN}",
                f"LEGACY_JWT={JWT_ODD_HEADER}",
                # Lines 17-22: one per character the URL pattern stops at.
                *(
                    f"CUT_{name.upper()}_URL=postgres://svc_app:{pw}@db-11.{host}:5432/app"
                    for name, pw in PW_CUT.items()
                ),
                # Line 23: an IPv6 host without brackets.
                f"V6_URL=postgres://svc_app:{PW_BARE_V6}@fd00:10::5/app",
                "",
            ]
        )
    )
    (root / "config").mkdir()
    (root / "config" / "app.json").write_text(
        json.dumps(
            {
                "service": "payments-api",
                "database": {
                    "url": f"jdbc:postgresql://svc_app:{PW_JSON}@db-03.{host}:5432/app",
                },
            },
            indent=2,
        )
        + "\n"
    )
    (root / "config" / "app.yaml").write_text(
        "service: payments-api\n"
        "broker:\n"
        f'  url: "amqps://svc_app:{PW_YAML}@mq-02.{host}:5671/vhost"\n'
    )
    (root / "config" / "keys.json").write_text(
        json.dumps(
            {f"postgres://svc_app:{PW_KEY_URL}@db-10.{host}/db_password": PW_KEY_VALUE},
            indent=2,
        )
        + "\n"
    )
    (root / "settings.py").write_text(
        f'CONN = "Server=sql-01.{host},1433;Database=app;User Id=svc_app;Password={PW_ODBC};"\n'
        f'ORA = "Data Source=svc_app/{PW_EZ}@ora-01.{host}:1521/ORCL;Password={PW_EZ_PASSWORD};"\n'
        # A public host: the only case in which the ODBC host finding is not
        # merged into the infrastructure plugin's internal-hostname finding.
        f'PUB = "Server=sql-01.exampleco.example,1433;Database=app;Password={PW_ODBC_PUBLIC};"\n'
        "SPLIT = (\n"
        f'    "postgres://svc_app:{PW_SPLIT[0]}"\n'
        f'    "{PW_SPLIT[1]}@db-12.{host}:5432/app"\n'
        ")\n"
        f'URL2 = ("postgres://svc_app:{PW_URL2[0]}"\n'
        f'        "{PW_URL2[1]}@db-22.{host}:5432/app")\n'
    )
    (root / ".docker").mkdir()
    (root / ".docker" / "config.json").write_text(
        json.dumps(
            {
                "auths": {
                    f"https://deploy:{PW_REGISTRY}@registry.{host}": {"auth": DOCKER_AUTH},
                    # No scheme: nothing for a URL scrubber to recognise.
                    f"deploy:{PW_REG_BARE}@registry2.{host}": {"auth": _docker_auth(1)},
                    f"https://registry3.{host}:5000/v2/{PW_REG_PATH}/": {"auth": _docker_auth(2)},
                    f"registry4.{host}/?token={PW_REG_QUERY}": {"auth": _docker_auth(3)},
                }
            },
            indent=1,
        )
        + "\n"
    )
    (root / ".pgpass").write_text(f"db-04.{host}:5432:app:svc_app:{PW_PGPASS}\n")
    (root / "notes.txt").write_text(
        "Meeting notes\n\n"
        "The contract was signed by Klaus Mueller and reviewed by Jan de Vries on Monday.\n"
        "Contact: Pieter Bakker for the rollout.\n"
    )
    # A false-positive hint, so that name takes presidio's hint-penalty branch
    # and the metadata keys written there show up in the output. (The hint
    # word itself is configuration and is logged at -v, so the needle for
    # this person is the first name.)
    # And one for structured_pii, whose finding for the value below is
    # returned marked (reported as suppressed) with the option's key set.
    (root / ".zeppelin.toml").write_text(
        '[plugins.presidio_pii]\nfalse_positive_hints = ["bakker"]\n'
        '[plugins.structured_pii]\nfalse_positive_hints = ["fictitious"]\n'
    )
    (root / "config" / "vendor.json").write_text(
        json.dumps({"account_owner": {"full_name": "Fictitious Holdings"}}, indent=2) + "\n"
    )
    (root / "config" / "contact.json").write_text(
        json.dumps(
            {
                "owner": {
                    "first_name": "Klaus",
                    "last_name": "Mueller",
                    "date_of_birth": "1980-02-29",
                }
            },
            indent=2,
        )
        + "\n"
    )
    (root / "people.csv").write_text(
        "name,email,phone\n"
        "Klaus Mueller,klaus.mueller@exampleco.example,+49 30 1234567\n"
        "Jan de Vries,jan.devries@exampleco.example,+31 6 12345678\n"
    )


def _files_under(root: Path) -> set[Path]:
    return {p for p in root.rglob("*") if p.is_file()}


# Metadata keys that held a host, a port or a source. No finding has them.
POSITIONAL_KEYS = {
    "hostname",
    "host",
    "source_url",
    "source_connection_string",
    "registry",
    "registry_key",
}

# Metadata keys that say where a host is. A credential finding has none of them.
HOST_DERIVED_KEYS = {
    "hostname",
    "host",
    "host_class",
    "source_url",
    "source_connection_string",
    "registry",
    "registry_key",
}


def _assert_no_needle(label: str, text: str, needles: list[str] = NEEDLES) -> None:
    # Case-insensitive: a URL parser lowercases what it takes for the host, so
    # a password fragment mistaken for a host would otherwise slip through.
    haystack = text.lower()
    found = [n for n in needles if n.lower() in haystack]
    assert not found, f"{label} carries unmasked credential material: {found}"


def _assert_no_run_of(secret: str, label: str, text: str, length: int = 5) -> None:
    """No run of ``secret`` longer than the masked prefix occurs in ``text``.

    A masked value shows at most four characters, so every window of five is checked:
    this catches a few characters of a password surfacing in an unexpected
    position, which a hand-picked needle would miss. Windows made of digits
    alone are left to ``_assert_no_port_like`` — five digits in a row also
    occur by chance in a timing figure.
    """
    low = secret.lower()
    windows = {low[i : i + length] for i in range(len(low) - length + 1)}
    windows = {w for w in windows if not w.isdigit()}
    found = sorted(windows & _windows(text.lower(), length))
    assert not found, f"{label} carries runs of a password: {found}"


def _assert_no_port_like(digits: str, label: str, text: str) -> None:
    """The digits of a password that look like a port are not printed as one."""
    for shape in (f":{digits}", f'"{digits}"', f" {digits} "):
        assert shape not in text, f"{label} carries password digits as {shape!r}"


def _windows(text: str, length: int) -> set[str]:
    return {text[i : i + length] for i in range(len(text) - length + 1)}


def _masked(value: str) -> str:
    """The report form of a credential, of a match on the line of one, and of
    a copy of a match in a description or metadata value: asterisks only."""
    return "*" * len(value)


def _prefix_length(length: int) -> int:
    """Characters shown of a match that is not RED and not on a RED line."""
    if length < 8:
        return 0
    return 2 if length < 12 else 3 if length < 16 else 4


@pytest.fixture
def repo(tmp_path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _write_repo(root)
    return root


def _scan(repo: Path, tmp_path: Path, *args: str):
    """Run ``zeppelin scan`` in-process and return (result, files written)."""
    before = _files_under(tmp_path)
    summary = tmp_path / "out" / "summary.json"
    summary.parent.mkdir(exist_ok=True)
    result = CliRunner().invoke(
        main,
        ["scan", str(repo), "--no-cache", "--summary-json-out", str(summary), *args],
    )
    written = _files_under(tmp_path) - before
    return result, written


def _assert_run_is_clean(result, written: set[Path], needles: list[str] = NEEDLES) -> None:
    _assert_no_needle("stdout", result.stdout, needles)
    _assert_no_needle("stderr", result.stderr, needles)
    for path in written:
        _assert_no_needle(f"written file {path.name}", path.read_text(), needles)


# ---------------------------------------------------------------------------
# Built-in plugins, every output format
# ---------------------------------------------------------------------------

FORMAT_ARGS = {
    "json": ["--non-interactive", "--format", "json"],
    "json-show-suppressed": ["--non-interactive", "--format", "json", "--show-suppressed"],
    "json-group-by-rule": ["--non-interactive", "--format", "json", "--group-by", "rule"],
    "json-group-by-category": ["--non-interactive", "--format", "json", "--group-by", "category"],
    "sarif": ["--non-interactive", "--format", "sarif"],
    "result-json": ["--non-interactive", "--format", "result-json"],
    "plain": ["--non-interactive"],
    "plain-everything": [
        "--non-interactive",
        "--verbose",
        "--show-allowed",
        "--show-suppressed",
        "--timing",
    ],
    "rich": [],
    "rich-everything": ["--verbose", "--show-allowed", "--show-suppressed", "--timing"],
}


class TestCredentialedUrlsNeverReachOutput:
    """SPEC cli-interface/no-unmasked-finding-data-in-output."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_credential_in_stdout_stderr_or_written_files(self, repo, tmp_path, fmt):
        result, written = _scan(repo, tmp_path, *FORMAT_ARGS[fmt])

        # The run must have found the credentials, or "nothing leaked" is vacuous.
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        assert written, "--summary-json-out wrote nothing"
        _assert_run_is_clean(result, written)

        # The split literal with a host-shaped fragment and digits after it:
        # not even five consecutive characters of that password, anywhere.
        password = "".join(PW_URL2)
        outputs = {"stdout": result.stdout, "stderr": result.stderr}
        outputs.update({f"written file {path.name}": path.read_text() for path in written})
        for label, text in outputs.items():
            _assert_no_run_of(password, label, text)
            _assert_no_port_like("64999", label, text)

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_prefix_of_a_password_in_stdout_stderr_or_written_files(self, repo, tmp_path, fmt):
        """Not the first characters either: a masked credential shows none."""
        result, written = _scan(repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        _assert_run_is_clean(result, written, [PASSWORD_HEAD])

    def test_the_fixture_exercises_the_leaking_detectors(self, repo, tmp_path):
        """Guard against the fixture rotting into a scan that finds nothing."""
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        rules = json.loads(result.stdout)["counts_by_rule"]["active"]
        for rule in (
            "connection-string",
            "connection-string-host",
            "odbc-connection-string",
            "pgpass-password",
            "docker-auth-password",
            "docker-auth-registry",
            "jwt",
        ):
            assert rules.get(rule), f"fixture no longer triggers {rule}: {rules}"

    def test_context_stays_in_json_metadata(self, repo, tmp_path):
        """The fix removes credentials and hosts from where they do not belong;
        it must not throw the rest of the context away.

        The credential finding keeps its scheme and the adjustment reasons; the
        host finding keeps host class and a credential-free ``source_url``; and
        no value of a built-in plugin is withheld.
        """
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        findings = json.loads(result.stdout)["findings"]
        assert "[redacted" not in result.stdout

        secret = next(
            f for f in findings if f["rule_id"] == "connection-string" and f["line_number"] == 1
        )
        assert secret["file_path"] == ".env"
        assert secret["metadata"]["scheme"] == "postgres"
        assert secret["metadata"]["file_type_context"] == "key=DATABASE_URL"

        # Host findings carry the scheme and, for a certain host, its class —
        # and nothing positional (checked for every finding in the test below).
        hosts = [f for f in findings if f["rule_id"] == "connection-string-host"]
        assert len([f for f in hosts if "host_class" in f["metadata"]]) >= 5
        for host in hosts:
            assert host["metadata"]["scheme"]
            assert host["metadata"].get("host_class", "internal") in (
                "internal",
                "private",
                "public",
            )

    def test_no_finding_stores_a_host_a_port_or_a_source(self, repo, tmp_path):
        """A host is reported as the match of an INFRASTRUCTURE finding and
        nowhere else: no finding of any category has a positional key."""
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json-show-suppressed"])
        payload = json.loads(result.stdout)
        findings = payload["findings"] + payload["suppressed"]
        assert {f["rule_id"] for f in findings} >= {
            "connection-string-host",
            "odbc-connection-string-host",
            "pgpass-host",
            "docker-auth-registry",
        }
        for f in findings:
            assert not POSITIONAL_KEYS & set(f["metadata"]), (f["rule_id"], f["metadata"])

    def test_split_literal_fragment_is_a_masked_host_finding_and_nothing_more(
        self, repo, tmp_path
    ):
        """The host-shaped piece of a password split across lines.

        It is reported as a host — a detection problem of passwords containing
        URL delimiters — but all that is printed for it is its masked match,
        the scheme and a class word. The masked match shows no character: the
        fragment is on the line of the credential it is a piece of.
        """
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        findings = json.loads(result.stdout)["findings"]
        fragment = "frag2.zq9synthhost.lan"
        (host,) = [
            f
            for f in findings
            if f["rule_id"] == "connection-string-host"
            and f["file_path"] == "settings.py"
            and f["match_length"] == len(fragment)
        ]
        assert host["match_redacted"] == _masked(fragment)
        own = {k: v for k, v in host["metadata"].items() if k in ("scheme", "host_class")}
        assert own == {"scheme": "postgres", "host_class": "internal"}
        assert "64999" not in json.dumps(host)

    def test_no_credential_finding_carries_a_host(self, repo, tmp_path):
        """SPEC cli-interface/no-unmasked-finding-data-in-output — hosts.

        Over every SECRET finding of every plugin, suppressed ones included:
        no key that says where a host is, and no host name of the fixture
        anywhere in what is printed for the finding.
        """
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json-show-suppressed"])
        payload = json.loads(result.stdout)
        secrets = [
            f for f in payload["findings"] + payload["suppressed"] if f["category"] == "secret"
        ]
        assert len(secrets) >= 30
        for f in secrets:
            assert not HOST_DERIVED_KEYS & set(f["metadata"]), (f["rule_id"], f["metadata"])
            printed = json.dumps({k: v for k, v in f.items() if k != "file_path"})
            assert "exampleco" not in printed.lower(), f

        # The hosts are still reported — by INFRASTRUCTURE findings, masked.
        hosts = [f for f in payload["findings"] if f["category"] == "infrastructure"]
        assert len(hosts) >= 20
        for f in hosts:
            assert f["match_redacted"].endswith("*")

    def test_ambiguous_hosts_keep_no_host_metadata(self, repo, tmp_path):
        """A password with "@" then "#", "?" or "/": the parsed host is a fragment.

        Looked for by line, so it stays specific: those lines must carry no
        host-derived metadata from the connection-string detector at all.
        """
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        findings = json.loads(result.stdout)["findings"]
        # HASH_URL, QM_URL, HLK_URL; the six CUT_*_URL lines; the bare IPv6 one.
        ambiguous_lines = {10, 11, 12, *range(17, 23), 23}
        hits = [
            f
            for f in findings
            if f["file_path"] == ".env"
            and f["line_number"] in ambiguous_lines
            and f["rule_id"] in ("connection-string", "connection-string-host")
        ]
        assert {f["line_number"] for f in hits} == ambiguous_lines
        for f in hits:
            assert not {"hostname", "host_class", "source_url"} & set(f["metadata"]), f
            assert f["metadata"]["scheme"] == "postgres"

    def test_odbc_server_value_with_credentials_keeps_no_host_metadata(self, repo, tmp_path):
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        findings = json.loads(result.stdout)["findings"]
        (ora,) = [
            f
            for f in findings
            if f["rule_id"] == "odbc-connection-string" and f["line_number"] == 2
        ]
        assert not {"hostname", "host_class", "source_connection_string"} & set(ora["metadata"])

    def test_jwt_header_metadata_is_a_vocabulary(self, repo, tmp_path):
        # Without gitleaks: its own "jwt" rule wins deduplication when the
        # binary is installed, and this is about the secrets_regex metadata.
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"], "--disable-plugin", "gitleaks")
        findings = json.loads(result.stdout)["findings"]
        tokens = {
            f["line_number"]: f["metadata"]
            for f in findings
            if f["rule_id"] == "jwt" and f["file_path"] == ".env"
        }
        plain, odd = tokens[15], tokens[16]  # SESSION_JWT, LEGACY_JWT
        assert (plain["alg"], plain["typ"]) == ("HS256", "JWT")
        assert (odd["alg"], odd["typ"]) == ("other", "other")
        for meta in (plain, odd):
            assert (meta["has_exp"], meta["has_sub"], meta["has_iss"]) == (True, True, True)
            assert meta["claim_count"] == 3


class TestMatchFieldsAreUnchanged:
    """SPEC cli-interface/output-formats — ``match_redacted`` and ``match_length``.

    Consumers key on these two fields. Whatever changes around them (which
    metadata a finding carries, how it is projected), they are a function of
    the raw match, of whether the finding is a credential and of whether one
    was reported on its line, and of nothing else: asterisks for the whole
    match, after a short prefix where no credential is involved, and the
    length.
    """

    @staticmethod
    def _raw_matches(repo: Path) -> dict[str, str]:
        """Finding id -> raw match, from the scanner itself."""
        return {f.id: f.match for f in TestMatchFieldsAreUnchanged._scanned(repo)}

    @staticmethod
    def _scanned(repo: Path) -> list[Finding]:
        from zeppelin.config import load_config
        from zeppelin.scanner import Scanner

        result = Scanner(load_config(repo), cache_mode="off").scan(repo)
        return result.findings + result.suppressed

    def test_json_match_fields_are_a_function_of_the_raw_match(self, repo, tmp_path):
        scanned = self._scanned(repo)
        raw = {f.id: f for f in scanned}
        secrets = [f for f in scanned if f.category == Category.SECRET]
        secret_lines = {(f.file_path, f.line_number) for f in secrets}
        # A credential without a line number can be anywhere in its file.
        secret_files = {f.file_path for f in secrets if f.line_number is None}
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json-show-suppressed"])
        payload = json.loads(result.stdout)
        findings = payload["findings"] + payload["suppressed"]
        assert {f["id"] for f in findings} == set(raw)
        assert len(findings) >= 80
        shown_lengths = set()
        for f in findings:
            match = raw[f["id"]].match
            near_secret = (
                f["file_path"] in secret_files
                or (f["file_path"], f["line_number"]) in secret_lines
            )
            shown = 0 if near_secret else _prefix_length(len(match))
            shown_lengths.add(shown)
            expected = match[:shown] + "*" * (len(match) - shown)
            assert f["match_redacted"] == expected, f["rule_id"]
            assert f["match_length"] == len(match), f["rule_id"]
        # The fixture exercises every prefix length, or the loop proves little.
        assert shown_lengths == {0, 2, 3, 4}

    def test_json_match_fields_for_a_credentialed_url_and_its_host(self, repo, tmp_path):
        """Literal values, so a change to the masking itself fails here too."""
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        by_rule = {
            f["rule_id"]: f
            for f in json.loads(result.stdout)["findings"]
            if f["file_path"] == ".env" and f["line_number"] == 1
        }
        url = f"postgres://svc_app:{PW_PLAIN}@db-01.corp.exampleco.internal:5432/app"
        assert len(url) == 75
        secret, host = by_rule["connection-string"], by_rule["connection-string-host"]
        assert (secret["match_redacted"], secret["match_length"]) == ("*" * 75, 75)
        # The host is on the line of the credential: no prefix either.
        assert (host["match_redacted"], host["match_length"]) == ("*" * 29, 29)

    def test_json_match_fields_for_findings_away_from_any_credential(self, repo, tmp_path):
        """Literal values for the prefix a match keeps when no credential is near."""
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        redacted = {
            (f["file_path"], f["line_number"], f["rule_id"]): f["match_redacted"]
            for f in json.loads(result.stdout)["findings"]
        }
        # "+49 30 1234567" is reported without its blanks: twelve characters.
        assert redacted["people.csv", 2, "phone"] == "+49" + "*" * 9
        assert redacted["people.csv", 2, "person-name"] == "Kla" + "*" * 10
        assert redacted["config/contact.json", 5, "key-inferred-dob"] == "19" + "*" * 8
        # "Klaus", five characters: a quarter of it is one character, so none.
        assert redacted["config/contact.json", 3, "key-inferred-name"] == "*****"

    def test_plain_output_shows_the_same_redacted_match_and_length(self, repo, tmp_path):
        raw = self._raw_matches(repo)
        json_run, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        plain_run, _ = _scan(repo, tmp_path, "--non-interactive")
        lines = plain_run.stdout.splitlines()
        for f in json.loads(json_run.stdout)["findings"]:
            cell = f"{f['match_redacted']} (len={len(raw[f['id']])})"
            location = f"{f['file_path']}:{f['line_number'] or '?'}"
            assert any(
                f" {f['rule_id']} " in line and location in line and line.rstrip().endswith(cell)
                for line in lines
            ), (f["rule_id"], location)

    def test_sarif_carries_no_match_and_no_metadata(self, repo, tmp_path):
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["sarif"])
        run = json.loads(result.stdout)["runs"][0]
        assert len(run["results"]) >= 80
        for entry in run["results"]:
            assert set(entry) <= {
                "ruleId",
                "level",
                "message",
                "locations",
                "properties",
                "suppressions",
            }
            assert set(entry["properties"]) == {"trustLevel"}


class TestEveryEmittedKeyIsDeclared:
    """Drift guard: a key a plugin starts writing must be declared or reduced.

    An undeclared key fails safe (it is printed as ``[redacted-key-N]``), but
    silently: the context just disappears from reports. This makes it loud.
    """

    def test_emitted_keys_equal_declared_keys_for_every_plugin(self, repo, tmp_path):
        """Both directions, from the declarations themselves.

        - A key a plugin emits must be declared (or be a pipeline key).
        - A key a plugin declares must be emitted by this fixture: a branch
          the fixture does not reach is a branch where a new key would go
          unnoticed, and a declared key nothing emits should not be declared.
        """
        from zeppelin.redaction import PIPELINE_METADATA_KEYS

        # gitleaks is disabled so the result does not depend on the binary
        # (where installed, its rules win deduplication over secrets_regex
        # for JWTs); its keys are covered by the unit test below.
        result, _ = _scan(
            repo, tmp_path, *FORMAT_ARGS["json-show-suppressed"], "--disable-plugin", "gitleaks"
        )
        payload = json.loads(result.stdout)
        assert "[redacted" not in result.stdout
        seen: dict[str, set[str]] = {}
        for f in payload["findings"] + payload.get("suppressed", []):
            seen.setdefault(f["plugin"], set()).update(f["metadata"])

        plugins = [name for name in registry.default_names if name != "gitleaks"]
        assert len(plugins) >= 6
        for plugin in plugins:
            declared = registry.public_metadata_keys(plugin)
            emitted = seen.get(plugin, set())
            undeclared = emitted - declared - PIPELINE_METADATA_KEYS
            assert not undeclared, f"{plugin} emits keys it does not declare: {undeclared}"
            unexercised = declared - emitted
            assert not unexercised, f"fixture never makes {plugin} emit {unexercised}"

    def test_gitleaks_keys_are_declared(self, tmp_path):
        """Unit-level, so it does not depend on the gitleaks binary.

        Both directions, over the two kinds of finding the plugin produces: a
        plain one, and one flagged because gitleaks reported it under a file
        name that two files share (the only finding the two attribution keys
        are set on).
        """
        from zeppelin.models import ScanContext
        from zeppelin.plugins.gitleaks import GitleaksPlugin
        from zeppelin.redaction import public_metadata

        plugin = GitleaksPlugin()
        finding = plugin._convert(
            {
                "RuleID": "generic-api-key",
                "File": "src/settings.py",
                "StartLine": 12,
                "Secret": "Zq8GitleaksSynthPw3x",
                "Match": "api_key = 'Zq8GitleaksSynthPw3x'",
                "Description": "Detected a Generic API Key",
                "Entropy": 3.9,
                "Fingerprint": "src/settings.py:generic-api-key:12",
            },
            tmp_path,
        )
        plain = {
            "gitleaks_rule": "generic-api-key",
            "entropy": 3.9,
            "fingerprint": "src/settings.py:generic-api-key:12",
        }
        assert finding.metadata == plain
        assert public_metadata(finding) == plain

        # gitleaks writes each byte of a file name that is not valid UTF-8 as
        # U+FFFD, so these two in-scope names (bytes 0xe9 and 0xe8, held as
        # surrogate escapes) share one reported name. Neither file holds the
        # secret, so the finding is reported against both, flagged.
        twins = ["conf\udce8.env", "conf\udce9.env"]
        reported = plugin._convert(
            {
                "RuleID": "generic-api-key",
                "File": "conf\ufffd.env",
                "StartLine": 1,
                "Secret": "Zq8GitleaksSynthPw3x",
                "Entropy": 3.9,
                "Fingerprint": "conf\ufffd.env:generic-api-key:1",
            },
            tmp_path,
        )
        flagged = plugin._filter_excluded(
            [reported], ScanContext(root=tmp_path, files=[Path(name) for name in twins])
        )
        assert [f.file_path for f in flagged] == twins
        attribution = {
            "file_attribution": "ambiguous-file-name",
            "file_attribution_candidates": ["conf\\xe8.env", "conf\\xe9.env"],
        }
        report = tmp_path / "report.json"
        report.write_text(
            json.dumps([{"RuleID": "generic-api-key", "File": "a.env", "Secret": "CHANGEME"}])
        )
        (placeholder,) = plugin._parse_report(report, tmp_path, returncode=1)
        assert public_metadata(placeholder)["suppress_placeholder_values"] is True

        emitted = set(finding.metadata) | set(placeholder.metadata)
        for copy in flagged:
            emitted |= set(copy.metadata)
            assert public_metadata(copy) == {
                "gitleaks_rule": "generic-api-key",
                "entropy": 3.9,
                "fingerprint": "conf\ufffd.env:generic-api-key:1",
                **attribution,
            }
        assert emitted == registry.public_metadata_keys("gitleaks")


# ---------------------------------------------------------------------------
# Verbose logging — real process, real stderr
# ---------------------------------------------------------------------------


class TestVerboseLogging:
    """SPEC cli-interface/no-unmasked-finding-data-in-output — logs."""

    def test_verbose_stderr_carries_no_match(self, repo, tmp_path):
        """``-v`` prints DEBUG logs of every plugin to stderr.

        Run as a real process: under pytest the root logger already has
        handlers, so the CLI's ``logging.basicConfig`` would be a no-op and an
        in-process run would not see what a user's terminal or CI log gets.
        gitleaks is disabled so the test does not depend on the binary; its
        log lines are covered in test_gitleaks_plugin.py.
        """
        summary = tmp_path / "summary.json"
        env = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join(
                [str(Path(zeppelin.__file__).parents[1]), os.environ.get("PYTHONPATH", "")]
            ),
        }
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from zeppelin.cli import _cli_entry; _cli_entry()",
                "scan",
                str(repo),
                "--no-cache",
                "--non-interactive",
                "--verbose",
                "--disable-plugin",
                "gitleaks",
                "--format",
                "json",
                "--summary-json-out",
                str(summary),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
        assert proc.returncode == EXIT_CODES[TLPLevel.RED], proc.stderr
        # Verbose really was on, and the person detector really did log.
        assert "zeppelin.scanner: Plugin 'secrets_regex'" in proc.stderr
        assert "zeppelin.plugins.presidio_pii: PERSON '" in proc.stderr

        everything = NEEDLES + PERSON_NEEDLES
        _assert_no_needle("stderr", proc.stderr, everything)
        _assert_no_needle("stdout", proc.stdout, everything)
        _assert_no_needle("summary file", summary.read_text(), everything)


# ---------------------------------------------------------------------------
# The contract for plugins that do not exist yet
# ---------------------------------------------------------------------------

LEAK_MATCH = "Zq8LeakyMatchSynthPw3x"
LEAK_OTHER = "Zq8LeakyOtherSynthPw3x"
LEAK_URL_PW = "Zq8LeakyUrlSynthPw3x"
LEAK_SUPPRESSED = "Zq8LeakySuppressedSynthPw3x"
LEAK_KEY_NAME = "Zq8LeakyKeyNameSynthPw3x"
LEAK_NEEDLES = [
    "LeakyMatchSynthPw3x",
    "LeakyOtherSynthPw3x",
    "LeakyUrlSynthPw3x",
    "LeakySuppressedSynthPw3x",
    "LeakyKeyNameSynthPw3x",
]


class _LeakyPlugin:
    """A plugin written without any thought for what ends up in a report.

    It does everything a future plugin author might do by accident: copies the
    raw match into metadata and into the description, stores the surrounding
    line, stores a *different* secret than its own match, keeps the source URL
    with its credentials — and declares some of those keys public.
    """

    name = "leaky_fixture"
    version = "0.0.1"
    categories: ClassVar[list[Category]] = [Category.SECRET, Category.INFRASTRUCTURE]
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {"declared_copy", "declared_url", "declared_nested"}
    )

    @classmethod
    def config_schema(cls):
        return []

    def configure(self, config):
        pass

    def scan(self, context):
        url = f"postgres://svc_app:{LEAK_URL_PW}@db-09.corp.exampleco.internal:5432/app"
        return [
            Finding(
                rule_id="leaky-secret",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=0.95,
                file_path="app.cfg",
                line_number=1,
                match=LEAK_MATCH,
                description=f"Leaky secret {LEAK_MATCH} taken from {url}",
                plugin=self.name,
                metadata={
                    # Undeclared: nothing but default-deny can stop these.
                    "raw_match": LEAK_MATCH,
                    "raw_line": f"api_key = {LEAK_MATCH}",
                    "other_secret": LEAK_OTHER,
                    "numeric": 123456782,
                    # The key *name* is the secret.
                    LEAK_KEY_NAME: True,
                    # Key names the pipeline owns, written by the plugin, and
                    # a pipeline flag used to carry a string.
                    "boost_reason": f"plugin wrote {LEAK_OTHER}",
                    "file_type_context": f"key={LEAK_OTHER}",
                    "lowering_reason": LEAK_OTHER,
                    "pii_dataset": LEAK_OTHER,
                    # Declared public, and still wrong.
                    "declared_copy": LEAK_MATCH,
                    "declared_url": url,
                    "declared_nested": {"values": [LEAK_MATCH, {"dsn": url}]},
                },
            ),
            Finding(
                rule_id="leaky-host",
                category=Category.INFRASTRUCTURE,
                severity=Severity.LOW,
                confidence=0.92,
                file_path="app.cfg",
                line_number=1,
                match="db-09.corp.exampleco.internal",
                description="Host of a leaky connection",
                plugin=self.name,
                # The original defect: the match is the host, the URL next to
                # it carries a password that is not this finding's match.
                metadata={"declared_url": url, "source_url": url},
            ),
            Finding(
                rule_id="leaky-suppressed",
                category=Category.SECRET,
                severity=Severity.LOW,
                confidence=0.05,
                file_path="app.cfg",
                line_number=2,
                match=LEAK_SUPPRESSED,
                description=f"Below threshold: {LEAK_SUPPRESSED}",
                plugin=self.name,
                metadata={"raw_match": LEAK_SUPPRESSED, "declared_copy": LEAK_SUPPRESSED},
            ),
        ]


def _own_keys(metadata: dict) -> dict:
    """Metadata without the keys the pipeline adds (boosts, file-type context)."""
    return {k: v for k, v in metadata.items() if k.startswith(("declared_", "[redacted-key-"))}


@pytest.fixture
def leaky_plugin():
    registry.register(_LeakyPlugin, default_enabled=False)
    try:
        yield _LeakyPlugin
    finally:
        registry._plugins.pop(_LeakyPlugin.name, None)


@pytest.fixture
def plain_repo(tmp_path) -> Path:
    """A repository with nothing in it for the built-in plugins to find."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.cfg").write_text("mode = batch\nretries = 3\n")
    return root


class TestFuturePluginCannotLeak:
    """SPEC shared-data-models/finding-report-projection — default-deny."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_raw_secret_in_metadata_or_description_is_never_printed(
        self, plain_repo, tmp_path, leaky_plugin, fmt
    ):
        result, written = _scan(
            plain_repo, tmp_path, "--enable-plugin", "leaky_fixture", *FORMAT_ARGS[fmt]
        )
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        _assert_run_is_clean(result, written, LEAK_NEEDLES)

    def test_json_shows_what_was_withheld_and_what_was_masked(
        self, plain_repo, tmp_path, leaky_plugin
    ):
        result, _ = _scan(
            plain_repo,
            tmp_path,
            "--enable-plugin",
            "leaky_fixture",
            "--non-interactive",
            "--format",
            "json",
            "--show-suppressed",
        )
        payload = json.loads(result.stdout)
        secret = next(f for f in payload["findings"] if f["rule_id"] == "leaky-secret")
        masked = _masked(LEAK_MATCH)
        safe_url = "postgres://***@db-09.corp.exampleco.internal:5432/app"

        assert secret["match_redacted"] == masked
        assert secret["description"] == f"Leaky secret {masked} taken from {safe_url}"
        # raw_match, raw_line, other_secret, numeric, the secret-named key and
        # the misused flag: six entries, neither name nor value.
        assert _own_keys(secret["metadata"]) == {
            **{f"[redacted-key-{n}]": "[redacted]" for n in range(1, 7)},
            "declared_copy": masked,
            "declared_url": safe_url,
            "declared_nested": {"values": [masked, {"dsn": safe_url}]},
        }
        # What the plugin wrote under the pipeline's own key names is gone; if
        # the key is there, the pipeline wrote it.
        assert secret["metadata"].get("boost_reason") in (
            None,
            "co-occurring findings within 2 lines",
        )
        assert "lowering_reason" not in secret["metadata"]
        assert "file_type_context" not in secret["metadata"]

        host = next(f for f in payload["findings"] if f["rule_id"] == "leaky-host")
        # Own match (the host) masked, sibling's password masked, key withheld.
        masked_host = _masked("db-09.corp.exampleco.internal")
        assert _own_keys(host["metadata"]) == {
            "declared_url": f"postgres://***@{masked_host}:5432/app",
            "[redacted-key-1]": "[redacted]",
        }

        (suppressed,) = payload["suppressed"]
        assert suppressed["metadata"]["[redacted-key-1]"] == "[redacted]"
        assert "LeakySuppressed" not in json.dumps(suppressed)

    def test_sarif_description_is_scrubbed_in_rule_and_result(
        self, plain_repo, tmp_path, leaky_plugin
    ):
        result, _ = _scan(
            plain_repo,
            tmp_path,
            "--enable-plugin",
            "leaky_fixture",
            "--non-interactive",
            "--format",
            "sarif",
        )
        run = json.loads(result.stdout)["runs"][0]
        rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "leaky-secret")
        res = next(r for r in run["results"] if r["ruleId"] == "leaky-secret")
        expected = (
            f"Leaky secret {_masked(LEAK_MATCH)} taken from "
            "postgres://***@db-09.corp.exampleco.internal:5432/app"
        )
        assert rule["shortDescription"]["text"] == expected
        assert res["message"]["text"] == expected


# ---------------------------------------------------------------------------
# Findings replayed from an older cache
# ---------------------------------------------------------------------------


class TestStaleCachedMetadata:
    """A finding that still carries metadata of an earlier version.

    Earlier versions stored the matched URL under ``source_url``. The version
    bumps stop such cache entries from being replayed; this is the second
    line: the key is no longer declared, so even a replayed one is withheld.
    """

    def test_raw_source_url_from_an_old_cache_entry_is_withheld(self, capsys):
        raw = f"postgres://svc_app:{PW_PLAIN}@db-01.corp.exampleco.internal:5432/app"
        finding = Finding(
            rule_id="connection-string-host",
            category=Category.INFRASTRUCTURE,
            severity=Severity.LOW,
            confidence=0.9,
            file_path=".env",
            line_number=1,
            match="db-01.corp.exampleco.internal",
            description="Host in connection string (internal)",
            plugin="secrets_regex",
            metadata={"scheme": "postgres", "host_class": "internal", "source_url": raw},
            trust_level=TrustLevel.CONFIRMED,
        )
        _output_json(ScanResult(tlp_level=TLPLevel.AMBER, findings=[finding]), False)
        out = capsys.readouterr().out
        _assert_no_needle("stdout", out)
        assert json.loads(out)["findings"][0]["metadata"] == {
            "scheme": "postgres",
            "host_class": "internal",
            "[redacted-key-1]": "[redacted]",
        }


class TestStaleCacheIsNotReplayed:
    """End to end: a cache written by earlier plugin versions.

    Earlier versions stored things in metadata that must no longer reach a
    report: the matched URL under ``source_url``, the Docker ``auths`` key as
    written under ``registry`` / ``registry_key`` (including a scheme-less
    ``user:password@host`` that no output scrub recognises), and a host on
    the credential findings (``hostname``, ``host``, ``registry``,
    ``host_class``). The version bumps are what keeps those entries out of a
    report, so this pins them: old entries must be rescanned, not replayed.
    """

    STALE = "Zq8StaleCacheSynthPw3x"

    def _scan_with_cache(self, repo: Path):
        return CliRunner().invoke(
            main, ["scan", str(repo), "--non-interactive", "--format", "json", "--show-suppressed"]
        )

    @staticmethod
    def _by_id(run, *, in_cache_file: bool = False):
        """Findings of *run*, in or outside the cache file, ordered by id.

        A cache holding entries the scanner could not have written is not a
        valid cache, so the run that meets it scans it as an ordinary file.
        (Order differs between a cold and a warm cache, hence by id.)
        """
        payload = json.loads(run.stdout)
        return sorted(
            (
                f
                for f in payload["findings"] + payload["suppressed"]
                if (f["file_path"] == ".zeppelin-cache.json") == in_cache_file
            ),
            key=lambda f: f["id"],
        )

    def _assert_reported_once_then_clean(self, repo: Path, second) -> None:
        cache_path = repo / ".zeppelin-cache.json"
        assert self._by_id(second, in_cache_file=True)
        third = self._scan_with_cache(repo)
        assert self._by_id(third, in_cache_file=True) == []
        assert self._by_id(third) == self._by_id(second)
        assert self.STALE not in cache_path.read_text()
        assert "stalecachehost" not in cache_path.read_text()

    @pytest.mark.parametrize(
        "old_versions",
        [
            {"secrets_regex": "0.1.7", "credential_files": "0.1.0"},
            {"secrets_regex": "0.1.8", "credential_files": "0.1.1"},
        ],
        ids=["last-release", "earlier-on-this-branch"],
    )
    def test_entries_of_older_plugin_versions_are_rescanned(self, repo, old_versions):
        first = self._scan_with_cache(repo)
        assert first.exit_code == EXIT_CODES[TLPLevel.RED], first.output
        cache_path = repo / ".zeppelin-cache.json"
        cache = json.loads(cache_path.read_text())

        # Rewrite the entries as the old versions would have left them.
        raw_url = f"postgres://svc_app:{self.STALE}@db-01.corp.exampleco.internal/app"
        bare = f"deploy:{self.STALE}@registry.corp.exampleco.internal"
        old_metadata = {
            "source_url": raw_url,
            "registry": bare,
            "registry_key": bare,
            "hostname": "stalecachehost.corp.exampleco.internal",
            "host": "stalecachehost.corp.exampleco.internal",
            "host_class": "internal",
        }
        poisoned = 0
        for plugins in cache["entries"].values():
            for plugin, version in old_versions.items():
                entry = plugins.get(plugin)
                if entry is None:
                    continue
                entry["plugin_version"] = version
                for finding in entry["findings"]:
                    finding["metadata"].update(old_metadata)
                    poisoned += 1
        assert poisoned >= 10, "the fixture should give both plugins cached findings"
        cache_path.write_text(json.dumps(cache))

        second = self._scan_with_cache(repo)
        assert second.exit_code == EXIT_CODES[TLPLevel.RED], second.output
        for needle in (self.STALE[4:], "stalecachehost"):
            _assert_no_needle("stdout", second.stdout, [needle])
            _assert_no_needle("stderr", second.stderr, [needle])

        # Same findings as the clean run: the stale entries changed nothing.
        assert self._by_id(second) == self._by_id(first)
        for f in self._by_id(second):
            if f["category"] == "secret":
                assert not HOST_DERIVED_KEYS & set(f["metadata"]), f

        # And the cache itself was rewritten by the current versions.
        rewritten = json.loads(cache_path.read_text())
        for plugins in rewritten["entries"].values():
            for plugin, old in old_versions.items():
                if plugin in plugins:
                    assert plugins[plugin]["plugin_version"] != old
        self._assert_reported_once_then_clean(repo, second)

    def test_entries_of_the_same_version_with_positional_keys_are_rescanned(self, repo):
        """A cache entry of the *current* versions holding undeclared keys.

        Earlier unreleased versions briefly stored a source on host findings
        (``source_url`` with a port, ``source_connection_string``,
        ``registry_key``) without a version bump. The cache now stores only
        what a report prints, so an entry holding such a key was not written
        by the scanner: it is rejected and its file rescanned.
        """
        first = self._scan_with_cache(repo)
        cache_path = repo / ".zeppelin-cache.json"
        cache = json.loads(cache_path.read_text())
        old_metadata = {
            "source_url": f"postgres://stalecachehost.corp.exampleco.internal:{self.STALE}",
            "source_connection_string": f"Server=stalecachehost;Password={self.STALE}",
            "registry_key": f"stalecachehost.corp.exampleco.internal:{self.STALE}",
        }
        poisoned = set()
        for plugins in cache["entries"].values():
            for plugin in ("secrets_regex", "credential_files"):
                for finding in plugins.get(plugin, {}).get("findings", []):
                    if finding["category"] == "infrastructure":
                        finding["metadata"].update(old_metadata)
                        poisoned.add(
                            (finding["file_path"], finding["line_number"], finding["rule_id"])
                        )
        assert len(poisoned) >= 5
        cache_path.write_text(json.dumps(cache))

        second = self._scan_with_cache(repo)
        assert second.exit_code == first.exit_code
        for needle in (self.STALE[4:], "stalecachehost"):
            _assert_no_needle("stdout", second.stdout, [needle])
            _assert_no_needle("stderr", second.stderr, [needle])

        assert self._by_id(second) == self._by_id(first)
        for f in self._by_id(second):
            assert not POSITIONAL_KEYS & set(f["metadata"])
        self._assert_reported_once_then_clean(repo, second)


# ---------------------------------------------------------------------------
# Crash report
# ---------------------------------------------------------------------------


class TestCrashReport:
    """A crash while findings are in memory must not dump them.

    The crash report holds the traceback: source lines of Zeppelin itself and
    the exception message, never the values of local variables. This pins
    that, so a later "helpful" change that adds locals or the findings to the
    report fails here. (Passes before and after the fix — a regression guard.)
    """

    @pytest.mark.skipif(sys.platform == "win32", reason="crash dir is not XDG-based on Windows")
    def test_crash_after_scan_leaves_no_credential_in_report_or_stderr(
        self, repo, tmp_path, monkeypatch, capsys
    ):
        from zeppelin import cli

        def _explode(*args, **kwargs):
            raise RuntimeError("renderer exploded")

        crash_home = tmp_path / "xdg"
        monkeypatch.setenv("XDG_DATA_HOME", str(crash_home))
        monkeypatch.setattr(cli, "_output_json", _explode)
        monkeypatch.setattr(
            sys,
            "argv",
            ["zeppelin", "scan", str(repo), "--no-cache", "--non-interactive", "--format", "json"],
        )
        with pytest.raises(SystemExit) as excinfo:
            cli._cli_entry()
        assert excinfo.value.code == 255

        captured = capsys.readouterr()
        reports = list((crash_home / "zeppelin" / "crashes").glob("crash_*.txt"))
        assert len(reports) == 1
        report = reports[0].read_text()
        assert "renderer exploded" in report

        _assert_no_needle("stdout", captured.out)
        _assert_no_needle("stderr", captured.err)
        _assert_no_needle("crash report", report)
