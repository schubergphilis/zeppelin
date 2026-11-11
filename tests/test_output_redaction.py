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

DOCKER_AUTH = base64.b64encode(f"deploy:{PW_DOCKER}".encode()).decode()

# What must never appear, anywhere. Masking legitimately shows the first four
# characters of a match, so each needle is the part *after* a possible visible
# prefix — long enough that no masked value can contain it.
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
]

PERSON_NEEDLES = ["Mueller", "de Vries"]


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
    (root / "settings.py").write_text(
        f'CONN = "Server=sql-01.{host},1433;Database=app;User Id=svc_app;Password={PW_ODBC};"\n'
    )
    (root / ".docker").mkdir()
    (root / ".docker" / "config.json").write_text(
        json.dumps(
            {"auths": {f"https://deploy:{PW_REGISTRY}@registry.{host}": {"auth": DOCKER_AUTH}}}
        )
        + "\n"
    )
    (root / ".pgpass").write_text(f"db-04.{host}:5432:app:svc_app:{PW_PGPASS}\n")
    (root / "notes.txt").write_text(
        "Meeting notes\n\n"
        "The contract was signed by Klaus Mueller and reviewed by Jan de Vries on Monday.\n"
    )


def _files_under(root: Path) -> set[Path]:
    return {p for p in root.rglob("*") if p.is_file()}


def _assert_no_needle(label: str, text: str, needles: list[str] = NEEDLES) -> None:
    # Case-insensitive: a URL parser lowercases what it takes for the host, so
    # a password fragment mistaken for a host would otherwise slip through.
    haystack = text.lower()
    found = [n for n in needles if n.lower() in haystack]
    assert not found, f"{label} carries unmasked credential material: {found}"


def _masked(value: str) -> str:
    """The report form of a match: first four characters, then asterisks."""
    return value[:4] + "*" * (len(value) - 4)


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
        ):
            assert rules.get(rule), f"fixture no longer triggers {rule}: {rules}"

    def test_context_stays_in_json_metadata(self, repo, tmp_path):
        """The fix masks credentials; it must not throw the context away.

        Scheme, host, host class and the adjustment reasons are still there,
        ``source_url`` still exists (credential-free), and no value of a
        built-in plugin is withheld — which also pins that every key the
        built-in plugins write is declared public.
        """
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        findings = json.loads(result.stdout)["findings"]
        assert "[redacted]" not in result.stdout

        secret = next(
            f for f in findings if f["rule_id"] == "connection-string" and f["line_number"] == 1
        )
        assert secret["file_path"] == ".env"
        assert secret["metadata"]["scheme"] == "postgres"
        assert secret["metadata"]["hostname"] == "db-01.corp.exampleco.internal"
        assert secret["metadata"]["host_class"] == "internal"
        assert secret["metadata"]["file_type_context"] == "key=DATABASE_URL"

        hosts = [f for f in findings if f["rule_id"] == "connection-string-host"]
        assert hosts
        for host in hosts:
            source = host["metadata"]["source_url"]
            # scheme://<masked host>:port — the host is this finding's own
            # match, so it is masked here exactly as in match_redacted.
            assert source.startswith(f"{host['metadata']['scheme']}://")
            assert host["match_redacted"] in source
            assert "@" not in source and "?" not in source and "/" not in source.split("://")[1]

        docker = next(f for f in findings if f["rule_id"] == "docker-auth-password")
        assert docker["metadata"]["registry"] == "https://***@registry.corp.exampleco.internal"
        assert docker["metadata"]["format"] == "docker-config"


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
LEAK_NEEDLES = [
    "LeakyMatchSynthPw3x",
    "LeakyOtherSynthPw3x",
    "LeakyUrlSynthPw3x",
    "LeakySuppressedSynthPw3x",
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
    own = {"raw_match", "raw_line", "other_secret", "numeric", "source_url"}
    return {k: v for k, v in metadata.items() if k in own or k.startswith("declared_")}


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
        assert _own_keys(secret["metadata"]) == {
            "raw_match": "[redacted]",
            "raw_line": "[redacted]",
            "other_secret": "[redacted]",
            "numeric": "[redacted]",
            "declared_copy": masked,
            "declared_url": safe_url,
            "declared_nested": {"values": [masked, {"dsn": safe_url}]},
        }

        host = next(f for f in payload["findings"] if f["rule_id"] == "leaky-host")
        # Own match (the host) masked, sibling's password masked, key withheld.
        masked_host = _masked("db-09.corp.exampleco.internal")
        assert _own_keys(host["metadata"]) == {
            "declared_url": f"postgres://***@{masked_host}:5432/app",
            "source_url": "[redacted]",
        }

        (suppressed,) = payload["suppressed"]
        assert suppressed["metadata"]["raw_match"] == "[redacted]"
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
    """A cache written before the fix still holds the raw ``source_url``.

    The plugin version bump stops such entries from being replayed; this is
    the second line: even a replayed one is not printed in clear.
    """

    def test_raw_source_url_from_an_old_cache_entry_is_scrubbed(self, capsys):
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
        assert json.loads(out)["findings"][0]["metadata"]["source_url"] == (
            f"postgres://***@{_masked('db-01.corp.exampleco.internal')}:5432/app"
        )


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
        assert excinfo.value.code == 1

        captured = capsys.readouterr()
        reports = list((crash_home / "zeppelin" / "crashes").glob("crash_*.txt"))
        assert len(reports) == 1
        report = reports[0].read_text()
        assert "renderer exploded" in report

        _assert_no_needle("stdout", captured.out)
        _assert_no_needle("stderr", captured.err)
        _assert_no_needle("crash report", report)
