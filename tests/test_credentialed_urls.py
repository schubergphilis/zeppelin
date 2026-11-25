"""Credentials in URLs, end to end through secrets_regex and regex_pii.

Covers passwords that contain URL delimiters, credentials in ``http(s)`` and
other general-purpose URLs, Oracle JDBC connect strings, and the e-mail
detector's handling of ``password@host``.

Every credential, host and name in this file is synthetic.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

import pytest

from tests.test_secrets_regex import _time_limit, redos_guard
from zeppelin.models import Category, Finding, ScanContext
from zeppelin.plugins.secrets_regex import SecretsRegexPlugin

HOST = "mq-01.corp.exampleco.internal"
FRAGMENT = "frag.corp.exampleco.internal"
GIT = "git.exampleco.nl"


def _scan(text: str, *, filename: str = "test.txt") -> list[Finding]:
    """The connection-string detector on one file."""
    plugin = SecretsRegexPlugin()
    plugin.configure({"enabled_detectors": ["connection-string"]})
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return plugin.scan(ScanContext(root=Path(tmp), files=[Path(filename)]))


def _secrets(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.category == Category.SECRET]


def _hosts(findings: list[Finding]) -> list[str]:
    return [f.match for f in findings if f.rule_id == "connection-string-host"]


# ---------------------------------------------------------------------------
# Passwords that contain URL delimiters
# ---------------------------------------------------------------------------

_UNUSUAL_PASSWORDS = {
    "slash": "Zq8Head/Tail7x",
    "at": "Zq8Head@Tail7x",
    "colon": "Zq8Head:Tail7x",
    "question": "Zq8Head?Tail7x",
    "hash": "Zq8Head#Tail7x",
    "open-bracket": "Zq8Head[Tail7x",
    "close-bracket": "Zq8Head]Tail7x",
    "percent-encoded": "Zq8Head%2FMid%40Tail7x",
    "slash-then-at": "Zq8Head/Mid@Tail7x",
    "at-then-slash": "Zq8Head@Mid/Tail7x",
    "base64": "Zq8/Head+Mid/Tail7x==",
    "full-width-at-and-slash": "Zq8Head\uff20Mid\uff0fTail7x",
    "everything": "Zq8/He?ad#Mi[d]Ta:il@7x",
}


class TestUnusualPasswords:
    """The userinfo ends at the last "@" before the host, whatever precedes it.

    SPEC: plugins-secrets-regex/url-userinfo-parsing
    """

    def test_reported_line_with_a_slash_in_the_password(self):
        """Was scanned AMBER: no secret, and the host only by another plugin."""
        url = f"amqp://svc_app:Zq8Synth/Pw3xLongEnough@{HOST}:5672/vhost"
        findings = _scan(f"BROKER_URL={url}\n", filename=".env")
        (secret,) = _secrets(findings)
        assert (secret.rule_id, secret.match, secret.confidence) == (
            "connection-string",
            url,
            0.90,
        )
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("scheme", ["postgres", "amqp", "mongodb", "redis", "mysql", "sftp"])
    @pytest.mark.parametrize("password", _UNUSUAL_PASSWORDS.values(), ids=_UNUSUAL_PASSWORDS)
    def test_whole_url_is_the_secret_and_the_host_is_the_host(self, scheme, password):
        url = f"{scheme}://svc_app:{password}@{HOST}:5672/vhost"
        findings = _scan(f"URL={url}\n", filename=".env")
        (secret,) = _secrets(findings)
        assert (secret.match, secret.confidence) == (url, 0.90)
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("password", _UNUSUAL_PASSWORDS.values(), ids=_UNUSUAL_PASSWORDS)
    def test_no_metadata_holds_a_piece_of_the_password(self, password):
        findings = _scan(f"URL=amqp://svc_app:{password}@{HOST}:5672/vhost\n")
        stored = repr([f.metadata for f in findings]).lower()
        for piece in ("head", "mid", "tail", "svc_app"):
            assert piece not in stored

    def test_empty_user(self):
        url = f"redis://:Zq8Head/Tail7x@{HOST}:6379/0"
        findings = _scan(f"REDIS_URL={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    def test_e_mail_address_as_user_name(self):
        url = "smtp://jan.devries@exampleco.nl:Zr7MailSynth7x@smtp.exampleco.nl:587"
        findings = _scan(f"MAILER_DSN={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == ["smtp.exampleco.nl"]

    @pytest.mark.parametrize("host", ["${MQ_HOST}", "$MQ_HOST", "{mq_host}", "{{mq_host}}", "%s"])
    def test_templated_host_keeps_the_password(self, host):
        findings = _scan(f"URL=amqp://svc_app:Zq8Head/Tail7x@{host}:5672/vhost\n")
        assert len(_secrets(findings)) == 1
        assert _hosts(findings) == []

    @pytest.mark.parametrize("separator", ["/", "?", "#"])
    def test_known_limit_port_number_then_separator(self, separator):
        """A password that starts like ":port/path" behind a host-shaped user
        name cannot be told from one: read as a URL without userinfo."""
        findings = _scan(f"URL=postgres://admin:8080{separator}Tail7x@{HOST}/app\n")
        assert _secrets(findings) == []


# Characters a URL token ends at.
_STOPS = {"apostrophe": "'", "quote": '"', "backtick": "`", "lt": "<", "gt": ">", "space": " "}

# What may follow a URL on its line without being part of it.
_TAILS = {
    "comment": "  # owner: ops@exampleco.nl",
    "prose": " or mail ops@exampleco.nl",
    "next-word-not-last": " ops@exampleco.nl has access",
    "closing-tag": "</url><owner>ops@exampleco.nl</owner>",
    "list": ", ops@exampleco.nl",
}


def _fragment_url(stop: str) -> str:
    return f"amqp://svc_app:Zq8Head@{FRAGMENT}{stop}Tail7x@{HOST}:5672/vhost"


class TestPasswordFragmentIsNotTheHost:
    """A password with "@", a host-shaped piece, then a character a URL ends at.

    SPEC: plugins-secrets-regex/url-userinfo-parsing
    """

    @pytest.mark.parametrize("stop", [*_STOPS.values(), "\t"], ids=[*_STOPS, "tab"])
    def test_unquoted_value(self, stop):
        url = _fragment_url(stop)
        findings = _scan(f"BROKER_URL={url}\n", filename=".env")
        (secret,) = _secrets(findings)
        assert secret.match == url
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize(
        ("quote", "stop"),
        [(q, s) for q in "\"'`" for s in _STOPS.values() if s != q],
    )
    def test_quoted_string(self, quote, stop):
        url = _fragment_url(stop)
        findings = _scan(f"BROKER_URL = {quote}{url}{quote}\n", filename="settings.py")
        (secret,) = _secrets(findings)
        assert secret.match == url
        assert _hosts(findings) == [HOST]

    def test_escaped_quote_inside_the_string(self):
        url = _fragment_url('\\"')
        findings = _scan(f'BROKER_URL = "{url}"\n', filename="settings.py")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    def test_reported_line(self):
        """Was reported with ``corp.midsynth.internal`` as its host."""
        url = f"amqp://svc_app:Zq8Synth@corp.midsynth.internal>Pw3xLong@{HOST}:5672/vhost"
        findings = _scan(f'BROKER_URL = "{url}"\n', filename="settings.py")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("stop", ["/", "?", "#", *_STOPS.values()])
    def test_host_class_is_withheld_when_two_at_signs_could_end_the_userinfo(self, stop):
        findings = _scan(f"BROKER_URL={_fragment_url(stop)}\n")
        (host,) = [f for f in findings if f.rule_id == "connection-string-host"]
        assert host.metadata == {"scheme": "amqp"}

    def test_closing_quote_ends_the_url(self):
        """Minified JSON: the next string is not a continuation of the password."""
        url = f"postgres://svc:Zq8Json7x@{HOST}/app"
        findings = _scan(f'{{"url":"{url}","owner":"ops@exampleco.nl"}}\n', filename="conf.json")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("tail", _TAILS.values(), ids=_TAILS)
    def test_text_after_the_url_is_not_a_password(self, tail):
        url = f"postgres://svc:Zq8Tail7x@{HOST}:5432/app"
        findings = _scan(f"<url>{url}{tail}\n")
        (secret,) = _secrets(findings)
        assert secret.match.rstrip(",") == url
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize(
        "tail", [" Tail7x@h2.corp extra", "  Tail7x@h2.corp", "</Tail7x@h2.corp"]
    )
    def test_known_limit_what_is_not_followed(self, tail):
        """Two blanks, a blank before more words, or "</" in a password."""
        findings = _scan(f"BROKER_URL=amqp://svc_app:Zq8Head@{FRAGMENT}{tail}\n")
        assert _hosts(findings) == [FRAGMENT]


# ---------------------------------------------------------------------------
# URLs that hold no credentials
# ---------------------------------------------------------------------------

_NO_USERINFO = [
    "https://docs.exampleco.nl/path@something",
    "https://docs.exampleco.nl/guide/a:b@c",
    "https://docs.exampleco.nl:8443/path@something",
    "https://docs.exampleco.nl/search?q=a:b@c.nl",
    "https://docs.exampleco.nl#frag:a@b",
    "http://:8080/path@something",
    "http://[::1]:8080/path:a@something",
    "https://unpkg.exampleco.nl/@exampleco/pkg@1.2.3/index.js",
    "https://docs.exampleco.nl/@jan",
    "s3://exampleco-bucket/key:with@at",
    "docker://ubuntu:22.04@sha256:0123456789abcdef0123456789abcdef",
    "jdbc:hive2://zk1:2181,zk2:2181,zk3:2181/;principal=hive/_HOST@EXAMPLECO.NL",
    "http://HOST:PORT/path@something",
    "http://hostname:port/path@something",
    "http://${HOST}:${PORT}/path@something",
    "http://$HOST:$PORT/path@something",
    "http://{host}:{port}/path@something",
    "http://%s:%d/path@something",
    "http://${HOST}:8080/path@something",
    "http://${HOST}/users/a:b@${DOMAIN}",
    "file:///srv/data/a:b@c",
    "otpauth://totp/Exampleco:jan@exampleco.nl?issuer=Exampleco",
]

_ADDRESS_IN_URL = [
    "https://docs.exampleco.nl/users/jan.devries@exampleco.nl/profile",
    "https://docs.exampleco.nl:8443/users/jan.devries@exampleco.nl",
    "https://docs.exampleco.nl/search?email=jan.devries@exampleco.nl",
    "http://HOST:PORT/users/jan.devries@exampleco.nl",
    "smtp://smtp.exampleco.nl:587?from=jan.devries@exampleco.nl",
    "ldap://ldap.exampleco.nl:389/ou=people?mail?sub?(mail=jan.devries@exampleco.nl)",
]

_USER_WITHOUT_PASSWORD = {
    "scp-like": f"git@{GIT}:example-org/payments-api.git",
    "ssh": f"ssh://git@{GIT}/example-org/payments-api.git",
    "ssh-scp-path": f"ssh://git@{GIT}:example-org/payments-api.git",
    "https-user": f"https://deploy@{GIT}/example-org/payments-api.git",
    "empty-password": f"https://deploy:@{GIT}/example-org/payments-api.git",
    "abfss": "abfss://container@exampleco.dfs.core.windows.net/path",
}


class TestNotCredentials:
    """An "@" after the host is not a userinfo delimiter.

    SPEC: plugins-secrets-regex/url-userinfo-parsing
    """

    @pytest.mark.parametrize("url", [*_NO_USERINFO, *_ADDRESS_IN_URL])
    def test_no_secret(self, url):
        assert _secrets(_scan(f"link: {url}\n")) == []

    @pytest.mark.parametrize(
        "url",
        [
            f"postgres://{HOST}:5432/app?owner=a:b@exampleco.nl",
            f"sftp://{HOST}/home/jan.devries@exampleco.nl/in",
            f"mongodb://{HOST}:27017,db-02.corp.exampleco.internal:27017/db?appName=a:b@c",
        ],
    )
    def test_service_url_without_userinfo_reports_its_host_only(self, url):
        findings = _scan(f"URL={url}\n")
        assert _secrets(findings) == []
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("text", _USER_WITHOUT_PASSWORD.values(), ids=_USER_WITHOUT_PASSWORD)
    def test_user_without_password(self, text):
        assert _scan(f"remote: {text}\n") == []

    @pytest.mark.parametrize(
        "source",
        [
            'URL_RE = re.compile(r"postgres://[^:]+:[^@]+@[^/]+")',
            'URL_RE = re.compile(r"postgres://([^:]+):([^@]+)@([^/]+)/(.+)")',
            'URL_RE = re.compile(r"https?://([^:/]+):([^@]+)@")',
            'URL_RE = re.compile(r"(?P<scheme>https)://(?P<user>[^:]+):(?P<pw>[^@]+)@")',
            'url = "postgres://" + user + ":" + password + "@" + host',
            "url = 'https://' + user + ':' + password + '@' + host",
        ],
    )
    def test_source_code_that_builds_or_matches_urls(self, source):
        assert _scan(source + "\n", filename="urls.py") == []


# ---------------------------------------------------------------------------
# Shapes that break a simpler implementation
# ---------------------------------------------------------------------------


class TestShapesThatBreakASimplerImplementation:
    """SPEC: plugins-secrets-regex/url-userinfo-parsing"""

    @pytest.mark.parametrize("separator", [" ", ",", ";", " | ", "\t"])
    def test_two_urls_on_one_line_are_two_findings(self, separator):
        first = f"postgres://svc_a:Zq8FirstSynth7x@{HOST}/app"
        second = "redis://:Zq8SecondSynth7x@cache-01.corp.exampleco.internal:6379/0"
        findings = _scan(f"URLS={first}{separator}{second}\n")
        assert [f.match.rstrip(",;") for f in _secrets(findings)] == [first, second]
        assert _hosts(findings) == [HOST, "cache-01.corp.exampleco.internal"]

    def test_markdown_link(self):
        url = f"amqp://svc:Zq8MdSynth7x@{HOST}:5672/v"
        findings = _scan(f"See [the broker]({url}), or mail ops@exampleco.nl.\n", filename="a.md")
        (secret,) = _secrets(findings)
        assert secret.match.startswith(url)
        assert _hosts(findings) == [HOST]

    def test_xml_attribute(self):
        url = f"sftp://deploy:Zq8XmlSynth7x@{HOST}/drop"
        findings = _scan(f'<target url="{url}" owner="ops@exampleco.nl"/>\n', filename="a.xml")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    @pytest.mark.parametrize("tail", [".", ",", ";", ")", ").", "]", "}", "*", "**", "|", "\\"])
    def test_trailing_punctuation_is_not_part_of_the_host(self, tail):
        findings = _scan(
            f"Connect to postgres://svc:Zq8DotSynth7x@{HOST}{tail}\n", filename="a.md"
        )
        assert len(_secrets(findings)) == 1
        assert _hosts(findings) == [HOST]

    def test_ipv6_loopback(self):
        findings = _scan("URL=postgres://admin:Zq8V6Synth7x@[::1]:5432/app\n")
        assert [f.confidence for f in _secrets(findings)] == [0.75]
        assert _hosts(findings) == []

    def test_ipv6_host(self):
        findings = _scan("URL=postgres://admin:Zq8V6Synth7x@[fd00:10::5]:5432/app\n")
        assert [f.confidence for f in _secrets(findings)] == [0.90]
        assert _hosts(findings) == ["fd00:10::5"]

    def test_port_only_authority(self):
        assert _scan("URL=redis://:6379/0?user=a:b@c\n") == []

    def test_password_that_is_a_port_number(self):
        findings = _scan(f"URL=redis://:6379@{HOST}\n")
        assert len(_secrets(findings)) == 1

    def test_empty_password(self):
        findings = _scan(f"URL=postgres://svc_app:@{HOST}:5432/app\n")
        assert _secrets(findings) == []
        assert _hosts(findings) == [HOST]

    def test_e_mail_address_in_the_query_of_a_credentialed_url(self):
        url = "smtp://mailer:Zr7DsnSynth7x@smtp.exampleco.nl:587?from=noreply@exampleco.nl"
        findings = _scan(f"MAILER_DSN={url}\n", filename=".env")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == ["smtp.exampleco.nl"]

    def test_known_limit_e_mail_address_in_the_path_of_a_credentialed_url(self):
        """Indistinguishable from a password with "@host/" in it: the secret
        is reported, and the host is the last one."""
        url = "sftp://deploy:Zr7PathSynth7x@files.exampleco.nl/home/jan.devries@exampleco.nl/in"
        findings = _scan(f"URL={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == ["exampleco.nl"]

    def test_bare_word_after_a_named_host_is_not_the_host(self):
        url = f"sftp://deploy:Zq8RefSynth7x@{HOST}/home/svc@exampleco/drop"
        findings = _scan(f"URL={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    def test_host_list(self):
        url = f"mongodb://svc:Zq8ListSynth7x@{HOST}:27017,db-02.corp.exampleco.internal:27017/app"
        findings = _scan(f"MONGO_URL={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [HOST]

    def test_parser_failure_still_reports_the_credential(self, monkeypatch):
        """Nothing a URL does to the parser may end in silence."""
        import zeppelin.url_credentials as url_credentials

        def explode(text, sep):
            raise ValueError("Invalid IPv6 URL")

        monkeypatch.setattr(url_credentials, "_parse_url", explode)
        url = f"postgres://svc_app:Zq8Head[Tail7x@{HOST}:5432/app"
        findings = _scan(f"URL={url}\n")
        (secret,) = _secrets(findings)
        assert (secret.match, secret.confidence) == (url, 0.90)
        assert secret.metadata == {"scheme": "postgres"}


# ---------------------------------------------------------------------------
# Running time
# ---------------------------------------------------------------------------

_N = 100_000

_SOUPS = {
    "a-colon-at": "postgres://" + "a:@" * (_N // 3),
    "a-colon": "postgres://" + "a:" * (_N // 2),
    "at": "postgres://a:" + "@" * _N,
    "a-at": "postgres://a:" + "a@" * (_N // 2),
    "at-host-slash": "amqp://u:p" + "@a/" * (_N // 3),
    "at-host-blank": "amqp://u:p" + "@a.bc " * (_N // 6),
    "query": "amqp://u:p@h" + "?a=b@c" * (_N // 6),
    "urls": "https://a:@" * (_N // 11),
    "schemes": "ab://" * (_N // 5),
    "separators": "://" * (_N // 3),
    "letters": "a" * _N + "://u:p@h",
    "hosts": "postgres://db.corp/x," * (_N // 21),
    "quotes": '"postgres://u:p@h.nl"' + "'x@y" * (_N // 4),
}


@redos_guard
class TestRunningTime:
    """A 100 kB line of URL punctuation costs one pass, not one per character."""

    @pytest.mark.parametrize("line", _SOUPS.values(), ids=_SOUPS)
    def test_100kb_line_scans_in_well_under_a_second(self, line):
        start = time.perf_counter()
        with _time_limit(5.0):
            _scan(line + "\n")
        assert time.perf_counter() - start < 1.0
