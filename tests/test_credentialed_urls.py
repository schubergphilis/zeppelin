"""Credentials in URLs, end to end through secrets_regex and regex_pii.

Covers passwords that contain URL delimiters, credentials in ``http(s)`` and
other general-purpose URLs, Oracle JDBC connect strings, and the e-mail
detector's handling of ``password@host``.

Every credential, host and name in this file is synthetic.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

import pytest

from tests.test_secrets_regex import _time_limit, redos_guard
from zeppelin.models import Category, Finding, ScanContext
from zeppelin.plugins.regex_pii import RegexPiiPlugin
from zeppelin.plugins.secrets_regex import SecretsRegexPlugin, url_password_spans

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


# An address after a URL that already has a path.
_AFTER_A_PATH = {
    "blank": " jan@exampleco.nl",
    "tab": "\tjan@exampleco.nl",
    "angle-brackets": " <jan@exampleco.nl>",
    "bracket": "<jan@exampleco.nl>",
    "quote": '"jan@exampleco.nl',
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
        """Was reported with ``corp.acmecorp.internal`` as its host."""
        url = f"amqp://svc_app:Zq8Synth@corp.acmecorp.internal>Pw3xLong@{HOST}:5672/vhost"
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

    @pytest.mark.parametrize("tail", _AFTER_A_PATH.values(), ids=_AFTER_A_PATH)
    def test_url_ends_at_a_blank_or_bracket_once_its_host_has_a_path(self, tail):
        """Was reported with ``exampleco.nl`` as host and the address in the match."""
        url = f"https://deploy:Zq8SynthPw3x@{GIT}/x.git"
        findings = _scan(f"git clone {url}{tail}\n", filename="deploy.sh")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [GIT]

    @pytest.mark.parametrize("stop", ['"', "`", "<", ">", " "])
    def test_known_limit_stop_character_after_a_fragment_with_a_path(self, stop):
        """``@host/path`` and then a stop character: the URL has ended, so a
        password of that shape is cut. The secret is reported all the same."""
        url = f"amqp://svc_app:Zq8Head@{FRAGMENT}/Mid{stop}Tail7x@{HOST}:5672/vhost"
        findings = _scan(f"BROKER_URL={url}\n")
        assert len(_secrets(findings)) == 1
        assert _hosts(findings) == [FRAGMENT]

    def test_known_limit_address_one_blank_after_a_url_without_a_path(self):
        """Nothing tells this from a password with a blank in it."""
        text = f"git clone https://deploy:Zq8SynthPw3x@{GIT} jan@exampleco.nl\n"
        assert _hosts(_scan(text)) == ["exampleco.nl"]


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


# Paths with an "@" behind something a placeholder test matches.
_VARIABLE_PATHS = {
    "shell-variable": "/v1/users/$USER@exampleco.nl/keys",
    "braced-variable": "/v1/users/${USER_ID}@exampleco.nl",
    "test-suffix": "/v1/users/feature-test@exampleco.nl",
    "template": "/v1/users/{{ user }}@exampleco.nl".replace(" ", ""),
    "query": "/v1/keys#owner-example@exampleco.nl",
}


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

    @pytest.mark.parametrize("scheme", ["https", "postgres"])
    @pytest.mark.parametrize("path", _VARIABLE_PATHS.values(), ids=_VARIABLE_PATHS)
    def test_password_is_reported_when_the_path_looks_like_a_placeholder(self, scheme, path):
        """Was not reported: the chosen "@" lies in the path, and a variable or
        a "-test" suffix there made the whole reading a placeholder."""
        url = f"{scheme}://deploy:Zq8SynthPw3x@api.exampleco.nl{path}"
        findings = _scan(f'curl "{url}"\n', filename="deploy.sh")
        assert [f.match for f in _secrets(findings)] == [url]

    @pytest.mark.parametrize("path", _VARIABLE_PATHS.values(), ids=_VARIABLE_PATHS)
    def test_placeholder_password_stays_unreported_whatever_the_path(self, path):
        assert _secrets(_scan(f"curl https://deploy:${{TOKEN}}@api.exampleco.nl{path}\n")) == []

    def test_match_is_the_url_of_the_reading_that_holds_the_password(self):
        """The password ends at the first "@": the second reading is a
        placeholder ("-test"), and its text is not part of the finding."""
        first = f"amqp://svc_app:Zq8Head@{FRAGMENT}"
        findings = _scan(f"BROKER_URL={first}>x-test@{HOST}:5672/vhost\n")
        assert [f.match for f in _secrets(findings)] == [first]
        assert _hosts(findings) == [HOST]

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


# ---------------------------------------------------------------------------
# http(s) and other general-purpose schemes
# ---------------------------------------------------------------------------

_GIT_CLONE = f"git clone https://deploy:Zr7HttpsHeadSynthHttpsTailSynth7x@{GIT}/example-org/payments-api.git"
_NPM_REGISTRY = "registry=https://deploy:Zr7NpmHeadSynthNpmTailSynth7x@npm.exampleco.nl/"


class TestGeneralSchemes:
    """Any scheme carries credentials the same way; only the evidence differs.

    SPEC: plugins-secrets-regex/connection-string-detection
    """

    def test_reported_git_clone_line(self):
        """Was scanned AMBER, with no secret."""
        findings = _scan(_GIT_CLONE + "\n", filename="deploy.sh")
        (secret,) = _secrets(findings)
        assert secret.rule_id == "connection-string"
        assert (secret.match, secret.confidence) == (_GIT_CLONE.removeprefix("git clone "), 0.85)
        assert secret.metadata == {"scheme": "https"}
        assert _hosts(findings) == [GIT]

    def test_reported_npmrc_line(self):
        findings = _scan(_NPM_REGISTRY + "\n", filename=".npmrc")
        assert [f.match for f in _secrets(findings)] == [_NPM_REGISTRY.removeprefix("registry=")]
        assert _hosts(findings) == ["npm.exampleco.nl"]

    @pytest.mark.parametrize(
        ("scheme", "label"),
        [
            ("http", "http"),
            ("https", "https"),
            ("HTTPS", "https"),
            ("wss", "wss"),
            ("ssh", "ssh"),
            ("svn+ssh", "ssh"),
            ("git+https", "https"),
            ("ftps", "ftps"),
            ("smb", "smb"),
            ("imaps", "imaps"),
            ("socks5", "socks5"),
            ("rtsp", "rtsp"),
            ("s3a", "s3a"),
            ("clickhouse", "clickhouse"),
            ("exampleproto", "other"),
        ],
    )
    def test_password_detected_whatever_the_scheme(self, scheme, label):
        url = f"{scheme}://deploy:Zr7SchemeSynth7x@{GIT}/path"
        findings = _scan(f"endpoint: {url}\n", filename="config.yaml")
        (secret,) = _secrets(findings)
        assert (secret.match, secret.confidence) == (url, 0.85)
        assert secret.metadata == {"scheme": label}
        assert _hosts(findings) == [GIT]

    @pytest.mark.parametrize("password", _UNUSUAL_PASSWORDS.values(), ids=_UNUSUAL_PASSWORDS)
    def test_unusual_passwords(self, password):
        url = f"https://deploy:{password}@{GIT}/example-org/payments-api.git"
        findings = _scan(f"git clone {url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [GIT]

    def test_scheme_in_metadata_is_never_text_from_the_line(self):
        findings = _scan(f"x: zq8schemesynth://deploy:Zr7SchemeSynth7x@{GIT}/path\n")
        assert {f.metadata["scheme"] for f in findings} == {"other"}

    def test_driver_suffix_on_a_service_scheme_keeps_its_match(self):
        """``mysql://`` inside ``mysql+pymysql://`` is what has always matched."""
        findings = _scan(f"DSN=mysql+pymysql://app:Zq8DriverSynth7x@{HOST}/app\n")
        (secret,) = _secrets(findings)
        assert secret.match == f"mysql://app:Zq8DriverSynth7x@{HOST}/app"
        assert (secret.confidence, secret.metadata) == (0.90, {"scheme": "mysql"})

    @pytest.mark.parametrize(
        ("scheme", "label"),
        [
            ("postgresql+asyncpg", "postgresql"),
            ("postgresql+psycopg2", "postgresql"),
            ("mssql+pyodbc", "mssql"),
            ("redis+sentinel", "redis"),
            ("jdbc:postgresql+exampledriver", "postgresql"),
        ],
    )
    def test_service_dialect_with_any_driver_follows_the_service_rule(self, scheme, label):
        """Was not reported: the driver, not the dialect, precedes ``://``."""
        url = f"{scheme}://app:postgres@db.prod.internal/app"
        findings = _scan(f"DATABASE_DSN={url}\n")
        (secret,) = _secrets(findings)
        assert (secret.match, secret.confidence) == (url, 0.90)
        assert secret.metadata == {"scheme": label}
        assert _hosts(findings) == ["db.prod.internal"]
        assert _hosts(_scan(f"DSN={scheme}://db.prod.internal/app\n")) == ["db.prod.internal"]

    @pytest.mark.parametrize("scheme", ["sqlite+aiosqlite", "exampledb+postgresql2", "git+ssh"])
    def test_other_compound_schemes_do_not(self, scheme):
        assert _scan(f"DSN={scheme}://db.prod.internal/app\n") == []
        assert _secrets(_scan(f"DSN={scheme}://app:postgres@db.prod.internal/app\n")) == []

    def test_localhost_with_a_real_password(self):
        findings = _scan("URL=http://admin:Zr7LocalSynth7x@localhost:8080/api\n")
        assert [f.confidence for f in _secrets(findings)] == [0.75]
        assert _hosts(findings) == []

    def test_ipv6_loopback_and_ipv6_host(self):
        findings = _scan(
            "A=https://admin:Zr7V6Synth7x@[::1]:8443/api\n"
            "B=https://admin:Zr7V6Synth7x@[fd00:10::5]:8443/api\n"
        )
        assert [f.confidence for f in _secrets(findings)] == [0.75, 0.85]
        assert _hosts(findings) == ["fd00:10::5"]

    def test_private_and_public_hosts_keep_their_confidence(self):
        findings = _scan(
            "CAM=rtsp://admin:Zr7CamSynth7x@10.20.30.40:554/stream\n"
            f"GIT=https://deploy:Zr7GitSynth7x@{GIT}/repo.git\n"
        )
        hosts = {f.match: f for f in findings if f.rule_id == "connection-string-host"}
        assert hosts["10.20.30.40"].confidence == 0.90
        assert hosts["10.20.30.40"].metadata == {"scheme": "rtsp", "host_class": "private"}
        assert hosts[GIT].confidence == 0.70
        assert hosts[GIT].metadata == {"scheme": "https", "host_class": "public"}

    @pytest.mark.parametrize(
        "url",
        [
            f"https://{GIT}/example-org/payments-api.git",
            "https://build.corp.exampleco.internal/job/42",
            "https://deploy@build.corp.exampleco.internal/job/42",
            "https://deploy:${TOKEN}@build.corp.exampleco.internal/job/42",
            "http://10.20.30.40:8080/health",
        ],
    )
    def test_no_host_finding_without_a_password(self, url):
        """A host finding for every link in a repository would be noise."""
        assert _scan(f"see {url}\n") == []

    def test_service_scheme_still_reports_its_host_without_a_password(self):
        assert _hosts(_scan(f"URL=postgres://{HOST}:5432/app\n")) == [HOST]

    def test_url_inside_a_query_string_is_its_own_url(self):
        inner = f"https://deploy:Zr7InnerSynth7x@{GIT}/cb"
        findings = _scan(f"https://sso.exampleco.nl/login?next={inner}\n")
        assert [f.match for f in _secrets(findings)] == [inner]
        assert _hosts(findings) == [GIT]

    def test_html_attribute(self):
        url = f"https://deploy:Zr7HtmlSynth7x@{GIT}/repo"
        findings = _scan(f'<a href="{url}">ops@exampleco.nl</a>\n', filename="index.html")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [GIT]

    def test_ref_after_a_credentialed_git_url_is_not_the_host(self):
        url = f"https://deploy:Zr7RefSynth7x@{GIT}/example-org/lib.git@v1.2.3"
        assert _hosts(_scan(f"pip install git+{url}\n")) == [GIT]

    def test_scoped_package_after_a_credentialed_registry_url_is_not_the_host(self):
        url = "https://deploy:Zr7ScopeSynth7x@npm.exampleco.nl/@exampleco/pkg/-/pkg-1.0.0.tgz"
        findings = _scan(f'"resolved": "{url}",\n', filename="package-lock.json")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == ["npm.exampleco.nl"]


_PLACEHOLDER_USERINFO = [
    "user:password",
    "username:password",
    "user:pass",
    "USER:PASSWORD",
    "user:Password",
    "user:token",
    "user:pwd",
    "user:apikey",
    "user:api_key",
    "user:your-token",
    "user:your_password_here",
    "user:github_token",
    "access_key_id:secret_access_key",
    "oauth2:TOKEN",
    "deploy:changeme",
    "deploy:<password>",
    "deploy:[REDACTED]",
    "deploy:***",
    "deploy:xxxxxxxx",
    "deploy:...",
    "deploy:${TOKEN}",
    "deploy:$TOKEN",
    "deploy:$token",
    "deploy:$(TOKEN)",
    "deploy:%TOKEN%",
    "deploy:%s",
    "deploy:{}",
    "deploy:{0}",
    "deploy:{password}",
    "deploy:{{token}}",
    "deploy:#{token}",
    "deploy:%(password)s",
    "x-access-token:$GITHUB_TOKEN",
    "x-access-token:${GITHUB_TOKEN}",
    "gitlab-ci-token:${CI_JOB_TOKEN}",
    "$CI_REGISTRY_USER:$CI_REGISTRY_PASSWORD",
    "${USER}:${TOKEN}",
    "<user>:<password>",
    "%s:%s",
]

_TEMPLATES_WITH_BLANKS = [
    "${{ secrets.GH_PAT }}",
    "{{ registry_password }}",
    "<%= token %>",
    "$(cat token)",
]

_REAL_PASSWORDS = [
    "Zr7RealSynth7x",
    "x-oauth-basic",
    "Summer-2024-key",
    "correct-horse",
    "pa55w0rd",
    "$3cr3t!x",
]


class TestPlaceholderPasswords:
    """What documentation and templates put where a password goes.

    SPEC: plugins-secrets-regex/connection-string-detection
    """

    @pytest.mark.parametrize("userinfo", [*_PLACEHOLDER_USERINFO, *_TEMPLATES_WITH_BLANKS])
    def test_nothing_is_reported(self, userinfo):
        url = f"https://{userinfo}@{GIT}/example-org/payments-api.git"
        assert _scan(f"run: git clone {url}\n", filename="ci.yml") == []

    @pytest.mark.parametrize("password", _REAL_PASSWORDS)
    def test_anything_else_is_a_password(self, password):
        findings = _scan(f"git clone https://deploy:{password}@{GIT}/repo.git\n")
        assert len(_secrets(findings)) == 1

    def test_token_as_user_name_with_a_fixed_password(self):
        url = f"https://Zr7TokenAsUserSynth7x:x-oauth-basic@{GIT}/repo.git"
        assert [f.match for f in _secrets(_scan(f"git clone {url}\n"))] == [url]

    def test_weak_password_on_a_service_scheme_is_still_reported(self):
        """Unchanged: there the scheme says a login is expected."""
        findings = _scan("DATABASE_URL=postgres://root:password@prod-db.corp:5432/app\n")
        assert [f.confidence for f in _secrets(findings)] == [0.90]

    def test_known_gap_weak_password_on_a_general_scheme(self):
        """``admin:admin`` on a router is a real credential; without a scheme
        that expects a login it cannot be told from documentation."""
        assert _secrets(_scan("URL=http://admin:admin@10.20.30.40/\n")) == []

    def test_known_gap_token_in_the_user_position(self):
        assert _scan(f"git clone https://Zr7TokenAsUserSynth7x@{GIT}/repo.git\n") == []


# ---------------------------------------------------------------------------
# Realistic files
# ---------------------------------------------------------------------------

_TOKEN = "Zr7FileSynthHeadFileSynthTail7x"
_REGISTRY = "registry.exampleco.nl"

_DOCKER_CONFIG = {
    "auths": {
        f"https://deploy:{_TOKEN}@{_REGISTRY}/v2/": {"email": "ops@exampleco.nl"},
        "https://index.exampleco.nl/v1/": {"email": "ops@exampleco.nl"},
    }
}

# name -> (text, lines with a secret, hosts, e-mail addresses)
_FILES: dict[str, tuple[str, list[int], list[str], list[str]]] = {
    "deploy.sh": (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"git clone https://x-access-token:${{GITHUB_TOKEN}}@{GIT}/example-org/batch-scheduler.git\n"
        f"git clone https://deploy:{_TOKEN}@{GIT}/example-org/payments-api.git\n"
        f'curl -fsS "https://ci:{_TOKEN}@artifacts.exampleco.nl/api/v1/builds?branch=main"\n'
        f"export HTTPS_PROXY=http://proxy:{_TOKEN}@proxy.corp.exampleco.internal:3128\n"
        'curl -u "$USER:$PASS" https://artifacts.exampleco.nl/api/v1/health\n'
        f"git remote add backup git@{GIT}:example-org/payments-api.git\n",
        [4, 5, 6],
        [GIT, "artifacts.exampleco.nl", "proxy.corp.exampleco.internal"],
        [f"git@{GIT}"],
    ),
    "docker-compose.yml": (
        "services:\n"
        "  api:\n"
        "    environment:\n"
        f"      WEBHOOK_URL: https://hooks:{_TOKEN}@hooks.exampleco.nl/services/deploy\n"
        f'      CACHE_URL: "redis://:{_TOKEN}@cache-01.corp.exampleco.internal:6379/0"\n'
        "      DOCS_URL: https://docs.exampleco.nl/guide\n"
        "      REGISTRY: https://${REGISTRY_USER}:${REGISTRY_PASSWORD}@registry.exampleco.nl\n"
        "    contact: ops@exampleco.nl\n",
        [4, 5],
        ["hooks.exampleco.nl", "cache-01.corp.exampleco.internal"],
        ["ops@exampleco.nl"],
    ),
    ".npmrc": (
        f"registry=https://deploy:{_TOKEN}@npm.exampleco.nl/\n"
        f"@exampleco:registry=https://deploy:{_TOKEN}@npm.exampleco.nl/@exampleco/\n"
        "//npm.exampleco.nl/:always-auth=true\n"
        "email=ops@exampleco.nl\n",
        [1, 2],
        ["npm.exampleco.nl", "npm.exampleco.nl"],
        ["ops@exampleco.nl"],
    ),
    "gitconfig": (
        '[remote "origin"]\n'
        f"\turl = https://deploy:{_TOKEN}@{GIT}/example-org/payments-api.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        '[remote "mirror"]\n'
        f"\turl = ssh://git@{GIT}/example-org/payments-api.git\n"
        "[user]\n"
        "\temail = jan.devries@exampleco.nl\n",
        [2],
        [GIT],
        [f"git@{GIT}", "jan.devries@exampleco.nl"],
    ),
    ".docker/config.json": (
        json.dumps(_DOCKER_CONFIG, indent=2) + "\n",
        [3],
        [_REGISTRY],
        ["ops@exampleco.nl", "ops@exampleco.nl"],
    ),
    "minified/config.json": (
        json.dumps(_DOCKER_CONFIG, separators=(",", ":")) + "\n",
        [1],
        [_REGISTRY],
        ["ops@exampleco.nl", "ops@exampleco.nl"],
    ),
    "requirements.txt": (
        "requests==2.32.3\n"
        f"exampleco-lib @ git+https://deploy:{_TOKEN}@{GIT}/example-org/lib.git@v1.2.3\n"
        f"--index-url https://ci:{_TOKEN}@pypi.exampleco.nl/simple\n"
        f"other-lib @ git+https://{GIT}/example-org/other.git@main\n",
        [2, 3],
        [GIT, "pypi.exampleco.nl"],
        [],
    ),
}


class TestRealisticFiles:
    """Shell, YAML, .npmrc, git config, Docker config, pip requirements.

    SPEC: plugins-secrets-regex/connection-string-detection
    """

    @pytest.mark.parametrize("name", _FILES)
    def test_secrets_and_hosts(self, name):
        text, secret_lines, hosts, _emails = _FILES[name]
        findings = _scan(text, filename=name)
        assert [f.line_number for f in _secrets(findings)] == secret_lines
        assert _hosts(findings) == hosts

    def test_docker_auths_key_is_the_whole_match(self):
        findings = _scan(_FILES[".docker/config.json"][0], filename=".docker/config.json")
        assert [f.match for f in _secrets(findings)] == [
            f"https://deploy:{_TOKEN}@{_REGISTRY}/v2/"
        ]


# ---------------------------------------------------------------------------
# Oracle JDBC
# ---------------------------------------------------------------------------

_ORA = "ora-01.corp.exampleco.internal"
_ORA_PW = "Zr7OraSynthHeadOraSynthTail7x"
_ORA_TARGETS = {
    "service": f"{_ORA}:1521/ORCL",
    "sid": f"{_ORA}:1521:ORCL",
    "slashes": f"//{_ORA}:1521/ORCL",
    "slashes-no-port": f"//{_ORA}/ORCL",
    "descriptor": f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={_ORA})(PORT=1521))"
    "(CONNECT_DATA=(SERVICE_NAME=ORCL)))",
    "descriptor-spaced": f"(DESCRIPTION = (ADDRESS = (PROTOCOL = TCP)(HOST = {_ORA})(PORT = 1521))"
    " (CONNECT_DATA = (SERVICE_NAME = ORCL)))",
}


# Passwords that Oracle requires to be written in double quotes.
_ORA_QUOTED = {
    "plain": "Zr7OraHeadSynth7x",
    "at": "Zr7Ora@HeadSynth7x",
    "slash": "Zr7Ora/HeadSynth7x",
    "at-and-slash": "Zr7Ora@Head/Synth7x",
    "host-shaped": "Zr7Ora@frag.exampleco.nl/Synth7x",
    "blank-and-apostrophe": "Zr7 Ora'Tail7x",
}


class TestOracleJdbc:
    """``jdbc:oracle:thin:user/password@target``.

    SPEC: plugins-secrets-regex/oracle-jdbc-detection
    """

    def test_reported_line(self):
        """Was scanned AMBER, with no secret."""
        url = (
            "jdbc:oracle:thin:svc_app/Zr7OraHeadSynthOraTailSynth7x@ora-01.exampleco.nl:1521/ORCL"
        )
        findings = _scan(f"spring.datasource.url={url}\n", filename="application.properties")
        (secret,) = _secrets(findings)
        assert (secret.rule_id, secret.match, secret.confidence) == (
            "connection-string",
            url,
            0.90,
        )
        assert secret.metadata == {"scheme": "oracle"}
        assert _hosts(findings) == ["ora-01.exampleco.nl"]

    @pytest.mark.parametrize("target", _ORA_TARGETS.values(), ids=_ORA_TARGETS)
    @pytest.mark.parametrize(
        "prefix", ["jdbc:oracle:thin:", "JDBC:ORACLE:THIN:", "jdbc:oracle:oci:"]
    )
    def test_forms(self, prefix, target):
        url = f"{prefix}svc_app/{_ORA_PW}@{target}"
        findings = _scan(f"spring.datasource.url={url}\n", filename="application.properties")
        (secret,) = _secrets(findings)
        assert (secret.rule_id, secret.match, secret.confidence) == (
            "connection-string",
            url,
            0.90,
        )
        assert secret.metadata == {"scheme": "oracle"}
        (host,) = [f for f in findings if f.rule_id == "connection-string-host"]
        assert host.match == _ORA
        assert host.metadata == {"scheme": "oracle", "host_class": "internal"}

    def test_descriptor_with_several_addresses(self):
        url = (
            f"jdbc:oracle:thin:svc_app/{_ORA_PW}@(DESCRIPTION=(ADDRESS_LIST="
            f"(ADDRESS=(PROTOCOL=TCP)(HOST={_ORA})(PORT=1521))"
            "(ADDRESS=(PROTOCOL=TCP)(HOST=ora-02.corp.exampleco.internal)(PORT=1521)))"
            "(CONNECT_DATA=(SERVICE_NAME=ORCL)))"
        )
        findings = _scan(f'<property name="url" value="{url}"/>\n', filename="context.xml")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [_ORA, "ora-02.corp.exampleco.internal"]

    @pytest.mark.parametrize("password", ["Zr7Ora@Tail7x", "Zr7Ora/Tail7x", "Zr7Ora:Ta#il7x"])
    def test_delimiters_in_the_password(self, password):
        url = f"jdbc:oracle:thin:svc_app/{password}@//{_ORA}:1521/ORCL"
        findings = _scan(f"url={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [_ORA]

    def test_tns_alias_has_no_host(self):
        findings = _scan(f"url=jdbc:oracle:oci:svc_app/{_ORA_PW}@ORCLPROD\n")
        assert len(_secrets(findings)) == 1
        assert _hosts(findings) == []

    def test_localhost(self):
        findings = _scan(f"url=jdbc:oracle:thin:svc_app/{_ORA_PW}@localhost:1521/XEPDB1\n")
        assert [f.confidence for f in _secrets(findings)] == [0.75]

    @pytest.mark.parametrize(
        "credentials",
        [
            "svc_app/${ORA_PASSWORD}",
            "${ORA_USER}/${ORA_PASSWORD}",
            "svc_app/$pw",
            "%s/%s",
            "svc_app/",
        ],
    )
    def test_placeholder_password_reports_the_host_only(self, credentials):
        findings = _scan(f"url=jdbc:oracle:thin:{credentials}@{_ORA}:1521/ORCL\n")
        assert _secrets(findings) == []
        assert _hosts(findings) == [_ORA]

    def test_default_password_on_localhost_is_a_placeholder(self):
        assert _secrets(_scan("url=jdbc:oracle:thin:system/changeme@localhost:1521/XE\n")) == []

    @pytest.mark.parametrize(
        "url",
        [
            f"jdbc:oracle:thin:@{_ORA}:1521:ORCL",
            f"jdbc:oracle:thin:@//{_ORA}:1521/ORCL",
            f"jdbc:oracle:thin:@//{_ORA}:1521/ORCL?owner=a/b@exampleco.nl",
            f"jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(HOST={_ORA})(PORT=1521)))",
            "jdbc:oracle:thin:svc_app",
            'jdbc:oracle:thin:svc_app/Zr7OraSynth7x@" + host',
        ],
    )
    def test_no_credentials_no_findings(self, url):
        assert _scan(f"url={url}\n") == []

    @pytest.mark.parametrize("password", _ORA_QUOTED.values(), ids=_ORA_QUOTED)
    @pytest.mark.parametrize("target", _ORA_TARGETS.values(), ids=_ORA_TARGETS)
    def test_quoted_password(self, password, target):
        """Was not reported: the quote ended the connect string."""
        url = f'jdbc:oracle:thin:svc_app/"{password}"@{target}'
        findings = _scan(f"spring.datasource.url={url}\n", filename="application.properties")
        (secret,) = _secrets(findings)
        assert (secret.match, secret.confidence) == (url, 0.90)
        assert _hosts(findings) == [_ORA]

    def test_quoted_password_in_a_string_literal(self):
        url = f'jdbc:oracle:thin:svc_app/\\"Zr7Ora@Head/Synth7x\\"@{_ORA}:1521/ORCL'
        findings = _scan(f'String url = "{url}";\n', filename="Db.java")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == [_ORA]

    @pytest.mark.parametrize("password", ["${ORA_PASSWORD}", "$pw", "%s", "<password>"])
    def test_quoted_placeholder_reports_the_host_only(self, password):
        findings = _scan(f'url=jdbc:oracle:thin:svc_app/"{password}"@{_ORA}:1521/ORCL\n')
        assert _secrets(findings) == []
        assert _hosts(findings) == [_ORA]

    @pytest.mark.parametrize(
        "text",
        [
            'url=jdbc:oracle:thin:svc_app/"Zr7OraSynth7x"',
            'url=jdbc:oracle:thin:svc_app/"Zr7OraSynth7x"@',
            f'url=jdbc:oracle:thin:svc_app/"Zr7OraSynth7x\n"@{_ORA}:1521/ORCL',
            'url = "jdbc:oracle:thin:" + user + "/" + password + "@" + host',
        ],
    )
    def test_quote_that_does_not_close_before_a_target(self, text):
        assert _scan(text + "\n") == []

    def test_line_numbers(self):
        text = f"# config\n\nurl=jdbc:oracle:thin:svc_app/{_ORA_PW}@{_ORA}:1521/ORCL\n"
        assert sorted((f.line_number, f.rule_id) for f in _scan(text)) == [
            (3, "connection-string"),
            (3, "connection-string-host"),
        ]

    @redos_guard
    @pytest.mark.parametrize(
        "line",
        ["jdbc:oracle:thin:u/p@" * (_N // 21), "jdbc:oracle:thin:u/p@(" + "(" * _N],
        ids=["prefixes", "parentheses"],
    )
    def test_100kb_line_scans_in_well_under_a_second(self, line):
        start = time.perf_counter()
        with _time_limit(5.0):
            _scan(line + "\n")
        assert time.perf_counter() - start < 1.0


# ---------------------------------------------------------------------------
# The e-mail detector
# ---------------------------------------------------------------------------


def _emails(text: str) -> list[str]:
    """The e-mail detector on one file."""
    plugin = RegexPiiPlugin()
    plugin.configure({"enabled_detectors": ["email"]})
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "test.txt").write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path("test.txt")])
        return [f.match for f in plugin.scan(ctx)]


class TestEmailDetectorAndUrlPasswords:
    """``password@host`` in a URL is not an e-mail address.

    SPEC: plugins-regex-pii/email-detection
    """

    @pytest.mark.parametrize(
        "line",
        [
            f"BROKER_URL=amqp://svc_app:Zq8Synth/Pw3xLongEnough@{HOST}:5672/vhost",
            _GIT_CLONE,
            _NPM_REGISTRY,
            "url=jdbc:oracle:thin:svc_app/Zr7OraHeadSynthOraTailSynth7x@ora-01.exampleco.nl:1521/ORCL",
            f'BROKER_URL = "amqp://svc_app:Zq8Synth@corp.acmecorp.internal>Pw3xLong@{HOST}:5672/v"',
            "DATABASE_URL=postgres://svc:pw5ab@db-01.exampleco.nl:5432/app",
        ],
        ids=["slash", "git-clone", "npmrc", "oracle", "fragment", "short-password"],
    )
    def test_reported_lines_have_no_false_address(self, line):
        """Each of these produced an e-mail finding on ``password@host``."""
        assert _emails(line + "\n") == []

    @pytest.mark.parametrize("scheme", ["postgres", "https"])
    @pytest.mark.parametrize("password", _UNUSUAL_PASSWORDS.values(), ids=_UNUSUAL_PASSWORDS)
    def test_unusual_passwords(self, scheme, password):
        assert _emails(f"URL={scheme}://svc_app:{password}@db-01.exampleco.nl:5432/app\n") == []

    @pytest.mark.parametrize("stop", _STOPS.values(), ids=_STOPS)
    def test_password_with_a_character_a_url_ends_at(self, stop):
        url = f"amqp://svc_app:Zq8Head@frag.exampleco.nl{stop}Tail7x@mq-01.exampleco.nl:5672/vhost"
        assert _emails(f"BROKER_URL={url}\n") == []

    @pytest.mark.parametrize("userinfo", [*_PLACEHOLDER_USERINFO, *_REAL_PASSWORDS])
    def test_placeholder_or_not_the_password_is_not_a_local_part(self, userinfo):
        userinfo = userinfo if ":" in userinfo else f"deploy:{userinfo}"
        assert _emails(f"git clone https://{userinfo}@{GIT}/repo.git\n") == []

    @pytest.mark.parametrize("target", _ORA_TARGETS.values(), ids=_ORA_TARGETS)
    def test_oracle_forms(self, target):
        target = target.replace(_ORA, "ora-01.exampleco.nl")
        assert _emails(f"url=jdbc:oracle:thin:svc_app/{_ORA_PW}@{target}\n") == []

    @pytest.mark.parametrize("password", _ORA_QUOTED.values(), ids=_ORA_QUOTED)
    def test_quoted_oracle_password(self, password):
        url = f'jdbc:oracle:thin:svc_app/"{password}"@ora-01.exampleco.nl:1521/ORCL'
        assert _emails(f"url={url}\n") == []

    @pytest.mark.parametrize("url", _ADDRESS_IN_URL)
    def test_address_in_a_url_without_credentials_is_reported(self, url):
        assert _emails(f"link: {url}\n") == ["jan.devries@exampleco.nl"]

    @pytest.mark.parametrize("tail", _TAILS.values(), ids=_TAILS)
    def test_address_after_a_url_is_reported(self, tail):
        url = "postgres://svc:Zq8Tail7x@db-01.exampleco.nl:5432/app"
        assert _emails(f"<url>{url}{tail}\n") == ["ops@exampleco.nl"]

    @pytest.mark.parametrize("tail", _AFTER_A_PATH.values(), ids=_AFTER_A_PATH)
    def test_address_right_after_a_url_with_a_path_is_reported(self, tail):
        """Was swallowed by the URL in front of it."""
        url = f"https://deploy:Zq8SynthPw3x@{GIT}/x.git"
        assert _emails(f"git clone {url}{tail}\n") == ["jan@exampleco.nl"]

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "smtp://jan.devries@exampleco.nl:Zr7Mail7x@smtp.exampleco.nl:587",
                ["jan.devries@exampleco.nl"],
            ),
            (
                "smtp://mailer:Zr7Dsn7x@smtp.exampleco.nl:587?from=noreply@exampleco.nl",
                ["noreply@exampleco.nl"],
            ),
            (
                '{"url":"postgres://svc:Zq8Json7x@db.exampleco.nl/app","owner":"ops@exampleco.nl"}',
                ["ops@exampleco.nl"],
            ),
            (
                "See [it](amqp://svc:Zq8Md7x@mq.exampleco.nl/v), or mail ops@exampleco.nl.",
                ["ops@exampleco.nl"],
            ),
            (
                '<a href="https://deploy:Zr7Html7x@git.exampleco.nl/repo">ops@exampleco.nl</a>',
                ["ops@exampleco.nl"],
            ),
            (
                "ops@exampleco.nl\npostgres://svc:Zq8Pw7x@db.exampleco.nl/app\njan@exampleco.nl",
                ["ops@exampleco.nl", "jan@exampleco.nl"],
            ),
            ("mailto:jan.devries@exampleco.nl", ["jan.devries@exampleco.nl"]),
            (
                "A=postgres://a:Zq8One7x@db.exampleco.nl/app,redis://:Zq8Two7x@cache.exampleco.nl",
                [],
            ),
            ("pip install git+https://ci:Zr7Ref7x@git.exampleco.nl/lib.git@v1.2.3", []),
        ],
        ids=[
            "address-as-user",
            "address-in-query",
            "json",
            "markdown",
            "html",
            "other-lines",
            "mailto",
            "two-urls",
            "pip-ref",
        ],
    )
    def test_addresses_around_credentialed_urls(self, text, expected):
        assert _emails(text + "\n") == expected

    @pytest.mark.parametrize("name", _FILES)
    def test_realistic_files(self, name):
        text, _secret_lines, _hosts, emails = _FILES[name]
        assert _emails(text) == emails

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (f"ssh://git@{GIT}/example-org/payments-api.git", [f"git@{GIT}"]),
            (f"https://deploy@{GIT}/repo.git", [f"deploy@{GIT}"]),
            (f"git@{GIT}:example-org/payments-api.git", [f"git@{GIT}"]),
        ],
    )
    def test_user_without_password_is_unchanged(self, text, expected):
        """``user@host`` has always matched the pattern; only a password position is excluded."""
        assert _emails(text + "\n") == expected

    @pytest.mark.parametrize(
        "path",
        ["/u/jan@exampleco.nl", "/v1/a:b/users/jan@exampleco.nl", "/u/jan@exampleco.nl/keys"],
    )
    @pytest.mark.parametrize(
        "userinfo",
        ["user:${TOKEN}", "user:$TOKEN", "deploy:<password>", "x-access-token:{{token}}"],
    )
    def test_address_in_the_path_of_a_url_with_a_placeholder_password(self, userinfo, path):
        """Was not reported, and nothing else was: the line scanned GREEN."""
        line = f"curl https://{userinfo}@api.exampleco.nl{path}\n"
        assert _scan(line) == []
        assert _emails(line) == ["jan@exampleco.nl"]

    @pytest.mark.parametrize(
        ("path", "address"),
        [
            ("/v1/users/feature-test@exampleco.nl", "feature-test@exampleco.nl"),
            ("/v1/users/$USER@exampleco.nl/keys", "USER@exampleco.nl"),
        ],
    )
    def test_address_behind_the_reading_that_is_reported(self, path, address):
        """The secret ends at the first "@"; what follows the host is its path."""
        line = f"curl https://deploy:Zq8SynthPw3x@api.exampleco.nl{path}\n"
        assert len(_secrets(_scan(line))) == 1
        assert _emails(line) == [address]

    def test_known_limit_address_in_the_path_of_a_url_with_a_real_password(self):
        """The reading up to the last "@" is the one reported as the secret, so
        the address is its tail: one SECRET finding, host ``exampleco.nl``, no
        e-mail finding."""
        url = "sftp://deploy:Zr7PathSynth7x@files.exampleco.nl/home/jan.devries@exampleco.nl/in"
        findings = _scan(f"URL={url}\n")
        assert [f.match for f in _secrets(findings)] == [url]
        assert _hosts(findings) == ["exampleco.nl"]
        assert _emails(f"URL={url}\n") == []

    def test_spans_end_at_the_reported_password_or_at_the_userinfo(self):
        text = (
            f"A=postgres://svc:Zq8Pw7x@{HOST}/app\n"
            "B=https://docs.exampleco.nl/users/jan@exampleco.nl\n"
            f"C=jdbc:oracle:thin:svc_app/Zr7OraPw7x@{HOST}:1521/ORCL\n"
            f"D=https://deploy@{HOST}/x\n"
            "E=https://user:${TOKEN}@api.exampleco.nl/u/jan@exampleco.nl\n"
            "F=https://ci:Zr7Pw7x@api.exampleco.nl/u/jan@exampleco.nl\n"
            "G=https://ci:Zr7Pw7x@api.exampleco.nl/u/a-test@exampleco.nl\n"
        )
        spans = url_password_spans(text)
        assert [text[start:end] for start, end in spans] == [
            "Zq8Pw7x",
            "Zr7OraPw7x",
            "${TOKEN}",
            "Zr7Pw7x@api.exampleco.nl/u/jan",
            "Zr7Pw7x",
        ]
        assert all(text[end] == "@" for _, end in spans)
        assert url_password_spans("jan.devries@exampleco.nl\n") == []

    @redos_guard
    def test_one_megabyte_line_of_connect_strings_and_an_address(self):
        line = "jdbc:oracle:thin:u/p@(" * 45_000 + " jan.devries@exampleco.nl\n"
        start = time.perf_counter()
        with _time_limit(30.0):
            assert _emails(line) == ["jan.devries@exampleco.nl"]
        assert time.perf_counter() - start < 5.0

    def test_known_limit_password_that_starts_like_a_port(self):
        """Read as a URL without userinfo, so the tail still looks like an address."""
        assert _emails("URL=postgres://admin:8080/Tail7x@db-01.exampleco.nl/app\n") == [
            "Tail7x@db-01.exampleco.nl"
        ]

    def test_plugin_version(self):
        assert RegexPiiPlugin.version == "0.2.1"

    @redos_guard
    @pytest.mark.parametrize("line", _SOUPS.values(), ids=_SOUPS)
    def test_100kb_line_scans_in_well_under_a_second(self, line):
        start = time.perf_counter()
        with _time_limit(5.0):
            _emails(line + "\n")
        assert time.perf_counter() - start < 1.0
