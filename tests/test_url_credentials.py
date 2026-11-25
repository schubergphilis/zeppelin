"""Unit tests for zeppelin.url_credentials: where a URL's userinfo ends.

The plugins that use the module are tested end to end in
``test_credentialed_urls.py``. Every credential and host here is synthetic.
"""

from __future__ import annotations

import time

import pytest

from tests.test_secrets_regex import _time_limit, redos_guard
from zeppelin.url_credentials import (
    ORACLE_PREFIX,
    UrlCredentials,
    host_is_certain,
    parse_oracle,
    parse_url,
    password_spans,
)

HOST = "db-01.corp.exampleco.internal"


def _parse(text: str) -> UrlCredentials:
    url = parse_url(text, text.index("://"))
    assert url is not None
    return url


class TestParseUrl:
    @pytest.mark.parametrize(
        ("text", "password"),
        [
            (f"postgres://svc:Zq8Pw7x@{HOST}:5432/app", "Zq8Pw7x"),
            (f"postgres://svc:Zq8/Pw?7#x@{HOST}:5432/app", "Zq8/Pw?7#x"),
            (f"postgres://svc:Zq8@Pw:7x@{HOST}/app", "Zq8@Pw:7x"),
            (f"postgres://:Zq8Pw7x@{HOST}", "Zq8Pw7x"),
            (f"postgres://svc:@{HOST}", ""),
            (f"postgres://svc@{HOST}", ""),
            (f"postgres://{HOST}/app", ""),
        ],
    )
    def test_password_and_its_position(self, text, password):
        url = _parse(f"URL={text}\n")
        assert url.password == password
        if password:
            assert f"URL={text}\n"[url.password_start : url.userinfo_end] == password
            assert f"URL={text}\n"[url.userinfo_end] == "@"
        assert url.hosts == (HOST,)

    def test_url_without_userinfo(self):
        url = _parse("see https://docs.exampleco.nl:8443/a@b for details")
        assert (url.userinfo_end, url.password) == (-1, "")
        assert url.hosts == ("docs.exampleco.nl",)

    def test_extent_and_scheme(self):
        text = f'x = "jdbc:postgresql://svc:Zq8Pw7x@{HOST}:5432/app?ssl=true" # note'
        url = _parse(text)
        assert (
            text[url.start : url.end] == f"jdbc:postgresql://svc:Zq8Pw7x@{HOST}:5432/app?ssl=true"
        )
        assert url.scheme == "postgresql"

    @pytest.mark.parametrize("text", ["://x", "a://x", "9://x", "+-://x", " ://u:p@h"])
    def test_no_scheme(self, text):
        assert parse_url(text, text.index("://")) is None

    def test_scheme_is_at_most_32_characters(self):
        url = _parse("a" * 100 + "://u:Zq8Pw7x@h.nl")
        assert url.scheme == "a" * 32
        assert url.password == "Zq8Pw7x"

    def test_host_is_lower_cased_and_loses_a_trailing_dot(self):
        assert _parse("amqp://u:Zq8Pw7x@MQ-01.Corp.Exampleco.Internal.").hosts == (
            "mq-01.corp.exampleco.internal",
        )

    def test_named_host_is_preferred_over_a_later_bare_word(self):
        url = _parse("https://ci:Zr7Pw7x@git.exampleco.nl/example-org/lib.git@main")
        assert url.hosts == ("git.exampleco.nl",)
        assert url.password == "Zr7Pw7x"

    def test_last_bare_word_when_no_host_is_named(self):
        url = _parse("postgres://svc:Zq8@Pw/7x@db:5432/app")
        assert url.hosts == ("db",)
        assert url.password == "Zq8@Pw/7x"

    def test_unparseable_host_is_what_a_url_parser_would_take(self):
        assert _parse("postgres://svc:Zq8Pw7x@${DB_HOST}:5432/app").hosts == ("${db_host}",)
        assert _parse(f"postgres://svc:Zq8Pw7x@{HOST}:port/app").hosts == (HOST,)
        assert _parse("postgres://svc:Zq8Pw7x@fd00:10::5/app").hosts == ("fd00",)
        assert _parse("postgres://svc:Zq8Pw7x@[fd00:10::5/app").hosts == ()

    def test_earlier_at_signs_are_kept_as_readings(self):
        text = "https://ci:Zr7Pw7x@api.exampleco.nl/users/$USER@exampleco.nl/keys"
        url = _parse(text)
        assert url.hosts == ("exampleco.nl",)
        assert url.password == "Zr7Pw7x@api.exampleco.nl/users/$USER"
        assert url.readings == (("Zr7Pw7x", len(text)),)

    def test_single_reading(self):
        assert _parse(f"postgres://svc:Zq8@Pw:7x@{HOST}/app").readings == ()

    def test_at_most_eight_readings(self):
        url = _parse("amqp://u:Zq8Pw7x" + "@a/" * 50 + "@h.nl")
        assert len(url.readings) == 8
        assert url.readings[0] == ("Zq8Pw7x", url.end)

    @pytest.mark.parametrize(
        ("text", "end"),
        [
            ("https://ci:Zr7Pw7x@git.exampleco.nl/x.git jan@exampleco.nl", "/x.git"),
            ("https://ci:Zr7Pw7x@git.exampleco.nl/x.git <jan@exampleco.nl>", "/x.git"),
            ("postgres://svc:Zq8Pw7x@db-01:port/app jan@exampleco.nl", "/app"),
            ("amqp://svc:Zq8@frag.corp jan@exampleco.nl", "jan@exampleco.nl"),
            ("amqp://svc:Zq8 Pw7x@mq.corp:5672/v", "/v"),
            ('amqp://svc:Zq8"Pw7x@mq.corp:5672/v', "/v"),
        ],
    )
    def test_where_the_url_ends(self, text, end):
        url = _parse(text)
        assert text[: url.end].endswith(end)
        assert url.password.startswith(("Zr7", "Zq8"))

    def test_nested_url_ends_the_first(self):
        text = "amqp://u:Zq8One7x@h1.corp:5672,amqp://u:Zq8Two7x@h2.corp:5672"
        first = _parse(text)
        second = parse_url(text, text.index("://", first.end))
        assert first.hosts == ("h1.corp",)
        assert second is not None
        assert text[second.start : second.end] == "amqp://u:Zq8Two7x@h2.corp:5672"


class TestHostIsCertain:
    @pytest.mark.parametrize(
        ("text", "certain"),
        [
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}:5432/app", True),
            (f"URL=postgres://svc:Zq8@Pw7x@{HOST}:5432/app", True),
            (f"URL=postgres://{HOST}/app", True),
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}:99999/app", False),
            (f"URL=postgres://svc:Zq8@frag.corp/Pw7x@{HOST}/app", False),
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}/home/a@b", False),
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}/app  # ops@exampleco.nl", False),
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}/app\nOWNER=ops@exampleco.nl", True),
            (f"URL=postgres://svc:Zq8Pw7x@{HOST}/app\r\nOWNER=ops@exampleco.nl", True),
            ("URL=postgres://svc:Zq8Pw7x@${DB_HOST}/app", False),
        ],
    )
    def test_certainty(self, text, certain):
        assert host_is_certain(text, _parse(text)) is certain


class TestParseOracle:
    @staticmethod
    def _parse(text: str) -> UrlCredentials | None:
        prefix = ORACLE_PREFIX.search(text)
        assert prefix is not None
        return parse_oracle(text, prefix)

    def test_password_and_its_position(self):
        text = f"url=jdbc:oracle:thin:svc_app/Zr7Ora/Pw@7x@//{HOST}:1521/ORCL\n"
        url = self._parse(text)
        assert url is not None
        assert url.password == "Zr7Ora/Pw@7x"
        assert text[url.password_start : url.userinfo_end] == url.password
        assert text[url.start : url.end] == text[4:-1]
        assert (url.scheme, url.hosts) == ("oracle", (HOST,))

    def test_descriptor_ends_at_its_closing_parenthesis(self):
        text = (
            f"url=jdbc:oracle:thin:svc_app/Zr7OraPw7x@(DESCRIPTION = (ADDRESS = (HOST = {HOST})"
            "(PORT = 1521)) (CONNECT_DATA = (SID = ORCL))) -- primary\n"
        )
        url = self._parse(text)
        assert url is not None
        assert text[url.end - 1] == ")"
        assert text[url.end :] == " -- primary\n"
        assert url.hosts == (HOST,)

    def test_unclosed_descriptor_stops_at_the_end_of_the_line(self):
        text = (
            f"url=jdbc:oracle:thin:svc_app/Zr7OraPw7x@(DESCRIPTION=(ADDRESS=(HOST={HOST})\nnext\n"
        )
        url = self._parse(text)
        assert url is not None
        assert text[url.end :] == "\nnext\n"

    @pytest.mark.parametrize(
        "text",
        ["jdbc:oracle:thin:@//h:1521/s", "jdbc:oracle:thin:svc_app", "jdbc:oracle:thin:"],
    )
    def test_no_credentials(self, text):
        assert self._parse(text) is None

    def test_quoted_password_is_what_stands_between_the_quotes(self):
        text = f'url=jdbc:oracle:thin:svc_app/"Zr7Ora@frag.corp/Pw7x"@{HOST}:1521/ORCL\n'
        url = self._parse(text)
        assert url is not None
        assert url.password == "Zr7Ora@frag.corp/Pw7x"
        assert text[url.password_start :].startswith(url.password + '"@')
        assert text[url.userinfo_end] == "@"
        assert (url.hosts, url.readings) == ((HOST,), ())
        assert text[url.start : url.end] == text[4:-1]

    def test_nothing_is_read_past_the_next_connect_string(self):
        first = f"jdbc:oracle:thin:a/Zr7One7x@(DESCRIPTION=(ADDRESS=(HOST={HOST})"
        text = first + "jdbc:oracle:thin:b/Zr7Two7x@(DESCRIPTION=(ADDRESS=(HOST=db-02.corp)))"
        url = self._parse(text)
        assert url is not None
        assert (url.end, url.hosts) == (len(first), (HOST,))


class TestPasswordSpans:
    def test_spans_cover_password_through_the_userinfo_at_sign(self):
        text = (
            f"A=postgres://svc:Zq8Pw7x@{HOST}/app\n"
            "B=https://docs.exampleco.nl/users/jan@exampleco.nl\n"
            f"C=jdbc:oracle:thin:svc_app/Zr7OraPw7x@{HOST}:1521/ORCL\n"
            f"D=https://deploy@{HOST}/x\n"
        )
        spans = password_spans(text)
        assert [text[start:end] for start, end in spans] == ["Zq8Pw7x", "Zr7OraPw7x"]
        assert all(text[end] == "@" for _, end in spans)

    def test_text_without_urls(self):
        assert password_spans("jan.devries@exampleco.nl\n") == []


@redos_guard
class TestRunningTime:
    """A megabyte of connect strings on one line costs one pass."""

    @pytest.mark.parametrize(
        "unit",
        [
            "jdbc:oracle:thin:u/p@(",
            "JDBC:ORACLE:THIN:u/p@(",
            "jdbc:oracle:thin:u/p@((((((((",
            'jdbc:oracle:thin:u/"p"@(',
            'jdbc:oracle:thin:u/"',
            "jdbc:oracle:thin:u/p@h.nl:1521/s,",
            "amqp://u:p@h.nl/x,",
        ],
    )
    def test_one_megabyte_line(self, unit):
        line = unit * (1_000_000 // len(unit)) + " jan.devries@exampleco.nl\n"
        start = time.perf_counter()
        with _time_limit(30.0):
            password_spans(line)
        assert time.perf_counter() - start < 5.0
