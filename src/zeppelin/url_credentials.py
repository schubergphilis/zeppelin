"""Where the credentials of a URL start and end in scanned text.

Shared by ``secrets_regex``, which reports the password, and ``regex_pii``,
which must not report ``password@host`` as an e-mail address. Both have to
agree on which ``@`` ends the userinfo, so the decision lives here. Nothing in
this module judges whether a password is real; that stays in the plugin.

A strict URL parser ends the authority at the first ``/``, ``?`` or ``#`` and
a pattern-based detector ends the URL at the first quote, backtick, ``<``,
``>`` or blank. A password may contain any of those unencoded, and then both
cut the URL inside the password: the secret is missed, or a piece of it is
reported as the host. So the userinfo is not read off the grammar. It is
whatever precedes the ``@`` that is followed by the real host:

- A *candidate* is an ``@`` followed by ``host[:port]`` and then by something
  that cannot continue a password fragment (``/``, ``?``, ``#``, the end of the
  URL, punctuation). ``@`` followed by ``host:word`` or ``host@`` is not one.
- The userinfo ends at the last candidate whose host has a top-level name or is
  an IP literal (``db.corp``, ``10.0.0.5``, ``[::1]``, ``localhost``); only if
  there is none, at the last candidate of any kind (``db``, ``redis``). The
  preference is what keeps ``https://ci:token@git.exampleco.nl/repo.git@main``
  and ``.../@scope/pkg`` from losing their host to ``main`` or ``scope``.
- When the URL token ends at a quote, backtick, ``<`` or ``>``, the text after
  it is searched too, up to the end of the line (or the closing quote, when the
  URL opens a quoted string), as long as the next word holds a candidate and no
  second URL. A blank is crossed only when that word is the last thing on the
  line or in the string and the token does not end in ``,`` or ``;``:
  ``URL ops@host`` in running text is two things. None of this happens once a
  host in the token has been followed by a path: ``https://u:pw@host/x.git``
  ends at the blank, whatever follows.
- The chosen ``@`` decides the host, not whether there is a password. It may
  lie in the path (``.../users/$USER@exampleco.nl``), so the earlier candidates
  are kept as ``readings`` and the caller judges each of them.

What is deliberately not read as credentials:

- ``scheme://host[:port]/...`` however many ``@`` follow: an authority that is
  a plain host (or a comma-separated list of them) has no userinfo. This is the
  rule that keeps ``https://host/path@something``, an e-mail address in a path
  and ``?email=a@b`` out. Its price: a password that starts with a valid port
  number directly followed by ``/``, ``?`` or ``#`` behind a host-shaped user
  name (``admin:8080/x@db``) is read as a path.
- ``scheme://host:PORT/...@...`` where the port is a placeholder (``${PORT}``,
  ``{port}``, ``%d``, the word ``port``). The same test guards a password
  with ``/``, ``?`` or ``#`` in front of a templated host
  (``amqp://svc:Zq8/Pw@${MQ_HOST}/vhost``).
- ``...@host/...?name=value@...``: once a host has been seen, an ``@`` in the
  value of a query parameter belongs to the query
  (``smtp://user:pw@smtp.exampleco.nl:587?from=noreply@exampleco.nl``).
- ``name:tag@sha256:<hex>``: an image digest, not an authority.
- ``...@[^/]+`` and ``...@(.*)``: the source of a regular expression for URLs.

Known limits: a password containing ``://`` (the URL is cut before the nested
scheme, so that two URLs in one comma-separated list are two URLs); a password
with two or more blanks, or with ``</``; a URL literal split across lines; a
password with ``@host/x`` and then a stop character (cut there, the fragment
is the host); a templated host behind a host-shaped fragment
(``...@frag.corp/x@${DB_HOST}``: a template is not a candidate, so the
fragment is the host); a URL without a path followed by one blank and an
address at the end of the line (read as one URL).

Everything here runs in time linear in the text: URLs are located by their
``://``, each one is cut at the next ``://``, and the search past the end of a
URL token is capped.
"""

from __future__ import annotations

import ipaddress
import re
import string
from dataclasses import dataclass

from zeppelin.redaction import credential_free_host, is_plain_host

_SCHEME_CHARS = frozenset(string.ascii_letters + string.digits + "+.-")
_LETTERS = frozenset(string.ascii_letters)
_MAX_SCHEME = 32

# How far past the end of a URL token a password is followed.
_MAX_EXTENSION = 512

# How much of an Oracle connect string, and of its connect descriptor, is read.
_MAX_ORACLE = 512
_MAX_DESCRIPTOR = 4096

# How many earlier "@" are kept as other readings of a URL.
_MAX_READINGS = 8

# How much of the line after a host is searched for another "@".
_MAX_LINE_TAIL = 4096

_QUOTES = "\"'`"
_TOKEN = re.compile(r"[^\s\"'`<>]*")
_WORD = re.compile(r"\S+")
_LINE = re.compile(r"[^\r\n]*")
_AUTHORITY_SPLIT = re.compile(r"[/?#]")

# What may follow "@host[:port]": the rest of the URL, its end, or a list comma.
_AFTER_HOST = r"""[/?#\s"'`<>,;)\]}|\\&*]"""

# Possessive quantifiers: a failed candidate costs one pass over its host run.
_HOST = r"\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9_.\-]{1,253}+"
_AUTHORITY_END = re.compile(rf"@(?P<host>{_HOST})(?::(?P<port>\d{{1,5}}+))?(?={_AFTER_HOST}|$)")

# One element of an authority without userinfo: [host][:port].
_HOSTPORT = re.compile(
    r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_](?:[A-Za-z0-9_.\-]*[A-Za-z0-9_])?\.?)?(?::\d{0,5})?"
)

# A template variable where a host or port goes: ${VAR}, $VAR, {{ x }}, {name},
# %(name)s, %s, #{x}.
_TEMPLATE = r"\$\{[^{}]+\}|\$\w++|\{\{[^{}]+\}\}|\{[^{}]*\}|%\(\w+\)[sd]|%[sd]|#\{[^{}]+\}"
_TEMPLATED_HOSTPORT = re.compile(rf"(?:[A-Za-z0-9_.\-]++|{_TEMPLATE})++(?::(?:\w++|{_TEMPLATE}))?")

# What stands where a port would in "scheme://host:<this>/...": not a password.
_PORT_LIKE = re.compile(rf"\d{{1,5}}|port|{_TEMPLATE}", re.IGNORECASE)

_QUERY_VALUE = re.compile(r"[^=/#@]+=[^#@]*")

# "name:tag@sha256:<hex>" is an image reference with a digest.
_DIGEST = re.compile(r"[A-Za-z0-9+._\-]+:[0-9A-Fa-f]{6,}")

# What follows the "@" in the source of a regular expression for URLs.
_PATTERN_SOURCE = re.compile(r"\[\^|\(|\\|\.[*+]")

ORACLE_PREFIX = re.compile(r"jdbc:oracle:(?:thin|oci8?):", re.IGNORECASE)
_ORACLE_TARGET = re.compile(
    rf"@(?:(?P<descriptor>\()|(?://)?(?P<host>{_HOST})(?::(?P<port>\d{{1,5}}+))?"
    rf"(?={_AFTER_HOST}|:|$))"
)
_ORACLE_HOST = re.compile(r"\(\s*HOST\s*=\s*([^()\s]+)\s*\)", re.IGNORECASE)
_PAREN_OR_EOL = re.compile(r"[()\r\n]")

# user/"password"@ with the quotes as written, or escaped inside a string literal.
_ORACLE_QUOTED = re.compile(
    r"""[^\s/@"']{0,128}/(?P<quote>\\?")(?P<password>[^"\r\n]{1,256}?)(?P=quote)@"""
)


@dataclass(frozen=True)
class UrlCredentials:
    """One URL (or Oracle connect string) and the position of its credentials.

    ``start``/``end`` delimit the URL in the text; ``start`` includes a
    ``jdbc:`` prefix. ``scheme`` is the lower-cased run of scheme characters
    before ``://`` (at most 32). ``userinfo_end`` is the index of the ``@``
    that ends the userinfo, or -1 when the URL has none. ``password`` is empty
    when there is none; ``password_start`` is then meaningless. ``hosts`` are
    lower-cased and empty when no host could be read.

    ``host_certain`` is false when a second ``@`` inside the URL could have
    ended the userinfo instead, or the port is not a port. It says nothing
    about the text after ``host_end``: see ``host_is_certain``.

    ``readings`` are the other ways to read the URL: ``(password, end)`` for
    each earlier ``@`` that is followed by a host. ``password`` and ``end``
    are the reading up to the chosen ``@``; whether a password is real has to
    be asked of every reading, because the chosen one may run through a path
    (``https://ci:<pw>@api.exampleco.nl/users/$USER@exampleco.nl``).
    """

    start: int
    end: int
    scheme: str
    userinfo_end: int
    password: str
    password_start: int
    hosts: tuple[str, ...]
    host_certain: bool
    host_end: int
    readings: tuple[tuple[str, int], ...] = ()


def _scheme_start(text: str, sep: int, floor: int = 0) -> int | None:
    """Index where the scheme before the ``://`` at ``sep`` starts, or ``None``."""
    low = max(floor, sep - _MAX_SCHEME)
    start = sep
    while start > low and text[start - 1] in _SCHEME_CHARS:
        start -= 1
    while start < sep and text[start] not in _LETTERS:
        start += 1
    return start if sep - start >= 2 else None


def _jdbc_start(text: str, start: int, floor: int = 0) -> int:
    if start - 5 >= floor and text[start - 5 : start].lower() == "jdbc:":
        return start - 5
    return start


def _has_top_level_name(host: str) -> bool:
    """Whether ``host`` is an IPv4 literal, ``localhost`` or ends in a top-level name."""
    if host == "localhost":
        return True
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        pass
    else:
        return True
    _, dot, tld = host.rpartition(".")
    return bool(dot) and len(tld) >= 2 and tld.isascii() and tld.isalpha()


def _candidate_host(raw: str) -> tuple[str, bool] | None:
    """``(host, has a top-level name)`` for the host text of a candidate, or ``None``."""
    if raw.startswith("["):
        inner = raw[1:-1]
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return None
        return inner.lower(), True
    host = raw.rstrip(".").lower()
    if not is_plain_host(host):
        return None
    return host, _has_top_level_name(host)


def _candidates(
    pattern: re.Pattern[str], text: str, start: int, end: int
) -> list[tuple[re.Match[str], str, bool]]:
    """Every ``@`` in ``text[start:end]`` that is followed by a host."""
    found: list[tuple[re.Match[str], str, bool]] = []
    for m in pattern.finditer(text, start, end):
        if m["host"] is None:  # an Oracle connect descriptor
            found.append((m, "", True))
            continue
        host = _candidate_host(m["host"])
        if host is None:
            continue
        # After a host, "?name=value@..." is a query parameter, not a password.
        if found and _in_query_value(text, found[-1][0].end(), m.start()):
            break
        found.append((m, *host))
        # "@host," is one element of a list: nothing after it is userinfo.
        if host[1] and text.startswith(",", m.end()):
            break
    return found


def _in_query_value(text: str, start: int, at: int) -> bool:
    """Whether ``text[start:at]`` ends in ``?name=value`` or ``&name=value``."""
    param = max(text.rfind(sep, start, at) for sep in "?&;")
    return param != -1 and _QUERY_VALUE.fullmatch(text, param + 1, at) is not None


def _choose(
    candidates: list[tuple[re.Match[str], str, bool]],
) -> tuple[re.Match[str], str, bool]:
    named = [c for c in candidates if c[2]]
    return (named or candidates)[-1]


def host_is_certain(text: str, url: UrlCredentials) -> bool:
    """Whether the host of ``url`` is certain.

    Not when ``url.host_certain`` is false, and not when an ``@`` occurs
    anywhere on the rest of the line: a password holding a character that the
    search does not follow would have left one there. Deliberately broader
    than the cases it exists for; an e-mail address later on the line also
    makes the host uncertain.
    """
    if not url.host_certain:
        return False
    line_end = _LINE.match(text, url.host_end, url.host_end + _MAX_LINE_TAIL).end()
    return text.find("@", url.host_end, line_end) == -1


def _valid_port(port: str | None) -> bool:
    return port is None or int(port) <= 65535


def _region_end(text: str, start: int, base_end: int) -> int:
    """How far a password may run past the URL token that ends at ``base_end``."""
    end = _LINE.match(text, base_end, min(len(text), base_end + _MAX_EXTENSION)).end()
    quote = text[start - 1] if start > 0 else ""
    if quote and quote in _QUOTES:
        pos = text.find(quote, base_end, end)
        while pos > 0 and text[pos - 1] == "\\":
            pos = text.find(quote, pos + 1, end)
        if pos != -1:
            end = pos
    return end


def _extended_end(text: str, base_end: int, region_end: int) -> int:
    """End of the text to search when the token stopped at a password character."""
    end = base_end
    while end < region_end:
        stop = text[end]
        if stop not in "\"'`<> \t" or text.startswith("</", end):
            break
        word = _WORD.match(text, end + 1, region_end)
        if word is None or "://" in word.group():
            break
        if stop in " \t" and (text[end - 1] in ",;" or text[word.end() : region_end].strip()):
            break
        if not _candidates(_AUTHORITY_END, text, word.start(), word.end()):
            break
        end = word.end()
    return end


def _earlier_readings(
    text: str,
    rest: int,
    candidates: list[tuple[re.Match[str], str, bool]],
    userinfo_end: int,
    sep: str,
    base_end: int,
    search_end: int,
) -> tuple[tuple[str, int], ...]:
    """``(password, end of the URL)`` for the first candidates before the chosen one."""
    readings = []
    for match, _host, _named in candidates[:_MAX_READINGS]:
        if match.start() >= userinfo_end:
            break
        password, _start = _split_password(text, rest, match.start(), sep)
        if password:
            inside = match.end() <= base_end
            end = base_end if inside else _TOKEN.match(text, match.end(), search_end).end()
            readings.append((password, end))
    return tuple(readings)


def _no_userinfo(authority: str) -> bool:
    return "@" not in authority and all(_HOSTPORT.fullmatch(part) for part in authority.split(","))


def _split_password(
    text: str, userinfo_start: int, userinfo_end: int, sep: str
) -> tuple[str, int]:
    cut = text.find(sep, userinfo_start, userinfo_end)
    if cut == -1:
        return "", userinfo_end
    return text[cut + 1 : userinfo_end], cut + 1


def _hostname(hostport: str) -> str:
    """The host a URL parser takes from ``hostport``, lower-cased.

    Empty for a malformed IPv6 literal, which a URL parser rejects.
    """
    if hostport.startswith("["):
        literal, closed, after = hostport[1:].partition("]")
        address, percent, zone = literal.partition("%")
        if not closed or (after and not after.startswith(":")):
            return ""
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            return ""
        return address.lower() + percent + zone
    return hostport.partition(":")[0].lower().rstrip(".")


def _starts_a_password(authority: str) -> bool:
    """Whether an authority cut at "/", "?" or "#" reads as ``user:<password...``.

    What makes a userinfo that runs past that character credible: a colon,
    and behind it something other than a port number or a port placeholder.
    """
    _user, colon, head = authority.partition(":")
    return bool(colon) and not _PORT_LIKE.fullmatch(head)


def _is_templated(hostport: str) -> bool:
    return any(c in hostport for c in "${%") and bool(_TEMPLATED_HOSTPORT.fullmatch(hostport))


def _parse_url(text: str, sep: int) -> UrlCredentials | None:
    run_start = _scheme_start(text, sep)
    if run_start is None:
        return None
    scheme = text[run_start:sep].lower()
    start = _jdbc_start(text, run_start)
    rest = sep + 3

    # A second URL in the same token is its own URL.
    nxt = text.find("://", rest)
    limit = len(text)
    if nxt != -1:
        nested = _scheme_start(text, nxt, rest)
        limit = nxt if nested is None else _jdbc_start(text, nested, rest)
    base_end = _TOKEN.match(text, rest, limit).end()

    cut = _AUTHORITY_SPLIT.search(text, rest, base_end)
    authority_end = cut.start() if cut else base_end
    authority = text[rest:authority_end]
    userinfo, at, hostport = authority.rpartition("@")

    def no_userinfo(certain: bool = False) -> UrlCredentials:
        host = "" if at else _hostname(authority.partition(",")[0])
        hosts = (host,) if host else ()
        return UrlCredentials(start, base_end, scheme, -1, "", -1, hosts, certain, authority_end)

    if base_end > rest and _no_userinfo(authority):
        return no_userinfo(credential_free_host(authority) is not None)

    # A URL token is followed past its end only while it is still inside the
    # userinfo: once a host has been followed by a path, the URL ends there.
    candidates = _candidates(_AUTHORITY_END, text, rest, base_end)
    if candidates:
        in_userinfo = text[candidates[-1][0].end() : base_end] in ("", "\\")
    else:
        in_userinfo = not at or authority_end == base_end
    search_end = base_end
    if base_end < limit and in_userinfo:
        search_end = _extended_end(text, base_end, _region_end(text, start, base_end))
        candidates = _candidates(_AUTHORITY_END, text, rest, search_end)

    if not candidates or (at and _is_templated(hostport)):
        # No host-shaped text after any "@" (a non-numeric port, say), or the
        # authority names a templated host. Read it the way a URL parser does.
        userinfo_end = rest + len(userinfo)
        if not at:
            # ... unless the password holds a "/", "?" or "#" and the host
            # behind the last "@" of the token is a template.
            userinfo_end = text.rfind("@", authority_end, base_end)
            if userinfo_end == -1 or not _starts_a_password(authority):
                return no_userinfo()
            tail = _AUTHORITY_SPLIT.search(text, userinfo_end, base_end)
            hostport = text[userinfo_end + 1 : tail.start() if tail else base_end]
            if not _is_templated(hostport):
                return no_userinfo()
        elif _DIGEST.fullmatch(hostport) or _PATTERN_SOURCE.match(hostport):
            return no_userinfo()
        password, password_start = _split_password(text, rest, userinfo_end, ":")
        host = _hostname(hostport)
        hosts = (host,) if host else ()
        return UrlCredentials(
            start, base_end, scheme, userinfo_end, password, password_start, hosts, False, base_end
        )

    match, host, _named = _choose(candidates)
    userinfo_end = match.start()
    if userinfo_end > authority_end and not _starts_a_password(authority):
        return no_userinfo()
    password, password_start = _split_password(text, rest, userinfo_end, ":")
    end = _TOKEN.match(text, match.end(), search_end).end()
    certain = len(candidates) == 1 and _valid_port(match["port"])
    return UrlCredentials(
        start,
        end,
        scheme,
        userinfo_end,
        password,
        password_start,
        (host,),
        certain,
        match.end(),
        _earlier_readings(text, rest, candidates, userinfo_end, ":", base_end, search_end),
    )


def parse_url(text: str, sep: int) -> UrlCredentials | None:
    """Parse the URL whose ``://`` is at index ``sep`` of ``text``.

    Returns ``None`` when no scheme (two or more scheme characters starting
    with a letter) precedes the ``://``. A URL without userinfo is returned
    with ``userinfo_end == -1``.

    Never raises: if the parse itself fails, the URL is split at the last
    ``@`` of its token, so that a credential is reported from the raw text
    rather than not at all.
    """
    try:
        return _parse_url(text, sep)
    except Exception:
        start = _scheme_start(text, sep)
        if start is None:
            return None
        rest = sep + 3
        end = _TOKEN.match(text, rest).end()
        at = text.rfind("@", rest, end)
        if at == -1:
            return None
        password, password_start = _split_password(text, rest, at, ":")
        return UrlCredentials(
            start, end, text[start:sep].lower(), at, password, password_start, (), False, end
        )


def _descriptor_end(text: str, start: int, limit: int) -> int:
    """Index after the parenthesis that closes the one at ``start``, on its line."""
    depth = 0
    for paren in _PAREN_OR_EOL.finditer(text, start, limit):
        if paren.group() == "(":
            depth += 1
        elif paren.group() == ")":
            depth -= 1
            if depth == 0:
                return paren.end()
        else:
            return paren.start()
    return limit


def parse_oracle(text: str, prefix: re.Match[str]) -> UrlCredentials | None:
    """Parse ``jdbc:oracle:thin:user/password@target`` at an ``ORACLE_PREFIX`` match.

    The target is ``host:port/service``, ``host:port:SID``, ``//host:port/service``
    or a TNS connect descriptor ``(DESCRIPTION=...(HOST=h)...)``, whose hosts
    are all returned. ``None`` when the string carries no ``user/password``
    (``jdbc:oracle:thin:@host...``) or nothing follows its ``@``.

    A password in double quotes (``user/"p@ss/word"@host``, also with the
    quotes escaped as in source code) is everything between the quotes.
    Otherwise it runs from the first ``/`` to the last ``@`` that is followed
    by a target, chosen as for a URL.

    Nothing is read past the next Oracle prefix, so a line of many connect
    strings costs one pass.
    """
    rest = prefix.end()
    if text.startswith("@", rest):
        return None
    following = ORACLE_PREFIX.search(text, rest, min(len(text), rest + _MAX_DESCRIPTOR))
    bound = following.start() if following else min(len(text), rest + _MAX_DESCRIPTOR)
    limit = min(bound, rest + _MAX_ORACLE)

    quoted = _ORACLE_QUOTED.match(text, rest, limit)
    if quoted is not None:
        userinfo_end = quoted.end() - 1
        base_end = _TOKEN.match(text, userinfo_end, limit).end()
        candidates = [
            candidate
            for candidate in _candidates(_ORACLE_TARGET, text, userinfo_end, base_end)[:1]
            if candidate[0].start() == userinfo_end
        ]
    else:
        base_end = _TOKEN.match(text, rest, limit).end()
        candidates = _candidates(_ORACLE_TARGET, text, rest, base_end)
        if candidates:
            userinfo_end = _choose(candidates)[0].start()
        else:
            userinfo_end = text.rfind("@", rest, base_end)
    if userinfo_end <= rest or userinfo_end + 1 == base_end:
        return None
    if quoted is not None:
        password, password_start = quoted["password"], quoted.start("password")
    else:
        password, password_start = _split_password(text, rest, userinfo_end, "/")

    match, host = (candidates and _choose(candidates)[:2]) or (None, "")
    end = base_end
    hosts: tuple[str, ...] = (host,) if host else ()
    certain = False
    if match is not None and match["descriptor"] is not None:
        end = _descriptor_end(text, match.end() - 1, bound)
        named = [h.lower() for h in _ORACLE_HOST.findall(text, match.end() - 1, end)]
        hosts = tuple(dict.fromkeys(h for h in named if is_plain_host(h)))
        certain = len(candidates) == 1
    elif match is not None:
        certain = len(candidates) == 1 and _valid_port(match["port"])
    readings = (
        ()
        if quoted
        else _earlier_readings(text, rest, candidates, userinfo_end, "/", base_end, base_end)
    )
    return UrlCredentials(
        prefix.start(),
        end,
        "oracle",
        userinfo_end,
        password,
        password_start,
        hosts,
        certain,
        end,
        readings,
    )


def password_spans(text: str) -> list[tuple[int, int]]:
    """``(first character of the password, index of the userinfo "@")`` for every
    URL and Oracle connect string in ``text`` that carries a password, sorted."""
    spans = []
    sep = text.find("://")
    while sep != -1:
        url = parse_url(text, sep)
        if url is not None and url.password:
            spans.append((url.password_start, url.userinfo_end))
        sep = text.find("://", sep + 3)
    for prefix in ORACLE_PREFIX.finditer(text):
        url = parse_oracle(text, prefix)
        if url is not None and url.password:
            spans.append((url.password_start, url.userinfo_end))
    return sorted(spans)
