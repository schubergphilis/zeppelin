"""Tests for the report boundary of plugin-supplied finding data.

Bound to:
- openspec/specs/shared-data-models/spec.md (finding-report-projection)
- openspec/specs/shared-plugin-system/spec.md (plugin-public-metadata-keys)

All values are synthetic.
"""

from typing import ClassVar

import pytest

from zeppelin.models import Category, Finding, Severity
from zeppelin.plugins.base import registry
from zeppelin.redaction import (
    PIPELINE_FLAG_KEYS,
    PIPELINE_METADATA_KEYS,
    PIPELINE_RESERVED_KEYS,
    REDACTED_VALUE,
    HostPort,
    credential_free_host,
    declared_public_keys,
    discard_reserved,
    is_plain_host,
    mask,
    parse_credential_free_host,
    public_description,
    public_metadata,
    scrub_text,
    scrub_url_credentials,
)

SECRET = "Zq8SyntheticPw3x"


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.py",
        line_number=1,
        match=SECRET,
        plugin="redaction_fixture",
    )
    return Finding(**{**defaults, **kwargs})


class _FixturePlugin:
    """Declares exactly two public keys; everything else must be withheld."""

    name = "redaction_fixture"
    version = "0.0.1"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset({"note", "nested"})

    def scan(self, context):
        return []

    def configure(self, config):
        pass


@pytest.fixture(autouse=True)
def _register_fixture_plugin():
    registry.register(_FixturePlugin, default_enabled=False)
    try:
        yield
    finally:
        registry._plugins.pop(_FixturePlugin.name, None)


# --- mask -------------------------------------------------------------------


class TestMask:
    def test_masks_like_redacted_match(self):
        f = _finding()
        assert mask(SECRET) == f.redacted_match() == "Zq8S************"

    @pytest.mark.parametrize("text", ["", "a", "abcd"])
    def test_short_text_is_fully_masked(self, text):
        assert mask(text) == "*" * len(text)


# --- URL credential scrub ----------------------------------------------------


class TestScrubUrlCredentials:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            (
                f"postgres://svc_app:{SECRET}@db-01.corp.exampleco.internal:5432/app",
                "postgres://***@db-01.corp.exampleco.internal:5432/app",
            ),
            # Password only, empty user.
            (
                f"redis://:{SECRET}@cache-01.corp.exampleco.internal:6379/0",
                "redis://***@cache-01.corp.exampleco.internal:6379/0",
            ),
            # Token as the whole userinfo — the "user" is the secret.
            (
                f"https://{SECRET}@git.exampleco.internal/example-org/payments-api.git",
                "https://***@git.exampleco.internal/example-org/payments-api.git",
            ),
            # jdbc: wrapper is left in place, the inner URL is scrubbed.
            (
                f"jdbc:postgresql://svc_app:{SECRET}@db-03.corp.exampleco.internal/app",
                "jdbc:postgresql://***@db-03.corp.exampleco.internal/app",
            ),
        ],
    )
    def test_userinfo_is_masked(self, url, expected):
        assert scrub_url_credentials(url) == expected

    @pytest.mark.parametrize(
        "password",
        [
            "Zq8Synthetic@Pw3x",  # unencoded "@": a first-"@" split leaks "Pw3x"
            "Zq8Synthetic:Pw3x",
            "Zq8Synthetic/Pw3x",  # unencoded "/": a strict parser ends the authority here
            "Zq8Synth@etic/Pw3x",  # both — the strict "host" is a password fragment
            "Zq8Synthetic%40Pw3x",
            "Zq8Synthetic?Pw3x",
            "Zq8Synthetic#Pw3x",
        ],
    )
    def test_password_with_reserved_characters_leaves_no_fragment(self, password):
        url = f"mongodb://svc_app:{password}@mongo-01.corp.exampleco.internal:27017/app"
        scrubbed = scrub_url_credentials(url)
        assert scrubbed == "mongodb://***@mongo-01.corp.exampleco.internal:27017/app"
        for fragment in ("Zq8S", "Synth", "etic", "Pw3x", "svc_app"):
            assert fragment not in scrubbed

    def test_query_string_is_masked(self):
        url = (
            "postgresql://svc_ro@db-02.corp.exampleco.internal:5432/app"
            f"?password={SECRET}&sslmode=require"
        )
        assert (
            scrub_url_credentials(url)
            == "postgresql://***@db-02.corp.exampleco.internal:5432/app?***"
        )

    def test_query_token_without_userinfo_is_masked(self):
        url = f"https://api.exampleco.internal/v1/export?token={SECRET}"
        assert scrub_url_credentials(url) == "https://api.exampleco.internal/v1/export?***"

    def test_fragment_is_masked(self):
        url = f"https://sso.exampleco.internal/callback#access_token={SECRET}"
        assert scrub_url_credentials(url) == "https://sso.exampleco.internal/callback#***"

    def test_url_inside_surrounding_text(self):
        text = f'dsn="amqp://svc_app:{SECRET}@mq-01.corp.exampleco.internal:5672/vhost" (primary)'
        assert scrub_url_credentials(text) == (
            'dsn="amqp://***@mq-01.corp.exampleco.internal:5672/vhost" (primary)'
        )

    def test_two_urls_are_both_scrubbed(self):
        text = (
            f"postgres://a:{SECRET}@db-01.corp.exampleco.internal/app "
            f"redis://:{SECRET}@cache-01.corp.exampleco.internal/0"
        )
        assert SECRET not in scrub_url_credentials(text)
        assert scrub_url_credentials(text).count("***@") == 2

    @pytest.mark.parametrize(
        "text",
        [
            "https://index.docker.io/v1/",
            "postgres://db-01.corp.exampleco.internal:5432",
            "ghcr.io",
            "key=DATABASE_URL",
            "co-occurring findings within 2 lines",
            "src/app/settings.py:generic-api-key:12",
            "",
        ],
    )
    def test_credential_free_text_is_unchanged(self, text):
        assert scrub_url_credentials(text) == text


# --- scrub_text ---------------------------------------------------------------


class TestScrubText:
    def test_own_match_is_masked_wherever_it_occurs(self):
        f = _finding()
        text = f"value {SECRET} seen twice: {SECRET}"
        assert scrub_text(text, f) == "value Zq8S************ seen twice: Zq8S************"

    def test_text_without_the_match_is_unchanged(self):
        assert scrub_text("Hardcoded secret (keyword + high-entropy value)", _finding()) == (
            "Hardcoded secret (keyword + high-entropy value)"
        )

    def test_empty_match_does_not_mangle_text(self):
        # str.replace("", x) would insert x between every character.
        assert scrub_text("host_class", _finding(match="")) == "host_class"

    def test_short_match_is_masked_too(self):
        # No minimum length: a three-character match is still the match.
        assert scrub_text("pin=abc", _finding(match="abc")) == "pin=***"

    def test_match_that_is_a_url_is_masked_as_a_match_first(self):
        url = f"postgres://svc_app:{SECRET}@db-01.corp.exampleco.internal:5432/app"
        scrubbed = scrub_text(f"source: {url}", _finding(match=url))
        assert SECRET not in scrubbed
        assert "svc_app" not in scrubbed

    def test_url_credentials_of_another_finding_are_masked(self):
        # The defect this guards: the finding's match is the *host*, and the
        # text carries the URL whose password belongs to a sibling finding.
        f = _finding(category=Category.INFRASTRUCTURE, match="db-01.corp.exampleco.internal")
        url = f"postgres://svc_app:{SECRET}@db-01.corp.exampleco.internal:5432/app"
        scrubbed = scrub_text(url, f)
        assert SECRET not in scrubbed
        assert scrubbed.startswith("postgres://***@")


# --- public_description --------------------------------------------------------


class TestPublicDescription:
    def test_plain_description_is_unchanged(self):
        f = _finding(description="Database/service connection string with embedded password")
        assert public_description(f) == f.description

    def test_description_embedding_the_match_is_masked(self):
        f = _finding(description=f"Found password {SECRET} in config")
        assert public_description(f) == "Found password Zq8S************ in config"

    def test_empty_description(self):
        assert public_description(_finding(description="")) == ""


# --- public_metadata -----------------------------------------------------------


class TestPublicMetadata:
    def test_undeclared_key_is_withheld_whatever_it_holds(self):
        # A different secret than the match, under a key nobody declared: no
        # value-based rule can recognise it, only default-deny does.
        f = _finding(metadata={"raw_line": "PASSWORD=An0therSyntheticPw9", "count": 123456782})
        assert public_metadata(f) == {
            "[redacted-key-1]": REDACTED_VALUE,
            "[redacted-key-2]": REDACTED_VALUE,
        }

    def test_undeclared_entry_stays_visible_but_not_its_name(self):
        # One placeholder per withheld key: the omission is visible, the name
        # is not — a plugin may have built it from scanned content.
        f = _finding(metadata={"note": "ok", "An0therSyntheticPw9": True, "raw": SECRET})
        assert public_metadata(f) == {
            "note": "ok",
            "[redacted-key-1]": REDACTED_VALUE,
            "[redacted-key-2]": REDACTED_VALUE,
        }

    def test_withheld_keys_are_numbered_in_insertion_order(self):
        f = _finding(metadata={"b": 1, "note": "x", "a": 2, "c": 3})
        assert list(public_metadata(f)) == [
            "[redacted-key-1]",
            "note",
            "[redacted-key-2]",
            "[redacted-key-3]",
        ]

    def test_declared_key_passes_safe_value(self):
        f = _finding(metadata={"note": "internal"})
        assert public_metadata(f) == {"note": "internal"}

    def test_declared_key_holding_the_raw_match_is_masked(self):
        # Declaring a key public must not be enough to print the match.
        f = _finding(metadata={"note": SECRET})
        assert public_metadata(f) == {"note": "Zq8S************"}

    def test_declared_key_holding_a_credentialed_url_is_masked(self):
        f = _finding(
            category=Category.INFRASTRUCTURE,
            match="db-01.corp.exampleco.internal",
            metadata={"note": f"postgres://svc_app:{SECRET}@db-02.corp.exampleco.internal/app"},
        )
        assert public_metadata(f) == {"note": "postgres://***@db-02.corp.exampleco.internal/app"}

    def test_nested_containers_are_scrubbed(self):
        f = _finding(
            metadata={
                "nested": {
                    "items": [SECRET, {"deep": f"x {SECRET} y"}, 3, True, None],
                    SECRET: "key was the secret",
                }
            }
        )
        projected = public_metadata(f)
        assert SECRET not in repr(projected)
        assert projected["nested"]["items"][2:] == [3, True, None]

    def test_non_json_value_is_stringified_then_scrubbed(self):
        class _Holder:
            def __str__(self) -> str:
                return f"holder({SECRET})"

        f = _finding(metadata={"note": _Holder()})
        assert public_metadata(f) == {"note": "holder(Zq8S************)"}

    def test_scalars_under_declared_keys_keep_their_type(self):
        f = _finding(metadata={"note": 4.5, "nested": True})
        projected = public_metadata(f)
        assert projected == {"note": 4.5, "nested": True}
        assert isinstance(projected["nested"], bool)

    def test_secret_used_as_a_key_name_is_not_printed(self):
        # Not even masked: a masked name still shows four characters.
        f = _finding(metadata={SECRET: True})
        assert public_metadata(f) == {"[redacted-key-1]": REDACTED_VALUE}
        assert "Zq8S" not in repr(public_metadata(f))

    def test_pipeline_keys_are_public_for_any_plugin(self):
        f = _finding(
            plugin="some_plugin_that_is_not_registered",
            metadata={
                "test_context": True,
                "confidence_boost": 0.24,
                "boost_reason": "co-occurring findings within 2 lines",
                "file_type_context": "key=DATABASE_URL",
            },
        )
        assert public_metadata(f) == f.metadata

    def test_unregistered_plugin_exposes_pipeline_keys_only(self):
        f = _finding(plugin="", metadata={"note": "internal", "pii_dataset": True})
        assert public_metadata(f) == {"[redacted-key-1]": REDACTED_VALUE, "pii_dataset": True}

    def test_explicit_public_keys_override_the_registry(self):
        f = _finding(metadata={"note": "a", "other": "b"})
        assert public_metadata(f, public_keys={"other"}) == {
            "[redacted-key-1]": REDACTED_VALUE,
            "other": "b",
        }

    @pytest.mark.parametrize("key", sorted(PIPELINE_FLAG_KEYS))
    @pytest.mark.parametrize("value", [SECRET, f"flag {SECRET}", 1, ["x"], None])
    def test_pipeline_flag_is_public_only_as_a_boolean(self, key, value):
        # co_occurrence_applied / pii_dataset are public for every plugin; a
        # plugin must not be able to print a string by storing it under them.
        f = _finding(plugin="", metadata={key: value})
        assert public_metadata(f) == {"[redacted-key-1]": REDACTED_VALUE}

    @pytest.mark.parametrize("key", sorted(PIPELINE_FLAG_KEYS))
    @pytest.mark.parametrize("value", [True, False])
    def test_pipeline_flag_boolean_is_printed(self, key, value):
        assert public_metadata(_finding(plugin="", metadata={key: value})) == {key: value}

    def test_finding_metadata_is_not_modified(self):
        # The pipeline reads flags from Finding.metadata and the cache stores
        # it; the projection must be a copy.
        original = {"raw": SECRET, "note": SECRET, "nested": {"items": [SECRET]}}
        f = _finding(metadata=original)
        public_metadata(f)
        assert f.metadata == {"raw": SECRET, "note": SECRET, "nested": {"items": [SECRET]}}

    def test_empty_metadata(self):
        assert public_metadata(_finding()) == {}


# --- declarations ---------------------------------------------------------------


class TestDeclaredPublicKeys:
    def test_plugin_keys_are_added_to_pipeline_keys(self):
        assert declared_public_keys("redaction_fixture") == PIPELINE_METADATA_KEYS | {
            "note",
            "nested",
        }

    def test_unknown_plugin_gets_pipeline_keys_only(self):
        assert declared_public_keys("no_such_plugin") == PIPELINE_METADATA_KEYS

    def test_registry_returns_empty_for_plugin_without_declaration(self):
        class _Silent:
            name = "redaction_silent"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []

        registry.register(_Silent, default_enabled=False)
        try:
            assert registry.public_metadata_keys("redaction_silent") == frozenset()
        finally:
            registry._plugins.pop("redaction_silent", None)

    def test_registry_reads_the_declaration_without_instantiating(self):
        class _NeverBuilt:
            name = "redaction_never_built"
            version = "0.0.1"
            categories: ClassVar[list[Category]] = []
            public_metadata_keys: ClassVar[frozenset[str]] = frozenset({"note", "score"})

            def __init__(self) -> None:
                raise AssertionError("the registry must not instantiate the plugin")

        registry.register(_NeverBuilt, default_enabled=False)
        try:
            assert registry.public_metadata_keys("redaction_never_built") == {"note", "score"}
        finally:
            registry._plugins.pop("redaction_never_built", None)

    def test_registry_returns_empty_for_unknown_plugin(self):
        assert registry.public_metadata_keys("no_such_plugin") == frozenset()

    @pytest.mark.parametrize(
        ("plugin", "keys"),
        [
            ("credential_files", {"format", "host", "host_class", "registry", "registry_key"}),
            ("gitleaks", {"entropy", "fingerprint", "gitleaks_rule"}),
            ("structured_pii", {"co_occurrence_applied", "pii_dataset"}),
            (
                "presidio_pii",
                {
                    "co_occurrence_applied",
                    "entity_type",
                    "hint_fired_count",
                    "hint_penalty_applied",
                    "presidio_score",
                    "recognizer",
                },
            ),
            (
                "secrets_regex",
                {
                    "alg",
                    "claim_count",
                    "has_exp",
                    "has_iss",
                    "has_sub",
                    "host_class",
                    "hostname",
                    "scheme",
                    "source_connection_string",
                    "source_url",
                    "typ",
                },
            ),
            # These plugins store nothing in metadata, so they declare nothing.
            ("regex_pii", set()),
            ("infrastructure", set()),
            ("test_plugin", set()),
        ],
    )
    def test_builtin_declarations_are_pinned(self, plugin, keys):
        # Pinned on purpose: widening what a plugin may print is a reviewable
        # change, and this test is where the review happens.
        assert registry.public_metadata_keys(plugin) == keys


# --- reserved pipeline keys ----------------------------------------------------


class TestDiscardReserved:
    """SPEC shared-data-models/finding-report-projection — reserved keys."""

    def test_reserved_and_flag_keys_partition_the_pipeline_keys(self):
        assert PIPELINE_RESERVED_KEYS | PIPELINE_FLAG_KEYS == PIPELINE_METADATA_KEYS
        assert not PIPELINE_RESERVED_KEYS & PIPELINE_FLAG_KEYS

    def test_plugin_values_under_reserved_keys_are_dropped(self):
        f = _finding(
            metadata={
                "boost_reason": f"plugin wrote {SECRET}",
                "file_type_context": f"key={SECRET}",
                "lowering_reason": SECRET,
                "test_context": SECRET,
                "note": "kept",
                "pii_dataset": True,
                "co_occurrence_applied": True,
            }
        )
        discard_reserved([f])
        # Flags the plugins legitimately write, and the plugin's own keys, stay.
        assert f.metadata == {"note": "kept", "pii_dataset": True, "co_occurrence_applied": True}

    def test_every_reserved_key_is_dropped(self):
        f = _finding(metadata={key: SECRET for key in PIPELINE_RESERVED_KEYS})
        discard_reserved([f])
        assert f.metadata == {}

    def test_finding_without_reserved_keys_is_untouched(self):
        f = _finding(metadata={"note": "kept"})
        discard_reserved([f])
        assert f.metadata == {"note": "kept"}


# --- host reduction helpers ------------------------------------------------------

_H = "db-01.corp.exampleco.internal"


class TestIsPlainHost:
    @pytest.mark.parametrize(
        "host",
        [
            _H,
            "localhost",
            "db",
            "10.20.30.40",
            "my_host",
            "xn--bcher-kva.example",
            "fd00:10::5",
            "::1",
        ],
    )
    def test_plain_hosts(self, host):
        assert is_plain_host(host)

    @pytest.mark.parametrize(
        "host",
        [
            "",
            f"svc_app:{SECRET}@{_H}",
            f"svc_app/{SECRET}@{_H}",
            f"{_H}/v2/{SECRET}",
            f"{_H}?token={SECRET}",
            f"{_H}:5432",  # a port is not part of a host
            "host name",
            "host;password=x",
            "key=value",
            "[fd00:10::5]",  # brackets are URL syntax, not part of the literal
            "fd00:10::5:zz",
            "fe80::1%eth0",  # a zone id is free text
            f"fe80::1%{SECRET}",
            ".leading-dot",
            "trailing-dash-",
            "h" * 300,
        ],
    )
    def test_everything_else_is_rejected(self, host):
        assert not is_plain_host(host)


class TestCredentialFreeHost:
    @pytest.mark.parametrize(
        ("location", "expected"),
        [
            (f"postgres://svc_app:{SECRET}@{_H}:5432/app", f"{_H}:5432"),
            (f"postgres://svc_app:{SECRET}@{_H}/app?sslmode=require", _H),
            (f"postgres://{_H}", _H),
            # Scheme-less, as a Docker registry key is written.
            (f"deploy:{SECRET}@{_H}", _H),
            (f"{_H}:5000", f"{_H}:5000"),
            (f"https://{_H}/v2/{SECRET}/", _H),
            (f"{_H}/?token={SECRET}", _H),
            ("https://index.docker.io/v1/", "index.docker.io"),
            # "@" inside the password: the host is what follows the last one.
            (f"postgres://svc_app:Zq8Head@Tail7x@{_H}:5432/app", f"{_H}:5432"),
            (f"postgres://svc_app:{SECRET}@[fd00:10::5]:5432/app", "[fd00:10::5]:5432"),
            (f"postgres://svc_app:{SECRET}@[fd00:10::5]/app", "[fd00:10::5]"),
            (f"postgres://svc_app:{SECRET}@{_H}:65535/app", f"{_H}:65535"),
        ],
    )
    def test_reduces_to_host_and_port(self, location, expected):
        assert credential_free_host(location) == expected

    @pytest.mark.parametrize(
        "location",
        [
            # A reserved character in the password ends the authority early;
            # what looks like the host is then a piece of the password.
            f"postgres://svc_app:Zq8Head@MidSynthFragment/Tail9@{_H}:5432/app",
            f"postgres://svc_app:Zq8Head@MidSynthFragment#Tail9@{_H}:5432/app",
            f"postgres://svc_app:Zq8Head@MidSynthFragment?Tail9@{_H}:5432/app",
            # No "@" before the separator: the "host" is the user name and the
            # "port" the head of the password.
            f"postgres://svc_app:Zq8Head/Tail9@{_H}:5432/app",
            f"postgres://svc_app:1234#Tail9@{_H}:5432/app",
            f"deploy:1234/Tail9@{_H}",
            # An "@" in a path alone is indistinguishable from the above.
            f"sftp://deploy:{SECRET}@{_H}/home/svc@exampleco/drop",
            # Not a host at all.
            f"postgres://svc_app:{SECRET}@{_H}:port/app",
            f"postgres://svc_app:{SECRET}@{_H}:/app",
            f"postgres://svc_app:{SECRET}@[fd00:10::5/app",
            f"postgres://svc_app:{SECRET}@[not-an-address]/app",
            f"postgres://svc_app:{SECRET}@[fd00:10::5]x/app",
            f"postgres://svc_app:{SECRET}@host name/app",
            f"postgres://svc_app:{SECRET}@{_H}:5432:1/app",
            f"postgres://svc_app:{SECRET}@{_H}:65536/app",
            f"postgres://svc_app:{SECRET}@{_H}:99999/app",
            # An IPv6 literal without brackets cannot be told from host:port
            # (a URL parser returns only its first group as the host).
            f"postgres://svc_app:{SECRET}@fd00:10::5/app",
            f"postgres://svc_app:{SECRET}@2001:db8::10:5432/app",
            "fd00:10::5",
            f"postgres://svc_app:{SECRET}@[fe80::1%eth0]:5432/app",
            f"postgres://svc_app@[fe80::1%{SECRET}]:5432/app",
            f"postgres://svc_app:{SECRET}@[fd00:10::5]:/app",
            "postgres://",
            "",
        ],
    )
    def test_returns_none_when_the_host_is_not_certain(self, location):
        assert credential_free_host(location) is None

    def test_result_never_contains_userinfo_path_or_query(self):
        location = f"https://deploy:{SECRET}@{_H}:8443/v2/{SECRET}/?token={SECRET}#{SECRET}"
        assert credential_free_host(location) == f"{_H}:8443"


class TestParseCredentialFreeHost:
    """One source of truth for a host: callers keep these parts, nothing else."""

    def test_host_and_port_are_returned_separately(self):
        parsed = parse_credential_free_host(f"postgres://svc_app:{SECRET}@{_H}:5432/app")
        assert parsed == HostPort(_H, "5432")
        assert str(parsed) == f"{_H}:5432"

    def test_ipv6_host_is_returned_without_brackets_and_printed_with_them(self):
        parsed = parse_credential_free_host(f"postgres://svc_app:{SECRET}@[fd00:10::5]:5432/app")
        assert parsed == HostPort("fd00:10::5", "5432")
        assert str(parsed) == "[fd00:10::5]:5432"

    def test_no_port(self):
        parsed = parse_credential_free_host(f"deploy:{SECRET}@{_H}")
        assert parsed == HostPort(_H, "")
        assert str(parsed) == _H

    def test_string_form_is_what_credential_free_host_returns(self):
        location = f"https://deploy:{SECRET}@{_H}:8443/v2/"
        assert credential_free_host(location) == str(parse_credential_free_host(location))


class TestScrubUrlCredentialsScan:
    """The URL scan locates "://" instead of trying a pattern at every position."""

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # A scheme is the run of scheme characters before "://", from its
            # first letter — whatever precedes that letter.
            (f"2https://svc:{SECRET}@{_H}/x", f"2https://***@{_H}/x"),
            (f"..-postgres://svc:{SECRET}@{_H}/x", f"..-postgres://***@{_H}/x"),
            (f"x+y.z-postgres://svc:{SECRET}@{_H}", f"x+y.z-postgres://***@{_H}"),
            # No letter before "://": not a URL, left alone.
            (f"123://svc:{SECRET}@{_H}", f"123://svc:{SECRET}@{_H}"),
            (f"://svc:{SECRET}@{_H}", f"://svc:{SECRET}@{_H}"),
            # Nothing after "://".
            ("postgres://", "postgres://"),
            ("postgres:// next", "postgres:// next"),
            # A second "://" inside the token belongs to the first URL.
            (f"a://b://svc:{SECRET}@{_H}/p?q=1", f"a://***@{_H}/p?***"),
            # Two URLs, each scrubbed, text between them kept.
            (
                f"from postgres://a:{SECRET}@{_H}/x to redis://:{SECRET}@{_H}/0 done",
                f"from postgres://***@{_H}/x to redis://***@{_H}/0 done",
            ),
        ],
    )
    def test_scan_cases(self, text, expected):
        assert scrub_url_credentials(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "x" * 400_000,
            "a1" * 200_000,
            "postgres://" + "a@" * 100_000 + _H,
            "a://" * 100_000,
            "x" * 200_000 + "://" + "y" * 200_000,
        ],
    )
    def test_long_input_is_scanned_in_linear_time(self, text):
        """A long run of letters used to cost a second at 40 000 characters.

        400 000 characters would have taken minutes; a generous bound keeps
        this from flaking while still failing on a quadratic scan.
        """
        import time

        start = time.perf_counter()
        scrubbed = scrub_url_credentials(text)
        assert time.perf_counter() - start < 5.0
        assert len(scrubbed) <= len(text)
