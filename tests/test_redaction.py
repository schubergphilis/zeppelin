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
    PIPELINE_METADATA_KEYS,
    REDACTED_VALUE,
    declared_public_keys,
    mask,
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
        assert public_metadata(f) == {"raw_line": REDACTED_VALUE, "count": REDACTED_VALUE}

    def test_undeclared_key_is_kept_visible(self):
        f = _finding(metadata={"raw": SECRET})
        assert list(public_metadata(f)) == ["raw"]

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

    def test_secret_used_as_a_key_is_masked(self):
        f = _finding(metadata={SECRET: True})
        assert public_metadata(f) == {"Zq8S************": REDACTED_VALUE}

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
        assert public_metadata(f) == {"note": REDACTED_VALUE, "pii_dataset": True}

    def test_explicit_public_keys_override_the_registry(self):
        f = _finding(metadata={"note": "a", "other": "b"})
        assert public_metadata(f, public_keys={"other"}) == {"note": REDACTED_VALUE, "other": "b"}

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
