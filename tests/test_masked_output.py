"""How much of a match masked output shows.

Bound to:
- openspec/specs/shared-data-models/spec.md (redacted-match-display)
- openspec/specs/pipeline-classification/spec.md (secret-line-masking)
- openspec/specs/cli-interface/spec.md (no-unmasked-finding-data-in-output)

A credential or a card number shows no character, whatever its length; so does
any finding reported where one is. Any other match shows a quarter of itself,
at most four characters, and nothing where that is a single character.

Every end-to-end test asserts on the whole of what a run produced (stdout,
stderr and the summary file), in every output format. All values are synthetic.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

import zeppelin
from zeppelin.allow_entries import redact_match
from zeppelin.cache import CACHE_FILENAME
from zeppelin.cli import EXIT_CODES, main
from zeppelin.models import (
    Category,
    Finding,
    Severity,
    TLPLevel,
    mask_match,
    visible_prefix_length,
)
from zeppelin.plugins.base import registry
from zeppelin.redaction import mask
from zeppelin.scanner import mark_secret_lines

# Characters shown of a match that is not a credential, by length. Written out
# rather than computed, so the rule cannot drift together with its test.
PREFIX_BY_LENGTH = {
    1: 0,
    2: 0,
    3: 0,
    4: 0,
    5: 0,
    6: 0,
    7: 0,
    8: 2,
    9: 2,
    10: 2,
    11: 2,
    12: 3,
    13: 3,
    14: 3,
    15: 3,
    16: 4,
    17: 4,
    18: 4,
    19: 4,
    20: 4,
    40: 4,
    200: 4,
}

LENGTHS = [*range(1, 13), 16, 40, 200]

# First character of every synthetic match, by kind. The second character
# encodes the length, so the first two characters of a match occur nowhere
# else in a report: not in another match, not in a rule id, not in a key.
KIND_CHAR = {"secret": "Q", "card": "J", "pii": "X", "infrastructure": "V", "custom": "K"}
LENGTH_CHARS = "bcdfghjkmnpqrtvw"
FILLER = "7k9m2p4t6w8"


def _value(kind: str, length: int) -> str:
    """A match of ``length`` characters that is recognisable by its first two."""
    head = KIND_CHAR[kind] + LENGTH_CHARS[LENGTHS.index(length)]
    return (head + FILLER * 20)[:length]


def _finding(category: Category = Category.PII, match: str = "", **kwargs) -> Finding:
    defaults = dict(
        rule_id="test-rule",
        severity=Severity.HIGH,
        confidence=0.95,
        file_path="app.cfg",
        line_number=1,
    )
    return Finding(category=category, match=match, **{**defaults, **kwargs})


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------


class TestVisiblePrefixLength:
    """SPEC shared-data-models/redacted-match-display — the prefix table."""

    @pytest.mark.parametrize(("length", "shown"), sorted(PREFIX_BY_LENGTH.items()))
    def test_table(self, length, shown):
        assert visible_prefix_length(length) == shown

    def test_never_more_than_a_quarter_never_more_than_four_never_one(self):
        for length in range(0, 2000):
            shown = visible_prefix_length(length)
            assert shown * 4 <= length
            assert shown in (0, 2, 3, 4)

    def test_never_shrinks_as_the_match_grows(self):
        shown = [visible_prefix_length(n) for n in range(0, 200)]
        assert shown == sorted(shown)


class TestRedactedMatch:
    """SPEC shared-data-models/redacted-match-display — per category."""

    @pytest.mark.parametrize("length", [*LENGTHS, 0])
    def test_secret_shows_no_character(self, length):
        match = _value("secret", length) if length else ""
        finding = _finding(Category.SECRET, match)
        assert finding.redacted_match() == "*" * length

    def test_five_character_password_does_not_show_four_of_its_characters(self):
        assert _finding(Category.SECRET, "Xk9q7").redacted_match() == "*****"

    @pytest.mark.parametrize("length", LENGTHS)
    @pytest.mark.parametrize(
        "rule_id", ["credit_card", "creditcard", "cc_number", "column-inferred-cc_num"]
    )
    def test_card_number_shows_no_character(self, rule_id, length):
        finding = _finding(Category.PII, _value("card", length), rule_id=rule_id)
        assert finding.redacted_match() == "*" * length

    def test_sixteen_digit_card_number_shows_no_issuer_prefix(self):
        # A Luhn-valid test number; the first digits name the issuer.
        finding = _finding(Category.PII, "4111111111111111", rule_id="credit_card")
        assert finding.redacted_match() == "*" * 16

    @pytest.mark.parametrize("length", LENGTHS)
    @pytest.mark.parametrize(
        "category", [Category.PII, Category.INFRASTRUCTURE, Category.CUSTOM], ids=str
    )
    def test_other_categories_show_the_scaled_prefix(self, category, length):
        match = _value(category.value, length)
        shown = PREFIX_BY_LENGTH[length]
        assert _finding(category, match).redacted_match() == match[:shown] + "*" * (length - shown)

    @pytest.mark.parametrize(
        ("match", "expected"),
        [
            ("Anna", "****"),
            ("1234 AB", "*******"),
            ("123456782", "12*******"),
            ("10.20.30.40", "10*********"),
            ("+31612345678", "+31*********"),
            ("Jan de Vries", "Jan*********"),
            ("NL91ABNA0417164300", "NL91**************"),
            ("jan.devries@exampleco.nl", "jan.********************"),
        ],
    )
    def test_realistic_values(self, match, expected):
        assert _finding(Category.PII, match).redacted_match() == expected

    @pytest.mark.parametrize("category", list(Category), ids=str)
    @pytest.mark.parametrize("length", [*LENGTHS, 0])
    def test_masked_form_has_the_length_of_the_match(self, category, length):
        match = "m" * length
        assert len(_finding(category, match).redacted_match()) == length

    def test_caller_cannot_ask_for_more_characters(self):
        with pytest.raises(TypeError):
            _finding(Category.SECRET, "Xk9q7Zq8SyntheticPw3x").redacted_match(8)

    @pytest.mark.parametrize("length", LENGTHS)
    def test_finding_on_the_line_of_a_secret_shows_no_character(self, length):
        finding = _finding(Category.INFRASTRUCTURE, _value("infrastructure", length))
        finding.on_secret_line = True
        assert finding.redacted_match() == "*" * length


class TestOneImplementation:
    """Every masked form comes from ``mask_match``."""

    @pytest.mark.parametrize("length", [*LENGTHS, 0])
    def test_mask_for_log_lines_agrees_with_a_secret_finding(self, length):
        text = _value("pii", length) if length else ""
        assert mask(text) == _finding(Category.SECRET, text).redacted_match()
        assert mask(text) == mask_match(text, secret=True)
        assert mask_match(text, secret=False) == _finding(Category.PII, text).redacted_match()

    @pytest.mark.parametrize("length", [*LENGTHS, 0])
    def test_text_of_unknown_kind_shows_no_character(self, length):
        text = _value("pii", length) if length else ""
        assert mask(text) == "*" * length

    @pytest.mark.parametrize("length", [*LENGTHS, 0])
    def test_allow_entry_match_shows_no_character(self, length):
        # An entry names a rule, not a category: its match may be a credential.
        text = _value("pii", length) if length else ""
        assert redact_match(text) == "*" * length

    def test_changing_the_rule_changes_every_masked_form(self, monkeypatch):
        """No call site keeps a copy of the rule."""
        import zeppelin.models as models

        monkeypatch.setattr(models, "visible_prefix_length", lambda length: 1)
        text = "jan.devries@exampleco.nl"
        expected = "j" + "*" * 23
        assert _finding(Category.PII, text).redacted_match() == expected
        # Credentials, log lines and allow entries do not consult the prefix rule.
        assert _finding(Category.SECRET, text).redacted_match() == "*" * 24
        assert mask(text) == "*" * 24
        assert redact_match(text) == "*" * 24


# ---------------------------------------------------------------------------
# Findings reported where a credential is
# ---------------------------------------------------------------------------


class TestMarkSecretLines:
    """SPEC pipeline-classification/secret-line-masking."""

    HOST = "corp.midsynth.internal"

    def _pair(self, secret_kwargs: dict, other_kwargs: dict) -> Finding:
        secret = _finding(Category.SECRET, "postgres://svc:Zq8rT@" + self.HOST, **secret_kwargs)
        other = _finding(Category.INFRASTRUCTURE, self.HOST, **other_kwargs)
        mark_secret_lines([other, secret])
        return other

    def test_same_file_and_line(self):
        other = self._pair({}, {})
        assert other.on_secret_line is True
        assert other.redacted_match() == "*" * len(self.HOST)

    def test_only_masking_changes(self):
        other = self._pair({}, {})
        assert other.category == Category.INFRASTRUCTURE
        assert other.confidence == 0.95
        assert other.match == self.HOST

    def test_another_line(self):
        secret = _finding(Category.SECRET, "postgres://svc:Zq8rT@db-01", line_number=1)
        other = _finding(Category.INFRASTRUCTURE, self.HOST, line_number=2)
        mark_secret_lines([other, secret])
        assert other.on_secret_line is False
        assert other.redacted_match() == "corp" + "*" * 18

    def test_another_file(self):
        assert self._pair({}, {"file_path": "other.cfg"}).on_secret_line is False

    def test_another_commit(self):
        assert self._pair({"commit": "a1b2c3d"}, {}).on_secret_line is False
        assert self._pair({"commit": "a1b2c3d"}, {"commit": "e4f5a6b"}).on_secret_line is False
        assert self._pair({"commit": "a1b2c3d"}, {"commit": "a1b2c3d"}).on_secret_line is True

    def test_secret_without_a_line_number_covers_its_file(self):
        assert self._pair({"line_number": None}, {"line_number": 7}).on_secret_line is True
        assert self._pair({"line_number": None}, {"line_number": None}).on_secret_line is True
        other = self._pair({"line_number": None}, {"line_number": 7, "file_path": "other.cfg"})
        assert other.on_secret_line is False

    def test_finding_without_a_line_number_is_covered_by_any_secret_in_its_file(self):
        assert self._pair({"line_number": 3}, {"line_number": None}).on_secret_line is True

    def test_card_number_counts_as_a_secret(self):
        card = _finding(Category.PII, "4111111111111111", rule_id="credit_card")
        digits = _finding(Category.PII, "111111111", rule_id="bsn")
        mark_secret_lines([card, digits])
        assert digits.redacted_match() == "*********"

    @pytest.mark.parametrize("confidence", [0.01, 0.5, 0.99])
    @pytest.mark.parametrize("allowed", [True, False])
    def test_a_secret_counts_whatever_becomes_of_it(self, confidence, allowed):
        other = self._pair({"confidence": confidence, "allowed": allowed}, {})
        assert other.on_secret_line is True

    def test_flag_defaults_to_false(self):
        assert _finding(Category.PII, "jan.devries@exampleco.nl").on_secret_line is False

    def test_no_secret_no_flag(self):
        a = _finding(Category.PII, "jan.devries@exampleco.nl")
        b = _finding(Category.INFRASTRUCTURE, self.HOST)
        mark_secret_lines([a, b])
        assert (a.on_secret_line, b.on_secret_line) == (False, False)

    def test_flag_is_cleared_when_the_secret_is_gone(self):
        other = self._pair({}, {})
        mark_secret_lines([other])
        assert other.on_secret_line is False

    # --- the same text under another line number --------------------------

    def test_match_inside_the_secret_on_another_line(self):
        """Plugins number lines differently: the piece can be 'on line 2' of a line-3 secret."""
        other = self._pair({"line_number": 3}, {"line_number": 2})
        assert other.on_secret_line is True
        assert other.redacted_match() == "*" * len(self.HOST)

    def test_match_that_holds_the_secret_on_another_line(self):
        secret = _finding(Category.SECRET, "Wq8vKzQj", line_number=3)
        other = _finding(Category.PII, "Wq8vKzQj@vault.corp.exampleco.internal", line_number=2)
        mark_secret_lines([secret, other])
        assert other.redacted_match() == "*" * 38

    def test_match_equal_to_the_secret_on_another_line(self):
        url = "postgres://svc:Rb4sGpLw@db-01.corp.exampleco.internal:5432/app"
        secret = _finding(Category.SECRET, url, line_number=4)
        other = _finding(Category.PII, url, line_number=3, rule_id="column-inferred-address")
        mark_secret_lines([secret, other])
        assert other.redacted_match() == "*" * len(url)

    def test_same_text_in_another_file_or_commit_is_not_compared(self):
        assert (
            self._pair({"line_number": 3}, {"line_number": 2, "file_path": "b.cfg"}).on_secret_line
            is False
        )
        assert (
            self._pair({"line_number": 3}, {"line_number": 2, "commit": "a1b2c3d"}).on_secret_line
            is False
        )

    def test_other_text_on_another_line_keeps_its_prefix(self):
        secret = _finding(Category.SECRET, "postgres://svc:Zq8rT@" + self.HOST, line_number=3)
        other = _finding(Category.INFRASTRUCTURE, "vault.corp.exampleco.internal", line_number=2)
        partial = _finding(Category.INFRASTRUCTURE, "x" + self.HOST, line_number=2)
        mark_secret_lines([secret, other, partial])
        assert other.redacted_match() == "vaul" + "*" * 25
        # Overlapping text that neither contains the other is not the same text.
        assert partial.on_secret_line is False

    def test_empty_matches_share_no_text(self):
        secret = _finding(Category.SECRET, "", line_number=3)
        empty = _finding(Category.PII, "", line_number=2)
        other = _finding(Category.PII, "jan.devries@exampleco.nl", line_number=2)
        mark_secret_lines([secret, empty, other])
        assert (empty.on_secret_line, other.on_secret_line) == (False, False)

    def test_match_is_compared_with_each_secret_not_with_their_concatenation(self):
        first = _finding(Category.SECRET, "Wq8vKzQj", line_number=1)
        second = _finding(Category.SECRET, "Yt6mNcHd", line_number=2)
        spanning = _finding(Category.PII, "KzQj\x00Yt6m", line_number=9)
        with_separator = _finding(Category.PII, "x\x00Yt6mNcHd\x00y", line_number=9)
        mark_secret_lines([first, second, spanning, with_separator])
        assert spanning.on_secret_line is False
        assert with_separator.on_secret_line is True

    def test_five_thousand_findings_in_one_file(self):
        """Every finding is compared with the secrets of its file only, in one search."""
        import time

        secrets = [
            _finding(Category.SECRET, f"Zq8rT{n:05d}SyntheticPw3x@host-{n}", line_number=n + 1)
            for n in range(2500)
        ]
        others = [
            _finding(Category.PII, f"jan.devries{n}@exampleco.nl", line_number=100_000 + n)
            for n in range(2490)
        ]
        pieces = [
            _finding(Category.INFRASTRUCTURE, f"SyntheticPw3x@host-{n}", line_number=200_000 + n)
            for n in range(10)
        ]
        start = time.perf_counter()
        mark_secret_lines([*secrets, *others, *pieces])
        elapsed = time.perf_counter() - start
        assert not any(f.on_secret_line for f in others)
        assert all(f.on_secret_line for f in pieces)
        # Takes about 0.1 s; a comparison of every pair in every file would not.
        assert elapsed < 5


# ---------------------------------------------------------------------------
# Every output format: a plugin that reports matches of every length
# ---------------------------------------------------------------------------


class _MatrixPlugin:
    """Reports one finding per line of every ``*.matrix`` file.

    A line reads ``rule_id<TAB>category<TAB>match``. A rule id that starts
    with ``unplaced-`` is reported without a line number. The description
    repeats the match, as a careless plugin would.
    """

    name = "masking_matrix"
    version = "0.0.1"
    categories: ClassVar[list[Category]] = list(Category)
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset({"copy"})

    @classmethod
    def config_schema(cls):
        return []

    def configure(self, config):
        pass

    def scan(self, context):
        findings = []
        for rel in context.files:
            if rel.suffix != ".matrix":
                continue
            lines = (context.root / rel).read_text().splitlines()
            for number, line in enumerate(lines, start=1):
                if not line.strip():
                    continue
                rule_id, category, match = line.split("\t")
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category=Category(category),
                        severity=Severity.HIGH,
                        confidence=0.95,
                        file_path=str(rel),
                        line_number=None if rule_id.startswith("unplaced-") else number,
                        match=match,
                        description=f"Candidate {match} reported",
                        plugin=self.name,
                        metadata={"copy": match},
                    )
                )
        return findings


@pytest.fixture
def matrix_plugin():
    registry.register(_MatrixPlugin, default_enabled=False)
    try:
        yield _MatrixPlugin
    finally:
        registry._plugins.pop(_MatrixPlugin.name, None)


# kind -> (rule id, category)
KINDS = {
    "secret": ("matrix-secret", Category.SECRET),
    "card": ("matrix-credit_card", Category.PII),
    "pii": ("matrix-pii", Category.PII),
    "infrastructure": ("matrix-infrastructure", Category.INFRASTRUCTURE),
    "custom": ("matrix-custom", Category.CUSTOM),
}
SHOWS_NOTHING = {"secret", "card"}


def _expected(kind: str, length: int) -> str:
    match = _value(kind, length)
    shown = 0 if kind in SHOWS_NOTHING else PREFIX_BY_LENGTH[length]
    return match[:shown] + "*" * (length - shown)


def _forbidden() -> list[str]:
    """For every match of two characters or more: one character more than it may show."""
    out = []
    for kind in KINDS:
        for length in LENGTHS:
            if length < 2:
                continue
            shown = 0 if kind in SHOWS_NOTHING else PREFIX_BY_LENGTH[length]
            out.append(_value(kind, length)[: max(shown + 1, 2)])
    return out


@pytest.fixture
def matrix_repo(tmp_path) -> Path:
    """One file per kind, one match length per line, and nothing else to find."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".zeppelin.toml").write_text('[plugins]\nenabled = ["masking_matrix"]\n')
    for kind, (rule_id, category) in KINDS.items():
        rows = [f"{rule_id}\t{category.value}\t{_value(kind, n)}" for n in LENGTHS]
        (root / f"{kind}.matrix").write_text("\n".join(rows) + "\n")
    return root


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


def _scan(repo: Path, tmp_path: Path, *args: str, cache: str = "--no-cache"):
    """Run ``zeppelin scan`` in-process; return (result, everything it printed or wrote)."""
    summary = tmp_path / "summary.json"
    # Wide enough that the rich table does not wrap a 200-character match.
    runner = CliRunner(env={"COLUMNS": "400"})
    cache_args = [cache] if cache else []
    result = runner.invoke(
        main, ["scan", str(repo), *cache_args, "--summary-json-out", str(summary), *args]
    )
    everything = "\n".join([result.stdout, result.stderr, summary.read_text()])
    return result, everything


def _flat_findings(stdout: str) -> list[dict]:
    payload = json.loads(stdout)
    return payload["findings"] + payload.get("suppressed", [])


class TestEveryLengthInEveryFormat:
    """SPEC shared-data-models/redacted-match-display — end to end."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_format_shows_more_than_the_rule_allows(
        self, matrix_repo, tmp_path, matrix_plugin, fmt
    ):
        result, everything = _scan(matrix_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        found = [needle for needle in _forbidden() if needle in everything]
        assert not found, f"{fmt} shows more of a match than it may: {found}"

    @pytest.mark.parametrize("fmt", ["json", "json-show-suppressed"])
    def test_json_match_fields(self, matrix_repo, tmp_path, matrix_plugin, fmt):
        result, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS[fmt])
        got = {
            (f["rule_id"], f["match_length"]): f["match_redacted"]
            for f in _flat_findings(result.stdout)
        }
        want = {
            (rule_id, length): _expected(kind, length)
            for kind, (rule_id, _) in KINDS.items()
            for length in LENGTHS
        }
        assert got == want

    @pytest.mark.parametrize("group", ["rule", "category"])
    def test_grouped_json_match_fields(self, matrix_repo, tmp_path, matrix_plugin, group):
        result, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS[f"json-group-by-{group}"])
        text = result.stdout
        for kind in KINDS:
            for length in LENGTHS:
                assert f'"match_redacted": "{_expected(kind, length)}"' in text, (kind, length)

    @pytest.mark.parametrize("fmt", ["plain", "plain-everything", "rich", "rich-everything"])
    def test_terminal_shows_the_same_masked_match_and_length(
        self, matrix_repo, tmp_path, matrix_plugin, fmt
    ):
        result, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS[fmt])
        lines = result.stdout.splitlines()
        for kind, (rule_id, _) in KINDS.items():
            for number, length in enumerate(LENGTHS, start=1):
                cell = f" {_expected(kind, length)} (len={length})"
                location = f"{kind}.matrix:{number} "
                assert any(
                    rule_id in line and location in line and cell in line for line in lines
                ), (fmt, kind, length)

    def test_sarif_and_json_descriptions_show_no_character_of_the_match(
        self, matrix_repo, tmp_path, matrix_plugin
    ):
        """A copy of the match in free text is asterisks only, for every category."""
        sarif, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS["sarif"])
        messages = {r["message"]["text"] for r in json.loads(sarif.stdout)["runs"][0]["results"]}
        assert messages == {f"Candidate {'*' * n} reported" for n in LENGTHS}

        js, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS["json"])
        for f in _flat_findings(js.stdout):
            stars = "*" * f["match_length"]
            assert f["description"] == f"Candidate {stars} reported"
            assert f["metadata"]["copy"] == stars

    def test_result_json_carries_no_match_at_all(self, matrix_repo, tmp_path, matrix_plugin):
        result, _ = _scan(matrix_repo, tmp_path, *FORMAT_ARGS["result-json"])
        assert "*" not in result.stdout
        assert "match" not in result.stdout


class TestMaskedThenEscaped:
    """Masking counts the characters of the real match; escaping is applied to the result."""

    ESC = "\x1b"

    @pytest.fixture
    def hostile_repo(self, tmp_path) -> Path:
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".zeppelin.toml").write_text('[plugins]\nenabled = ["masking_matrix"]\n')
        (root / "hostile.matrix").write_text(
            f"matrix-pii\tpii\t{self.ESC}[2Jjan.devries@exampleco.nl\n"
            f"matrix-secret\tsecret\t{self.ESC}[2JZq8SyntheticPw3x\n"
        )
        return root

    @pytest.mark.parametrize("fmt", ["plain", "rich"])
    def test_terminal_shows_four_real_characters_escaped(
        self, hostile_repo, tmp_path, matrix_plugin, fmt
    ):
        result, everything = _scan(hostile_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert self.ESC not in everything
        # ESC, "[", "2" and "J" are the four characters shown of twenty-eight.
        assert f" \\x1b[2J{'*' * 24} (len=28)" in result.stdout
        assert f" {'*' * 20} (len=20)" in result.stdout

    def test_json_holds_the_masked_match_itself(self, hostile_repo, tmp_path, matrix_plugin):
        result, _ = _scan(hostile_repo, tmp_path, *FORMAT_ARGS["json"])
        got = {f["rule_id"]: f["match_redacted"] for f in _flat_findings(result.stdout)}
        assert got == {"matrix-pii": f"{self.ESC}[2J" + "*" * 24, "matrix-secret": "*" * 20}


class TestFragmentOfASecretInEveryFormat:
    """SPEC pipeline-classification/secret-line-masking — end to end."""

    FRAGMENT = "Vfragment.midsynth.internal"
    ADDRESS = "Xaddress@midsynth.internal"
    NEIGHBOUR = "Vneighbour.exampleco.internal"
    UNPLACED_NEIGHBOUR = "Xunplaced@exampleco.internal"

    @pytest.fixture
    def fragment_repo(self, tmp_path) -> Path:
        root = tmp_path / "repo"
        root.mkdir()
        (root / ".zeppelin.toml").write_text('[plugins]\nenabled = ["masking_matrix"]\n')
        # Lines 1-3 stand for one line of a real file: the plugin reports one
        # finding per line, so the three are given the same line number below.
        (root / "placed.matrix").write_text(
            f"matrix-secret\tsecret\tQurl://svc:{self.FRAGMENT}>tail@host\n"
            f"\n\nmatrix-infrastructure\tinfrastructure\t{self.NEIGHBOUR}\n"
        )
        (root / "unplaced.matrix").write_text(
            f"unplaced-secret\tsecret\tQunplaced7k9m2p4t6w8\n"
            f"matrix-pii\tpii\t{self.UNPLACED_NEIGHBOUR}\n"
        )
        return root

    @pytest.fixture
    def same_line_plugin(self, monkeypatch, matrix_plugin):
        """The matrix plugin, plus two pieces of the secret reported on its line."""
        original = _MatrixPlugin.scan

        def scan(plugin, context):
            findings = original(plugin, context)
            if any(str(rel) == "placed.matrix" for rel in context.files):
                for rule_id, category, match in (
                    ("matrix-infrastructure", Category.INFRASTRUCTURE, self.FRAGMENT),
                    ("matrix-pii", Category.PII, self.ADDRESS),
                ):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category=category,
                            severity=Severity.LOW,
                            confidence=0.95,
                            file_path="placed.matrix",
                            line_number=1,
                            match=match,
                            description="Piece of a credential",
                            plugin=plugin.name,
                        )
                    )
            return findings

        monkeypatch.setattr(_MatrixPlugin, "scan", scan)
        return _MatrixPlugin

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_prefix_of_a_fragment_in_any_format(
        self, fragment_repo, tmp_path, same_line_plugin, fmt
    ):
        result, everything = _scan(fragment_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        for needle in ("Vf", "Xa", "Xu", "Qu"):
            assert needle not in everything, (fmt, needle)

    def test_fragments_are_still_reported_with_their_own_category(
        self, fragment_repo, tmp_path, same_line_plugin
    ):
        result, _ = _scan(fragment_repo, tmp_path, *FORMAT_ARGS["json"])
        got = {
            (f["file_path"], f["line_number"], f["rule_id"]): (
                f["category"],
                f["match_redacted"],
                f["match_length"],
            )
            for f in _flat_findings(result.stdout)
        }
        assert got["placed.matrix", 1, "matrix-infrastructure"] == (
            "infrastructure",
            "*" * len(self.FRAGMENT),
            len(self.FRAGMENT),
        )
        assert got["placed.matrix", 1, "matrix-pii"] == (
            "pii",
            "*" * len(self.ADDRESS),
            len(self.ADDRESS),
        )
        # Three lines further down: not a piece of the secret, keeps its prefix.
        assert got["placed.matrix", 4, "matrix-infrastructure"] == (
            "infrastructure",
            "Vnei" + "*" * (len(self.NEIGHBOUR) - 4),
            len(self.NEIGHBOUR),
        )
        # In a file with a secret that has no line number, nothing shows a prefix.
        assert got["unplaced.matrix", 2, "matrix-pii"] == (
            "pii",
            "*" * len(self.UNPLACED_NEIGHBOUR),
            len(self.UNPLACED_NEIGHBOUR),
        )

    def test_cached_run_masks_what_a_fresh_run_masks(
        self, fragment_repo, tmp_path, same_line_plugin
    ):
        """The flag is not cached; it is worked out again on replay."""

        def run(cache: str):
            result, _ = _scan(
                fragment_repo, tmp_path, *FORMAT_ARGS["json-show-suppressed"], cache=cache
            )
            return sorted(_flat_findings(result.stdout), key=lambda f: f["id"])

        fresh = run("--no-cache")
        assert len(fresh) == 6
        assert run("") == fresh  # writes the cache
        assert (fragment_repo / CACHE_FILENAME).exists()
        assert run("--cache-readonly") == fresh  # replays it


class TestCacheHoldsNoPrefix:
    """SPEC pipeline-cache/cached-finding-content — the stored projection."""

    def test_stored_description_and_metadata_show_no_character(
        self, matrix_repo, tmp_path, matrix_plugin
    ):
        _scan(matrix_repo, tmp_path, *FORMAT_ARGS["json"], cache="")
        stored = json.loads((matrix_repo / CACHE_FILENAME).read_text())
        assert stored["version"] == 4
        findings = [
            f
            for plugins in stored["entries"].values()
            for entry in plugins.values()
            for f in entry["findings"]
        ]
        assert len(findings) == len(KINDS) * len(LENGTHS)
        for f in findings:
            stars = "*" * len(f["match"])
            assert f["description"] == f"Candidate {stars} reported"
            assert f["metadata"] == {"copy": stars}

    def test_cache_written_before_the_rule_changed_is_not_replayed(
        self, matrix_repo, tmp_path, matrix_plugin
    ):
        """It holds descriptions masked with a four-character prefix."""
        _scan(matrix_repo, tmp_path, *FORMAT_ARGS["json"], cache="")
        path = matrix_repo / CACHE_FILENAME
        old = json.loads(path.read_text())
        old["version"] = 2
        for plugins in old["entries"].values():
            for entry in plugins.values():
                for f in entry["findings"]:
                    head = f["match"][:4] if len(f["match"]) > 4 else ""
                    masked = head + "*" * (len(f["match"]) - len(head))
                    f["description"] = f"Candidate {masked} reported"
                    f["metadata"] = {"copy": masked}
        path.write_text(json.dumps(old))

        result, everything = _scan(matrix_repo, tmp_path, *FORMAT_ARGS["json"], cache="")
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        found = [needle for needle in _forbidden() if needle in everything]
        assert not found
        assert json.loads(path.read_text())["version"] == 4


# ---------------------------------------------------------------------------
# Built-in detectors: a short password and a credentialed URL
# ---------------------------------------------------------------------------

# A five-character password, and a password with a host-shaped piece in it.
PW_SHORT = "Xk9q7"
PW_URL = "Hj4wT"
PW_FRAGMENT = ("Wm3rT", "corp.midsynth.internal", "Kx7Lm2")
HOST_DB = "db-01.corp.exampleco.internal"
HOST_MQ = "mq-01.corp.exampleco.internal"
URL_PLAIN = f"postgres://svc:{PW_URL}@{HOST_DB}:5432/app"
URL_FRAGMENT = (
    f"amqp://svc:{PW_FRAGMENT[0]}@{PW_FRAGMENT[1]}>{PW_FRAGMENT[2]}@{HOST_MQ}:5672/vhost"
)

# One character more than nothing, for everything on a line with a credential.
URL_NEEDLES = ["Xk9", "Hj4", "Wm3", "Kx7", "corp", "db-0", "mq-0", "midsynth", "exampleco.i"]


@pytest.fixture
def url_repo(tmp_path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".zeppelin.toml").write_text(
        "[plugins]\n"
        'enabled = ["secrets_regex", "regex_pii", "infrastructure", "credential_files"]\n'
    )
    (root / ".pgpass").write_text(f"{HOST_DB}:5432:app:svc:{PW_SHORT}\n")
    (root / "settings.py").write_text(
        f'DATABASE_URL = "{URL_PLAIN}"\n'
        f'AMQP_URL = "{URL_FRAGMENT}"\n'
        "\n\n\n"
        'CONTACT = "jan.devries@exampleco.nl"\n'
    )
    return root


class TestCredentialedUrlInEveryFormat:
    """SPEC cli-interface/no-unmasked-finding-data-in-output — the masked match."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_character_of_a_password_or_of_its_line_in_any_format(
        self, url_repo, tmp_path, fmt
    ):
        result, everything = _scan(url_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        found = [needle for needle in URL_NEEDLES if needle.lower() in everything.lower()]
        assert not found, f"{fmt} shows part of a credential or of its line: {found}"

    def test_the_fixture_is_detected_as_intended(self, url_repo, tmp_path):
        result, _ = _scan(url_repo, tmp_path, *FORMAT_ARGS["json"])
        got = {
            (f["file_path"], f["line_number"], f["rule_id"], f["match_length"]): f
            for f in _flat_findings(result.stdout)
        }
        expected_all_stars = [
            (".pgpass", 1, "pgpass-password", len(PW_SHORT)),
            (".pgpass", 1, "pgpass-host", len(HOST_DB)),
            ("settings.py", 1, "connection-string", len(URL_PLAIN)),
            ("settings.py", 1, "connection-string-host", len(HOST_DB)),
            ("settings.py", 2, "connection-string", len(URL_FRAGMENT)),
            ("settings.py", 2, "connection-string-host", len(HOST_MQ)),
            # The host-shaped piece of the password, reported by another plugin.
            ("settings.py", 2, "internal-hostname", len(PW_FRAGMENT[1])),
        ]
        for key in expected_all_stars:
            assert got[key]["match_redacted"] == "*" * key[3], key
        # No piece of a password is reported as an e-mail address.
        emails = [key for key in got if key[2] == "email"]
        assert emails == [("settings.py", 6, "email", 24)]
        # Away from any credential a match keeps its prefix.
        assert got[emails[0]]["match_redacted"] == "jan." + "*" * 20

    def test_verbose_logs_of_a_real_process(self, url_repo, tmp_path):
        """``-v`` as a user runs it: under pytest the CLI's logging set-up is a no-op."""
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
                str(url_repo),
                "--no-cache",
                "--non-interactive",
                "--verbose",
                "--summary-json-out",
                str(summary),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
        assert proc.returncode == EXIT_CODES[TLPLevel.RED], proc.stderr
        assert "zeppelin.scanner: Plugin 'secrets_regex'" in proc.stderr
        everything = "\n".join([proc.stdout, proc.stderr, summary.read_text()]).lower()
        found = [needle for needle in URL_NEEDLES if needle.lower() in everything]
        assert not found


# ---------------------------------------------------------------------------
# .netrc and .authinfo: password, account and host
# ---------------------------------------------------------------------------

NETRC_NEEDLES = ["Xk9", "Hj4", "Wm3", "Kx7", "Rb4", "Yt6", "midsynth", "vaul", "db-0", "mq-0"]
NETRC_NEEDLES += ["smtp"]


@pytest.fixture
def netrc_repo(tmp_path) -> Path:
    root = tmp_path / "repo"
    (root / "multi").mkdir(parents=True)
    (root / ".zeppelin.toml").write_text(
        "[plugins]\n"
        'enabled = ["secrets_regex", "regex_pii", "infrastructure", "credential_files"]\n'
    )
    (root / ".netrc").write_text(
        "machine db-01.corp.exampleco.internal login svc password Xk9q7 account Hj4wTacct9\n"
        "machine mq-01.corp.exampleco.internal login svc"
        " password Wm3rT@corp.midsynth.internal\n"
    )
    (root / ".authinfo").write_text(
        "machine smtp.corp.exampleco.internal login jan port 587 password Kx7Lm2pw\n"
    )
    (root / "multi" / ".netrc").write_text(
        "machine files.corp.exampleco.internal\n"
        "  login deploy\n"
        "  password Rb4sGpLw@vault.corp.exampleco.internal\n"
        "  account Yt6mNcHdacct\n"
    )
    return root


class TestNetrcInEveryFormat:
    """SPEC shared-data-models/redacted-match-display — credential files."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_character_of_a_password_an_account_or_their_line(self, netrc_repo, tmp_path, fmt):
        result, everything = _scan(netrc_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        found = [needle for needle in NETRC_NEEDLES if needle.lower() in everything.lower()]
        assert not found, f"{fmt} shows part of a credential or of its line: {found}"

    def test_the_fixture_is_detected_as_intended(self, netrc_repo, tmp_path):
        result, _ = _scan(netrc_repo, tmp_path, *FORMAT_ARGS["json"])
        got = {
            (f["file_path"], f["line_number"], f["rule_id"], f["match_length"]): (
                f["category"],
                f["match_redacted"],
            )
            for f in _flat_findings(result.stdout)
        }
        all_stars = {
            # A five-character password, and the account next to it.
            (".netrc", 1, "netrc-password", 5): "secret",
            (".netrc", 1, "netrc-account", 10): "secret",
            # The host is on the line of its password.
            (".netrc", 1, "netrc-host", 29): "infrastructure",
            (".netrc", 2, "netrc-password", 28): "secret",
            (".netrc", 2, "netrc-host", 29): "infrastructure",
            # The host-shaped piece of the password, reported by another plugin.
            (".netrc", 2, "internal-hostname", 22): "infrastructure",
            (".authinfo", 1, "netrc-password", 8): "secret",
            (".authinfo", 1, "netrc-host", 28): "infrastructure",
            ("multi/.netrc", 3, "netrc-password", 38): "secret",
            ("multi/.netrc", 3, "internal-hostname", 29): "infrastructure",
            ("multi/.netrc", 4, "netrc-account", 12): "secret",
        }
        for key, category in all_stars.items():
            assert got[key] == (category, "*" * key[3]), key
        # Two lines above its password and no piece of it: the host keeps its prefix.
        assert got["multi/.netrc", 1, "netrc-host", 29] == (
            "infrastructure",
            "file" + "*" * 25,
        )


# ---------------------------------------------------------------------------
# A piece of a secret that another plugin reports under another line number
# ---------------------------------------------------------------------------

PW_PGPASS = "Wq8vKzQj@vault.corp.exampleco.internal"
URL_YAML = "amqp://svc:Yt6mNcHd@mq-01.corp.exampleco.internal:5672/v"
URL_CSV = "postgres://svc:Rb4sGpLw@db-01.corp.exampleco.internal:5432/app"
RENUMBERED_NEEDLES = ["Wq8", "vaul", "Yt6", "Rb4", "amqp*", "post*", "mq-0", "db-0"]


@pytest.fixture
def renumbered_repo(tmp_path) -> Path:
    """Files in which two plugins give one line two numbers.

    A lone carriage return starts a line for ``str.splitlines()``
    (``credential_files``, ``structured_pii``) and not for the plugins that
    count line feeds; a CSV record that spans two lines is one row.
    """
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".zeppelin.toml").write_text(
        "[plugins]\n"
        'enabled = ["secrets_regex", "regex_pii", "infrastructure", "credential_files", '
        '"structured_pii"]\n'
    )
    (root / ".pgpass").write_bytes(
        b"# primary\r# replica\n"
        + f"pg.corp.exampleco.internal:5432:app:svc:{PW_PGPASS}\n".encode()
    )
    (root / "conf.yaml").write_bytes(
        b"# one\r# two\nservice:\n" + f'  street_address: "{URL_YAML}"\n'.encode()
    )
    (root / "users.csv").write_bytes(
        b'id,notes,address\n1,"one\ntwo",Kerkstraat 1\n' + f"2,x,{URL_CSV}\n".encode()
    )
    return root


class TestPieceUnderAnotherLineNumberInEveryFormat:
    """SPEC pipeline-classification/secret-line-masking — the same-text rule."""

    @pytest.mark.parametrize("fmt", sorted(FORMAT_ARGS))
    def test_no_prefix_of_a_piece_in_any_format(self, renumbered_repo, tmp_path, fmt):
        result, everything = _scan(renumbered_repo, tmp_path, *FORMAT_ARGS[fmt])
        assert result.exit_code == EXIT_CODES[TLPLevel.RED], result.output
        found = [needle for needle in RENUMBERED_NEEDLES if needle.lower() in everything.lower()]
        assert not found, f"{fmt} shows part of a credential: {found}"

    def test_the_fixture_gives_the_pieces_another_line_number(self, renumbered_repo, tmp_path):
        result, _ = _scan(renumbered_repo, tmp_path, *FORMAT_ARGS["json"])
        got = {
            (f["file_path"], f["line_number"], f["rule_id"], f["match_length"]): f[
                "match_redacted"
            ]
            for f in _flat_findings(result.stdout)
        }
        pieces = [
            # credential_files counts the carriage return, the other two do not.
            ((".pgpass", 3, "pgpass-password", 38), (".pgpass", 2, "email", 38)),
            ((".pgpass", 3, "pgpass-password", 38), (".pgpass", 2, "internal-hostname", 29)),
            # structured_pii counts the carriage return, secrets_regex does not.
            (
                ("conf.yaml", 3, "connection-string", len(URL_YAML)),
                ("conf.yaml", 4, "key-inferred-address", len(URL_YAML)),
            ),
            # structured_pii reports the CSV row, secrets_regex the line.
            (
                ("users.csv", 4, "connection-string", len(URL_CSV)),
                ("users.csv", 3, "column-inferred-address", len(URL_CSV)),
            ),
        ]
        for secret, piece in pieces:
            assert got[secret] == "*" * secret[3], secret
            assert got[piece] == "*" * piece[3], piece
        # Not a piece of the password: the real host keeps its prefix.
        assert got[".pgpass", 2, "internal-hostname", 26] == "pg.c" + "*" * 22


# ---------------------------------------------------------------------------
# What identifies a finding is its match, never the masked form
# ---------------------------------------------------------------------------


class TestMaskedFormIsNotAKey:
    """Allow entries, baseline and finding ids use the raw match."""

    def _scan_json(self, repo: Path, tmp_path: Path) -> list[dict]:
        result, _ = _scan(repo, tmp_path, *FORMAT_ARGS["json"])
        return _flat_findings(result.stdout)

    def test_two_secrets_of_one_length_keep_distinct_ids(self):
        a = _finding(Category.SECRET, "Xk9q7")
        b = _finding(Category.SECRET, "Hj4wT")
        assert a.redacted_match() == b.redacted_match()
        assert a.id != b.id

    def test_baseline_accepts_by_raw_match_and_masked_text_accepts_nothing(
        self, url_repo, tmp_path
    ):
        before = self._scan_json(url_repo, tmp_path)
        assert before and not any(f["allowed"] for f in before)

        # An entry holding the masked text covers nothing.
        allow = url_repo / ".zeppelin-allow"
        allow.write_text(
            f'[[allow]]\nrule_id = "pgpass-password"\nmatch = "{"*" * len(PW_SHORT)}"\n'
            'reason = "masked text is not a match"\n'
        )
        assert not any(f["allowed"] for f in self._scan_json(url_repo, tmp_path))
        allow.unlink()

        result = CliRunner().invoke(
            main, ["baseline", str(url_repo), "--reason", "synthetic fixture"]
        )
        assert result.exit_code == 0, result.output
        assert f'match = "{PW_SHORT}"' in allow.read_text()

        after = self._scan_json(url_repo, tmp_path)
        assert {f["id"] for f in after} == {f["id"] for f in before}
        assert all(f["allowed"] for f in after)
