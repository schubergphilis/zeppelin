"""Tests for the presidio_pii plugin.

Structured in two sections:

  Section 1 — Unit tests (no Presidio required)
      TestConfidenceMapping  : _map_confidence() math, clamping, penalties
      TestNameValidation     : _validate_person_name() structural checks
      TestPluginInterface    : protocol compliance, name/version/categories
      TestConfiguration      : default and custom configure() values
      TestNameRecoveryRule   : which name runs a rejected PERSON entity holds
      TestRecoveredFindings  : findings built from a rejected PERSON entity
      TestSharedNlpEngine    : one spaCy pipeline per model set, shared process-wide
      TestStrictInit         : init failures raise PluginInitError (fail loud)

  Section 2 — Integration tests (require Presidio + spaCy en_core_web_lg)
      TestSharedNlpEngineIntegration : real engines are shared across instances
      TestPresidioDetection          : real NER detection, Finding field correctness
      TestFalsePositiveRegression    : code patterns that should not produce findings
      TestDutchFalsePositiveRegression: Dutch text patterns that should be suppressed
      TestNameRecoveryWithModel  : names behind markers in realistic files

All names, locations, and identifiers used here are synthetic.
No real person's data is used anywhere in this file.
"""

from __future__ import annotations

import gc
import re
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

# ---------------------------------------------------------------------------
# Availability probe — controls Section 2
# ---------------------------------------------------------------------------

try:
    import spacy
    from presidio_analyzer import AnalyzerEngine  # noqa: F401

    # Loaded only to prove the model is installed and loadable, then dropped.
    # The pipeline is ~610 MB and its components form reference cycles, so
    # refcounting alone does not reclaim it — without the explicit collection
    # it stays resident until the next gen-2 GC, which in practice lands after
    # Section 2 has built the shared engine. That doubled peak RSS for this
    # module (1358 MB -> 754 MB once collected here).
    _probe = spacy.load("en_core_web_lg")
    del _probe
    gc.collect()
    HAS_PRESIDIO = True
except (ImportError, OSError):
    HAS_PRESIDIO = False

presidio_required = pytest.mark.skipif(
    not HAS_PRESIDIO,
    reason="presidio + spacy en_core_web_lg not installed",
)

# ---------------------------------------------------------------------------
# Plugin import — the plugin may not exist yet while the test suite is written
# concurrently.  We import at module level so missing imports fail loudly
# when the plugin IS expected to be present.
# ---------------------------------------------------------------------------

from tests import binary_samples  # noqa: E402
from zeppelin.fileutil import line_index  # noqa: E402
from zeppelin.models import Category, ScanContext  # noqa: E402
from zeppelin.plugins import presidio_pii  # noqa: E402
from zeppelin.plugins.presidio_pii import (  # noqa: E402
    PresidioPiiPlugin,
    _shared_nlp_engine,
)

# ===========================================================================
# Section 1 — Unit tests (no Presidio installation required)
# ===========================================================================


class TestConfidenceMapping:
    """Direct tests of PresidioPiiPlugin._map_confidence().

    PERSON confidence is evidence-based (tier model):
      Tier 1 (0.85): multi-word name + context keyword on the line.
      Tier 2 (0.70): 3+ words or 2+ significant words (after removing connectors).
      Tier 3 (0.52): exactly 2 words, only 1 significant (connector + name).
      Floor check: if presidio_score < 0.5, capped at 0.55.

    Deny-list penalty (-0.25): Applied to names containing technical terms.

    LOCATION confidence uses the legacy discount model:
      presidio_score * ner_confidence_factor (default 0.65),
      with single_name_penalty (default 0.5) for single-word matches.

    These tests verify the tier logic directly without invoking the NER model.
    """

    # --- PERSON Tier 2: strong structural (0.70) ---

    def test_dutch_name_with_connector_tier2(self):
        """'Jan de Vries' — 3 words, 2 significant -> Tier 2 (0.70).

        This is the core fix: previously this got 0.5525 (LOW, ignored).
        Now it gets 0.70 (REVIEW), because a first name + connector +
        surname is structurally complete evidence of a real person name.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries")
        assert conf == pytest.approx(0.70)

    def test_two_significant_words_tier2(self):
        """'Klaus Mueller' — 2 words, 2 significant -> Tier 2 (0.70).

        Two capitalized name-components is strong structural evidence.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Klaus Mueller")
        assert conf == pytest.approx(0.70)

    def test_three_word_name_tier2(self):
        """'Maria Elena Rodriguez' — 3 words, 3 significant -> Tier 2 (0.70)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Maria Elena Rodriguez")
        assert conf == pytest.approx(0.70)

    def test_four_word_dutch_name_tier2(self):
        """'Pieter van den Broek' — 4 words, 2 significant -> Tier 2 (0.70)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Pieter van den Broek")
        assert conf == pytest.approx(0.70)

    # --- PERSON Tier 3: moderate structural (0.52) ---

    def test_connector_plus_name_tier3(self):
        """'Van Halen' — 2 words, 'Van' is connector, 1 significant -> Tier 3 (0.52).

        Less structural evidence: only one significant word after removing
        connectors. Still multi-word, so it lands in LOW.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Van Halen")
        assert conf == pytest.approx(0.52)

    def test_de_vries_tier3(self):
        """'De Vries' — 'De' is connector, 1 significant word -> Tier 3 (0.52)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "De Vries")
        assert conf == pytest.approx(0.52)

    # --- PERSON Tier 1: context-confirmed (0.85) ---

    def test_context_keyword_boosts_to_tier1(self):
        """'Jan de Vries' with 'Patient:' on the line -> Tier 1 (0.85).

        Two independent signals: name structure + explicit label.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries", line="Patient: Jan de Vries")
        assert conf == pytest.approx(0.85)

    def test_context_reviewed_by_boosts_to_tier1(self):
        """'Klaus Mueller' with 'Reviewed by' on the line -> Tier 1 (0.85)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(
            0.85, "PERSON", "Klaus Mueller", line="Reviewed by Klaus Mueller on Tuesday"
        )
        assert conf == pytest.approx(0.85)

    def test_dutch_context_naam_boosts_to_tier1(self):
        """'Jan de Vries' with 'Naam:' on the line -> Tier 1 (0.85)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries", line="Naam: Jan de Vries")
        assert conf == pytest.approx(0.85)

    def test_german_context_mitarbeiter_boosts_to_tier1(self):
        """'Klaus Mueller' with 'Mitarbeiter:' -> Tier 1 (0.85)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(
            0.85, "PERSON", "Klaus Mueller", line="Mitarbeiter: Klaus Mueller"
        )
        assert conf == pytest.approx(0.85)

    # --- Presidio score floor check ---

    def test_low_presidio_score_caps_confidence(self):
        """Presidio score 0.4 caps confidence at 0.55 regardless of structural tier.

        The NER model was uncertain — even though our structure checks pass,
        we don't let weak NER signal reach REVIEW or CONFIRMED.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.4, "PERSON", "Jan de Vries")
        assert conf == pytest.approx(0.55)
        assert conf < 0.6  # stays in LOW band

    def test_low_presidio_score_caps_even_with_context(self):
        """Presidio score 0.4 + context label still capped at 0.55.

        The floor check overrides even Tier 1 — if Presidio barely recognized
        the entity, our confidence should be capped.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.4, "PERSON", "Jan de Vries", line="Patient: Jan de Vries")
        assert conf == pytest.approx(0.55)

    def test_borderline_presidio_score_not_capped(self):
        """Presidio score 0.5 is at the threshold — NOT capped.

        The floor check is presidio_score < 0.5 (strictly less than).
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.5, "PERSON", "Jan de Vries")
        assert conf == pytest.approx(0.70)  # Tier 2 without capping

    def test_zero_presidio_score_produces_zero(self):
        """A zero presidio score on a multi-token name produces 0.0 confidence.

        This is a hard floor — if Presidio scored 0.0, we produce nothing.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.0, "PERSON", "Jan de Vries")
        assert conf == pytest.approx(0.0)

    # --- PERSON: single-word rejection is upstream (in _make_finding) ---
    # Single-word PERSON matches are rejected by _make_finding() before
    # _map_confidence() is ever called.  But _person_confidence() still
    # handles them correctly if called directly (Tier 3 for 1 significant
    # word in a single-word match is not reachable because len(words) < 2).
    # We test this for completeness — it returns Tier 3 (0.72) since there
    # is only 1 word and 1 significant word, but len(words) < 3 and
    # len(significant) < 2, falling to the else branch.

    def test_single_word_person_if_called_directly(self):
        """Single word 'Jan' -> Tier 3 (0.52) if _map_confidence called directly.

        In practice, _make_finding() rejects single-word PERSON matches before
        this method is called.  This tests the fallthrough behavior.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan")
        assert conf == pytest.approx(0.52)

    # --- LOCATION: legacy discount model (unchanged) ---

    def test_location_single_word_penalized(self):
        """Single-token LOCATION: 0.85 * 0.65 * 0.5 = 0.27625.

        LOCATION uses the legacy discount model, not the tier model.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "LOCATION", "Amsterdam")
        assert conf == pytest.approx(0.27625)

    def test_location_multi_word(self):
        """Multi-word LOCATION: 0.85 * 0.65 = 0.5525.

        No single-word penalty for multi-word locations.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "LOCATION", "The Hague")
        assert conf == pytest.approx(0.5525)

    def test_location_factor_and_penalty_interact(self):
        """Custom factor and penalty stack multiplicatively for LOCATION."""
        plugin = PresidioPiiPlugin()
        plugin.configure({"ner_confidence_factor": 0.8, "single_name_penalty": 0.6})
        conf = plugin._map_confidence(1.0, "LOCATION", "Amsterdam")
        # 1.0 * 0.8 * 0.6 = 0.48
        assert conf == pytest.approx(0.48)

    # --- Clamping and edge cases ---

    def test_confidence_clamped_to_0_99(self):
        """PERSON confidence must not exceed 0.99 even in Tier 1."""
        plugin = PresidioPiiPlugin()
        # Tier 1 returns 0.90, which is already < 0.99, but verify clamping
        conf = plugin._map_confidence(1.0, "PERSON", "Jan de Vries", line="Patient: Jan de Vries")
        assert conf <= 0.99

    def test_confidence_never_negative(self):
        """A zero presidio score must produce 0.0, never negative."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.0, "PERSON", "Jan")
        assert conf == pytest.approx(0.0)

    # --- Behavioral assertions: trust level placement ---

    def test_dutch_name_reaches_review(self):
        """'Jan de Vries' at typical Presidio 0.85 must reach REVIEW (>= 0.6).

        This is the key behavioral change: previously LOW (0.5525), now
        REVIEW (0.70).  Real names affect TLP classification.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries")
        assert conf >= 0.6, f"Expected REVIEW for 'Jan de Vries', got {conf}"

    def test_two_word_name_reaches_low(self):
        """'Van Halen' — Tier 3 (0.52) must be in LOW band (< 0.6).

        Less structural evidence than a full name.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Van Halen")
        assert conf < 0.6, f"Expected LOW band for 'Van Halen', got {conf}"

    def test_context_confirmed_name_reaches_confirmed(self):
        """Context-confirmed name must reach CONFIRMED threshold (>= 0.8)."""
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries", line="Patient: Jan de Vries")
        assert conf >= 0.8, f"Expected CONFIRMED for context-boosted name, got {conf}"

    # --- Whitespace handling ---

    def test_whitespace_in_matched_text_handled(self):
        """Leading/trailing whitespace must not affect word count.

        ' Jan de Vries ' should still be 3 words -> Tier 2.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", " Jan de Vries ")
        assert conf == pytest.approx(0.70)

    def test_whitespace_single_word_person(self):
        """' Okta ' stripped to 1 word — handled as single word."""
        plugin = PresidioPiiPlugin()
        # Single word, 1 significant -> falls to else branch -> Tier 3 (0.52)
        # But in practice _make_finding rejects single words.
        conf = plugin._map_confidence(0.85, "PERSON", " Okta ")
        assert conf == pytest.approx(0.52)

    # --- Technical term confidence penalty ---

    def test_technical_acronym_confidence_penalty(self):
        """Technical acronyms in person names trigger the graduated hint penalty.

        Tests the graduated penalty on common false-positive patterns:
        - Tier 3 + single hit (connector + one acronym): 0.52 - 0.25 = 0.27
        - Tier 2 + two hits (two technical words): 0.70 - 0.35 = 0.35

        Findings remain visible (not rejected) but signal uncertainty.
        Real names without technical terms should NOT be penalized.
        """
        plugin = PresidioPiiPlugin()

        # Tier 3 + 1 hit: "Het IAM" (connector + acronym) -> 0.52 - 0.25 = 0.27
        conf_het_iam = plugin._map_confidence(0.85, "PERSON", "Het IAM")
        assert conf_het_iam == pytest.approx(0.27), (
            f"'Het IAM' should be 0.27 (Tier 3 0.52 - 0.25 single-hit), got {conf_het_iam}"
        )

        # Tier 3 + 1 hit: "De API"
        conf_de_api = plugin._map_confidence(0.85, "PERSON", "De API")
        assert conf_de_api == pytest.approx(0.27)

        # Tier 3 + 1 hit: "Van AWS"
        conf_van_aws = plugin._map_confidence(0.85, "PERSON", "Van AWS")
        assert conf_van_aws == pytest.approx(0.27)

        # Tier 2 + 2 hits: "API Manager" (api + manager) -> 0.70 - 0.35 = 0.35
        conf_api_manager = plugin._map_confidence(0.85, "PERSON", "API Manager")
        assert conf_api_manager == pytest.approx(0.35), (
            f"'API Manager' should be 0.35 (Tier 2 0.70 - 0.35 multi-hit), got {conf_api_manager}"
        )

        # Real names should NOT be penalized
        conf_het_vries = plugin._map_confidence(0.85, "PERSON", "Het Vries")
        assert conf_het_vries == pytest.approx(0.52), (
            f"'Het Vries' should be 0.52 (Tier 3, no penalty), got {conf_het_vries}"
        )

        conf_jan_de_vries = plugin._map_confidence(0.85, "PERSON", "Jan de Vries")
        assert conf_jan_de_vries == pytest.approx(0.70), (
            f"'Jan de Vries' should be 0.70 (Tier 2, no penalty), got {conf_jan_de_vries}"
        )

    def test_denylist_penalty_order(self):
        """Technical-term penalty applies AFTER tier adjustment and floor cap.

        Order of operations:
        1. Determine tier based on structure.
        2. Apply tier-specific confidence value.
        3. Presidio-score floor cap (no-op at 0.85).
        4. Graduated hint penalty (single 0.25 or multi 0.35).

        This ensures the penalty stacks correctly with tier adjustments.
        """
        plugin = PresidioPiiPlugin()

        # "Het IAM": Tier 3 (connector + 1 significant), 1 hit (iam)
        # -> 0.52 - 0.25 (single penalty) = 0.27
        conf = plugin._map_confidence(0.85, "PERSON", "Het IAM")
        assert conf == pytest.approx(0.27)

        # "Token Service": Tier 2 (2 significant), 2 hits (token + service)
        # -> 0.70 - 0.35 (multi penalty) = 0.35
        conf_token = plugin._map_confidence(0.85, "PERSON", "Token Service")
        assert conf_token == pytest.approx(0.35)

    def test_jan_lambda_edge_case(self):
        """Real person with technical term surname: 'Jan Lambda'.

        This is a legitimate person name where "Lambda" happens to be a
        technical term. The penalty approach ensures it remains visible at
        reduced confidence (~0.45) for human review, rather than being
        silently suppressed.

        Tier 2 (2 significant words): 0.70 - 0.25 (technical term penalty) = 0.45
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan Lambda")
        assert conf == pytest.approx(0.45), (
            f"'Jan Lambda' should be 0.45 (Tier 2 0.70 - 0.25 penalty), got {conf}"
        )
        # Still visible (> 0.0), appropriately signaled as uncertain (< 0.6 LOW)
        assert 0.0 < conf < 0.6

    def test_multiple_penalty_words(self):
        """Multiple technical terms in one name apply the multi-hit penalty once.

        'API Token Manager' contains 3 distinct technical-term hits
        (api, token, manager).  Under the graduated penalty model, two or
        more hits fires a single ``hint_penalty_multiple`` (0.35 default),
        not one single-hit penalty per term and not a third-tier penalty.

        Structure: 3 significant words -> Tier 2 (0.70)
        Penalty: -0.35 (multi-hit, applied once)
        Result: 0.35
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "API Token Manager")
        assert conf == pytest.approx(0.35), (
            f"'API Token Manager' should be 0.35 (Tier 2 0.70 - 0.35 multi-hit), got {conf}"
        )

    def test_penalty_terms_case_insensitive(self):
        """Technical term penalty is case-insensitive.

        'Jan LAMBDA' should get the same penalty as 'Jan lambda' or 'Jan Lambda'.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(0.85, "PERSON", "Jan LAMBDA")
        assert conf == pytest.approx(0.45), (
            f"'Jan LAMBDA' should be 0.45 (case-insensitive match), got {conf}"
        )

    def test_context_boost_plus_penalty(self):
        """Context boost and hint penalty stack correctly.

        'Employee: Token Manager' has:
        - Context keyword "Employee:" -> Tier 1 (0.85)
        - Two distinct hint hits ("token", "manager") -> multi-hit penalty -0.35
        - Result: 0.50 (LOW trust — two-hit evidence overrides context boost)

        This verifies that context boost does not prevent penalty application.
        The match has two technical terms, so the graduated penalty treats it
        as stronger false-positive evidence than a single-hit match would.
        """
        plugin = PresidioPiiPlugin()
        conf = plugin._map_confidence(
            0.85, "PERSON", "Token Manager", line="Employee: Token Manager"
        )
        assert conf == pytest.approx(0.50), (
            f"'Employee: Token Manager' should be 0.50 (Tier 1 0.85 - 0.35 multi-hit), got {conf}"
        )


class TestGraduatedHintPenalty:
    """Tests for the graduated false-positive hint penalty.

    Replaces the hardcoded ``_TECHNICAL_TERMS`` flat -0.25 penalty with a
    graduated model:
      0 hits  -> no penalty
      1 hit   -> ``_hint_penalty_single``   (default 0.25)
      >=2 hits -> ``_hint_penalty_multiple`` (default 0.35)

    Entries are tuples of lowercased words.  Multi-word entries
    (``("fictitious", "holdings")``) require every word to be present in the
    matched text's word set (AND semantics) but still count as a single hit
    regardless of length.
    """

    @staticmethod
    def _with_hints(plugin, technical=None, hints=None, excl_tt=None, excl_fph=None):
        """Shortcut to configure a plugin's hint sets from a test."""
        config: dict = {}
        if technical is not None:
            config["technical_terms"] = technical
        if hints is not None:
            config["false_positive_hints"] = hints
        if excl_tt is not None:
            config["technical_terms_exclude"] = excl_tt
        if excl_fph is not None:
            config["false_positive_hints_exclude"] = excl_fph
        plugin.configure(config)

    # --- Hit counting -------------------------------------------------

    def test_zero_hits_no_penalty(self):
        """A match with no hint-list entries gets no penalty."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["foo", "bar"])
        # "Jan de Vries" has no words in {"foo", "bar"}.
        conf = plugin._map_confidence(0.85, "PERSON", "Jan de Vries")
        assert conf == pytest.approx(0.70)

    def test_one_hit_single_penalty(self):
        """Exactly one matching hint entry subtracts ``hint_penalty_single``."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["lambda"])
        # "Jan Lambda" -> Tier 2 (0.70) - 0.25 = 0.45
        conf = plugin._map_confidence(0.85, "PERSON", "Jan Lambda")
        assert conf == pytest.approx(0.45)

    def test_two_hits_multiple_penalty(self):
        """Two distinct single-word entries both matching fires the multiple penalty."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["token", "manager"])
        # "Token Manager" -> Tier 2 (0.70) - 0.35 = 0.35
        conf = plugin._map_confidence(0.85, "PERSON", "Token Manager")
        assert conf == pytest.approx(0.35)

    def test_three_or_more_hits_same_as_two(self):
        """Three or more hits still apply the multi penalty once, not a third tier."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["api", "token", "manager"])
        # "API Token Manager" -> 3 hits -> -0.35 (not -0.75)
        conf = plugin._map_confidence(0.85, "PERSON", "API Token Manager")
        assert conf == pytest.approx(0.35)
        # Four hits behave the same as two or three.
        self._with_hints(plugin, technical=["api", "token", "manager", "service"])
        conf_four = plugin._map_confidence(0.85, "PERSON", "API Token Manager Service")
        # Tier 2 base 0.70 - 0.35 = 0.35
        assert conf_four == pytest.approx(0.35)

    # --- Multi-word entries -------------------------------------------

    def test_multiword_entry_requires_all_words(self):
        """Multi-word entry fires only when every word is present (AND semantics)."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["fictitious holdings"])

        # Both words present -> 1 hit -> single penalty.
        conf_both = plugin._map_confidence(0.85, "PERSON", "Fictitious Holdings")
        assert conf_both == pytest.approx(0.70 - 0.25)

        # Only one word present -> 0 hits -> no penalty.
        conf_one = plugin._map_confidence(0.85, "PERSON", "Fictitious Other")
        assert conf_one == pytest.approx(0.70)  # Tier 2 unchanged

    def test_multiword_entry_counts_as_one_hit(self):
        """A single multi-word entry counts as one hit, not one per word."""
        plugin = PresidioPiiPlugin()
        # Only the multi-word entry is configured; neither "fictitious" nor
        # "holdings" exists as a standalone entry.
        self._with_hints(plugin, technical=["fictitious holdings"])
        conf = plugin._map_confidence(0.85, "PERSON", "Fictitious Holdings")
        # Tier 2 (2 significant) - 0.25 (single-hit, NOT -0.35 multi)
        assert conf == pytest.approx(0.70 - 0.25)

    # --- Matching semantics -------------------------------------------

    def test_case_insensitive_match(self):
        """Match is case-insensitive via lowercasing on both sides."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["cloud"])
        # Title-cased "Cloud" in the match.
        conf = plugin._map_confidence(0.85, "PERSON", "Jan Cloud")
        assert conf == pytest.approx(0.70 - 0.25)

    def test_substring_does_not_match(self):
        """Entries match whole words only — ``cloud`` does NOT match ``CloudFormation``."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["cloud"])
        # "CloudFormation" lowercased split = {"cloudformation"} — no "cloud".
        conf = plugin._map_confidence(0.85, "PERSON", "Jan CloudFormation")
        assert conf == pytest.approx(0.70)  # Tier 2, no penalty

    def test_duplicate_words_count_once(self):
        """Duplicate words in the match collapse — ``Cloud Cloud Foundation`` -> 1 hit."""
        plugin = PresidioPiiPlugin()
        self._with_hints(plugin, technical=["cloud"])
        # 3 words -> Tier 2 base 0.70; 1 hit despite the duplicate "Cloud".
        conf = plugin._map_confidence(0.85, "PERSON", "Cloud Cloud Foundation")
        assert conf == pytest.approx(0.70 - 0.25)

    # --- Exclude lists ------------------------------------------------

    def test_exclude_removes_entry_from_effective_set(self):
        """``technical_terms_exclude`` removes shipped entries from the effective set."""
        plugin = PresidioPiiPlugin()
        # Exclude "lambda" from the default shipped list.
        self._with_hints(plugin, excl_tt=["lambda"])
        # "Jan Lambda" should now incur no penalty for "lambda".
        conf = plugin._map_confidence(0.85, "PERSON", "Jan Lambda")
        assert conf == pytest.approx(0.70)

    def test_exclude_from_custom_fph(self):
        """``false_positive_hints_exclude`` removes hints-layer entries."""
        plugin = PresidioPiiPlugin()
        self._with_hints(
            plugin,
            technical=[],  # clear shipped defaults so only fph is considered
            hints=["contoso", "acme"],
            excl_fph=["acme"],
        )
        # "Contoso Acme" — only "contoso" fires (acme excluded) -> single penalty.
        conf = plugin._map_confidence(0.85, "PERSON", "Contoso Acme")
        assert conf == pytest.approx(0.70 - 0.25)

    # --- Penalty values are configurable ------------------------------

    def test_hint_penalty_single_read_from_config(self):
        """Configured ``hint_penalty_single`` overrides the default."""
        plugin = PresidioPiiPlugin()
        plugin.configure(
            {
                "technical_terms": ["lambda"],
                "hint_penalty_single": 0.10,
            }
        )
        # Tier 2 (0.70) - 0.10 = 0.60
        conf = plugin._map_confidence(0.85, "PERSON", "Jan Lambda")
        assert conf == pytest.approx(0.60)

    def test_hint_penalty_multiple_read_from_config(self):
        """Configured ``hint_penalty_multiple`` overrides the default."""
        plugin = PresidioPiiPlugin()
        plugin.configure(
            {
                "technical_terms": ["token", "manager"],
                "hint_penalty_multiple": 0.50,
            }
        )
        # Tier 2 (0.70) - 0.50 = 0.20
        conf = plugin._map_confidence(0.85, "PERSON", "Token Manager")
        assert conf == pytest.approx(0.20)


class TestCoOccurrenceAppliedFlag:
    """Tests that ``metadata['co_occurrence_applied']`` is set correctly.

    The flag signals "context keyword already counted as primary evidence"
    to the downstream ``context_adjustment`` pipeline.  It must be set on
    Tier 1 PERSON findings (the only tier that incorporates an on-line
    context keyword) and NOT on Tier 2 / Tier 3 PERSON findings or on any
    LOCATION finding.
    """

    @staticmethod
    def _fake_result(
        *,
        entity_type: str,
        start: int,
        end: int,
        score: float = 0.85,
        recognizer: str = "test",
    ):
        """Build a minimal stand-in for a Presidio ``RecognizerResult``."""

        class _R:
            pass

        r = _R()
        r.entity_type = entity_type
        r.start = start
        r.end = end
        r.score = score
        r.recognition_metadata = {"recognizer_name": recognizer}
        return r

    def test_tier1_person_sets_flag(self):
        """A Tier 1 PERSON (context-confirmed) sets ``co_occurrence_applied=True``."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        text = "Patient: Jan de Vries was seen today\n"
        start = text.index("Jan de Vries")
        result = self._fake_result(entity_type="PERSON", start=start, end=start + 12)
        finding = plugin._make_finding(result, "file.txt", text, line_index(text))
        assert finding is not None
        assert finding.metadata.get("co_occurrence_applied") is True

    def test_tier2_person_does_not_set_flag(self):
        """A Tier 2 PERSON (structural only, no context) omits the flag."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        text = "Contact details for Jan de Vries on file\n"
        start = text.index("Jan de Vries")
        result = self._fake_result(entity_type="PERSON", start=start, end=start + 12)
        finding = plugin._make_finding(result, "file.txt", text, line_index(text))
        assert finding is not None
        assert "co_occurrence_applied" not in finding.metadata

    def test_tier3_person_does_not_set_flag(self):
        """A Tier 3 PERSON (connector + 1 significant word) omits the flag."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        text = "About Van Halen and the band\n"
        start = text.index("Van Halen")
        result = self._fake_result(entity_type="PERSON", start=start, end=start + 9)
        finding = plugin._make_finding(result, "file.txt", text, line_index(text))
        assert finding is not None
        assert "co_occurrence_applied" not in finding.metadata

    def test_location_never_sets_flag(self):
        """LOCATION findings never set ``co_occurrence_applied``."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        # Use a long-enough, multi-word, non-config location to survive
        # validation.
        text = "Our office in New York is nice\n"
        start = text.index("New York")
        result = self._fake_result(entity_type="LOCATION", start=start, end=start + 8)
        finding = plugin._make_finding(result, "file.txt", text, line_index(text))
        # LOCATION confidence via legacy discount model; may or may not pass
        # the 0.05 floor.  We only care: if a finding is produced, it has no
        # co_occurrence_applied flag.
        if finding is not None:
            assert "co_occurrence_applied" not in finding.metadata


class TestNameValidation:
    """Direct tests of PresidioPiiPlugin._validate_person_name().

    This is a pure string validation method with no NER dependency.
    It checks whether a PERSON entity match looks like a plausible Western
    person name.  Tests are grouped by validation rule.

    All names used here are synthetic / fictional.
    """

    # --- True positives: plausible names that MUST pass ---

    def test_dutch_full_name(self):
        """'Jan de Vries' — first name + tussenvoegsel + surname."""
        assert PresidioPiiPlugin._validate_person_name("Jan de Vries") is True

    def test_dutch_name_van_den(self):
        """'Pieter van den Broek' — multiple tussenvoegsels."""
        assert PresidioPiiPlugin._validate_person_name("Pieter van den Broek") is True

    def test_dutch_surname_only_de_vries(self):
        """'De Vries' — connector + capitalized surname. Passes: 'De' is a connector,
        'Vries' is a significant capitalized word."""
        assert PresidioPiiPlugin._validate_person_name("De Vries") is True

    def test_dutch_surname_only_van_halen(self):
        """'Van Halen' — connector + capitalized word."""
        assert PresidioPiiPlugin._validate_person_name("Van Halen") is True

    def test_german_name(self):
        """'Klaus Mueller' — standard German name."""
        assert PresidioPiiPlugin._validate_person_name("Klaus Mueller") is True

    def test_german_name_von(self):
        """'Anna von Trapp' — German particle 'von'."""
        assert PresidioPiiPlugin._validate_person_name("Anna von Trapp") is True

    def test_english_name(self):
        """'John Smith' — standard English name."""
        assert PresidioPiiPlugin._validate_person_name("John Smith") is True

    def test_scandinavian_name(self):
        """'Lars Joergensen' — Scandinavian name."""
        assert PresidioPiiPlugin._validate_person_name("Lars Joergensen") is True

    def test_single_word_capitalized(self):
        """'Mueller' — single capitalized word. Passes (confidence handled by penalty)."""
        assert PresidioPiiPlugin._validate_person_name("Mueller") is True

    def test_single_word_all_caps(self):
        """'MUELLER' — all caps single word. Passes."""
        assert PresidioPiiPlugin._validate_person_name("MUELLER") is True

    def test_three_word_name(self):
        """'Maria Elena Rodriguez' — three significant words, all capitalized."""
        assert PresidioPiiPlugin._validate_person_name("Maria Elena Rodriguez") is True

    def test_name_with_af_particle(self):
        """'Erik af Lindberg' — Nordic 'af' particle."""
        assert PresidioPiiPlugin._validate_person_name("Erik af Lindberg") is True

    def test_name_with_av_particle(self):
        """'Sven av Nordhagen' — Nordic 'av' particle."""
        assert PresidioPiiPlugin._validate_person_name("Sven av Nordhagen") is True

    def test_name_with_italian_particle(self):
        """'Marco di Rossi' — Italian 'di' particle."""
        assert PresidioPiiPlugin._validate_person_name("Marco di Rossi") is True

    def test_name_with_french_particle(self):
        """'Pierre le Blanc' — French 'le' particle."""
        assert PresidioPiiPlugin._validate_person_name("Pierre le Blanc") is True

    def test_single_first_name(self):
        """'Jan' — single token passes validation (penalty handles confidence)."""
        assert PresidioPiiPlugin._validate_person_name("Jan") is True

    # --- False positives: non-name text that MUST be rejected ---

    # Dutch sentence fragments — rejected because not all significant words
    # are capitalized (Title Case rule).  The first word may be capitalized
    # due to sentence position, but the remaining words are lowercase.

    def test_rejects_je_toegangsverzoek(self):
        """'Je toegangsverzoek' — 'your access request'.
        significant = ['Je', 'toegangsverzoek'], 'toegangsverzoek' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Je toegangsverzoek") is False

    def test_rejects_een_nieuwe(self):
        """'een nieuwe' — 'a new one'. Both significant words lowercase."""
        assert PresidioPiiPlugin._validate_person_name("een nieuwe") is False

    def test_rejects_waar_is(self):
        """'Waar is' — 'where is'. 'is' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Waar is") is False

    def test_rejects_zijn_rechten(self):
        """'zijn rechten' — 'his rights'. Both lowercase."""
        assert PresidioPiiPlugin._validate_person_name("zijn rechten") is False

    def test_rejects_heeft_toegang(self):
        """'heeft toegang' — 'has access'. Both lowercase."""
        assert PresidioPiiPlugin._validate_person_name("heeft toegang") is False

    def test_rejects_bedankt_voor(self):
        """'Bedankt voor' — 'thanks for'. 'voor' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Bedankt voor") is False

    def test_rejects_voor_meer(self):
        """'voor meer' — 'for more'. Both lowercase."""
        assert PresidioPiiPlugin._validate_person_name("voor meer") is False

    def test_rejects_ga_naar(self):
        """'Ga naar' — 'go to'. 'naar' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Ga naar") is False

    def test_rejects_welkom_bij(self):
        """'Welkom bij' — 'welcome at'. 'bij' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Welkom bij") is False

    def test_rejects_het_systeem(self):
        """'het systeem' — 'the system'. 'het' is a connector, so
        significant = ['systeem']. 'systeem' is lowercase in a multi-word
        match. Rejected by Title Case rule."""
        assert PresidioPiiPlugin._validate_person_name("het systeem") is False

    # English sentence fragments
    def test_rejects_the_system(self):
        """'The system' — 'system' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("The system") is False

    def test_rejects_is_required(self):
        """'is required' — both lowercase."""
        assert PresidioPiiPlugin._validate_person_name("is required") is False

    # German text
    def test_rejects_der_benutzer(self):
        """'der Benutzer' — 'der' is in _CONNECTORS, so significant = ['Benutzer'].
        Single significant word, capitalized. Passes. This is fine — the
        single-name penalty in _map_confidence handles the confidence reduction."""
        assert PresidioPiiPlugin._validate_person_name("der Benutzer") is True

    def test_rejects_die_ist(self):
        """'die ist' — 'die' is NOT in _CONNECTORS, so significant = ['die', 'ist'].
        Both lowercase. Rejected by Title Case rule."""
        assert PresidioPiiPlugin._validate_person_name("die ist") is False

    def test_rejects_bitte_danke(self):
        """'bitte danke' — both lowercase. Rejected by Title Case rule."""
        assert PresidioPiiPlugin._validate_person_name("bitte danke") is False

    # Title Case rule catches phrases in ANY language without a stoplist.
    # These demonstrate the language-agnostic nature of the rule.

    def test_rejects_spanish_su_solicitud(self):
        """'Su solicitud' — Spanish 'your request'. 'solicitud' is lowercase.
        This would require a Spanish stoplist under the old approach."""
        assert PresidioPiiPlugin._validate_person_name("Su solicitud") is False

    def test_rejects_portuguese_seu_pedido(self):
        """'Seu pedido' — Portuguese 'your order'. 'pedido' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Seu pedido") is False

    def test_rejects_italian_il_sistema(self):
        """'Il sistema' — Italian 'the system'. 'sistema' is lowercase."""
        assert PresidioPiiPlugin._validate_person_name("Il sistema") is False

    def test_rejects_french_le_systeme(self):
        """'Le systeme' — 'le' is in _CONNECTORS, significant = ['systeme'].
        Single significant word, lowercase. Multi-word match, so Title Case
        rule applies: 'systeme' not capitalized. Rejected."""
        assert PresidioPiiPlugin._validate_person_name("Le systeme") is False

    def test_all_caps_name_passes(self):
        """'JAN DE VRIES' — significant = ['JAN', 'VRIES'], both uppercase.
        Passes. ALL CAPS text where the name is genuinely all-caps."""
        assert PresidioPiiPlugin._validate_person_name("JAN DE VRIES") is True

    def test_all_caps_two_word_name(self):
        """'JOHN SMITH' — both significant words uppercase. Passes."""
        assert PresidioPiiPlugin._validate_person_name("JOHN SMITH") is True

    # Structural rejections
    def test_rejects_empty_string(self):
        """Empty string must be rejected."""
        assert PresidioPiiPlugin._validate_person_name("") is False

    def test_rejects_whitespace_only(self):
        """Whitespace-only must be rejected."""
        assert PresidioPiiPlugin._validate_person_name("   ") is False

    def test_rejects_all_connectors(self):
        """'van de' — only connectors, no significant words."""
        assert PresidioPiiPlugin._validate_person_name("van de") is False

    def test_rejects_all_connectors_three(self):
        """'van de der' — only connectors."""
        assert PresidioPiiPlugin._validate_person_name("van de der") is False

    def test_rejects_alphanumeric_codes(self):
        """Codes like IGA001, GEN001, JML008 are not person names."""
        assert PresidioPiiPlugin._validate_person_name("IGA001") is False
        assert PresidioPiiPlugin._validate_person_name("GEN001 some description") is False
        assert PresidioPiiPlugin._validate_person_name("JML008") is False

    def test_rejects_long_word(self):
        """A word exceeding 20 characters is not a name component."""
        # 20 chars -- at the limit, still passes
        assert PresidioPiiPlugin._validate_person_name("Configuratiebestandx") is True
        # 21 chars -- exceeds limit, rejected
        assert PresidioPiiPlugin._validate_person_name("Configuratiebestandxx") is False

    def test_rejects_all_lowercase_multi_word(self):
        """'rechten verwijderd' — multi-word, no capitalized significant words."""
        assert PresidioPiiPlugin._validate_person_name("rechten verwijderd") is False

    def test_rejects_all_lowercase_three_words(self):
        """'zijn rechten verwijderd' — all significant words lowercase."""
        assert PresidioPiiPlugin._validate_person_name("zijn rechten verwijderd") is False

    # Edge cases
    def test_connector_followed_by_capitalized_passes(self):
        """'van Gogh' — connector + capitalized.  Legitimate name."""
        assert PresidioPiiPlugin._validate_person_name("van Gogh") is True

    def test_connector_followed_by_lowercase_fails(self):
        """'van gogh' — connector + lowercase. Multi-word, no capitalized significant."""
        assert PresidioPiiPlugin._validate_person_name("van gogh") is False

    def test_mixed_caps_and_connector(self):
        """'Jan van der Berg' — typical Dutch name with multiple tussenvoegsels."""
        assert PresidioPiiPlugin._validate_person_name("Jan van der Berg") is True

    def test_single_lowercase_word(self):
        """'jan' — single lowercase word. Single-word match skips the Title
        Case check.  Passes validation; the single-name penalty in
        _map_confidence handles the confidence reduction."""
        assert PresidioPiiPlugin._validate_person_name("jan") is True

    def test_t_connector(self):
        """\"'t Hart\" — Dutch name with apostrophe connector."""
        assert PresidioPiiPlugin._validate_person_name("'t Hart") is True

    def test_name_with_hyphen_in_word(self):
        """'Anna-Maria Schmidt' — hyphenated first name, each treated as one token."""
        assert PresidioPiiPlugin._validate_person_name("Anna-Maria Schmidt") is True

    def test_mixed_case_rejected(self):
        """'Schmidt zijn' — significant = ['Schmidt', 'zijn']. 'zijn' is
        lowercase, so the Title Case rule rejects it. This is correct:
        'Schmidt zijn' means 'Schmidt's' in Dutch, not a person name."""
        assert PresidioPiiPlugin._validate_person_name("Schmidt zijn") is False


class TestLocationValidation:
    """Direct tests of PresidioPiiPlugin._validate_location().

    This is a pure string validation method with no NER dependency.
    It checks whether a LOCATION entity is plausible PII rather than
    infrastructure/config data.

    All locations used here are synthetic / fictional contexts.
    """

    # --- True positives: plausible PII locations that MUST pass ---

    def test_city_name_passes(self):
        """'Amsterdam' in prose context — plausible location PII."""
        result = PresidioPiiPlugin._validate_location("Amsterdam", "Patient lives in Amsterdam")
        assert result is True

    def test_country_name_passes(self):
        """'Netherlands' — country name in prose."""
        assert PresidioPiiPlugin._validate_location("Netherlands", "Based in Netherlands") is True

    def test_multi_word_location_passes(self):
        """'New York' — multi-word location in prose."""
        assert PresidioPiiPlugin._validate_location("New York", "Office in New York") is True

    def test_german_city_passes(self):
        """'Berlin' — city name in natural context."""
        result = PresidioPiiPlugin._validate_location("Berlin", "Headquarters in Berlin, Germany")
        assert result is True

    # --- False positives: config/infra values that MUST be rejected ---

    def test_rejects_timezone_europe_amsterdam(self):
        """'Europe/Amsterdam' — IANA timezone identifier, not PII."""
        result = PresidioPiiPlugin._validate_location(
            "Europe/Amsterdam", 'timezone = "Europe/Amsterdam"'
        )
        assert result is False

    def test_rejects_timezone_america_new_york(self):
        """'America/New_York' — IANA timezone identifier."""
        result = PresidioPiiPlugin._validate_location("America/New_York", 'TZ="America/New_York"')
        assert result is False

    def test_rejects_timezone_with_slash(self):
        """Any match containing '/' is treated as a timezone path."""
        assert PresidioPiiPlugin._validate_location("US/Eastern", "TZ=US/Eastern") is False

    def test_rejects_alphanumeric_code_jml008(self):
        """'JML008' — alphanumeric code, not a location."""
        assert PresidioPiiPlugin._validate_location("JML008", "code = JML008") is False

    def test_rejects_alphanumeric_code_ams01(self):
        """'AMS01' — data center code, not a location."""
        assert PresidioPiiPlugin._validate_location("AMS01", "datacenter: AMS01") is False

    def test_rejects_aws_region_style(self):
        """'US-EAST-1' contains digits mixed with uppercase — rejected."""
        # Note: the hyphenated form with uppercase and digits
        assert PresidioPiiPlugin._validate_location("US-EAST-1", "region: US-EAST-1") is False

    def test_rejects_short_country_code_us(self):
        """'US' — 2-char country code, too ambiguous."""
        assert PresidioPiiPlugin._validate_location("US", "country = US") is False

    def test_rejects_short_country_code_nl(self):
        """'NL' — 2-char country code."""
        assert PresidioPiiPlugin._validate_location("NL", "locale: NL") is False

    def test_rejects_single_char(self):
        """'A' — single character, not meaningful."""
        assert PresidioPiiPlugin._validate_location("A", "region A") is False

    def test_rejects_empty_string(self):
        """Empty string must be rejected."""
        assert PresidioPiiPlugin._validate_location("", "some line") is False

    def test_rejects_whitespace_only(self):
        """Whitespace-only must be rejected (stripped to < 3 chars)."""
        assert PresidioPiiPlugin._validate_location("  ", "some line") is False

    # --- Infrastructure context on the line ---

    def test_rejects_timezone_context(self):
        """City name in timezone= context — config, not PII."""
        assert PresidioPiiPlugin._validate_location("Amsterdam", 'timezone = "Amsterdam"') is False

    def test_rejects_tz_context(self):
        """City name in TZ= context."""
        assert PresidioPiiPlugin._validate_location("Amsterdam", "TZ=Amsterdam") is False

    def test_rejects_region_context(self):
        """Location in region= context — cloud config."""
        assert PresidioPiiPlugin._validate_location("Frankfurt", 'region = "Frankfurt"') is False

    def test_rejects_locale_context(self):
        """Location in locale= context."""
        assert PresidioPiiPlugin._validate_location("Amsterdam", 'locale = "Amsterdam"') is False

    def test_rejects_aws_region_env_var(self):
        """AWS_REGION environment variable context."""
        assert PresidioPiiPlugin._validate_location("Frankfurt", "AWS_REGION=Frankfurt") is False

    def test_rejects_aws_default_region(self):
        """AWS_DEFAULT_REGION context."""
        assert (
            PresidioPiiPlugin._validate_location("Ireland", "AWS_DEFAULT_REGION=Ireland") is False
        )

    def test_rejects_timezone_env_var(self):
        """TIMEZONE environment variable."""
        assert PresidioPiiPlugin._validate_location("Amsterdam", "TIMEZONE=Amsterdam") is False

    def test_rejects_availability_zone_context(self):
        """Cloud availability zone context."""
        assert (
            PresidioPiiPlugin._validate_location("Frankfurt", 'availability_zone = "Frankfurt"')
            is False
        )

    def test_rejects_data_center_context(self):
        """Data center context."""
        assert (
            PresidioPiiPlugin._validate_location("Amsterdam", 'data_center = "Amsterdam"') is False
        )

    def test_rejects_location_equals_context(self):
        """Azure-style location = context."""
        assert (
            PresidioPiiPlugin._validate_location("westeurope", 'location = "westeurope"') is False
        )

    # --- Edge cases ---

    def test_three_char_code_passes_if_no_digits(self):
        """'NYC' — 3 uppercase chars, no digits. Passes structural checks.
        (Single-word penalty in _map_confidence will reduce confidence.)"""
        assert PresidioPiiPlugin._validate_location("NYC", "Office in NYC") is True

    def test_city_in_prose_not_in_config_context(self):
        """'Amsterdam' in natural prose — no config keywords on the line."""
        assert (
            PresidioPiiPlugin._validate_location("Amsterdam", "The patient was born in Amsterdam.")
            is True
        )

    # --- Infrastructure context: additional regex subpatterns ---

    def test_rejects_time_zone_underscore_context(self):
        """'Amsterdam' in time_zone= context — config, not PII."""
        assert (
            PresidioPiiPlugin._validate_location("Amsterdam", 'time_zone = "Amsterdam"') is False
        )

    def test_rejects_time_hyphen_zone_context(self):
        """'Amsterdam' in time-zone= context — variant of timezone pattern."""
        assert (
            PresidioPiiPlugin._validate_location("Amsterdam", 'time-zone = "Amsterdam"') is False
        )

    def test_rejects_timezone_no_separator_context(self):
        """'Amsterdam' where 'timezone' appears without = but as a keyword on the line."""
        assert PresidioPiiPlugin._validate_location("Amsterdam", "timezone Amsterdam") is False

    # --- Alphanumeric code edge cases ---

    def test_lowercase_with_digits_passes(self):
        """'abc123' — lowercase letters + digits, no uppercase. The alphanum code
        regex requires both uppercase AND digits. Lowercase-only codes pass.
        (These would likely fail the NER model, but _validate_location allows them.)"""
        assert PresidioPiiPlugin._validate_location("abc123", "location abc123") is True

    def test_rejects_mixed_case_with_digits(self):
        """'Eu2West' — uppercase + digits mixed. Rejected by alphanum code regex."""
        assert PresidioPiiPlugin._validate_location("Eu2West", "zone: Eu2West") is False

    def test_digits_only_passes(self):
        """'12345' — digits only, no uppercase letter. Passes alphanum check.
        (Pure numeric strings don't match the alphanum code pattern.)"""
        assert PresidioPiiPlugin._validate_location("12345", "code 12345") is True

    def test_uppercase_only_no_digits_passes(self):
        """'EMEA' — all uppercase, no digits. Not an alphanum code."""
        assert PresidioPiiPlugin._validate_location("EMEA", "Office in EMEA region") is True

    # --- Slash in match text (timezone path) edge cases ---

    def test_rejects_any_slash_in_match(self):
        """'Pacific/Auckland' — slash indicates timezone regardless of line context."""
        result = PresidioPiiPlugin._validate_location(
            "Pacific/Auckland", "The city is Pacific/Auckland"
        )
        assert result is False

    # --- Whitespace handling ---

    def test_whitespace_stripped_before_length_check(self):
        """' US ' — stripped to 'US' (2 chars), rejected as too short."""
        assert PresidioPiiPlugin._validate_location(" US ", "country = US") is False

    def test_whitespace_stripped_three_char_passes(self):
        """' NYC ' — stripped to 'NYC' (3 chars), passes length check."""
        assert PresidioPiiPlugin._validate_location(" NYC ", "Office in NYC") is True


class TestNameContext:
    """Direct tests of PresidioPiiPlugin._has_name_context().

    This method checks whether a line contains a keyword that indicates a
    person-name field — used to promote PERSON entities to Tier 1 confidence.

    Tests are grouped by language and pattern type.
    """

    # --- English field labels (keyword + colon/equals) ---

    def test_patient_colon(self):
        assert PresidioPiiPlugin._has_name_context("Patient: Jan de Vries") is True

    def test_name_colon(self):
        assert PresidioPiiPlugin._has_name_context("Name: Klaus Mueller") is True

    def test_author_equals(self):
        assert PresidioPiiPlugin._has_name_context("author = Jan de Vries") is True

    def test_contact_colon(self):
        assert PresidioPiiPlugin._has_name_context("Contact: Jan de Vries") is True

    def test_employee_colon(self):
        assert PresidioPiiPlugin._has_name_context("Employee: Klaus Mueller") is True

    def test_owner_colon(self):
        assert PresidioPiiPlugin._has_name_context("Owner: Jan de Vries") is True

    def test_creator_colon(self):
        assert PresidioPiiPlugin._has_name_context("creator: Jan de Vries") is True

    def test_user_colon(self):
        assert PresidioPiiPlugin._has_name_context("User: Jan de Vries") is True

    def test_requestor_colon(self):
        assert PresidioPiiPlugin._has_name_context("requestor: Jan de Vries") is True

    def test_reporter_colon(self):
        assert PresidioPiiPlugin._has_name_context("Reporter: Jan de Vries") is True

    # --- English attribution phrases (verb + by/to) ---

    def test_submitted_by(self):
        assert PresidioPiiPlugin._has_name_context("Submitted by Jan de Vries") is True

    def test_created_by(self):
        assert PresidioPiiPlugin._has_name_context("Created by Klaus Mueller") is True

    def test_assigned_to(self):
        assert PresidioPiiPlugin._has_name_context("Assigned to Jan de Vries") is True

    def test_reviewed_by(self):
        assert PresidioPiiPlugin._has_name_context("Reviewed by Jan de Vries") is True

    def test_approved_by(self):
        assert PresidioPiiPlugin._has_name_context("Approved by Klaus Mueller") is True

    def test_requested_by(self):
        assert PresidioPiiPlugin._has_name_context("Requested by Jan de Vries") is True

    def test_reported_by(self):
        assert PresidioPiiPlugin._has_name_context("Reported by Jan de Vries") is True

    def test_modified_by(self):
        assert PresidioPiiPlugin._has_name_context("Modified by Jan de Vries") is True

    def test_updated_by(self):
        assert PresidioPiiPlugin._has_name_context("Updated by Jan de Vries") is True

    def test_signed_by(self):
        assert PresidioPiiPlugin._has_name_context("Signed by Jan de Vries") is True

    # --- Dutch field labels ---

    def test_naam_colon(self):
        assert PresidioPiiPlugin._has_name_context("Naam: Jan de Vries") is True

    def test_medewerker_colon(self):
        assert PresidioPiiPlugin._has_name_context("Medewerker: Jan de Vries") is True

    def test_klant_colon(self):
        assert PresidioPiiPlugin._has_name_context("Klant: Jan de Vries") is True

    def test_contactpersoon_colon(self):
        assert PresidioPiiPlugin._has_name_context("Contactpersoon: Jan de Vries") is True

    def test_gebruiker_colon(self):
        assert PresidioPiiPlugin._has_name_context("Gebruiker: Jan de Vries") is True

    def test_aanvrager_colon(self):
        assert PresidioPiiPlugin._has_name_context("Aanvrager: Jan de Vries") is True

    def test_behandelaar_colon(self):
        assert PresidioPiiPlugin._has_name_context("Behandelaar: Jan de Vries") is True

    def test_verantwoordelijke_colon(self):
        assert PresidioPiiPlugin._has_name_context("Verantwoordelijke: Jan de Vries") is True

    # --- German field labels ---

    def test_mitarbeiter_colon(self):
        assert PresidioPiiPlugin._has_name_context("Mitarbeiter: Klaus Mueller") is True

    def test_ansprechpartner_colon(self):
        assert PresidioPiiPlugin._has_name_context("Ansprechpartner: Klaus Mueller") is True

    def test_kontakt_colon(self):
        assert PresidioPiiPlugin._has_name_context("Kontakt: Klaus Mueller") is True

    def test_bearbeiter_colon(self):
        assert PresidioPiiPlugin._has_name_context("Bearbeiter: Klaus Mueller") is True

    def test_sachbearbeiter_colon(self):
        assert PresidioPiiPlugin._has_name_context("Sachbearbeiter: Klaus Mueller") is True

    def test_antragsteller_colon(self):
        assert PresidioPiiPlugin._has_name_context("Antragsteller: Klaus Mueller") is True

    # --- Case insensitivity ---

    def test_case_insensitive_patient(self):
        assert PresidioPiiPlugin._has_name_context("PATIENT: Jan de Vries") is True

    def test_case_insensitive_naam(self):
        assert PresidioPiiPlugin._has_name_context("naam: Jan de Vries") is True

    def test_case_insensitive_submitted_by(self):
        assert PresidioPiiPlugin._has_name_context("submitted by Jan de Vries") is True

    # --- Negative cases: no context keyword ---

    def test_no_context_bare_name(self):
        """A line with just a name and no context keyword."""
        assert PresidioPiiPlugin._has_name_context("Jan de Vries submitted the report") is False

    def test_no_context_code_comment(self):
        """A comment without a context keyword."""
        assert PresidioPiiPlugin._has_name_context("# Fixed the bug for Jan de Vries") is False

    def test_no_context_empty_line(self):
        assert PresidioPiiPlugin._has_name_context("") is False

    def test_no_context_random_text(self):
        assert PresidioPiiPlugin._has_name_context("The weather is nice today") is False

    def test_keyword_without_colon_does_not_match(self):
        """'patient' without colon/equals should not trigger context match."""
        assert PresidioPiiPlugin._has_name_context("The patient was discharged") is False

    def test_name_without_context_in_assignment(self):
        """A variable assignment is not a name-context keyword."""
        assert PresidioPiiPlugin._has_name_context('name_str = "Jan de Vries"') is False

    # --- Edge cases ---

    def test_keyword_at_start_of_line(self):
        """Keyword at the very start of a line."""
        assert PresidioPiiPlugin._has_name_context("Name: Jan de Vries") is True

    def test_keyword_after_whitespace(self):
        """Keyword after leading whitespace."""
        assert PresidioPiiPlugin._has_name_context("  Patient: Jan de Vries") is True

    def test_keyword_with_equals_no_space(self):
        """'name=Jan de Vries' — no space before equals."""
        assert PresidioPiiPlugin._has_name_context("name=Jan de Vries") is True

    def test_submitted_by_with_extra_whitespace(self):
        """'Submitted  by' — multiple spaces between words."""
        assert PresidioPiiPlugin._has_name_context("Submitted  by Jan de Vries") is True


# ---------------------------------------------------------------------------
# Name recovery: the names inside a PERSON entity that fails validation
# SPEC: plugins-presidio-pii/name-recovery
# ---------------------------------------------------------------------------

# (entity text, expected run texts). Raw strings hold a written-out escape:
# a backslash followed by a letter, as it appears in the scanned file.
_RECOVERY_CASES: list[tuple[str, list[str]]] = [
    # markers and neighbouring text
    ("# Klaus von Braun", ["Klaus von Braun"]),
    ("-- Klaus Mueller", ["Klaus Mueller"]),
    ("// Klaus Mueller", ["Klaus Mueller"]),
    ("* Klaus Mueller", ["Klaus Mueller"]),
    ("- Klaus Mueller", ["Klaus Mueller"]),
    ("--Klaus Mueller", ["Klaus Mueller"]),
    ("#Klaus Mueller", ["Klaus Mueller"]),
    ("@Klaus Mueller", ["Klaus Mueller"]),
    ("/* Klaus von Braun */", ["Klaus von Braun"]),
    ("Klaus Mueller <klaus", ["Klaus Mueller"]),
    ("see Klaus Mueller.", ["Klaus Mueller"]),
    # code touching the name
    ('name="Jan de Vries"', ["Jan de Vries"]),
    ('get("Jan de Vries")', ["Jan de Vries"]),
    # digits and underscores
    ("Klaus Mueller Zq8R7x", ["Klaus Mueller"]),
    ("-A SEEN_PRS=", []),
    ("An RFC-2231-formatted", []),
    ("x Klaus-Peter2 Mueller Jansen", ["Mueller Jansen"]),
    ("Klaus_Mueller Jan Jansen", ["Jan Jansen"]),
    ("# Klaus Mueller Foo\u00b2", ["Klaus Mueller"]),
    ("2024-Klaus Mueller x", []),
    # initials
    ("Klaus H. Mueller <", ["Klaus H. Mueller"]),
    ("Klaus M. said", ["Klaus M."]),
    ("-- J.P. de Vries", ["J.P. de Vries"]),
    ("# J.R.R. Bakker", ["J.R.R. Bakker"]),
    ("# K.-H. Mueller", ["K.-H. Mueller"]),
    ("e.g. Klaus Mueller x", ["Klaus Mueller"]),
    ("e.g.Klaus Mueller x", ["Klaus Mueller"]),
    ("# J.de Vries", ["J.de Vries"]),
    ("J.P.de Vries <jp", ["J.P.de Vries"]),
    ("# Klaus M.Bakker", ["Klaus M.Bakker"]),
    ("# Klaus M., Jan J.", ["Klaus M.", "Jan J."]),
    ("# Bakker J.P., Mueller K.", ["Bakker J.P.", "Mueller K."]),
    ("# J.p. Bakker", []),
    ("# J.Bakker", []),
    ("# J.Bakker x", []),
    ("# J.\tBakker", ["J.\tBakker"]),
    ("self.P.Klaus Mueller", ["Klaus Mueller"]),
    # Markdown emphasis
    ("_Klaus Mueller_ (owner)", ["Klaus Mueller"]),
    ("__Klaus Mueller__ (owner)", ["Klaus Mueller"]),
    ("**Klaus Mueller** (owner)", ["Klaus Mueller"]),
    ("_Klaus Mu\u0308ller_ x", ["Klaus Mu\u0308ller"]),
    ("_Klaus Mueller_Foo", []),
    ("__init__ Klaus Mueller x", ["Klaus Mueller"]),
    # possessive
    ("# Jan de Vries's code", ["Jan de Vries"]),
    ("Jan de Vries\u2019s Code x", ["Jan de Vries"]),
    ("Klaus Mueller's code", ["Klaus Mueller"]),
    # written-out escapes
    (r'"line\nJan de Vries"', ["Jan de Vries"]),
    (r"line\nJan de Vries", ["Jan de Vries"]),
    (r"\nKlaus Mueller x", ["Klaus Mueller"]),
    (r"Klaus Mueller\nJan Jansen x", ["Klaus Mueller", "Jan Jansen"]),
    (r"Klaus Mueller\rJan Jansen x", ["Klaus Mueller", "Jan Jansen"]),
    (r"\tKlaus Mueller\t", ["Klaus Mueller"]),
    (r"Lars J\u00f8rgensen x", ["Lars J"]),
    (r"Sean O\u2019Brien x", ["Sean O"]),
    # word length
    ("Klaus Mueller Softwareentwicklungsabteilung", ["Klaus Mueller"]),
    ("Anna Mueller-Schwarzenberger x", []),
    ("# Klaus Abcdefghijklmnopqrst", ["Klaus Abcdefghijklmnopqrst"]),
    ("# Klaus Abcdefghijklmnopqrstu", []),
    # apostrophes
    ("Jan in 't Veld zei", ["Jan in 't Veld"]),
    ("O'Brien Smith said", ["O'Brien Smith"]),
    ("# Sean O'Brien wrote", ["Sean O'Brien"]),
    ("Sean O\u2019Brien wrote", ["Sean O\u2019Brien"]),
    ("u'Klaus Mueller'", ["Klaus Mueller"]),
    ("f'Klaus Mueller'", ["Klaus Mueller"]),
    ("rb'Klaus Mueller'", ["Klaus Mueller"]),
    ("u'Klaus von Braun'", ["Klaus von Braun"]),
    ("zei'Klaus Mueller'", ["Klaus Mueller"]),
    ("Klaus u'Jan Jansen'", ["Jan Jansen"]),
    ("# N'Klaus Mueller'", ["N'Klaus Mueller"]),
    ("-- Rosa Dell'Orto", ["Rosa Dell'Orto"]),
    ("Dall\u2019Oglio Rosa x", ["Dall\u2019Oglio Rosa"]),
    ("Pieter van \u2019t Hof x", []),
    # whitespace
    ("Klaus Mueller\treturn", ["Klaus Mueller"]),
    ("# Klaus\tMueller", ["Klaus\tMueller"]),
    ("# Klaus\u00a0Mueller", ["Klaus\u00a0Mueller"]),
    ("#  Klaus   von   Braun  ", ["Klaus   von   Braun"]),
    # line ends
    ("Klaus Mueller\nreturn result", ["Klaus Mueller"]),
    ("see below\nKlaus Mueller", ["Klaus Mueller"]),
    ("Klaus Mueller\nJan Jansen x", ["Klaus Mueller", "Jan Jansen"]),
    ("Klaus Mueller\r\nreturn result", ["Klaus Mueller"]),
    ("see below\r\nKlaus Mueller\r\n", ["Klaus Mueller"]),
    # punctuation between parts
    ("Mueller, Klaus x", []),
    ("# de Vries, Jan", ["de Vries"]),
    ("Mueller, Klaus Peter x", ["Klaus Peter"]),
    ("Klaus Mueller, Jan Jansen and", ["Klaus Mueller", "Jan Jansen"]),
    # connectors
    ("Jan de Vries van afdeling", ["Jan de Vries"]),
    ("van der Berg today", ["van der Berg"]),
    ("Jan aan de Stegge x", ["de Stegge"]),
    ("# van de", []),
    ("# De La", []),
    ("# Thu Le", ["Thu Le"]),
    ("# JAN IN 'T VELD", ["JAN IN 'T VELD"]),
    # no run
    ("klaus mueller", []),
    ("# Jan", []),
    ("Bedankt voor uw medewerking", []),
    # letters
    ("Bakker-de Groot is", ["Bakker-de Groot"]),
    ("# Klaus M\u00fcller", ["Klaus M\u00fcller"]),
    ("-- Klaus Mu\u0308ller", ["Klaus Mu\u0308ller"]),
    ("# Lars J\u00f8rgensen", ["Lars J\u00f8rgensen"]),
    # capitalised words that are not the name
    ("TODO Klaus Mueller", ["TODO Klaus Mueller"]),
    ("# Jan Lambda", ["Jan Lambda"]),
]


def _person(
    text: str, span: str | None = None, *, score: float = 0.85, **extra
) -> SimpleNamespace:
    """A hand-built recognizer result over *span* (default: all of *text*)."""
    start = text.index(span) if span is not None else 0
    fields = {
        "entity_type": "PERSON",
        "start": start,
        "end": start + len(span if span is not None else text),
        "score": score,
        "recognition_metadata": None,
    }
    return SimpleNamespace(**(fields | extra))


def _analyze(text: str, *results: SimpleNamespace) -> list:
    """Run ``_analyze_text`` with an analyzer that returns *results*, without a model."""
    plugin = PresidioPiiPlugin()
    plugin.configure({})
    plugin._analyzer = SimpleNamespace(analyze=lambda **_: list(results or [_person(text)]))
    return plugin._analyze_text(text, "notes.txt")


class TestNameRecoveryRule:
    """``_recover_name_spans``: entity text to the names inside it. No model.

    Each group of ``_RECOVERY_CASES`` guards against one mistake of a simpler rule:

    - markers: a list of known comment markers misses trailing and other text.
    - code touching the name: splitting on whitespace loses ``Jan`` in ``name="Jan``.
    - digits and underscores: a plain letter run cuts ``Zq`` or ``RFC`` out of a token.
    - initials: the period ends the run, so ``H.`` or ``J.P.`` cuts the name.
    - Markdown emphasis: ``_`` is a word character, so a word boundary misses ``_Klaus``.
    - possessive: ``'s`` stays in the name, or the run goes on into the next word.
    - written-out escapes: the letter of ``\n`` is glued to the first name.
    - word length: one long word voids the whole entity.
    - apostrophes: a string prefix is glued to the name, or a surname is split.
    - whitespace, line ends: the run crosses a line, or the text is rewritten.
    - punctuation between parts: ``Surname, Given`` is joined into one text.
    - connectors: a trailing ``van`` is kept, or a leading one is dropped.
    - letters: an ASCII or precomposed-only pattern cuts a name at an accent.
    """

    @pytest.mark.parametrize(("entity", "expected"), _RECOVERY_CASES)
    def test_runs(self, entity: str, expected: list[str]) -> None:
        spans = presidio_pii._recover_name_spans(entity, 0, len(entity))
        assert [entity[s:e] for s, e in spans] == expected

    def test_offsets_are_into_the_whole_text(self) -> None:
        text = "x = 1\n# Klaus Mueller and\nreviewed\nJan Jansen */\ny = 2\n"
        start = text.index("# Klaus")
        end = text.index("*/")
        spans = presidio_pii._recover_name_spans(text, start, end)
        names = ["Klaus Mueller", "Jan Jansen"]
        assert spans == [(text.index(n), text.index(n) + len(n)) for n in names]

    def test_text_outside_the_entity_is_not_considered(self) -> None:
        text = "# Pieter van 't Hof"
        end = text.index("t Hof")
        assert presidio_pii._recover_name_spans(text, 0, end) == []

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            pytest.param(
                "a.b." * 100_000 + "x9 Klaus Mueller", ["Klaus Mueller"], id="dotted-letters"
            ),
            pytest.param("A.-" * 133_000 + "9", [], id="initials-chain"),
            pytest.param("a'" * 200_000 + "9 Klaus Mueller", ["Klaus Mueller"], id="apostrophes"),
            pytest.param(
                "a\u2019" * 200_000 + "9 Klaus Mueller",
                ["Klaus Mueller"],
                id="typographic-apostrophes",
            ),
            pytest.param(
                "a" + "'a" * 200_000 + " Klaus Mueller x", ["Klaus Mueller"], id="one-long-word"
            ),
        ],
    )
    def test_long_crafted_input_stays_linear(self, text: str, expected: list[str]) -> None:
        """A chain of initials or apostrophes must not make each word start rescan the rest."""
        started = time.perf_counter()
        spans = presidio_pii._recover_name_spans(text, 0, len(text))
        elapsed = time.perf_counter() - started
        assert [text[s:e] for s, e in spans] == expected
        assert elapsed < 5


class TestRecoveredFindings:
    """Findings from a rejected PERSON entity, through ``_analyze_text``. No model."""

    @staticmethod
    def _spy(monkeypatch) -> list[tuple[int, int]]:
        """Record the entities sent to recovery."""
        calls: list[tuple[int, int]] = []
        original = presidio_pii._recover_name_spans

        def recording(text: str, start: int, end: int) -> list[tuple[int, int]]:
            calls.append((start, end))
            return original(text, start, end)

        monkeypatch.setattr(presidio_pii, "_recover_name_spans", recording)
        return calls

    @pytest.mark.parametrize(
        ("text", "match", "line_number", "confidence"),
        [
            ("# Klaus von Braun", "Klaus von Braun", 1, 0.70),
            ("Klaus Mueller\nreturn result", "Klaus Mueller", 1, 0.70),
            ("see below\nKlaus Mueller", "Klaus Mueller", 2, 0.70),
            ("# Author: Klaus von Braun", "Klaus von Braun", 1, 0.85),
            ('get("Jan de Vries")', "Jan de Vries", 1, 0.70),
            # The label counts on the line of the name only.
            ("# Author: see\nKlaus Mueller", "Klaus Mueller", 2, 0.70),
            ("see below\n# Author: Klaus Mueller", "Klaus Mueller", 2, 0.85),
            ("# de Vries", "de Vries", 1, 0.52),
            ("# de Vries, Jan", "de Vries", 1, 0.52),
            ("# Jan Lambda", "Jan Lambda", 1, 0.45),
        ],
    )
    def test_finding(self, text: str, match: str, line_number: int, confidence: float) -> None:
        (finding,) = _analyze(text)
        assert finding.rule_id == "person-name"
        assert finding.match == match
        assert finding.line_number == line_number
        assert finding.confidence == pytest.approx(confidence)

    def test_low_ner_score_caps_a_recovered_name(self) -> None:
        text = "# Klaus von Braun"
        (finding,) = _analyze(text, _person(text, score=0.4))
        assert finding.match == "Klaus von Braun"
        assert finding.confidence == pytest.approx(0.55)

    def test_label_outside_the_entity_on_the_same_line_counts(self) -> None:
        text = 'author = get("Jan de Vries")'
        (finding,) = _analyze(text, _person(text, 'get("Jan de Vries")'))
        assert finding.match == "Jan de Vries"
        assert finding.confidence == pytest.approx(0.85)

    @pytest.mark.parametrize(
        ("entity", "line_number"),
        [("# Klaus von Braun", 40), ("# see\n# Klaus von Braun", 41)],
    )
    def test_line_number_deep_in_a_file(self, entity: str, line_number: int) -> None:
        text = "x = 1\n" * 39 + entity + "\ny = 2\n"
        (finding,) = _analyze(text, _person(text, entity))
        assert finding.match == "Klaus von Braun"
        assert finding.line_number == line_number

    def test_label_is_searched_once_for_a_line(self, monkeypatch) -> None:
        """A minified file has thousands of names on one line."""
        pattern = presidio_pii._NAME_CONTEXT_RE
        searched: list[str] = []
        monkeypatch.setattr(
            presidio_pii,
            "_NAME_CONTEXT_RE",
            SimpleNamespace(search=lambda line: searched.append(line) or pattern.search(line)),
        )
        PresidioPiiPlugin._has_name_context.cache_clear()
        text = "x\n# Klaus Mueller, Jan Jansen, Jan de Vries\n"
        findings = _analyze(text, _person(text, text.strip()[2:]))
        assert [f.match for f in findings] == ["Klaus Mueller", "Jan Jansen", "Jan de Vries"]
        assert searched == ["# Klaus Mueller, Jan Jansen, Jan de Vries"]

    def test_name_in_a_later_chunk(self, monkeypatch) -> None:
        first, second = "# Jan Jansen xx\n", "# Klaus Mueller\n"
        monkeypatch.setattr(presidio_pii, "_SPACY_CHUNK_CHARS", len(first))
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        plugin._analyzer = SimpleNamespace(
            analyze=lambda text, **_: [_person(text, text.strip())] if text == second else []
        )
        (finding,) = plugin._analyze_text(first + second, "notes.txt")
        assert finding.match == "Klaus Mueller"
        assert finding.line_number == 2

    def test_two_names_give_two_findings(self) -> None:
        findings = _analyze("Klaus Mueller, Jan Jansen and")
        assert [f.match for f in findings] == ["Klaus Mueller", "Jan Jansen"]

    @pytest.mark.parametrize(
        "text",
        ["# Jan", "Bedankt voor uw medewerking", "# Mueller, Klaus", "An RFC-2231-formatted"],
    )
    def test_no_name_no_finding(self, text: str) -> None:
        assert _analyze(text) == []

    def test_passing_entity_is_not_narrowed(self, monkeypatch) -> None:
        calls = self._spy(monkeypatch)
        (finding,) = _analyze("REM Klaus Mueller")
        assert finding.match == "REM Klaus Mueller"
        assert calls == []

    @pytest.mark.parametrize(
        ("text", "extra"),
        [
            ("Mueller", {}),
            ('get("Jan")', {}),
            # Passes validation and is dropped by the confidence floor.
            ("Klaus Mueller", {"score": 0.0}),
            # Fails location validation, and holds a name-shaped run.
            ("# New York/Newark", {"entity_type": "LOCATION"}),
        ],
    )
    def test_not_sent_to_recovery(self, monkeypatch, text: str, extra: dict) -> None:
        calls = self._spy(monkeypatch)
        assert _analyze(text, _person(text, **extra)) == []
        assert calls == []

    @pytest.mark.parametrize(
        ("entity", "runs"),
        [
            (entity, runs)
            for entity, runs in _RECOVERY_CASES
            if len(entity.split()) > 1 and not PresidioPiiPlugin._validate_person_name(entity)
        ],
    )
    def test_findings_agree_with_the_rule(self, entity: str, runs: list[str]) -> None:
        assert [f.match for f in _analyze(entity)] == runs

    @pytest.mark.parametrize("name", ["Klaus Mueller", "Jan Lambda"])
    @pytest.mark.parametrize("label", ["", "Author: "])
    def test_same_fields_as_a_directly_reported_name(self, name: str, label: str) -> None:
        recognition = {"recognizer_name": "SpacyRecognizer"}
        found = []
        for entity in (name, f"# {name}"):
            text = f"{label}{entity}"
            result = _person(text, entity, recognition_metadata=recognition)
            (finding,) = _analyze(text, result)
            found.append(finding)
        direct, recovered = found
        assert recovered.metadata == direct.metadata
        for field in ("rule_id", "category", "severity", "description", "plugin", "match"):
            assert getattr(recovered, field) == getattr(direct, field)
        assert recovered.confidence == pytest.approx(direct.confidence)

    @pytest.mark.parametrize(
        ("text", "recovered"),
        [("# Klaus von Braun", 1), ("# Mueller, Klaus", 0)],
    )
    def test_rejection_is_logged_masked_with_the_count(
        self, caplog, text: str, recovered: int
    ) -> None:
        with caplog.at_level("DEBUG", logger="zeppelin.plugins.presidio_pii"):
            _analyze(text)

        (message,) = [
            r.getMessage()
            for r in caplog.records
            if r.getMessage().startswith("Rejected PERSON entity")
        ]
        assert "failed name validation" in message
        assert f"'{'*' * len(text)}'" in message
        assert re.findall(r"\d+", message) == [str(recovered)]
        for piece in ("Kla", "Mue", "Braun"):
            assert piece not in caplog.text


class TestPluginInterface:
    """The plugin must satisfy the ScannerPlugin protocol and expose correct metadata."""

    def test_satisfies_protocol(self):
        from zeppelin.plugins.base import ScannerPlugin

        assert isinstance(PresidioPiiPlugin(), ScannerPlugin)

    def test_name(self):
        assert PresidioPiiPlugin().name == "presidio_pii"

    def test_version(self):
        assert PresidioPiiPlugin().version == "0.5.0"

    def test_name_and_version_together(self):
        plugin = PresidioPiiPlugin()
        assert plugin.name == "presidio_pii"
        assert plugin.version == "0.5.0"

    def test_categories(self):
        plugin = PresidioPiiPlugin()
        assert plugin.categories == [Category.PII]

    def test_default_enabled(self):
        """presidio_pii is default-enabled — skips gracefully if deps missing."""
        from zeppelin.plugins.base import registry

        assert "presidio_pii" in registry.default_names
        assert "presidio_pii" in registry.available

    def test_scan_method_exists(self):
        """scan() must be callable and accept a ScanContext."""
        plugin = PresidioPiiPlugin()
        assert callable(plugin.scan)

    def test_configure_method_exists(self):
        """configure() must be callable and accept a dict."""
        plugin = PresidioPiiPlugin()
        assert callable(plugin.configure)


class TestConfiguration:
    """configure() must apply defaults and honour user overrides."""

    def test_default_config_sets_expected_entities(self):
        """configure({}) must enable PERSON only by default.

        LOCATION is disabled by default because the false positive rate on code
        repos is too high (timezone strings, AWS regions, config values).
        Users can opt in via enabled_entities = ["PERSON", "LOCATION"].
        """
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        assert plugin._enabled_entities == ["PERSON"]

    def test_default_ner_confidence_factor(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        assert plugin._ner_confidence_factor == 0.65

    def test_default_single_name_penalty(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        assert plugin._single_name_penalty == 0.5

    def test_default_max_file_size(self):
        """Default max_file_size must be 16 MB (16_000_000 bytes)."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        assert plugin._max_file_size == 16_000_000

    def test_custom_enabled_entities(self):
        """Users can opt in to LOCATION detection via config."""
        plugin = PresidioPiiPlugin()
        plugin.configure({"enabled_entities": ["PERSON", "LOCATION"]})
        assert plugin._enabled_entities == ["PERSON", "LOCATION"]

    def test_custom_ner_confidence_factor(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({"ner_confidence_factor": 0.9})
        assert plugin._ner_confidence_factor == 0.9

    def test_custom_single_name_penalty(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({"single_name_penalty": 1.0})
        assert plugin._single_name_penalty == 1.0

    def test_custom_max_file_size(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({"max_file_size": 100_000})
        assert plugin._max_file_size == 100_000

    def test_configure_called_twice_last_wins(self):
        """Calling configure() a second time replaces the previous config."""
        plugin = PresidioPiiPlugin()
        plugin.configure({"ner_confidence_factor": 0.5})
        plugin.configure({"ner_confidence_factor": 0.9})
        assert plugin._ner_confidence_factor == 0.9

    def test_unknown_keys_do_not_raise(self):
        """Extra keys in the config dict must be silently ignored."""
        plugin = PresidioPiiPlugin()
        plugin.configure({"unknown_future_option": True})  # must not raise


def _inject_fake_presidio(monkeypatch, init_exc: BaseException) -> None:
    """Inject fake presidio modules so create_engine raises ``init_exc``.

    Bypasses the real Presidio/spaCy install so init-failure paths can be
    exercised deterministically in unit tests.
    """
    import sys

    class _FakeProvider:
        def __init__(self, *a, **kw): ...
        def create_engine(self):
            raise init_exc

    monkeypatch.setitem(
        sys.modules,
        "presidio_analyzer.nlp_engine",
        type("M", (), {"NlpEngineProvider": _FakeProvider}),
    )
    monkeypatch.setitem(
        sys.modules,
        "presidio_analyzer",
        type("M", (), {"AnalyzerEngine": object}),
    )


def _inject_counting_presidio(monkeypatch) -> list[dict]:
    """Inject fake presidio modules that succeed and record every engine build.

    Returns the list of ``nlp_configuration`` dicts passed to
    ``NlpEngineProvider``, one entry per actual ``create_engine()`` call. A
    shared engine means fewer entries than plugin instances.
    """
    import sys

    calls: list[dict] = []

    class _FakeEngine:
        def __init__(self, config):
            self.config = config

    class _FakeProvider:
        def __init__(self, nlp_configuration=None):
            self._config = nlp_configuration

        def create_engine(self):
            calls.append(self._config)
            return _FakeEngine(self._config)

    class _FakeAnalyzerEngine:
        def __init__(self, nlp_engine=None):
            self.nlp_engine = nlp_engine

    monkeypatch.setitem(
        sys.modules,
        "presidio_analyzer.nlp_engine",
        type("M", (), {"NlpEngineProvider": _FakeProvider}),
    )
    monkeypatch.setitem(
        sys.modules,
        "presidio_analyzer",
        type("M", (), {"AnalyzerEngine": _FakeAnalyzerEngine}),
    )
    return calls


@pytest.fixture
def cold_engine_cache():
    """Run a test against an empty process-wide NLP engine cache.

    ``_shared_nlp_engine`` is module-level state that outlives any single test.
    Tests that inject a fake NlpEngineProvider must start cold, otherwise a
    real engine cached by an earlier test is returned and the fake provider is
    never called. Clearing on the way out keeps fake engines from leaking into
    tests that expect a real one.
    """
    _shared_nlp_engine.cache_clear()
    yield
    _shared_nlp_engine.cache_clear()


@pytest.fixture
def models_installed(monkeypatch):
    """Let every model count as an installed package.

    The fake Presidio below never loads one, so these tests must not depend on
    which models the environment holds.
    """
    monkeypatch.setattr("zeppelin.plugins.presidio_pii._model_installed", lambda name: True)


@pytest.mark.usefixtures("cold_engine_cache", "models_installed")
class TestSharedNlpEngine:
    """One spaCy pipeline per model set, shared process-wide.

    A loaded en_core_web_lg pipeline costs ~600 MB of RSS. Building one per
    plugin instance put the CI runner into OOM territory: two live instances
    measured 1359 MB against 750 MB for one. The engine is read-only during
    analysis, so instances configured with the same models share a single copy.
    """

    def test_same_languages_share_one_engine(self, monkeypatch):
        """Two identically configured instances must reuse one engine object."""
        calls = _inject_counting_presidio(monkeypatch)

        first = PresidioPiiPlugin()
        first.configure({"languages": ["en"]})
        first._init_analyzer()

        second = PresidioPiiPlugin()
        second.configure({"languages": ["en"]})
        second._init_analyzer()

        assert first._analyzer.nlp_engine is second._analyzer.nlp_engine
        assert len(calls) == 1, f"engine built {len(calls)} times, expected 1"

    def test_analyzer_engine_stays_per_instance(self, monkeypatch):
        """Only the NLP engine is shared -- the AnalyzerEngine wrapper is not.

        Sharing the wrapper is unnecessary: measured at ~0.03 MB per instance,
        against ~600 MB for the pipeline it wraps.
        """
        _inject_counting_presidio(monkeypatch)

        first = PresidioPiiPlugin()
        first.configure({"languages": ["en"]})
        first._init_analyzer()

        second = PresidioPiiPlugin()
        second.configure({"languages": ["en"]})
        second._init_analyzer()

        assert first._analyzer is not second._analyzer

    def test_different_languages_get_distinct_engines(self, monkeypatch):
        """Instances with different languages must not collide on one engine."""
        calls = _inject_counting_presidio(monkeypatch)

        english = PresidioPiiPlugin()
        english.configure({"languages": ["en"]})
        english._init_analyzer()

        dutch = PresidioPiiPlugin()
        dutch.configure({"languages": ["nl"]})
        dutch._init_analyzer()

        assert english._analyzer.nlp_engine is not dutch._analyzer.nlp_engine
        assert len(calls) == 2
        assert calls[0]["models"] == [{"lang_code": "en", "model_name": "en_core_web_lg"}]
        assert calls[1]["models"] == [{"lang_code": "nl", "model_name": "nl_core_news_lg"}]

    def test_superset_language_list_gets_its_own_engine(self, monkeypatch):
        """["en"] and ["en", "nl"] are different model sets -- no sharing."""
        calls = _inject_counting_presidio(monkeypatch)

        single = PresidioPiiPlugin()
        single.configure({"languages": ["en"]})
        single._init_analyzer()

        multi = PresidioPiiPlugin()
        multi.configure({"languages": ["en", "nl"]})
        multi._init_analyzer()

        assert single._analyzer.nlp_engine is not multi._analyzer.nlp_engine
        assert len(calls) == 2

    def test_cache_is_keyed_on_resolved_model_names(self, monkeypatch):
        """The key is the resolved (lang, model) pairs, not the raw language list.

        Keying on the raw list would let a future change to the language ->
        model mapping hand two different model sets the same cached engine.
        """
        calls = _inject_counting_presidio(monkeypatch)

        plugin = PresidioPiiPlugin()
        plugin.configure({"languages": ["de"]})
        plugin._init_analyzer()

        assert calls[0]["models"] == [{"lang_code": "de", "model_name": "de_core_news_lg"}]

    def test_failed_engine_build_is_not_memoised(self, monkeypatch):
        """A failed build must never be replayed as a cached success.

        ``functools.cache`` stores a result only on successful return, so an
        exception leaves the cache untouched. This test pins that behaviour:
        the strict-init contract depends on it -- a user who reinstalls a
        damaged spaCy model must not keep getting the old failure, and a
        transient failure must not be silently upgraded to "engine ready".
        """
        from zeppelin.scanner import PluginInitError

        _inject_fake_presidio(monkeypatch, OSError("model damaged"))

        first = PresidioPiiPlugin()
        first.configure({"languages": ["en"]})
        with pytest.raises(PluginInitError) as exc_info:
            first._init_analyzer()
        assert "installed but could not be loaded" in str(exc_info.value)
        assert first._analyzer is None

        # Still failing on the second attempt: the error is not cached either
        # as a success or as a poisoned entry that changes the message.
        second = PresidioPiiPlugin()
        second.configure({"languages": ["en"]})
        with pytest.raises(PluginInitError) as exc_info:
            second._init_analyzer()
        assert "installed but could not be loaded" in str(exc_info.value)

        # Once the underlying cause is fixed, the very next attempt succeeds.
        calls = _inject_counting_presidio(monkeypatch)
        third = PresidioPiiPlugin()
        third.configure({"languages": ["en"]})
        third._init_analyzer()
        assert third._analyzer.nlp_engine is not None
        assert len(calls) == 1


@pytest.mark.usefixtures("cold_engine_cache", "models_installed")
class TestStrictInit:
    """Plugin init failures are fatal: a configured plugin must not silently skip.

    The fail-loud policy (rather than legacy graceful-skip) means any failure
    inside _init_analyzer raises PluginInitError, which the CLI translates
    into a non-zero exit. Silent degradation would leave users believing every
    detector ran when one had not.
    """

    @pytest.mark.parametrize(
        "exc, expected_substring",
        [
            # SystemExit is a BaseException — without an explicit handler it
            # would bypass `except Exception` and crash the Textual worker.
            (SystemExit(2), "Presidio NLP engine exited during initialization (exit code 2)"),
            (
                OSError("can't read config"),
                "spaCy model en_core_web_lg is installed but could not be loaded: "
                "can't read config. Reinstall it with "
                "`python -m spacy download en_core_web_lg --force-reinstall`",
            ),
            (RuntimeError("registry corrupted"), "Presidio NLP engine failed"),
        ],
        ids=["systemexit", "oserror", "runtime_error"],
    )
    def test_init_failure_raises_plugin_init_error(self, monkeypatch, exc, expected_substring):
        """Every init failure must be funneled into PluginInitError."""
        from zeppelin.scanner import PluginInitError

        _inject_fake_presidio(monkeypatch, exc)
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with pytest.raises(PluginInitError) as exc_info:
            plugin._init_analyzer()
        assert exc_info.value.plugin_name == "presidio_pii"
        assert expected_substring in str(exc_info.value)
        assert exc_info.value.__cause__ is exc

    def test_unloadable_model_message_names_the_configured_models(self, monkeypatch):
        """The reinstall advice is for the models in use, not for the default one."""
        from zeppelin.scanner import PluginInitError

        _inject_fake_presidio(monkeypatch, OSError("can't read config"))
        plugin = PresidioPiiPlugin()
        plugin.configure({"languages": ["nl", "de"]})
        with pytest.raises(PluginInitError) as exc_info:
            plugin._init_analyzer()
        assert str(exc_info.value) == (
            "spaCy models nl_core_news_lg, de_core_news_lg are installed but could not be "
            "loaded: can't read config. Reinstall them with "
            "`python -m spacy download nl_core_news_lg --force-reinstall` and "
            "`python -m spacy download de_core_news_lg --force-reinstall`"
        )

    def test_import_failure_raises_plugin_init_error(self, monkeypatch):
        """A non-importable presidio-analyzer (broken install) must fail loud.

        Distinct from the parametrized cases above: here the *import* fails, not
        engine construction. A raw ImportError would be swallowed by the
        scanner's per-plugin ``except Exception`` and silently degrade the scan,
        so _init_analyzer wraps it in PluginInitError with reinstall guidance.
        """
        import sys

        from zeppelin.scanner import PluginInitError

        # Setting a module to None in sys.modules makes `import` raise ImportError.
        monkeypatch.setitem(sys.modules, "presidio_analyzer", None)
        monkeypatch.setitem(sys.modules, "presidio_analyzer.nlp_engine", None)
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with pytest.raises(PluginInitError) as exc_info:
            plugin._init_analyzer()
        assert exc_info.value.plugin_name == "presidio_pii"
        assert "not importable" in str(exc_info.value)
        assert "reinstall" in str(exc_info.value).lower()
        assert isinstance(exc_info.value.__cause__, ImportError)

    def test_scan_propagates_init_error(self, monkeypatch):
        """A scan() call on a plugin whose init fails must not swallow the error."""
        from zeppelin.scanner import PluginInitError

        _inject_fake_presidio(monkeypatch, OSError("model missing"))
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "f.txt").write_text("Jan de Vries", encoding="utf-8")
            ctx = ScanContext(root=Path(tmp), files=[Path("f.txt")])
            with pytest.raises(PluginInitError):
                plugin.scan(ctx)


@pytest.mark.usefixtures("cold_engine_cache")
class TestModelCheckDuringInit:
    """How the installed-package check sits among the other init failures."""

    def test_missing_model_is_not_reported_as_another_init_failure(self, monkeypatch):
        """The check's own error must leave _init_analyzer unwrapped.

        PluginInitError is an Exception; the handler for unexpected failures
        would otherwise turn it into "Presidio NLP engine failed to initialize".
        """
        from zeppelin.scanner import PluginInitError

        _inject_counting_presidio(monkeypatch)
        monkeypatch.setattr("zeppelin.plugins.presidio_pii._model_installed", lambda name: False)
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with pytest.raises(PluginInitError) as exc_info:
            plugin._init_analyzer()
        assert str(exc_info.value).startswith("spaCy model en_core_web_lg (language 'en') is not")
        assert exc_info.value.__cause__ is None

    def test_spacy_import_failure_during_the_check_raises_plugin_init_error(self, monkeypatch):
        """A spaCy that cannot be imported must fail loud, not skip the detector.

        The installed-package check imports spaCy. Raised raw, its ImportError
        would be swallowed by the scanner's per-plugin handler and the scan
        would finish without name detection.
        """
        import sys

        from zeppelin.scanner import PluginInitError

        _inject_counting_presidio(monkeypatch)
        monkeypatch.setitem(sys.modules, "spacy.util", None)
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with pytest.raises(PluginInitError) as exc_info:
            plugin._init_analyzer()
        assert "broken install" in str(exc_info.value)
        assert isinstance(exc_info.value.__cause__, ImportError)


# ===========================================================================
# Section 2 — Integration tests (require Presidio + spaCy en_core_web_lg)
# ===========================================================================


def _scan_text(text: str, **config) -> list:
    """Write text to a temp file and scan it with a freshly configured plugin."""
    plugin = PresidioPiiPlugin()
    plugin.configure(config)
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "test.txt"
        p.write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path("test.txt")])
        return plugin.scan(ctx)


@presidio_required
class TestSharedNlpEngineIntegration:
    """The sharing guarantee holds for real spaCy pipelines, not just fakes.

    The fake-provider tests in Section 1 pin the caching logic; this pins that
    the real code path actually reaches it. Deliberately does not clear the
    engine cache -- it asserts against whatever engine the rest of Section 2
    already built, which is the point.
    """

    def test_real_instances_share_one_nlp_engine(self):
        first = PresidioPiiPlugin()
        first.configure({})
        first._init_analyzer()

        second = PresidioPiiPlugin()
        second.configure({})
        second._init_analyzer()

        assert first._analyzer.nlp_engine is second._analyzer.nlp_engine
        # The wrapper is still per-instance; only the pipeline is shared.
        assert first._analyzer is not second._analyzer


@presidio_required
class TestPresidioDetection:
    """Real NER detection against a live Presidio + spaCy installation."""

    def test_full_dutch_name_detected(self):
        findings = _scan_text("Patient record for Jan de Vries, admitted 2024-01-15")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 1
        assert any("Jan de Vries" in f.match for f in person_findings)

    def test_full_name_confidence_in_expected_range(self):
        """Multi-token name should land in the REVIEW or CONFIRMED band.

        With the evidence-based confidence model:
        - "Pieter van den Broek" (4 words, 2 significant) -> Tier 2 (0.70, REVIEW).
        - "Contact:" is a context keyword -> Tier 1 (0.85, CONFIRMED).
        Either way, confidence should be >= 0.52 (the minimum tier) and < 0.99.
        """
        findings = _scan_text("Contact: Pieter van den Broek for details")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 1
        for f in person_findings:
            assert 0.52 <= f.confidence <= 0.99, (
                f"Expected REVIEW or CONFIRMED confidence for '{f.match}', got {f.confidence}"
            )

    def test_single_first_name_rejected(self):
        """A single first name in a comment must produce no person-name finding.

        'Fixed by Jan' is typical commit-log language.  Single-word PERSON
        matches are rejected entirely by _make_finding() — Presidio returns
        the same flat score for real names, Dutch verbs, and brand names,
        so single words have no structural evidence worth reporting.
        """
        findings = _scan_text("# Fixed by Jan\nreturn result")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert person_findings == [], (
            f"Single name should be rejected, got: {[f.match for f in person_findings]}"
        )

    def test_location_detected(self):
        """Location detection requires explicit opt-in via enabled_entities."""
        findings = _scan_text(
            "The office is located in Amsterdam, Netherlands",
            enabled_entities=["PERSON", "LOCATION"],
        )
        location_findings = [f for f in findings if f.rule_id == "location"]
        assert len(location_findings) >= 1

    def test_location_rule_id_is_location(self):
        """Location findings must use rule_id 'location', not 'LOCATION'."""
        findings = _scan_text(
            "Headquarters: Berlin, Germany",
            enabled_entities=["PERSON", "LOCATION"],
        )
        location_findings = [f for f in findings if f.rule_id == "location"]
        assert len(location_findings) >= 1

    def test_location_not_detected_by_default(self):
        """With default config, LOCATION is disabled — no location findings."""
        findings = _scan_text("The office is located in Amsterdam, Netherlands")
        location_findings = [f for f in findings if f.rule_id == "location"]
        assert location_findings == [], "Location findings should not appear with default config"

    def test_german_name_detected(self):
        findings = _scan_text("Employee: Klaus Mueller, department head")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 1

    def test_english_name_detected(self):
        findings = _scan_text("Reviewed by John Smith on Tuesday")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 1

    def test_scandinavian_name_detected(self):
        findings = _scan_text("Approval from Lars Joergensen, project lead")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert len(person_findings) >= 1

    def test_all_findings_are_pii_category(self):
        findings = _scan_text(
            "Jan de Vries lives in Amsterdam",
            enabled_entities=["PERSON", "LOCATION"],
        )
        assert len(findings) >= 1
        for f in findings:
            assert f.category == Category.PII, (
                f"Expected PII category for '{f.match}', got {f.category}"
            )

    def test_all_findings_have_plugin_name(self):
        findings = _scan_text(
            "Jan de Vries lives in Amsterdam",
            enabled_entities=["PERSON", "LOCATION"],
        )
        assert len(findings) >= 1
        for f in findings:
            assert f.plugin == "presidio_pii"

    def test_finding_has_line_number(self):
        """Line numbers must be 1-indexed; Jan de Vries is on line 2."""
        findings = _scan_text("line 1\nJan de Vries is here\nline 3")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        if person_findings:
            assert person_findings[0].line_number == 2

    def test_finding_has_required_metadata_keys(self):
        """Findings must carry entity_type and presidio_score in metadata."""
        findings = _scan_text("Contact: Jan de Vries")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        if person_findings:
            meta = person_findings[0].metadata
            assert "entity_type" in meta, "metadata missing 'entity_type'"
            assert "presidio_score" in meta, "metadata missing 'presidio_score'"

    def test_metadata_entity_type_matches_rule(self):
        """entity_type in metadata must match the detected entity class."""
        findings = _scan_text("Employee: Klaus Mueller, department head")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        if person_findings:
            assert person_findings[0].metadata["entity_type"] == "PERSON"

    def test_finding_has_file_path(self):
        findings = _scan_text("Jan de Vries submitted the report")
        for f in findings:
            assert f.file_path != "", "Finding must have a non-empty file_path"

    def test_finding_match_is_non_empty(self):
        findings = _scan_text("Jan de Vries submitted the report")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        if person_findings:
            assert person_findings[0].match.strip() != ""

    def test_binary_file_skipped(self):
        """Binary files must produce no findings."""
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "data.bin"
            p.write_bytes(binary_samples.png("Reviewed by Jan de Vries on Tuesday"))
            ctx = ScanContext(root=Path(tmp), files=[Path("data.bin")])
            assert plugin.scan(ctx) == []

    @pytest.mark.parametrize(
        "encode",
        [
            lambda text: text.encode("utf-16"),
            lambda text: text.encode("utf-16-le"),
            lambda text: text.encode("utf-16-be"),
            lambda text: text.encode("utf-32"),
            lambda text: text.encode() + b"\x00",
        ],
        ids=["utf-16 with mark", "utf-16-le", "utf-16-be", "utf-32 with mark", "trailing NUL"],
    )
    def test_text_with_nul_bytes_gives_the_findings_of_plain_text(self, encode):
        """A name in a UTF-16 file, or next to a stray NUL byte, is found on the same line."""
        text = "Minutes\r\nReviewed by Jan de Vries on Tuesday\r\n"
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        results = []
        for data in (text.encode(), encode(text)):
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "minutes.txt").write_bytes(data)
                ctx = ScanContext(root=Path(tmp), files=[Path("minutes.txt")])
                results.append(
                    sorted((f.rule_id, f.line_number, f.match) for f in plugin.scan(ctx))
                )
        plain, encoded = results
        assert ("person-name", 2, "Jan de Vries") in plain
        assert encoded == plain

    def test_oversized_file_skipped(self):
        """Files exceeding max_file_size must produce no findings."""
        plugin = PresidioPiiPlugin()
        plugin.configure({"max_file_size": 20})
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "big.txt"
            p.write_text("Jan de Vries " * 100, encoding="utf-8")
            ctx = ScanContext(root=Path(tmp), files=[Path("big.txt")])
            assert plugin.scan(ctx) == []

    def test_empty_file_list_no_findings(self):
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=Path(tmp), files=[])
            assert plugin.scan(ctx) == []

    def test_person_only_entity_filter(self):
        """With enabled_entities=['PERSON'], location findings must not appear."""
        findings = _scan_text(
            "Jan de Vries works in Amsterdam",
            enabled_entities=["PERSON"],
        )
        location_findings = [f for f in findings if f.rule_id == "location"]
        assert location_findings == [], (
            "Location findings should be absent when only PERSON is enabled"
        )

    def test_location_only_entity_filter(self):
        """With enabled_entities=['LOCATION'], person findings must not appear."""
        findings = _scan_text(
            "Jan de Vries works in Amsterdam",
            enabled_entities=["LOCATION"],
        )
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert person_findings == [], (
            "Person findings should be absent when only LOCATION is enabled"
        )

    def test_multiple_names_in_one_file(self):
        """Multiple distinct names in one file should each produce a finding."""
        findings = _scan_text("Approved by John Smith\nReviewed by Klaus Mueller\n")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        matched_names = {f.match for f in person_findings}
        # Both names should appear across the findings
        assert len(matched_names) >= 2, (
            f"Expected at least 2 distinct person matches, got: {matched_names}"
        )

    def test_multiline_file_line_numbers_correct(self):
        """Line numbers must reflect position in a multi-line document.

        We filter to the specific match rather than assuming list order,
        because the NER model may also detect other tokens as persons.
        """
        text = "Header line\nSecond line\nJan de Vries is on line three\nFooter"
        findings = _scan_text(text)
        jan_findings = [
            f for f in findings if f.rule_id == "person-name" and "Jan de Vries" in f.match
        ]
        if jan_findings:
            assert jan_findings[0].line_number == 3


@presidio_required
class TestFalsePositiveRegression:
    """Code patterns that should NOT produce high-confidence person-name findings.

    These cases represent the most common false-positive sources: single-word
    class names, variable names, and common code identifiers.  Each finding
    produced must be below the suppression threshold (< 0.4).
    """

    def _scan_code(self, text: str) -> list:
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.py"
            p.write_text(text, encoding="utf-8")
            ctx = ScanContext(root=Path(tmp), files=[Path("test.py")])
            return plugin.scan(ctx)

    def test_class_names_not_flagged(self):
        """Python class names must not trigger person-name detection.

        'Amsterdam' is a city name and a legitimate LOCATION finding at high
        confidence — that is correct behaviour and not a false positive.
        The test only checks that no *person-name* finding exceeds the
        suppression threshold, since the class name is not a person.
        """
        findings = self._scan_code("class Amsterdam:\n    pass\n")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, (
                f"Class name '{f.match}' produced person-name confidence {f.confidence} "
                f"— should be suppressed"
            )

    def test_variable_names_not_flagged(self):
        """Lowercase variable names must not trigger person detection."""
        findings = self._scan_code("max_value = 100\nmin_value = 0\n")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"Variable '{f.match}' produced confidence {f.confidence}"

    def test_single_word_code_identifier_suppressed(self):
        """A single capitalized word in code context must not be a high-confidence hit."""
        findings = self._scan_code("Mark = True  # boolean flag\n")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, (
                f"Code identifier '{f.match}' should be suppressed (conf={f.confidence})"
            )

    def test_function_name_not_flagged(self):
        """Function names that happen to look like given names must not trigger."""
        findings = self._scan_code("def get_max():\n    return 0\n")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4


@presidio_required
class TestDutchFalsePositiveRegression:
    """Dutch template/email text that should NOT produce person-name findings.

    This is the primary regression suite for the false positive flood reported
    when scanning Dutch-language repositories.  The English NER model flags
    common Dutch words as PERSON entities; the name validation layer must
    suppress them.

    Each test verifies that no person-name finding is produced at all, or
    that any residual finding is below the suppression threshold (< 0.4).
    """

    def test_dutch_email_template(self):
        """A realistic Dutch email template -- the original problem scenario.

        This text contains many words the English NER model misclassifies:
        Je, een, Waar, zijn, Bedankt, voor, Ga, naar, heeft, welkom.
        None should produce a person-name finding.
        """
        text = (
            "Beste klant,\n"
            "\n"
            "Je toegangsverzoek is goedgekeurd. Waar je eerder geen toegang had,\n"
            "kun je nu een nieuwe aanvraag indienen. Ga naar het portaal en volg\n"
            "de instructies. Je hebt hiervoor een geldig legitimatiebewijs nodig.\n"
            "\n"
            "Heeft u vragen? Neem dan contact op met de helpdesk.\n"
            "\n"
            "Bedankt voor uw medewerking.\n"
            "Met vriendelijke groet\n"
        )
        findings = _scan_text(text)
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, (
                f"Dutch template word '{f.match}' should not produce a person-name "
                f"finding (confidence={f.confidence})"
            )

    def test_dutch_sentence_je(self):
        """'Je kunt het formulier hier downloaden' — no person name."""
        findings = _scan_text("Je kunt het formulier hier downloaden")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_een(self):
        """'Maak een nieuwe gebruiker aan' — no person name."""
        findings = _scan_text("Maak een nieuwe gebruiker aan")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_zijn(self):
        """'De rechten zijn ingetrokken' — no person name."""
        findings = _scan_text("De rechten zijn ingetrokken")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_heeft(self):
        """'De gebruiker heeft geen toegang' — no person name."""
        findings = _scan_text("De gebruiker heeft geen toegang")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_bedankt(self):
        """'Bedankt voor uw bericht' — no person name."""
        findings = _scan_text("Bedankt voor uw bericht")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_welkom(self):
        """'Welkom bij het systeem' — no person name."""
        findings = _scan_text("Welkom bij het systeem")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_dutch_sentence_ga_naar(self):
        """'Ga naar de instellingen' — no person name."""
        findings = _scan_text("Ga naar de instellingen")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        for f in person_findings:
            assert f.confidence < 0.4, f"'{f.match}' falsely flagged"

    def test_real_dutch_name_still_detected(self):
        """A real name in mixed Dutch/English text must still be detected.

        The English NER model may not recognize names embedded in fully Dutch
        prose, so we use a sentence with enough English context for the model
        to latch onto the name.
        """
        findings = _scan_text("The request was submitted by Jan de Vries on March 15.")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert any("Jan de Vries" in f.match for f in person_findings), (
            "Jan de Vries should still be detected"
        )

    def test_real_dutch_name_with_van_den(self):
        """'Pieter van den Broek' must still be detected."""
        findings = _scan_text("Neem contact op met Pieter van den Broek voor meer informatie.")
        person_findings = [f for f in findings if f.rule_id == "person-name"]
        assert any("Pieter" in f.match for f in person_findings), (
            "Pieter van den Broek should still be detected"
        )


class TestTextChunking:
    """Tests for _chunk_text — the large-file splitter that prevents spaCy E088."""

    def test_short_text_returns_single_chunk(self):
        from zeppelin.plugins.presidio_pii import PresidioPiiPlugin

        text = "hello world\n"
        chunks = PresidioPiiPlugin._chunk_text(text)
        assert chunks == [(0, text)]

    def test_text_at_limit_returns_single_chunk(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        text = "x" * _SPACY_CHUNK_CHARS
        chunks = PresidioPiiPlugin._chunk_text(text)
        assert len(chunks) == 1
        assert chunks[0] == (0, text)

    def test_text_over_limit_splits_into_multiple_chunks(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        text = "x" * (_SPACY_CHUNK_CHARS + 1)
        chunks = PresidioPiiPlugin._chunk_text(text)
        assert len(chunks) >= 2

    def test_chunks_cover_full_text(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        # Build text with lines so splits fall on newlines.
        line = "a" * 100 + "\n"
        text = line * ((_SPACY_CHUNK_CHARS // len(line)) + 5)
        chunks = PresidioPiiPlugin._chunk_text(text)
        reconstructed = "".join(chunk for _, chunk in chunks)
        assert reconstructed == text

    def test_chunk_offsets_are_correct(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        line = "b" * 100 + "\n"
        text = line * ((_SPACY_CHUNK_CHARS // len(line)) + 5)
        chunks = PresidioPiiPlugin._chunk_text(text)
        for offset, chunk in chunks:
            assert text[offset : offset + len(chunk)] == chunk

    def test_chunks_split_at_newline_not_mid_line(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        # Build text where lines do NOT align with chunk boundary.
        line = "c" * 97 + "\n"
        text = line * ((_SPACY_CHUNK_CHARS // len(line)) + 5)
        chunks = PresidioPiiPlugin._chunk_text(text)
        for offset, chunk in chunks[:-1]:
            # Every intermediate chunk must end at a newline.
            assert chunk.endswith("\n"), f"Chunk at offset {offset} does not end with newline"

    def test_no_chunks_exceed_spacy_limit(self):
        from zeppelin.plugins.presidio_pii import _SPACY_CHUNK_CHARS, PresidioPiiPlugin

        line = "d" * 200 + "\n"
        text = line * ((_SPACY_CHUNK_CHARS // len(line)) + 10)
        chunks = PresidioPiiPlugin._chunk_text(text)
        for offset, chunk in chunks:
            assert len(chunk) <= _SPACY_CHUNK_CHARS, (
                f"Chunk at offset {offset} has {len(chunk)} chars, exceeds limit"
            )

    @presidio_required
    def test_line_numbers_survive_chunking(self, monkeypatch):
        """Global line numbers must be correct when Presidio runs on a chunk.

        Monkeypatches _SPACY_CHUNK_CHARS to 50 so the test does not need a
        1 MB fixture — the offset arithmetic is identical at 50 chars.
        The name appears on line 11 (after 10 padding lines); the finding's
        line_number must reflect the full-file position, not the chunk-local one.
        """
        import zeppelin.plugins.presidio_pii as presidio_pii_mod

        monkeypatch.setattr(presidio_pii_mod, "_SPACY_CHUNK_CHARS", 50)

        padding = "padding line\n" * 10  # 10 lines, each 13 chars = 130 chars total
        name_line = "The request was submitted by Jan de Vries on March 15.\n"
        text = padding + name_line

        plugin = PresidioPiiPlugin()
        plugin._init_analyzer()  # raises PluginInitError if Presidio can't start
        findings = plugin._analyze_text(text, "test.txt")

        person_findings = [f for f in findings if "Jan de Vries" in f.match]
        assert person_findings, "Jan de Vries should be detected even when text is chunked"
        assert person_findings[0].line_number == 11, (
            f"Expected line 11 (global), got {person_findings[0].line_number}"
        )


# ---------------------------------------------------------------------------
# Debug logging never prints the matched text
# ---------------------------------------------------------------------------


@presidio_required
class TestDebugLogsMaskMatchedText:
    """``-v`` turns DEBUG on for every plugin; the report masks these names.

    SPEC: cli-interface/no-unmasked-finding-data-in-output — logs
    """

    def test_accepted_person_is_logged_masked(self, caplog):
        with caplog.at_level("DEBUG", logger="zeppelin.plugins.presidio_pii"):
            findings = _scan_text(
                "The contract was signed by Klaus Mueller and reviewed by Jan de Vries."
            )
        assert {f.match for f in findings} >= {"Klaus Mueller", "Jan de Vries"}

        # The tier line is still there to debug with — masked.
        assert "PERSON '*************' assigned Tier" in caplog.text
        assert "PERSON '************' assigned Tier" in caplog.text
        assert "Kla" not in caplog.text
        assert "Jan" not in caplog.text
        assert "Mueller" not in caplog.text
        assert "de Vries" not in caplog.text

    def test_name_shaped_piece_of_a_password_is_logged_without_a_character(self, caplog):
        """A candidate is logged before the scan knows its line holds a credential."""
        with caplog.at_level("DEBUG", logger="zeppelin.plugins.presidio_pii"):
            _scan_text('admin_password = "Klaus Mueller Zq8R7x"')
        assert "PERSON '*************' assigned Tier" in caplog.text
        for piece in ("Kla", "Mue", "Zq8"):
            assert piece not in caplog.text

    def test_hint_penalty_line_is_logged_masked(self, caplog):
        with caplog.at_level("DEBUG", logger="zeppelin.plugins.presidio_pii"):
            _scan_text(
                "Contact: Klaus Mueller for details",
                false_positive_hints=["mueller"],
            )
        penalty = [r for r in caplog.records if "hint penalty" in r.getMessage()]
        assert penalty, "expected the hint penalty to be logged"
        assert all("Klaus Mueller" not in r.getMessage() for r in penalty)
        assert "PERSON '*************'" in penalty[0].getMessage()


class TestRejectionLogsMaskMatchedText:
    """A rejected candidate is still text taken from the scanned file.

    SPEC: cli-interface/no-unmasked-finding-data-in-output — logs

    Driven through ``_make_finding`` with a hand-built recognizer result, so
    the three rejection branches are hit deterministically and without the
    NER model.
    """

    @pytest.mark.parametrize(
        ("entity_type", "text", "span", "logged"),
        [
            # Single-word PERSON: seven characters, none shown.
            ("PERSON", "Thanks, Mueller", "Mueller", "'*******'"),
            # Fails name validation.
            ("PERSON", "Reviewed by Klaus_Mueller2", "Klaus_Mueller2", "'**************'"),
            # Fails location validation.
            ("LOCATION", "TZ=Europe/Amsterdam", "Europe/Amsterdam", "'****************'"),
        ],
    )
    def test_rejected_candidate_is_logged_masked(self, caplog, entity_type, text, span, logged):
        from types import SimpleNamespace

        from zeppelin.fileutil import line_index

        plugin = PresidioPiiPlugin()
        plugin.configure({"enabled_entities": ["PERSON", "LOCATION"]})
        start = text.index(span)
        result = SimpleNamespace(
            entity_type=entity_type,
            start=start,
            end=start + len(span),
            score=0.85,
            recognition_metadata=None,
        )
        with caplog.at_level("DEBUG", logger="zeppelin.plugins.presidio_pii"):
            assert plugin._make_finding(result, "notes.txt", text, line_index(text)) is None

        (record,) = [r for r in caplog.records if "Rejected" in r.getMessage()]
        assert logged in record.getMessage()
        assert span not in caplog.text


# ---------------------------------------------------------------------------
# Name recovery with the real model
# SPEC: plugins-presidio-pii/name-recovery
# ---------------------------------------------------------------------------

# Each file holds one person name, on a line the model returns as one entity
# together with the surrounding marker or text.
_MARKED_NAME_FILES = {
    "billing/invoice_export.py": (
        "Klaus von Braun",
        '''# Klaus von Braun
# Maintained by the platform team
"""Export invoices to the ledger."""

import csv


def export(rows, path):
    with open(path, "w", newline="") as fh:
        writer = csv.writer(fh, delimiter=";")
        writer.writerows(rows)
''',
    ),
    "db/migrations/0042_add_cost_centre.sql": (
        "Klaus Mueller",
        """-- Klaus Mueller
-- 0042: add the cost centre column

ALTER TABLE invoices ADD COLUMN cost_centre VARCHAR(16);
UPDATE invoices SET cost_centre = 'UNASSIGNED' WHERE cost_centre IS NULL;
""",
    ),
    "src/scheduler.c": (
        "Klaus von Braun",
        """/* Klaus von Braun */
/*
 * Batch scheduler.
 */
#include <stdio.h>

int main(void) {
    return 0;
}
""",
    ),
    "src/main.c": (
        "Maria Elena Rodriguez",
        """#include <stdio.h>

int main(void) {
    return 0; /* Maria Elena Rodriguez */
}
""",
    ),
    "scripts/cleanup.lua": (
        "Klaus von Braun",
        """-- Klaus von Braun
local function cleanup(dir)
  os.remove(dir .. "/tmp")
end
return cleanup
""",
    ),
    "scripts/rotate.lua": (
        "Klaus Mueller",
        """local function rotate(dir)
  os.rename(dir .. "/app.log", dir .. "/app.log.1")
end
--Klaus Mueller
return rotate
""",
    ),
    "AUTHORS": (
        "Maria Elena Rodriguez",
        """Maria Elena Rodriguez <maria@example.com>
""",
    ),
    "CONTRIBUTORS": (
        "J.P.de Vries",
        """# Klaus M., Jan J.
-- J.P.de Vries <jp@example.com>
""",
    ),
}


@presidio_required
class TestNameRecoveryWithModel:
    """Names the model tags together with a marker or neighbouring text."""

    @staticmethod
    def _scan_file(root: Path, rel_path: str, content: str) -> list:
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        plugin = PresidioPiiPlugin()
        plugin.configure({})
        return plugin.scan(ScanContext(root=root, files=[Path(rel_path)]))

    @pytest.mark.parametrize("rel_path", _MARKED_NAME_FILES)
    def test_file_is_not_left_without_the_name(self, tmp_path, rel_path: str) -> None:
        name, content = _MARKED_NAME_FILES[rel_path]
        findings = self._scan_file(tmp_path, rel_path, content)
        assert any(
            f.rule_id == "person-name" and name in f.match and f.confidence >= 0.6
            for f in findings
        )

    def test_name_behind_a_comment_marker(self, tmp_path) -> None:
        findings = self._scan_file(tmp_path, "main.py", "# Klaus von Braun\n")
        assert [(f.match, f.line_number) for f in findings] == [("Klaus von Braun", 1)]
