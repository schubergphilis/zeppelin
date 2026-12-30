"""NER-based PII detection plugin using Microsoft Presidio.

Detects unstructured PII that regex cannot catch: person names and locations.
Complements regex_pii which handles structured PII (national IDs, email, phone, IBAN).

Requires a spaCy model: python -m spacy download en_core_web_lg
(presidio-analyzer is a hard dependency of zeppelin and is always installed.)
A model is used only as an installed package: a scan never downloads one and
never loads one from a directory.

Confidence model — evidence-based, not score-derived:

Presidio returns a flat 0.85 for essentially all PERSON entities.  Rather than
discount that uninformative number, we assign confidence based on our own
validation evidence — the structural checks that each match has survived.

PERSON confidence tiers (anchored to trust levels from config.py):

  Tier 1 — Context-confirmed name (0.90):
    Multi-word name passes all structural validation AND the surrounding line
    contains a high-signal context keyword (e.g., "Patient:", "Name:", "Author:",
    "Medewerker:", "Kontakt:").  Two independent signals converge: name structure
    + explicit label.  Not 0.95 because NER on code repos is still noisier than
    on natural language — the label could coincidentally appear in a code comment
    discussing the concept of names rather than containing one.

  Tier 2 — Strong structural name (0.82):
    Multi-word name with 3+ total words, OR 2+ significant words after removing
    connectors, passes all validation.  "Jan de Vries" (first + connector +
    surname), "Maria Elena Rodriguez" (three significant words).  Multi-component
    structure is strong evidence — code identifiers and sentence fragments rarely
    have this shape while passing Title Case + connector + digit checks.  0.82
    is just above the CONFIRMED threshold (0.8).

  Tier 3 — Moderate structural name (0.72):
    Exactly 2 total words, both capitalized, passes validation, no connectors.
    "John Smith" is plausible but could also be a Title Case phrase.  0.72 lands
    in the REVIEW band (0.6-0.8): the finding affects TLP classification but is
    flagged for human verification.

  Presidio score floor check:
    If Presidio scores below 0.5, even our structural evidence is undermined —
    the NER model's internal features didn't strongly support the classification.
    In this case, confidence is capped at 0.55 (LOW trust, does not affect TLP).
    We don't discard it (our checks add independent evidence), but we don't let
    weak NER signal graduate to CONFIRMED or REVIEW either.

- Single-word PERSON detections are rejected entirely. Presidio returns the
  same flat score (0.85) for real names, Dutch verbs, and brand names — with no
  signal to differentiate, single words are noise. Only multi-word names like
  "Jan de Vries" have structural evidence worth reporting.

LOCATION confidence:
- Discounted from Presidio score using ner_confidence_factor (same as before).
  Location detection is opt-in and has separate validation; the evidence-based
  tier model is PERSON-specific for now.  Single-word LOCATION entities receive
  an additional penalty via single_name_penalty.

Post-NER name validation:
- PERSON entities are validated by ``_validate_person_name()`` before becoming
  findings.  The validator rejects matches that are structurally implausible as
  Western person names: multi-word matches where any significant (non-connector)
  word is lowercase, words longer than 19 characters, and words containing
  digits.  The Title Case rule is language-agnostic — it catches Dutch, German,
  English, Spanish, Portuguese, and any other language's function words without
  maintaining a per-language stoplist.
- Why no stoplist: a per-language function word list does not scale. Our users
  operate across NL, DE, Nordics, US, and beyond — and even a company in one
  country can have a highly international team.  A structural rule (proper nouns
  are capitalized, function words in sentence fragments are not) works for every
  language that capitalizes proper nouns, with zero maintenance.
- Known limitation: names written in all lowercase ("jan de vries") will not be
  detected. The NER model itself relies on capitalization to identify named
  entities, so lowercase names rarely reach the validator at all. This is a
  shared limitation of all NER-based detection and is an area for future
  improvement (e.g., context-aware detection in structured formats like CSV
  columns or log fields where casing is unreliable).

Name recovery:
- A multi-word PERSON entity that fails name validation often holds a name next
  to stray text ("# Klaus von Braun", "Klaus Mueller <klaus").  Each name inside
  it that passes validation on its own is reported, with only the name as text.
  Entities that pass validation are untouched.  The rule is specified in the
  ``plugins-presidio-pii`` spec under ``name-recovery``.

Post-NER location validation:
- LOCATION entities are validated by ``_validate_location()`` before becoming
  findings.  The validator rejects timezone identifiers (Europe/Amsterdam),
  alphanumeric codes (JML008, US-EAST-1), very short matches (< 3 chars),
  and locations in infrastructure/config contexts (timezone =, region =).
  Single-word locations also receive a confidence penalty similar to PERSON.

Note: LOCATION detection is disabled by default because the false positive rate
on code repositories is too high.  Users who want location detection can opt in
via ``enabled_entities = ["PERSON", "LOCATION"]``.

Configuration::

    [plugins.presidio_pii]
    enabled_entities = ["PERSON"]
    ner_confidence_factor = 0.65
    single_name_penalty = 0.5
    min_score = 0.3
    max_file_size = 500000
    languages = ["en"]
"""

from __future__ import annotations

import logging
import re
from functools import cache, lru_cache
from typing import Any, ClassVar

from zeppelin.fileutil import line_index, read_text
from zeppelin.fileutil import line_number as compute_line_number
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import ConfigOption, PluginInitError, registry
from zeppelin.redaction import mask

logger = logging.getLogger(__name__)

_DEFAULT_MAX_FILE_SIZE = 16_000_000  # 16 MB
_SPACY_CHUNK_CHARS = 900_000  # Stay under spaCy's 1M nlp.max_length default (E088)

_ENTITY_RULE_MAP: dict[str, tuple[str, Severity]] = {
    "PERSON": ("person-name", Severity.MEDIUM),
    "LOCATION": ("location", Severity.LOW),
}

# ---------------------------------------------------------------------------
# Name validation constants
# ---------------------------------------------------------------------------

# Connectors (tussenvoegsels, particles) that appear between name components.
# These are legitimate parts of names ("Jan de Vries", "Klaus von Braun") and
# are excluded from the Title Case capitalization check.
# Lowercased for comparison.
_CONNECTORS: frozenset[str] = frozenset(
    {
        # Dutch tussenvoegsels
        "van",
        "de",
        "der",
        "den",
        "het",
        "ter",
        "ten",
        "te",
        "in",
        "'t",
        # German particles
        "von",
        "zu",
        "vom",
        # French particles (used in Dutch/Belgian names)
        "le",
        "la",
        "du",
        "des",
        # Italian/Spanish particles
        "di",
        "da",
        "del",
        "el",
        "al",
        # Nordic particles
        "af",
        "av",
    }
)

# Maximum length for a single word component in a person name.
# Real names rarely exceed 19 characters.  This catches long non-name words
# that the NER model sometimes sweeps into a PERSON span (e.g.,
# "toegangsverzoek" = 15 chars is borderline, but safe to allow;
# "configuratiebestand" = 19 chars should be rejected).
_MAX_NAME_WORD_LENGTH = 20

# ---------------------------------------------------------------------------
# Context keywords for PERSON confidence boosting
# ---------------------------------------------------------------------------
# Labels/prefixes that explicitly indicate "the following text is a person's
# name."  Used by _has_name_context() to detect Tier 1 (context-confirmed)
# matches.  Each keyword must clearly signal a person-name field in a real
# codebase (config files, comments, log formats, templates, CSV headers).
#
# The pattern matches case-insensitively:  "Patient:", "patient:", "PATIENT:"
# are all equivalent.  We require either a colon/equals after the keyword,
# or "by/to" prepositions that form a natural-language attribution phrase.
#
# Languages covered: English, Dutch, German.  Kept deliberately short —
# only high-signal keywords that appear in real codebases.

_NAME_CONTEXT_RE = re.compile(
    r"""(?ix)                  # case-insensitive, verbose
    (?:
        # English field labels — "Name:", "Author:", "Owner:", etc.
        (?:^|[\s({\[,;])      # preceded by start-of-line or delimiter
        (?:
            patient            |
            name               |
            author             |
            contact            |
            employee           |
            owner              |
            creator            |
            requestor          |
            reporter
        )
        \s*[:=]                # followed by colon or equals

        |

        # English attribution phrases — "Submitted by", "Reviewed by", etc.
        (?:
            submitted          |
            created            |
            assigned           |
            reviewed           |
            approved           |
            requested          |
            reported           |
            modified           |
            updated            |
            signed
        )
        \s+(?:by|to)\b

        |

        # Dutch field labels — "Naam:", "Medewerker:", "Klant:", etc.
        (?:^|[\s({\[,;])
        (?:
            naam               |
            medewerker         |
            klant              |
            contactpersoon     |
            gebruiker          |
            aanvrager          |
            behandelaar        |
            verantwoordelijke
        )
        \s*[:=]

        |

        # German field labels — "Mitarbeiter:", "Bearbeiter:", etc.
        (?:^|[\s({\[,;])
        (?:
            mitarbeiter        |
            ansprechpartner    |
            kontakt            |
            bearbeiter         |
            sachbearbeiter     |
            antragsteller
        )
        \s*[:=]

        |

        # "User:" is kept separate — it appears in all three languages.
        # Matches "user:", "User =", etc.
        (?:^|[\s({\[,;])
        user
        \s*[:=]
    )
    """,
)

# ---------------------------------------------------------------------------
# Default technical-term vocabulary for false-positive suppression
# ---------------------------------------------------------------------------
# Shipped default for the ``technical_terms`` config option. Code/infrastructure
# terms that Presidio's NER model sometimes misclassifies as PERSON entities
# (or that appear as sentence fragments that look like Title Case names).
# A PERSON match containing one of these terms receives a confidence penalty
# (see ``hint_penalty_single`` / ``hint_penalty_multiple``) rather than being
# rejected outright — aligns with "when in doubt, flag it".
#
# Entries are lowercase. Matching happens case-insensitively against
# whole words split from the matched text.
#
# Users can add to or opt out of this list via ``[plugins.presidio_pii]``
# ``technical_terms`` / ``technical_terms_exclude`` in ``.zeppelin.toml``
# (merged additively across config layers).
_DEFAULT_TECHNICAL_TERMS: list[str] = [
    # Core code/tech terms
    "api",
    "token",
    "key",
    "admin",
    "user",
    "system",
    "config",
    "manager",
    "handler",
    "controller",
    "service",
    "cache",
    "session",
    "request",
    "response",
    "client",
    "server",
    # Cloud/infrastructure acronyms
    "iam",
    "aws",
    "s3",
    "ec2",
    "vpc",
    "cdn",
    "nat",
    "dns",
    "ssl",
    "tls",
    "sqs",
    "sns",
    "rds",
    "eks",
    "ecs",
    "emr",
    "etl",
    "lambda",
    # Cloud platforms
    "gcp",
    "gcloud",
    "azure",
    # Container/orchestration
    "k8s",
    "kube",
    "kubernetes",
    "docker",
    # Infrastructure as Code
    "terraform",
    # Authentication/security acronyms
    "sso",
    "ldap",
    "oauth",
    "saml",
    "jwt",
    "mfa",
    "acl",
    "rbac",
    # General tech acronyms
    "sdk",
    "cli",
    "url",
    "uri",
    "http",
    "https",
    "ssh",
    "vpn",
    # CI/CD terms
    "ci",
    "cd",
    "cicd",
    # Common tech nouns that look like names
    "policy",
    "bucket",
    "queue",
    "topic",
    "cluster",
    "instance",
    "volume",
    "snapshot",
    "image",
    "container",
    # Step/workflow vocabulary (e.g., "Run Linting", "Setup Cloud" in GH Actions)
    "cloud",
    "run",
    "linting",
    "setup",
]


def _normalise_hint_entries(raw: list[str]) -> set[tuple[str, ...]]:
    """Normalise a list of hint-list strings into a set of word-tuples.

    Each raw entry is:
      1. Stripped of outer whitespace.
      2. Lowercased via ``str.lower()``.
      3. Split on any run of whitespace.
      4. Dropped entirely if the split yields zero tokens.
      5. Stored as ``tuple[str, ...]``.

    So ``"Fictitious Holdings"`` becomes ``("fictitious", "holdings")`` and ``"Cloud"``
    becomes ``("cloud",)``. Using a ``set[tuple[str, ...]]`` collapses
    duplicates and makes hit counting O(len(hints)) per match.
    """
    result: set[tuple[str, ...]] = set()
    for entry in raw:
        if not isinstance(entry, str):
            continue
        words = tuple(entry.strip().lower().split())
        if words:
            result.add(words)
    return result


# ---------------------------------------------------------------------------
# Name recovery from rejected PERSON entities
# ---------------------------------------------------------------------------

# Decomposed text stores an accent as a separate mark, which ``\w`` does not match.
_MARKS = r"\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
_APOSTROPHES = "'\u2019"
_LETTER = rf"[^\W\d_][{_MARKS}]*"

_NAME_WORD_RE = re.compile(
    rf"""(?x)
    (?<![\w{_MARKS}]) (?<![\w{_MARKS}]-)
    (?:
        # Not from inside a chain: each start would rescan the rest of it.
        (?P<initials> (?<!\.) (?<!\.-) {_LETTER}\. (?:-?{_LETTER}\.)* )
        |
        (?: '[tT] | (?:{_LETTER})+ (?:[{_APOSTROPHES}\-](?:{_LETTER})+)* ) (?![\w{_MARKS}]) (?!-\w)
    )
    """
)
_WRITTEN_ESCAPE_RE = re.compile(r"\\[nrt]")
# Markdown emphasis around a word; an underscore inside an identifier is not matched.
_EDGE_UNDERSCORE_RE = re.compile(
    rf"(?<!\w)_{{1,2}}(?=[^\W\d_]) | (?<=[^\W\d_]|[{_MARKS}])_{{1,2}}(?![\w{_MARKS}])", re.VERBOSE
)


def _name_runs(line: str) -> list[list[tuple[int, int]]]:
    """Group the name-like words of one line into runs of word offsets."""
    # Same length, so offsets keep pointing into ``line``.
    masked = _WRITTEN_ESCAPE_RE.sub("||", line)
    masked = _EDGE_UNDERSCORE_RE.sub(lambda m: "|" * len(m[0]), masked)
    runs: list[list[tuple[int, int]]] = [[]]
    after_initials = False
    for m in _NAME_WORD_RE.finditer(masked):
        start, end = m.span()
        word = m.group()
        if runs[-1]:
            gap = masked[runs[-1][-1][1] : start]
            # J.de Vries: initials written against the next word stay with it.
            if not (gap.isspace() or (after_initials and not gap)):
                runs.append([])
        after_initials = bool(m["initials"])

        if m["initials"]:
            capitalised = all(c.isupper() for c in word if c.isalpha())
            possessive = False
        else:
            # A string prefix (u'Klaus) is not part of the name; Dell'Orto is one word.
            prefix_is_lower = False
            for i, char in enumerate(word):
                if char.isupper():
                    break
                if char in _APOSTROPHES:
                    if prefix_is_lower and word[i + 1].isupper():
                        runs.append([])
                        start += i + 1
                        word = word[i + 1 :]
                        break
                elif char.islower():
                    prefix_is_lower = True
            possessive = word[-1] == "s" and word[-2:-1] in tuple(_APOSTROPHES)
            if possessive:
                word = word[:-2]
                end -= 2
            capitalised = word[0].isupper()

        name_like = (
            (capitalised or word.lower() in _CONNECTORS)
            and len(word) <= _MAX_NAME_WORD_LENGTH
            # ``\d`` misses superscript digits; the validator would void the whole run.
            and not any(c.isdigit() for c in word)
        )
        if name_like:
            runs[-1].append((start, end))
        if possessive or not name_like:
            runs.append([])
    return runs


def _recover_name_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Return the offsets in ``text`` of every reportable name in ``text[start:end]``."""
    spans: list[tuple[int, int]] = []
    line_start = start
    for line in text[start:end].splitlines(keepends=True):
        for run in _name_runs(line):
            while run:
                last = line[slice(*run[-1])]
                if not (last.islower() and last in _CONNECTORS):
                    break
                run.pop()
            if len(run) < 2:
                continue
            run_start, run_end = run[0][0], run[-1][1]
            name = line[run_start:run_end]
            # J.Bakker: initials against the surname make one word for the single-word rule.
            if len(name.split()) >= 2 and PresidioPiiPlugin._validate_person_name(name):
                spans.append((line_start + run_start, line_start + run_end))
        line_start += len(line)
    return spans


# ---------------------------------------------------------------------------
# spaCy models: installed packages only
# ---------------------------------------------------------------------------

# Letters only, so a model name derived from a code cannot name a path.
_LANGUAGE_CODE_RE = re.compile(r"[a-z]{2,3}")

_DISABLE_HINT = (
    "scan without person-name detection (CLI: --disable-plugin presidio_pii; TUI: Settings screen)"
)


def _model_installed(model_name: str) -> bool:
    """Whether ``model_name`` is an installed package.

    Presidio's download check and ``spacy.load`` ask the same function, so a
    model that passes here is neither downloaded nor looked up as a path.
    """
    import spacy.util

    return spacy.util.is_package(model_name)


def _install_commands(model_names: list[str], flags: str = "") -> str:
    return " and ".join(f"`python -m spacy download {name}{flags}`" for name in model_names)


def _wording(model_names: list[str]) -> tuple[str, str, str]:
    """Subject, verb and pronoun for one model or several."""
    if len(model_names) == 1:
        return "spaCy model", "is", "it"
    return "spaCy models", "are", "them"


# ---------------------------------------------------------------------------
# Process-wide NLP engine cache
# ---------------------------------------------------------------------------
# A spaCy pipeline for en_core_web_lg costs ~600 MB of RSS, almost all of it
# static word vectors.  Building one per plugin instance is pure waste: the
# engine is read-only during analysis, so every instance configured with the
# same models can share a single copy.  Measured without this cache: 750 MB
# RSS for one live instance, 1359 MB for two, and this plugin's own test suite
# exhausted an 8 GiB CI runner and was OOM-killed.
#
# Key: the *resolved* ``(lang_code, model_name)`` pairs, not the raw
# ``languages`` list.  Two instances asking for the same models share one
# engine; instances asking for different models get their own.  Resolving
# through _get_model_name() first means a future change to the language ->
# model mapping cannot make two genuinely different model sets collide on the
# same key.  Order is preserved rather than sorted: SpacyNlpEngine.load()
# stores models in a dict keyed by lang_code, so ordering has no semantic
# effect, and keeping it means the engine built here is byte-for-byte the one
# the previous per-instance code would have built.
#
# functools.cache rather than a bounded lru_cache: an evicted engine would
# still be referenced by the AnalyzerEngine holding it, so eviction would not
# free the memory — it would just build a second copy on the next call.
#
# Thread-safety: this shares one spaCy pipeline across every plugin instance in
# the process.  Scanning is single-threaded today (zeppelin.scanner runs
# plugins sequentially, with no thread or process pool), so concurrent use
# cannot arise.  If scanning ever moves to threads, revisit this: spaCy
# pipelines are not documented as thread-safe for concurrent ``__call__``, and
# this cache would need a lock or per-thread engines.
@cache
def _shared_nlp_engine(models: tuple[tuple[str, str], ...]) -> Any:
    """Build (or reuse) the Presidio NLP engine for a resolved model set.

    ``models`` is a hashable tuple of ``(lang_code, model_name)`` pairs.

    Exceptions are deliberately allowed to propagate: ``functools.cache``
    stores a result only on successful return, so a failed engine build is
    never memoised as a success and the next call retries it.
    ``_init_analyzer`` depends on that to keep raising ``PluginInitError`` for
    a model that cannot be loaded.

    Callers pass only models that ``_model_installed`` accepted: Presidio
    downloads a model that is not a package, and spaCy loads a directory of
    that name.
    """
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    nlp_config = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": lang, "model_name": model} for lang, model in models],
    }
    return NlpEngineProvider(nlp_configuration=nlp_config).create_engine()


class PresidioPiiPlugin:
    """NER-based PII detection using Microsoft Presidio.

    Detects person names and locations via Named Entity Recognition.
    Requires a spaCy model: python -m spacy download en_core_web_lg
    (presidio-analyzer is bundled with zeppelin's base install.)

    Configuration (all optional)::

        [plugins.presidio_pii]
        enabled_entities = ["PERSON"]
        ner_confidence_factor = 0.65
        single_name_penalty = 0.5
        min_score = 0.3
        max_file_size = 500000
        languages = ["en"]
    """

    name = "presidio_pii"
    # The scan cache replays only results stored under this exact version.
    version = "0.5.0"
    categories: ClassVar[list[Category]] = [Category.PII]
    # Values printed in reports (see zeppelin.redaction): the entity type and
    # recognizer name (fixed vocabularies), scores, counts and a flag. None of
    # them carries the matched text.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {
            "co_occurrence_applied",
            "entity_type",
            "hint_fired_count",
            "hint_penalty_applied",
            "presidio_score",
            "recognizer",
        }
    )

    def __init__(self) -> None:
        self._analyzer: Any = None  # Lazy init -- typed as Any to avoid import
        self._enabled_entities: list[str] = ["PERSON"]
        self._ner_confidence_factor: float = 0.65
        self._single_name_penalty: float = 0.5
        self._min_score: float = 0.3
        self._max_file_size: int = _DEFAULT_MAX_FILE_SIZE
        self._languages: list[str] = ["en"]
        # Effective false-positive hint set (post-merge, post-exclude). Each
        # entry is a tuple of lowercased words; a multi-word entry requires
        # every word to be present in the matched text's word set.
        self._effective_hints: set[tuple[str, ...]] = _normalise_hint_entries(
            _DEFAULT_TECHNICAL_TERMS
        )
        self._hint_penalty_single: float = 0.25
        self._hint_penalty_multiple: float = 0.35

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="enabled_entities",
                type="list[str]",
                default=["PERSON"],
                description="Presidio entity types to detect",
            ),
            ConfigOption(
                key="ner_confidence_factor",
                type="float",
                default=0.65,
                description="Base confidence factor for NER-detected entities",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="single_name_penalty",
                type="float",
                default=0.5,
                description="Confidence multiplier for single-token names",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="min_score",
                type="float",
                default=0.3,
                description="Minimum Presidio score to consider a match",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="max_file_size",
                type="int",
                default=16_000_000,
                description="Skip files larger than this (bytes)",
                min=0,
            ),
            ConfigOption(
                key="languages",
                type="list[str]",
                default=["en"],
                description=(
                    "Language codes for the NER models (e.g., en, nl, de). "
                    "Each needs its spaCy model installed."
                ),
            ),
            ConfigOption(
                key="technical_terms",
                type="list[str]",
                default=_DEFAULT_TECHNICAL_TERMS,
                description=(
                    "Words treated as evidence that a detected PERSON is a false positive. "
                    "Ships with tech/infra defaults; additional entries from org/repo config "
                    "are merged in additively. Case-insensitive, word-level match."
                ),
            ),
            ConfigOption(
                key="technical_terms_exclude",
                type="list[str]",
                default=[],
                description=(
                    "Entries to remove from the merged technical_terms list. "
                    "Use this when a default term collides with a real name in your "
                    "organisation (e.g., 'key' is a documented Dutch/German surname — "
                    "add technical_terms_exclude = [\"key\"] if someone named 'De Key' "
                    "or 'Van Key' is being suppressed). Merged additively across config layers."
                ),
            ),
            ConfigOption(
                key="false_positive_hints",
                type="list[str]",
                default=[],
                description=(
                    "Repo- or org-specific words known not to be person names "
                    "(company names, project codenames). Same penalty semantics as "
                    "technical_terms. Merged additively across config layers."
                ),
            ),
            ConfigOption(
                key="false_positive_hints_exclude",
                type="list[str]",
                default=[],
                description=(
                    "Entries to remove from the merged false_positive_hints list. "
                    "Merged additively across config layers."
                ),
            ),
            ConfigOption(
                key="hint_penalty_single",
                type="float",
                default=0.25,
                description=(
                    "Confidence penalty when a PERSON match contains exactly one "
                    "entry from the merged hints lists."
                ),
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="hint_penalty_multiple",
                type="float",
                default=0.35,
                description=(
                    "Confidence penalty when a PERSON match contains two or more "
                    "distinct entries from the merged hints lists."
                ),
                min=0.0,
                max=1.0,
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        """Apply plugin-specific configuration."""
        if "enabled_entities" in config:
            self._enabled_entities = list(config["enabled_entities"])
        if "ner_confidence_factor" in config:
            self._ner_confidence_factor = float(config["ner_confidence_factor"])
        if "single_name_penalty" in config:
            self._single_name_penalty = float(config["single_name_penalty"])
        if "min_score" in config:
            self._min_score = float(config["min_score"])
        if "max_file_size" in config:
            self._max_file_size = int(config["max_file_size"])
        if "languages" in config:
            self._languages = list(config["languages"])

        # --- False-positive hint lists ---------------------------------
        # Effective set = (technical_terms + false_positive_hints)
        #                 minus (technical_terms_exclude + false_positive_hints_exclude)
        # Each entry is normalised to a tuple of lowercased words.
        tt_raw = config.get("technical_terms", _DEFAULT_TECHNICAL_TERMS)
        tte_raw = config.get("technical_terms_exclude", [])
        fph_raw = config.get("false_positive_hints", [])
        fphe_raw = config.get("false_positive_hints_exclude", [])

        tt = _normalise_hint_entries(list(tt_raw))
        tte = _normalise_hint_entries(list(tte_raw))
        fph = _normalise_hint_entries(list(fph_raw))
        fphe = _normalise_hint_entries(list(fphe_raw))

        self._effective_hints = (tt | fph) - (tte | fphe)

        if "hint_penalty_single" in config:
            self._hint_penalty_single = float(config["hint_penalty_single"])
        if "hint_penalty_multiple" in config:
            self._hint_penalty_multiple = float(config["hint_penalty_multiple"])

    def scan(self, context: ScanContext) -> list[Finding]:
        """Scan files for unstructured PII using Presidio NER."""
        # Suppress presidio-analyzer library logs (keep only ERROR level)
        logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)

        self._init_analyzer()

        findings: list[Finding] = []
        for rel_path in context.files:
            text = read_text(context.root / rel_path, max_size=self._max_file_size)
            if text is None:
                continue
            findings.extend(self._analyze_text(text, str(rel_path)))
        return findings

    # ------------------------------------------------------------------
    # Lazy initialization
    # ------------------------------------------------------------------

    def _init_analyzer(self) -> None:
        """Lazy-init Presidio AnalyzerEngine. Raises PluginInitError on failure.

        Init failures are fatal under the strict-init policy: a configured
        plugin that cannot start must not silently degrade, since the user
        would be left believing every detector ran.

        The heavyweight spaCy pipeline comes from the process-wide
        ``_shared_nlp_engine`` cache; only the lightweight ``AnalyzerEngine``
        wrapper (recognizer registry, context enhancer) is per-instance.
        """
        if self._analyzer is not None:
            return

        models = self._resolve_models()
        model_names = [model for _, model in models]

        try:
            from presidio_analyzer import AnalyzerEngine

            self._require_installed(models)
            nlp_engine = _shared_nlp_engine(models)
            self._analyzer = AnalyzerEngine(nlp_engine=nlp_engine)
            logger.info("Presidio initialized with languages=%s", self._languages)
        except PluginInitError:
            raise
        except ImportError as e:
            # presidio-analyzer is a hard runtime dependency. A failed import
            # means a broken install, not a degraded-but-running state — surface
            # it loudly with reinstall guidance rather than the generic
            # "NLP engine failed" message below, which points at the wrong cause.
            raise PluginInitError(
                self.name,
                f"presidio-analyzer is not importable ({e}). This is a broken "
                f"install — reinstall zeppelin (e.g. pip install zeppelin).",
            ) from e
        except SystemExit as e:
            # SystemExit is a BaseException — must be caught explicitly so it
            # doesn't propagate out of the Textual worker thread.
            code = "unknown" if e.code is None else e.code
            raise PluginInitError(
                self.name,
                f"Presidio NLP engine exited during initialization (exit code {code})",
            ) from e
        except OSError as e:
            subject, verb, pronoun = _wording(model_names)
            # --force-reinstall: the installer leaves a package of the same version alone.
            raise PluginInitError(
                self.name,
                f"{subject} {', '.join(model_names)} {verb} installed but could not be "
                f"loaded: {e}. Reinstall {pronoun} with "
                f"{_install_commands(model_names, ' --force-reinstall')}",
            ) from e
        except Exception as e:
            raise PluginInitError(
                self.name,
                f"Presidio NLP engine failed to initialize: {e}",
            ) from e

    def _resolve_models(self) -> tuple[tuple[str, str], ...]:
        """Map ``languages`` to ``(lang_code, model_name)`` pairs.

        Raises PluginInitError for an empty list or an entry that is not a
        language code.
        """
        if not self._languages:
            raise PluginInitError(
                self.name,
                "[plugins.presidio_pii] languages is empty: list at least one language "
                f'code such as "en", or {_DISABLE_HINT}',
            )
        for lang in self._languages:
            if not isinstance(lang, str) or not _LANGUAGE_CODE_RE.fullmatch(lang):
                raise PluginInitError(
                    self.name,
                    f"invalid entry {lang!r} in [plugins.presidio_pii] languages: expected "
                    'a language code of two or three lowercase letters, such as "en", '
                    '"nl" or "de"',
                )
        return tuple((lang, self._get_model_name(lang)) for lang in self._languages)

    def _require_installed(self, models: tuple[tuple[str, str], ...]) -> None:
        """Raise PluginInitError naming every model that is not an installed package."""
        missing = [(lang, model) for lang, model in models if not _model_installed(model)]
        if not missing:
            return
        named = ", ".join(f"{model} (language {lang!r})" for lang, model in missing)
        model_names = [model for _, model in missing]
        subject, verb, pronoun = _wording(model_names)
        raise PluginInitError(
            self.name,
            f"{subject} {named} {verb} not installed, and Zeppelin never downloads a model "
            f"during a scan. Install {pronoun} with {_install_commands(model_names)}, "
            f"or {_DISABLE_HINT}",
        )

    def _get_model_name(self, lang_code: str) -> str:
        """Get the spaCy model name for a language code."""
        defaults = {
            "en": "en_core_web_lg",
            "nl": "nl_core_news_lg",
            "de": "de_core_news_lg",
            "xx": "xx_ent_wiki_sm",
        }
        return defaults.get(lang_code, f"{lang_code}_core_news_lg")

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------

    @staticmethod
    def _chunk_text(text: str) -> list[tuple[int, str]]:
        """Split text into chunks at newline boundaries to stay under spaCy's max_length.

        Returns a list of (char_offset, chunk) pairs. Splitting at newlines keeps
        lines whole so that global line-number computation remains accurate after
        adding chunk_offset back.
        """
        if len(text) <= _SPACY_CHUNK_CHARS:
            return [(0, text)]
        chunks: list[tuple[int, str]] = []
        start = 0
        while start < len(text):
            end = min(start + _SPACY_CHUNK_CHARS, len(text))
            if end < len(text):
                newline = text.rfind("\n", start, end)
                if newline > start:
                    end = newline + 1
                else:
                    # No newline in range — pathological input (e.g. minified JSON).
                    # Cut mid-character; a name straddling the boundary will be missed.
                    logger.debug(
                        "No newline found in chunk [%d, %d) — cutting mid-line; "
                        "names spanning the boundary may be missed",
                        start,
                        end,
                    )
            chunks.append((start, text[start:end]))
            start = end
        return chunks

    def _analyze_text(self, text: str, file_path: str) -> list[Finding]:
        """Run Presidio on a single file's text and return findings."""
        findings: list[Finding] = []
        chunks = self._chunk_text(text)
        if len(chunks) > 1:
            logger.debug("Chunked %s into %d segments for NER", file_path, len(chunks))

        # Newline-offset index for the FULL text, built lazily on the first
        # chunk that yields results and reused across chunks (offsets are
        # global via chunk_offset). A file with no results builds nothing.
        newline_offsets: list[int] | None = None

        for chunk_offset, chunk in chunks:
            for lang in self._languages:
                try:
                    results = self._analyzer.analyze(
                        text=chunk,
                        language=lang,
                        entities=self._enabled_entities,
                        score_threshold=self._min_score,
                    )
                except Exception:
                    logger.warning(
                        "Presidio analysis failed for %s (lang=%s)", file_path, lang, exc_info=True
                    )
                    continue

                if results and newline_offsets is None:
                    newline_offsets = line_index(text)

                for result in results:
                    global_start = chunk_offset + result.start
                    global_end = chunk_offset + result.end
                    findings.extend(
                        self._make_findings(
                            result, file_path, text, newline_offsets, global_start, global_end
                        )
                    )
        return findings

    def _make_findings(
        self,
        result: Any,
        file_path: str,
        text: str,
        newline_offsets: list[int],
        global_start: int,
        global_end: int,
    ) -> list[Finding]:
        """Convert one Presidio result to findings, recovering names from a rejected PERSON."""
        entity_text = text[global_start:global_end].strip()
        recover = (
            result.entity_type == "PERSON"
            and len(entity_text.split()) > 1
            and not self._validate_person_name(entity_text)
        )
        spans = (
            _recover_name_spans(text, global_start, global_end)
            if recover
            else [(global_start, global_end)]
        )
        candidates = (
            self._make_finding(result, file_path, text, newline_offsets, start, end)
            for start, end in spans
        )
        findings = [finding for finding in candidates if finding is not None]
        if recover:
            logger.debug(
                "Rejected PERSON entity '%s' in %s -- failed name validation, names recovered: %d",
                mask(entity_text),
                file_path,
                len(findings),
            )
        return findings

    def _make_finding(
        self,
        result: Any,
        file_path: str,
        text: str,
        newline_offsets: list[int],
        global_start: int | None = None,
        global_end: int | None = None,
    ) -> Finding | None:
        """Convert a Presidio RecognizerResult to a Zeppelin Finding.

        ``newline_offsets`` is the newline-offset index for the full ``text``
        (from ``line_index``), built once per file in ``_analyze_text`` and
        reused for every result. It is required: callers build it once and
        thread it in, so the O(file_size)-per-finding prefix scan this plugin
        used to pay is never reintroduced via this helper.

        global_start / global_end are character offsets into the full ``text``.
        When text was chunked before passing to Presidio, these carry the
        chunk_offset-adjusted positions; otherwise they fall back to result.start
        / result.end (which are already global when no chunking occurred).
        """
        entity_type = result.entity_type
        if entity_type not in _ENTITY_RULE_MAP:
            return None

        rule_id, severity = _ENTITY_RULE_MAP[entity_type]
        start = global_start if global_start is not None else result.start
        end = global_end if global_end is not None else result.end
        matched_text = text[start:end].strip()

        # Extract the surrounding line — needed for both validation and context
        # confidence boosting.
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end == -1:
            line_end = len(text)
        line = text[line_start:line_end]

        # Reject single-word PERSON matches entirely. Presidio returns the same
        # confidence (0.85) for real names ("Lars"), Dutch verbs ("Heb"), and brand
        # names ("Okta"). With no signal to differentiate, single words are noise.
        # Multi-word matches ("Jan de Vries") have structural evidence we can trust.
        if entity_type == "PERSON" and len(matched_text.split()) == 1:
            logger.debug(
                "Rejected single-word PERSON entity '%s' in %s",
                mask(matched_text),
                file_path,
            )
            return None

        # Post-NER validation: reject PERSON entities that don't look like names
        if entity_type == "PERSON" and not self._validate_person_name(matched_text):
            logger.debug(
                "Rejected PERSON entity '%s' in %s -- failed name validation",
                mask(matched_text),
                file_path,
            )
            return None

        # Post-NER validation: reject LOCATION entities that look like config/infra
        if entity_type == "LOCATION" and not self._validate_location(matched_text, line):
            logger.debug(
                "Rejected LOCATION entity '%s' in %s -- failed location validation",
                mask(matched_text),
                file_path,
            )
            return None

        # PERSON findings also surface the structural tier so we can flag
        # Tier 1 (context-confirmed) findings as already having had the
        # context keyword counted.  See design.md Decision 5.
        if entity_type == "PERSON":
            confidence, tier, hint_fired_count, hint_penalty_applied = self._person_confidence(
                result.score, matched_text, line
            )
        else:
            confidence = self._map_confidence(result.score, entity_type, matched_text, line)
            tier = 0  # LOCATION / other: no tier semantics, never sets the flag.
            hint_fired_count = 0
            hint_penalty_applied = 0.0

        # Below absolute minimum -- not worth reporting
        if confidence < 0.05:
            return None

        line_number = compute_line_number(newline_offsets, start)

        recognizer = "unknown"
        if hasattr(result, "recognition_metadata") and result.recognition_metadata:
            recognizer = result.recognition_metadata.get("recognizer_name", "unknown")

        metadata: dict[str, Any] = {
            "entity_type": entity_type,
            "presidio_score": result.score,
            "recognizer": recognizer,
        }
        # Tier 1 PERSON findings already used the on-line context keyword as
        # primary evidence.  Downstream context-adjustment passes
        # (file-type boost, co-occurrence boost) must not count the same
        # keyword twice; reuse the existing ``co_occurrence_applied`` flag
        # to signal "context already counted".
        if tier == 1:
            metadata["co_occurrence_applied"] = True
        if hint_fired_count > 0:
            metadata["hint_fired_count"] = hint_fired_count
            metadata["hint_penalty_applied"] = hint_penalty_applied

        return Finding(
            rule_id=rule_id,
            category=Category.PII,
            severity=severity,
            confidence=confidence,
            file_path=file_path,
            line_number=line_number,
            match=matched_text,
            description=f"{entity_type} detected by NER",
            plugin=self.name,
            metadata=metadata,
        )

    def _map_confidence(
        self,
        presidio_score: float,
        entity_type: str,
        matched_text: str,
        line: str = "",
    ) -> float:
        """Map Presidio NER result to Zeppelin confidence.

        For PERSON entities, confidence is determined by our own structural
        evidence tiers rather than by scaling Presidio's uninformative flat
        score.  See the module docstring for full rationale.

        For LOCATION entities (opt-in), the legacy discount model is retained:
        presidio_score * ner_confidence_factor, with an additional penalty for
        single-word matches.

        Presidio's raw score still serves as a floor check for PERSON: if the
        NER model scored below 0.5, we cap confidence at 0.55 regardless of
        structural tier.  A low NER score means the model's internal features
        didn't strongly support the entity classification — that uncertainty
        is real signal even when our structural checks pass.
        """
        if entity_type == "PERSON":
            confidence, _tier, _hits, _penalty = self._person_confidence(
                presidio_score, matched_text, line
            )
            return confidence

        # LOCATION: legacy discount model (location detection is opt-in and
        # has its own validation layer; the tier model is PERSON-specific).
        confidence = presidio_score * self._ner_confidence_factor
        if len(matched_text.strip().split()) == 1:
            confidence *= self._single_name_penalty
        return max(0.0, min(0.99, confidence))

    def _person_confidence(
        self, presidio_score: float, matched_text: str, line: str
    ) -> tuple[float, int, int, float]:
        """Compute evidence-based confidence for a PERSON entity.

        Returns ``(confidence, tier)`` where ``tier`` is 1, 2, or 3:
          Tier 1 (0.85) — Context-confirmed: multi-word name + context keyword.
          Tier 2 (0.70) — Strong structural: 3+ words or 2+ significant words.
          Tier 3 (0.52) — Moderate structural: exactly 2 words, no connectors.

        If Presidio scored below 0.5, cap at 0.55 (LOW trust) regardless of
        the structural tier.  Zero Presidio score produces ``(0.0, tier)``.

        After the tier/floor logic, the graduated false-positive hint penalty
        is applied: if the matched text contains one entry from the merged
        hints set, subtract ``_hint_penalty_single``; if it contains two or
        more distinct entries, subtract ``_hint_penalty_multiple`` instead.
        See design.md Decision 1 for rationale.
        """
        words = matched_text.strip().split()
        significant = [w for w in words if w.lower() not in _CONNECTORS]
        has_context = self._has_name_context(line)

        # Determine the structural tier and apply tiered confidence adjustments
        tier_adjustments = {
            1: -0.05,  # Context-confirmed: 0.90 → 0.85 CONFIRMED
            2: -0.12,  # Strong structural: 0.82 → 0.70 REVIEW
            3: -0.20,  # Moderate structural: 0.72 → 0.52 LOW
        }

        if has_context and len(words) >= 2:
            # Tier 1: multi-word name with context label on the same line.
            # Two independent lines of evidence: structure + label.
            base_confidence = 0.90
            tier = 1
        elif len(words) >= 3 or len(significant) >= 2:
            # Tier 2: rich name structure — multiple components indicate a
            # real name rather than a code artifact or Title Case phrase.
            # "Jan de Vries" -> words=3, significant=2 -> Tier 2.
            # "Klaus Mueller" -> words=2, significant=2 -> Tier 2.
            base_confidence = 0.82
            tier = 2
        else:
            # Tier 3: exactly 2 words, only 1 significant (e.g., "Van Halen"
            # where "Van" is a connector and "Halen" is significant).
            # Less structural evidence, but still multi-word.
            base_confidence = 0.72
            tier = 3

        # Zero Presidio score short-circuits to zero confidence but still
        # carries the structural tier — the caller may want to log it.
        if presidio_score <= 0.0:
            return 0.0, tier, 0, 0.0

        confidence = base_confidence + tier_adjustments[tier]

        logger.debug(
            "PERSON '%s' assigned Tier %d (words=%d, significant=%d, context=%s), "
            "base_confidence=%.2f, adjustment=%.2f, adjusted_confidence=%.2f",
            mask(matched_text),
            tier,
            len(words),
            len(significant),
            "yes" if has_context else "no",
            base_confidence,
            tier_adjustments[tier],
            confidence,
        )

        # Floor check: if the NER model itself was uncertain (score < 0.5),
        # cap confidence.  The model's uncertainty is real signal — it means
        # the internal features (word embeddings, surrounding context) didn't
        # strongly support this being a person name.
        if presidio_score < 0.5:
            confidence = min(confidence, 0.55)

        # Graduated false-positive hint penalty.  Build the match's word set
        # once (lowercased), then count how many effective-hint entries fit
        # entirely inside it (multi-word entries require every word present).
        # One hit -> single penalty.  Two or more distinct hits -> stronger
        # multiple penalty.  Duplicate words in the matched text collapse
        # via the set — "Cloud Cloud Foundation" counts "cloud" once.
        hits = 0
        penalty_applied = 0.0
        if self._effective_hints:
            match_words_lower = {w.lower() for w in matched_text.split()}
            fired: list[tuple[str, ...]] = [
                entry
                for entry in self._effective_hints
                if all(word in match_words_lower for word in entry)
            ]
            hits = len(fired)
            if hits >= 2:
                original_confidence = confidence
                penalty_applied = self._hint_penalty_multiple
                confidence -= penalty_applied
                logger.debug(
                    "PERSON '%s' multi-hit hint penalty: %d entries fired (%s), "
                    "original=%.2f, new=%.2f",
                    mask(matched_text),
                    hits,
                    fired,
                    original_confidence,
                    confidence,
                )
            elif hits == 1:
                original_confidence = confidence
                penalty_applied = self._hint_penalty_single
                confidence -= penalty_applied
                logger.debug(
                    "PERSON '%s' single-hit hint penalty: entry %s fired, original=%.2f, new=%.2f",
                    mask(matched_text),
                    fired[0],
                    original_confidence,
                    confidence,
                )

        return max(0.0, min(0.99, confidence)), tier, hits, penalty_applied

    # Cached: a minified file has thousands of names on one line, and each
    # one would search the whole line again.
    @staticmethod
    @lru_cache(maxsize=8)
    def _has_name_context(line: str) -> bool:
        """Check whether the line contains a keyword indicating a person-name field.

        Used to promote PERSON entities from Tier 2/3 to Tier 1 (context-
        confirmed).  Only high-signal keywords that explicitly label a name
        field are matched.  See ``_NAME_CONTEXT_RE`` for the full list.
        """
        return bool(_NAME_CONTEXT_RE.search(line))

    # ------------------------------------------------------------------
    # Post-NER name validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_person_name(matched_text: str) -> bool:
        """Check whether a PERSON entity looks like a plausible Western name.

        Called after Presidio returns a PERSON entity but before creating a
        Finding.  Returns True if the match is plausible, False to suppress.

        Validation rules (applied in order):

        1. **Strip and split**: Tokenize on whitespace.  Empty / whitespace-only
           matches are rejected.

        2. **Separate connectors from significant words**: Words whose lowercase
           form is in ``_CONNECTORS`` (van, de, von, ...) are classified as
           connectors.  All other words are "significant".

        3. **Digit check**: Reject if any word contains digits.  Person names
           don't contain numbers; this catches codes like "IGA001", "JML008".

        4. **Word length check**: If any significant word exceeds
           ``_MAX_NAME_WORD_LENGTH`` characters, reject.  Real name components
           are rarely this long; this catches Dutch/German compound words swept
           into a PERSON span.

        5. **Title Case check** (multi-word only): ALL significant words must
           be capitalized (Title Case or ALL CAPS).  This is the primary
           false-positive filter — it is language-agnostic and catches any
           sentence fragment where a function word was capitalized only because
           it started the sentence (e.g. "Je toegangsverzoek", "Bedankt voor",
           "The system").  Single-word matches skip this check — their
           confidence is handled by the single-name penalty instead.

        Why Title Case works:
        - Person names are proper nouns: "Jan de Vries", "Klaus Mueller",
          "Maria Elena Rodriguez" — all significant words are capitalized.
        - Function-word false positives are sentence fragments: "Je toegangs-
          verzoek" — only the first word is capitalized because of sentence
          position, not because it is a proper noun.
        - This rule replaces a 250-word per-language stoplist with a single
          structural check that works for Dutch, German, English, and any
          language that capitalizes proper nouns.

        Edge cases handled:
        - "De Vries": "De" is a connector, "Vries" is significant and
          capitalized.  Passes.
        - "Van Halen": "Van" is a connector, "Halen" is capitalized.  Passes.
        - "Jan de Vries": significant = ["Jan", "Vries"], both capitalized.
          Passes.
        - "Je toegangsverzoek": significant = ["Je", "toegangsverzoek"],
          "toegangsverzoek" is lowercase.  Rejected.
        - "Bedankt voor uw medewerking": significant = ["Bedankt", "voor",
          "uw", "medewerking"], multiple lowercase words.  Rejected.
        - "MUELLER": all-caps single word.  Passes (single-name penalty).
        - "JAN DE VRIES": significant = ["JAN", "VRIES"], both uppercase.
          Passes.
        """
        words = matched_text.split()
        if not words:
            return False

        # Separate connectors from significant words, preserving order
        significant: list[str] = []
        for w in words:
            if w.lower() not in _CONNECTORS:
                significant.append(w)

        # A match consisting entirely of connectors (e.g., "van de") is not a name
        if not significant:
            return False

        # Rule 3: Reject if any word contains digits. Person names don't contain
        # numbers; this catches codes like "IGA001", "GEN001", "JML008".
        if any(any(c.isdigit() for c in w) for w in words):
            return False

        # Rule 4: No significant word may be excessively long
        for w in significant:
            if len(w) > _MAX_NAME_WORD_LENGTH:
                return False

        # Rule 5: Multi-word matches require ALL significant words to be
        # capitalized (Title Case or ALL CAPS).  A word is "capitalized" if
        # its first character is uppercase.
        #
        # This catches sentence fragments where only the first word is
        # capitalized due to sentence position: "Je toegangsverzoek" has
        # "toegangsverzoek" in lowercase, so it is rejected.  Real names
        # like "Jan de Vries" have all significant words capitalized.
        #
        # Single-word matches skip this check — the single-name penalty in
        # _map_confidence() handles their confidence reduction.
        if len(words) > 1:
            return all(w[0].isupper() for w in significant)

        return True

    # ------------------------------------------------------------------
    # Post-NER location validation
    # ------------------------------------------------------------------

    # Pattern for infrastructure/config context on the same line as the match.
    # These indicate the "location" is a configuration value, not PII.
    _INFRA_CONTEXT_RE = re.compile(
        r"""(?ix)              # case-insensitive, verbose
        (?:
            timezone\s*=       |  # timezone = "Europe/Amsterdam"
            tz\s*=             |  # tz = "CET"
            region\s*=         |  # region = "eu-west-1"
            locale\s*=         |  # locale = "nl_NL"
            AWS_REGION         |  # AWS_REGION=us-east-1
            AWS_DEFAULT_REGION |
            TIMEZONE           |  # TIMEZONE=Europe/Amsterdam
            TZ\s*=             |  # TZ=UTC
            time_zone\s*=      |  # time_zone = "Europe/Amsterdam"
            time[-_]?zone      |  # any other timezone pattern
            availability.zone  |  # availability_zone = "eu-west-1a"
            location\s*=       |  # location = "westeurope" (Azure)
            data.center           # data_center = "AMS01"
        )
        """,
    )

    # Pattern for alphanumeric codes: strings that contain both digits and
    # uppercase letters.  Matches things like "JML008", "US-EAST-1", "AMS01",
    # "EU_WEST_2".  Real location names in prose do not contain digits.
    # We use a lookahead to require both a digit and an uppercase letter
    # somewhere in the string, regardless of separators.
    _ALPHANUM_CODE_RE = re.compile(r"(?=.*[A-Z])(?=.*\d)")

    @staticmethod
    def _validate_location(matched_text: str, line: str) -> bool:
        """Check whether a LOCATION entity is plausible PII rather than config/infra.

        Called after Presidio returns a LOCATION entity but before creating a
        Finding.  Returns True if the match is plausible PII, False to suppress.

        Validation rules (applied in order):

        1. **Very short matches**: Reject matches shorter than 3 characters.
           Two-letter country codes ("US", "NL") are too ambiguous to be
           actionable PII.

        2. **Timezone patterns**: Reject if the match contains a "/" character.
           IANA timezone identifiers (Europe/Amsterdam, America/New_York) are
           infrastructure configuration, not PII locations.

        3. **Alphanumeric codes**: Reject if the match contains digits mixed
           with uppercase letters (JML008, US-EAST-1, AMS01).  Real location
           names in prose do not contain digits.

        4. **Infrastructure context**: Reject if the surrounding line contains
           infrastructure/config keywords (timezone=, region=, AWS_REGION, etc.).
           These indicate the location is a configuration value.

        5. **Single-word locations**: Do not reject, but these receive a
           confidence penalty via ``_map_confidence()`` (same as single-word
           PERSON entities).  "Amsterdam" alone is ambiguous; "Amsterdam,
           Netherlands" in prose is more likely PII.
        """
        stripped = matched_text.strip()

        # Rule 1: Very short matches are too ambiguous
        if len(stripped) < 3:
            return False

        # Rule 2: Timezone identifiers contain "/"
        if "/" in stripped:
            return False

        # Rule 3: Alphanumeric codes (digits mixed with uppercase)
        if PresidioPiiPlugin._ALPHANUM_CODE_RE.search(stripped):
            return False

        # Rule 4: Infrastructure/config context on the same line
        return not PresidioPiiPlugin._INFRA_CONTEXT_RE.search(line)


registry.register(PresidioPiiPlugin, default_enabled=True)
