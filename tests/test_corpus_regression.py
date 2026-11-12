"""Regression test: the sample corpus must scan to the committed expectation.

``tests/corpus/synthetic-sensitive-data`` is a synthetic enterprise codebase
(CSV exports, ``.env`` files, credential files, certificates, logs, mail,
infrastructure config). Scanning it with the default plugin set must produce
exactly the findings recorded in ``tests/corpus/expected-findings.tsv``, so a
change in detection shows up as a diff of that file in the pull request
instead of depending on someone remembering to run a manual scan.

Design decisions, each of them load-bearing:

* **The corpus is copied out of the repository before it is scanned.** The
  result must be what a user scanning that tree gets, whatever checkout
  surrounds it. A scan framed on this repository (a single corpus file,
  several paths, or ``zeppelin scan .``) applies the repository's own
  ``.zeppelin-allow`` and the ``exclude_paths`` entry that keeps the corpus
  out of the repository's own scan, so the corpus comes back partly accepted
  or not scanned at all. A lone directory argument frames on itself today;
  the copy keeps the result independent of how that frame is resolved.
* **The corpus is the set of git-tracked files in that directory.** Only
  those are copied and counted. Ignored files that a working tree collects
  (a ``.zeppelin-cache.json`` from a hand scan, ``__pycache__``) are not part
  of it; a file that is neither tracked nor ignored fails the test by name,
  because it is probably a fixture that still needs ``git add``.
* **Real detectors, never stubs.** The test is marked ``real_gitleaks`` so the
  autouse fixture in ``conftest.py`` cannot neutralise gitleaks. In CI a
  missing or wrongly versioned detector or detection library fails the test.
  On a contributor machine a *missing* one skips it with the install hint
  (the suite already degrades that way for gitleaks, and CI stays
  authoritative); one of a *different version* still runs, and a failure
  then names the version difference as a possible cause.
* **The expectation is tied to the pinned versions of what detects**: the
  external detectors (gitleaks and the spaCy model, pinned in
  ``.github/actions/scan/action.yml``) and the Python libraries whose
  releases can move a finding (pinned in ``uv.lock``, which CI installs).
  They are written into the expectation file, so bumping a pin forces a
  regeneration and a reviewed diff.
* **Matched text is not recorded**, only its length: the expectation holds no
  secret, yet a detector that starts matching a different span is caught.

Regenerate the expectation with::

    pytest tests/test_corpus_regression.py --update-corpus-expectation

and review the diff. Regeneration is refused in CI and with detectors that do
not match the pins. The same command rewrites the generated "Expected
findings" line of each per-file section in ``tests/corpus/README.md``, which
a test keeps in step with the expectation; the notes around those lines are
written by hand.
"""

import importlib.metadata
import os
import shutil
import subprocess
import tomllib
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

from tests.corpus_paths import (
    CORPUS_DIR,
    CORPUS_ROOT,
    CORPUS_ROOT_FILES,
    CORPUS_ROOT_RELATIVE,
    EXPECTATION,
    REPO_ROOT,
    corpus_files,
    corpus_root_files,
    outside_the_dataset,
    tracked_files,
    untracked_files,
)
from zeppelin.config import find_project_root, load_config
from zeppelin.models import Category, Finding, ScanResult, TrustLevel
from zeppelin.plugins.base import registry
from zeppelin.scanner import Scanner

SCAN_ACTION = REPO_ROOT / ".github" / "actions" / "scan" / "action.yml"
UV_LOCK = REPO_ROOT / "uv.lock"
README = CORPUS_ROOT / "README.md"

SPACY_MODEL = "en_core_web_lg"

# The Python libraries whose own releases can change what the corpus scan
# reports, by their normalised names as uv.lock spells them:
#
# * phonenumbers: regex_pii keeps a phone number only if it is valid in the
#   numbering-plan metadata, which every release updates. The corpus uses
#   unissued ranges on purpose, and a release that issues one adds a finding.
# * email-validator: regex_pii keeps an address only if it validates; the
#   syntax rules and the special-use domain list change between releases.
# * presidio-analyzer and spacy: presidio_pii reports the PERSON entities the
#   spaCy pipeline finds, so tokenisation and entity spans move with either.
#   The model has its own pin on the "detectors" line.
# * pyyaml: structured_pii reads keys and values out of the corpus YAML files.
#
# Left out, because nothing in the corpus reaches them: idna and dnspython
# (email-validator uses them only for internationalised domains and the
# disabled deliverability check), and the recognisers presidio-analyzer loads
# for other entity types (regex, tldextract). The numeric libraries under the
# spaCy model (thinc, numpy, blis) are pinned in CI by uv.lock with the rest.
DETECTION_LIBRARIES = ("email-validator", "phonenumbers", "presidio-analyzer", "pyyaml", "spacy")
UPDATE_OPTION = "--update-corpus-expectation"
UPDATE_COMMAND = f"pytest tests/test_corpus_regression.py {UPDATE_OPTION}"

# How many lines of each kind a failure message lists before it truncates.
# The full difference is always available as a diff of the regenerated file.
MAX_LISTED = 40

COLUMNS = (
    "file",
    "line",
    "rule",
    "category",
    "plugin",
    "confidence",
    "trust",
    "allowed",
    "match-length",
)

HEADER = f"""\
# Expected Zeppelin findings for tests/corpus/synthetic-sensitive-data, scanned
# with the default plugin set, no cache, as a copy outside this repository.
#
# Generated file, do not edit by hand. After an intended detection change run
#   {UPDATE_COMMAND}
# and review the diff. tests/corpus/README.md explains the format.
#
# The result is tied to the versions on the "detectors" line, pinned in
# .github/actions/scan/action.yml, and on the "libraries" line, pinned in uv.lock.
"""


class DetectorVersions(NamedTuple):
    """Versions of everything the corpus result is tied to; ``None`` for absent.

    The two external detectors the default scan depends on, and the detection
    libraries (:data:`DETECTION_LIBRARIES`) as ``(name, version)`` pairs.
    """

    gitleaks: str | None
    spacy_model: str | None
    libraries: tuple[tuple[str, str | None], ...]

    def named(self) -> list[tuple[str, str | None]]:
        """Every pinned component with its version, detectors first."""
        return [("gitleaks", self.gitleaks), (SPACY_MODEL, self.spacy_model), *self.libraries]

    def describe(self) -> str:
        """The "detectors" line of the expectation."""
        return f"gitleaks {self.gitleaks}, {SPACY_MODEL} {self.spacy_model}"

    def describe_libraries(self) -> str:
        """The "libraries" line of the expectation."""
        return ", ".join(f"{name} {version}" for name, version in self.libraries)


class Row(NamedTuple):
    """One finding, reduced to the fields the expectation compares."""

    file: str
    line: int | None
    rule: str
    category: str
    plugin: str
    confidence: str
    trust: str
    allowed: str
    match_length: int

    @property
    def identity(self) -> tuple[str, int | None, str, str]:
        """What makes two rows "the same finding" when its attributes change."""
        return (self.file, self.line, self.rule, self.plugin)

    def sort_key(self) -> tuple:
        # Numeric line order (9 before 10); findings without a line sort first.
        return (self.file, -1 if self.line is None else self.line, *self[2:])

    def render(self) -> str:
        line = "-" if self.line is None else str(self.line)
        return "\t".join((self.file, line, *self[2:8], str(self.match_length)))

    def location(self) -> str:
        line = "-" if self.line is None else self.line
        return f"{self.file}:{line}  {self.rule}  [{self.plugin}]"


class Expectation(NamedTuple):
    """Parsed form of the expectation file: summary lines plus finding rows."""

    summary: dict[str, str]
    rows: Counter[Row]


# ---------------------------------------------------------------------------
# Detector prerequisites
# ---------------------------------------------------------------------------


def locked_versions(lock_text: str, names: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """The version ``uv.lock`` pins for each of ``names``, in that order.

    Fails unless the lock holds exactly one version of each: a library that
    is not locked, or locked in several versions for different platforms, has
    no single version an expectation could be tied to.
    """
    packages = tomllib.loads(lock_text).get("package", [])
    versions = []
    for name in names:
        found = [package.get("version") for package in packages if package["name"] == name]
        if len(found) != 1 or not found[0]:
            raise ValueError(f"uv.lock must pin exactly one version of {name}, found {found}")
        versions.append((name, str(found[0])))
    return tuple(versions)


def pinned_detectors() -> DetectorVersions:
    """The versions CI installs: the scan action's defaults and ``uv.lock``."""
    inputs = yaml.safe_load(SCAN_ACTION.read_text(encoding="utf-8"))["inputs"]
    return DetectorVersions(
        gitleaks=str(inputs["gitleaks-version"]["default"]),
        spacy_model=str(inputs["spacy-model-version"]["default"]),
        libraries=locked_versions(UV_LOCK.read_text(encoding="utf-8"), DETECTION_LIBRARIES),
    )


def _installed_version(package: str) -> str | None:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def installed_detectors() -> DetectorVersions:
    """The versions on this machine; ``None`` for one that is absent."""
    gitleaks: str | None = None
    binary = shutil.which("gitleaks")
    if binary is not None:
        output = subprocess.run(
            [binary, "version"], capture_output=True, text=True, timeout=30, check=False
        ).stdout.strip()
        gitleaks = output.removeprefix("v") or "unknown"
    return DetectorVersions(
        gitleaks=gitleaks,
        spacy_model=_installed_version(SPACY_MODEL),
        libraries=tuple((name, _installed_version(name)) for name in DETECTION_LIBRARIES),
    )


def running_in_ci(environ: Mapping[str, str]) -> bool:
    """True on GitHub Actions and on any runner that sets the conventional ``CI``."""
    if environ.get("GITHUB_ACTIONS") == "true":
        return True
    return environ.get("CI", "").lower() in {"1", "true", "yes"}


def detector_gate(
    pinned: DetectorVersions,
    installed: DetectorVersions,
    *,
    in_ci: bool,
    updating: bool,
) -> str | None:
    """Decide whether the corpus scan may run with the installed versions.

    Returns ``None`` when every detector and detection library matches its
    pin, or a note to attach to a failure when the scan may run with a
    different version (a contributor machine, comparing only). Fails where a
    wrong result would be trusted (CI) or committed (regeneration), and skips
    only where something is absent on a contributor machine.
    """
    have = dict(installed.named())
    missing = [
        f"{name} is not installed (pinned: {want})"
        for name, want in pinned.named()
        if have.get(name) is None
    ]
    different = [
        f"{name} is {have[name]}, the expectation is pinned to {want}"
        for name, want in pinned.named()
        if have.get(name) is not None and have[name] != want
    ]
    problems = "; ".join(missing + different)
    hint = (
        "Install the versions pinned in .github/actions/scan/action.yml and uv.lock "
        "(see CONTRIBUTING.md)."
    )

    if updating and in_ci:
        pytest.fail(
            f"{UPDATE_OPTION} must never run in CI: the expectation is regenerated on a "
            "contributor machine and reviewed as a diff, not rewritten where nobody sees it.",
            pytrace=False,
        )
    if not problems:
        return None
    if in_ci:
        pytest.fail(
            f"Corpus regression test cannot run in CI with these versions: {problems}. "
            "A missing or drifted detector or detection library must fail here, not skip.",
            pytrace=False,
        )
    if updating:
        pytest.fail(
            f"Refusing to regenerate the corpus expectation: {problems}. {hint}",
            pytrace=False,
        )
    if missing:
        pytest.skip(f"corpus regression test needs the real detectors: {problems}. {hint}")
    return f"Note: {problems}. Differences below may come from that. {hint}"


# ---------------------------------------------------------------------------
# Expectation format
# ---------------------------------------------------------------------------


def finding_row(finding: Finding) -> Row:
    """Reduce a finding to its compared fields. The matched text stays out."""
    assert finding.trust_level is not None, f"unclassified finding: {finding.rule_id}"
    return Row(
        file=finding.file_path,
        line=finding.line_number,
        rule=finding.rule_id,
        category=finding.category.value,
        plugin=finding.plugin,
        confidence=f"{finding.confidence:.4f}",
        trust=finding.trust_level.value,
        allowed="yes" if finding.allowed else "no",
        match_length=len(finding.match),
    )


def _counts(active: int, allowed: int, suppressed: int) -> str:
    return f"{active} active, {allowed} allowed, {suppressed} suppressed"


def render_expectation(
    result: ScanResult, detectors: DetectorVersions, corpus_files: Iterable[str]
) -> str:
    """Render a scan result as the canonical, diff-friendly expectation text.

    ``corpus_files`` are the relative paths of every file in the scanned tree;
    those that produced no finding at all are listed by name, because "this
    file must not trigger" is as much an expectation as a finding is.
    """
    active, allowed, suppressed = (
        result.active_findings,
        result.allowed_findings,
        result.suppressed,
    )
    rows = sorted((finding_row(f) for f in (*result.findings, *suppressed)), key=Row.sort_key)
    files_with_findings = {row.file for row in rows}
    silent_files = sorted(set(corpus_files) - files_with_findings)

    summary = {
        "detectors": detectors.describe(),
        "libraries": detectors.describe_libraries(),
        "plugins": ", ".join(sorted(result.plugins_ran)),
        "tlp": result.tlp_level.value,
        "files scanned": str(result.scanned_file_count),
        "files without findings": ", ".join(silent_files) or "none",
        "findings": _counts(len(active), len(allowed), len(suppressed)),
    }
    for category in Category:
        summary[category.value] = _counts(
            *(
                sum(f.category is category for f in group)
                for group in (active, allowed, suppressed)
            )
        )
    summary["trust of active findings"] = ", ".join(
        f"{sum(f.trust_level is level for f in active)} {level.value}"
        for level in (TrustLevel.CONFIRMED, TrustLevel.REVIEW, TrustLevel.LOW)
    )

    lines = [HEADER.rstrip("\n"), ""]
    lines += [f"{key}: {value}" for key, value in summary.items()]
    lines += ["", "# " + "\t".join(COLUMNS)]
    lines += [row.render() for row in rows]
    return "\n".join(lines) + "\n"


def parse_expectation(text: str) -> Expectation:
    """Parse expectation text back into summary lines and a multiset of rows."""
    summary: dict[str, str] = {}
    rows: Counter[Row] = Counter()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        if "\t" not in line:
            key, separator, value = line.partition(": ")
            if not separator:
                raise ValueError(f"line {number}: neither a 'key: value' nor a finding row")
            summary[key] = value
            continue
        fields = line.split("\t")
        if len(fields) != len(COLUMNS):
            raise ValueError(f"line {number}: expected {len(COLUMNS)} columns, got {len(fields)}")
        rows[
            Row(
                fields[0],
                None if fields[1] == "-" else int(fields[1]),
                *fields[2:8],
                int(fields[8]),
            )
        ] += 1
    return Expectation(summary, rows)


def _listed(lines: list[str]) -> Iterator[str]:
    yield from lines[:MAX_LISTED]
    if len(lines) > MAX_LISTED:
        yield f"  ... and {len(lines) - MAX_LISTED} more"


def describe_difference(expected_text: str, actual_text: str) -> str:
    """Explain how a scan differs from the expectation, finding by finding.

    Findings are compared as a multiset, so two identical rows on one line are
    two findings. A row whose file, line, rule and plugin are unchanged but
    whose category, confidence, trust level, allowed state or match length
    moved is reported as *changed*; everything else *appeared* or
    *disappeared*. Returns an empty string when the two are equivalent.
    """
    expected, actual = parse_expectation(expected_text), parse_expectation(actual_text)
    report: list[str] = []

    keys = list(dict.fromkeys((*expected.summary, *actual.summary)))
    summary_changes = [
        f"  {key}: expected {expected.summary.get(key, '<absent>')!r}, "
        f"got {actual.summary.get(key, '<absent>')!r}"
        for key in keys
        if expected.summary.get(key) != actual.summary.get(key)
    ]
    if summary_changes:
        report += ["Summary:", *summary_changes]

    gone: dict[tuple, list[Row]] = {}
    new: dict[tuple, list[Row]] = {}
    for row in sorted((expected.rows - actual.rows).elements(), key=Row.sort_key):
        gone.setdefault(row.identity, []).append(row)
    for row in sorted((actual.rows - expected.rows).elements(), key=Row.sort_key):
        new.setdefault(row.identity, []).append(row)

    changed: list[str] = []
    disappeared: list[str] = []
    appeared: list[str] = []
    compared = ("category", "confidence", "trust", "allowed", "match_length")
    for identity in sorted(
        {*gone, *new}, key=lambda i: (i[0], -1 if i[1] is None else i[1], *i[2:])
    ):
        before, after = gone.get(identity, []), new.get(identity, [])
        for old_row, new_row in zip(before, after, strict=False):
            moved = ", ".join(
                f"{name.replace('_', '-')} {getattr(old_row, name)} -> {getattr(new_row, name)}"
                for name in compared
                if getattr(old_row, name) != getattr(new_row, name)
            )
            changed.append(f"  ~ {old_row.location()}: {moved}")
        disappeared += [f"  - {row.render()}" for row in before[len(after) :]]
        appeared += [f"  + {row.render()}" for row in after[len(before) :]]

    columns = " | ".join(COLUMNS)
    if changed:
        report += [f"Changed findings ({len(changed)}):", *_listed(changed)]
    if disappeared:
        report += [
            f"Disappeared findings ({len(disappeared)}), columns: {columns}",
            *_listed(disappeared),
        ]
    if appeared:
        report += [f"Appeared findings ({len(appeared)}), columns: {columns}", *_listed(appeared)]
    return "\n".join(report)


# ---------------------------------------------------------------------------
# The generated lines in the corpus README
# ---------------------------------------------------------------------------

README_SECTION = "## Directory Contents"
SUMMARY_PREFIX = "**Expected findings"


def file_summaries(rows: Iterable[Row], files: Iterable[str]) -> dict[str, str]:
    """For each corpus file, the one generated line its README section carries.

    The line counts the findings per rule and names every state other than
    plain "confirmed" (review, low, suppressed, allowed), so a reader of the
    per-file notes sees what the expectation holds without opening it.
    """
    per_file: dict[str, dict[str, Counter[str]]] = {name: {} for name in files}
    for row in rows:
        state = "allowed" if row.allowed == "yes" else row.trust
        per_file.setdefault(row.file, {}).setdefault(row.rule, Counter())[state] += 1

    summaries = {}
    for name, rules in per_file.items():
        if not rules:
            summaries[name] = f"{SUMMARY_PREFIX}:** none."
            continue
        parts = []
        for rule, states in sorted(rules.items()):
            count = sum(states.values())
            unusual = sorted((state, n) for state, n in states.items() if state != "confirmed")
            notable = ", ".join(f"{n} {state}" for state, n in unusual)
            parts.append(f"{count} `{rule}`" + (f" ({notable})" if notable else ""))
        total = sum(sum(states.values()) for states in rules.values())
        summaries[name] = f"{SUMMARY_PREFIX} ({total}):** {', '.join(parts)}."
    return summaries


def readme_sections(text: str) -> dict[str, str | None]:
    """The per-file sections of the README: corpus path -> its generated line."""
    sections: dict[str, str | None] = {}
    current: str | None = None
    inside = False
    for line in text.splitlines():
        if line.startswith("## "):
            inside = line.strip() == README_SECTION
            current = None
        elif inside and line.startswith("### "):
            current = line.removeprefix("### ").strip()
            sections[current] = None
        elif inside and current is not None and line.startswith(SUMMARY_PREFIX):
            sections[current] = line
    return sections


def sync_readme(text: str, summaries: Mapping[str, str]) -> str:
    """Rewrite the generated line of every per-file section that has one."""
    lines = text.splitlines()
    current: str | None = None
    inside = False
    for index, line in enumerate(lines):
        if line.startswith("## "):
            inside = line.strip() == README_SECTION
            current = None
        elif inside and line.startswith("### "):
            current = line.removeprefix("### ").strip()
        elif inside and current in summaries and line.startswith(SUMMARY_PREFIX):
            lines[index] = summaries[current]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------


def _detection_environment(installed: DetectorVersions) -> str:
    """Versions of everything that can move detection, for a failure message."""
    return ", ".join(
        f"{name} {'<not installed>' if version is None else version}"
        for name, version in installed.named()
    )


def scan_corpus_copy(destination: Path) -> tuple[ScanResult, list[str]]:
    """Copy the corpus to ``destination`` and scan the copy like the CLI does.

    Mirrors ``zeppelin scan <dir> --no-cache``: the project root of a directory
    target is the directory itself, the configuration is whatever that
    directory holds (nothing, so the shipped defaults), and the cache is off.

    Only the files that make up the corpus are copied (see
    ``corpus_paths.corpus_files``), so nothing a working tree has collected
    next to them can reach the scan. Returns the result and those files'
    relative paths.
    """
    root = destination / CORPUS_DIR.name
    files = corpus_files()
    missing = [name for name in files if not (CORPUS_DIR / name).is_file()]
    if missing:
        pytest.fail(
            "Tracked corpus files are missing from the working tree (restore them with "
            f"`git checkout -- {CORPUS_DIR.relative_to(REPO_ROOT).as_posix()}`): "
            + ", ".join(missing),
            pytrace=False,
        )
    for name in files:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(CORPUS_DIR / name, target)

    project_root = find_project_root(root)
    assert project_root == root, f"a directory scan must frame on itself, got {project_root}"
    config = load_config(project_root)
    result = Scanner(config, cache_mode="off").scan(root, project_root=project_root)
    return result, files


@pytest.mark.real_gitleaks
def test_corpus_scan_matches_expectation(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scan a copy of the corpus with the real default plugins and compare.

    With ``--update-corpus-expectation`` the expectation is rewritten instead.
    """
    updating = bool(request.config.getoption(UPDATE_OPTION))
    pinned, installed = pinned_detectors(), installed_detectors()
    note = detector_gate(pinned, installed, in_ci=running_in_ci(os.environ), updating=updating)

    stray = untracked_files(CORPUS_DIR)
    if stray:
        location = CORPUS_DIR.relative_to(REPO_ROOT).as_posix()
        pytest.fail(
            f"Untracked files in {location}: {', '.join(stray)}.\n"
            "The corpus is the set of git-tracked files in that directory. If these are "
            "new fixtures, `git add` them and regenerate the expectation "
            f"({UPDATE_COMMAND}); otherwise delete them.",
            pytrace=False,
        )

    # gitleaks reads its configuration from these when set; the corpus result
    # must not depend on a contributor's shell.
    monkeypatch.delenv("GITLEAKS_CONFIG", raising=False)
    monkeypatch.delenv("GITLEAKS_CONFIG_TOML", raising=False)

    result, scanned_files = scan_corpus_copy(tmp_path)

    # A partial scan would still produce a plausible-looking finding list.
    assert sorted(result.plugins_ran) == sorted(registry.default_names)
    assert result.plugins_skipped == []
    assert result.plugin_errors == []
    assert result.allow_errors == []
    assert result.scanned_file_count == len(scanned_files), (
        "the scanner did not scan every corpus file; an exclude pattern is hiding part of it"
    )

    actual = render_expectation(result, pinned, scanned_files)

    if updating:
        previous = EXPECTATION.read_text(encoding="utf-8") if EXPECTATION.is_file() else None
        EXPECTATION.write_text(actual, encoding="utf-8", newline="\n")
        # The README repeats the per-file counts; keep that generated line in step.
        summaries = file_summaries(parse_expectation(actual).rows.elements(), scanned_files)
        README.write_text(
            sync_readme(README.read_text(encoding="utf-8"), summaries),
            encoding="utf-8",
            newline="\n",
        )
        reporter = request.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            state = "unchanged" if previous == actual else "rewritten, review the diff"
            reporter.write_line(f"\n{EXPECTATION.relative_to(REPO_ROOT)}: {state}")
        return

    if not EXPECTATION.is_file():
        pytest.fail(f"{EXPECTATION} is missing; create it with: {UPDATE_COMMAND}", pytrace=False)
    expected = EXPECTATION.read_text(encoding="utf-8")
    if actual == expected:
        return

    difference = describe_difference(expected, actual) or (
        "The findings are equivalent but the file is not in canonical form "
        "(edited by hand, or the format changed)."
    )
    message = [
        f"The corpus scan differs from {EXPECTATION.relative_to(REPO_ROOT)}.",
        "",
        difference,
        "",
        "If this change in detection is intended, regenerate the expectation and "
        "commit the diff so it is reviewed:",
        f"    {UPDATE_COMMAND}",
        "If it is not intended, the change under test altered what Zeppelin detects "
        "(or a dependency did).",
        "",
        f"Detection environment: {_detection_environment(installed)}",
    ]
    if note:
        message.append(note)
    pytest.fail("\n".join(message), pytrace=False)


# ---------------------------------------------------------------------------
# The comparison and the gate themselves (no scan needed)
# ---------------------------------------------------------------------------

PINNED = DetectorVersions(
    gitleaks="8.30.0",
    spacy_model="3.8.0",
    libraries=(("phonenumbers", "9.0.42"), ("spacy", "3.8.18")),
)


def _with_library(name: str, version: str | None) -> DetectorVersions:
    """:data:`PINNED` with one library at another version, or absent (``None``)."""
    libraries = tuple((n, version if n == name else v) for n, v in PINNED.libraries)
    return PINNED._replace(libraries=libraries)


def _row(**overrides: object) -> Row:
    fields: dict = {
        "file": "config/.env",
        "line": 9,
        "rule": "email",
        "category": "pii",
        "plugin": "regex_pii",
        "confidence": "0.9500",
        "trust": "confirmed",
        "allowed": "no",
        "match_length": 21,
    }
    return Row(**(fields | overrides))


def _text(*rows: Row, findings: str = "1 active, 0 allowed, 0 suppressed") -> str:
    lines = ["# a comment", "", f"findings: {findings}", "", *(row.render() for row in rows)]
    return "\n".join(lines) + "\n"


def test_identical_expectations_have_no_difference() -> None:
    text = _text(_row(), _row(line=None, rule="docker-auth-password"))
    assert describe_difference(text, text) == ""


def test_changed_confidence_and_trust_are_reported_as_one_changed_finding() -> None:
    before = _text(_row())
    after = _text(_row(confidence="0.7000", trust="review"))

    report = describe_difference(before, after)

    assert "Changed findings (1):" in report
    assert (
        "~ config/.env:9  email  [regex_pii]: "
        "confidence 0.9500 -> 0.7000, trust confirmed -> review" in report
    )
    assert "Disappeared" not in report
    assert "Appeared" not in report


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"category": "secret"}, "category pii -> secret"),
        ({"allowed": "yes"}, "allowed no -> yes"),
        ({"trust": "suppressed"}, "trust confirmed -> suppressed"),
        # Same line, rule, confidence: only the matched span moved. Invisible
        # without the match length, since the matched text is not recorded.
        ({"match_length": 9}, "match-length 21 -> 9"),
    ],
)
def test_every_compared_attribute_is_reported(override: dict, expected: str) -> None:
    report = describe_difference(_text(_row()), _text(_row(**override)))
    assert expected in report


def test_disappeared_and_appeared_findings_are_listed_with_their_rows() -> None:
    kept = _row()
    lost = _row(line=12, rule="bsn", plugin="regex_pii")
    gained = _row(file="logs/app.log", line=3, rule="private-ip", category="infrastructure")

    report = describe_difference(_text(kept, lost), _text(kept, gained))

    assert f"Disappeared findings (1), columns: {' | '.join(COLUMNS)}" in report
    assert f"  - {lost.render()}" in report
    assert "Appeared findings (1)" in report
    assert f"  + {gained.render()}" in report
    assert "Changed" not in report
    assert kept.render() not in report


def test_a_duplicate_row_is_a_second_finding() -> None:
    """Two identical rows are two findings: a set comparison would lose one."""
    row = _row()

    report = describe_difference(_text(row, row), _text(row))

    assert "Disappeared findings (1)" in report
    assert describe_difference(_text(row), _text(row, row)).startswith("Appeared findings (1)")


def test_a_change_on_one_of_two_same_line_findings_pairs_only_that_one() -> None:
    """Two emails on one line; one loses confidence. Exactly one is "changed"."""
    first, second = _row(match_length=21), _row(match_length=30)

    report = describe_difference(_text(first, second), _text(first, second._replace(trust="low")))

    assert "Changed findings (1):" in report
    assert "trust confirmed -> low" in report
    assert "Disappeared" not in report
    assert "Appeared" not in report


def test_summary_only_difference_is_reported() -> None:
    row = _row()
    report = describe_difference(
        _text(row), _text(row, findings="0 active, 1 allowed, 0 suppressed")
    )
    assert report == (
        "Summary:\n  findings: expected '1 active, 0 allowed, 0 suppressed', "
        "got '0 active, 1 allowed, 0 suppressed'"
    )


def test_long_differences_are_truncated_with_a_count() -> None:
    lost = [_row(line=number) for number in range(1, MAX_LISTED + 6)]

    report = describe_difference(_text(*lost), _text())

    assert f"Disappeared findings ({MAX_LISTED + 5})" in report
    assert "... and 5 more" in report
    assert f"  - {lost[MAX_LISTED - 1].render()}" in report
    assert f"  - {lost[MAX_LISTED].render()}" not in report


def test_rows_round_trip_through_the_text_format() -> None:
    rows = [_row(), _row(line=None, rule="docker-auth-password", match_length=14), _row()]

    parsed = parse_expectation(_text(*rows))

    assert parsed.rows == Counter(rows)
    assert parsed.summary == {"findings": "1 active, 0 allowed, 0 suppressed"}


def test_rows_sort_by_numeric_line_with_lineless_findings_first() -> None:
    rows = [_row(line=10), _row(line=9), _row(line=None), _row(file="a.txt", line=200)]
    assert [(r.file, r.line) for r in sorted(rows, key=Row.sort_key)] == [
        ("a.txt", 200),
        ("config/.env", None),
        ("config/.env", 9),
        ("config/.env", 10),
    ]


@pytest.mark.parametrize("line", ["config/.env\t9\temail", "not a summary line"])
def test_malformed_expectation_lines_are_rejected(line: str) -> None:
    with pytest.raises(ValueError, match="line 1"):
        parse_expectation(line + "\n")


def test_committed_expectation_is_canonical_and_consistent() -> None:
    """The committed file parses, is sorted, and its totals match its rows."""
    text = EXPECTATION.read_text(encoding="utf-8")
    parsed = parse_expectation(text)

    rendered_rows = [line for line in text.splitlines() if "\t" in line and line[0] != "#"]
    ordered = sorted(parsed.rows.elements(), key=Row.sort_key)
    assert rendered_rows == [row.render() for row in ordered]

    not_suppressed = [row for row in ordered if row.trust != "suppressed"]
    active = sum(row.allowed == "no" for row in not_suppressed)
    allowed = sum(row.allowed == "yes" for row in not_suppressed)
    suppressed = len(ordered) - len(not_suppressed)
    assert parsed.summary["findings"] == _counts(active, allowed, suppressed)
    assert active > 0 and suppressed > 0, "the corpus must exercise both ends of the scale"

    # Every row names a file of the corpus, and every corpus file is accounted
    # for, with or without findings.
    files = set(corpus_files())
    silent = set(parsed.summary["files without findings"].split(", "))
    assert {row.file for row in ordered} | silent == files
    assert parsed.summary["files scanned"] == str(len(files))


def test_readme_describes_every_corpus_file_with_its_expected_findings() -> None:
    """The per-file notes are the reference for reviewing a diff of the expectation.

    Every corpus file has a section, no section describes a file that is not
    there, and the generated "Expected findings" line of each section says
    what the expectation says. The prose around it is written by hand.
    """
    files = corpus_files()
    rows = parse_expectation(EXPECTATION.read_text(encoding="utf-8")).rows.elements()
    summaries = file_summaries(rows, files)
    sections = readme_sections(README.read_text(encoding="utf-8"))
    where = README.relative_to(REPO_ROOT).as_posix()

    undocumented = sorted(set(files) - set(sections))
    obsolete = sorted(set(sections) - set(files))
    assert not undocumented, f"{where} has no '### <path>' section for: {undocumented}"
    assert not obsolete, f"{where} describes files that are not in the corpus: {obsolete}"

    stale = [
        f"### {name}\n  has:  {sections[name]}\n  want: {summaries[name]}"
        for name in sorted(files)
        if sections[name] != summaries[name]
    ]
    assert not stale, (
        f"{where} is out of step with {EXPECTATION.name}. Replace the lines below (or run "
        f"`{UPDATE_COMMAND}`, which rewrites them), then check that the notes of those "
        "files still describe what is detected:\n" + "\n".join(stale)
    )


def test_file_summaries_count_rules_and_name_unusual_states() -> None:
    rows = [
        _row(),
        _row(line=12),
        _row(rule="bsn", trust="review"),
        _row(rule="bsn", allowed="yes"),
        _row(rule="key-inferred-name", trust="suppressed", confidence="0.3500"),
        _row(file="infra/main.tf", rule="hardcoded-secret", trust="low"),
    ]

    summaries = file_summaries(rows, ["config/.env", "infra/main.tf", "certs/server.crt"])

    assert summaries == {
        "config/.env": (
            "**Expected findings (5):** 2 `bsn` (1 allowed, 1 review), 2 `email`, "
            "1 `key-inferred-name` (1 suppressed)."
        ),
        "infra/main.tf": "**Expected findings (1):** 1 `hardcoded-secret` (1 low).",
        "certs/server.crt": "**Expected findings:** none.",
    }


def test_sync_readme_rewrites_only_the_generated_lines_of_the_file_sections() -> None:
    text = (
        "# Title\n\n**Expected findings (9):** not a file section.\n\n"
        "## Directory Contents\n\n### a.env\nWhat it is.\n\n"
        "**Expected findings (1):** 1 `old`.\n- a hand-written note\n\n"
        "### b.env\nNo generated line here.\n\n"
        "## Known Detection Gaps\n\n**Expected findings (2):** also untouched.\n"
    )

    synced = sync_readme(text, {"a.env": "**Expected findings:** none.", "b.env": "unused"})

    assert synced == text.replace(
        "**Expected findings (1):** 1 `old`.", "**Expected findings:** none."
    )
    assert readme_sections(synced) == {"a.env": "**Expected findings:** none.", "b.env": None}


def test_expectation_names_the_pinned_detector_versions() -> None:
    """Bumping a pin without regenerating must fail, even without a scan."""
    summary = parse_expectation(EXPECTATION.read_text(encoding="utf-8")).summary
    pinned = pinned_detectors()
    assert summary["detectors"] == pinned.describe()
    assert summary["libraries"] == pinned.describe_libraries()


def _gate(installed: DetectorVersions, *, in_ci: bool, updating: bool) -> tuple[str, str]:
    """Run the gate and name its outcome: ``run``, ``skip`` or ``fail``.

    The outcome is captured rather than asserted with ``pytest.raises``: a
    gate that wrongly *skips* would otherwise skip the test that checks it,
    and a skipped test does not fail a build.
    """
    try:
        note = detector_gate(PINNED, installed, in_ci=in_ci, updating=updating)
    except pytest.skip.Exception as skipped:
        return "skip", str(skipped)
    except pytest.fail.Exception as failed:
        return "fail", str(failed)
    return "run", note or ""


MISSING_OR_DRIFTED = pytest.mark.parametrize(
    "installed",
    [
        PINNED._replace(gitleaks=None),
        PINNED._replace(spacy_model=None),
        PINNED._replace(gitleaks=None, spacy_model=None),
        PINNED._replace(gitleaks="8.28.0"),
        PINNED._replace(spacy_model="3.7.1"),
        PINNED._replace(gitleaks="unknown"),
        _with_library("phonenumbers", None),
        _with_library("phonenumbers", "9.0.43"),
        _with_library("spacy", "3.8.7"),
    ],
    ids=[
        "no-gitleaks",
        "no-spacy-model",
        "neither",
        "other-gitleaks",
        "other-spacy-model",
        "unversioned-gitleaks",
        "no-phonenumbers",
        "other-phonenumbers",
        "other-spacy-library",
    ],
)


@pytest.mark.parametrize("in_ci", [True, False])
def test_detector_gate_lets_matching_detectors_run_without_a_note(in_ci: bool) -> None:
    assert _gate(PINNED, in_ci=in_ci, updating=False) == ("run", "")
    assert _gate(PINNED, in_ci=False, updating=True) == ("run", "")


@MISSING_OR_DRIFTED
def test_detector_gate_fails_in_ci_for_any_missing_or_drifted_detector(
    installed: DetectorVersions,
) -> None:
    """In CI nothing may skip or run on the wrong detectors."""
    outcome, message = _gate(installed, in_ci=True, updating=False)

    assert outcome == "fail"
    assert "must fail here, not skip" in message


@pytest.mark.parametrize(
    ("installed", "named"),
    [
        (PINNED._replace(gitleaks=None), "gitleaks is not installed"),
        (PINNED._replace(spacy_model=None), "en_core_web_lg is not installed"),
        # Missing wins over drifted: the scan cannot run at all.
        (PINNED._replace(gitleaks="8.28.0", spacy_model=None), "en_core_web_lg is not installed"),
        (_with_library("phonenumbers", None), "phonenumbers is not installed (pinned: 9.0.42)"),
    ],
)
def test_detector_gate_skips_locally_when_a_detector_is_missing(
    installed: DetectorVersions, named: str
) -> None:
    outcome, message = _gate(installed, in_ci=False, updating=False)

    assert outcome == "skip"
    assert named in message
    assert ".github/actions/scan/action.yml and uv.lock" in message


def test_detector_gate_runs_locally_with_another_version_and_says_so() -> None:
    installed = PINNED._replace(gitleaks="8.28.0")

    outcome, note = _gate(installed, in_ci=False, updating=False)

    assert outcome == "run"
    assert "gitleaks is 8.28.0, the expectation is pinned to 8.30.0" in note
    assert "en_core_web_lg" not in note


@pytest.mark.parametrize(
    ("in_ci", "updating", "outcome", "says"),
    [
        (True, False, "fail", "cannot run in CI"),
        (False, False, "run", "Differences below may come from that"),
        (False, True, "fail", "Refusing to regenerate"),
    ],
    ids=["ci", "local-compare", "local-regenerate"],
)
def test_detector_gate_names_a_drifted_library_and_both_versions(
    in_ci: bool, updating: bool, outcome: str, says: str
) -> None:
    """A phonenumbers metadata release is the drift this check exists for."""
    drifted = _with_library("phonenumbers", "9.0.43")

    result, message = _gate(drifted, in_ci=in_ci, updating=updating)

    assert result == outcome
    assert says in message
    assert "phonenumbers is 9.0.43, the expectation is pinned to 9.0.42" in message
    # Only the drifted library is named; the matching ones are not noise.
    assert "spacy is" not in message
    assert "gitleaks is" not in message


@MISSING_OR_DRIFTED
def test_detector_gate_refuses_to_regenerate_without_the_pinned_detectors(
    installed: DetectorVersions,
) -> None:
    outcome, message = _gate(installed, in_ci=False, updating=True)

    assert outcome == "fail"
    assert "Refusing to regenerate" in message


@pytest.mark.parametrize("installed", [PINNED, PINNED._replace(gitleaks=None, spacy_model=None)])
def test_detector_gate_never_regenerates_in_ci(installed: DetectorVersions) -> None:
    """Not even with the pinned detectors: CI must compare, never rewrite."""
    outcome, message = _gate(installed, in_ci=True, updating=True)

    assert outcome == "fail"
    assert "must never run in CI" in message


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({"GITHUB_ACTIONS": "true"}, True),
        ({"CI": "true"}, True),
        ({"CI": "1"}, True),
        ({"CI": "false"}, False),
        ({"CI": ""}, False),
        ({}, False),
    ],
)
def test_running_in_ci(environ: dict[str, str], expected: bool) -> None:
    assert running_in_ci(environ) is expected


def test_installed_detectors_reports_absent_detectors_as_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_such_package(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(importlib.metadata, "version", no_such_package)

    assert installed_detectors() == DetectorVersions(
        gitleaks=None,
        spacy_model=None,
        libraries=tuple((name, None) for name in DETECTION_LIBRARIES),
    )


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [("8.30.0\n", "8.30.0"), ("v8.30.0\n", "8.30.0"), ("", "unknown")],
    ids=["plain", "v-prefixed", "no-output"],
)
def test_installed_detectors_normalises_the_gitleaks_version(
    monkeypatch: pytest.MonkeyPatch, stdout: str, expected: str
) -> None:
    """A binary that is present but reports no version is drifted, not absent."""
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")
    monkeypatch.setattr(shutil, "which", lambda name: "/opt/tools/gitleaks")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: completed)
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "3.8.0")

    installed = installed_detectors()

    assert (installed.gitleaks, installed.spacy_model) == (expected, "3.8.0")


def test_installed_detectors_asks_for_every_detection_library(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[str] = []

    def version(name: str) -> str:
        asked.append(name)
        return f"1.0+{name}"

    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(importlib.metadata, "version", version)

    installed = installed_detectors()

    assert installed.libraries == tuple((name, f"1.0+{name}") for name in DETECTION_LIBRARIES)
    assert asked == [SPACY_MODEL, *DETECTION_LIBRARIES]


def test_pinned_detectors_come_from_the_scan_action() -> None:
    """The pins are read, not transcribed: both must be real version strings."""
    pinned = pinned_detectors()
    versions = (pinned.gitleaks, pinned.spacy_model)
    assert all(part.isdigit() for version in versions for part in version.split("."))
    assert f'default: "{pinned.gitleaks}"' in SCAN_ACTION.read_text(encoding="utf-8")


def test_pinned_libraries_come_from_uv_lock() -> None:
    """Every detection library is locked, and the pin is the lock's version."""
    pinned = pinned_detectors()
    lock = UV_LOCK.read_text(encoding="utf-8")

    assert [name for name, _ in pinned.libraries] == list(DETECTION_LIBRARIES)
    for name, version in pinned.libraries:
        assert f'name = "{name}"\nversion = "{version}"\n' in lock


LOCK = """\
version = 1

[[package]]
name = "phonenumbers"
version = "9.0.42"

[[package]]
name = "numpy"
version = "2.5.4"

[[package]]
name = "numpy"
version = "2.3.0"

[[package]]
name = "zeppelin-scanner"
source = { editable = "." }
"""


def test_locked_versions_reads_the_named_packages_in_order() -> None:
    assert locked_versions(LOCK, ["phonenumbers"]) == (("phonenumbers", "9.0.42"),)


@pytest.mark.parametrize(
    "name",
    ["email-validator", "numpy", "zeppelin-scanner"],
    ids=["not-locked", "locked-twice", "no-version"],
)
def test_locked_versions_refuses_a_package_without_one_pinned_version(name: str) -> None:
    with pytest.raises(ValueError, match=f"exactly one version of {name}"):
        locked_versions(LOCK, ["phonenumbers", name])


def test_every_repository_exclusion_names_the_corpus_root() -> None:
    """The exclusions that cannot import ``corpus_paths`` must agree with it.

    Each of these keeps a repository-wide check away from the fixtures. If the
    corpus moved and one of them kept the old path, that check would either
    start flagging the fixtures or keep ignoring a directory that no longer
    holds them.
    """
    root = CORPUS_ROOT_RELATIVE.as_posix()
    assert CORPUS_DIR.is_dir() and CORPUS_DIR.parent == CORPUS_ROOT

    zeppelin_config = tomllib.loads((REPO_ROOT / ".zeppelin.toml").read_text(encoding="utf-8"))
    assert f"{root}/**" in zeppelin_config["exclude_paths"]

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert root in pyproject["tool"]["ruff"]["extend-exclude"]

    secret_scanning = yaml.safe_load(
        (REPO_ROOT / ".github" / "secret_scanning.yml").read_text(encoding="utf-8")
    )
    assert f"{root}/**" in secret_scanning["paths-ignore"]

    # Not an exclusion, but the same path: the rule that keeps git from
    # converting line endings in the corpus.
    gitattributes = (REPO_ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert f"{root}/** -text" in gitattributes


def test_corpus_root_holds_only_the_readme_the_expectation_and_the_dataset() -> None:
    """Nothing may sit under the corpus root where no check looks at it."""
    outside = outside_the_dataset(corpus_root_files())
    root = CORPUS_ROOT_RELATIVE.as_posix()

    assert outside == sorted(CORPUS_ROOT_FILES), (
        f"{root}/ may hold only {', '.join(sorted(CORPUS_ROOT_FILES))} and the "
        f"{CORPUS_DIR.name}/ directory, but it holds: {', '.join(outside)}.\n"
        f"Everything under {root}/ is excluded from the repository's own Zeppelin scan, "
        "from GitHub secret scanning and push protection, from ruff and from pytest "
        f"collection, while the regression test scans {CORPUS_DIR.name}/ only. A file "
        f"anywhere else under {root}/ is therefore checked by nothing, and a real "
        f"credential there would go unnoticed. Put fixture files in {root}/"
        f"{CORPUS_DIR.name}/, where every finding they produce is recorded in "
        f"{EXPECTATION.name}; keep notes in README.md."
    )


@pytest.mark.parametrize(
    ("added", "reported"),
    [
        ("synthetic-sensitive-data/config/new.env", []),
        ("notes.env", ["notes.env"]),
        ("scratch/dump.env", ["scratch/dump.env"]),
        # A second dataset directory is not scanned by the regression test either.
        ("synthetic-sensitive-data2/a.env", ["synthetic-sensitive-data2/a.env"]),
        # Nor is a file that merely starts with the dataset directory's name.
        ("synthetic-sensitive-data.bak", ["synthetic-sensitive-data.bak"]),
    ],
    ids=["in-the-dataset", "in-the-root", "in-a-subdirectory", "sibling-dataset", "name-prefix"],
)
def test_outside_the_dataset_finds_what_no_check_covers(added: str, reported: list[str]) -> None:
    files = [*CORPUS_ROOT_FILES, "synthetic-sensitive-data/config/.env", added]

    assert outside_the_dataset(files) == sorted([*CORPUS_ROOT_FILES, *reported])


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_only_tracked_files_count_and_untracked_ones_are_named(tmp_path: Path) -> None:
    """Committed and staged files are the tree; ignored files are nobody's business."""
    repo = tmp_path / "repo"
    data = repo / "data"
    (data / "nested").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text(".zeppelin-cache.json\n__pycache__/\n", encoding="utf-8")
    (data / "committed.env").write_text("A=1\n", encoding="utf-8")
    (data / "nested" / "staged.env").write_text("B=2\n", encoding="utf-8")
    _git(repo, "add", "-A")
    (data / "new-fixture.env").write_text("C=3\n", encoding="utf-8")
    (data / ".zeppelin-cache.json").write_text("{}", encoding="utf-8")
    (data / "__pycache__").mkdir()
    (data / "__pycache__" / "settings.cpython-313.pyc").write_bytes(b"\0")

    assert tracked_files(data) == ["committed.env", "nested/staged.env"]
    assert untracked_files(data) == ["new-fixture.env"]


def test_outside_a_git_checkout_nothing_is_tracked_or_untracked(tmp_path: Path) -> None:
    """An unpacked source distribution: the caller falls back to the files on disk."""
    (tmp_path / "file.env").write_text("A=1\n", encoding="utf-8")

    assert tracked_files(tmp_path) is None
    assert untracked_files(tmp_path) == []


def test_no_workflow_passes_the_update_option() -> None:
    """The regeneration switch must not appear in any workflow or action."""
    offenders = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in sorted((REPO_ROOT / ".github").rglob("*.y*ml"))
        if UPDATE_OPTION in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
