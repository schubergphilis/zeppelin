"""Classification of ``.zeppelin-allow`` entries for allow-file cleanup.

Decides which entries can be removed without changing which findings the
allow list suppresses, and returns that decision as data — this module writes
no allow file and prints nothing. The one file it reads is the org allow file
(:func:`load_org_entries`), whose entries are read-only candidate subsumers.

Five removal classes, in the order an entry is reported under when it
qualifies for several:

- ``invalid`` — the allow-list engine rejects the entry, so it suppresses
  nothing. Decided by ``allowlist.entry_validity_error``, the same predicate
  the engine applies.
- ``duplicate`` — another entry has the same effective scope and the same
  match constraint. The first in allow-list resolution order is retained.
- ``subsumed`` — a retained entry covers strictly more.
- ``org_subsumed`` — an org-level entry covers strictly more. Only ever
  reached when the caller supplies *org_entries*.
- ``stale`` — the entry covers no finding produced by a full scan.

The first four are static properties of the allow files. Only ``stale``
depends on a scan, and it is refused outright whenever that scan is not
evidence of anything: a detector that did not run makes every entry for its
rules look stale, and removing those entries re-exposes real findings on the
next scan. Absence of evidence is never evidence of absence here — see
:class:`StaleRefusal` for every condition that withholds the judgement.

Only repo-level entries are ever removed. Org-level entries reach this module
as :class:`OrgEntry` values the caller loaded, are read-only here, and act
solely as subsumers — never as duplicates, removal candidates, or subsumption
targets. Removing a repo entry because an org entry covers it makes that
suppression conditional on ``--org-config`` being supplied on every later
run, which is why the caller only passes them when the user asked for it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from zeppelin.allow_entries import AllowEntry, as_raw_entry, entry_problem
from zeppelin.allowlist import entry_covers, load_org_allow_file
from zeppelin.config import NO_ORG_SCAN_SCOPE_RISK, OrgScanScopeRisk
from zeppelin.models import Finding, PluginError, PluginSkip, ScanResult

# The only PluginSkip reason that is the project's steady state. Every other
# code — including one added later — is treated as an anomalous absence,
# since an unrecognised reason is not evidence that stale removal is safe.
STANDING_CONFIG_SKIP = "config"


@dataclass(frozen=True, slots=True)
class OrgEntry:
    """An org-level allow entry, as a candidate subsumer of repo-level entries.

    Deliberately not an :class:`AllowEntry`: it carries no ``source_file`` or
    ``index_in_file`` because an org entry is never written, never
    resolution-ordered against repo entries, and named in the report as
    org-sourced rather than by a file path. A synthetic file identity would
    invite a later reader to display or order it as if it were a repo file.
    """

    rule_id: str
    match: str
    path: str | None = None


def load_org_entries(org_config_dir: Path) -> tuple[tuple[OrgEntry, ...], tuple[Path, str] | None]:
    """Load the org allow file's entries, with the parse error if it has one.

    ``load_org_allow_file`` has already dropped every structurally invalid
    entry, through the same predicate the scanner applies, so what it returns
    needs no second check. Rebuilding a raw dict from an :class:`OrgEntry` to
    re-run that check would reject every entry: the check requires a
    ``reason``, and ``OrgEntry`` does not carry one.

    A file that could not be parsed yields no entry at all, so no repo entry is
    ever removed on the strength of one nobody could read.
    """
    raw_entries, errors = load_org_allow_file(org_config_dir)
    entries = tuple(
        OrgEntry(
            rule_id=raw.get("rule_id", ""),
            match=raw.get("match", ""),
            path=raw.get("path") or None,
        )
        for raw in raw_entries
    )
    return entries, errors[0] if errors else None


# ---------------------------------------------------------------------------
# Effective scope
# ---------------------------------------------------------------------------


class ScopeKind(StrEnum):
    """Shape of an entry's effective scope."""

    EMPTY = "empty"
    DIRECTORY = "directory"
    FILE = "file"


@dataclass(frozen=True, slots=True)
class EffectiveScope:
    """The set of file paths at which an entry can cover a finding.

    ``DIRECTORY`` admits its own directory and every subdirectory — with no
    parts, the whole repository. ``FILE`` admits exactly one path. ``EMPTY``
    admits nothing, which is what an entry gets when its ``path`` and the
    directory holding its allow file do not intersect.

    ``parts`` are the ``/``-separated components of the path, deliberately
    left unnormalised: ``entry_covers`` compares those strings literally, so
    folding away a leading ``./`` here would model a scope wider than the one
    the scanner actually applies.
    """

    kind: ScopeKind
    parts: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Whether the scope admits no path at all."""
        return self.kind is ScopeKind.EMPTY


EMPTY_SCOPE = EffectiveScope(ScopeKind.EMPTY)


def effective_scope(entry: AllowEntry, root: Path) -> EffectiveScope:
    """Return the paths at which *entry* can cover a finding.

    The intersection of two constraints: the directory holding the entry's
    ``.zeppelin-allow`` file (a file at *root* constrains nothing), and the
    entry's ``path`` — absent admits everything, a trailing ``/`` admits that
    subtree, anything else admits exactly one file.

    Structural only: it depends on the entry and *root*, never on the findings
    a particular scan produced. An entry whose allow file lies outside *root*
    can cover nothing inside it and scopes to ``EMPTY``.
    """
    allow_dir = _allow_dir(entry, root)
    if allow_dir is None:
        return EMPTY_SCOPE
    return _scope_under(allow_dir.parts, entry.path or "")


def _org_effective_scope(path: str | None) -> EffectiveScope:
    """Return the paths at which an org entry's *path* can cover a finding.

    The org allow file lives outside the scanned repository, so it imposes no
    directory constraint of its own — the same "no constraint" case a repo
    entry gets when its allow file sits at the scan root.
    """
    return _scope_under((), path or "")


def _scope_under(dir_parts: tuple[str, ...], path: str) -> EffectiveScope:
    """Intersect an allow file's directory with an entry's own ``path``.

    *dir_parts* is the directory's components relative to the scan root;
    ``()`` constrains nothing.
    """
    if not path:
        return EffectiveScope(ScopeKind.DIRECTORY, dir_parts)

    if path.endswith("/"):
        parts = _components(path.removesuffix("/"))
        # Two directory scopes intersect in the deeper one, or not at all.
        if _is_prefix(dir_parts, parts):
            return EffectiveScope(ScopeKind.DIRECTORY, parts)
        if _is_prefix(parts, dir_parts):
            return EffectiveScope(ScopeKind.DIRECTORY, dir_parts)
        return EMPTY_SCOPE

    parts = _components(path)
    if _is_prefix(dir_parts, parts[:-1]):
        return EffectiveScope(ScopeKind.FILE, parts)
    return EMPTY_SCOPE


def scope_contains(outer: EffectiveScope, inner: EffectiveScope) -> bool:
    """Return whether every path *inner* admits is also admitted by *outer*.

    Containment is decided on whole path components. A ``FILE`` scope names
    exactly one path and is never a prefix of anything, so ``tests/data`` does
    not contain ``tests/data/pii.csv`` and ``tests/`` does not contain
    ``tests-fixtures/`` — a raw string-prefix test would report both as
    contained and delete a working entry.
    """
    if inner.is_empty:
        return True
    if outer.is_empty:
        return False
    if outer.kind is ScopeKind.FILE:
        return inner.kind is ScopeKind.FILE and inner.parts == outer.parts
    if inner.kind is ScopeKind.FILE:
        # A file is inside a directory scope only via the directory it sits in.
        return _is_prefix(outer.parts, inner.parts[:-1])
    return _is_prefix(outer.parts, inner.parts)


def subsumes(outer: AllowEntry, inner: AllowEntry, root: Path) -> bool:
    """Return whether *outer* covers everything *inner* could ever cover.

    True when both name the same rule, *outer*'s match constraint is no
    narrower (a wildcard, or the identical value), and *outer*'s effective
    scope contains *inner*'s. Structural: a broader entry that happens to
    cover the same findings today does not subsume a narrower one.
    """
    return _subsumes(
        outer,
        effective_scope(outer, root),
        inner,
        effective_scope(inner, root),
    )


# ---------------------------------------------------------------------------
# Classification result
# ---------------------------------------------------------------------------


class RemovalReason(StrEnum):
    """Why an entry is removed.

    Declaration order is classification order: an entry qualifying under
    several reasons is reported under the first one only.
    """

    INVALID = "invalid"
    DUPLICATE = "duplicate"
    SUBSUMED = "subsumed"
    ORG_SUBSUMED = "org_subsumed"
    STALE = "stale"


class StaleRefusal(StrEnum):
    """Why staleness could not be judged from a scan.

    Each member names a distinct way the scan fails to be evidence, so the
    report can explain which one applied instead of stating an unqualified
    "skipped". Declaration order is reporting order.
    """

    PLUGIN_ABSENT = "plugin_absent"
    """A plugin errored, or was absent for this run rather than by configuration."""
    ORG_EXCLUDES_NARROWED = "org_excludes_narrowed"
    """The org config layer excluded paths, so entries scoped under them cover
    nothing for a reason that has nothing to do with the finding being gone.
    Exclude patterns accumulate across layers, so the repository's own
    configuration cannot cancel one — this refuses whatever the repo sets."""
    ORG_HINTS_NARROWED = "org_hints_narrowed"
    """The org config layer contributed a ``structured_pii`` false-positive
    hint. The finding of a matching cell is reported as suppressed and is not
    part of the set staleness is judged from, the same existence-gating shape
    as an excluded path, and with no repository-side counterpart that takes
    the term back."""
    ORG_PLUGIN_CONFIG_NARROWED = "org_plugin_config_narrowed"
    """The org config layer set a per-plugin option the repository's own
    configuration does not, for a plugin that ran. Per-plugin config merges one
    key at a time, so such a key stands for this invocation alone — and an
    option that narrows which detectors, entities or languages run suppresses
    findings that a plain scan still produces. Deliberately not restricted to
    options known to gate a finding's existence: that list is a property of the
    plugins shipped today, and a guard built on it reopens silently the next
    time an option is added."""
    NO_PLUGIN_RAN = "no_plugin_ran"
    """Nothing detected anything because no detector was there to detect."""
    NO_FINDINGS = "no_findings"
    """The scan produced no finding at all — indistinguishable from a broken scan."""
    FINDINGS_NOT_RETAINED = "findings_not_retained"
    """Findings exist but the pre-deduplication set is empty: a caller built the
    scanner without ``retain_pre_dedup``, which is a defect, not an empty repo."""


@dataclass(frozen=True, slots=True)
class Removal:
    """One entry classified for removal, with the evidence behind it."""

    entry: AllowEntry
    reason: RemovalReason
    covered_by: AllowEntry | OrgEntry | None = None
    """Entry that subsumes it and is still in force — set for duplicate,
    subsumed, and org-subsumed. An :class:`OrgEntry` only ever appears here
    under ``ORG_SUBSUMED``."""
    detail: str = ""
    """What makes an invalid entry invalid, as the object of "has ..."."""


@dataclass(frozen=True, slots=True)
class CleanupPlan:
    """Everything cleanup decided: what to remove, what survives, and why.

    ``removals`` is in allow-list resolution order across all reasons; group
    it with :meth:`removals_for`. ``retained`` holds every entry that is not
    removed, including entries stale detection could not judge.
    """

    removals: tuple[Removal, ...] = ()
    retained: tuple[AllowEntry, ...] = ()
    stale_refusals: tuple[StaleRefusal, ...] = ()
    """Every reason the scan could not decide staleness; empty when it could."""
    blocking_plugin_errors: tuple[PluginError, ...] = ()
    blocking_plugin_skips: tuple[PluginSkip, ...] = ()
    not_enabled_plugins: tuple[PluginSkip, ...] = ()
    """Plugins the project's configuration does not enable — the basis on
    which staleness was judged, not a reason to refuse."""
    parse_errors: tuple[tuple[Path, str], ...] = ()
    """``(file, message)`` per unparseable allow file. Never rewrite these."""
    org_parse_error: tuple[Path, str] | None = None
    """``(file, message)`` when the org allow file could not be read. The run
    proceeds as if it held no entry, so nothing is removed on its strength."""
    org_excluded_paths: tuple[str, ...] = ()
    """Exclude patterns the org config layer contributed — what
    ``ORG_EXCLUDES_NARROWED`` names."""
    org_hint_terms: tuple[str, ...] = ()
    """``structured_pii`` false-positive hints the org config layer
    contributed — what ``ORG_HINTS_NARROWED`` names."""
    org_narrowed_plugin_configs: tuple[str, ...] = ()
    """Plugins whose options the org config layer set and the repository did
    not — what ``ORG_PLUGIN_CONFIG_NARROWED`` names."""

    @property
    def stale_removal_refused(self) -> bool:
        """Whether staleness was left unjudged, so no entry was removed as stale."""
        return bool(self.stale_refusals)

    @property
    def retained_count(self) -> int:
        """Number of entries left in place."""
        return len(self.retained)

    @property
    def removed_entries(self) -> tuple[AllowEntry, ...]:
        """The entries to delete, in resolution order."""
        return tuple(removal.entry for removal in self.removals)

    def removals_for(self, reason: RemovalReason) -> tuple[Removal, ...]:
        """Removals under one reason, in resolution order."""
        return tuple(removal for removal in self.removals if removal.reason is reason)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def classify_entries(
    entries: Sequence[AllowEntry],
    root: Path,
    *,
    scan_result: ScanResult | None,
    parse_errors: Sequence[tuple[Path, str]] = (),
    org_entries: Sequence[OrgEntry] = (),
    org_parse_error: tuple[Path, str] | None = None,
    org_scan_scope_risk: OrgScanScopeRisk = NO_ORG_SCAN_SCOPE_RISK,
) -> CleanupPlan:
    """Classify repo-level allow entries into removals and survivors.

    *entries* must come from ``load_allow_entries(root)`` for the same *root*,
    so entry paths and finding paths share a frame of reference; an entry
    whose allow file lies outside *root* is left alone entirely.

    *org_entries* are candidate subsumers only, supplied when the user passed
    ``--org-config``; leaving them empty is the guarantee that no org entry
    influenced a removal. They are classified before the stale pass, so an
    org-subsumed entry is removed on structural grounds even for a run whose
    scan is not trustworthy enough to judge staleness.

    *org_scan_scope_risk* records what an org config layer narrowed for this
    run only. It is applied here rather than by the caller because
    ``classify_entries`` returns a finished plan: a caller that reclassified
    afterwards would do so after the removals it was meant to prevent had
    already been written.

    *scan_result* must carry ``pre_dedup_findings`` — the findings as the
    plugins produced them. Cross-plugin deduplication discards the losing
    finding's ``rule_id``, so an entry naming it covers nothing in the
    deduplicated set while the value is still in the codebase. That set
    already holds the below-threshold findings, confidence filtering running
    later, so it is used alone rather than unioned with ``suppressed``.
    Passing ``None`` classifies the static reasons only and removes nothing as
    stale.

    A scan that carries no evidence — no plugin ran, no finding at all, or a
    populated ``findings`` with an empty ``pre_dedup_findings`` — removes
    nothing as stale either, and says why in ``stale_refusals``. Those inputs
    are far more often a broken install than a repository whose allow list has
    outlived every one of its findings.

    Only removes an entry when a retained entry subsumes it, or when it covers
    nothing at all, so the set of suppressed findings is preserved.
    """
    ordered = sorted(entries, key=_resolution_key)
    allow_dirs = [_allow_dir(entry, root) for entry in ordered]
    scopes = [effective_scope(entry, root) for entry in ordered]

    removals: dict[int, Removal] = {}
    candidates: list[int] = []
    for index, entry in enumerate(ordered):
        if allow_dirs[index] is None:
            # Outside the resolved root: not ours to judge and never written.
            continue
        problem = entry_problem(entry)
        if problem is not None:
            removals[index] = Removal(entry, RemovalReason.INVALID, detail=problem)
        else:
            candidates.append(index)

    duplicates, representatives = _split_duplicates(ordered, scopes, candidates)
    survivors: list[int] = []
    subsumed: list[int] = []
    for index in representatives:
        # No two representatives subsume each other, so any subsumption
        # between them is strict and the survivors are the maximal entries.
        if _first_covering(ordered, scopes, representatives, index) is None:
            survivors.append(index)
        else:
            subsumed.append(index)

    covering_index: dict[int, int] = {}
    for index in sorted(duplicates + subsumed):
        covering = _first_covering(ordered, scopes, survivors, index)
        if covering is None:
            # No surviving entry provides its coverage; keep it rather than
            # risk re-exposing what it suppresses.
            continue
        removals[index] = Removal(
            ordered[index],
            _removal_reason(ordered, scopes, index, covering),
            covered_by=ordered[covering],
        )
        covering_index[index] = covering

    org_scopes = [_org_effective_scope(org.path) for org in org_entries]
    for index in survivors:
        # Only survivors can be newly removed here: subsumption is transitive,
        # so an org entry covering a survivor also covers everything that
        # survivor already covers, and those entries' recorded cover is still
        # accurate. _repoint_removed_subsumers picks them up if it is not.
        covering_org = _first_covering_org(org_entries, org_scopes, ordered[index], scopes[index])
        if covering_org is not None:
            removals[index] = Removal(
                ordered[index], RemovalReason.ORG_SUBSUMED, covered_by=covering_org
            )

    blocking_errors: tuple[PluginError, ...] = ()
    blocking_skips: tuple[PluginSkip, ...] = ()
    not_enabled: tuple[PluginSkip, ...] = ()
    # Entries stale detection would have to decide on: inside the root, and not
    # already removed for a static reason.
    judgeable = [
        (index, allow_dir)
        for index, allow_dir in enumerate(allow_dirs)
        if index not in removals and allow_dir is not None
    ]
    refusals: tuple[StaleRefusal, ...] = ()
    if scan_result is not None:
        blocking_errors = tuple(scan_result.plugin_errors)
        # An org-supplied plugins.enabled stands for this invocation only, so
        # the plugins it drops are not the repository's steady state and their
        # entries are as unverifiable as those of a plugin that errored.
        standing = () if org_scan_scope_risk.narrowed_plugins else (STANDING_CONFIG_SKIP,)
        blocking_skips = tuple(
            skip for skip in scan_result.plugins_skipped if skip.reason not in standing
        )
        not_enabled = tuple(
            skip for skip in scan_result.plugins_skipped if skip.reason in standing
        )
        refusals = _stale_refusals(
            scan_result, blocking_errors, blocking_skips, judgeable, org_scan_scope_risk
        )

    if scan_result is not None and not refusals:
        by_rule = _findings_by_rule(scan_result.pre_dedup_findings)
        for index, allow_dir in judgeable:
            entry = ordered[index]
            if not _covers_any(entry, allow_dir, by_rule):
                removals[index] = Removal(entry, RemovalReason.STALE)

    _repoint_removed_subsumers(
        ordered, scopes, survivors, covering_index, removals, org_entries, org_scopes
    )

    return CleanupPlan(
        removals=tuple(removals[index] for index in sorted(removals)),
        retained=tuple(entry for index, entry in enumerate(ordered) if index not in removals),
        stale_refusals=refusals,
        blocking_plugin_errors=blocking_errors,
        blocking_plugin_skips=blocking_skips,
        not_enabled_plugins=not_enabled,
        parse_errors=tuple(parse_errors),
        org_parse_error=org_parse_error,
        org_excluded_paths=org_scan_scope_risk.added_excludes,
        org_hint_terms=org_scan_scope_risk.structured_hint_terms,
        org_narrowed_plugin_configs=org_scan_scope_risk.narrowed_plugin_configs,
    )


def _stale_refusals(
    scan_result: ScanResult,
    blocking_errors: tuple[PluginError, ...],
    blocking_skips: tuple[PluginSkip, ...],
    judgeable: Sequence[tuple[int, Path]],
    org_scan_scope_risk: OrgScanScopeRisk,
) -> tuple[StaleRefusal, ...]:
    """Every reason *scan_result* cannot be used to judge staleness.

    A scan that produced nothing is not proof that nothing is there. It is far
    more often a scan that never happened: no plugin loaded, a plugin's module
    failed to import, or the findings were never retained for cleanup to read.
    Each of those makes every entry in the repository look stale at once, so
    each withholds the judgement rather than deleting the whole allow list.

    The org refusals are decided from the shape of this run's configuration
    rather than from what the scan produced: a path the scan never visited, a
    cell skipped before a finding was built, and a detector an org-set option
    switched off are all invisible in *scan_result* — the plugin reports
    itself as having run, and simply produces less. There is nothing in the
    result to detect any of them by.
    """
    refusals: list[StaleRefusal] = []
    if blocking_errors or blocking_skips:
        refusals.append(StaleRefusal.PLUGIN_ABSENT)
    if org_scan_scope_risk.added_excludes:
        refusals.append(StaleRefusal.ORG_EXCLUDES_NARROWED)
    if org_scan_scope_risk.structured_hint_terms:
        refusals.append(StaleRefusal.ORG_HINTS_NARROWED)
    if org_scan_scope_risk.narrowed_plugin_configs:
        refusals.append(StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED)
    if not scan_result.plugins_ran:
        refusals.append(StaleRefusal.NO_PLUGIN_RAN)
    if not scan_result.pre_dedup_findings:
        if scan_result.findings:
            refusals.append(StaleRefusal.FINDINGS_NOT_RETAINED)
        elif judgeable and scan_result.plugins_ran:
            # With no plugin, an empty finding set is the consequence, not a
            # second cause; the report names causes.
            refusals.append(StaleRefusal.NO_FINDINGS)
    return tuple(refusals)


def _repoint_removed_subsumers(
    ordered: Sequence[AllowEntry],
    scopes: Sequence[EffectiveScope],
    survivors: Sequence[int],
    covering_index: dict[int, int],
    removals: dict[int, Removal],
    org_entries: Sequence[OrgEntry],
    org_scopes: Sequence[EffectiveScope],
) -> None:
    """Reclassify removals whose covering entry was itself removed.

    The report is the only record of a destructive run, so it may not credit an
    entry that is gone. What gets deleted does not change: an entry's coverage
    is a subset of its subsumer's, so a subsumer removed for any reason means
    this entry goes too. Only the reported cover moves — to another retained
    repo entry, else to the org entry that covers it directly, else to stale.

    The org fallback is not a dead branch: when the original cover was itself
    removed as org-subsumed, transitivity guarantees the org entry that
    subsumed it also subsumes this one, so the search always succeeds there.
    Reaching the stale fallback means the cover was removed as stale, which is
    the case this function was originally written for.
    """
    remaining = [index for index in survivors if index not in removals]
    for index, covering in covering_index.items():
        if covering not in removals:
            continue
        replacement = _first_covering(ordered, scopes, remaining, index)
        if replacement is not None:
            removals[index] = Removal(
                ordered[index], RemovalReason.SUBSUMED, covered_by=ordered[replacement]
            )
            continue
        covering_org = _first_covering_org(org_entries, org_scopes, ordered[index], scopes[index])
        removals[index] = (
            Removal(ordered[index], RemovalReason.ORG_SUBSUMED, covered_by=covering_org)
            if covering_org is not None
            else Removal(ordered[index], RemovalReason.STALE)
        )


def _split_duplicates(
    ordered: Sequence[AllowEntry],
    scopes: Sequence[EffectiveScope],
    candidates: Sequence[int],
) -> tuple[list[int], list[int]]:
    """Split candidates into duplicates and the representatives they duplicate.

    Entries subsume each other exactly when they share a rule, a match
    constraint and an effective scope, so grouping on that triple identifies
    every mutually-subsuming set. The first member in resolution order
    represents the group, which is also the entry the engine takes the
    reported reason from — so removing the rest changes no finding's reason,
    and no group can ever be removed whole.
    """
    groups: dict[tuple[str, str, EffectiveScope], list[int]] = {}
    for index in candidates:
        entry = ordered[index]
        groups.setdefault((entry.rule_id, entry.match or "", scopes[index]), []).append(index)

    duplicates: list[int] = []
    representatives: list[int] = []
    for members in groups.values():
        representatives.append(members[0])
        duplicates.extend(members[1:])
    return sorted(duplicates), sorted(representatives)


def _removal_reason(
    ordered: Sequence[AllowEntry],
    scopes: Sequence[EffectiveScope],
    index: int,
    covering: int,
) -> RemovalReason:
    """DUPLICATE when the covering entry is an exact twin, else SUBSUMED.

    The reason describes the entry that actually survives, not the one an
    entry was grouped with: a duplicate whose group representative was itself
    subsumed is covered by a broader entry, and calling that a duplicate would
    report differing scopes under a heading that promises identical ones.
    """
    same_match = ordered[covering].match == ordered[index].match
    if same_match and scopes[covering] == scopes[index]:
        return RemovalReason.DUPLICATE
    return RemovalReason.SUBSUMED


def _first_covering(
    ordered: Sequence[AllowEntry],
    scopes: Sequence[EffectiveScope],
    survivors: Sequence[int],
    index: int,
) -> int | None:
    """Index of the first surviving entry, in resolution order, that subsumes *index*."""
    for other in survivors:
        if other != index and _subsumes(
            ordered[other], scopes[other], ordered[index], scopes[index]
        ):
            return other
    return None


def _subsumes(
    outer: AllowEntry,
    outer_scope: EffectiveScope,
    inner: AllowEntry,
    inner_scope: EffectiveScope,
) -> bool:
    """Subsumption over precomputed scopes."""
    if outer.rule_id != inner.rule_id:
        return False
    outer_match = outer.match or ""
    if outer_match and outer_match != (inner.match or ""):
        return False
    return scope_contains(outer_scope, inner_scope)


def _first_covering_org(
    org_entries: Sequence[OrgEntry],
    org_scopes: Sequence[EffectiveScope],
    entry: AllowEntry,
    scope: EffectiveScope,
) -> OrgEntry | None:
    """The first org entry, in file order, that subsumes *entry*."""
    for org, org_scope in zip(org_entries, org_scopes, strict=True):
        if _org_subsumes(org, org_scope, entry, scope):
            return org
    return None


def _org_subsumes(
    org: OrgEntry,
    org_scope: EffectiveScope,
    inner: AllowEntry,
    inner_scope: EffectiveScope,
) -> bool:
    """The same predicate as :func:`_subsumes`, with an org entry as the outer.

    Kept as its own function rather than widening ``_subsumes``' signature: the
    two entry types share no base, and a structural-typing shim would hide that
    an org entry has no ``source_file`` to order or report by.
    """
    if org.rule_id != inner.rule_id:
        return False
    org_match = org.match or ""
    if org_match and org_match != (inner.match or ""):
        return False
    return scope_contains(org_scope, inner_scope)


def _findings_by_rule(findings: Sequence[Finding]) -> dict[str, list[Finding]]:
    """Bucket findings by rule id so coverage scans only the relevant ones."""
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_rule[finding.rule_id].append(finding)
    return by_rule


def _covers_any(
    entry: AllowEntry,
    allow_dir: Path,
    by_rule: dict[str, list[Finding]],
) -> bool:
    """Whether the entry covers at least one finding, per ``entry_covers``."""
    raw = as_raw_entry(entry)
    return any(entry_covers(raw, finding, allow_dir) for finding in by_rule.get(entry.rule_id, ()))


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def _allow_dir(entry: AllowEntry, root: Path) -> Path | None:
    """Directory of the entry's allow file relative to *root*, ``None`` if outside it."""
    try:
        return entry.source_file.parent.relative_to(root)
    except ValueError:
        return None


def _components(text: str) -> tuple[str, ...]:
    """Split a path into components without normalising any of them away."""
    return tuple(text.split("/"))


def _is_prefix(prefix: Sequence[str], parts: Sequence[str]) -> bool:
    """Whether *parts* begins with the whole components of *prefix*."""
    return tuple(parts[: len(prefix)]) == tuple(prefix)


def _resolution_key(entry: AllowEntry) -> tuple[str, int]:
    """Allow-list resolution order: allow file path, then position within the file."""
    return (str(entry.source_file), entry.index_in_file)
