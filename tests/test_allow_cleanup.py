"""Tests for zeppelin.allow_cleanup: scope, subsumption, and removal classification.

Covers the structural building blocks (effective_scope, scope_contains,
subsumes) in isolation, then classify_entries end to end for the removal
rule, repo-scope-only, org subsumption, stale detection, trustworthy-scan
refusal, and single-reason precedence.

classify_entries reads and writes no .zeppelin-allow file, so most fixtures
are plain Path objects under tmp_path -- nothing needs to exist on disk. The
classes that write a real file do so to exercise load_org_entries, or to
prove a file is left untouched.

AllowEntry is a plain (unfrozen) dataclass, so it is unhashable -- entries
are never put in a set or used as a dict key directly. Where an "is this the
entry I expect" check needs a dict, it is keyed by id(entry); elsewhere `is`
comparisons are used to distinguish otherwise-similar fixtures.

All test data is synthetic: documentation-range IPs (203.0.113.0/24), the
well-known placeholder BSN 123456782, and example.com email addresses.
"""

from __future__ import annotations

from pathlib import Path

from zeppelin.allow_cleanup import (
    EMPTY_SCOPE,
    EffectiveScope,
    OrgEntry,
    RemovalReason,
    ScopeKind,
    StaleRefusal,
    classify_entries,
    effective_scope,
    load_org_entries,
    scope_contains,
    subsumes,
)
from zeppelin.allow_entries import AllowEntry
from zeppelin.config import OrgScanScopeRisk, load_config, org_scan_scope_risk
from zeppelin.models import (
    Category,
    Finding,
    PluginError,
    PluginSkip,
    ScanResult,
    Severity,
    TLPLevel,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _entry(
    source_file: Path,
    *,
    rule_id: str = "bsn",
    match: str = "123456782",
    reason: str = "test fixture",
    path: str | None = None,
    index_in_file: int = 0,
) -> AllowEntry:
    """Build an AllowEntry without touching disk -- classify_entries never reads one."""
    return AllowEntry(
        rule_id=rule_id,
        match=match,
        reason=reason,
        path=path,
        source_file=source_file,
        source_file_rel=str(source_file),
        index_in_file=index_in_file,
    )


def _write_allow(directory: Path, content: str) -> Path:
    """Write a real .zeppelin-allow file -- only needed to prove one is left alone."""
    directory.mkdir(parents=True, exist_ok=True)
    allow_file = directory / ".zeppelin-allow"
    allow_file.write_text(content)
    return allow_file


def _finding(**kwargs) -> Finding:
    """Build a Finding with sensible, obviously-fake defaults."""
    defaults = dict(
        rule_id="bsn",
        category=Category.PII,
        severity=Severity.MEDIUM,
        confidence=0.9,
        file_path="data/persons.csv",
        line_number=1,
        match="123456782",
    )
    return Finding(**{**defaults, **kwargs})


def _scan_result(
    *,
    pre_dedup=(),
    findings=(),
    plugin_errors=(),
    plugins_skipped=(),
    plugins_ran=("regex_pii",),
) -> ScanResult:
    """Build a ScanResult carrying only the fields classify_entries reads.

    ``plugins_ran`` defaults to a plugin that ran because a scan with none is
    not a scan: cleanup refuses to judge staleness from it.
    """
    return ScanResult(
        tlp_level=TLPLevel.GREEN,
        findings=list(findings),
        pre_dedup_findings=list(pre_dedup),
        plugin_errors=list(plugin_errors),
        plugins_skipped=list(plugins_skipped),
        plugins_ran=list(plugins_ran),
    )


def _unrelated_finding() -> Finding:
    """A finding no fixture entry covers -- evidence the scan reached the repo.

    An empty finding set is indistinguishable from a scan that never ran, and
    cleanup refuses to remove anything as stale on that basis. Tests about
    what makes an entry stale supply this so the entry's own coverage is the
    only thing under test.
    """
    return _finding(rule_id="public-ip", match="203.0.113.9", file_path="terraform/main.tf")


def _dedup_pair(
    file_path: str = "src/app/handlers.py",
    line_number: int = 42,
    match: str = "jan.devries@example.com",
) -> tuple[Finding, Finding]:
    """The design.md reproduction: two plugins report one value, dedup keeps the winner.

    ``regex_pii`` reports ``email`` at 0.85; ``presidio_pii`` reports
    ``EMAIL_ADDRESS`` at 0.95 for the same file, line, and matched value.
    Cross-plugin dedup keeps only the higher-confidence rule_id, so an allow
    entry naming the loser's rule_id covers nothing in the post-dedup set.
    """
    loser = _finding(
        rule_id="email",
        confidence=0.85,
        file_path=file_path,
        line_number=line_number,
        match=match,
        plugin="regex_pii",
    )
    winner = _finding(
        rule_id="EMAIL_ADDRESS",
        confidence=0.95,
        file_path=file_path,
        line_number=line_number,
        match=match,
        plugin="presidio_pii",
    )
    return loser, winner


# ---------------------------------------------------------------------------
# effective_scope (task 3.8)
# ---------------------------------------------------------------------------


class TestEffectiveScope:
    """effective_scope intersects the allow-file directory with the entry's path."""

    def test_allow_file_directory_bounds_entry_with_no_path(self, tmp_path):
        entry = _entry(tmp_path / "src" / ".zeppelin-allow", path=None)
        scope = effective_scope(entry, tmp_path)
        assert scope.kind is ScopeKind.DIRECTORY
        assert scope.parts == ("src",)

    def test_root_allow_file_with_no_path_covers_whole_repo(self, tmp_path):
        # A file at the scan root admits every path -- parts is empty, not "."
        entry = _entry(tmp_path / ".zeppelin-allow", path=None)
        scope = effective_scope(entry, tmp_path)
        assert scope.kind is ScopeKind.DIRECTORY
        assert scope.parts == ()

    def test_path_narrows_allow_files_directory(self, tmp_path):
        entry = _entry(tmp_path / "src" / ".zeppelin-allow", path="src/api/")
        scope = effective_scope(entry, tmp_path)
        assert scope.kind is ScopeKind.DIRECTORY
        assert scope.parts == ("src", "api")

    def test_allow_dir_narrower_than_path_wins(self, tmp_path):
        # The allow file itself lives deeper than its own `path` claims -- the
        # intersection keeps the deeper (narrower) side, not just whichever
        # constraint a naive implementation happened to read last.
        entry = _entry(tmp_path / "src" / "api" / ".zeppelin-allow", path="src/")
        scope = effective_scope(entry, tmp_path)
        assert scope.kind is ScopeKind.DIRECTORY
        assert scope.parts == ("src", "api")

    def test_path_naming_a_file_yields_a_file_scope(self, tmp_path):
        entry = _entry(tmp_path / "src" / ".zeppelin-allow", path="src/api/config.py")
        scope = effective_scope(entry, tmp_path)
        assert scope.kind is ScopeKind.FILE
        assert scope.parts == ("src", "api", "config.py")

    def test_non_intersecting_constraints_yield_empty_scope(self, tmp_path):
        entry = _entry(tmp_path / "src" / ".zeppelin-allow", path="tests/fixtures/")
        scope = effective_scope(entry, tmp_path)
        assert scope.is_empty
        assert scope == EMPTY_SCOPE

    def test_file_path_outside_allow_dir_is_also_empty(self, tmp_path):
        entry = _entry(tmp_path / "src" / ".zeppelin-allow", path="tests/data/pii.csv")
        scope = effective_scope(entry, tmp_path)
        assert scope.is_empty


# ---------------------------------------------------------------------------
# scope_contains -- direct unit tests for the containment primitive
# ---------------------------------------------------------------------------


class TestScopeContains:
    """scope_contains decides containment on whole path components, never a raw string prefix."""

    def test_empty_inner_is_always_contained(self):
        outer = EffectiveScope(ScopeKind.FILE, ("a.py",))
        assert scope_contains(outer, EMPTY_SCOPE) is True

    def test_empty_outer_contains_nothing_but_empty(self):
        inner = EffectiveScope(ScopeKind.DIRECTORY, ("src",))
        assert scope_contains(EMPTY_SCOPE, inner) is False

    def test_directory_contains_a_deeper_directory(self):
        outer = EffectiveScope(ScopeKind.DIRECTORY, ("src",))
        inner = EffectiveScope(ScopeKind.DIRECTORY, ("src", "api"))
        assert scope_contains(outer, inner) is True

    def test_directory_does_not_contain_a_string_prefixed_sibling(self):
        # "tests-fixtures" is not a path-component prefix of "tests", even
        # though the raw strings share a prefix -- a startswith() check would
        # wrongly say yes.
        outer = EffectiveScope(ScopeKind.DIRECTORY, ("tests",))
        inner = EffectiveScope(ScopeKind.DIRECTORY, ("tests-fixtures",))
        assert scope_contains(outer, inner) is False

    def test_file_scope_never_contains_a_directory(self):
        outer = EffectiveScope(ScopeKind.FILE, ("tests", "data"))
        inner = EffectiveScope(ScopeKind.DIRECTORY, ("tests", "data"))
        assert scope_contains(outer, inner) is False

    def test_file_scope_does_not_contain_a_deeper_file(self):
        # "tests/data" written without a trailing slash names one file, not a
        # directory -- it must not "contain" tests/data/pii.csv.
        outer = EffectiveScope(ScopeKind.FILE, ("tests", "data"))
        inner = EffectiveScope(ScopeKind.FILE, ("tests", "data", "pii.csv"))
        assert scope_contains(outer, inner) is False

    def test_file_scope_contains_the_identical_file(self):
        scope = EffectiveScope(ScopeKind.FILE, ("tests", "data", "pii.csv"))
        assert scope_contains(scope, scope) is True

    def test_directory_contains_a_file_within_it(self):
        outer = EffectiveScope(ScopeKind.DIRECTORY, ("src",))
        inner = EffectiveScope(ScopeKind.FILE, ("src", "api", "config.py"))
        assert scope_contains(outer, inner) is True


# ---------------------------------------------------------------------------
# subsumes -- direction and containment edge cases (task 3.9)
# ---------------------------------------------------------------------------


class TestSubsumptionDirection:
    """subsumes(outer, inner, root) is directional -- a symmetric predicate would be wrong."""

    def test_repo_wide_subsumes_path_scoped(self, tmp_path):
        root_entry = _entry(
            tmp_path / ".zeppelin-allow", rule_id="aws-account-id", match="123456789012"
        )
        scoped_entry = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )
        assert subsumes(root_entry, scoped_entry, tmp_path) is True
        assert subsumes(scoped_entry, root_entry, tmp_path) is False

    def test_wildcard_subsumes_exact_match_in_same_scope(self, tmp_path):
        allow_file = tmp_path / "terraform" / ".zeppelin-allow"
        wildcard = _entry(allow_file, rule_id="public-ip", match="", path="terraform/")
        exact = _entry(
            allow_file,
            rule_id="public-ip",
            match="203.0.113.7",
            path="terraform/",
            index_in_file=1,
        )
        assert subsumes(wildcard, exact, tmp_path) is True

    def test_exact_match_does_not_subsume_wildcard(self, tmp_path):
        allow_file = tmp_path / "terraform" / ".zeppelin-allow"
        exact = _entry(allow_file, rule_id="public-ip", match="203.0.113.7", path="terraform/")
        wildcard = _entry(
            allow_file, rule_id="public-ip", match="", path="terraform/", index_in_file=1
        )
        assert subsumes(exact, wildcard, tmp_path) is False

    def test_narrower_scope_does_not_subsume_broader(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        narrower = _entry(allow_file, match="123456782", path="src/api/")
        broader = _entry(allow_file, match="123456782", path="src/", index_in_file=1)
        assert subsumes(broader, narrower, tmp_path) is True
        assert subsumes(narrower, broader, tmp_path) is False

    def test_different_rules_are_independent(self, tmp_path):
        bsn_entry = _entry(tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782")
        ssn_entry = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="ssn",
            match="123456782",
            path="src/",
        )
        assert subsumes(bsn_entry, ssn_entry, tmp_path) is False
        assert subsumes(ssn_entry, bsn_entry, tmp_path) is False

    def test_path_without_trailing_slash_does_not_subsume_the_file_beneath_it(self, tmp_path):
        # "tests/data" without a slash names one file -- a raw startswith()
        # would say "tests/data/pii.csv".startswith("tests/data") is True.
        allow_file = tmp_path / ".zeppelin-allow"
        dir_like = _entry(allow_file, match="123456782", path="tests/data")
        nested_file = _entry(
            allow_file, match="123456782", path="tests/data/pii.csv", index_in_file=1
        )
        assert subsumes(dir_like, nested_file, tmp_path) is False
        assert subsumes(nested_file, dir_like, tmp_path) is False

    def test_containment_is_evaluated_on_whole_path_components(self, tmp_path):
        # "tests-fixtures/" shares a string prefix with "tests/" but is a
        # sibling directory, not a subdirectory.
        allow_file = tmp_path / ".zeppelin-allow"
        tests_entry = _entry(allow_file, match="123456782", path="tests/")
        fixtures_entry = _entry(
            allow_file, match="123456782", path="tests-fixtures/", index_in_file=1
        )
        assert subsumes(tests_entry, fixtures_entry, tmp_path) is False
        assert subsumes(fixtures_entry, tests_entry, tmp_path) is False


# ---------------------------------------------------------------------------
# Removal rule (task 3.10)
# ---------------------------------------------------------------------------


class TestRemovalRule:
    """classify_entries retains exactly one representative of a mutually-subsuming group."""

    def test_identical_triples_retain_exactly_one(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        entries = [_entry(allow_file, index_in_file=i) for i in range(3)]

        plan = classify_entries(entries, tmp_path, scan_result=None)

        assert len(plan.retained) == 1
        assert plan.retained[0] is entries[0]
        removed = [r.entry for r in plan.removals]
        assert removed == [entries[1], entries[2]]
        assert all(r.reason is RemovalReason.DUPLICATE for r in plan.removals)

    def test_mutual_subsumption_retains_first_in_resolution_order(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        first = _entry(allow_file, rule_id="email", match="jan.devries@example.com")
        second = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=1
        )

        # Passed out of resolution order -- classify_entries must sort, not trust caller order.
        plan = classify_entries([second, first], tmp_path, scan_result=None)

        assert len(plan.retained) == 1
        assert plan.retained[0] is first
        [removal] = plan.removals
        assert removal.entry is second
        assert removal.reason is RemovalReason.DUPLICATE
        assert removal.covered_by is first

    def test_no_mutually_subsuming_group_is_ever_fully_removed(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        entries = [
            _entry(allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=i)
            for i in range(5)
        ]

        plan = classify_entries(entries, tmp_path, scan_result=None)

        assert plan.retained_count == 1
        assert len(plan.removals) == 4

    def test_cross_file_duplicate_retains_lexicographically_first_file(self, tmp_path):
        # Root entry's path narrows it down to exactly the nested file's own
        # directory -- same rule, same match, same effective scope, two files.
        root_entry = _entry(
            tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782", path="src/api/"
        )
        nested_entry = _entry(
            tmp_path / "src" / "api" / ".zeppelin-allow", rule_id="bsn", match="123456782"
        )

        plan = classify_entries([nested_entry, root_entry], tmp_path, scan_result=None)

        assert len(plan.retained) == 1
        assert plan.retained[0] is root_entry
        [removal] = plan.removals
        assert removal.entry is nested_entry
        assert removal.reason is RemovalReason.DUPLICATE
        assert removal.covered_by is root_entry

    def test_strict_subsumption_is_reported_subsumed_not_duplicate(self, tmp_path):
        root_entry = _entry(
            tmp_path / ".zeppelin-allow", rule_id="aws-account-id", match="123456789012"
        )
        scoped_entry = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )

        plan = classify_entries([root_entry, scoped_entry], tmp_path, scan_result=None)

        assert plan.retained[0] is root_entry
        [removal] = plan.removals
        assert removal.entry is scoped_entry
        assert removal.reason is RemovalReason.SUBSUMED
        assert removal.covered_by is root_entry


# ---------------------------------------------------------------------------
# Repo scope only (task 3.11)
# ---------------------------------------------------------------------------


class TestRepoScopeOnly:
    """Without org_entries, no org-level entry can influence a removal.

    This is the shape of every `zeppelin clean` run that omits --org-config:
    the caller loads no org allow file, so the parameter stays empty.
    """

    def test_org_covered_repo_entry_is_retained(self, tmp_path, tmp_path_factory):
        org_dir = tmp_path_factory.mktemp("org-config")
        _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "org-wide allow"\n',
        )
        repo_entry = _entry(tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782")

        plan = classify_entries([repo_entry], tmp_path, scan_result=None)

        assert plan.removals == ()
        assert plan.retained[0] is repo_entry

    def test_org_allow_file_is_never_read_or_written(self, tmp_path, tmp_path_factory):
        org_dir = tmp_path_factory.mktemp("org-config")
        org_content = (
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "org-wide allow"\n'
        )
        org_file = _write_allow(org_dir, org_content)
        before = org_file.read_bytes()
        repo_entry = _entry(tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782")

        classify_entries([repo_entry], tmp_path, scan_result=None)

        assert org_file.read_bytes() == before


# ---------------------------------------------------------------------------
# Org subsumption (cleanup-org-subsumption)
# ---------------------------------------------------------------------------


class TestOrgSubsumption:
    """With org_entries supplied, an org entry may cover a repo entry out of existence.

    Org entries are read-only throughout: they are never classified, never
    removed, and never a subsumption target. The only thing they can do is
    justify removing a repo-level entry, and the report has to say so.
    """

    def test_org_wildcard_subsumes_a_path_scoped_repo_entry(self, tmp_path):
        repo_entry = _entry(
            tmp_path / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )
        org = OrgEntry(rule_id="aws-account-id", match="123456789012")

        plan = classify_entries([repo_entry], tmp_path, scan_result=None, org_entries=[org])

        [removal] = plan.removals
        assert removal.entry is repo_entry
        assert removal.reason is RemovalReason.ORG_SUBSUMED
        assert removal.covered_by is org
        assert plan.retained == ()

    def test_org_entry_with_a_narrower_match_does_not_subsume_a_wildcard(self, tmp_path):
        """The org entry allows one address; the repo entry allows every public
        IP under terraform/. Removing the repo entry would stop suppressing
        every address but that one."""
        repo_entry = _entry(
            tmp_path / ".zeppelin-allow", rule_id="public-ip", match="", path="terraform/"
        )
        org = OrgEntry(rule_id="public-ip", match="203.0.113.7", path="terraform/")

        plan = classify_entries([repo_entry], tmp_path, scan_result=None, org_entries=[org])

        assert plan.removals == ()
        assert plan.retained[0] is repo_entry

    def test_org_entry_scoped_to_a_sibling_tree_does_not_subsume(self, tmp_path):
        """An org entry's scope comes from its own path alone -- there is no
        allow-file directory to widen it back out."""
        repo_entry = _entry(tmp_path / ".zeppelin-allow", path="src/")
        org = OrgEntry(rule_id="bsn", match="123456782", path="docs/")

        plan = classify_entries([repo_entry], tmp_path, scan_result=None, org_entries=[org])

        assert plan.removals == ()

    def test_structurally_invalid_org_entry_is_not_a_subsumer(self, tmp_path, tmp_path_factory):
        """An entry the allow-list engine rejects suppresses nothing at scan
        time, so it cannot justify deleting an entry that does."""
        org_dir = tmp_path_factory.mktemp("org-config")
        _write_allow(org_dir, '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n')
        repo_entry = _entry(tmp_path / ".zeppelin-allow", path="src/")

        org_entries, parse_error = load_org_entries(org_dir)
        plan = classify_entries([repo_entry], tmp_path, scan_result=None, org_entries=org_entries)

        assert org_entries == ()
        assert parse_error is None
        assert plan.removals == ()
        assert plan.retained[0] is repo_entry

    def test_org_allow_file_is_unchanged_by_a_removal_it_caused(self, tmp_path, tmp_path_factory):
        org_dir = tmp_path_factory.mktemp("org-config")
        org_file = _write_allow(
            org_dir,
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "org-wide allow"\n',
        )
        before = org_file.read_bytes()
        repo_entry = _entry(tmp_path / ".zeppelin-allow", path="src/")

        org_entries, _ = load_org_entries(org_dir)
        plan = classify_entries([repo_entry], tmp_path, scan_result=None, org_entries=org_entries)

        assert plan.removals[0].reason is RemovalReason.ORG_SUBSUMED
        assert org_file.read_bytes() == before

    def test_org_subsumed_entry_is_removed_even_when_stale_removal_is_refused(self, tmp_path):
        """Org-subsumption is structural, so it needs no scan to justify it.
        A run whose scan is worthless still removes the entry -- the org entry
        covers it whatever the scan did or did not find."""
        repo_entry = _entry(tmp_path / ".zeppelin-allow", path="src/")
        org = OrgEntry(rule_id="bsn", match="123456782")
        result = _scan_result(plugin_errors=[PluginError(name="regex_pii", message="boom")])

        plan = classify_entries([repo_entry], tmp_path, scan_result=result, org_entries=[org])

        assert plan.stale_refusals == (StaleRefusal.PLUGIN_ABSENT,)
        assert plan.removals[0].reason is RemovalReason.ORG_SUBSUMED

    def test_entry_covered_only_through_an_org_subsumed_survivor_names_the_org_entry(
        self, tmp_path
    ):
        """The transitivity guarantee, as a deletion rule.

        `narrow` is recorded as subsumed by `wide`, and `wide` is then removed
        because an org entry subsumes it. Reporting `narrow` as covered by
        `wide` would credit an entry that is gone; falling back to STALE would
        claim a scan justified a removal no scan was consulted for. By
        transitivity the org entry covers `narrow` too, so it is the cover --
        and the STALE backstop must never be reached here. Break the
        transitivity argument and this test is what notices.
        """
        wide = _entry(tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782")
        narrow = _entry(tmp_path / "src" / ".zeppelin-allow", rule_id="bsn", match="123456782")
        org = OrgEntry(rule_id="bsn", match="123456782")

        plan = classify_entries([wide, narrow], tmp_path, scan_result=None, org_entries=[org])

        assert plan.retained == ()
        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        covered_by_id = {id(r.entry): r.covered_by for r in plan.removals}
        assert reason_by_id[id(wide)] is RemovalReason.ORG_SUBSUMED
        assert reason_by_id[id(narrow)] is RemovalReason.ORG_SUBSUMED
        assert covered_by_id[id(narrow)] is org

    def test_a_surviving_repo_entry_outranks_the_org_entry_when_repointing(self, tmp_path):
        """Repointing prefers a retained repo entry: naming an org entry makes
        the suppression conditional on --org-config, and there is no need to
        when something in the repository still covers it."""
        root_exact = _entry(tmp_path / ".zeppelin-allow", rule_id="bsn", match="123456782")
        src_wildcard = _entry(
            tmp_path / "src" / ".zeppelin-allow", rule_id="bsn", match="", path="src/"
        )
        narrow = _entry(
            tmp_path / "src" / "sub" / ".zeppelin-allow", rule_id="bsn", match="123456782"
        )
        # Subsumes root_exact (same rule and match, repo-wide) but not
        # src_wildcard, whose empty match is broader than the org entry's.
        org = OrgEntry(rule_id="bsn", match="123456782")

        plan = classify_entries(
            [root_exact, src_wildcard, narrow], tmp_path, scan_result=None, org_entries=[org]
        )

        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        covered_by_id = {id(r.entry): r.covered_by for r in plan.removals}
        assert reason_by_id[id(root_exact)] is RemovalReason.ORG_SUBSUMED
        assert reason_by_id[id(narrow)] is RemovalReason.SUBSUMED
        assert covered_by_id[id(narrow)] is src_wildcard
        assert {id(e) for e in plan.retained} == {id(src_wildcard)}

    def test_unparseable_org_file_yields_no_subsumers_and_surfaces_the_error(
        self, tmp_path, tmp_path_factory
    ):
        org_dir = tmp_path_factory.mktemp("org-config")
        _write_allow(org_dir, '[[allow]\nrule_id = "bsn"\n')
        repo_entry = _entry(tmp_path / ".zeppelin-allow", path="src/")

        org_entries, parse_error = load_org_entries(org_dir)
        plan = classify_entries(
            [repo_entry],
            tmp_path,
            scan_result=None,
            org_entries=org_entries,
            org_parse_error=parse_error,
        )

        assert org_entries == ()
        assert plan.removals == ()
        assert plan.retained[0] is repo_entry
        assert plan.org_parse_error is not None
        assert plan.org_parse_error[0] == org_dir / ".zeppelin-allow"

    def test_missing_org_allow_file_is_not_an_error(self, tmp_path_factory):
        org_dir = tmp_path_factory.mktemp("org-config")

        assert load_org_entries(org_dir) == ((), None)


# ---------------------------------------------------------------------------
# Stale classification (task 3.12)
# ---------------------------------------------------------------------------


class TestStaleClassification:
    """Coverage is judged against pre_dedup_findings, never the post-dedup or post-filter sets."""

    def test_entry_covering_a_suppressed_finding_is_live(self, tmp_path):
        entry = _entry(tmp_path / ".zeppelin-allow")
        # This finding's own allowed=True came from this entry -- a naive
        # "only active findings count as coverage" rule would call it stale.
        finding = _finding(allowed=True, allow_reason="test fixture")
        result = _scan_result(pre_dedup=[finding], findings=[finding])

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.removals == ()
        assert plan.retained[0] is entry

    def test_entry_covering_a_below_threshold_finding_is_live(self, tmp_path):
        entry = _entry(tmp_path / ".zeppelin-allow")
        # Confidence filtering already ran: the finding never reached
        # `findings`, only the pre-dedup set cleanup must consult.
        below_threshold = _finding(confidence=0.1)
        result = _scan_result(pre_dedup=[below_threshold], findings=[])

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.removals == ()
        assert plan.retained[0] is entry

    def test_live_wildcard_entry_is_not_stale(self, tmp_path):
        entry = _entry(
            tmp_path / "terraform" / ".zeppelin-allow",
            rule_id="public-ip",
            match="",
            path="terraform/",
        )
        finding = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/main.tf",
            category=Category.INFRASTRUCTURE,
            severity=Severity.LOW,
        )
        result = _scan_result(pre_dedup=[finding], findings=[finding])

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.removals == ()
        assert plan.retained[0] is entry

    def test_entry_for_a_deleted_finding_is_stale(self, tmp_path):
        entry = _entry(tmp_path / ".zeppelin-allow")
        result = _scan_result(pre_dedup=[_unrelated_finding()], findings=[])

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.retained == ()
        [removal] = plan.removals
        assert removal.entry is entry
        assert removal.reason is RemovalReason.STALE

    def test_entry_naming_a_cross_plugin_deduplicated_rule_id_is_not_stale(self, tmp_path):
        """The subtlest deletion rule in the change.

        Without pointing staleness at pre_dedup_findings specifically, a
        later refactor that judges coverage against `result.findings` (the
        post-dedup set) passes the entire rest of this suite, then silently
        deletes an entry naming the discarded rule_id -- re-exposing the
        value the moment the winning plugin is disabled.
        """
        loser, winner = _dedup_pair()
        entry = _entry(tmp_path / ".zeppelin-allow", rule_id="email", match=loser.match)
        result = _scan_result(pre_dedup=[loser, winner], findings=[winner])

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.removals == ()
        assert plan.retained[0] is entry


# ---------------------------------------------------------------------------
# Trustworthy scan (task 3.13)
# ---------------------------------------------------------------------------


class TestTrustworthyScan:
    """Stale removal is refused unless every plugin's absence is the project's steady state."""

    def _unverifiable_entry(self, tmp_path: Path) -> AllowEntry:
        """An entry with no covering finding at all -- would be stale if judged."""
        return _entry(tmp_path / ".zeppelin-allow")

    def test_plugin_error_blocks_stale_removal(self, tmp_path):
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugin_errors=[PluginError(name="presidio_pii", message="boom")],
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert plan.retained[0] is entry
        assert [e.name for e in plan.blocking_plugin_errors] == ["presidio_pii"]

    def test_cli_flag_skip_blocks_stale_removal(self, tmp_path):
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugins_skipped=[PluginSkip(name="gitleaks", reason="cli_flag")],
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert [s.name for s in plan.blocking_plugin_skips] == ["gitleaks"]

    def test_unrecognised_skip_reason_blocks_stale_removal(self, tmp_path):
        # "unknown" (the registry-lookup-failed code) must refuse, and so
        # must any code the classifier has never seen before -- only
        # "config" is ever treated as safe.
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugins_skipped=[PluginSkip(name="mystery-plugin", reason="unknown")],
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert [s.name for s in plan.blocking_plugin_skips] == ["mystery-plugin"]

    def test_module_derived_unknown_skip_blocks_stale_removal_on_default_path(self, tmp_path):
        # SPEC surface-plugin-failures/pipeline-allow-cleanup: a failed-import
        # module on the default path (plugins_enabled never set, so nothing
        # named it) produces the same reason="unknown" a config-name typo
        # does. _stale_refusals already treats any non-"config" reason as
        # anomalous -- this proves the widened source (registry.unregistered_modules)
        # feeds that existing mechanism the same way, not a new code path.
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            # "regex_pii" is a real plugin's module filename -- standing in for
            # a module that raised on import, not a typo'd config name.
            plugins_skipped=[PluginSkip(name="regex_pii", reason="unknown")],
            plugins_ran=["gitleaks"],  # some other plugin still ran
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert [s.name for s in plan.blocking_plugin_skips] == ["regex_pii"]

    def test_config_skip_permits_stale_removal_and_is_reported(self, tmp_path):
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is False
        [removal] = plan.removals_for(RemovalReason.STALE)
        assert removal.entry is entry
        assert [s.name for s in plan.not_enabled_plugins] == ["presidio_pii"]

    def test_static_removals_still_run_when_stale_removal_is_refused(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        invalid = _entry(allow_file, rule_id="custom-rule", match="", path=None, index_in_file=0)
        dup_first = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=1
        )
        dup_second = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=2
        )
        wide = _entry(allow_file, rule_id="aws-account-id", match="123456789012", index_in_file=3)
        narrow = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )
        unreachable = _entry(allow_file, rule_id="bsn", match="123456782", index_in_file=4)

        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugin_errors=[PluginError(name="presidio_pii", message="boom")],
        )
        plan = classify_entries(
            [invalid, dup_first, dup_second, wide, narrow, unreachable],
            tmp_path,
            scan_result=result,
        )

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()

        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        assert reason_by_id[id(invalid)] is RemovalReason.INVALID
        assert reason_by_id[id(dup_second)] is RemovalReason.DUPLICATE
        assert reason_by_id[id(narrow)] is RemovalReason.SUBSUMED
        # Unverifiable under refusal -- kept rather than guessed at.
        assert id(unreachable) not in reason_by_id

    def test_no_plugin_ran_blocks_stale_removal(self, tmp_path):
        """NO_PLUGIN_RAN: nothing was loaded to run at all -- e.g. the
        scanner's no-plugins early return, which populates neither
        plugin_errors nor plugins_skipped. A check that only looks at those
        two would read this scan as trustworthy; pre-fix,
        `refused = bool(blocking_errors or blocking_skips)` was False here,
        so this entry was removed as stale.
        """
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(pre_dedup=[], findings=[], plugins_ran=())

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert StaleRefusal.NO_PLUGIN_RAN in plan.stale_refusals
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert plan.retained[0] is entry
        # Nothing errored or was skipped -- this is NOT the plugin_absent case.
        assert plan.blocking_plugin_errors == ()
        assert plan.blocking_plugin_skips == ()

    def test_no_findings_blocks_stale_removal_when_a_plugin_ran(self, tmp_path):
        """NO_FINDINGS: a plugin ran but the scan produced no finding at all --
        indistinguishable from a scan that never reached the repository, so
        this is refused rather than read as "the repo is clean".
        """
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(pre_dedup=[], findings=[], plugins_ran=("regex_pii",))

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.stale_refusals == (StaleRefusal.NO_FINDINGS,)
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert plan.retained[0] is entry

    def test_findings_not_retained_blocks_stale_removal(self, tmp_path):
        """FINDINGS_NOT_RETAINED: findings exist but pre_dedup_findings is
        empty -- a caller that built Scanner without retain_pre_dedup=True.
        A defect in the caller, not evidence the repository is clean.
        """
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(
            pre_dedup=[], findings=[_unrelated_finding()], plugins_ran=("regex_pii",)
        )

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_removal_refused is True
        assert plan.stale_refusals == (StaleRefusal.FINDINGS_NOT_RETAINED,)
        assert plan.removals_for(RemovalReason.STALE) == ()
        assert plan.retained[0] is entry

    def test_no_findings_is_not_reported_as_a_second_cause_of_no_plugin_ran(self, tmp_path):
        """When no plugin ran, the empty finding set is NO_PLUGIN_RAN's
        consequence, not an independent cause -- NO_FINDINGS must not also
        appear alongside it.
        """
        entry = self._unverifiable_entry(tmp_path)
        result = _scan_result(pre_dedup=[], findings=[], plugins_ran=())

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_refusals == (StaleRefusal.NO_PLUGIN_RAN,)

    def test_static_removals_still_run_when_no_plugin_ran(self, tmp_path):
        """Same corpus as the plugin_absent case above, under NO_PLUGIN_RAN:
        invalid/duplicate/subsumed removals proceed and nothing is removed
        as stale.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        invalid = _entry(allow_file, rule_id="custom-rule", match="", path=None, index_in_file=0)
        dup_first = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=1
        )
        dup_second = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=2
        )
        wide = _entry(allow_file, rule_id="aws-account-id", match="123456789012", index_in_file=3)
        narrow = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )
        unreachable = _entry(allow_file, rule_id="bsn", match="123456782", index_in_file=4)

        result = _scan_result(pre_dedup=[], findings=[], plugins_ran=())
        plan = classify_entries(
            [invalid, dup_first, dup_second, wide, narrow, unreachable],
            tmp_path,
            scan_result=result,
        )

        assert plan.stale_removal_refused is True
        assert plan.removals_for(RemovalReason.STALE) == ()

        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        assert reason_by_id[id(invalid)] is RemovalReason.INVALID
        assert reason_by_id[id(dup_second)] is RemovalReason.DUPLICATE
        assert reason_by_id[id(narrow)] is RemovalReason.SUBSUMED
        assert id(unreachable) not in reason_by_id

    def test_whole_allow_list_survives_when_evidence_is_empty(self, tmp_path):
        """The sharpest case, and the one this whole mechanism exists to
        prevent: entries across two allow files that would ALL look stale
        together, judged against a scan_result carrying no evidence of
        anything (no plugin, no finding). Pre-fix,
        `refused = bool(blocking_errors or blocking_skips)` was False here --
        nothing errored or was skipped -- so every one of these entries was
        removed as stale in a single run.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        nested_file = tmp_path / "src" / ".zeppelin-allow"
        entries = [
            _entry(allow_file, rule_id="bsn", match="123456782", index_in_file=0),
            _entry(allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=1),
            _entry(nested_file, rule_id="aws-account-id", match="123456789012", index_in_file=0),
        ]
        result = _scan_result(pre_dedup=[], findings=[], plugins_ran=())

        plan = classify_entries(entries, tmp_path, scan_result=result)

        assert plan.removals == ()
        assert {id(e) for e in plan.retained} == {id(e) for e in entries}
        assert plan.stale_removal_refused is True


# ---------------------------------------------------------------------------
# Org-narrowed scan scope (cleanup-stale-requires-trustworthy-scan)
# ---------------------------------------------------------------------------


class TestOrgNarrowedScanScope:
    """An --org-config layer can narrow what this run's scan could possibly find.

    Every narrowing here makes an entry cover nothing for a reason that has
    nothing to do with the value being gone from the repository, which is
    exactly the mistake stale removal must not make. The entry stays, and a
    plain `zeppelin scan` keeps suppressing what it always did.
    """

    def _stale_candidate(self, tmp_path):
        """One entry that covers no finding, and a scan that plainly reached the repo."""
        entry = _entry(tmp_path / ".zeppelin-allow")
        result = _scan_result(
            pre_dedup=[_unrelated_finding()],
            findings=[],
            plugins_skipped=[PluginSkip(name="structured_pii", reason="config")],
        )
        return entry, result

    def test_org_narrowed_plugin_set_blocks_stale_removal(self, tmp_path):
        """The plugin is absent because *this invocation* supplied an org
        plugins.enabled, not because the repository decided to run without it.
        Its entries are unverifiable, exactly like those of a plugin that
        errored, so they are named rather than deleted."""
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(narrowed_plugins=True),
        )

        assert plan.stale_refusals == (StaleRefusal.PLUGIN_ABSENT,)
        assert [skip.name for skip in plan.blocking_plugin_skips] == ["structured_pii"]
        assert plan.not_enabled_plugins == ()
        assert plan.removals == ()

    def test_repo_owned_plugin_set_remains_standing_configuration(self, tmp_path):
        """The same scan, with the org layer not the one that narrowed it: the
        omission is the repository's committed decision, findings from that
        plugin never appear in its scans, and its entries genuinely suppress
        nothing."""
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(narrowed_plugins=False),
        )

        assert plan.stale_refusals == ()
        assert [skip.name for skip in plan.not_enabled_plugins] == ["structured_pii"]
        assert plan.removals[0].reason is RemovalReason.STALE

    def test_org_added_exclude_pattern_blocks_stale_removal(self, tmp_path):
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(added_excludes=("vendor/",)),
        )

        assert StaleRefusal.ORG_EXCLUDES_NARROWED in plan.stale_refusals
        assert plan.org_excluded_paths == ("vendor/",)
        assert plan.removals == ()

    def test_org_exclude_refusal_does_not_depend_on_the_scan(self, tmp_path):
        """An excluded path leaves no trace in the scan result -- no error, no
        skip, no missing finding to notice. The refusal has to come from the
        shape of the configuration or it cannot come at all."""
        entry = _entry(tmp_path / ".zeppelin-allow")
        finding = _finding()
        result = _scan_result(pre_dedup=[finding], findings=[finding])

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(added_excludes=("vendor/",)),
        )

        assert plan.stale_refusals == (StaleRefusal.ORG_EXCLUDES_NARROWED,)

    def test_org_contributed_structured_hint_blocks_stale_removal(self, tmp_path):
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(structured_hint_terms=("acme",)),
        )

        assert StaleRefusal.ORG_HINTS_NARROWED in plan.stale_refusals
        assert plan.org_hint_terms == ("acme",)
        assert plan.removals == ()

    def test_org_presidio_hints_do_not_block_stale_removal(self, tmp_path):
        """Chained through the real config layer, because the whole reason
        presidio is exempt lives there: its hint fields lower a finding's
        confidence instead of skipping it, and staleness is judged from the
        pre-deduplication set, which keeps below-threshold findings."""
        repo_dir = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_dir.mkdir()
        org_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\ntechnical_terms = ["acme"]\n'
        )
        config = load_config(repo_dir, org_config_dir=org_dir)
        entry, result = self._stale_candidate(repo_dir)

        plan = classify_entries(
            [entry],
            repo_dir,
            scan_result=result,
            org_scan_scope_risk=org_scan_scope_risk(repo_dir, org_dir, config, result.plugins_ran),
        )

        assert plan.stale_refusals == ()
        assert plan.removals[0].reason is RemovalReason.STALE

    def test_no_org_config_leaves_stale_removal_untouched(self, tmp_path):
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries([entry], tmp_path, scan_result=result)

        assert plan.stale_refusals == ()
        assert plan.removals[0].reason is RemovalReason.STALE

    def test_every_applicable_refusal_is_reported_not_just_the_first(self, tmp_path):
        """The report tells the user what to fix, so it has to list every
        reason -- fixing only the one that happened to be reported first would
        leave the run refusing again for a cause nobody was told about."""
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(
                narrowed_plugins=True,
                added_excludes=("vendor/",),
                structured_hint_terms=("acme",),
                narrowed_plugin_configs=("regex_pii",),
            ),
        )

        assert plan.stale_refusals == (
            StaleRefusal.PLUGIN_ABSENT,
            StaleRefusal.ORG_EXCLUDES_NARROWED,
            StaleRefusal.ORG_HINTS_NARROWED,
            StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED,
        )

    def test_org_narrowed_plugin_config_blocks_stale_removal(self, tmp_path):
        entry, result = self._stale_candidate(tmp_path)

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(narrowed_plugin_configs=("regex_pii",)),
        )

        assert StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED in plan.stale_refusals
        assert plan.org_narrowed_plugin_configs == ("regex_pii",)
        assert plan.removals == ()

    def test_org_narrowed_plugin_config_refusal_does_not_depend_on_the_scan(self, tmp_path):
        """An option that switched a detector off leaves no trace in the scan
        result -- the plugin reports itself as having run and simply produces
        less. The refusal has to come from the shape of the configuration."""
        entry = _entry(tmp_path / ".zeppelin-allow")
        finding = _finding()
        result = _scan_result(pre_dedup=[finding], findings=[finding])

        plan = classify_entries(
            [entry],
            tmp_path,
            scan_result=result,
            org_scan_scope_risk=OrgScanScopeRisk(narrowed_plugin_configs=("regex_pii",)),
        )

        assert plan.stale_refusals == (StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED,)

    def test_org_narrowed_detector_set_does_not_delete_a_live_entry(self, tmp_path):
        """The reproduced P1, at the classification layer.

        The org config narrows `regex_pii.enabled_detectors` to bsn only, so
        the scan produces a bsn finding and no email finding -- while the email
        is still sitting in the repository, and the entry covering it is still
        load-bearing for a plain `zeppelin scan`. Judged on the scan alone the
        email entry reads as stale and would be deleted, silently re-exposing
        the value on the next scan run without --org-config. It must survive.
        """
        repo_dir = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_dir.mkdir()
        org_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.regex_pii]\nenabled_detectors = ["bsn"]\n'
        )
        config = load_config(repo_dir, org_config_dir=org_dir)

        email_entry = _entry(
            repo_dir / ".zeppelin-allow", rule_id="email", match="jan.devries@example.com"
        )
        # What the narrowed scan still produces: bsn only, so the evidence
        # floor is satisfied and staleness would otherwise be judged.
        bsn_finding = _finding(rule_id="bsn", match="123456782", file_path="data/contacts.csv")
        result = _scan_result(pre_dedup=[bsn_finding], findings=[bsn_finding])

        plan = classify_entries(
            [email_entry],
            repo_dir,
            scan_result=result,
            org_scan_scope_risk=org_scan_scope_risk(repo_dir, org_dir, config, result.plugins_ran),
        )

        assert plan.stale_refusals == (StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED,)
        assert plan.org_narrowed_plugin_configs == ("regex_pii",)
        assert plan.removals == ()
        assert plan.retained[0] is email_entry

    def test_repo_owning_the_same_detector_set_permits_stale_removal(self, tmp_path):
        """The counterpart: once the repository sets `enabled_detectors`
        itself, that value replaces the org's and the resulting detector set is
        the repository's own committed decision -- judged normally."""
        repo_dir = tmp_path / "repo"
        org_dir = tmp_path / "org"
        repo_dir.mkdir()
        org_dir.mkdir()
        (org_dir / ".zeppelin.toml").write_text(
            '[plugins.regex_pii]\nenabled_detectors = ["bsn"]\n'
        )
        (repo_dir / ".zeppelin.toml").write_text(
            '[plugins.regex_pii]\nenabled_detectors = ["bsn", "email"]\n'
        )
        config = load_config(repo_dir, org_config_dir=org_dir)

        entry = _entry(repo_dir / ".zeppelin-allow", rule_id="email", match="gone@example.com")
        bsn_finding = _finding(rule_id="bsn", match="123456782", file_path="data/contacts.csv")
        result = _scan_result(pre_dedup=[bsn_finding], findings=[bsn_finding])

        plan = classify_entries(
            [entry],
            repo_dir,
            scan_result=result,
            org_scan_scope_risk=org_scan_scope_risk(repo_dir, org_dir, config, result.plugins_ran),
        )

        assert plan.stale_refusals == ()
        assert plan.removals[0].reason is RemovalReason.STALE


# ---------------------------------------------------------------------------
# Single-reason precedence (task 3.14)
# ---------------------------------------------------------------------------


class TestSingleReason:
    """Every removed entry is classified under exactly one reason: invalid > duplicate > stale."""

    def test_duplicate_of_a_subsumed_representative_is_labelled_subsumed(self, tmp_path):
        """The reason must describe the entry that actually survives.

        Grouping puts the two `src/` entries together and picks one as their
        representative; that representative is then subsumed by the broader
        root entry. Labelling the other one DUPLICATE would print differing
        scopes under a heading promising identical ones.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        broad = _entry(allow_file, index_in_file=0)
        scoped_a = _entry(allow_file, path="src/", index_in_file=1)
        scoped_b = _entry(allow_file, path="src/", index_in_file=2)

        plan = classify_entries([broad, scoped_a, scoped_b], tmp_path, scan_result=_scan_result())

        assert [e.index_in_file for e in plan.retained] == [0]
        for removal in plan.removals:
            assert removal.reason is RemovalReason.SUBSUMED
            assert removal.covered_by is not None
            assert removal.covered_by.path == broad.path

    def test_invalid_beats_duplicate(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        valid = _entry(allow_file, rule_id="email", match="jan.devries@example.com")
        no_reason = _entry(
            allow_file,
            rule_id="email",
            match="jan.devries@example.com",
            reason="",
            index_in_file=1,
        )

        plan = classify_entries([valid, no_reason], tmp_path, scan_result=None)

        assert plan.retained[0] is valid
        [removal] = plan.removals
        assert removal.entry is no_reason
        assert removal.reason is RemovalReason.INVALID

    def test_stale_duplicates_are_both_reported_stale(self, tmp_path):
        """Duplicates share coverage exactly, so one can only be a stale
        duplicate when its twin is stale too -- and the duplicate label needs a
        retained cover it no longer has.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        first = _entry(allow_file, match="999999999", index_in_file=0)
        second = _entry(allow_file, match="999999999", index_in_file=1)

        # The scan must carry evidence, or the floor refuses staleness outright.
        scan = _scan_result(pre_dedup=[_unrelated_finding()])
        plan = classify_entries([first, second], tmp_path, scan_result=scan)

        assert plan.retained == ()
        assert [r.reason for r in plan.removals] == [RemovalReason.STALE, RemovalReason.STALE]
        assert all(r.covered_by is None for r in plan.removals)

    def test_duplicate_of_a_removed_representative_is_reported_stale(self, tmp_path):
        """A duplicate claims a retained entry keeps the coverage; when that
        entry is itself removed as stale, the claim is false and the report --
        the only record of a destructive run -- would name a deleted entry as
        the survivor. Both entries still go: duplicates have identical
        coverage, so a stale representative means this one covers nothing
        either, and stale is what it is reported as.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        first = _entry(allow_file, rule_id="bsn", match="000000000")
        second = _entry(allow_file, rule_id="bsn", match="000000000", index_in_file=1)
        result = _scan_result(pre_dedup=[_unrelated_finding()], findings=[])

        plan = classify_entries([first, second], tmp_path, scan_result=result)

        assert plan.retained == ()
        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        assert reason_by_id[id(second)] is RemovalReason.STALE
        assert reason_by_id[id(first)] is RemovalReason.STALE
        assert all(removal.covered_by is None for removal in plan.removals)

    def test_subsumed_entry_falls_back_to_stale_when_its_only_cover_is_removed(self, tmp_path):
        """The SUBSUMED counterpart of the duplicate case above: `narrow` is
        only reachable via `wide`, and `wide` is itself removed as stale.
        Pre-fix, `narrow` stayed reported SUBSUMED with `covered_by=wide` even
        though `wide` is gone from disk in the same run -- a report that
        names a deleted entry as the thing still covering this one. What gets
        deleted must not change: both entries still go.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        wide = _entry(allow_file, rule_id="aws-account-id", match="123456789012")
        narrow = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
        )
        result = _scan_result(pre_dedup=[_unrelated_finding()], findings=[])

        plan = classify_entries([wide, narrow], tmp_path, scan_result=result)

        assert plan.retained == ()
        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        covered_by_id = {id(r.entry): r.covered_by for r in plan.removals}
        assert reason_by_id[id(wide)] is RemovalReason.STALE
        assert reason_by_id[id(narrow)] is RemovalReason.STALE
        assert covered_by_id[id(narrow)] is None
        # Same set of entries removed as a pre-fix run with no repoint logic.
        assert {id(r.entry) for r in plan.removals} == {id(wide), id(narrow)}

    def test_subsumed_entry_repoints_to_a_surviving_entry_when_its_cover_is_removed(
        self, tmp_path
    ):
        """Three entries for `bsn`: a root-level entry with the SAME exact
        match as `narrow` (its originally-recorded cover, by resolution
        order), and an independent wildcard entry scoped to `src/` that ALSO
        covers `narrow` but was never recorded as its cover because the root
        entry sorted first. When the root entry is removed as stale, `narrow`
        must repoint to the still-retained wildcard rather than fall back to
        stale -- and, since the wildcard entry has a live finding under
        `src/`, it is in fact still covering something.
        """
        root_allow = tmp_path / ".zeppelin-allow"
        src_allow = tmp_path / "src" / ".zeppelin-allow"
        sub_allow = tmp_path / "src" / "sub" / ".zeppelin-allow"

        root_exact = _entry(root_allow, rule_id="bsn", match="123456782")
        src_wildcard = _entry(src_allow, rule_id="bsn", match="", path="src/")
        narrow = _entry(sub_allow, rule_id="bsn", match="123456782")

        # Covers src_wildcard (any bsn value under src/) but NOT root_exact
        # (a different value) -- root_exact is genuinely stale.
        live_finding = _finding(rule_id="bsn", match="000000000", file_path="src/other.py")
        result = _scan_result(pre_dedup=[live_finding], findings=[live_finding])

        plan = classify_entries([root_exact, src_wildcard, narrow], tmp_path, scan_result=result)

        assert {id(e) for e in plan.retained} == {id(src_wildcard)}
        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        covered_by_id = {id(r.entry): r.covered_by for r in plan.removals}
        assert reason_by_id[id(root_exact)] is RemovalReason.STALE
        assert reason_by_id[id(narrow)] is RemovalReason.SUBSUMED
        assert covered_by_id[id(narrow)] is src_wildcard
        # Same set of entries removed regardless of which one narrow repoints to.
        assert {id(r.entry) for r in plan.removals} == {id(root_exact), id(narrow)}

    def test_each_removed_entry_has_exactly_one_reason(self, tmp_path):
        """All four reasons in one plan -- and each removed entry appears once."""
        allow_file = tmp_path / ".zeppelin-allow"
        invalid = _entry(allow_file, rule_id="custom-rule", match="", path=None, index_in_file=0)
        dup_first = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=1
        )
        dup_second = _entry(
            allow_file, rule_id="email", match="jan.devries@example.com", index_in_file=2
        )
        wide = _entry(allow_file, rule_id="aws-account-id", match="123456789012", index_in_file=3)
        narrow = _entry(
            tmp_path / "src" / ".zeppelin-allow",
            rule_id="aws-account-id",
            match="123456789012",
            path="src/",
        )
        stale = _entry(allow_file, rule_id="bsn", match="123456782", index_in_file=4)

        aws_finding = _finding(
            rule_id="aws-account-id",
            match="123456789012",
            file_path="src/main.tf",
            category=Category.INFRASTRUCTURE,
            severity=Severity.LOW,
        )
        email_finding = _finding(
            rule_id="email", match="jan.devries@example.com", file_path="src/app.py"
        )
        result = _scan_result(
            pre_dedup=[aws_finding, email_finding], findings=[aws_finding, email_finding]
        )

        entries = [invalid, dup_first, dup_second, wide, narrow, stale]
        plan = classify_entries(entries, tmp_path, scan_result=result)

        reason_by_id = {id(r.entry): r.reason for r in plan.removals}
        assert reason_by_id[id(invalid)] is RemovalReason.INVALID
        assert reason_by_id[id(dup_second)] is RemovalReason.DUPLICATE
        assert reason_by_id[id(narrow)] is RemovalReason.SUBSUMED
        assert reason_by_id[id(stale)] is RemovalReason.STALE
        # No entry reported twice, and the survivors are exactly the other two.
        assert len(plan.removals) == len(reason_by_id) == 4
        assert {id(e) for e in plan.retained} == {id(dup_first), id(wide)}
