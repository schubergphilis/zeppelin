"""Unit tests for zeppelin.allow_entries and zeppelin.tui.allowlist_ops.

Pure Python — no Textual runtime needed.  Every test that touches the
filesystem uses pytest's ``tmp_path`` fixture so tests are fully isolated.

All test data uses obviously fake values — no real PII or secrets.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from zeppelin.allow_entries import (
    AllowEntry,
    apply_removals,
    edit_entry_reason,
    load_allow_entries,
    mark_stale_entries,
    redact_match,
    remove_entry,
)
from zeppelin.allowlist import apply_allow_list
from zeppelin.models import (
    AllowSource,
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.tui.allowlist_ops import collect_inline_entries

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _finding(**kwargs) -> Finding:
    """Build a Finding with sensible defaults."""
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.py",
        line_number=1,
        match="f4k3_s3cr3t_v4lu3",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _write_allow(path: Path, content: str) -> Path:
    """Write content to a .zeppelin-allow file and return its Path."""
    allow = path / ".zeppelin-allow"
    allow.write_text(content)
    return allow


def _entry(
    source_file: Path,
    rule_id: str = "test-rule",
    match: str = "f4k3_s3cr3t_v4lu3",
    reason: str = "test fixture",
    path: str | None = None,
    index_in_file: int = 0,
) -> AllowEntry:
    """Build an AllowEntry with sensible defaults."""
    return AllowEntry(
        rule_id=rule_id,
        match=match,
        reason=reason,
        path=path,
        source_file=source_file,
        source_file_rel=str(source_file.name),
        index_in_file=index_in_file,
    )


# ---------------------------------------------------------------------------
# load_allow_entries
# ---------------------------------------------------------------------------


class TestLoadAllowEntries:
    """load_allow_entries parses .zeppelin-allow files into AllowEntry objects."""

    def test_returns_empty_list_when_no_files(self, tmp_path):
        result = load_allow_entries(tmp_path)
        assert result == []

    def test_parses_single_entry(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "test fixture"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 1
        e = entries[0]
        assert e.rule_id == "email"
        assert e.match == "fake@example.com"
        assert e.reason == "test fixture"

    def test_parses_multiple_entries(self, tmp_path):
        _write_allow(
            tmp_path,
            (
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "first"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "second"\n'
            ),
        )
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 2
        assert entries[0].rule_id == "email"
        assert entries[1].rule_id == "bsn"

    def test_index_in_file_is_zero_based(self, tmp_path):
        _write_allow(
            tmp_path,
            (
                '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "c"\nmatch = "ccc"\nreason = "r"\n'
            ),
        )
        entries = load_allow_entries(tmp_path)
        assert [e.index_in_file for e in entries] == [0, 1, 2]

    def test_source_file_rel_is_relative_path(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "reason"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].source_file_rel == ".zeppelin-allow"

    def test_source_file_is_absolute_path(self, tmp_path):
        allow_file = _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "reason"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].source_file == allow_file
        assert entries[0].source_file.is_absolute()

    def test_parses_path_field_when_present(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "r"\npath = "src/tests/"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].path == "src/tests/"

    def test_path_field_absent_gives_none(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "r"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].path is None

    def test_empty_path_field_gives_none(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "r"\npath = ""\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].path is None

    def test_finds_files_in_nested_directories(self, tmp_path):
        nested = tmp_path / "src" / "tests"
        nested.mkdir(parents=True)
        (nested / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "nested-rule"\nmatch = "nested-match"\nreason = "nested"\n'
        )
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 1
        assert entries[0].rule_id == "nested-rule"
        # Relative path must reflect the nesting
        assert "src" in entries[0].source_file_rel

    def test_source_file_rel_for_nested_file(self, tmp_path):
        nested = tmp_path / "src" / "tests"
        nested.mkdir(parents=True)
        (nested / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "r"\n'
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].source_file_rel == str(Path("src") / "tests" / ".zeppelin-allow")

    def test_skips_invalid_toml(self, tmp_path):
        (tmp_path / ".zeppelin-allow").write_text("this is not valid toml {\n")
        entries = load_allow_entries(tmp_path)
        assert entries == []

    def test_handles_empty_file_gracefully(self, tmp_path):
        (tmp_path / ".zeppelin-allow").write_text("")
        entries = load_allow_entries(tmp_path)
        assert entries == []

    def test_handles_toml_with_no_allow_key(self, tmp_path):
        # Valid TOML but no [[allow]] array
        (tmp_path / ".zeppelin-allow").write_text('[meta]\nauthor = "nobody"\n')
        entries = load_allow_entries(tmp_path)
        assert entries == []

    def test_aggregates_entries_from_multiple_files(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "root-rule"\nmatch = "root-match"\nreason = "root"\n',
        )
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "sub-rule"\nmatch = "sub-match"\nreason = "sub"\n'
        )
        entries = load_allow_entries(tmp_path)
        rule_ids = {e.rule_id for e in entries}
        assert "root-rule" in rule_ids
        assert "sub-rule" in rule_ids

    def test_default_stale_and_affected_count(self, tmp_path):
        _write_allow(
            tmp_path,
            '[[allow]]\nrule_id = "r"\nmatch = "m"\nreason = "r"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert entries[0].is_stale is False
        assert entries[0].affected_count == 0

    def test_multiline_match_escaped_newline_parsed_to_newline_char(self, tmp_path):
        """A match field with \\n escape in TOML basic string parses back to a real newline."""
        # This is the format _escape_toml_string produces for multiline values.
        _write_allow(
            tmp_path,
            "[[allow]]\n"
            'rule_id = "hardcoded-secret"\n'
            'match = "-----BEGIN FAKE KEY-----\\nTESTDATA123456\\n-----END FAKE KEY-----"\n'
            'reason = "PEM key false positive"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 1
        expected = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        assert entries[0].match == expected

    def test_multiline_match_cr_and_tab_escape_sequences_parsed(self, tmp_path):
        """\\r and \\t escape sequences in a TOML basic string parse to real CR and TAB chars."""
        _write_allow(
            tmp_path,
            "[[allow]]\n"
            'rule_id = "test-rule"\n'
            'match = "line1\\r\\nline2\\twith\\ttabs"\n'
            'reason = "escape sequence test"\n',
        )
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 1
        assert "\r\n" in entries[0].match
        assert "\t" in entries[0].match


# ---------------------------------------------------------------------------
# mark_stale_entries
# ---------------------------------------------------------------------------


class TestMarkStaleEntries:
    """mark_stale_entries sets is_stale and affected_count correctly."""

    def _make_entry(
        self,
        tmp_path: Path,
        rule_id: str = "test-rule",
        match: str = "f4k3_s3cr3t_v4lu3",
        path: str | None = None,
        subdir: str | None = None,
    ) -> AllowEntry:
        """Create an AllowEntry backed by a real file in tmp_path."""
        allow_dir = tmp_path / subdir if subdir else tmp_path
        allow_dir.mkdir(parents=True, exist_ok=True)
        allow_file = allow_dir / ".zeppelin-allow"
        allow_file.write_text(
            f'[[allow]]\nrule_id = "{rule_id}"\nmatch = "{match}"\nreason = "r"\n'
        )
        rel = str(allow_file.relative_to(tmp_path))
        return AllowEntry(
            rule_id=rule_id,
            match=match,
            reason="r",
            path=path,
            source_file=allow_file,
            source_file_rel=rel,
            index_in_file=0,
        )

    def test_matching_finding_sets_not_stale(self, tmp_path):
        entry = self._make_entry(tmp_path)
        finding = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is False

    def test_matching_finding_increments_affected_count(self, tmp_path):
        entry = self._make_entry(tmp_path)
        f1 = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py")
        f2 = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="settings.py")
        mark_stale_entries([entry], [f1, f2], [], tmp_path)
        assert entry.affected_count == 2

    def test_no_matching_finding_is_stale(self, tmp_path):
        entry = self._make_entry(tmp_path, rule_id="test-rule", match="f4k3_s3cr3t_v4lu3")
        finding = _finding(rule_id="other-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is True
        assert entry.affected_count == 0

    def test_rule_id_mismatch_makes_stale(self, tmp_path):
        entry = self._make_entry(tmp_path, rule_id="email", match="fake@example.com")
        finding = _finding(rule_id="bsn", match="fake@example.com", file_path="data.csv")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is True

    def test_match_mismatch_makes_stale(self, tmp_path):
        entry = self._make_entry(tmp_path, rule_id="email", match="fake@example.com")
        finding = _finding(rule_id="email", match="other@example.com", file_path="data.csv")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is True

    def test_suppressed_findings_count_toward_affected(self, tmp_path):
        entry = self._make_entry(tmp_path)
        suppressed = _finding(
            rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py"
        )
        mark_stale_entries([entry], [], [suppressed], tmp_path)
        assert entry.is_stale is False
        assert entry.affected_count == 1

    def test_entry_with_directory_path_scope_matches_under_that_dir(self, tmp_path):
        # path = "src/tests/" — finding must be under src/tests/
        entry = self._make_entry(tmp_path, path="src/tests/")
        inside = _finding(
            rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="src/tests/conftest.py"
        )
        outside = _finding(
            rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="src/app/main.py"
        )
        mark_stale_entries([entry], [inside, outside], [], tmp_path)
        assert entry.affected_count == 1
        assert entry.is_stale is False

    def test_entry_with_file_path_scope_matches_only_that_file(self, tmp_path):
        entry = self._make_entry(tmp_path, path="config.py")
        exact = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py")
        other = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="settings.py")
        mark_stale_entries([entry], [exact, other], [], tmp_path)
        assert entry.affected_count == 1

    def test_entry_with_file_path_scope_stale_when_different_file(self, tmp_path):
        entry = self._make_entry(tmp_path, path="config.py")
        finding = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="settings.py")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is True

    def test_subdirectory_allow_file_only_covers_findings_under_its_dir(self, tmp_path):
        # Entry lives in src/tests/.zeppelin-allow
        entry = self._make_entry(tmp_path, subdir="src/tests")
        # Finding in src/tests/ — should match
        in_scope = _finding(
            rule_id="test-rule",
            match="f4k3_s3cr3t_v4lu3",
            file_path="src/tests/helper.py",
        )
        # Finding in src/app/ — should NOT match
        out_of_scope = _finding(
            rule_id="test-rule",
            match="f4k3_s3cr3t_v4lu3",
            file_path="src/app/main.py",
        )
        mark_stale_entries([entry], [in_scope, out_of_scope], [], tmp_path)
        assert entry.affected_count == 1
        assert entry.is_stale is False

    def test_root_allow_file_covers_all_findings(self, tmp_path):
        entry = self._make_entry(tmp_path)  # lives at root .zeppelin-allow
        f1 = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="src/app/main.py")
        f2 = _finding(rule_id="test-rule", match="f4k3_s3cr3t_v4lu3", file_path="config.py")
        mark_stale_entries([entry], [f1, f2], [], tmp_path)
        assert entry.affected_count == 2

    def test_empty_findings_and_suppressed_makes_all_stale(self, tmp_path):
        e1 = self._make_entry(tmp_path, rule_id="r1", match="m1")
        # Write a second entry to the same file — both must be stale
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "r1"\nmatch = "m1"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "r2"\nmatch = "m2"\nreason = "r"\n'
        )
        e2 = AllowEntry(
            rule_id="r2",
            match="m2",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=1,
        )
        mark_stale_entries([e1, e2], [], [], tmp_path)
        assert e1.is_stale is True
        assert e2.is_stale is True

    def test_multiple_entries_affected_count_is_independent(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n'
        )
        e_email = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        e_bsn = AllowEntry(
            rule_id="bsn",
            match="123456782",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=1,
        )
        email_finding = _finding(rule_id="email", match="fake@example.com", file_path="data.csv")
        bsn_finding = _finding(rule_id="bsn", match="123456782", file_path="persons.csv")
        mark_stale_entries([e_email, e_bsn], [email_finding, bsn_finding], [], tmp_path)
        assert e_email.affected_count == 1
        assert e_bsn.affected_count == 1
        assert e_email.is_stale is False
        assert e_bsn.is_stale is False

    def test_multiline_match_entry_matches_finding_with_same_content(self, tmp_path):
        """An entry whose match contains real newlines matches a finding with the same value."""
        multiline_match = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        # Write the TOML with escaped newlines (as _escape_toml_string produces)
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "hardcoded-secret"\n'
            'match = "-----BEGIN FAKE KEY-----\\nTESTDATA123456\\n-----END FAKE KEY-----"\n'
            'reason = "PEM key false positive"\n'
        )
        entry = AllowEntry(
            rule_id="hardcoded-secret",
            match=multiline_match,
            reason="PEM key false positive",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        finding = _finding(
            rule_id="hardcoded-secret", match=multiline_match, file_path="config.py"
        )
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is False
        assert entry.affected_count == 1

    def test_multiline_match_entry_does_not_match_different_content(self, tmp_path):
        """An entry with a multiline match is stale when the finding match differs."""
        multiline_match = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "hardcoded-secret"\n'
            'match = "-----BEGIN FAKE KEY-----\\nTESTDATA123456\\n-----END FAKE KEY-----"\n'
            'reason = "PEM key false positive"\n'
        )
        entry = AllowEntry(
            rule_id="hardcoded-secret",
            match=multiline_match,
            reason="PEM key false positive",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        different_finding = _finding(
            rule_id="hardcoded-secret",
            match="-----BEGIN DIFFERENT KEY-----\nOTHERDATA\n-----END DIFFERENT KEY-----",
            file_path="config.py",
        )
        mark_stale_entries([entry], [different_finding], [], tmp_path)
        assert entry.is_stale is True
        assert entry.affected_count == 0

    # -- Wildcard entries (design.md "public-ip" reproduction) --------------

    def _write_wildcard_allow_file(
        self,
        tmp_path: Path,
        rule_id: str = "public-ip",
        entry_path: str | None = "terraform/",
        subdir: str | None = None,
    ) -> None:
        """Write a .zeppelin-allow file with a wildcard entry (no ``match`` key)."""
        allow_dir = tmp_path / subdir if subdir else tmp_path
        allow_dir.mkdir(parents=True, exist_ok=True)
        path_line = f'path = "{entry_path}"\n' if entry_path else ""
        (allow_dir / ".zeppelin-allow").write_text(
            f'[[allow]]\nrule_id = "{rule_id}"\nreason = "r"\n{path_line}'
        )

    def test_live_wildcard_entry_agrees_with_apply_allow_list(self, tmp_path):
        """Design.md reproduction: an entry apply_allow_list actively suppresses
        must never be reported stale. Before the entry_covers delegation, this
        exact shape reported is_stale=True, affected_count=0 while
        apply_allow_list was still suppressing the finding — an equality-based
        match comparison treats an absent ``match`` as "never equal" instead
        of "wildcard". Asserting both halves in one test means they can never
        silently diverge again.
        """
        self._write_wildcard_allow_file(tmp_path)
        finding = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/main.tf",
            category=Category.INFRASTRUCTURE,
            severity=Severity.MEDIUM,
        )

        apply_allow_list([finding], tmp_path)
        assert finding.allowed is True

        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, [finding], [], tmp_path)
        assert len(entries) == 1
        assert entries[0].is_stale is False
        assert entries[0].affected_count >= 1

    def test_wildcard_entry_covering_nothing_is_stale(self, tmp_path):
        """A wildcard entry stays stale when nothing falls within its scope —
        wildcarding the match must not make coverage unconditional. The
        public-ip finding here exists but outside "terraform/", so a naive
        "wildcard matches everything" fix would wrongly report this as live.
        """
        self._write_wildcard_allow_file(tmp_path)
        out_of_scope = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="src/app/main.py",
            category=Category.INFRASTRUCTURE,
        )
        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, [out_of_scope], [], tmp_path)
        assert entries[0].is_stale is True
        assert entries[0].affected_count == 0

    def test_bsn_exact_match_entry_stale_without_matching_finding(self, tmp_path):
        """Exact-match staleness is unchanged by the coverage delegation."""
        entry = self._make_entry(tmp_path, rule_id="bsn", match="123456782")
        finding = _finding(rule_id="bsn", match="999999999", file_path="persons.csv")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is True

    def test_bsn_exact_match_entry_not_stale_with_matching_finding(self, tmp_path):
        """Exact-match staleness is unchanged by the coverage delegation."""
        entry = self._make_entry(tmp_path, rule_id="bsn", match="123456782")
        finding = _finding(rule_id="bsn", match="123456782", file_path="persons.csv")
        mark_stale_entries([entry], [finding], [], tmp_path)
        assert entry.is_stale is False

    def test_wildcard_affected_count_sums_findings_and_suppressed(self, tmp_path):
        """affected_count must total coverage across both lists — summing only
        one of them would under-report exactly when suppression is at work.
        """
        self._write_wildcard_allow_file(tmp_path)
        active = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/main.tf",
            category=Category.INFRASTRUCTURE,
        )
        suppressed_a = _finding(
            rule_id="public-ip",
            match="198.51.100.20",
            file_path="terraform/network.tf",
            category=Category.INFRASTRUCTURE,
        )
        suppressed_b = _finding(
            rule_id="public-ip",
            match="198.51.100.21",
            file_path="terraform/vpc.tf",
            category=Category.INFRASTRUCTURE,
        )
        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, [active], [suppressed_a, suppressed_b], tmp_path)
        assert entries[0].affected_count == 3
        assert entries[0].is_stale is False

    def test_wildcard_entry_in_subdirectory_excludes_findings_outside_it(self, tmp_path):
        """A wildcard entry's allow-file directory still bounds it — it covers
        its own subtree, not the whole repo, even when its ``path`` reaches
        further.
        """
        self._write_wildcard_allow_file(
            tmp_path, entry_path="terraform/", subdir="terraform/modules"
        )
        in_scope = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/modules/main.tf",
            category=Category.INFRASTRUCTURE,
        )
        out_of_scope = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/main.tf",
            category=Category.INFRASTRUCTURE,
        )
        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, [in_scope, out_of_scope], [], tmp_path)
        assert entries[0].affected_count == 1
        assert entries[0].is_stale is False

    def test_entry_the_scanner_rejects_covers_nothing(self, tmp_path):
        """An entry with neither ``match`` nor ``path`` is skipped by the
        scanner, so it must not be counted as covering findings here either.
        """
        self._write_wildcard_allow_file(tmp_path, entry_path=None, subdir="terraform")
        finding = _finding(
            rule_id="public-ip",
            match="203.0.113.10",
            file_path="terraform/main.tf",
            category=Category.INFRASTRUCTURE,
        )
        entries = load_allow_entries(tmp_path)
        mark_stale_entries(entries, [finding], [], tmp_path)
        assert entries[0].invalid == "neither match nor path (one is required)"
        assert entries[0].affected_count == 0
        assert entries[0].is_stale is True


# ---------------------------------------------------------------------------
# redact_match
# ---------------------------------------------------------------------------


class TestRedactMatch:
    """redact_match replaces every character with an asterisk.

    An allow entry names a rule, not a category: its match may be a credential.
    """

    def test_short_string_fully_masked(self):
        assert redact_match("abc") == "***"

    def test_exactly_four_chars_fully_masked(self):
        assert redact_match("abcd") == "****"

    def test_string_longer_than_four_shows_no_prefix(self):
        result = redact_match("abcde12345")
        assert not result.startswith("a")

    def test_is_all_asterisks(self):
        result = redact_match("abcde12345")
        assert result == "**********"

    def test_long_string_shows_no_prefix(self):
        assert redact_match("ghp_" + "a1B2" * 9) == "*" * 40

    def test_length_preserved(self):
        original = "f4k3_s3cr3t_v4lu3"
        result = redact_match(original)
        assert len(result) == len(original)

    def test_empty_string_returns_empty(self):
        assert redact_match("") == ""

    def test_one_char_returns_single_asterisk(self):
        assert redact_match("x") == "*"

    def test_caller_cannot_ask_for_visible_characters(self):
        with pytest.raises(TypeError):
            redact_match("abcdefgh", visible_chars=2)


# ---------------------------------------------------------------------------
# edit_entry_reason
# ---------------------------------------------------------------------------


class TestEditEntryReason:
    """edit_entry_reason rewrites the reason field in the TOML file."""

    def _single_entry_file(
        self, tmp_path: Path, reason: str = "original reason"
    ) -> tuple[Path, AllowEntry]:
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            f'[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "{reason}"\n'
        )
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason=reason,
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        return allow_file, entry

    def test_reason_line_updated_in_file(self, tmp_path):
        allow_file, entry = self._single_entry_file(tmp_path)
        edit_entry_reason(entry, "updated reason")
        content = allow_file.read_text()
        assert 'reason = "updated reason"' in content

    def test_old_reason_removed_from_file(self, tmp_path):
        allow_file, entry = self._single_entry_file(tmp_path, "original reason")
        edit_entry_reason(entry, "updated reason")
        content = allow_file.read_text()
        assert "original reason" not in content

    def test_entry_reason_attribute_updated(self, tmp_path):
        _, entry = self._single_entry_file(tmp_path)
        edit_entry_reason(entry, "new reason")
        assert entry.reason == "new reason"

    def test_preserves_other_entries_in_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "first"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "second"\n'
        )
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="first",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        edit_entry_reason(entry, "changed first")
        content = allow_file.read_text()
        # Second entry must still be present
        assert 'reason = "second"' in content
        assert 'rule_id = "bsn"' in content

    def test_edits_correct_entry_when_multiple_present(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "first"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "second"\n'
        )
        # Edit the second entry (index 1)
        entry = AllowEntry(
            rule_id="bsn",
            match="123456782",
            reason="second",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=1,
        )
        edit_entry_reason(entry, "changed second")
        content = allow_file.read_text()
        assert 'reason = "changed second"' in content
        # First entry must be untouched
        assert 'reason = "first"' in content

    def test_escapes_double_quotes_in_reason(self, tmp_path):
        allow_file, entry = self._single_entry_file(tmp_path)
        edit_entry_reason(entry, 'reason with "quotes"')
        content = allow_file.read_text()
        # Should appear as escaped TOML
        assert '\\"quotes\\"' in content

    def test_escapes_backslash_in_reason(self, tmp_path):
        allow_file, entry = self._single_entry_file(tmp_path)
        edit_entry_reason(entry, "reason with \\ backslash")
        content = allow_file.read_text()
        assert "\\\\" in content

    def test_inserts_reason_line_when_absent(self, tmp_path):
        # Edge case: no reason line in the block initially
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text('[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\n')
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        edit_entry_reason(entry, "inserted reason")
        content = allow_file.read_text()
        assert 'reason = "inserted reason"' in content


# ---------------------------------------------------------------------------
# remove_entry
# ---------------------------------------------------------------------------


class TestRemoveEntry:
    """remove_entry removes an entry from its TOML file."""

    def test_single_entry_file_is_deleted(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        deleted = remove_entry(entry)
        assert deleted is True
        assert not allow_file.exists()

    def test_returns_false_when_file_still_has_entries(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        deleted = remove_entry(entry)
        assert deleted is False
        assert allow_file.exists()

    def test_removes_correct_entry_from_multi_entry_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="email",
            match="fake@example.com",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        remove_entry(entry)
        content = allow_file.read_text()
        assert "fake@example.com" not in content
        assert "123456782" in content

    def test_removes_last_entry_from_multi_entry_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="bsn",
            match="123456782",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=1,
        )
        deleted = remove_entry(entry)
        assert deleted is False
        content = allow_file.read_text()
        assert "123456782" not in content
        assert "fake@example.com" in content

    def test_removes_middle_entry_from_three_entry_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "c"\nmatch = "ccc"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="b",
            match="bbb",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=1,
        )
        remove_entry(entry)
        content = allow_file.read_text()
        assert "bbb" not in content
        assert "aaa" in content
        assert "ccc" in content

    def test_removes_first_entry_from_three_entry_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "c"\nmatch = "ccc"\nreason = "r"\n'
        )
        entry = AllowEntry(
            rule_id="a",
            match="aaa",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel=".zeppelin-allow",
            index_in_file=0,
        )
        remove_entry(entry)
        content = allow_file.read_text()
        assert "aaa" not in content
        assert "bbb" in content
        assert "ccc" in content


# ---------------------------------------------------------------------------
# apply_removals on several entries
# ---------------------------------------------------------------------------


class TestRemoveEntriesBulk:
    """apply_removals removes multiple entries and reports the deleted files."""

    def test_empty_list_returns_empty(self, tmp_path):
        result = apply_removals([])
        assert result.files == ()

    def test_removes_multiple_entries_from_same_file(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "c"\nmatch = "ccc"\nreason = "r"\n'
        )
        entries = [
            AllowEntry(
                rule_id="a",
                match="aaa",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=0,
            ),
            AllowEntry(
                rule_id="b",
                match="bbb",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=1,
            ),
        ]
        result = apply_removals(entries)
        assert result.deleted == ()  # file still has one entry left
        content = allow_file.read_text()
        assert "aaa" not in content
        assert "bbb" not in content
        assert "ccc" in content

    def test_returns_deleted_file_paths_when_file_emptied(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n'
        )
        entries = [
            AllowEntry(
                rule_id="a",
                match="aaa",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=0,
            ),
            AllowEntry(
                rule_id="b",
                match="bbb",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=1,
            ),
        ]
        result = apply_removals(entries)
        assert [file.path for file in result.deleted] == [allow_file]
        assert not allow_file.exists()

    def test_removes_entries_across_different_files(self, tmp_path):
        file_a = tmp_path / ".zeppelin-allow"
        file_a.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n'
        )
        sub = tmp_path / "src"
        sub.mkdir()
        file_b = sub / ".zeppelin-allow"
        file_b.write_text('[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n')
        entries = [
            AllowEntry(
                rule_id="email",
                match="fake@example.com",
                reason="r",
                path=None,
                source_file=file_a,
                source_file_rel=".zeppelin-allow",
                index_in_file=0,
            ),
            AllowEntry(
                rule_id="bsn",
                match="123456782",
                reason="r",
                path=None,
                source_file=file_b,
                source_file_rel="src/.zeppelin-allow",
                index_in_file=0,
            ),
        ]
        result = apply_removals(entries)
        assert not file_a.exists()
        assert not file_b.exists()
        assert len(result.deleted) == 2

    def test_handles_reverse_index_order_correctly(self, tmp_path):
        """Entries passed in ascending index order must still be removed cleanly."""
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "a"\nmatch = "aaa"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "b"\nmatch = "bbb"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "c"\nmatch = "ccc"\nreason = "r"\n'
        )
        # Pass entries in ascending order — bulk must internally sort descending
        entries = [
            AllowEntry(
                rule_id="a",
                match="aaa",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=0,
            ),
            AllowEntry(
                rule_id="c",
                match="ccc",
                reason="r",
                path=None,
                source_file=allow_file,
                source_file_rel=".zeppelin-allow",
                index_in_file=2,
            ),
        ]
        apply_removals(entries)
        content = allow_file.read_text()
        assert "aaa" not in content
        assert "ccc" not in content
        # Middle entry must still be present
        assert "bbb" in content

    def test_skips_nonexistent_file(self, tmp_path):
        allow_file = tmp_path / "ghost" / ".zeppelin-allow"
        # File does not exist — should not raise
        entry = AllowEntry(
            rule_id="r",
            match="m",
            reason="r",
            path=None,
            source_file=allow_file,
            source_file_rel="ghost/.zeppelin-allow",
            index_in_file=0,
        )
        result = apply_removals([entry])
        assert result.deleted == ()
        assert result.removed_entries == ()


# ---------------------------------------------------------------------------
# collect_inline_entries
# ---------------------------------------------------------------------------


class TestCollectInlineEntries:
    """collect_inline_entries returns InlineAllowEntry for inline-allowed findings."""

    def test_returns_entries_for_inline_allowed_findings(self):
        """Findings with allow_source == INLINE must appear in the result."""
        f = _finding(
            allowed=True,
            allow_reason="inline reason",
            allow_source=AllowSource.INLINE,
            file_path="config.py",
            line_number=5,
            rule_id="email",
            match="fake@example.com",
            category=Category.PII,
        )
        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[f])
        entries = collect_inline_entries(result)
        assert len(entries) == 1
        assert entries[0].rule_id == "email"
        assert entries[0].match == "fake@example.com"
        assert entries[0].reason == "inline reason"
        assert entries[0].file_path == "config.py"
        assert entries[0].line_number == 5
        assert entries[0].category == Category.PII

    def test_ignores_file_allowed_findings(self):
        """Findings with allow_source == FILE must not appear."""
        f = _finding(
            allowed=True,
            allow_reason="file reason",
            allow_source=AllowSource.FILE,
        )
        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[f])
        entries = collect_inline_entries(result)
        assert len(entries) == 0

    def test_ignores_non_allowed_findings(self):
        """Findings with allow_source == None must not appear."""
        f = _finding()
        result = ScanResult(tlp_level=TLPLevel.GREEN, findings=[f])
        entries = collect_inline_entries(result)
        assert len(entries) == 0

    def test_includes_suppressed_inline_findings(self):
        """Inline-allowed findings in the suppressed list must appear."""
        f = _finding(
            allowed=True,
            allow_reason="suppressed inline",
            allow_source=AllowSource.INLINE,
        )
        result = ScanResult(tlp_level=TLPLevel.GREEN, suppressed=[f])
        entries = collect_inline_entries(result)
        assert len(entries) == 1

    def test_empty_result_returns_empty_list(self):
        """Empty scan result must return empty list."""
        result = ScanResult(tlp_level=TLPLevel.GREEN)
        entries = collect_inline_entries(result)
        assert entries == []

    def test_mixed_sources_returns_only_inline(self):
        """Only inline-allowed findings are returned from a mix."""
        f_inline = _finding(
            allowed=True,
            allow_reason="inline",
            allow_source=AllowSource.INLINE,
            rule_id="email",
            match="fake@example.com",
        )
        f_file = _finding(
            allowed=True,
            allow_reason="file",
            allow_source=AllowSource.FILE,
            rule_id="bsn",
            match="123456782",
        )
        f_none = _finding(rule_id="ip", match="10.0.0.1")
        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[f_inline, f_file, f_none],
        )
        entries = collect_inline_entries(result)
        assert len(entries) == 1
        assert entries[0].rule_id == "email"
