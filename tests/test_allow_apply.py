"""Write-path tests for zeppelin.allow_entries: apply_removals and friends.

test_allow_cleanup.py deliberately never touches disk -- classify_entries is
pure computation over AllowEntry objects. This file is the other half: it
proves that cutting the line ranges classify_entries points at actually
leaves the right bytes behind on a real .zeppelin-allow file, and that a
file which cannot be trusted (unparseable, changed underneath us, or
unwritable) is left alone rather than guessed at.

The final class is a property-style round trip for cleanup-scope-preservation:
resolve an allow list against a corpus of findings, run cleanup, resolve a
fresh copy of the same findings again, and check the suppressed set never
moved.

All test data is synthetic: documentation-range IPs, the placeholder BSN
123456782, and example.com/example.nl addresses.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from zeppelin.allow_cleanup import RemovalReason, classify_entries
from zeppelin.allow_entries import (
    AllowEntry,
    ApplyOutcome,
    apply_removals,
    iter_allow_files,
    load_allow_entries,
    load_allow_entries_with_errors,
    remove_entry,
)
from zeppelin.allowlist import apply_allow_list
from zeppelin.config import ZeppelinConfig
from zeppelin.models import Category, Finding, ScanResult, Severity, TLPLevel
from zeppelin.scanner import build_exclude_patterns

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _entry(
    source_file: Path,
    *,
    rule_id: str = "email",
    match: str = "fake@example.com",
    reason: str = "test fixture",
    path: str | None = None,
    index_in_file: int = 0,
) -> AllowEntry:
    """Build an AllowEntry matching a specific on-disk position."""
    return AllowEntry(
        rule_id=rule_id,
        match=match,
        reason=reason,
        path=path,
        source_file=source_file,
        source_file_rel=str(source_file),
        index_in_file=index_in_file,
    )


def _counts_by_file(entries) -> dict[Path, int]:
    """Number of loaded entries per source file."""
    counts: dict[Path, int] = {}
    for entry in entries:
        counts[entry.source_file] = counts.get(entry.source_file, 0) + 1
    return counts


def _header_counts(root: Path) -> dict[Path, int]:
    """Number of ``[[allow]]`` header lines per allow file still on disk.

    A textual count independent of the TOML parser, so it also catches a
    stray header a rewrite might introduce without producing a new entry
    the loader would report.
    """
    counts: dict[Path, int] = {}
    for allow_file in sorted(root.rglob(".zeppelin-allow")):
        counts[allow_file] = sum(
            1 for line in allow_file.read_text().splitlines() if line.strip() == "[[allow]]"
        )
    return counts


# ---------------------------------------------------------------------------
# Duplicates across files (task 4.4)
# ---------------------------------------------------------------------------


class TestDuplicatesAcrossFiles:
    """A duplicate spanning two files retains the lexicographically first path."""

    def test_retains_first_file_and_deletes_the_other(self, tmp_path):
        root_file = tmp_path / ".zeppelin-allow"
        root_file.write_text(
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "123456782"\n'
            'path = "src/api/"\n'
            'reason = "root reason"\n'
        )
        nested_dir = tmp_path / "src" / "api"
        nested_dir.mkdir(parents=True)
        nested_file = nested_dir / ".zeppelin-allow"
        nested_file.write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "nested reason"\n'
        )

        entries = load_allow_entries(tmp_path)
        plan = classify_entries(entries, tmp_path, scan_result=None)

        [removal] = plan.removals
        assert removal.reason is RemovalReason.DUPLICATE
        assert removal.entry.source_file == nested_file
        assert plan.retained[0].source_file == root_file

        before_root = root_file.read_bytes()
        result = apply_removals(plan.removed_entries)

        assert result.was_removed(removal.entry) is True
        assert not nested_file.exists()
        # The root file's entry was never part of this removal batch --
        # a naive "rewrite every file cleanup looked at" implementation
        # would touch it anyway and might reformat it in the process.
        assert root_file.read_bytes() == before_root


# ---------------------------------------------------------------------------
# Comment-run preservation (task 4.4 / cleanup-file-preservation)
# ---------------------------------------------------------------------------


class TestCommentPreservation:
    """Comment runs travel with the [[allow]] block they document."""

    def test_comment_on_a_retained_entry_survives_removing_a_different_one(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "first@example.com"\n'
            'reason = "first"\n'
            "\n"
            "# Why this second entry is allowed\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "second@example.com"\n'
            'reason = "second"\n'
        )
        first = _entry(allow_file, match="first@example.com", reason="first", index_in_file=0)

        result = apply_removals([first])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.REWRITTEN
        content = allow_file.read_text()
        assert "Why this second entry is allowed" in content
        assert 'match = "second@example.com"' in content
        assert 'reason = "second"' in content
        assert "first@example.com" not in content

    def test_comment_run_is_removed_only_once_its_whole_block_goes(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "keep@example.com"\n'
            'reason = "keep"\n'
            "\n"
            "# line one\n"
            "# line two\n"
            "# line three\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "drop@example.com"\n'
            'reason = "drop"\n'
        )
        drop = _entry(allow_file, match="drop@example.com", reason="drop", index_in_file=1)

        remove_entry(drop)

        content = allow_file.read_text()
        assert "line one" not in content
        assert "line two" not in content
        assert "line three" not in content
        data = tomllib.loads(content)
        assert data["allow"] == [
            {"rule_id": "email", "match": "keep@example.com", "reason": "keep"}
        ]

    def test_comment_heading_eight_siblings_survives_removing_the_first(self, tmp_path):
        # This repo's own .zeppelin-allow opens a group of eight sibling
        # hardcoded-secret entries with a three-line note. Removing only
        # the first of them must not take the note that justifies the
        # other seven -- a run is retained unless its WHOLE block goes.
        allow_file = tmp_path / ".zeppelin-allow"
        header = (
            "# Synthetic secret fixtures for a made-up regression test.\n"
            "# Global (no path) to match the sibling entries below.\n"
            "# A global match also allows the value in this file itself.\n"
        )
        body = "\n".join(
            f'[[allow]]\nrule_id = "hardcoded-secret"\nmatch = "secret-{i}"\nreason = "s{i}"\n'
            for i in range(8)
        )
        allow_file.write_text(header + body)

        first = _entry(
            allow_file, rule_id="hardcoded-secret", match="secret-0", reason="s0", index_in_file=0
        )
        remove_entry(first)

        content = allow_file.read_text()
        assert "Synthetic secret fixtures" in content
        assert "Global (no path)" in content
        assert "A global match" in content
        assert "secret-0" not in content
        for i in range(1, 8):
            assert f"secret-{i}" in content
        data = tomllib.loads(content)
        assert len(data["allow"]) == 7

    def test_removing_an_entry_does_not_consume_the_next_entrys_comment(self, tmp_path):
        # The _find_block_bounds defect this guards against: on exactly this
        # shape it returned (0, 7), so removing the first entry ate the
        # second entry's two-line justification along with it. A test that
        # only checks "the first entry is gone" would not catch that.
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "first@example.com"\n'
            'reason = "first"\n'
            "\n"
            "# Second entry note line one\n"
            "# Second entry note line two\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "second@example.com"\n'
            'reason = "second"\n'
        )
        first = _entry(allow_file, match="first@example.com", reason="first", index_in_file=0)

        remove_entry(first)

        content = allow_file.read_text()
        assert "Second entry note line one" in content
        assert "Second entry note line two" in content
        lines = content.splitlines()
        header_index = next(i for i, line in enumerate(lines) if line.strip() == "[[allow]]")
        assert lines[header_index - 1] == "# Second entry note line two"
        assert lines[header_index - 2] == "# Second entry note line one"

    def test_header_comment_above_blank_line_survives_removing_first_of_two(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "# File-level header note\n"
            "# explaining the whole file\n"
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "one@example.com"\n'
            'reason = "first"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "two@example.com"\n'
            'reason = "second"\n'
        )
        first = _entry(allow_file, match="one@example.com", reason="first", index_in_file=0)

        remove_entry(first)

        content = allow_file.read_text()
        assert "File-level header note" in content
        assert "explaining the whole file" in content
        data = tomllib.loads(content)
        assert data["allow"] == [
            {"rule_id": "email", "match": "two@example.com", "reason": "second"}
        ]

    def test_header_comment_goes_with_the_file_when_the_last_entry_is_removed(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "# File-level header note\n"
            "# explaining the whole file\n"
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "only@example.com"\n'
            'reason = "only"\n'
        )
        only = _entry(allow_file, match="only@example.com", reason="only", index_in_file=0)

        deleted = remove_entry(only)

        assert deleted is True
        assert not allow_file.exists()


# ---------------------------------------------------------------------------
# apply_removals outcomes: deletion and surviving TOML validity (task 4.4)
# ---------------------------------------------------------------------------


class TestApplyRemovalsOutcomes:
    """apply_removals: emptied files are deleted, survivors stay valid TOML."""

    def test_emptied_file_is_deleted(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "only@example.com"\nreason = "r"\n'
        )
        entry = _entry(allow_file, match="only@example.com", reason="r", index_in_file=0)

        result = apply_removals([entry])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.DELETED
        assert not allow_file.exists()
        assert result.removed_entries == (entry,)
        assert result.was_removed(entry) is True

    def test_file_with_remaining_entries_stays_valid_toml(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "a@example.com"\n'
            'reason = "keep-a"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "b@example.com"\n'
            'reason = "drop-b"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "123456782"\n'
            'reason = "keep-c"\n'
            'path = "src/"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "999999990"\n'
            'reason = "drop-d"\n'
            'path = "tests/"\n'
        )
        drop_b = _entry(allow_file, match="b@example.com", reason="drop-b", index_in_file=1)
        drop_d = _entry(
            allow_file,
            rule_id="bsn",
            match="999999990",
            reason="drop-d",
            path="tests/",
            index_in_file=3,
        )

        result = apply_removals([drop_b, drop_d])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.REWRITTEN
        data = tomllib.loads(allow_file.read_text())
        # Parsed content, not text -- a rewrite that reordered keys or
        # reformatted whitespace would still pass a substring check.
        assert data["allow"] == [
            {"rule_id": "email", "match": "a@example.com", "reason": "keep-a"},
            {"rule_id": "bsn", "match": "123456782", "reason": "keep-c", "path": "src/"},
        ]


# ---------------------------------------------------------------------------
# Unparseable files (task 4.4 / cleanup-unparseable-and-invalid-entries)
# ---------------------------------------------------------------------------


class TestUnparseableFiles:
    """A file the parser rejects is never rewritten, deleted, or silently dropped."""

    def test_loader_reports_the_error_and_leaves_the_file_untouched(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text("this is not valid toml {\n")
        before = allow_file.read_bytes()

        entries, errors = load_allow_entries_with_errors(tmp_path)

        assert entries == []
        [(error_path, message)] = errors
        assert error_path == allow_file
        assert message
        assert allow_file.read_bytes() == before

    def test_apply_removals_skips_a_file_it_can_no_longer_parse(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text("this is not valid toml {\n")
        before = allow_file.read_bytes()
        entry = _entry(allow_file, match="a@example.com", index_in_file=0)

        result = apply_removals([entry])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert "parsed" in outcome.detail
        assert allow_file.read_bytes() == before
        assert result.was_removed(entry) is False
        # Skipped is a deliberate no-op, not a failure to report.
        assert result.succeeded is True


# ---------------------------------------------------------------------------
# Positions shifting underneath a pending removal (task 4.4)
# ---------------------------------------------------------------------------


class TestPositionShiftSkipped:
    """An entry is only ever cut from the position it was classified at."""

    def test_file_edited_after_classification_is_left_unchanged(self, tmp_path):
        allow_file = tmp_path / ".zeppelin-allow"
        original = (
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "old@example.com"\n'
            'reason = "r"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "123456782"\n'
            'reason = "r2"\n'
        )
        allow_file.write_text(original)

        # This is what classify_entries's positions come from: load_allow_entries
        # reads the file once, before whatever scan staleness needs takes minutes.
        entries = load_allow_entries(tmp_path)
        target = entries[0]

        # Someone else edits the file before the removal is applied -- entry 0's
        # match no longer agrees with what was classified at that position.
        shifted = original.replace('match = "old@example.com"', 'match = "new@example.com"')
        allow_file.write_text(shifted)

        result = apply_removals([target])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert allow_file.read_text() == shifted
        assert result.was_removed(target) is False


# ---------------------------------------------------------------------------
# Unwritable files (task 4.4)
# ---------------------------------------------------------------------------


class TestUnwritableFileFailure:
    """A file that cannot be written is reported failed, not silently skipped."""

    def test_unwritable_file_is_reported_failed_and_nothing_is_removed(self, tmp_path):
        # Two entries, only one removed: a single-entry file would empty out
        # and take the unlink() path instead, which -- unlike write_text() --
        # is governed by the parent directory's permissions, not the file's
        # own, so it would succeed here and never exercise the write failure.
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "one@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r2"\n'
        )
        entry = _entry(allow_file, match="one@example.com", reason="r", index_in_file=0)

        allow_file.chmod(0o444)
        try:
            try:
                allow_file.write_text(allow_file.read_text())
            except OSError:
                pass
            else:
                pytest.skip("write succeeded despite chmod 0o444 -- likely running as root")

            result = apply_removals([entry])
        finally:
            allow_file.chmod(0o644)

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.FAILED
        assert result.removed_entries == ()
        assert result.was_removed(entry) is False
        assert result.succeeded is False
        # The write never happened -- both entries are still there.
        assert "123456782" in allow_file.read_text()


# ---------------------------------------------------------------------------
# Excluded trees are out of scope
# ---------------------------------------------------------------------------


class TestExcludedAllowFiles:
    """iter_allow_files / load_allow_entries_with_errors: an allow file inside
    a tree the scan's excludes cover is out of scope. No scan ever produces a
    finding there, so every entry in it would read as stale, and a vendored
    or virtualenv tree is not ours to rewrite in any case.
    """

    @pytest.mark.parametrize(
        "excluded_dir",
        ["node_modules/vendored-pkg", ".venv/lib/site-packages", "__pycache__", ".git/hooks"],
    )
    def test_default_excluded_tree_is_not_loaded(self, tmp_path, excluded_dir):
        vendored = tmp_path / excluded_dir
        vendored.mkdir(parents=True)
        (vendored / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "hardcoded-secret"\nmatch = "fake-vendored-secret"\n'
            'reason = "vendored code, not ours"\n'
        )
        excludes = build_exclude_patterns(ZeppelinConfig())

        entries, errors = load_allow_entries_with_errors(tmp_path, exclude_patterns=excludes)

        assert entries == []
        assert errors == []
        assert list(iter_allow_files(tmp_path, excludes)) == []

    def test_configured_exclude_path_is_not_loaded(self, tmp_path):
        vendored = tmp_path / "vendor" / "thirdparty"
        vendored.mkdir(parents=True)
        (vendored / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "vendored fixture"\n'
        )
        excludes = build_exclude_patterns(ZeppelinConfig(exclude_paths=["vendor/**"]))

        entries, errors = load_allow_entries_with_errors(tmp_path, exclude_patterns=excludes)

        assert entries == []
        assert errors == []

    def test_symlink_out_of_the_root_is_named_and_not_loaded(self, tmp_path):
        """No entry is loaded through a link, so cleanup has nothing to rewrite
        at its target, and the file is named instead of silently left out.
        """
        outside = tmp_path / "outside"
        outside.mkdir()
        target = outside / ".zeppelin-allow"
        target.write_text('[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "outside"\n')
        before = target.read_bytes()

        root = tmp_path / "repo"
        (root / "sub").mkdir(parents=True)
        link = root / "sub" / ".zeppelin-allow"
        link.symlink_to(target)

        entries, errors = load_allow_entries_with_errors(root)

        assert entries == []
        assert [path for path, _ in errors] == [link]
        assert "symbolic link" in errors[0][1]
        assert target.read_bytes() == before

    def test_symlink_inside_the_root_is_not_loaded_either(self, tmp_path):
        """The rule is about symlinks as such, not about where one leads."""
        real = tmp_path / "shared"
        real.mkdir()
        target = real / "allow.toml"
        target.write_text('[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "shared"\n')
        (tmp_path / "sub").mkdir()
        link = tmp_path / "sub" / ".zeppelin-allow"
        link.symlink_to(target)

        entries, errors = load_allow_entries_with_errors(tmp_path)

        assert entries == []
        assert [path for path, _ in errors] == [link]
        assert "symbolic link" in errors[0][1]

    def test_non_subtree_exclude_pattern_does_not_take_a_file_out_of_scope(self, tmp_path):
        """`fixtures/*` excludes a directory's own files, not its subdirectories,
        so it says nothing about the whole tree. Treating any matching pattern as
        a subtree exclude would silently drop allow files the scan still visits.
        """
        fixtures = tmp_path / "fixtures"
        fixtures.mkdir()
        (fixtures / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
        )
        excludes = build_exclude_patterns(ZeppelinConfig(exclude_paths=["fixtures/*"]))

        entries, errors = load_allow_entries_with_errors(tmp_path, exclude_patterns=excludes)

        assert [e.rule_id for e in entries] == ["bsn"]
        assert errors == []

    def test_non_excluded_allow_file_is_still_loaded_alongside_an_excluded_one(self, tmp_path):
        """A naive "any exclude pattern anywhere means load nothing" bug would
        also hide this legitimate entry -- exclusion must be per-file.
        """
        src_dir = tmp_path / "src"
        src_dir.mkdir()
        (src_dir / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "reviewed"\n'
        )
        vendored = tmp_path / "node_modules" / "pkg"
        vendored.mkdir(parents=True)
        (vendored / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "bsn"\nmatch = "999999990"\nreason = "vendored"\n'
        )
        excludes = build_exclude_patterns(ZeppelinConfig())

        entries, errors = load_allow_entries_with_errors(tmp_path, exclude_patterns=excludes)

        assert errors == []
        assert [e.match for e in entries] == ["123456782"]


# ---------------------------------------------------------------------------
# Verification: blocks are located from a parse, and the result is parsed
# before it replaces the file
# ---------------------------------------------------------------------------


class TestRewriteVerification:
    """apply_removals cuts header-delimited blocks, while a scan reads the file
    through a TOML parser. A file where the two readings disagree is left
    alone, and a cut is only written once its result parses to exactly the
    retained entries.
    """

    def test_header_shaped_line_inside_a_string_is_not_counted_as_an_entry(self, tmp_path):
        """A `[[allow]]`-shaped line inside a multi-line string is no header.
        Counting header lines alone puts entry 2 at the line inside the
        string, and cutting entry 1 there leaves an unterminated string
        behind, so that no entry in the file applies on the next scan.
        """
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\n"
            'rule_id = "hardcoded-secret"\n'
            'match = """\n'
            "some prefix\n"
            "[[allow]]\n"
            "some suffix\n"
            '"""\n'
            'reason = "reproduction one"\n'
            "\n"
            "[[allow]] # note\n"
            'rule_id = "email"\n'
            'match = "jan.devries@example.com"\n'
            'reason = "reproduction two"\n'
        )
        before = allow_file.read_bytes()
        entries = load_allow_entries(tmp_path)
        assert len(entries) == 2  # tomllib genuinely sees both entries
        target = entries[0]

        result = apply_removals([target])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.SKIPPED
        assert "[[allow]] block" in outcome.detail
        assert allow_file.read_bytes() == before
        assert result.was_removed(target) is False
        after_entries = load_allow_entries(tmp_path)
        assert {e.rule_id for e in after_entries} == {"hardcoded-secret", "email"}

    @pytest.mark.parametrize(
        ("cut", "expected_detail"),
        [
            ('[[allow]]\nrule_id = "bsn\n', "would no longer parse"),
            (
                '[[allow]]\nrule_id = "bsn"\nmatch = "999999990"\nreason = "r2"\n',
                "would no longer hold the entries",
            ),
            ("", "would no longer hold the entries"),
        ],
        ids=["unparseable", "different-entry", "retained-entry-lost"],
    )
    def test_a_cut_that_damages_the_file_is_never_written(
        self, tmp_path, monkeypatch, cut, expected_detail
    ):
        """The guard behind the locator: whatever the cut produced, a result
        that does not parse to the retained entries does not reach the disk.
        """
        from zeppelin import allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "email"\nmatch = "one@example.com"\nreason = "r"\n\n'
            '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r2"\n'
        )
        before = allow_file.read_bytes()
        target = load_allow_entries(tmp_path)[0]
        monkeypatch.setattr(allow_entries, "_delete_ranges", lambda lines, ranges: cut)

        result = apply_removals([target])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.FAILED
        assert expected_detail in outcome.detail
        assert allow_file.read_bytes() == before
        assert result.was_removed(target) is False

    def test_a_cut_that_keeps_part_of_a_removed_entry_is_never_written(
        self, tmp_path, monkeypatch
    ):
        """The parser does not see comments. The last line of a removed value
        can stay behind as a line that reads as one while the retained entries
        still compare equal, so what is cut has to be the whole entry.
        """
        from zeppelin import allow_entries

        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            "[[allow]]\nrule_id = 'hardcoded-secret'\nreason = 'r'\n"
            "match = '''\nplaceholder-head\n# placeholder-tail'''\n"
            '[[allow]]\nrule_id = "email"\nmatch = "one@example.com"\nreason = "r2"\n'
        )
        before = allow_file.read_bytes()
        target = load_allow_entries(tmp_path)[0]
        monkeypatch.setattr(
            allow_entries, "_removal_ranges", lambda lines, layout, indices: [(0, 5)]
        )

        result = apply_removals([target])

        [outcome] = result.files
        assert outcome.outcome is ApplyOutcome.FAILED
        assert "would keep part of a removed entry" in outcome.detail
        assert allow_file.read_bytes() == before
        assert result.was_removed(target) is False


# ---------------------------------------------------------------------------
# cleanup-scope-preservation round trip (task 4.5)
# ---------------------------------------------------------------------------


class TestCleanupScopePreservationRoundTrip:
    """cleanup-scope-preservation: the suppressed set never moves.

    The corpus is deliberately adversarial: a wildcard entry that is the ONLY
    thing suppressing a finding, a path-scoped entry a broader entry
    subsumes, a duplicate pair, two invalid entries, and a stale entry -- so
    invalid, duplicate, subsumed and stale all fire in the same run.
    """

    def _write_corpus(self, root: Path) -> None:
        (root / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "custom-rule"\n'
            'match = "irrelevant-value"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "custom-rule-2"\n'
            'reason = "reason present but no match or path"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "jan.devries@example.com"\n'
            'reason = "first duplicate email allow"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "email"\n'
            'match = "jan.devries@example.com"\n'
            'reason = "second duplicate email allow"\n'
            "\n"
            "[[allow]]\n"
            'rule_id = "aws-account-id"\n'
            'match = "999999999999"\n'
            'reason = "stale entry with no matching finding in the repo"\n'
        )
        src_dir = root / "src"
        src_dir.mkdir()
        (src_dir / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "123456782"\n'
            'path = "src/"\n'
            'reason = "root-level bsn allow covering all of src/"\n'
        )
        api_dir = src_dir / "api"
        api_dir.mkdir()
        (api_dir / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "bsn"\n'
            'match = "123456782"\n'
            'reason = "narrower bsn allow, subsumed by the src/ entry"\n'
        )
        terraform_dir = root / "terraform"
        terraform_dir.mkdir()
        (terraform_dir / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "public-ip"\n'
            'path = "terraform/"\n'
            'reason = "wildcard allow -- the only thing suppressing the finding below"\n'
        )

    def _build_findings(self) -> list[Finding]:
        """Fresh, unallowed findings -- called twice so the second
        apply_allow_list pass starts from a clean slate.
        """
        return [
            Finding(
                rule_id="public-ip",
                category=Category.INFRASTRUCTURE,
                severity=Severity.LOW,
                confidence=0.9,
                file_path="terraform/main.tf",
                line_number=3,
                match="203.0.113.50",
            ),
            Finding(
                rule_id="bsn",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.9,
                file_path="src/api/webapp.py",
                line_number=10,
                match="123456782",
            ),
            Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.MEDIUM,
                confidence=0.9,
                file_path="app.py",
                line_number=1,
                match="jan.devries@example.com",
            ),
            # Active and untouched by any entry -- proves cleanup does not
            # widen coverage onto a finding nothing was suppressing.
            Finding(
                rule_id="aws-access-key-id",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=0.95,
                file_path="src/config.py",
                line_number=4,
                match="AKIA0000000000000000",
            ),
        ]

    def test_suppression_set_and_entry_count_preserved_across_cleanup(self, tmp_path):
        self._write_corpus(tmp_path)

        before_entries, before_errors = load_allow_entries_with_errors(tmp_path)
        assert before_errors == []
        total_before = len(before_entries)
        before_headers = _header_counts(tmp_path)

        findings_before = self._build_findings()
        apply_allow_list(findings_before, tmp_path)
        allowed_before = {f.id for f in findings_before if f.allowed}
        # Sanity: the corpus suppresses exactly the three findings it was
        # built to, and leaves the fourth (aws-access-key-id) active.
        assert len(allowed_before) == 3

        scan_result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            pre_dedup_findings=findings_before,
            plugins_ran=["regex_pii", "infrastructure"],
        )
        plan = classify_entries(before_entries, tmp_path, scan_result=scan_result)
        assert plan.stale_removal_refused is False
        assert {r.reason for r in plan.removals} == {
            RemovalReason.INVALID,
            RemovalReason.DUPLICATE,
            RemovalReason.SUBSUMED,
            RemovalReason.STALE,
        }

        apply_result = apply_removals(plan.removed_entries)
        assert apply_result.succeeded is True

        after_entries, after_errors = load_allow_entries_with_errors(tmp_path)
        assert after_errors == []
        total_after = len(after_entries)
        after_headers = _header_counts(tmp_path)

        assert total_after < total_before

        before_counts = _counts_by_file(before_entries)
        after_counts = _counts_by_file(after_entries)
        # No file gained an entry: every surviving file's count only ever
        # shrinks, and no path appears after cleanup that wasn't there before.
        assert set(after_counts) <= set(before_counts)
        for path, before_n in before_counts.items():
            assert after_counts.get(path, 0) <= before_n

        # Same check against the raw "[[allow]]" header count, independent
        # of the TOML parser, so a rewrite that adds a header without the
        # loader noticing (e.g. inside a differently-keyed table) is caught.
        assert set(after_headers) <= set(before_headers)
        for path, before_n in before_headers.items():
            assert after_headers.get(path, 0) <= before_n

        findings_after = self._build_findings()
        apply_allow_list(findings_after, tmp_path)
        allowed_after = {f.id for f in findings_after if f.allowed}

        assert allowed_after == allowed_before
