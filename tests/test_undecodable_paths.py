"""File names that are not valid UTF-8, and other hostile file names.

On POSIX a file name is a byte string. Python hands Zeppelin a name whose
bytes are not valid UTF-8 as a ``str`` with surrogate escapes (``\\xfc`` on
disk becomes ``"\\udcfc"``), and that string cannot be encoded as UTF-8. One
such file used to crash the whole scan.

The rule under test: the internal ``Finding.file_path`` stays the lossless
operating-system name (so the file can be reopened and cached), while every
report, allow-list comparison and written allow entry uses one escaped,
valid-UTF-8 spelling in which each undecodable byte reads ``\\xNN``. A name
that is already valid UTF-8 is never altered, so finding ids and allow
entries for ordinary files do not change.

The CLI tests run the real entry point in a subprocess so that stdout is a
real byte stream: an in-process runner would hide encoding failures behind
its own error handling.
"""

import base64
import dataclasses
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import tomllib
import unicodedata
from pathlib import Path
from typing import ClassVar

import pytest

import zeppelin
from zeppelin.allowlist import entry_covers
from zeppelin.cache import ScanCache
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.pathutil import escape_undecodable

_SRC = Path(zeppelin.__file__).resolve().parents[1]

KEYSTORE_BYTES = b"schl\xfcssel.jks"  # Latin-1 "u-umlaut": not valid UTF-8
KEYSTORE_RAW = os.fsdecode(KEYSTORE_BYTES)  # "schl\udcfcssel.jks"
KEYSTORE_SHOWN = "schl\\xfcssel.jks"  # what every report must print

_PLAIN_CONFIG = '[plugins]\nenabled = ["secrets_regex"]\n'

# A line holding the placeholder value of ``_finding``, and gitleaks' inline
# ignore comment, which makes gitleaks skip the line it is appended to.
_HOLDER_LINE = b"token = example-match\n"
_IGNORE_COMMENT = b"  # gitleaks:allow\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_bytes_names() -> None:
    if os.name == "nt" or sys.getfilesystemencoding().lower().replace("-", "") != "utf8":
        pytest.skip("needs a POSIX file system whose file-name encoding is UTF-8")


def _make_file(directory: Path, name: bytes, content: bytes = b"\x00\x01binary") -> None:
    """Create *directory*/*name* from a raw byte name, or skip if refused."""
    _require_bytes_names()
    target = os.path.join(os.fsencode(directory), name)
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as exc:
        pytest.skip(f"the file system refuses the file name {name!r}: {exc}")
    with os.fdopen(fd, "wb") as fh:
        fh.write(content)


def _repo(tmp_path: Path, config: str = _PLAIN_CONFIG) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".zeppelin.toml").write_text(config, encoding="utf-8")
    (repo / "readme.txt").write_text("Nothing sensitive here.\n", encoding="utf-8")
    return repo


def _zeppelin(*args: str, cwd: Path, xdg: Path) -> subprocess.CompletedProcess[bytes]:
    """Run the real CLI entry point; the crash handler writes under *xdg*."""
    env = os.environ.copy()
    env["XDG_DATA_HOME"] = str(xdg)
    env["COLUMNS"] = "250"  # keep the rich table from wrapping the file column
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(_SRC), env.get("PYTHONPATH")) if p)
    return subprocess.run(
        [sys.executable, "-c", "from zeppelin.cli import _cli_entry; _cli_entry()", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=600,
        check=False,
    )


def _stdout(proc: subprocess.CompletedProcess[bytes], xdg: Path) -> str:
    """Return stdout, asserting no crash and strictly valid UTF-8 output."""
    crashes = xdg / "zeppelin" / "crashes"
    assert not crashes.exists(), (
        f"zeppelin crashed: {[p.read_text() for p in crashes.iterdir()]}\n"
        f"{proc.stderr.decode('utf-8', 'replace')}"
    )
    text = proc.stdout.decode("utf-8")  # strict: raises on invalid UTF-8
    errors = proc.stderr.decode("utf-8")
    for stream in (text, errors):
        assert "\\udc" not in stream.lower(), "a second spelling (\\udcNN) leaked into the output"
    return text


def _scan_json(repo: Path, xdg: Path, *extra: str) -> tuple[int, dict]:
    proc = _zeppelin("scan", ".", "--format", "json", *extra, cwd=repo, xdg=xdg)
    return proc.returncode, json.loads(_stdout(proc, xdg))


def _finding(file_path: str, match: str = "example-match", rule_id: str = "rule") -> Finding:
    return Finding(
        rule_id=rule_id,
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.9,
        file_path=file_path,
        line_number=1,
        match=match,
    )


# ---------------------------------------------------------------------------
# The representation itself
# ---------------------------------------------------------------------------


class TestEscapeUndecodable:
    @pytest.mark.parametrize(
        "name",
        [
            "config/settings.py",
            "docs/caf\u00e9/notes.md",  # NFC, valid UTF-8
            unicodedata.normalize("NFD", "caf\u00e9.jks"),  # NFD, valid UTF-8
            "data\\export.csv",  # a literal backslash is kept as is
            "already\\xfc-escaped.txt",  # literal text that looks like an escape
            "replacement-\ufffd.txt",  # a literal U+FFFD character
            "x" * 4096,
        ],
    )
    def test_valid_names_are_returned_unchanged(self, name: str) -> None:
        assert escape_undecodable(name) is name or escape_undecodable(name) == name

    def test_each_undecodable_byte_reads_as_hex_escape(self) -> None:
        assert escape_undecodable(KEYSTORE_RAW) == KEYSTORE_SHOWN
        raw = os.fsdecode(b"dir\xe2\x82/a\xff\xfeb")  # truncated sequence, then two bytes
        assert escape_undecodable(raw) == "dir\\xe2\\x82/a\\xff\\xfeb"

    def test_lone_surrogate_from_another_source(self) -> None:
        # Not a surrogate escape (those are U+DC80..U+DCFF): there is no
        # original byte, so the code point itself is spelled out.
        assert escape_undecodable("odd\ud800name") == "odd\\ud800name"
        assert escape_undecodable("odd\udc7fname") == "odd\\udc7fname"

    @pytest.mark.parametrize(
        "raw", [KEYSTORE_RAW, "odd\ud800name", os.fsdecode(b"\xfc" * 251 + b".jks")]
    )
    def test_result_is_always_valid_utf8(self, raw: str) -> None:
        escape_undecodable(raw).encode("utf-8")  # strict

    def test_overlong_name_is_escaped_in_full(self) -> None:
        raw = os.fsdecode(b"\xfc" * 251 + b".jks")
        assert escape_undecodable(raw) == "\\xfc" * 251 + ".jks"


class TestFindingId:
    # Golden values computed with the implementation that predates undecodable
    # name support: ids for valid names must never change, because users keep
    # them in reports and tooling across runs.
    @pytest.mark.parametrize(
        ("file_path", "line", "commit", "match", "rule_id", "expected"),
        [
            (
                "config/settings.py",
                12,
                None,
                "example-value",
                "generic-api-key",
                "ffe6db8a5a05cfc5",
            ),
            (
                "docs/caf\u00e9/notes.md",
                3,
                "abc123",
                "example-match",
                "person_name",
                "6e2913217a00618c",
            ),
            ("data\\export.csv", None, None, "x", "email", "42b8dccccababf5b"),
            (
                unicodedata.normalize("NFD", "caf\u00e9.jks"),
                None,
                None,
                unicodedata.normalize("NFD", "caf\u00e9.jks"),
                "binary-keystore",
                "9f98d2b5c32c9f4b",
            ),
        ],
    )
    def test_id_of_valid_names_is_unchanged(
        self, file_path, line, commit, match, rule_id, expected
    ) -> None:
        finding = Finding(
            rule_id=rule_id,
            category=Category.PII,
            severity=Severity.LOW,
            confidence=0.5,
            file_path=file_path,
            line_number=line,
            commit=commit,
            match=match,
        )
        assert finding.id == expected

    def test_id_of_undecodable_name_does_not_raise(self) -> None:
        assert len(_finding(KEYSTORE_RAW).id) == 16
        assert len(_finding("odd\ud800name").id) == 16

    def test_id_does_not_collide_with_the_escaped_spelling(self) -> None:
        # The id is lossless: the undecodable file and a file literally named
        # with the escape text are two files with two ids.
        assert _finding(KEYSTORE_RAW).id != _finding(KEYSTORE_SHOWN).id
        assert _finding(os.fsdecode(b"a\xfc")).id != _finding(os.fsdecode(b"a\xfd")).id

    def test_display_path(self) -> None:
        assert _finding(KEYSTORE_RAW).display_path == KEYSTORE_SHOWN
        assert _finding("src/app.py").display_path == "src/app.py"

    def test_redacted_match_is_valid_utf8(self) -> None:
        finding = _finding(KEYSTORE_RAW, match="\udcfc" + "abcdefghijkl")
        finding.category = Category.INFRASTRUCTURE
        redacted = finding.redacted_match()
        redacted.encode("utf-8")
        assert redacted == "\\xfc" + "*" * 12


class TestCacheFile:
    def test_round_trip_keeps_the_os_name_and_writes_valid_utf8(self, tmp_path: Path) -> None:
        cache = ScanCache()
        finding = dataclasses.replace(_finding(KEYSTORE_RAW), plugin="secrets_regex")
        cache.store(KEYSTORE_RAW, "secrets_regex", "h", "1", "c", [finding])
        cache.store("caf\u00e9.txt", "secrets_regex", "h", "1", "c", [])
        path = tmp_path / "cache.json"
        cache.save(path)

        text = path.read_bytes().decode("utf-8")  # strict
        assert "caf\u00e9.txt" in text  # valid names are still written verbatim

        loaded = ScanCache.load(path)
        hit = loaded.lookup(KEYSTORE_RAW, "secrets_regex", "h", "1", "c")
        assert hit is not None
        assert hit[0].file_path == KEYSTORE_RAW
        assert hit[0].id == _finding(KEYSTORE_RAW).id
        assert loaded.lookup("caf\u00e9.txt", "secrets_regex", "h", "1", "c") == []


class TestAllowEntryMatching:
    def test_file_scope_uses_the_escaped_name(self) -> None:
        finding = _finding(KEYSTORE_RAW)
        assert entry_covers({"rule_id": "rule", "path": KEYSTORE_SHOWN}, finding)

    def test_directory_scope_uses_the_escaped_name(self) -> None:
        finding = _finding(os.fsdecode(b"d\xe9cor/app.env"))
        assert entry_covers({"rule_id": "rule", "path": "d\\xe9cor/"}, finding)
        assert not entry_covers({"rule_id": "rule", "path": "d\u00e9cor/"}, finding)

    def test_match_uses_the_escaped_value(self) -> None:
        finding = _finding(KEYSTORE_RAW, match=KEYSTORE_RAW)
        assert entry_covers({"rule_id": "rule", "match": KEYSTORE_SHOWN}, finding)

    def test_nfc_entry_does_not_cover_an_nfd_name(self) -> None:
        # Names are compared exactly, never normalised: an NFD name is a
        # different file from its NFC twin on Linux.
        nfd = unicodedata.normalize("NFD", "caf\u00e9.env")
        nfc = unicodedata.normalize("NFC", "caf\u00e9.env")
        assert entry_covers({"rule_id": "rule", "path": nfd}, _finding(nfd))
        assert not entry_covers({"rule_id": "rule", "path": nfc}, _finding(nfd))


class TestGitleaksNameMapping:
    """gitleaks (Go) writes each undecodable byte as U+FFFD in its report."""

    @staticmethod
    def _module():
        """The module object ``_filter`` runs, for patching.

        Looked up through the class, not as an attribute of the package: a
        test elsewhere that swaps ``sys.modules`` temporarily can leave the
        package attribute pointing at an older copy of the module.
        """
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        return sys.modules[GitleaksPlugin.__module__]

    def _filter(self, root: Path, reported: list[Finding], files: list[str]) -> list[Finding]:
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        context = ScanContext(root=root, files=[Path(f) for f in files])
        return GitleaksPlugin()._filter_excluded(reported, context)

    def test_lossy_name_is_mapped_back_to_the_file(self, tmp_path: Path) -> None:
        raw = os.fsdecode(b"conf\xe9.env")
        kept = self._filter(tmp_path, [_finding("conf\ufffd.env")], [raw, "other.env"])
        assert [f.file_path for f in kept] == [raw]

    def test_out_of_scope_lossy_name_is_still_dropped(self, tmp_path: Path) -> None:
        kept = self._filter(tmp_path, [_finding("conf\ufffd.env")], ["other.env"])
        assert kept == []

    def test_ambiguous_name_is_attributed_by_content(self, tmp_path: Path) -> None:
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        _make_file(tmp_path, b"conf\xe8.env", b"nothing here\n")
        (tmp_path / "conf\ufffd.env").write_text("nothing either\n", encoding="utf-8")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env"), "conf\ufffd.env"]
        kept = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert [f.file_path for f in kept] == [os.fsdecode(b"conf\xe9.env")]

    def test_ambiguous_name_without_evidence_is_reported_for_every_candidate(
        self, tmp_path: Path
    ) -> None:
        # When in doubt, flag it: never drop the finding.
        _make_file(tmp_path, b"conf\xe9.env", b"one\n")
        _make_file(tmp_path, b"conf\xe8.env", b"two\n")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        kept = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert sorted(f.file_path for f in kept) == sorted(files)
        assert len({f.id for f in kept}) == 2
        # ... and says why, so a reader can tell these copies from a confirmed hit.
        for finding in kept:
            assert finding.metadata["file_attribution"] == "ambiguous-file-name"
            assert finding.metadata["file_attribution_candidates"] == [
                "conf\\xe8.env",
                "conf\\xe9.env",
            ]
            assert "could not be found in any of them" in finding.description

    def test_confirmed_finding_carries_no_ambiguity_flag(self, tmp_path: Path) -> None:
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        _make_file(tmp_path, b"conf\xe8.env", b"nothing here\n")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        (kept,) = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert "file_attribution" not in kept.metadata
        assert kept.description == ""

    def test_secret_held_only_by_an_out_of_scope_twin_is_flagged_on_the_in_scope_file(
        self, tmp_path: Path
    ) -> None:
        # The twin holding the secret is excluded (or unchanged in a diff
        # scan). Nothing proves the item is that file's, so it is never
        # dropped: it cannot be confirmed in the in-scope file either, so it
        # is reported there as a guess, flagged, and the note says why.
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        _make_file(tmp_path, b"conf\xe8.env", b"nothing here\n")
        in_scope = os.fsdecode(b"conf\xe8.env")
        (kept,) = self._filter(tmp_path, [_finding("conf\ufffd.env")], [in_scope])
        assert kept.file_path == in_scope
        assert kept.metadata["file_attribution"] == "ambiguous-file-name"
        assert kept.metadata["file_attribution_candidates"] == ["conf\\xe8.env"]
        assert "could not be found in any of them" in kept.description
        assert "A file outside this scan" in kept.description
        assert "xe9" not in kept.description  # a report never names an excluded file

    def test_single_twin_on_disk_out_of_scope_is_dropped(self, tmp_path: Path) -> None:
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        assert self._filter(tmp_path, [_finding("conf\ufffd.env")], ["other.env"]) == []

    def test_reported_line_picks_the_twin(self, tmp_path: Path) -> None:
        # The same secret in both twins on different lines: gitleaks reports
        # it twice, and each report item belongs to the twin holding it on
        # that line, not to both.
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        _make_file(tmp_path, b"conf\xe8.env", b"# a\n# b\n# c\n# d\ntoken = example-match\n")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        on_line_1 = _finding("conf\ufffd.env")
        on_line_5 = dataclasses.replace(on_line_1, line_number=5)
        kept = self._filter(tmp_path, [on_line_1, on_line_5], files)
        assert sorted((f.file_path, f.line_number) for f in kept) == [
            (os.fsdecode(b"conf\xe8.env"), 5),
            (os.fsdecode(b"conf\xe9.env"), 1),
        ]

    @pytest.mark.parametrize(
        "content",
        [
            b"token = example-match\n" + b"# filler filler filler\n" * 60_000,  # over 1 MB
            b"\x00\x01header\ntoken = example-match\n",  # binary: NUL up front
            b"\xff\xfe" + b"x" * 100 + b"\ntoken = example-match\n",  # not UTF-8 at all
        ],
        ids=["large", "nul", "invalid-utf8"],
    )
    def test_confirmation_reads_raw_bytes(self, tmp_path: Path, content: bytes) -> None:
        _make_file(tmp_path, b"conf\xe9.env", content)
        _make_file(tmp_path, b"conf\xe8.env", b"nothing here\n")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        line = content[: content.index(b"token")].count(b"\n") + 1
        reported = dataclasses.replace(_finding("conf\ufffd.env"), line_number=line)
        kept = self._filter(tmp_path, [reported], files)
        assert [f.file_path for f in kept] == [os.fsdecode(b"conf\xe9.env")]
        assert "file_attribution" not in kept[0].metadata

    def test_undecodable_directory_twins(self, tmp_path: Path) -> None:
        for name, body in ((b"d\xe9", b"token = example-match\n"), (b"d\xe8", b"clean\n")):
            os.mkdir(os.path.join(os.fsencode(tmp_path), name))
            _make_file(tmp_path / os.fsdecode(name), b"app.env", body)
        files = [os.fsdecode(b"d\xe9/app.env"), os.fsdecode(b"d\xe8/app.env")]
        kept = self._filter(tmp_path, [_finding("d\ufffd/app.env")], files)
        assert [f.file_path for f in kept] == [os.fsdecode(b"d\xe9/app.env")]

    # -- a file outside the scan never takes a report item away ---------------

    def _twins(self, tmp_path: Path, in_scope: bytes, excluded: bytes) -> list[str]:
        """``conf\\xe9.env`` (in scope) and ``conf\\xe8.env`` (excluded); returns the scope."""
        _make_file(tmp_path, b"conf\xe9.env", in_scope)
        _make_file(tmp_path, b"conf\xe8.env", excluded)
        return [os.fsdecode(b"conf\xe9.env")]

    def test_unconfirmable_in_scope_secret_is_kept_beside_an_excluded_literal_copy(
        self, tmp_path: Path
    ) -> None:
        # gitleaks found the secret in the in-scope file (base64, line 3) and
        # in the excluded twin (literally, line 1). Neither item can be
        # confirmed in the in-scope file, so both are reported there, flagged.
        files = self._twins(
            tmp_path, b"# a\n# b\nblob: ZXhhbXBsZQ==\n", b"token = example-match\n"
        )
        from_twin = _finding("conf\ufffd.env")
        from_in_scope = dataclasses.replace(from_twin, line_number=3)
        kept = self._filter(tmp_path, [from_twin, from_in_scope], files)
        assert [(f.file_path, f.line_number) for f in kept] == [(files[0], 1), (files[0], 3)]
        assert all(f.metadata["file_attribution"] == "ambiguous-file-name" for f in kept)

    @pytest.mark.parametrize(
        "excluded",
        [
            _HOLDER_LINE,  # holds the value as written, on the reported line
            _HOLDER_LINE[:-1] + _IGNORE_COMMENT,  # ... on a line gitleaks skips
            b"# a\n" + _HOLDER_LINE,  # ... on another line
            b"nothing here\n",
        ],
        ids=["literal", "inline-ignore", "other-line", "clean"],
    )
    @pytest.mark.parametrize("commit", [None, "0123abc"], ids=["tree", "history"])
    def test_whatever_an_excluded_twin_holds_the_item_stays_with_the_in_scope_file(
        self, tmp_path: Path, excluded: bytes, commit: str | None
    ) -> None:
        files = self._twins(tmp_path, b"blob: ZXhhbXBsZQ==\n", excluded)
        reported = dataclasses.replace(_finding("conf\ufffd.env"), commit=commit)
        kept = self._filter(tmp_path, [reported], files)
        assert [f.file_path for f in kept] == files
        assert kept[0].metadata["file_attribution"] == "ambiguous-file-name"

    def test_symlink_twin_out_of_scope_takes_nothing(self, tmp_path: Path) -> None:
        _make_file(tmp_path, b"conf\xe9.env", b"blob: ZXhhbXBsZQ==\n")
        (tmp_path / "vault").mkdir()
        (tmp_path / "vault" / "real.env").write_bytes(b"token = example-match\n")
        os.symlink(b"vault/real.env", os.path.join(os.fsencode(tmp_path), b"conf\xe8.env"))
        files = [os.fsdecode(b"conf\xe9.env")]
        kept = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert [f.file_path for f in kept] == files
        assert kept[0].metadata["file_attribution"] == "ambiguous-file-name"

    def test_twin_behind_a_symlinked_directory_takes_nothing(self, tmp_path: Path) -> None:
        os.mkdir(os.path.join(os.fsencode(tmp_path), b"d\xe9"))
        _make_file(tmp_path / os.fsdecode(b"d\xe9"), b"app.env", b"blob: ZXhhbXBsZQ==\n")
        (tmp_path / "vault").mkdir()
        (tmp_path / "vault" / "app.env").write_bytes(b"token = example-match\n")
        os.symlink(b"vault", os.path.join(os.fsencode(tmp_path), b"d\xe8"))
        files = [os.fsdecode(b"d\xe9/app.env")]
        kept = self._filter(tmp_path, [_finding("d\ufffd/app.env")], files)
        assert [f.file_path for f in kept] == files
        assert kept[0].metadata["file_attribution"] == "ambiguous-file-name"

    def test_flag_names_only_in_scope_candidates(self, tmp_path: Path) -> None:
        files = self._twins(tmp_path, b"blob: ZXhhbXBsZQ==\n", b"nothing here\n")
        (kept,) = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert kept.metadata["file_attribution_candidates"] == ["conf\\xe9.env"]
        assert "xe8" not in kept.description

    def test_note_mentions_a_file_outside_the_scan_only_when_there_is_one(
        self, tmp_path: Path
    ) -> None:
        _make_file(tmp_path, b"conf\xe9.env", b"one\n")
        _make_file(tmp_path, b"conf\xe8.env", b"two\n")
        both = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        reported = [_finding("conf\ufffd.env")]
        all_in_scope = self._filter(tmp_path, reported, both)
        one_excluded = self._filter(tmp_path, reported, both[:1])
        assert all("outside this scan" not in f.description for f in all_in_scope)
        assert "outside this scan" in one_excluded[0].description

    def test_files_outside_the_scan_are_never_read(self, tmp_path: Path, monkeypatch) -> None:
        gitleaks = self._module()
        files = self._twins(tmp_path, b"blob: ZXhhbXBsZQ==\n", b"token = example-match\n")
        read: list[str] = []
        real = gitleaks._holds_secret

        def recording(path, secret, line):
            read.append(os.path.basename(path))
            return real(path, secret, line)

        monkeypatch.setattr(gitleaks, "_holds_secret", recording)
        self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert read == files

    def test_in_scope_twin_holding_the_secret_is_confirmed_beside_an_excluded_twin(
        self, tmp_path: Path
    ) -> None:
        files = self._twins(tmp_path, b"token = example-match\n", b"token = example-match\n")
        (kept,) = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert kept.file_path == files[0]
        assert "file_attribution" not in kept.metadata

    def test_only_file_with_its_reported_name_needs_no_confirmation(self, tmp_path: Path) -> None:
        # No other file shares the name, so there is nothing to tell apart: a
        # secret gitleaks decoded is this file's, unflagged.
        _make_file(tmp_path, b"conf\xe9.env", b"blob: ZXhhbXBsZQ==\n")
        files = [os.fsdecode(b"conf\xe9.env")]
        (kept,) = self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
        assert kept.file_path == files[0]
        assert "file_attribution" not in kept.metadata

    # -- the guarantee: an item with an in-scope candidate is never dropped ---

    _BODIES: ClassVar[dict[str, bytes]] = {
        "clean": b"nothing here\n",
        "line1": _HOLDER_LINE,
        "line3": b"# a\n# b\n" + _HOLDER_LINE,
        "inline-ignore": _HOLDER_LINE[:-1] + _IGNORE_COMMENT,
        "encoded": b"blob: ZXhhbXBsZQ==\n",
        "two-line": b"token =\n  example-match\n",
        "binary": b"\x00\x01" + _HOLDER_LINE,
        "empty": b"",
    }
    # A symbolic link to a file holding the value, and a FIFO, have no body;
    # neither is read, so neither confirms the secret.
    _KINDS = (*_BODIES, "symlink", "fifo")
    _HOLDING = frozenset({"line1", "line3", "inline-ignore", "two-line", "binary"})

    @pytest.mark.parametrize("seed", range(250))
    def test_item_with_an_in_scope_candidate_always_yields_a_finding(
        self, tmp_path: Path, seed: int
    ) -> None:
        """Random twins, scopes, contents and report items; the rule, as properties.

        For any report item under a lossy name: with no in-scope candidate
        nothing is returned; with at least one, at least one finding is
        returned, only for in-scope candidates; and a finding is unflagged
        only when its file holds the secret or is the only file with that
        reported name — a guess is always flagged, on every in-scope candidate.
        """
        rng = random.Random(seed)
        names = [b"conf\xe8.env", b"conf\xe9.env", b"conf\xea.env", "conf\ufffd.env".encode()]
        (tmp_path / "vault.env").write_bytes(_HOLDER_LINE)
        holders: dict[str, bool] = {}
        for name in rng.sample(names, rng.randint(1, len(names))):
            kind = rng.choice(self._KINDS)
            target = os.path.join(os.fsencode(tmp_path), name)
            if kind == "symlink":
                os.symlink(b"vault.env", target)
            elif kind == "fifo":
                if not hasattr(os, "mkfifo"):
                    kind = "clean"
                else:
                    os.mkfifo(target)
            if kind in self._BODIES:
                _make_file(tmp_path, name, self._BODIES[kind])
            holders[os.fsdecode(name)] = kind in self._HOLDING
        on_disk = sorted(holders)
        in_scope = sorted(rng.sample(on_disk, rng.randint(0, len(on_disk))))
        reported = dataclasses.replace(
            _finding("conf\ufffd.env"),
            line_number=rng.choice([None, 1, 2, 3, 7]),
            commit=rng.choice([None, "0123abc"]),
        )

        kept = self._filter(tmp_path, [reported], [*in_scope, "vault.env"])

        layout = f"seed {seed}: on disk {holders}, in scope {in_scope}, item {reported}"
        if not in_scope:
            assert kept == [], layout
            return
        assert kept, f"a report item with an in-scope candidate was dropped ({layout})"
        assert {f.file_path for f in kept} <= set(in_scope), layout
        flagged = [f for f in kept if f.metadata.get("file_attribution")]
        if flagged:
            assert len(flagged) == len(kept), layout
            assert sorted(f.file_path for f in kept) == in_scope, layout
            assert not any(holders[name] for name in in_scope), layout
        else:
            alone = len(on_disk) == 1
            assert all(holders[f.file_path] or alone for f in kept), layout

    # -- the secret is in an in-scope twin, but not on the reported line ---------

    def test_secret_off_the_reported_line_goes_to_the_twin_holding_it(
        self, tmp_path: Path
    ) -> None:
        # gitleaks reports the line where its match starts (the key); the value
        # sits on the next line. Only one twin holds it: that file, unflagged.
        _make_file(tmp_path, b"conf\xe9.env", b"token =\n  example-match\n")
        _make_file(tmp_path, b"conf\xe8.env", b"nothing here\n")
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        kept = self._filter(tmp_path, [_finding("conf�.env")], files)
        assert [(f.file_path, f.line_number) for f in kept] == [(files[0], 1)]
        assert "file_attribution" not in kept[0].metadata
        assert kept[0].description == ""

    # -- robustness ------------------------------------------------------------

    def test_fifo_twin_is_not_opened(self, tmp_path: Path) -> None:
        if not hasattr(os, "mkfifo"):
            pytest.skip("platform has no mkfifo")
        _make_file(tmp_path, b"conf\xe9.env", b"token = example-match\n")
        os.mkfifo(os.path.join(os.fsencode(tmp_path), b"conf\xe8.env"))
        files = [os.fsdecode(b"conf\xe9.env"), os.fsdecode(b"conf\xe8.env")]
        result: list[list[Finding]] = []
        worker = threading.Thread(
            target=lambda: result.append(
                self._filter(tmp_path, [_finding("conf\ufffd.env")], files)
            ),
            daemon=True,
        )
        worker.start()
        worker.join(timeout=20)
        assert not worker.is_alive(), "opening a FIFO candidate blocked the scan"
        assert [f.file_path for f in result[0]] == [files[0]]

    def test_cost_is_linear_in_findings_and_files(self, tmp_path: Path, monkeypatch) -> None:
        """Counts work instead of timing it: n lossy files, one finding each."""
        gitleaks = self._module()
        n = 300
        files = []
        for i in range(n):
            name = b"kunde_%04d_m\xfcller.env" % i
            _make_file(tmp_path, name, b"token = example-match\n")
            files.append(os.fsdecode(name))
        reported = [_finding(f"kunde_{i:04d}_m\ufffdller.env") for i in range(n)]

        calls = {"listdir": 0, "spelling": 0}
        real_listdir, real_spelling = os.listdir, gitleaks._report_spelling

        def counting_listdir(path):
            calls["listdir"] += 1
            return real_listdir(path)

        def counting_spelling(name):
            calls["spelling"] += 1
            return real_spelling(name)

        monkeypatch.setattr(gitleaks.os, "listdir", counting_listdir)
        monkeypatch.setattr(gitleaks, "_report_spelling", counting_spelling)
        kept = self._filter(tmp_path, reported, files)

        assert len(kept) == n
        assert calls["listdir"] == 1  # one directory, listed once per scan
        # Each name is spelled once for the scope index and once for the listing
        # (plus the config file); a per-finding rescan would be n * n.
        assert n <= calls["spelling"] <= 2 * n + 10

    def test_absolute_report_path_under_undecodable_root(self, tmp_path: Path) -> None:
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        _make_file(tmp_path, b"r\xe9po", b"")
        os.remove(os.path.join(os.fsencode(tmp_path), b"r\xe9po"))
        root = Path(os.fsdecode(os.path.join(os.fsencode(tmp_path), b"r\xe9po")))
        root.mkdir()
        (root / "app.env").write_text("token = example-match\n", encoding="utf-8")
        lossy_root = str(root).replace("\udce9", "\ufffd")
        item = {"File": f"{lossy_root}/app.env", "RuleID": "rule", "Secret": "example-match"}
        finding = GitleaksPlugin()._convert(item, root)
        assert finding is not None
        kept = self._filter(root, [finding], ["app.env"])
        assert [f.file_path for f in kept] == ["app.env"]


class TestTuiAllowEntries:
    def test_scope_options_offer_the_escaped_name(self) -> None:
        from zeppelin.tui.dialogs import _compute_scope_options

        raw = os.fsdecode(b"d\xe9cor/") + KEYSTORE_RAW
        values = [value for value, _label in _compute_scope_options([raw])]
        assert "d\\xe9cor/" + KEYSTORE_SHOWN in values
        assert "d\\xe9cor/" in values
        for value, label in _compute_scope_options([raw]):
            label.encode("utf-8")
            if value is not None:
                value.encode("utf-8")

    def test_written_entry_is_valid_toml_and_covers_the_finding(self, tmp_path: Path) -> None:
        from zeppelin.tui.dialogs import append_allow_entry

        finding = _finding(KEYSTORE_RAW, match=KEYSTORE_RAW, rule_id="binary-keystore")
        allow = tmp_path / ".zeppelin-allow"
        append_allow_entry(
            allow, finding.rule_id, finding.match, "synthetic test", path=KEYSTORE_RAW
        )
        entries = tomllib.loads(allow.read_bytes().decode("utf-8"))["allow"]
        assert entries[0]["path"] == KEYSTORE_SHOWN
        assert entries[0]["match"] == KEYSTORE_SHOWN
        assert entry_covers(entries[0], finding)


def test_crash_report_survives_an_undecodable_name(tmp_path, monkeypatch) -> None:
    from zeppelin.crash_handler import write_crash_file

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    report = write_crash_file(RuntimeError(f"cannot open {KEYSTORE_RAW}"), "test")
    assert "schl\\udcfcssel.jks" in report.read_bytes().decode("utf-8")


# ---------------------------------------------------------------------------
# Through the real CLI
# ---------------------------------------------------------------------------


@pytest.fixture
def keystore_repo(tmp_path: Path) -> Path:
    repo = _repo(tmp_path)
    _make_file(repo, KEYSTORE_BYTES)
    return repo


@pytest.fixture
def xdg(tmp_path: Path) -> Path:
    path = tmp_path / "xdg"
    path.mkdir()
    return path


class TestScanCli:
    def test_plain_output(self, keystore_repo: Path, xdg: Path) -> None:
        proc = _zeppelin(
            "scan", ".", "--non-interactive", "--no-cache", cwd=keystore_repo, xdg=xdg
        )
        out = _stdout(proc, xdg)
        assert proc.returncode == 2, out
        assert f"binary-keystore {KEYSTORE_SHOWN}:?" in out
        assert "TLP: RED" in out

    def test_rich_terminal_output(self, keystore_repo: Path, xdg: Path) -> None:
        proc = _zeppelin("scan", ".", "--no-cache", cwd=keystore_repo, xdg=xdg)
        out = _stdout(proc, xdg)
        assert proc.returncode == 2, out
        assert KEYSTORE_SHOWN in out

    def test_json_output(self, keystore_repo: Path, xdg: Path) -> None:
        code, payload = _scan_json(keystore_repo, xdg, "--no-cache")
        assert code == 2
        assert payload["tlp_level"] == "red"
        paths = [f["file_path"] for f in payload["findings"]]
        assert paths == [KEYSTORE_SHOWN]

    def test_sarif_output(self, keystore_repo: Path, xdg: Path) -> None:
        proc = _zeppelin(
            "scan", ".", "--format", "sarif", "--no-cache", cwd=keystore_repo, xdg=xdg
        )
        sarif = json.loads(_stdout(proc, xdg))
        assert proc.returncode == 2
        uris = [
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in sarif["runs"][0]["results"]
        ]
        assert uris == [KEYSTORE_SHOWN]

    def test_result_json_and_summary_file(self, keystore_repo: Path, xdg: Path) -> None:
        summary = keystore_repo.parent / "summary.json"
        proc = _zeppelin(
            "scan",
            ".",
            "--format",
            "result-json",
            "--summary-json-out",
            str(summary),
            "--no-cache",
            cwd=keystore_repo,
            xdg=xdg,
        )
        assert json.loads(_stdout(proc, xdg))["classification"] == "RED"
        assert proc.returncode == 2
        assert json.loads(summary.read_bytes().decode("utf-8"))["classification"] == "RED"

    def test_exclude_pattern_uses_the_escaped_name(self, tmp_path: Path, xdg: Path) -> None:
        config = _PLAIN_CONFIG.replace(
            "[plugins]", 'exclude_paths = ["schl\\\\xfcssel.jks"]\n[plugins]'
        )
        repo = _repo(tmp_path, config)
        _make_file(repo, KEYSTORE_BYTES)
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert (code, payload["findings"]) == (0, [])

    def test_cache_is_valid_utf8_and_read_back(self, keystore_repo: Path, xdg: Path) -> None:
        code1, first = _scan_json(keystore_repo, xdg)
        cache_file = keystore_repo / ".zeppelin-cache.json"
        cache = json.loads(cache_file.read_bytes().decode("utf-8"))
        assert KEYSTORE_RAW in cache["entries"], "the cache must key the file losslessly"

        proc = _zeppelin("scan", ".", "--format", "json", "-v", cwd=keystore_repo, xdg=xdg)
        second = json.loads(_stdout(proc, xdg))
        stderr = proc.stderr.decode("utf-8", "replace")
        assert "Could not read cache" not in stderr
        assert "(1 cached, 0 fresh" in stderr or "1 cached" in stderr, stderr
        assert (proc.returncode, second["findings"]) == (code1, first["findings"])

    def test_baseline_entry_parses_and_suppresses(self, keystore_repo: Path, xdg: Path) -> None:
        proc = _zeppelin("baseline", ".", "--reason", "synthetic test", cwd=keystore_repo, xdg=xdg)
        out = _stdout(proc, xdg)
        assert proc.returncode == 0, out
        assert KEYSTORE_SHOWN in out

        allow = tomllib.loads((keystore_repo / ".zeppelin-allow").read_bytes().decode("utf-8"))
        assert allow["allow"] == [
            {"rule_id": "binary-keystore", "match": KEYSTORE_SHOWN, "reason": "synthetic test"}
        ]

        code, payload = _scan_json(keystore_repo, xdg, "--no-cache")
        assert (code, payload["tlp_level"]) == (0, "green")
        assert [f["file_path"] for f in payload["findings"] if f["allowed"]] == [KEYSTORE_SHOWN]

    def test_second_baseline_adds_nothing(self, keystore_repo: Path, xdg: Path) -> None:
        # The writer must spell the entry printably (a strict UTF-8 encode of
        # the operating-system name raises) and the next run must find the
        # finding covered.
        allow_file = keystore_repo / ".zeppelin-allow"
        first = _zeppelin(
            "baseline", ".", "--reason", "synthetic test", cwd=keystore_repo, xdg=xdg
        )
        assert first.returncode == 0, _stdout(first, xdg)
        assert "Added 1 entries" in _stdout(first, xdg)
        written = allow_file.read_bytes()
        assert [e["match"] for e in tomllib.loads(written.decode("utf-8"))["allow"]] == [
            KEYSTORE_SHOWN
        ]

        second = _zeppelin(
            "baseline", ".", "--reason", "synthetic test", cwd=keystore_repo, xdg=xdg
        )
        assert second.returncode == 0, _stdout(second, xdg)
        assert "No new findings to baseline." in _stdout(second, xdg)
        assert allow_file.read_bytes() == written

    def test_baseline_recognises_an_existing_entry_by_its_printable_match(
        self, keystore_repo: Path, xdg: Path
    ) -> None:
        # baseline skips a finding whose (rule_id, match) is already in the
        # allow file, whatever that entry's scope. The file holds the printable
        # spelling, so the comparison must use it: here the entry is scoped to
        # another directory, so the finding is still active and only this
        # comparison keeps baseline from writing a second entry.
        allow_file = keystore_repo / ".zeppelin-allow"
        allow_file.write_text(
            '[[allow]]\nrule_id = "binary-keystore"\nmatch = "schl\\\\xfcssel.jks"\n'
            'path = "elsewhere/"\nreason = "synthetic test"\n',
            encoding="utf-8",
        )
        written = allow_file.read_bytes()
        proc = _zeppelin("baseline", ".", "--reason", "synthetic test", cwd=keystore_repo, xdg=xdg)
        assert proc.returncode == 0, _stdout(proc, xdg)
        assert "(1 already covered in .zeppelin-allow)" in _stdout(proc, xdg)
        assert allow_file.read_bytes() == written

    def test_path_copied_from_the_report_suppresses(self, keystore_repo: Path, xdg: Path) -> None:
        _code, payload = _scan_json(keystore_repo, xdg, "--no-cache")
        reported = payload["findings"][0]["file_path"]
        (keystore_repo / ".zeppelin-allow").write_text(
            "[[allow]]\n"
            'rule_id = "binary-keystore"\n'
            f"path = {json.dumps(reported)}\n"
            'reason = "synthetic test"\n',
            encoding="utf-8",
        )
        code, payload = _scan_json(keystore_repo, xdg, "--no-cache")
        assert (code, payload["tlp_level"]) == (0, "green")

    def test_nfd_and_nfc_names_stay_distinct(self, tmp_path: Path, xdg: Path) -> None:
        repo = _repo(tmp_path)
        nfc = unicodedata.normalize("NFC", "caf\u00e9.jks")
        nfd = unicodedata.normalize("NFD", "caf\u00e9.jks")
        _make_file(repo, nfc.encode("utf-8"))
        _make_file(repo, nfd.encode("utf-8"))
        if len(os.listdir(repo)) != 4:
            pytest.skip("the file system normalises Unicode file names")
        _code, payload = _scan_json(repo, xdg, "--no-cache")
        assert sorted(f["file_path"] for f in payload["findings"]) == sorted([nfc, nfd])
        assert len({f["id"] for f in payload["findings"]}) == 2

        # An entry copied from the report for the NFD file covers only that file.
        (repo / ".zeppelin-allow").write_text(
            f'[[allow]]\nrule_id = "binary-keystore"\npath = "{nfd}"\nreason = "synthetic"\n',
            encoding="utf-8",
        )
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert code == 2
        assert [f["file_path"] for f in payload["findings"] if not f["allowed"]] == [nfc]

    def test_overlong_undecodable_name(self, tmp_path: Path, xdg: Path) -> None:
        repo = _repo(tmp_path)
        _make_file(repo, b"\xfc" * 251 + b".jks")  # 255 bytes, the usual NAME_MAX
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert code == 2
        assert [f["file_path"] for f in payload["findings"]] == ["\\xfc" * 251 + ".jks"]

        proc = _zeppelin("baseline", ".", "--reason", "synthetic", cwd=repo, xdg=xdg)
        _stdout(proc, xdg)
        code, payload = _scan_json(repo, xdg)
        assert (code, payload["tlp_level"]) == (0, "green")


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
def test_gitleaks_finding_in_undecodable_file_is_reported(tmp_path: Path, xdg: Path) -> None:
    """gitleaks reports ``conf\\ufffd.env``; the finding must not be dropped."""
    repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
    # Built at run time so the repository's own secret scan does not flag it.
    token = "ghp_" + "".join("q7Wz2Kx9Lm"[(i * 7) % 10] for i in range(36))
    _make_file(repo, b"conf\xe9.env", f'GITHUB_TOKEN = "{token}"\n'.encode())
    _make_file(repo, b"conf\xe8.env", b"NOTHING = here\n")

    code, payload = _scan_json(repo, xdg, "--no-cache")
    assert code == 2, payload
    found = [(f["plugin"], f["file_path"]) for f in payload["findings"]]
    assert found == [("gitleaks", "conf\\xe9.env")]


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
def test_gitleaks_secret_of_excluded_twin_is_flagged_on_the_in_scope_twin(
    tmp_path: Path, xdg: Path
) -> None:
    """Only the excluded file holds the secret: its in-scope twin gets a flagged finding, RED."""
    config = 'exclude_paths = ["conf\\\\xe9.env"]\n[plugins]\nenabled = ["gitleaks"]\n'
    repo = _repo(tmp_path, config)
    _make_file(repo, b"conf\xe9.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
    _make_file(repo, b"conf\xe8.env", b"NOTHING = here\n")
    code, payload = _scan_json(repo, xdg, "--no-cache")
    assert (code, payload["tlp_level"]) == (2, "red"), payload
    (finding,) = payload["findings"]
    assert (finding["file_path"], finding["line_number"]) == ("conf\\xe8.env", 1)
    assert finding["metadata"]["file_attribution"] == "ambiguous-file-name"
    assert finding["metadata"]["file_attribution_candidates"] == ["conf\\xe8.env"]
    assert "A file outside this scan" in finding["description"]

    proc = _zeppelin("scan", ".", "--non-interactive", "--no-cache", cwd=repo, xdg=xdg)
    assert _stdout(proc, xdg).count("[ambiguous-file]") == 1
    proc = _zeppelin("scan", ".", "--no-cache", cwd=repo, xdg=xdg)
    assert "[ambiguous-file]" in _stdout(proc, xdg)


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
def test_gitleaks_unconfirmable_secret_is_reported_for_each_twin_and_flagged(
    tmp_path: Path, xdg: Path
) -> None:
    """gitleaks decodes a base64 blob, so the raw bytes cannot confirm which twin it is in."""
    repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
    blob = base64.b64encode(f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
    _make_file(repo, b"conf\xe9.env", b"blob: " + blob + b"\n")
    _make_file(repo, b"conf\xe8.env", b"NOTHING = here\n")

    code, payload = _scan_json(repo, xdg, "--no-cache")
    assert code == 2
    findings = payload["findings"]
    assert sorted(f["file_path"] for f in findings) == ["conf\\xe8.env", "conf\\xe9.env"]
    for finding in findings:
        assert finding["metadata"]["file_attribution"] == "ambiguous-file-name"
        assert "could not be found in any of them" in finding["description"]

    proc = _zeppelin("scan", ".", "--non-interactive", "--no-cache", cwd=repo, xdg=xdg)
    assert _stdout(proc, xdg).count("[ambiguous-file]") == 2


def _git(repo: Path, *args: str) -> None:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Setup Alice",
        GIT_AUTHOR_EMAIL="setup.alice@example.invalid",
        GIT_COMMITTER_NAME="Setup Alice",
        GIT_COMMITTER_EMAIL="setup.alice@example.invalid",
    )
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


def _b64_token_lines() -> bytes:
    """The token base64-encoded on line 3: gitleaks decodes it, raw bytes cannot confirm it."""
    return b"# a\n# b\nblob: " + base64.b64encode(f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode()) + b"\n"


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
class TestExcludedTwinCannotSwallowAnInScopeSecret:
    """An out-of-scope twin holding the secret literally must not hide the in-scope finding.

    gitleaks reports the secret twice under the shared name: line 1 (the
    out-of-scope twin's literal copy) and line 3 (the in-scope file's encoded
    copy). Neither can be confirmed in the in-scope file, so both are reported
    against it, flagged.
    """

    def _assert_in_scope_flagged(self, code: int, payload: dict) -> None:
        assert (code, payload["tlp_level"]) == (2, "red"), payload
        found = sorted((f["file_path"], f["line_number"]) for f in payload["findings"])
        assert found == [("conf\\xe9.env", 1), ("conf\\xe9.env", 3)]
        for finding in payload["findings"]:
            assert finding["metadata"]["file_attribution"] == "ambiguous-file-name"
            assert finding["metadata"]["file_attribution_candidates"] == ["conf\\xe9.env"]

    def test_excluded_twin(self, tmp_path: Path, xdg: Path) -> None:
        config = 'exclude_paths = ["conf\\\\xe8.env"]\n[plugins]\nenabled = ["gitleaks"]\n'
        repo = _repo(tmp_path, config)
        _make_file(repo, b"conf\xe9.env", _b64_token_lines())
        _make_file(repo, b"conf\xe8.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        self._assert_in_scope_flagged(*_scan_json(repo, xdg, "--no-cache"))

    def test_unchanged_twin_in_a_diff_scan(self, tmp_path: Path, xdg: Path) -> None:
        repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
        _make_file(repo, b"conf\xe8.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        _git(repo, "init", "-q", "-b", "main", ".")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base: twin holds the token")
        _make_file(repo, b"conf\xe9.env", _b64_token_lines())
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "change: adds the encoded token")
        self._assert_in_scope_flagged(*_scan_json(repo, xdg, "--changed-since", "HEAD~1"))

    def test_clean_change_beside_an_unchanged_secret_twin_is_flagged(
        self, tmp_path: Path, xdg: Path
    ) -> None:
        # Diff mode, only the unchanged twin holds the secret: the changed,
        # clean twin gets the finding as a flagged guess, RED.
        repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
        _make_file(repo, b"conf\xe9.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        _make_file(repo, b"conf\xe8.env", b"NOTHING = here\n")
        _git(repo, "init", "-q", "-b", "main", ".")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        with open(os.path.join(os.fsencode(repo), b"conf\xe8.env"), "ab") as fh:
            fh.write(b"MORE = nothing\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "change: only the clean twin")
        code, payload = _scan_json(repo, xdg, "--changed-since", "HEAD~1")
        assert (code, payload["tlp_level"]) == (2, "red"), payload
        (finding,) = payload["findings"]
        assert (finding["file_path"], finding["line_number"]) == ("conf\\xe8.env", 1)
        assert finding["metadata"]["file_attribution"] == "ambiguous-file-name"
        assert "A file outside this scan" in finding["description"]

    def test_history_finding_beside_an_excluded_twin(self, tmp_path: Path, xdg: Path) -> None:
        config = (
            'scan_history = true\nexclude_paths = ["conf\\\\xe8.env"]\n'
            '[plugins]\nenabled = ["gitleaks"]\n'
        )
        repo = _repo(tmp_path, config)
        _make_file(repo, b"conf\xe9.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        _git(repo, "init", "-q", "-b", "main", ".")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "token in the in-scope file")
        with open(os.path.join(os.fsencode(repo), b"conf\xe9.env"), "wb") as fh:
            fh.write(b"NOTHING = here\n")
        _make_file(repo, b"conf\xe8.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "token removed; excluded twin holds it now")
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert code == 2, payload
        paths = {f["file_path"] for f in payload["findings"]}
        assert paths == {"conf\\xe9.env"}
        assert all(f["metadata"]["file_attribution"] for f in payload["findings"])


_TOKEN = "ghp_" + "".join("q7Wz2Kx9Lm"[(i * 7) % 10] for i in range(36))


def _synthetic_value() -> str:
    """Derived at run time: a synthetic value with enough entropy for gitleaks' generic rule."""
    digest = hashlib.sha256(b"exampleco synthetic value").digest()
    return base64.b32encode(digest).decode().lower()[:36]


def _b64_token_line() -> bytes:
    """The token base64-encoded on line 1 (gitleaks decodes it; raw bytes cannot confirm it)."""
    return b"blob: " + base64.b64encode(f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode()) + b"\n"


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
class TestTwinGitleaksDidNotReport:
    """gitleaks skipped the excluded twin, so its one report item is the in-scope file's.

    Zeppelin does not evaluate why gitleaks skipped a file (a symbolic link,
    a gitleaks configuration from a trusted layer): no file outside the scan
    ever takes a report item away.
    """

    def _assert_in_scope_flagged(self, repo: Path, xdg: Path, shown: str) -> None:
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert code == 2, payload
        found = [(f["file_path"], f["line_number"]) for f in payload["findings"]]
        assert found == [(shown, 1)]
        assert payload["findings"][0]["metadata"]["file_attribution"] == "ambiguous-file-name"

    def test_twin_line_carrying_the_inline_ignore_comment_is_still_reported(
        self, tmp_path: Path, xdg: Path
    ) -> None:
        # gitleaks no longer skips the excluded twin's line, so it reports the
        # secret twice under the shared name; both items land on the in-scope file.
        config = 'exclude_paths = ["conf\\\\xe8.env"]\n[plugins]\nenabled = ["gitleaks"]\n'
        repo = _repo(tmp_path, config)
        _make_file(repo, b"conf\xe9.env", _b64_token_line())
        muted = f'GITHUB_TOKEN = "{_TOKEN}"'.encode() + b"  # gitleaks:allow\n"
        _make_file(repo, b"conf\xe8.env", muted)
        self._assert_in_scope_flagged(repo, xdg, "conf\\xe9.env")

    def test_twin_is_a_symlink(self, tmp_path: Path, xdg: Path) -> None:
        config = (
            'exclude_paths = ["conf\\\\xe8.env", "vault/**"]\n[plugins]\nenabled = ["gitleaks"]\n'
        )
        repo = _repo(tmp_path, config)
        _make_file(repo, b"conf\xe9.env", _b64_token_line())
        (repo / "vault").mkdir()
        (repo / "vault" / "real.env").write_bytes(f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        os.symlink(b"vault/real.env", os.path.join(os.fsencode(repo), b"conf\xe8.env"))
        self._assert_in_scope_flagged(repo, xdg, "conf\\xe9.env")

    def test_twin_sits_behind_a_symlinked_directory(self, tmp_path: Path, xdg: Path) -> None:
        config = (
            'exclude_paths = ["d\\\\xe8", "d\\\\xe8/**", "vault/**"]\n'
            '[plugins]\nenabled = ["gitleaks"]\n'
        )
        repo = _repo(tmp_path, config)
        os.mkdir(os.path.join(os.fsencode(repo), b"d\xe9"))
        _make_file(repo / os.fsdecode(b"d\xe9"), b"app.env", _b64_token_line())
        (repo / "vault").mkdir()
        (repo / "vault" / "app.env").write_bytes(f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        os.symlink(b"vault", os.path.join(os.fsencode(repo), b"d\xe8"))
        self._assert_in_scope_flagged(repo, xdg, "d\\xe9/app.env")

    def test_twin_muted_by_a_gitleaks_configuration_allow_list(
        self, tmp_path: Path, xdg: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = 'exclude_paths = ["conf\\\\xe8.env"]\n[plugins]\nenabled = ["gitleaks"]\n'
        repo = _repo(tmp_path, config)
        rules = tmp_path / "org-gitleaks.toml"
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", f"--config '{rules}'")
        rules.write_text(
            "[extend]\nuseDefault = true\n\n"
            '[allowlist]\nregexTarget = "line"\nregexes = ["^GITHUB_TOKEN"]\n',
            encoding="utf-8",
        )
        _make_file(repo, b"conf\xe9.env", _b64_token_line())
        _make_file(repo, b"conf\xe8.env", f'GITHUB_TOKEN = "{_TOKEN}"\n'.encode())
        self._assert_in_scope_flagged(repo, xdg, "conf\\xe9.env")

    def test_value_on_the_line_after_its_key_beside_a_muted_twin(
        self, tmp_path: Path, xdg: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The excluded twin holds the value as written on line 1, muted by a
        # trusted gitleaks configuration. The in-scope file holds the key
        # on line 1 and the value on line 2; gitleaks reports it on line 1,
        # the muted twin's line. The in-scope file holds the value, so the
        # finding is its own, unflagged.
        config = 'exclude_paths = ["conf\\\\xe8.env"]\n[plugins]\nenabled = ["gitleaks"]\n'
        repo = _repo(tmp_path, config)
        rules = tmp_path / "org-gitleaks.toml"
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", f"--config '{rules}'")
        rules.write_text(
            "[extend]\nuseDefault = true\n\n"
            '[allowlist]\nregexTarget = "line"\nregexes = ["^MUTED_KEY"]\n',
            encoding="utf-8",
        )
        value = _synthetic_value()
        _make_file(repo, b"conf\xe9.env", b"api_key =\n  " + f'"{value}"\n'.encode())
        _make_file(repo, b"conf\xe8.env", f'MUTED_KEY = "{value}"\n'.encode())
        code, payload = _scan_json(repo, xdg, "--no-cache")
        assert (code, payload["tlp_level"]) == (2, "red"), payload
        found = [(f["file_path"], f["line_number"]) for f in payload["findings"]]
        assert found == [("conf\\xe9.env", 1)]
        assert "file_attribution" not in payload["findings"][0]["metadata"]


@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the gitleaks binary")
def test_gitleaks_value_on_the_line_after_the_key_is_reported(tmp_path: Path, xdg: Path) -> None:
    """gitleaks reports the key's line; the value on the next line still pins the file."""
    repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
    value = _synthetic_value()
    _make_file(repo, b"conf\xe9.env", b"api_key =\n  " + f'"{value}"\n'.encode())
    _make_file(repo, b"conf\xe8.env", b"NOTHING = here\n")

    code, payload = _scan_json(repo, xdg, "--no-cache")
    assert code == 2, payload
    found = [(f["file_path"], f["line_number"]) for f in payload["findings"]]
    assert found == [("conf\\xe9.env", 1)]
    assert "file_attribution" not in payload["findings"][0]["metadata"]


# ---------------------------------------------------------------------------
# Reports print a projection of metadata and description (zeppelin.redaction)
# ---------------------------------------------------------------------------

_AMBIGUITY_NOTE = "could not be found in any of them that this scan covers"


def _stand_in_gitleaks(directory: Path, items: list[dict]) -> Path:
    """An executable that answers like gitleaks and writes *items* as its report.

    The tests below are about what Zeppelin does with a report, so they must
    run where the gitleaks binary is not installed too.
    """
    report = directory / "stand-in-report.json"
    report.write_text(json.dumps(items), encoding="utf-8")
    script = directory / "stand-in-gitleaks.py"
    script.write_text(
        "import shutil, sys\n"
        "args = sys.argv[1:]\n"
        "if 'detect' not in args:\n"
        "    print('stand-in')\n"
        "    raise SystemExit(0)\n"
        f"shutil.copyfile({str(report)!r}, args[args.index('--report-path') + 1])\n"
        "raise SystemExit(1)\n",
        encoding="utf-8",
    )
    binary = directory / "stand-in-gitleaks"
    binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
    binary.chmod(0o755)
    return binary


def _report_item(file: str, line: int = 1, **fields: object) -> dict:
    return {
        "RuleID": "github-pat",
        "File": file,
        "StartLine": line,
        "Secret": _TOKEN,
        "Description": "Synthetic token rule.",
        "Entropy": 3.6,
        "Fingerprint": f"{file}:github-pat:{line}",
        **fields,
    }


class TestReportProjectionAndPrintableNames:
    r"""Two rules meet in every report: names are printed in their printable
    spelling, and ``metadata`` / ``description`` are printed as a projection
    in which a key the plugin does not declare public reads ``[redacted]``.

    A finding gitleaks reported under a name two files share is flagged in
    exactly those two fields, so the flag must come through the projection:
    the two attribution keys by name, the candidate names as the reports
    spell them, the note in the description, and no ``[redacted`` marker.
    """

    @pytest.fixture
    def twins(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """Two in-scope files gitleaks cannot tell apart; neither holds the token literally."""
        binary = _stand_in_gitleaks(tmp_path, [_report_item("conf�.env")])
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_BINARY", str(binary))
        repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
        _make_file(repo, b"conf\xe9.env", b"NOTHING = here\n")
        _make_file(repo, b"conf\xe8.env", b"NOTHING = there\n")
        return repo

    def test_json_prints_both_attribution_keys(self, twins: Path, xdg: Path) -> None:
        proc = _zeppelin("scan", ".", "--no-cache", "--format", "json", cwd=twins, xdg=xdg)
        out = _stdout(proc, xdg)
        assert proc.returncode == 2, out
        assert "[redacted" not in out
        findings = sorted(json.loads(out)["findings"], key=lambda f: f["file_path"])
        assert [f["file_path"] for f in findings] == ["conf\\xe8.env", "conf\\xe9.env"]
        for finding in findings:
            assert finding["metadata"] == {
                "gitleaks_rule": "github-pat",
                "entropy": 3.6,
                "fingerprint": "conf�.env:github-pat:1",
                "file_attribution": "ambiguous-file-name",
                "file_attribution_candidates": ["conf\\xe8.env", "conf\\xe9.env"],
            }
            assert finding["description"].startswith("Synthetic token rule. [gitleaks reported")
            assert _AMBIGUITY_NOTE in finding["description"]
            assert finding["match_redacted"] == "*" * 40

    def test_sarif_keeps_the_note_and_the_printable_name(self, twins: Path, xdg: Path) -> None:
        proc = _zeppelin("scan", ".", "--no-cache", "--format", "sarif", cwd=twins, xdg=xdg)
        out = _stdout(proc, xdg)
        assert "[redacted" not in out
        (run,) = json.loads(out)["runs"]
        locations = [r["locations"][0]["physicalLocation"] for r in run["results"]]
        uris = sorted(location["artifactLocation"]["uri"] for location in locations)
        assert uris == ["conf\\xe8.env", "conf\\xe9.env"]
        assert all(_AMBIGUITY_NOTE in r["message"]["text"] for r in run["results"])
        assert _TOKEN not in out

    @pytest.mark.parametrize("extra", [("--non-interactive",), ()], ids=["plain", "terminal"])
    def test_terminal_output_keeps_the_tag(
        self, twins: Path, xdg: Path, extra: tuple[str, ...]
    ) -> None:
        proc = _zeppelin("scan", ".", "--no-cache", *extra, cwd=twins, xdg=xdg)
        out = _stdout(proc, xdg)
        assert out.count("[ambiguous-file]") == 2
        assert "conf\\xe8.env:1" in out and "conf\\xe9.env:1" in out
        assert "[redacted" not in out

    def test_wrong_typed_item_fails_the_scan_beside_a_lossy_named_item(
        self, tmp_path: Path, xdg: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wrong-typed item fails the scan even when a well-typed, lossily
        named item beside it would map to a file.

        The first item has a list where the secret belongs: the scan exits 255
        with an error that carries nothing of it.
        """
        marker = "Zq8" + "WrongTyped" + "SynthMarker"
        binary = _stand_in_gitleaks(
            tmp_path,
            [
                _report_item("conf�.env", Secret=[marker], Match=marker),
                _report_item("conf�.env", line=2),
            ],
        )
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_BINARY", str(binary))
        repo = _repo(tmp_path, '[plugins]\nenabled = ["gitleaks"]\n')
        _make_file(repo, b"conf\xe9.env", f'A = 1\nGITHUB_TOKEN = "{_TOKEN}"\n'.encode())

        proc = _zeppelin("scan", ".", "--no-cache", "--format", "json", cwd=repo, xdg=xdg)
        errors = proc.stderr.decode("utf-8")
        assert proc.returncode == 255, errors
        assert "gitleaks report item at index 0 could not be converted" in errors
        assert "Secret=list" in errors
        assert marker not in proc.stdout.decode("utf-8") + errors

    def test_credentialed_url_in_an_undecodable_file(self, tmp_path: Path, xdg: Path) -> None:
        """The credential finding carries no host, under the printable file name."""
        password = "Zq8" + "Undecodable" + "SynthPw3x"
        host = "db-01.corp.exampleco.internal"
        repo = _repo(tmp_path)
        line = f"DATABASE_URL=postgres://svc_app:{password}@{host}:5432/app\n"
        _make_file(repo, b"datenbank\xfc.env", line.encode())

        for args in (("--format", "json"), ("--format", "sarif"), ("--non-interactive",), ()):
            proc = _zeppelin("scan", ".", "--no-cache", *args, cwd=repo, xdg=xdg)
            out = _stdout(proc, xdg)
            assert proc.returncode == 2, out
            assert password not in out + proc.stderr.decode("utf-8")
            assert "[redacted" not in out
            assert "datenbank\\xfc.env" in out or "datenbank\\\\xfc.env" in out  # JSON doubles "\"

        _code, payload = _scan_json(repo, xdg, "--no-cache")
        by_rule = {f["rule_id"]: f for f in payload["findings"]}
        assert {"connection-string", "connection-string-host"} <= set(by_rule)
        assert {f["file_path"] for f in payload["findings"]} == {"datenbank\\xfc.env"}
        host_keys = {"hostname", "host", "host_class", "registry", "source_url"}
        for finding in payload["findings"]:
            if finding["category"] == "secret":
                assert not host_keys & set(finding["metadata"]), finding
                assert "exampleco" not in json.dumps(finding)
        assert by_rule["connection-string"]["metadata"]["scheme"] == "postgres"
        assert by_rule["connection-string-host"]["category"] == "infrastructure"
        assert by_rule["connection-string-host"]["metadata"]["host_class"] == "internal"


class TestEveryCommandWritesValidUtf8:
    """Every CLI command that prints paths, on a tree with undecodable names.

    ``d\\xe9cor/`` holds a keystore finding and an allow file with a stale
    entry; ``b\\xe8d/`` holds an allow file that does not parse, so its path
    is printed in a warning. stdout and stderr must decode as strict UTF-8 and
    spell every such name the one printable way.
    """

    @pytest.fixture
    def tree(self, tmp_path: Path) -> Path:
        repo = _repo(tmp_path)
        _require_bytes_names()
        try:
            os.mkdir(os.path.join(os.fsencode(repo), b"d\xe9cor"))
            os.mkdir(os.path.join(os.fsencode(repo), b"b\xe8d"))
        except OSError as exc:
            pytest.skip(f"the file system refuses undecodable directory names: {exc}")
        decor = repo / os.fsdecode(b"d\xe9cor")
        _make_file(decor, KEYSTORE_BYTES)
        _make_file(
            decor,
            b".zeppelin-allow",
            b'[[allow]]\nrule_id = "binary-keystore"\n'
            b'match = "retired.jks"\nreason = "synthetic"\n',
        )
        _make_file(repo / os.fsdecode(b"b\xe8d"), b".zeppelin-allow", b"[[allow]\n")
        return repo

    @pytest.mark.parametrize(
        "args",
        [
            ("scan", ".", "--no-cache"),
            ("scan", ".", "--no-cache", "--non-interactive", "-v"),
            ("scan", ".", "--no-cache", "--format", "json"),
            ("scan", ".", "--no-cache", "--format", "sarif"),
            ("scan", ".", "--no-cache", "--format", "result-json"),
        ],
        ids=["terminal", "plain-verbose", "json", "sarif", "result-json"],
    )
    def test_scan(self, tree: Path, xdg: Path, args: tuple[str, ...]) -> None:
        proc = _zeppelin(*args, cwd=tree, xdg=xdg)
        out = _stdout(proc, xdg)
        assert proc.returncode == 2
        assert "b\\xe8d/.zeppelin-allow" in proc.stderr.decode("utf-8")
        if "result-json" not in args:  # the summary payload carries no paths
            shown = "d\\xe9cor/" + KEYSTORE_SHOWN
            assert shown in out or json.dumps(shown)[1:-1] in out  # JSON doubles "\\"

    def test_baseline(self, tree: Path, xdg: Path) -> None:
        proc = _zeppelin("baseline", ".", "--reason", "synthetic", cwd=tree, xdg=xdg)
        assert "d\\xe9cor/" + KEYSTORE_SHOWN in _stdout(proc, xdg)
        assert "b\\xe8d/.zeppelin-allow" in proc.stderr.decode("utf-8")

    def test_clean(self, tree: Path, xdg: Path) -> None:
        proc = _zeppelin("clean", ".", "--dry-run", cwd=tree, xdg=xdg)
        out = _stdout(proc, xdg)
        assert proc.returncode == 0, out
        assert "in d\\xe9cor/.zeppelin-allow (entry 1)" in out
        assert "b\\xe8d/.zeppelin-allow" in out


class TestSurrogateInsideAValue:
    """A JSON or YAML ``\\ud83d`` escape decodes to a lone surrogate inside a match.

    Not a file name at all, but the same mechanism: before undecodable names
    were supported, ``Finding.id`` crashed the whole scan on it.
    """

    @pytest.fixture
    def repo(self, tmp_path: Path) -> Path:
        repo = _repo(tmp_path, '[plugins]\nenabled = ["structured_pii"]\n')
        (repo / "people.json").write_text(
            '{"customer": {"full_name": "Klaus \\ud83d Mueller"}}\n', encoding="utf-8"
        )
        (repo / "people.yaml").write_text(
            'customer:\n  full_name: "Klaus \\ud83d Mueller"\n', encoding="utf-8"
        )
        return repo

    @pytest.mark.parametrize(
        "args",
        [
            ("--non-interactive",),
            (),
            ("--format", "json"),
            ("--format", "sarif"),
            ("--format", "result-json"),
        ],
        ids=["plain", "terminal", "json", "sarif", "result-json"],
    )
    def test_scan_in_each_format(self, repo: Path, xdg: Path, args: tuple[str, ...]) -> None:
        proc = _zeppelin("scan", ".", "--no-cache", *args, cwd=repo, xdg=xdg)
        _stdout(proc, xdg)
        assert proc.returncode == 1  # AMBER: two names

    def test_cache_and_baseline(self, repo: Path, xdg: Path) -> None:
        code, first = _scan_json(repo, xdg)
        assert code == 1 and len(first["findings"]) == 2
        (repo / ".zeppelin-cache.json").read_bytes().decode("utf-8")  # strict
        code, second = _scan_json(repo, xdg)
        assert (code, second["findings"]) == (1, first["findings"])

        proc = _zeppelin("baseline", ".", "--reason", "synthetic", cwd=repo, xdg=xdg)
        _stdout(proc, xdg)
        entries = tomllib.loads((repo / ".zeppelin-allow").read_bytes().decode("utf-8"))["allow"]
        assert {e["match"] for e in entries} == {"Klaus \\ud83d Mueller"}
        code, payload = _scan_json(repo, xdg)
        assert (code, payload["tlp_level"]) == (0, "green")
