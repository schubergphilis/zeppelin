"""A file with one of Zeppelin's own names is left out of a scan only when it
is what its name says.

Specs: pipeline-scanning/zeppelin-named-files, pipeline-allow-list/
allow-file-recognition, pipeline-cache/cache-file-excluded.

Every credential here is synthetic.
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import ClassVar

import pytest
from click.testing import CliRunner

from zeppelin.allow_entries import load_allow_entries_with_errors, read_existing_keys
from zeppelin.allowlist import (
    ALLOW_NOT_AN_ARRAY,
    apply_allow_list,
    is_allow_file,
    parse_allow_file,
    read_allow_file,
)
from zeppelin.cache import (
    _CACHE_VERSION,
    CACHE_FILENAME,
    ScanCache,
    cache_file_problem,
    compute_config_hash,
    is_cache_file,
    parse_cache_file,
)
from zeppelin.cli import main
from zeppelin.config import ZeppelinConfig
from zeppelin.models import Category, Finding, Severity
from zeppelin.plugins.base import registry
from zeppelin.scanner import DEFAULT_EXCLUDES, Scanner

ALLOW = ".zeppelin-allow"
REPO_ROOT = Path(__file__).resolve().parent.parent

_PASSWORD = "S3cr3t-Pa55w0rd-Synthetic"
_TOKEN = "tok-9f8e7d6c5b4a39281706f5e4d3c2b1a0"
_CREDENTIALS = f'db_password = "{_PASSWORD}"\napi_token = "{_TOKEN}"\n'
_CREDENTIALS_JSON = json.dumps({"db_password": _PASSWORD, "api_token": _TOKEN}) + "\n"
_DEEP = "[" * 200_000

_ENTRY = '[[allow]]\nrule_id = "hardcoded-secret"\nmatch = \'{match}\'\nreason = "Test fixture"\n'
_APP_LINE = f'db_password = "{_PASSWORD}"'
_REAL_ALLOW = "# accepted for the test suite\n" + _ENTRY.format(match=_APP_LINE)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs the git binary")


def _write(root: Path, name: str, content: str | bytes) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def _config(**kwargs) -> ZeppelinConfig:
    return ZeppelinConfig(plugins_enabled=["secrets_regex"], **kwargs)


def _scan(root: Path, *, cache_mode: str = "off", **kwargs):
    return Scanner(_config(**kwargs), cache_mode=cache_mode).scan(root)


def _paths(result) -> set[str]:
    return {f.file_path for f in result.findings if not f.allowed}


def _signature(result, path: str) -> list[tuple[str, str, int | None]]:
    return sorted(
        (f.rule_id, f.match, f.line_number) for f in result.findings if f.file_path == path
    )


class _ScanSetRecorder:
    """Records the file set a scan hands to its plugins and finds nothing."""

    name = "own_files_recorder"
    version = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.CUSTOM]
    supports_cache = False
    seen: ClassVar[list[list[Path]]] = []

    @classmethod
    def config_schema(cls):
        return []

    def configure(self, config):
        pass

    def scan(self, context):
        type(self).seen.append(list(context.files))
        return []


@pytest.fixture
def scan_set():
    _ScanSetRecorder.seen = []
    registry.register(_ScanSetRecorder, default_enabled=False)
    try:
        yield _ScanSetRecorder.seen
    finally:
        registry._plugins.pop(_ScanSetRecorder.name, None)


def _recorded(root: Path, scan_set, **scan_kwargs) -> list[Path]:
    config_kwargs = scan_kwargs.pop("config", {})
    config = ZeppelinConfig(plugins_enabled=[_ScanSetRecorder.name], **config_kwargs)
    Scanner(config, cache_mode="off").scan(root, **scan_kwargs)
    return scan_set[-1]


# ---------------------------------------------------------------------------
# What an allow file is
# ---------------------------------------------------------------------------


class TestAllowFileDefinition:
    """SPEC pipeline-allow-list/allow-file-recognition — rule "what is an allow file"."""

    @pytest.mark.parametrize(
        ("content", "entries"),
        [
            (b"", 0),
            (b"   \n\n", 0),
            (b"# [[allow]]\n# rule_id = 'bsn'\n", 0),
            (b"allow = []\n", 0),
            (b"allow = [{rule_id = 'bsn', match = '123456782', reason = 'Test fixture'}]\n", 1),
            (_REAL_ALLOW.encode(), 1),
            (b"[[allow]]\nrule_id = 'bsn'\nmach = '123456782'\nreason = 'typo'\n", 1),
            (b"allow = [1, 'not a table']\n", 2),
            (b"[[allow]]\nrule_id = 'bsn'\n[allow.owner]\nname = 'Exampleco'\n", 1),
        ],
        ids=[
            "empty",
            "whitespace",
            "comments-only",
            "empty-array",
            "inline-array",
            "valid-entry",
            "invalid-entry",
            "non-table-members",
            "table-inside-an-entry",
        ],
    )
    def test_allow_files(self, content, entries):
        raw, problem = parse_allow_file(content)

        assert problem is None
        assert len(raw) == entries
        assert is_allow_file(content)

    @pytest.mark.parametrize(
        ("content", "reason"),
        [
            (_CREDENTIALS.encode(), "2 top-level keys other than 'allow'"),
            (b"title = 'accepted'\n" + _REAL_ALLOW.encode(), "1 top-level key other than 'allow'"),
            (_REAL_ALLOW.encode() + b"\n[settings]\nowner = 'Exampleco'\n", "1 top-level key"),
            (b"Allow = []\n", "1 top-level key other than 'allow'"),
            (b"[allow]\nrule_id = 'bsn'\n", ALLOW_NOT_AN_ARRAY),
            (b"allow = 'bsn'\n", ALLOW_NOT_AN_ARRAY),
            (b"db_password = unquoted value\n", "invalid TOML at line 1, column"),
            (b"\xff\xfe\x00binary", "not UTF-8 text"),
            (f"x = {_DEEP}".encode(), "invalid TOML"),
        ],
        ids=[
            "credentials",
            "key-before-entries",
            "table-after-entries",
            "wrong-case",
            "allow-table",
            "allow-scalar",
            "invalid-toml",
            "not-utf8",
            "nested-too-deep",
        ],
    )
    def test_not_allow_files(self, content, reason):
        raw, problem = parse_allow_file(content)

        assert raw is None
        assert reason in problem
        assert not is_allow_file(content)

    def test_reason_counts_other_keys_and_shows_none(self):
        """A key can be a credential, and masked output shows no character of one."""
        _, two = parse_allow_file(_CREDENTIALS.encode())
        _, five = parse_allow_file("".join(f"key_number_{n} = {n}\n" for n in range(5)).encode())
        _, hostile = parse_allow_file(b'"\\u0430\\u001bllow" = 1\n')

        assert (
            two
            == "2 top-level keys other than 'allow'; an allow file holds only [[allow]] entries"
        )
        assert five.startswith("5 top-level keys other than 'allow';")
        assert hostile == (
            "1 top-level key other than 'allow'; an allow file holds only [[allow]] entries"
        )

    def test_key_that_is_a_secret_is_not_repeated(self):
        """A file that is not an allow file is arbitrary content: a key can be a token."""
        token = "ghp_" + hashlib.sha256(b"key").hexdigest()[:36]

        _, as_key = parse_allow_file(f'"{token}" = "deploy-bot"\n'.encode())
        _, as_table = parse_allow_file(f"[{token}]\n[{token}]\n".encode())

        assert "ghp_" not in as_key
        assert "*" not in as_key
        assert as_table.startswith("invalid TOML at line 2, column ")
        assert token not in as_table

    def test_a_directory_is_not_read_as_a_file(self, tmp_path):
        (tmp_path / ALLOW).mkdir()

        raw, problem = read_allow_file(tmp_path / ALLOW)

        assert raw is None
        assert problem.startswith("cannot be read: ")

    def test_this_repository_s_allow_file_is_an_allow_file(self):
        raw, problem = read_allow_file(REPO_ROOT / ALLOW)

        assert problem is None
        assert len(raw) > 100


# ---------------------------------------------------------------------------
# Allow-named files in a scan
# ---------------------------------------------------------------------------


class TestAllowNamedFileIsScanned:
    """SPEC pipeline-scanning/zeppelin-named-files — a file that is not an allow file."""

    def test_valid_toml_that_is_not_an_allow_file_is_scanned_like_any_file(self, tmp_path):
        """Scenario: valid TOML that is not an allow file is scanned."""
        _write(tmp_path, f"sub/{ALLOW}", _CREDENTIALS)
        _write(tmp_path, "sub/creds.toml", _CREDENTIALS)

        result = _scan(tmp_path)

        assert _signature(result, "sub/creds.toml")
        assert _signature(result, f"sub/{ALLOW}") == _signature(result, "sub/creds.toml")
        assert result.tlp_level.value == "red"

    def test_malformed_allow_file_is_scanned(self, tmp_path):
        """Scenario: malformed allow file is scanned."""
        allow_file = _write(tmp_path, f"sub/{ALLOW}", f"{_APP_LINE}\nnot toml at all =\n")

        result = _scan(tmp_path)

        assert _paths(result) == {f"sub/{ALLOW}"}
        [(path, reason)] = result.allow_errors
        assert path == allow_file
        assert reason.startswith("invalid TOML at line 2, column ")

    def test_root_file_that_is_not_an_allow_file_is_scanned(self, tmp_path):
        _write(tmp_path, ALLOW, _CREDENTIALS)

        assert _paths(_scan(tmp_path)) == {ALLOW}

    def test_a_top_level_key_stops_the_entries_and_the_file_is_scanned(self, tmp_path):
        """SPEC directory-scoped-files — a top-level key other than allow stops the file."""
        allow_file = _write(tmp_path, ALLOW, 'title = "accepted findings"\n' + _REAL_ALLOW)
        _write(tmp_path, "app.toml", _APP_LINE + "\n")

        result = _scan(tmp_path)

        assert _paths(result) == {"app.toml", ALLOW}
        [(path, reason)] = result.allow_errors
        assert path == allow_file
        assert reason.startswith("1 top-level key other than 'allow';")

    def test_allow_table_is_reported_and_scanned(self, tmp_path):
        _write(tmp_path, ALLOW, f"[allow]\nrule_id = \"x\"\nmatch = '{_APP_LINE}'\n")

        result = _scan(tmp_path)

        assert _paths(result) == {ALLOW}
        assert [reason for _, reason in result.allow_errors] == [ALLOW_NOT_AN_ARRAY]

    def test_binary_file_with_the_name_reaches_the_plugins(self, tmp_path, scan_set):
        _write(tmp_path, f"sub/{ALLOW}", b"\x00\x01\xff\xfe")

        assert _recorded(tmp_path, scan_set) == [Path(f"sub/{ALLOW}")]

    def test_content_nested_too_deep_does_not_stop_the_scan(self, tmp_path, scan_set):
        """Scenario: content nested too deep to parse is not an allow file."""
        _write(tmp_path, f"sub/{ALLOW}", f"x = {_DEEP}")
        config = ZeppelinConfig(plugins_enabled=[_ScanSetRecorder.name])

        result = Scanner(config, cache_mode="off").scan(tmp_path)

        assert scan_set[-1] == [Path(f"sub/{ALLOW}")]
        assert [reason for _, reason in result.allow_errors] == ["invalid TOML"]
        assert result.tlp_level.value == "green"


class TestAllowFileIsNotScanned:
    """SPEC allow-file-recognition — an allow file is trusted content."""

    def test_real_allow_files_are_left_out_and_their_entries_apply(self, tmp_path, scan_set):
        """Scenario: allow file is not scanned."""
        _write(tmp_path, ALLOW, _REAL_ALLOW + f"# rotated: {_TOKEN}\n")
        _write(tmp_path, f"sub/{ALLOW}", _ENTRY.format(match=f'api_token = "{_TOKEN}"'))
        _write(tmp_path, "app.toml", _APP_LINE + "\n")

        assert _recorded(tmp_path, scan_set) == [Path("app.toml")]

        result = _scan(tmp_path)
        assert result.allow_errors == []
        assert [(f.file_path, f.allowed) for f in result.findings] == [("app.toml", True)]

    @pytest.mark.parametrize("content", ["", "# nothing accepted yet\n", "allow = []\n"])
    def test_a_file_with_no_entries_is_an_allow_file(self, tmp_path, scan_set, content):
        """Scenario: a file with no entries is an allow file."""
        _write(tmp_path, ALLOW, content)
        _write(tmp_path, "app.py", "x = 1\n")

        assert _recorded(tmp_path, scan_set) == [Path("app.py")]
        assert _scan(tmp_path).allow_errors == []

    def test_an_invalid_entry_does_not_make_the_file_something_else(
        self, tmp_path, scan_set, caplog
    ):
        """Scenario: an invalid entry does not make the file something else."""
        _write(
            tmp_path,
            ALLOW,
            f'[[allow]]\nrule_id = "bsn"\nmach = "{_TOKEN}"\nreason = "typo"\n\n' + _REAL_ALLOW,
        )
        _write(tmp_path, "app.toml", _APP_LINE + "\n")

        assert _recorded(tmp_path, scan_set) == [Path("app.toml")]

        caplog.clear()
        with caplog.at_level(logging.WARNING):
            result = _scan(tmp_path)
        assert result.allow_errors == []
        assert [f.allowed for f in result.findings] == [True]
        warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
        assert len(warnings) == 1
        assert "allow entry 1 for 'bsn'" in warnings[0]
        assert "not a Zeppelin allow file" not in warnings[0]

    def test_this_repository_s_allow_file_is_left_out(self, scan_set):
        """A normal repository gets no new finding and no new warning."""
        config = ZeppelinConfig(plugins_enabled=[_ScanSetRecorder.name])
        scanner = Scanner(config, cache_mode="off")

        files = scanner._without_own_files(REPO_ROOT, [], [Path(ALLOW), Path("pyproject.toml")])

        assert files == [Path("pyproject.toml")]


class TestWhereTheRuleApplies:
    """SPEC zeppelin-named-files — rule "where the rule applies"."""

    def test_default_exclude_globs_do_not_name_the_files(self):
        """SPEC file-discovery — the default patterns name neither file."""
        assert not [p for p in DEFAULT_EXCLUDES if "zeppelin" in p]

    def test_diff_scan_applies_the_rule(self, tmp_path, scan_set):
        """Scenario: diff scan applies the rule."""
        _write(tmp_path, ALLOW, _REAL_ALLOW)
        _write(tmp_path, f"sub/{ALLOW}", _CREDENTIALS)
        _write(tmp_path, f"sub/{CACHE_FILENAME}", _CREDENTIALS_JSON)

        changed = [Path(ALLOW), Path(f"sub/{ALLOW}"), Path(f"sub/{CACHE_FILENAME}")]

        assert _recorded(tmp_path, scan_set, changed_files=changed) == [
            Path(f"sub/{ALLOW}"),
            Path(f"sub/{CACHE_FILENAME}"),
        ]

    def test_walked_directory_target_applies_the_rule(self, tmp_path, scan_set):
        _write(tmp_path, f"real/{ALLOW}", _REAL_ALLOW)
        _write(tmp_path, f"fake/{ALLOW}", _CREDENTIALS)

        files = _recorded(tmp_path, scan_set, targets=[tmp_path / "real", tmp_path / "fake"])

        assert files == [Path(f"fake/{ALLOW}")]

    def test_a_named_file_is_scanned_whatever_it_holds(self, tmp_path, scan_set):
        """Scenario: named file is scanned whatever it holds."""
        _write(tmp_path, ALLOW, _REAL_ALLOW)
        _write(tmp_path, "app.py", "x = 1\n")

        as_target = _recorded(tmp_path, scan_set, targets=[tmp_path / ALLOW])
        as_root = _recorded(tmp_path / ALLOW, scan_set, project_root=tmp_path)

        assert as_target == [Path(ALLOW)]
        assert as_root == [Path(ALLOW)]

    def test_named_real_allow_file_survives_a_named_parent_directory(self, tmp_path, scan_set):
        _write(tmp_path, f"sub/{ALLOW}", _REAL_ALLOW)

        files = _recorded(tmp_path, scan_set, targets=[tmp_path / "sub", tmp_path / "sub" / ALLOW])

        assert files == [Path(f"sub/{ALLOW}")]

    def test_default_excludes_off_scans_real_files_too(self, tmp_path, scan_set):
        """Scenario: default excludes off scans every such file."""
        _write(tmp_path, ALLOW, _REAL_ALLOW)

        files = _recorded(tmp_path, scan_set, config={"use_default_excludes": False})

        assert files == [Path(ALLOW)]
        result = _scan(tmp_path, use_default_excludes=False)
        assert {f.file_path for f in result.findings} == {ALLOW}

    def test_a_configured_exclude_pattern_still_excludes_by_name(self, tmp_path, scan_set):
        _write(tmp_path, f"sub/{ALLOW}", _CREDENTIALS)
        _write(tmp_path, "app.py", "x = 1\n")

        files = _recorded(tmp_path, scan_set, config={"exclude_paths": [f"**/{ALLOW}"]})

        assert files == [Path("app.py")]

    def test_symlink_and_directory_with_the_name(self, tmp_path, scan_set):
        _write(tmp_path, "secrets.toml", _CREDENTIALS)
        (tmp_path / "linked").mkdir()
        (tmp_path / "linked" / ALLOW).symlink_to(tmp_path / "secrets.toml")
        _write(tmp_path, f"dir/{ALLOW}/inside.toml", _CREDENTIALS)
        _write(tmp_path, f"dir2/{CACHE_FILENAME}/inside.toml", _CREDENTIALS)

        assert _recorded(tmp_path, scan_set) == [
            Path(f"dir/{ALLOW}/inside.toml"),
            Path(f"dir2/{CACHE_FILENAME}/inside.toml"),
            Path("secrets.toml"),
        ]

    def test_zeppelin_toml_is_scanned_in_any_directory(self, tmp_path):
        """Scenario: zeppelin.toml is scanned in any directory."""
        comment = f"# {_APP_LINE}\n"
        _write(tmp_path, ".zeppelin.toml", comment)
        _write(tmp_path, "sub/.zeppelin.toml", comment)

        result = Scanner(ZeppelinConfig(plugins_enabled=["secrets_regex"]), cache_mode="off").scan(
            tmp_path
        )

        assert _paths(result) == {".zeppelin.toml", "sub/.zeppelin.toml"}


class TestNoStaleCachedResult:
    """SPEC zeppelin-named-files — rule "no stale cached result"."""

    def test_allow_named_file_flips_in_and_out_of_the_scan(self, tmp_path):
        """Scenario: file that stops being an allow file is scanned on the next run."""
        allow_file = _write(tmp_path, f"sub/{ALLOW}", _REAL_ALLOW)

        assert _paths(_scan(tmp_path, cache_mode="auto")) == set()

        allow_file.write_text(_CREDENTIALS)
        assert _paths(_scan(tmp_path, cache_mode="auto")) == {f"sub/{ALLOW}"}
        assert _paths(_scan(tmp_path, cache_mode="auto")) == {f"sub/{ALLOW}"}

        allow_file.write_text(_REAL_ALLOW)
        result = _scan(tmp_path, cache_mode="auto")
        assert result.findings == []
        assert result.allow_errors == []

    def test_cache_named_file_flips_in_and_out_of_the_scan(self, tmp_path):
        cache_path = _write(tmp_path, CACHE_FILENAME, _CREDENTIALS_JSON)

        assert _paths(_scan(tmp_path, cache_mode="read-only")) == {CACHE_FILENAME}

        cache_path.write_bytes(_cache_bytes({}))
        assert _scan(tmp_path, cache_mode="read-only").findings == []

        cache_path.write_text(_CREDENTIALS_JSON)
        assert _paths(_scan(tmp_path, cache_mode="read-only")) == {CACHE_FILENAME}


# ---------------------------------------------------------------------------
# Loaders use the same definition
# ---------------------------------------------------------------------------


def _finding(match: str = _APP_LINE, file_path: str = "app.toml") -> Finding:
    return Finding(
        rule_id="hardcoded-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=0.9,
        file_path=file_path,
        line_number=1,
        match=match,
        description="Hardcoded secret",
        plugin="secrets_regex",
    )


class TestLoadersUseTheSameDefinition:
    """SPEC allow-file-recognition — rule "a file that is not an allow file"."""

    _STRAY = "version = 1\n" + _REAL_ALLOW

    def test_org_allow_file_with_another_key_is_not_used(self, tmp_path):
        """Scenario: org allow file with another top-level key is not used."""
        org = tmp_path / "org"
        repo = tmp_path / "repo"
        repo.mkdir()
        org_file = _write(org, ALLOW, self._STRAY)

        [finding], errors = apply_allow_list([_finding()], repo, org_config_dir=org)

        assert not finding.allowed
        assert [path for path, _ in errors] == [org_file]
        assert "1 top-level key other than 'allow';" in errors[0][1]

    def test_org_allow_file_that_is_an_allow_file_is_used(self, tmp_path):
        org = tmp_path / "org"
        repo = tmp_path / "repo"
        repo.mkdir()
        _write(org, ALLOW, _REAL_ALLOW)

        [finding], errors = apply_allow_list([_finding()], repo, org_config_dir=org)

        assert finding.allowed
        assert errors == []

    def test_baseline_reads_no_existing_entry_from_it(self, tmp_path):
        """Scenario: baseline reads no existing entry from a file that is not an allow file."""
        allow_file = _write(tmp_path, ALLOW, self._STRAY)

        assert read_existing_keys(allow_file) == set()
        assert read_existing_keys(_write(tmp_path, f"ok/{ALLOW}", _REAL_ALLOW)) == {
            ("hardcoded-secret", _APP_LINE)
        }

    def test_entry_loader_of_clean_and_the_tui_loads_nothing_from_it(self, tmp_path):
        allow_file = _write(tmp_path, ALLOW, self._STRAY)
        _write(tmp_path, f"ok/{ALLOW}", _REAL_ALLOW)

        entries, errors = load_allow_entries_with_errors(tmp_path)

        assert [e.source_file_rel for e in entries] == [f"ok/{ALLOW}"]
        assert [path for path, _ in errors] == [allow_file]

    def test_scan_and_loader_agree_on_every_sample(self, tmp_path):
        """What the scan skips is exactly what resolution reads entries from."""
        samples = {
            "real": _REAL_ALLOW,
            "empty": "",
            "stray": self._STRAY,
            "creds": _CREDENTIALS,
            "table": "[allow]\nrule_id = 'x'\n",
            "broken": "= = =\n",
        }
        for name, content in samples.items():
            _write(tmp_path, f"{name}/{ALLOW}", content)

        _, errors = apply_allow_list([], tmp_path)
        kept = Scanner(_config())._without_own_files(
            tmp_path, [], [Path(f"{name}/{ALLOW}") for name in samples]
        )

        assert sorted(p.parent.name for p, _ in errors) == sorted(p.parent.name for p in kept)
        assert sorted(p.parent.name for p in kept) == ["broken", "creds", "stray", "table"]


class TestCommandLine:
    """SPEC allow-file-recognition — rule "the CLI warning"; cli-interface/default-excludes."""

    @pytest.fixture(autouse=True)
    def _one_plugin(self, tmp_path):
        _write(tmp_path, ".zeppelin.toml", '[plugins]\nenabled = ["secrets_regex"]\n')

    def _scan(self, root: Path, *extra: str):
        return CliRunner().invoke(
            main, ["scan", str(root), "--non-interactive", "--no-cache", *extra]
        )

    def test_file_named_like_an_allow_file_that_is_not_one_turns_the_scan_red(self, tmp_path):
        """Scenario: a file named like an allow file that is not one turns the scan RED."""
        _write(tmp_path, f"sub/{ALLOW}", _CREDENTIALS)

        result = self._scan(tmp_path)

        assert result.exit_code == 2
        assert f"sub/{ALLOW}:1" in result.stdout
        assert "TLP: RED" in result.stdout

    def test_warning_for_valid_toml_that_is_not_an_allow_file(self, tmp_path):
        """Scenario: warning for valid TOML that is not an allow file."""
        allow_file = _write(tmp_path, f"sub/{ALLOW}", f'db_password = "{_PASSWORD}"\n')

        result = self._scan(tmp_path, "--format", "json")

        assert [line for line in result.stderr.splitlines() if "allow file" in line] == [
            f"Warning: {allow_file} is not a Zeppelin allow file, so its entries are not used: "
            "1 top-level key other than 'allow'; "
            "an allow file holds only [[allow]] entries"
        ]
        assert "db_p" not in result.stderr
        assert _PASSWORD not in result.stderr
        report = json.loads(result.stdout)
        assert {f["file_path"] for f in report["findings"]} == {f"sub/{ALLOW}"}
        assert result.exit_code == 2

    def test_warning_does_not_change_the_exit_code(self, tmp_path):
        _write(tmp_path, f"sub/{ALLOW}", "title = 1\n")

        result = self._scan(tmp_path)

        assert "is not a Zeppelin allow file" in result.stderr
        assert result.exit_code == 0

    def test_key_that_is_itself_a_secret_is_not_printed(self, tmp_path, caplog):
        """Scenario: a key that is itself a secret is not printed."""
        token = "ghp_" + hashlib.sha256(b"cli-key").hexdigest()[:36]
        _write(tmp_path, f"sub/{ALLOW}", f'"{token}" = "deploy-bot"\n')
        _write(tmp_path, f"sub2/{ALLOW}", f"[{token}]\n[{token}]\n")

        with caplog.at_level(logging.DEBUG):
            result = self._scan(tmp_path)

        assert result.stderr.count("is not a Zeppelin allow file") == 2
        assert "ghp_" not in result.stderr
        assert "invalid TOML at line 2, column" in result.stderr
        assert token not in result.stderr
        assert token not in result.stdout
        assert token not in caplog.text

    def test_invalid_entry_in_an_allow_file_adds_no_file_warning(self, tmp_path):
        """Scenario: an invalid entry in an allow file adds no file warning."""
        _write(tmp_path, ALLOW, '[[allow]]\nrule_id = "bsn"\nmach = "x"\nreason = "typo"\n')

        result = self._scan(tmp_path)

        assert "is not a Zeppelin allow file" not in result.stderr
        assert result.exit_code == 0

    def test_no_default_excludes_scans_a_real_allow_file(self, tmp_path):
        """Scenario: --no-default-excludes scans a real allow file."""
        _write(tmp_path, ALLOW, _ENTRY.format(match=f'api_token = "{_TOKEN}"'))

        default = self._scan(tmp_path, "--format", "json")
        everything = self._scan(tmp_path, "--format", "json", "--no-default-excludes")

        assert json.loads(default.stdout)["findings"] == []
        assert {f["file_path"] for f in json.loads(everything.stdout)["findings"]} == {ALLOW}

    def test_clean_leaves_a_file_that_is_not_an_allow_file_unchanged(self, tmp_path):
        """Scenario: clean leaves a file that is not an allow file unchanged."""
        duplicate = _ENTRY.format(match=_APP_LINE)
        allow_file = _write(tmp_path, ALLOW, f"title = 1\n\n{duplicate}\n{duplicate}")
        before = allow_file.read_bytes()

        result = CliRunner().invoke(main, ["clean", str(tmp_path), "--no-cache"])

        assert result.exit_code == 0
        assert "1 file is not a Zeppelin allow file — left unchanged:" in result.stdout
        assert result.stdout.count("1 top-level key other than 'allow';") == 1
        assert "allow file" not in result.stderr
        assert allow_file.read_bytes() == before

    @pytest.mark.parametrize(
        ("content", "reason"),
        [
            ('title = "x"\n', "1 top-level key other than 'allow';"),
            ("title = 1\n\n" + _REAL_ALLOW, "1 top-level key other than 'allow';"),
            ("[[allow]\nrule_id = 'x'\n", "invalid TOML at line 1, column"),
        ],
        ids=["stray-key", "stray-key-above-entries", "invalid-toml"],
    )
    @pytest.mark.parametrize("flags", [(), ("--dry-run",)], ids=["write", "dry-run"])
    def test_baseline_refuses_a_file_that_is_not_an_allow_file(
        self, tmp_path, content, reason, flags
    ):
        """Scenario: baseline refuses to add to a file that is not an allow file.

        Entries appended to such a file are not used and are scanned, so each
        further run would baseline the previous run's entries as well.
        """
        allow_file = _write(tmp_path, ALLOW, content)
        _write(tmp_path, "cfg.toml", _APP_LINE + "\n")
        before = allow_file.read_bytes()

        runs = [
            CliRunner().invoke(main, ["baseline", str(tmp_path), "--reason", "r", *flags])
            for _ in range(3)
        ]

        for run in runs:
            assert run.exit_code == 1
            assert run.stdout == ""
            [line] = run.stderr.splitlines()
            assert line.startswith(
                f"Error: {allow_file} is not a Zeppelin allow file, "
                f"so no entry can be added to it: {reason}"
            )
            assert line.endswith("Fix or remove the file, then run baseline again.")
        assert allow_file.read_bytes() == before

    def test_baseline_still_writes_a_new_file_and_extends_a_real_one(self, tmp_path):
        _write(tmp_path, "cfg.toml", _APP_LINE + "\n")
        _write(tmp_path, "other.toml", f'api_token = "{_TOKEN}"\n')

        first = CliRunner().invoke(main, ["baseline", str(tmp_path), "--reason", "r"])
        second = CliRunner().invoke(main, ["baseline", str(tmp_path), "--reason", "r"])
        scan = self._scan(tmp_path)

        assert first.exit_code == 0
        assert "Added 2 entries" in first.stdout
        assert "No new findings to baseline." in second.stdout
        assert scan.exit_code == 0
        assert "is not a Zeppelin allow file" not in scan.stderr

    def test_writer_refuses_too(self, tmp_path):
        """The shared writer itself writes nothing, whoever calls it."""
        from zeppelin.allow_entries import (
            NewAllowEntry,
            NotAnAllowFileError,
            append_allow_entries,
            append_refusal,
        )

        allow_file = _write(tmp_path, ALLOW, b'[[allow]]\nreason = "\x97"\n')
        before = allow_file.read_bytes()

        with pytest.raises(NotAnAllowFileError, match="not UTF-8 text"):
            append_allow_entries(allow_file, [NewAllowEntry("r", "m", "why")])

        assert allow_file.read_bytes() == before
        assert append_refusal(allow_file) == "not UTF-8 text"
        assert append_refusal(tmp_path / "missing" / ALLOW) is None
        assert append_refusal(_write(tmp_path, f"ok/{ALLOW}", _REAL_ALLOW)) is None

    # ESC, a line break and Rich markup in a directory name.
    _HOSTILE = "evil\x1b[31m\n[bold]dir"
    _HOSTILE_SHOWN = "evil\\x1b[31m\\n[bold]dir"

    def _one_safe_line(self, stream: str, marker: str) -> str:
        """The one line of *stream* that holds *marker*; the stream holds no raw ESC."""
        assert "\x1b" not in stream
        [line] = [line for line in stream.splitlines() if marker in line]
        assert self._HOSTILE_SHOWN in line
        return line

    def test_scan_warnings_for_a_hostile_path_are_one_terminal_safe_line_each(self, tmp_path):
        """SPEC terminal-safe-output: the allow-file and the cache-file warning."""
        _write(tmp_path, f"{self._HOSTILE}/{ALLOW}", 'title = "x"\n')
        _write(tmp_path, f"{self._HOSTILE}/{CACHE_FILENAME}", _CREDENTIALS_JSON)

        run = self._scan(tmp_path)

        allow_line = self._one_safe_line(run.stderr, "is not a Zeppelin allow file")
        cache_line = self._one_safe_line(run.stderr, "is not a valid Zeppelin cache file")
        assert allow_line.startswith("Warning: ")
        assert allow_line.endswith("an allow file holds only [[allow]] entries")
        assert cache_line.startswith(f"Warning: {self._HOSTILE_SHOWN}/{CACHE_FILENAME} is not")
        assert cache_line.endswith("delete it if it is a leftover of an earlier scan")

    def test_baseline_refusal_for_a_hostile_path_is_one_terminal_safe_line(self, tmp_path):
        root = tmp_path / self._HOSTILE
        _write(root, ALLOW, 'title = "x"\n')
        _write(root, "cfg.toml", _APP_LINE + "\n")

        run = CliRunner().invoke(main, ["baseline", str(root), "--reason", "r"])

        assert run.exit_code == 1
        line = self._one_safe_line(run.stderr, "so no entry can be added to it")
        assert line.startswith("Error: ")
        assert run.stderr.count("\n") == 1

    def test_clean_report_for_a_hostile_path_is_terminal_safe(self, tmp_path):
        _write(tmp_path, f"{self._HOSTILE}/{ALLOW}", "title = 1\n\n" + _REAL_ALLOW)

        run = CliRunner().invoke(main, ["clean", str(tmp_path), "--no-cache"])

        assert run.exit_code == 0
        self._one_safe_line(run.stdout, "1 top-level key other than 'allow'")

    def test_utf16_file_named_like_an_allow_file_is_decoded_and_scanned(self, tmp_path):
        """Not UTF-8, so not an allow file; the plugins read it like any UTF-16 file."""
        _write(tmp_path, f"sub/{ALLOW}", _CREDENTIALS.encode("utf-16"))
        _write(tmp_path, "sub/creds.toml", _CREDENTIALS.encode("utf-16"))

        result = _scan(tmp_path)
        run = self._scan(tmp_path, "--format", "json")

        assert _signature(result, "sub/creds.toml")
        assert _signature(result, f"sub/{ALLOW}") == _signature(result, "sub/creds.toml")
        assert [reason for _, reason in result.allow_errors] == ["not UTF-8 text"]
        assert result.files_not_read == []
        assert json.loads(run.stdout)["scan_coverage"]["files_not_read"]["total"] == 0

    def test_skipped_own_files_are_not_counted_as_not_read(self, tmp_path):
        """A real allow file or valid cache is left out of the scan, which is not "not read"."""
        _write(tmp_path, ALLOW, _REAL_ALLOW)
        _write(tmp_path, CACHE_FILENAME, _cache_bytes({"app.toml": [_finding()]}))
        _write(tmp_path, "app.toml", _APP_LINE + "\n")
        _write(tmp_path, "blob.bin", b"\x00\x01\x02" * 50)
        _write(tmp_path, f"bin/{ALLOW}", b"\x00\x01\x02" * 50)

        result = _scan(tmp_path)

        assert sorted(f.path for f in result.files_not_read) == [f"bin/{ALLOW}", "blob.bin"]
        assert result.scanned_file_count == 4

    def _old_format_cache(self, root: Path) -> Path:
        """A cache this version wrote, relabelled as the previous format."""
        _write(root, "cfg.toml", _APP_LINE + "\n")
        assert CliRunner().invoke(main, ["scan", str(root), "--non-interactive"]).exit_code == 2
        cache_path = root / CACHE_FILENAME
        current = cache_path.read_text()
        assert _PASSWORD in current
        relabelled = current.replace(
            f'"version": {_CACHE_VERSION}', f'"version": {_CACHE_VERSION - 1}', 1
        )
        assert relabelled != current
        cache_path.write_text(relabelled)
        return cache_path

    @staticmethod
    def _cache_lines(run) -> list[str]:
        return [line for line in run.stderr.splitlines() if CACHE_FILENAME in line]

    def test_old_format_root_cache_is_reported_once_and_rewritten(self, tmp_path):
        """Scenario: cache in an old format is scanned until it is rewritten."""
        cache_path = self._old_format_cache(tmp_path)

        first = CliRunner().invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        second = CliRunner().invoke(main, ["scan", str(tmp_path), "--non-interactive"])

        assert f"{CACHE_FILENAME}:" in first.stdout
        assert self._cache_lines(first) == [
            f"Warning: {CACHE_FILENAME} is not a valid Zeppelin cache file, so it is scanned "
            "as an ordinary file: older cache format; this scan rewrites it, "
            "and the findings in it are gone on the next scan"
        ]
        assert json.loads(cache_path.read_text())["version"] == _CACHE_VERSION
        assert CACHE_FILENAME not in second.stdout
        assert self._cache_lines(second) == []
        assert "1 active" in second.stdout

    @pytest.mark.parametrize("flag", ["--no-cache", "--cache-readonly"])
    def test_old_format_root_cache_is_reported_until_deleted(self, tmp_path, flag):
        cache_path = self._old_format_cache(tmp_path)
        args = ["scan", str(tmp_path), "--non-interactive", flag]

        for _ in range(2):
            run = CliRunner().invoke(main, args)
            assert f"{CACHE_FILENAME}:" in run.stdout
            assert self._cache_lines(run) == [
                f"Warning: {CACHE_FILENAME} is not a valid Zeppelin cache file, so it is "
                "scanned as an ordinary file: older cache format; delete it"
            ]
        cache_path.unlink()
        clean = CliRunner().invoke(main, args)
        assert CACHE_FILENAME not in clean.stdout
        assert self._cache_lines(clean) == []

    def test_valid_cache_copied_into_a_subdirectory_is_scanned_and_reported(self, tmp_path):
        """Scenario: valid cache outside the scan root is scanned."""
        source = tmp_path / "source"
        _write(source, "creds.toml", _APP_LINE + "\n")
        assert CliRunner().invoke(main, ["scan", str(source), "--non-interactive"]).exit_code == 2
        repo = tmp_path / "repo"
        _write(repo, "readme.txt", "nothing here\n")
        _write(repo, f"sub/{CACHE_FILENAME}", (source / CACHE_FILENAME).read_bytes())
        assert is_cache_file((repo / "sub" / CACHE_FILENAME).read_bytes())

        run = self._scan(repo)

        assert run.exit_code == 2
        assert f"sub/{CACHE_FILENAME}:" in run.stdout
        assert self._cache_lines(run) == [
            f"Warning: sub/{CACHE_FILENAME} is not a valid Zeppelin cache file, so it is scanned "
            "as an ordinary file: not at the scan root, so this scan does not use it; "
            "delete it if it is a leftover of an earlier scan"
        ]

    def test_valid_root_cache_is_left_out_with_and_without_no_cache(self, tmp_path):
        _write(tmp_path, "creds.toml", _APP_LINE + "\n")
        first = CliRunner().invoke(main, ["scan", str(tmp_path), "--non-interactive"])
        assert _PASSWORD in (tmp_path / CACHE_FILENAME).read_text()

        for run in (first, CliRunner().invoke(main, ["scan", str(tmp_path), "--non-interactive"])):
            assert CACHE_FILENAME not in run.output
        no_cache = self._scan(tmp_path)
        assert CACHE_FILENAME not in no_cache.output
        assert "creds.toml:1" in no_cache.stdout

    def test_scan_of_a_subdirectory_leaves_out_the_cache_it_writes_there(self, tmp_path):
        _write(tmp_path, "sub/creds.toml", _APP_LINE + "\n")
        _write(tmp_path, "sub/.zeppelin.toml", '[plugins]\nenabled = ["secrets_regex"]\n')
        args = ["scan", str(tmp_path / "sub"), "--non-interactive"]

        runs = [CliRunner().invoke(main, args) for _ in range(2)]

        assert (tmp_path / "sub" / CACHE_FILENAME).is_file()
        for run in runs:
            assert CACHE_FILENAME not in run.output
            assert "1 active" in run.stdout
        parent = self._scan(tmp_path)
        assert f"sub/{CACHE_FILENAME}:" in parent.stdout
        assert len(self._cache_lines(parent)) == 1

    def test_nested_file_named_like_a_cache_gets_one_warning_line(self, tmp_path):
        _write(tmp_path, f"sub/{CACHE_FILENAME}", _CREDENTIALS_JSON)

        run = self._scan(tmp_path, "--format", "json")

        assert self._cache_lines(run) == [
            f"Warning: sub/{CACHE_FILENAME} is not a valid Zeppelin cache file, so it is scanned "
            "as an ordinary file: not a Zeppelin cache; "
            "delete it if it is a leftover of an earlier scan"
        ]
        assert {f["file_path"] for f in json.loads(run.stdout)["findings"]} == {
            f"sub/{CACHE_FILENAME}"
        }


# ---------------------------------------------------------------------------
# What a valid cache is
# ---------------------------------------------------------------------------


def _cache_bytes(findings_by_file: dict[str, list[Finding]]) -> bytes:
    """The bytes ``ScanCache.save`` writes for the given findings."""
    cache = ScanCache()
    for file_path, findings in findings_by_file.items():
        cache.store(file_path, "secrets_regex", "a" * 64, "0.1.0", "b" * 64, findings)
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / CACHE_FILENAME
        cache.save(target)
        return target.read_bytes()


def _current(content: bytes) -> bytes:
    """*content* with ``VERSION`` replaced by the current cache format version."""
    return content.replace(b"VERSION", str(_CACHE_VERSION).encode())


def _cache_doc(findings_by_file: dict[str, list[Finding]]) -> dict:
    return json.loads(_cache_bytes(findings_by_file))


class TestCacheFileDefinition:
    """SPEC pipeline-cache/cache-file-excluded — rule "valid cache"."""

    def test_what_the_scanner_writes_is_a_valid_cache(self, tmp_path):
        assert is_cache_file(_cache_bytes({}))
        assert is_cache_file(_cache_bytes({"app.toml": [_finding()], "b.py": []}))

    @pytest.mark.parametrize(
        "content",
        [
            b"",
            b"db_password = not json\n",
            _DEEP.encode(),
            _CREDENTIALS_JSON.encode(),
            b"[]",
            b'{"version": 1, "entries": {}}',
            b'{"version": true, "entries": {}}',
            b'{"version": VERSION.0, "entries": {}}',
            b'{"version": VERSION}',
            b'{"version": VERSION, "entries": []}',
            b'{"version": VERSION, "entries": {}, "note": "x"}',
            b'{"version": VERSION, "entries": {"note": "x"}, "entries": {}}',
            b'\xef\xbb\xbf{"version": VERSION, "entries": {}}',
            b'{"version": VERSION, "entries": {}} trailing',
            b'{"version": VERSION, "entries": {"app.py": "x"}}',
            b'{"version": VERSION, "entries": {"db_password=S3cr3t-Pa55w0rd-Synthetic": {}}}',
            b"\xff\xfe",
        ],
        ids=[
            "empty",
            "not-json",
            "nested-too-deep",
            "json-not-a-cache",
            "array",
            "old-version",
            "version-true",
            "version-float",
            "no-entries",
            "entries-array",
            "third-top-level-key",
            "repeated-key",
            "byte-order-mark",
            "trailing-text",
            "file-entry-not-an-object",
            "file-without-an-entry",
            "not-utf8",
        ],
    )
    def test_not_a_valid_cache(self, content):
        assert not is_cache_file(_current(content))

    def test_the_bare_current_format_is_a_valid_cache(self):
        """The samples above are one defect away from this."""
        assert is_cache_file(_current(b'{"version": VERSION, "entries": {}}'))

    @pytest.mark.parametrize(
        ("content", "reason"),
        [
            (b'{"version": 1, "entries": {}}', "older cache format"),
            (b'{"version": 2, "entries": {}}', "older cache format"),
            (b'{"version": 3, "entries": {}}', "older cache format"),
            (b'{"version": 99, "entries": {}}', "newer cache format"),
            (b'{"version": true, "entries": {}}', "not a Zeppelin cache"),
            (b"not json", "not a Zeppelin cache"),
            (b'{"version": VERSION, "entries": {"app.py": {}}}', "entries this version"),
        ],
    )
    def test_reason_in_a_few_words(self, content, reason):
        assert reason in cache_file_problem(_current(content))

    def test_one_rejected_entry_makes_the_file_not_a_valid_cache(self, tmp_path):
        doc = _cache_doc({"app.toml": [_finding()], "b.toml": [_finding(file_path="b.toml")]})
        assert is_cache_file(json.dumps(doc).encode())

        extra_field = json.loads(json.dumps(doc))
        extra_field["entries"]["app.toml"]["secrets_regex"]["note"] = _PASSWORD
        text_confidence = json.loads(json.dumps(doc))
        text_confidence["entries"]["b.toml"]["secrets_regex"]["findings"][0]["confidence"] = "high"
        undeclared = json.loads(json.dumps(doc))
        undeclared["entries"]["b.toml"]["secrets_regex"]["findings"][0]["metadata"] = {
            "note": _PASSWORD
        }

        for forged in (extra_field, text_confidence, undeclared):
            data = json.dumps(forged).encode()
            entries, rejected = parse_cache_file(data)
            assert rejected == 1
            assert len(entries) == 1
            assert not is_cache_file(data)

    def test_repeated_key_cannot_hide_content_behind_a_valid_value(self):
        data = (
            b'{"version": VERSION, "entries": {"x": {"p": {"note": "'
            + _PASSWORD.encode()
            + b'"}}}, "entries": {}}'
        )
        data = _current(data)

        assert json.loads(data) == {"version": _CACHE_VERSION, "entries": {}}
        assert parse_cache_file(data) is None

    def test_a_well_formed_cache_with_a_forged_entry_is_the_documented_limit(self, tmp_path):
        """Scenario: well-formed cache with a forged entry is the documented limit."""
        forged = _cache_bytes({"app.toml": [_finding(match=_PASSWORD)]})

        assert _PASSWORD.encode() in forged
        assert is_cache_file(forged)

    def test_loader_and_decision_share_one_definition(self, tmp_path):
        """Rule "one definition for the scan and the loader"."""
        valid = _cache_doc({"app.toml": [_finding()]})
        third_key = {**valid, "note": "x"}
        rejected = json.loads(json.dumps(valid))
        rejected["entries"]["b.toml"] = {"secrets_regex": {"file_hash": 1}}

        loaded = {}
        for name, doc in {"valid": valid, "third": third_key, "rejected": rejected}.items():
            path = _write(tmp_path, f"{name}/{CACHE_FILENAME}", json.dumps(doc))
            loaded[name] = (
                is_cache_file(path.read_bytes()),
                sorted(ScanCache.load(path)._entries),
            )

        assert loaded == {
            "valid": (True, ["app.toml"]),
            "third": (False, []),
            "rejected": (False, ["app.toml"]),
        }


# ---------------------------------------------------------------------------
# Cache-named files in a scan
# ---------------------------------------------------------------------------


class TestCacheNamedFileInAScan:
    """SPEC pipeline-cache/cache-file-excluded and zeppelin-named-files."""

    @pytest.mark.parametrize("where", ["", "sub/"], ids=["root", "nested"])
    @pytest.mark.parametrize(
        "content", [f"{_APP_LINE}\n", _CREDENTIALS_JSON], ids=["not-json", "json-not-a-cache"]
    )
    def test_file_that_is_not_a_cache_is_scanned_and_reported_once(
        self, tmp_path, caplog, where, content
    ):
        """Scenarios: file that is not JSON / JSON that is not a cache is scanned;
        one line for a root cache that is not valid."""
        name = f"{where}{CACHE_FILENAME}"
        _write(tmp_path, name, content)

        with caplog.at_level(logging.WARNING):
            result = _scan(tmp_path, cache_mode="read-only")

        assert _paths(result) == {name}
        remedy = "delete it if it is a leftover of an earlier scan" if where else "delete it"
        assert result.cache_file_errors == [(Path(name), f"not a Zeppelin cache; {remedy}")]
        assert CACHE_FILENAME not in caplog.text

    @pytest.mark.parametrize("cache_mode", ["off", "auto"])
    def test_valid_nested_cache_left_by_an_earlier_scan_is_scanned(self, tmp_path, cache_mode):
        """Scenario: valid cache outside the scan root is scanned."""
        _write(tmp_path, "sub/app.toml", _APP_LINE + "\n")
        _scan(tmp_path / "sub", cache_mode="auto")
        nested = tmp_path / "sub" / CACHE_FILENAME
        assert _PASSWORD in nested.read_text()
        assert is_cache_file(nested.read_bytes())

        result = _scan(tmp_path, cache_mode=cache_mode)

        assert _paths(result) == {"sub/app.toml", f"sub/{CACHE_FILENAME}"}
        assert result.tlp_level.value == "red"
        assert result.cache_file_errors == [
            (
                Path(f"sub/{CACHE_FILENAME}"),
                "not at the scan root, so this scan does not use it; "
                "delete it if it is a leftover of an earlier scan",
            )
        ]

    def test_root_cache_is_not_scanned_on_the_next_run(self, tmp_path):
        _write(tmp_path, "app.toml", _APP_LINE + "\n")
        _scan(tmp_path, cache_mode="auto")

        result = _scan(tmp_path, cache_mode="auto")

        assert _paths(result) == {"app.toml"}
        assert result.cache_file_errors == []

    def test_old_format_cache_is_scanned_until_it_is_rewritten(self, tmp_path):
        """Scenario: cache in an old format is scanned until it is rewritten."""
        old = {"version": 1, "entries": {"gone.toml": {"db_password": _PASSWORD}}}
        cache_path = _write(tmp_path, CACHE_FILENAME, json.dumps(old, indent=2))

        first = _scan(tmp_path, cache_mode="auto")
        second = _scan(tmp_path, cache_mode="auto")

        assert _paths(first) == {CACHE_FILENAME}
        assert first.cache_file_errors == [
            (
                Path(CACHE_FILENAME),
                "older cache format; "
                "this scan rewrites it, and the findings in it are gone on the next scan",
            )
        ]
        assert json.loads(cache_path.read_text())["version"] == _CACHE_VERSION
        assert second.findings == []

    def test_old_format_cache_stays_reported_when_nothing_rewrites_it(self, tmp_path):
        old = {"version": 1, "entries": {"gone.toml": {"db_password": _PASSWORD}}}
        _write(tmp_path, CACHE_FILENAME, json.dumps(old, indent=2))

        for _ in range(2):
            assert _paths(_scan(tmp_path, cache_mode="off")) == {CACHE_FILENAME}

    def test_one_rejected_entry_gives_one_warning_and_keeps_the_valid_entries(
        self, tmp_path, caplog
    ):
        doc = _cache_doc({"app.toml": [_finding()]})
        doc["entries"]["b.toml"] = {"secrets_regex": {"note": "not an entry"}}
        cache_path = _write(tmp_path, CACHE_FILENAME, json.dumps(doc))

        with caplog.at_level(logging.WARNING):
            result = _scan(tmp_path, cache_mode="read-only")

        assert result.cache_file_errors == [
            (Path(CACHE_FILENAME), "entries this version of Zeppelin did not write; delete it")
        ]
        assert CACHE_FILENAME not in caplog.text
        assert sorted(ScanCache.load(cache_path)._entries) == ["app.toml"]

    def test_third_top_level_key_means_scanned_and_not_replayed(self, tmp_path):
        """Scenario: loader and scan agree on the format."""
        app = _write(tmp_path, "app.toml", _APP_LINE + "\n")
        plugin = registry.get("secrets_regex")
        clean_claim = {
            "version": _CACHE_VERSION,
            "note": _PASSWORD,
            "entries": {
                "app.toml": {
                    "secrets_regex": {
                        "file_hash": hashlib.sha256(app.read_bytes()).hexdigest(),
                        "plugin_version": plugin.version,
                        "config_hash": compute_config_hash({}),
                        "findings": [],
                        "not_read": None,
                    }
                }
            },
        }
        cache_path = _write(tmp_path, CACHE_FILENAME, json.dumps(clean_claim, indent=1))

        with_key = _scan(tmp_path, cache_mode="read-only")
        del clean_claim["note"]
        cache_path.write_text(json.dumps(clean_claim, indent=1))
        without_key = _scan(tmp_path, cache_mode="read-only")

        assert "app.toml" in _paths(with_key)
        assert without_key.findings == []

    def test_well_formed_root_cache_with_a_forged_entry_is_not_scanned(self, tmp_path):
        """Scenario: well-formed cache with a forged entry is the documented limit."""
        forged = _cache_bytes({"app.toml": [_finding()]})
        _write(tmp_path, CACHE_FILENAME, forged)
        _write(tmp_path, f"sub/{CACHE_FILENAME}", forged)
        _write(tmp_path, "sub/same-bytes.json", forged)

        assert _paths(_scan(tmp_path)) == {f"sub/{CACHE_FILENAME}", "sub/same-bytes.json"}

    def test_deeply_nested_file_does_not_crash_discovery(self, tmp_path, scan_set):
        """Scenario: deeply nested file named like a cache does not crash discovery."""
        _write(tmp_path, f"sub/{CACHE_FILENAME}", _DEEP)
        _write(tmp_path, CACHE_FILENAME, _DEEP)
        config = ZeppelinConfig(plugins_enabled=[_ScanSetRecorder.name])

        result = Scanner(config, cache_mode="auto").scan(tmp_path)

        assert scan_set[-1] == [Path(CACHE_FILENAME), Path(f"sub/{CACHE_FILENAME}")]
        assert result.tlp_level.value == "green"


# ---------------------------------------------------------------------------
# History findings
# ---------------------------------------------------------------------------

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Setup Alice",
    "GIT_AUTHOR_EMAIL": "alice@example.com",
    "GIT_COMMITTER_NAME": "Setup Alice",
    "GIT_COMMITTER_EMAIL": "alice@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **_GIT_ENV},
    ).stdout.strip()


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


class _HistoryReporter:
    """Returns the findings a test hands it, as a history-scanning plugin would."""

    name = "own_files_history_reporter"
    version = "0.1.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False
    findings: ClassVar[list[Finding]] = []

    @classmethod
    def config_schema(cls):
        return []

    def configure(self, config):
        pass

    def scan(self, context):
        return list(type(self).findings)


@pytest.fixture
def history_plugin():
    registry.register(_HistoryReporter, default_enabled=False)
    try:
        yield _HistoryReporter
    finally:
        _HistoryReporter.findings = []
        registry._plugins.pop(_HistoryReporter.name, None)


def _history_finding(path: str, commit: str) -> Finding:
    return Finding(
        rule_id="hardcoded-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=0.9,
        file_path=path,
        line_number=1,
        commit=commit,
        match=_PASSWORD,
        description="Hardcoded secret",
        plugin=_HistoryReporter.name,
    )


@needs_git
class TestHistoryFindings:
    """SPEC zeppelin-named-files — rule "history findings"."""

    @pytest.fixture
    def repo(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _write(repo, ALLOW, _REAL_ALLOW)
        _write(repo, f"sub/{ALLOW}", _CREDENTIALS)
        _write(repo, f"sub/{CACHE_FILENAME}", _CREDENTIALS_JSON)
        _write(repo, f"ok/{CACHE_FILENAME}", _cache_bytes({"app.toml": [_finding()]}))
        _write(repo, CACHE_FILENAME, _cache_bytes({"app.toml": [_finding()]}))
        first = _commit(repo, "add files")
        for name in (f"sub/{ALLOW}", f"sub/{CACHE_FILENAME}", f"ok/{CACHE_FILENAME}"):
            (repo / name).unlink()
        _commit(repo, "remove them")
        return repo, first

    def _kept(self, repo: Path, findings: list[Finding], **config) -> list[str]:
        _HistoryReporter.findings = findings
        scanner = Scanner(
            ZeppelinConfig(plugins_enabled=[_HistoryReporter.name], **config), cache_mode="off"
        )
        return sorted(f.file_path for f in scanner.scan(repo).findings)

    def test_judged_by_the_content_in_its_commit(self, repo, history_plugin):
        """Scenario: history finding judged by the content in its commit."""
        root, first = repo
        findings = [
            _history_finding(name, first)
            for name in (
                ALLOW,
                CACHE_FILENAME,
                f"sub/{ALLOW}",
                f"sub/{CACHE_FILENAME}",
                f"ok/{CACHE_FILENAME}",
            )
        ]

        assert self._kept(root, findings) == [
            f"ok/{CACHE_FILENAME}",
            f"sub/{ALLOW}",
            f"sub/{CACHE_FILENAME}",
        ]

    def test_kept_when_the_content_cannot_be_read(self, repo, history_plugin):
        """Scenario: history finding kept when the content cannot be read."""
        root, first = repo
        findings = [
            _history_finding(f"unknown-commit/{ALLOW}", "0" * 40),
            _history_finding(f"no-object-name/{ALLOW}", "not-a-commit"),
            _history_finding(f"never-committed/{ALLOW}", first),
            _history_finding(f"lost\ufffdbyte/{ALLOW}", first),
        ]

        assert len(self._kept(root, findings)) == 4

    def test_kept_outside_a_git_repository(self, tmp_path, history_plugin):
        _write(tmp_path, "app.py", "x = 1\n")

        assert self._kept(tmp_path, [_history_finding(ALLOW, "a" * 40)]) == [ALLOW]

    def test_default_excludes_off_keeps_every_history_finding(self, repo, history_plugin):
        root, first = repo

        kept = self._kept(root, [_history_finding(ALLOW, first)], use_default_excludes=False)

        assert kept == [ALLOW]

    def test_other_files_and_working_tree_findings_are_untouched(self, repo, history_plugin):
        root, first = repo
        working_tree = _history_finding("notes.txt", first)
        working_tree.commit = None

        kept = self._kept(root, [working_tree, _history_finding("old/.env", first)])

        assert kept == ["notes.txt", "old/.env"]


@needs_git
@pytest.mark.real_gitleaks
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the real gitleaks binary")
class TestWithRealGitleaks:
    """The gitleaks plugin follows the scan's file set, and its history findings are judged."""

    def test_working_tree_and_history_of_a_file_that_is_not_an_allow_file(self, tmp_path):
        token = "ghp_" + hashlib.sha256(b"named-files").hexdigest()[:36]
        accepted = "ghp_" + hashlib.sha256(b"accepted").hexdigest()[:36]
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _write(repo, f"sub/{ALLOW}", f"GITHUB_TOKEN={token}\n")
        _write(
            repo,
            ALLOW,
            f'[[allow]]\nrule_id = "github-pat"\nmatch = "{accepted}"\nreason = "Test fixture"\n',
        )
        _commit(repo, "add files")
        config = ZeppelinConfig(plugins_enabled=["gitleaks"], scan_history=True)

        in_tree = Scanner(config, cache_mode="off").scan(repo)
        (repo / "sub" / ALLOW).unlink()
        _commit(repo, "remove it")
        in_history = Scanner(config, cache_mode="off").scan(repo)

        assert {(f.file_path, f.match, f.commit is None) for f in in_tree.findings} == {
            (f"sub/{ALLOW}", token, True)
        }
        assert {(f.file_path, f.match, f.commit is None) for f in in_history.findings} == {
            (f"sub/{ALLOW}", token, False)
        }
