"""Tests for scripts/collect.py.

Bound to: openspec/changes/central-scan-management/specs/ci-result-collection/spec.md
and design.md (Decisions 1, 5, 8).

The tests avoid real network traffic by either patching
``urllib.request.urlopen`` or swapping in a fake ``GitHubClient``.
"""

from __future__ import annotations

import importlib.util
import io
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

import pytest


def _load_collect_module():
    """Load scripts/collect.py as a module without packaging it.

    scripts/ is not on the import path by default; loading via spec keeps
    the test self-contained and avoids sys.path manipulation leaking into
    other tests.
    """
    repo_root = Path(__file__).resolve().parents[1]
    path = repo_root / "scripts" / "collect.py"
    spec = importlib.util.spec_from_file_location("zeppelin_collect_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["zeppelin_collect_script"] = module
    spec.loader.exec_module(module)
    return module


collect = _load_collect_module()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_result_zip(payload: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr(collect.RESULT_FILENAME, json.dumps(payload))
    return buf.getvalue()


def _make_lying_zip(content: bytes, *, declared_size: int, crc_of: bytes) -> bytes:
    """Hand-build a one-entry deflate zip whose headers lie about its size.

    ``content`` is what the compressed stream really inflates to;
    ``declared_size`` is what the local header and central directory claim,
    and the CRC is computed over ``crc_of``. Whoever builds an artifact
    controls these fields, so ``ZipInfo.file_size`` is not a trustworthy
    bound on how much a read will decompress.
    """
    name = collect.RESULT_FILENAME.encode()
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    data = comp.compress(content) + comp.flush()
    crc = zlib.crc32(crc_of)
    local = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,  # local file header signature
            20,  # version needed
            0,  # flags
            8,  # method: deflate
            0,  # mod time
            0,  # mod date
            crc,
            len(data),
            declared_size,
            len(name),
            0,  # extra length
        )
        + name
    )
    central = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,  # central directory signature
            20,  # version made by
            20,  # version needed
            0,
            8,
            0,
            0,
            crc,
            len(data),
            declared_size,
            len(name),
            0,  # extra length
            0,  # comment length
            0,  # disk number
            0,  # internal attrs
            0,  # external attrs
            0,  # local header offset
        )
        + name
    )
    body = local + data
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(body), 0)
    return body + central + eocd


class FakeClient:
    """Stand-in for GitHubClient driven entirely from fixtures."""

    def __init__(
        self,
        *,
        default_branch: str = "main",
        artifacts: list | None = None,
        workflow_runs: dict | None = None,
        files: dict | None = None,
        archives: dict | None = None,
    ) -> None:
        self.default_branch = default_branch
        self.artifacts = artifacts or []
        self.workflow_runs = workflow_runs or {}
        self.files = files or {}
        self.archives = archives or {}

    def get_default_branch(self, repo: str) -> str:
        return self.default_branch

    def list_artifacts(self, repo: str, *, name: str) -> list:
        assert name == collect.ARTIFACT_NAME
        return list(self.artifacts)

    def get_workflow_run(self, repo: str, run_id: int) -> dict:
        return self.workflow_runs[run_id]

    def get_file_contents(self, *, repo: str, path: str, ref: str) -> str:
        return self.files[(path, ref)]

    def download_artifact(self, url: str) -> bytes:
        return self.archives[url]


APPROVED_WORKFLOW_YAML = """
name: Zeppelin Scan
on: [push]
jobs:
  scan:
    uses: schubergphilis/zeppelin/.github/workflows/scan.yml@v1
""".strip()


ROGUE_WORKFLOW_YAML = """
name: Fake Scan
on: [push]
jobs:
  scan:
    uses: evilorg/evilrepo/.github/workflows/fake.yml@main
""".strip()


def _artifact(**overrides):
    defaults = dict(
        id=42,
        archive_download_url="https://example/archive/42",
        created_at="2026-04-16T10:00:00Z",
        expired=False,
        workflow_run_id=100,
        head_branch="main",
        head_sha="deadbeefcafebabe1234567890abcdef12345678",
    )
    defaults.update(overrides)
    return collect.Artifact(**defaults)


# ---------------------------------------------------------------------------
# repos.toml parsing
# ---------------------------------------------------------------------------


def test_load_repos_accepts_owner_slash_repo(tmp_path: Path) -> None:
    f = tmp_path / "repos.toml"
    f.write_text(
        '[[repos]]\nname = "example-org/foo"\n\n[[repos]]\nname = "example-org/bar-baz"\n'
    )
    repos = collect.load_repos(f)
    assert [r.name for r in repos] == ["example-org/foo", "example-org/bar-baz"]


@pytest.mark.parametrize(
    "content",
    [
        '[[repos]]\nname = "no-slash"\n',
        '[[repos]]\nname = "too/many/slashes"\n',
        '[[repos]]\nname = "../evil"\n',
        '[[repos]]\nname = "example-org/foo"\n[[repos]]\nname = "example-org/foo"\n',
        "",
    ],
)
def test_load_repos_rejects_bad_entries(tmp_path: Path, content: str) -> None:
    f = tmp_path / "repos.toml"
    f.write_text(content)
    with pytest.raises(ValueError):
        collect.load_repos(f)


# ---------------------------------------------------------------------------
# Filename sanitization
# ---------------------------------------------------------------------------


def test_result_filename_replaces_slash() -> None:
    assert collect.result_filename("example-org/foo-bar") == "example-org--foo-bar.json"


def test_result_filename_rejects_path_traversal() -> None:
    # Any repo name containing a "/" segment that isn't owner/repo or any
    # path-traversal character is rejected before hitting the filesystem.
    for bad in [
        "../etc/passwd",
        "example-org/../escape",
        "example-org/foo/bar",
        "example-org\\foo",
    ]:
        with pytest.raises(ValueError):
            collect.result_filename(bad)


# ---------------------------------------------------------------------------
# Provenance verification
# ---------------------------------------------------------------------------


def test_yaml_uses_workflow_accepts_matching_ref() -> None:
    assert collect._yaml_uses_workflow(
        APPROVED_WORKFLOW_YAML, "schubergphilis/zeppelin/.github/workflows/scan.yml"
    )


def test_yaml_uses_workflow_requires_ref_suffix() -> None:
    # An `uses:` line without the `@<ref>` suffix is not a valid workflow
    # reference and must be rejected.
    bad = "jobs:\n  scan:\n    uses: schubergphilis/zeppelin/.github/workflows/scan.yml\n"
    assert not collect._yaml_uses_workflow(
        bad, "schubergphilis/zeppelin/.github/workflows/scan.yml"
    )


def test_yaml_uses_workflow_rejects_unknown_caller() -> None:
    assert not collect._yaml_uses_workflow(
        ROGUE_WORKFLOW_YAML, "schubergphilis/zeppelin/.github/workflows/scan.yml"
    )


def test_collect_repo_accepts_approved_workflow() -> None:
    payload = {"schema_version": 1, "repo": "example-org/foo", "classification": "GREEN"}
    archive = _make_result_zip(payload)
    client = FakeClient(
        artifacts=[_artifact()],
        workflow_runs={
            100: {
                "path": ".github/workflows/zeppelin-scan.yml",
                "head_sha": "deadbeefcafebabe1234567890abcdef12345678",
            }
        },
        files={
            (
                ".github/workflows/zeppelin-scan.yml",
                "deadbeefcafebabe1234567890abcdef12345678",
            ): APPROVED_WORKFLOW_YAML
        },
        archives={"https://example/archive/42": archive},
    )

    result = collect.collect_repo(
        collect.RepoEntry(name="example-org/foo"),
        client=client,
        allowed_workflow_ref="schubergphilis/zeppelin/.github/workflows/scan.yml",
        max_age_days=0,
    )
    assert result == payload


def test_collect_repo_rejects_unknown_caller() -> None:
    client = FakeClient(
        artifacts=[_artifact()],
        workflow_runs={
            100: {
                "path": ".github/workflows/rogue.yml",
                "head_sha": "deadbeefcafebabe1234567890abcdef12345678",
            }
        },
        files={
            (
                ".github/workflows/rogue.yml",
                "deadbeefcafebabe1234567890abcdef12345678",
            ): ROGUE_WORKFLOW_YAML
        },
    )

    with pytest.raises(collect.CollectionError, match="approved reusable"):
        collect.collect_repo(
            collect.RepoEntry(name="example-org/foo"),
            client=client,
            allowed_workflow_ref="schubergphilis/zeppelin/.github/workflows/scan.yml",
            max_age_days=0,
        )


def test_collect_repo_rejects_artifact_on_feature_branch() -> None:
    client = FakeClient(
        default_branch="main",
        artifacts=[_artifact(head_branch="feature/x")],
    )
    with pytest.raises(collect.CollectionError, match="no non-expired"):
        collect.collect_repo(
            collect.RepoEntry(name="example-org/foo"),
            client=client,
            allowed_workflow_ref="schubergphilis/zeppelin/.github/workflows/scan.yml",
            max_age_days=0,
        )


def test_collect_repo_rejects_expired_artifact() -> None:
    client = FakeClient(artifacts=[_artifact(expired=True)])
    with pytest.raises(collect.CollectionError, match="no non-expired"):
        collect.collect_repo(
            collect.RepoEntry(name="example-org/foo"),
            client=client,
            allowed_workflow_ref="schubergphilis/zeppelin/.github/workflows/scan.yml",
            max_age_days=0,
        )


def test_collect_repo_rejects_stale_artifact() -> None:
    client = FakeClient(artifacts=[_artifact(created_at="2000-01-01T00:00:00Z")])
    with pytest.raises(collect.CollectionError, match="older than"):
        collect.collect_repo(
            collect.RepoEntry(name="example-org/foo"),
            client=client,
            allowed_workflow_ref="schubergphilis/zeppelin/.github/workflows/scan.yml",
            max_age_days=30,
        )


# ---------------------------------------------------------------------------
# Missing artifact -> null-classification result
# ---------------------------------------------------------------------------


def test_missing_artifact_produces_null_result(tmp_path: Path) -> None:
    repos_file = tmp_path / "repos.toml"
    repos_file.write_text('[[repos]]\nname = "example-org/never-scanned"\n')
    results_dir = tmp_path / "results"

    class EmptyClient(FakeClient):
        pass

    with patch.object(collect, "GitHubClient", return_value=EmptyClient()):
        rc = collect.main(
            [
                "--repos-file",
                str(repos_file),
                "--results-dir",
                str(results_dir),
                "--token",
                "ghp_test",
                "--max-age-days",
                "0",
            ]
        )
    assert rc == 0

    out = results_dir / "example-org--never-scanned.json"
    assert out.exists()
    payload = json.loads(out.read_text())
    assert payload["repo"] == "example-org/never-scanned"
    assert payload["classification"] is None
    assert payload["org_config_loaded"] is None
    assert payload["scanned_at"] is None
    assert "error" in payload


# ---------------------------------------------------------------------------
# End-to-end accepted path via main()
# ---------------------------------------------------------------------------


def test_main_writes_accepted_artifact(tmp_path: Path) -> None:
    repos_file = tmp_path / "repos.toml"
    repos_file.write_text('[[repos]]\nname = "example-org/foo"\n')
    results_dir = tmp_path / "results"

    payload = {
        "schema_version": 1,
        "repo": "example-org/foo",
        "classification": "AMBER",
        "org_config_loaded": True,
    }
    client = FakeClient(
        artifacts=[_artifact()],
        workflow_runs={
            100: {
                "path": ".github/workflows/zeppelin-scan.yml",
                "head_sha": "deadbeefcafebabe1234567890abcdef12345678",
            }
        },
        files={
            (
                ".github/workflows/zeppelin-scan.yml",
                "deadbeefcafebabe1234567890abcdef12345678",
            ): APPROVED_WORKFLOW_YAML
        },
        archives={"https://example/archive/42": _make_result_zip(payload)},
    )

    with patch.object(collect, "GitHubClient", return_value=client):
        rc = collect.main(
            [
                "--repos-file",
                str(repos_file),
                "--results-dir",
                str(results_dir),
                "--token",
                "ghp_test",
                "--max-age-days",
                "0",
            ]
        )
    assert rc == 0
    written = json.loads((results_dir / "example-org--foo.json").read_text())
    assert written == payload


def test_main_without_token_exits_non_zero(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    repos_file = tmp_path / "repos.toml"
    repos_file.write_text('[[repos]]\nname = "example-org/foo"\n')
    rc = collect.main(
        [
            "--repos-file",
            str(repos_file),
            "--results-dir",
            str(tmp_path / "results"),
        ]
    )
    assert rc == 2


def test_main_picks_latest_artifact(tmp_path: Path) -> None:
    repos_file = tmp_path / "repos.toml"
    repos_file.write_text('[[repos]]\nname = "example-org/foo"\n')
    results_dir = tmp_path / "results"

    old_payload = {"classification": "RED", "marker": "old"}
    new_payload = {"classification": "GREEN", "marker": "new"}

    client = FakeClient(
        artifacts=[
            _artifact(
                id=1,
                created_at="2026-01-01T00:00:00Z",
                archive_download_url="https://example/archive/1",
            ),
            _artifact(
                id=2,
                created_at="2026-04-01T00:00:00Z",
                archive_download_url="https://example/archive/2",
            ),
        ],
        workflow_runs={
            100: {
                "path": ".github/workflows/zeppelin-scan.yml",
                "head_sha": "deadbeefcafebabe1234567890abcdef12345678",
            }
        },
        files={
            (
                ".github/workflows/zeppelin-scan.yml",
                "deadbeefcafebabe1234567890abcdef12345678",
            ): APPROVED_WORKFLOW_YAML
        },
        archives={
            "https://example/archive/1": _make_result_zip(old_payload),
            "https://example/archive/2": _make_result_zip(new_payload),
        },
    )

    with patch.object(collect, "GitHubClient", return_value=client):
        collect.main(
            [
                "--repos-file",
                str(repos_file),
                "--results-dir",
                str(results_dir),
                "--token",
                "ghp_test",
                "--max-age-days",
                "0",
            ]
        )

    assert json.loads((results_dir / "example-org--foo.json").read_text())["marker"] == "new"


# ---------------------------------------------------------------------------
# GH API client -- pagination, parsing, error handling
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self._body = body
        self._pos = 0
        self.headers = headers or {}
        self.bytes_read = 0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self, amt: int | None = None) -> bytes:
        end = len(self._body) if amt is None or amt < 0 else self._pos + amt
        chunk = self._body[self._pos : end]
        self._pos += len(chunk)
        self.bytes_read += len(chunk)
        return chunk


def test_list_artifacts_paginates(monkeypatch) -> None:
    page1 = {
        "total_count": 150,
        "artifacts": [
            {
                "id": i,
                "archive_download_url": f"https://example/a/{i}",
                "created_at": "2026-04-10T00:00:00Z",
                "expired": False,
                "workflow_run": {
                    "id": i,
                    "head_branch": "main",
                    "head_sha": "abc",
                },
            }
            for i in range(100)
        ],
    }
    page2 = {
        "total_count": 150,
        "artifacts": [
            {
                "id": i,
                "archive_download_url": f"https://example/a/{i}",
                "created_at": "2026-04-09T00:00:00Z",
                "expired": False,
                "workflow_run": {
                    "id": i,
                    "head_branch": "main",
                    "head_sha": "abc",
                },
            }
            for i in range(100, 150)
        ],
    }
    calls: list[str] = []

    def fake_urlopen(req, *_args, **_kwargs):
        url = req.full_url
        calls.append(url)
        # Match &page=1 precisely — "page=1" alone matches per_page=100 too.
        if "&page=1" in url:
            return _FakeResponse(json.dumps(page1).encode())
        return _FakeResponse(json.dumps(page2).encode())

    with patch.object(collect.urllib.request, "urlopen", fake_urlopen):
        client = collect.GitHubClient(token="t")
        artifacts = client.list_artifacts("example-org/foo", name=collect.ARTIFACT_NAME)

    assert len(artifacts) == 150
    assert any("page=1" in u for u in calls)
    assert any("page=2" in u for u in calls)


def test_parse_artifact_tolerates_missing_workflow_run() -> None:
    raw = {
        "id": 1,
        "archive_download_url": "https://example/a/1",
        "created_at": "2026-04-10T00:00:00Z",
        "expired": False,
    }
    parsed = collect._parse_artifact(raw)
    assert parsed is not None
    assert parsed.workflow_run_id == 0
    assert parsed.head_branch is None


def test_get_json_wraps_http_errors() -> None:
    import urllib.error

    def raise_http(req, *_a, **_k):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=None)

    with patch.object(collect.urllib.request, "urlopen", raise_http):
        client = collect.GitHubClient(token="t")
        with pytest.raises(collect.CollectionError, match="404"):
            client.get_default_branch("example-org/missing")


# ---------------------------------------------------------------------------
# Artifact size limits -- a hostile artifact must not exhaust collector memory
# ---------------------------------------------------------------------------

SMALL_RESULT_LIMIT = 1024
SMALL_ARCHIVE_LIMIT = 4096


@pytest.fixture
def small_limits(monkeypatch):
    """Shrink the limits so oversize cases stay tiny and fast.

    ``raising=False`` keeps these tests failing on behaviour (not on a missing
    attribute) against an implementation without the limits;
    ``test_size_limits_are_module_constants`` pins that the constants exist.
    """
    monkeypatch.setattr(collect, "MAX_RESULT_BYTES", SMALL_RESULT_LIMIT, raising=False)
    monkeypatch.setattr(collect, "MAX_ARCHIVE_BYTES", SMALL_ARCHIVE_LIMIT, raising=False)


def test_size_limits_are_module_constants() -> None:
    # A real result file is about 1 KB; these leave ample headroom.
    assert collect.MAX_RESULT_BYTES == 1024 * 1024
    assert collect.MAX_ARCHIVE_BYTES == 4 * 1024 * 1024
    assert collect.MAX_ARCHIVE_ENTRIES == 16
    allowed = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
    assert allowed == collect.ALLOWED_COMPRESSION_METHODS


def test_extract_rejects_lying_header_bomb(small_limits) -> None:
    """Declared size is tiny, real stream is large: must be rejected.

    The first ``declared_size`` bytes are a valid GREEN result with a matching
    CRC, so an implementation that trusts ``ZipInfo.file_size`` (and lets
    zipfile truncate to it) accepts this archive -- after decompressing the
    whole stream into memory.
    """
    prefix = b'{"classification": "GREEN"}'
    archive = _make_lying_zip(
        prefix + b" " * (64 * 1024),
        declared_size=len(prefix),
        crc_of=prefix,
    )
    assert zipfile.ZipFile(io.BytesIO(archive)).getinfo(collect.RESULT_FILENAME).file_size == len(
        prefix
    )
    with pytest.raises(collect.CollectionError, match="more than 1024 bytes"):
        collect._extract_result_json(archive)


def test_extract_rejects_entry_shorter_than_declared() -> None:
    """A header that over-declares the size is not an upload-artifact zip."""
    content = json.dumps({"classification": "GREEN"}).encode()
    archive = _make_lying_zip(content, declared_size=len(content) + 50, crc_of=content)
    with pytest.raises(collect.CollectionError, match="declares"):
        collect._extract_result_json(archive)


def test_extract_still_verifies_crc() -> None:
    """The bounded read does its own CRC check; a corrupt entry is rejected."""
    content = json.dumps({"classification": "GREEN"}).encode()
    archive = _make_lying_zip(content, declared_size=len(content), crc_of=b"something else")
    with pytest.raises(collect.CollectionError, match="CRC"):
        collect._extract_result_json(archive)


def _make_method_zip(content: bytes, method: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=method) as zf:
        zf.writestr(collect.RESULT_FILENAME, content)
    return buf.getvalue()


def _falsify_declared_size(archive: bytes, *, declared_size: int, crc_of: bytes) -> bytes:
    """Rewrite size and CRC of a one-entry zip in both headers, any method."""
    data = bytearray(archive)
    crc = zlib.crc32(crc_of)
    local = data.index(b"PK\x03\x04")
    struct.pack_into("<I", data, local + 14, crc)
    struct.pack_into("<I", data, local + 22, declared_size)
    central = data.index(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 16, crc)
    struct.pack_into("<I", data, central + 24, declared_size)
    return bytes(data)


_UNBOUNDED_METHODS = [
    pytest.param(zipfile.ZIP_BZIP2, id="bzip2"),
    pytest.param(zipfile.ZIP_LZMA, id="lzma"),
    # Real zstd entries need a Python whose zipfile can write them (3.14+).
    pytest.param(
        getattr(zipfile, "ZIP_ZSTANDARD", 93),
        id="zstd",
        marks=pytest.mark.skipif(
            not hasattr(zipfile, "ZIP_ZSTANDARD"), reason="zipfile cannot write zstd"
        ),
    ),
]


@pytest.mark.parametrize("method", _UNBOUNDED_METHODS)
def test_extract_rejects_honest_non_deflate_entry(method: int) -> None:
    """A small, valid result is still rejected if not stored or deflate.

    zipfile does not bound decompression for these methods on every
    supported Python patch release, so the entry is never opened.
    """
    archive = _make_method_zip(json.dumps({"classification": "GREEN"}).encode(), method)
    assert zipfile.ZipFile(io.BytesIO(archive)).getinfo(collect.RESULT_FILENAME).compress_type == (
        method
    )
    with pytest.raises(collect.CollectionError, match=f"compression method {method}"):
        collect._extract_result_json(archive)


@pytest.mark.parametrize("method", _UNBOUNDED_METHODS)
def test_extract_rejects_lying_non_deflate_bomb(method: int, small_limits) -> None:
    """Declared size tiny, real stream large, method without a bounded read."""
    prefix = b'{"classification": "GREEN"}'
    archive = _falsify_declared_size(
        _make_method_zip(prefix + b" " * (64 * 1024), method),
        declared_size=len(prefix),
        crc_of=prefix,
    )
    info = zipfile.ZipFile(io.BytesIO(archive)).getinfo(collect.RESULT_FILENAME)
    assert (info.compress_type, info.file_size) == (method, len(prefix))
    with pytest.raises(collect.CollectionError, match=f"compression method {method}"):
        collect._extract_result_json(archive)


def _set_method(archive: bytes, method: int) -> bytes:
    """Rewrite the compression method of a one-entry zip in both headers."""
    data = bytearray(archive)
    struct.pack_into("<H", data, data.index(b"PK\x03\x04") + 8, method)
    struct.pack_into("<H", data, data.index(b"PK\x01\x02") + 10, method)
    return bytes(data)


@pytest.mark.parametrize(
    "method",
    [
        pytest.param(9, id="deflate64"),
        pytest.param(93, id="zstd"),
        pytest.param(99, id="aes-99"),
        pytest.param(1, id="shrunk"),
    ],
)
def test_extract_rejects_any_method_not_on_the_allow_list(method: int) -> None:
    """The check is an allow-list: methods it never names are rejected too.

    A deny-list of bzip2 and LZMA would pass the tests above but let a zstd
    bomb through on Python versions that decompress it without a bound.
    """
    archive = _set_method(
        _make_method_zip(json.dumps({"classification": "GREEN"}).encode(), zipfile.ZIP_DEFLATED),
        method,
    )
    assert zipfile.ZipFile(io.BytesIO(archive)).getinfo(collect.RESULT_FILENAME).compress_type == (
        method
    )
    with pytest.raises(collect.CollectionError, match=f"compression method {method};"):
        collect._extract_result_json(archive)


@pytest.mark.parametrize(
    "method",
    [
        pytest.param(zipfile.ZIP_STORED, id="stored"),
        pytest.param(zipfile.ZIP_DEFLATED, id="deflate"),
    ],
)
def test_extract_accepts_stored_and_deflate(method: int) -> None:
    payload = {"schema_version": 1, "repo": "example-org/foo", "classification": "AMBER"}
    archive = _make_method_zip(json.dumps(payload).encode(), method)
    assert collect._extract_result_json(archive) == payload


def test_extract_rejects_honest_oversize_entry(small_limits) -> None:
    payload = {"classification": "GREEN", "pad": "x" * (2 * SMALL_RESULT_LIMIT)}
    with pytest.raises(collect.CollectionError, match="exceeds"):
        collect._extract_result_json(_make_result_zip(payload))


def test_extract_accepts_entry_exactly_at_limit(small_limits) -> None:
    base = {"classification": "GREEN", "pad": ""}
    pad = SMALL_RESULT_LIMIT - len(json.dumps(base))
    payload = {"classification": "GREEN", "pad": "x" * pad}
    assert len(json.dumps(payload)) == SMALL_RESULT_LIMIT
    assert collect._extract_result_json(_make_result_zip(payload)) == payload


def test_extract_accepts_normal_artifact() -> None:
    payload = {"schema_version": 1, "repo": "example-org/foo", "classification": "AMBER"}
    assert collect._extract_result_json(_make_result_zip(payload)) == payload


def test_extract_rejects_archive_with_too_many_entries() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr(collect.RESULT_FILENAME, json.dumps({"classification": "GREEN"}))
        for i in range(16):
            zf.writestr(f"extra-{i}.txt", "")
    with pytest.raises(collect.CollectionError, match="entries"):
        collect._extract_result_json(buf.getvalue())


def test_download_rejects_oversize_content_length(small_limits) -> None:
    resp = _FakeResponse(b"x" * 10, headers={"Content-Length": str(SMALL_ARCHIVE_LIMIT + 1)})
    with patch.object(collect.urllib.request, "urlopen", lambda *_a, **_k: resp):
        client = collect.GitHubClient(token="t")
        with pytest.raises(collect.CollectionError, match="Content-Length"):
            client.download_artifact("https://example/archive/42")
    assert resp.bytes_read == 0


def test_download_rejects_oversize_body_without_content_length(small_limits) -> None:
    resp = _FakeResponse(b"x" * (10 * SMALL_ARCHIVE_LIMIT))
    with patch.object(collect.urllib.request, "urlopen", lambda *_a, **_k: resp):
        client = collect.GitHubClient(token="t")
        with pytest.raises(collect.CollectionError, match="exceeds"):
            client.download_artifact("https://example/archive/42")
    # Stops one byte past the limit instead of buffering the whole body.
    assert resp.bytes_read == SMALL_ARCHIVE_LIMIT + 1


def test_download_rejects_body_longer_than_its_content_length(small_limits) -> None:
    resp = _FakeResponse(b"x" * (2 * SMALL_ARCHIVE_LIMIT), headers={"Content-Length": "10"})
    with patch.object(collect.urllib.request, "urlopen", lambda *_a, **_k: resp):
        client = collect.GitHubClient(token="t")
        with pytest.raises(collect.CollectionError, match="exceeds"):
            client.download_artifact("https://example/archive/42")


def test_download_returns_normal_archive(small_limits) -> None:
    body = _make_result_zip({"classification": "GREEN"})
    assert len(body) < SMALL_ARCHIVE_LIMIT
    resp = _FakeResponse(body, headers={"Content-Length": str(len(body))})
    with patch.object(collect.urllib.request, "urlopen", lambda *_a, **_k: resp):
        client = collect.GitHubClient(token="t")
        assert client.download_artifact("https://example/archive/42") == body


def test_main_continues_after_oversize_artifact(tmp_path: Path, small_limits) -> None:
    """A rejected artifact becomes a null row; the next repo is still collected."""
    repos_file = tmp_path / "repos.toml"
    repos_file.write_text(
        '[[repos]]\nname = "example-org/bomb"\n\n[[repos]]\nname = "example-org/ok"\n'
    )
    results_dir = tmp_path / "results"

    prefix = b'{"classification": "GREEN"}'
    bomb = _make_lying_zip(prefix + b" " * (64 * 1024), declared_size=len(prefix), crc_of=prefix)
    good_payload = {"schema_version": 1, "repo": "example-org/ok", "classification": "AMBER"}

    class PerRepoClient(FakeClient):
        def list_artifacts(self, repo: str, *, name: str) -> list:
            return [_artifact(archive_download_url=f"https://example/archive/{repo}")]

    client = PerRepoClient(
        workflow_runs={
            100: {
                "path": ".github/workflows/zeppelin-scan.yml",
                "head_sha": "deadbeefcafebabe1234567890abcdef12345678",
            }
        },
        files={
            (
                ".github/workflows/zeppelin-scan.yml",
                "deadbeefcafebabe1234567890abcdef12345678",
            ): APPROVED_WORKFLOW_YAML
        },
        archives={
            "https://example/archive/example-org/bomb": bomb,
            "https://example/archive/example-org/ok": _make_result_zip(good_payload),
        },
    )

    with patch.object(collect, "GitHubClient", return_value=client):
        rc = collect.main(
            [
                "--repos-file",
                str(repos_file),
                "--results-dir",
                str(results_dir),
                "--token",
                "ghp_test",
                "--max-age-days",
                "0",
            ]
        )

    assert rc == 0
    bomb_row = json.loads((results_dir / "example-org--bomb.json").read_text())
    assert bomb_row["classification"] is None
    assert "more than 1024 bytes" in bomb_row["error"]
    assert json.loads((results_dir / "example-org--ok.json").read_text()) == good_payload
