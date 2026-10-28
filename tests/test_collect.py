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
import sys
import zipfile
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
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def read(self) -> bytes:
        return self._body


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
