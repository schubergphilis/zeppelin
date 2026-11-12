"""Fetch Zeppelin scan result artifacts from onboarded repos.

Reads ``repos.toml`` and, for each listed repo, downloads the latest
``zeppelin-result`` artifact produced on the repo's default branch by the
approved reusable scan workflow. Accepted artifacts are unpacked and written
to ``results/<owner>--<repo>.json``. Repos with no eligible artifact get a
null-classification stub so the dashboard can render a "not scanned" row.

See:
- openspec/changes/central-scan-management/specs/ci-result-collection/spec.md
- openspec/changes/central-scan-management/design.md (Decisions 1, 2, 5, 8, 10)

This script intentionally uses stdlib only (``urllib``, ``tomllib``,
``zipfile``) so it can run on a fresh GitHub-hosted runner without extra
installs.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import logging
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger("zeppelin.collect")

GITHUB_API = "https://api.github.com"
USER_AGENT = "zeppelin-collect/1"
ARTIFACT_NAME = "zeppelin-result"
RESULT_FILENAME = "zeppelin-result.json"
DEFAULT_ALLOWED_WORKFLOW_REF = "schubergphilis/zeppelin/.github/workflows/scan.yml"
DEFAULT_MAX_AGE_DAYS = 90
# Size limits for untrusted artifact bytes. Anyone who can change the scan
# workflow of an onboarded repo controls the artifact, so a zip bomb must not
# be able to exhaust the collector's memory and abort the run for every repo.
# A real result file is about 1 KB, so these leave about 1000x headroom.
#
# MAX_RESULT_BYTES bounds the decompressed result entry. It is enforced by a
# streaming read, not by trusting ZipInfo.file_size: that field is declared by
# whoever built the zip, and zipfile decompresses the whole stream before
# truncating to it when read without a size.
MAX_RESULT_BYTES = 1024 * 1024
# MAX_ARCHIVE_BYTES bounds the downloaded (compressed) zip. It also bounds how
# many central-directory records zipfile parses before the entry count below
# can be checked.
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
# The artifact holds exactly one file (upload-artifact of zeppelin-result.json).
# 16 leaves room for a future companion file while rejecting archives padded
# with entries, which no legitimate upload produces.
MAX_ARCHIVE_ENTRIES = 16
# Only these compression methods are read. The bounded read relies on zipfile
# passing a length limit to the decompressor, which the standard library does
# for deflate (and stored needs none) but not for bzip2, LZMA or zstd on every
# supported Python 3.13/3.14 patch release. upload-artifact writes deflate.
ALLOWED_COMPRESSION_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
_DOWNLOAD_CHUNK_BYTES = 64 * 1024
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
# Segments that match REPO_NAME_RE but are path-traversal specials. Rejected
# explicitly so a poisoned repos.toml can't steer writes out of results/.
_REPO_NAME_FORBIDDEN_SEGMENTS = {".", ".."}


def _is_valid_repo_name(name: str) -> bool:
    if not REPO_NAME_RE.match(name):
        return False
    owner, repo = name.split("/", 1)
    return owner not in _REPO_NAME_FORBIDDEN_SEGMENTS and repo not in _REPO_NAME_FORBIDDEN_SEGMENTS


@dataclass(frozen=True, slots=True)
class RepoEntry:
    """An onboarded repo as declared in repos.toml."""

    name: str  # "owner/repo"


@dataclass(frozen=True, slots=True)
class Artifact:
    """Metadata for a zeppelin-result artifact returned by the GH API."""

    id: int
    archive_download_url: str
    created_at: str
    expired: bool
    workflow_run_id: int
    head_branch: str | None
    head_sha: str | None


class CollectionError(Exception):
    """Raised when an artifact cannot be collected for a repo."""


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )

    token = args.token or os.environ.get("GITHUB_TOKEN")
    if not token:
        logger.error("no GitHub token: pass --token or set GITHUB_TOKEN")
        return 2

    try:
        repos = load_repos(args.repos_file)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        logger.error("cannot read repos file %s: %s", args.repos_file, exc)
        return 2

    args.results_dir.mkdir(parents=True, exist_ok=True)

    client = GitHubClient(token=token)
    failures = 0
    for repo in repos:
        out_path = args.results_dir / result_filename(repo.name)
        try:
            payload = collect_repo(
                repo,
                client=client,
                allowed_workflow_ref=args.allowed_workflow_ref,
                max_age_days=args.max_age_days,
            )
        except CollectionError as exc:
            logger.warning("%s: %s", repo.name, exc)
            payload = _missing_result(repo.name, reason=str(exc))
            failures += 1
        except Exception as exc:
            # One bad repo must not halt the batch — record and move on.
            logger.exception("%s: unexpected error", repo.name)
            payload = _missing_result(repo.name, reason=f"unexpected error: {exc}")
            failures += 1
        _write_result(out_path, payload)
        logger.info("%s -> %s", repo.name, out_path.name)

    logger.info(
        "collected %d repo(s); %d failure(s) recorded as null classification",
        len(repos),
        failures,
    )
    # Exit 0 even on partial failure: the null-result JSON is the failure signal
    # for the dashboard. Only hard startup errors (bad config / no token) return
    # non-zero.
    return 0


# ---------------------------------------------------------------------------
# Configuration loading
# ---------------------------------------------------------------------------


def load_repos(path: Path) -> list[RepoEntry]:
    """Parse ``repos.toml`` into a list of ``RepoEntry``.

    Invalid entries raise ``ValueError``.
    """
    with path.open("rb") as fp:
        data = tomllib.load(fp)
    raw = data.get("repos")
    if not isinstance(raw, list):
        raise ValueError("repos.toml must contain a [[repos]] array")
    out: list[RepoEntry] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"repos[{idx}] must be a table")
        name = item.get("name")
        if not isinstance(name, str) or not _is_valid_repo_name(name):
            raise ValueError(f"repos[{idx}].name must match 'owner/repo' (got {name!r})")
        if name in seen:
            raise ValueError(f"duplicate repo in repos.toml: {name}")
        seen.add(name)
        out.append(RepoEntry(name=name))
    return out


# ---------------------------------------------------------------------------
# Filesystem layout
# ---------------------------------------------------------------------------


def result_filename(repo_name: str) -> str:
    """Deterministic safe filename for a repo result.

    Per spec ``ci-result-collection`` (Requirement: result-storage):
    ``<owner>--<repo>.json``. Repo names are validated against
    ``REPO_NAME_RE`` before reaching this function, so the output is always
    a single path component with no traversal risk.
    """
    if not _is_valid_repo_name(repo_name):
        raise ValueError(f"refusing to sanitize unsafe repo name: {repo_name!r}")
    return repo_name.replace("/", "--") + ".json"


# ---------------------------------------------------------------------------
# Per-repo collection
# ---------------------------------------------------------------------------


def collect_repo(
    repo: RepoEntry,
    *,
    client: GitHubClient,
    allowed_workflow_ref: str,
    max_age_days: int,
) -> dict:
    """Fetch, verify, and parse the latest eligible artifact for ``repo``.

    Raises ``CollectionError`` on any failure; the caller converts that to
    a null-classification result.
    """
    default_branch = client.get_default_branch(repo.name)
    artifacts = client.list_artifacts(repo.name, name=ARTIFACT_NAME)

    eligible = [
        a
        for a in artifacts
        if not a.expired and (a.head_branch is None or a.head_branch == default_branch)
    ]
    if not eligible:
        raise CollectionError(f"no non-expired {ARTIFACT_NAME!r} artifact on {default_branch}")

    # GH returns artifacts sorted by created_at desc, but don't rely on it.
    eligible.sort(key=lambda a: a.created_at, reverse=True)
    latest = eligible[0]

    if _is_stale(latest.created_at, max_age_days):
        raise CollectionError(
            f"latest artifact created {latest.created_at} is older than " f"{max_age_days} days"
        )

    # Provenance: the workflow run that produced this artifact must reference
    # the approved reusable workflow. We fetch the caller workflow YAML at
    # the run's head_sha and look for a matching `uses:` line. This is
    # metadata-based, not cryptographic — see design.md Decision 8.
    _verify_provenance(
        client=client,
        repo=repo.name,
        workflow_run_id=latest.workflow_run_id,
        head_sha=latest.head_sha,
        allowed_workflow_ref=allowed_workflow_ref,
    )

    archive = client.download_artifact(latest.archive_download_url)
    return _extract_result_json(archive)


def _verify_provenance(
    *,
    client: GitHubClient,
    repo: str,
    workflow_run_id: int,
    head_sha: str | None,
    allowed_workflow_ref: str,
) -> None:
    run = client.get_workflow_run(repo, workflow_run_id)
    workflow_path = run.get("path")
    if not isinstance(workflow_path, str) or not workflow_path:
        raise CollectionError(f"workflow run {workflow_run_id} has no path; rejecting artifact")

    # The caller workflow lives at workflow_path inside `repo` at head_sha.
    # Read its YAML and confirm it uses the approved reusable workflow.
    ref = head_sha or run.get("head_sha")
    if not isinstance(ref, str) or not ref:
        raise CollectionError("workflow run has no head_sha; cannot verify provenance")

    yaml_text = client.get_file_contents(repo=repo, path=workflow_path, ref=ref)
    if not _yaml_uses_workflow(yaml_text, allowed_workflow_ref):
        raise CollectionError(
            f"workflow {workflow_path}@{ref[:7]} does not use approved "
            f"reusable workflow {allowed_workflow_ref!r}"
        )


def _yaml_uses_workflow(yaml_text: str, allowed_workflow_ref: str) -> bool:
    """Return True iff ``yaml_text`` contains ``uses: <allowed>@<anything>``.

    We match on a ``uses:`` key whose value is the approved reusable workflow
    path with any ``@ref`` suffix. This is a deliberately textual check — full
    YAML parsing is overkill for a single-line directive and would add a
    dependency.
    """
    # Match `uses:` followed by optional whitespace, optional quotes, the path,
    # then `@` and a non-whitespace ref. Allow surrounding quotes and comments.
    escaped = re.escape(allowed_workflow_ref)
    pattern = re.compile(rf"""(?m)^\s*uses:\s*['"]?{escaped}@\S+['"]?\s*(#.*)?$""")
    return bool(pattern.search(yaml_text))


def _extract_result_json(archive: bytes) -> dict:
    """Pull ``zeppelin-result.json`` out of the artifact zip.

    The entry is read with a bounded streaming read so that memory use stays
    around ``MAX_RESULT_BYTES`` whatever the archive's headers claim.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            entries = zf.infolist()
            if len(entries) > MAX_ARCHIVE_ENTRIES:
                raise CollectionError(
                    f"artifact zip has {len(entries)} entries; at most "
                    f"{MAX_ARCHIVE_ENTRIES} are accepted"
                )
            try:
                info = zf.getinfo(RESULT_FILENAME)
            except KeyError as exc:
                raise CollectionError(f"artifact zip missing {RESULT_FILENAME!r}") from exc
            raw = _read_entry_bounded(zf, info)
    except zipfile.BadZipFile as exc:
        raise CollectionError(f"artifact is not a valid zip: {exc}") from exc

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectionError(f"{RESULT_FILENAME} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise CollectionError(f"{RESULT_FILENAME} must be a JSON object")
    return payload


def _read_entry_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read one zip entry, decompressing at most ``MAX_RESULT_BYTES + 1`` bytes.

    ``info.file_size`` comes from the archive and may lie. zipfile truncates
    output to it, which would hide a stream that is really much larger (and
    accept a truncated prefix as the result). So the entry is opened through
    a copy that declares one byte more than the limit and is read for at most
    that many bytes: the read stops at the real end of the stream or one byte
    past the limit, whichever is first, and the true length is compared with
    the declared one.

    The copy also drops the CRC, because zipfile checks it whenever the read
    reaches the declared size, which for an oversize stream would report a
    CRC mismatch instead of the size problem. The CRC is verified here
    instead, once the length is known to be right.

    Entries that are not stored or deflate are rejected before opening (see
    ``ALLOWED_COMPRESSION_METHODS``), because the read is not bounded for them.
    """
    if info.compress_type not in ALLOWED_COMPRESSION_METHODS:
        raise CollectionError(
            f"{RESULT_FILENAME} uses zip compression method {info.compress_type}; "
            "only stored (0) and deflate (8) are accepted"
        )
    if info.file_size > MAX_RESULT_BYTES:
        raise CollectionError(
            f"{RESULT_FILENAME} declares {info.file_size} bytes, which exceeds the "
            f"{MAX_RESULT_BYTES}-byte limit"
        )
    probe = copy.copy(info)
    probe.file_size = MAX_RESULT_BYTES + 1
    del probe.CRC  # ZipExtFile skips its own CRC check when the attribute is absent
    with zf.open(probe) as fp:
        raw = fp.read(MAX_RESULT_BYTES + 1)
    if len(raw) > MAX_RESULT_BYTES:
        raise CollectionError(
            f"{RESULT_FILENAME} inflates to more than {MAX_RESULT_BYTES} bytes "
            f"(declares {info.file_size})"
        )
    if len(raw) != info.file_size:
        raise CollectionError(
            f"{RESULT_FILENAME} declares {info.file_size} bytes but contains {len(raw)}"
        )
    if zlib.crc32(raw) != info.CRC:
        raise CollectionError(f"{RESULT_FILENAME} fails its CRC-32 check")
    return raw


def _read_capped(resp, limit: int) -> bytes:
    """Read ``resp`` to EOF, raising ``CollectionError`` past ``limit`` bytes.

    Reads in chunks and stops one byte past the limit, so an oversized or
    endless body never sits in memory in full.
    """
    buf = bytearray()
    while len(buf) <= limit:
        chunk = resp.read(min(_DOWNLOAD_CHUNK_BYTES, limit + 1 - len(buf)))
        if not chunk:
            return bytes(buf)
        buf += chunk
    raise CollectionError(f"artifact download exceeds the {limit}-byte limit")


def _is_stale(created_at_iso: str, max_age_days: int) -> bool:
    if max_age_days <= 0:
        return False
    try:
        created = datetime.strptime(created_at_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        # Unknown format — don't reject on a parser edge case.
        return False
    age = datetime.now(UTC) - created
    return age.days > max_age_days


def _missing_result(repo_name: str, *, reason: str) -> dict:
    """Null-classification stub for repos with no eligible artifact."""
    return {
        "schema_version": 1,
        "repo": repo_name,
        "classification": None,
        "org_config_loaded": None,
        "scanned_at": None,
        "error": reason,
    }


def _write_result(path: Path, payload: dict) -> None:
    """Write the result JSON with a stable trailing newline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------
# GitHub API client
# ---------------------------------------------------------------------------


class GitHubClient:
    """Tiny GitHub REST API client using stdlib urllib.

    Responsibilities intentionally narrow: list artifacts, fetch workflow
    runs, read file contents, download zip artifacts. Follows redirects on
    artifact downloads (the initial URL returns a 302 to cloud storage).
    """

    def __init__(self, *, token: str, api_base: str = GITHUB_API) -> None:
        self._token = token
        self._api_base = api_base.rstrip("/")

    # -- public -----------------------------------------------------------

    def get_default_branch(self, repo: str) -> str:
        data = self._get_json(f"/repos/{repo}")
        branch = data.get("default_branch")
        if not isinstance(branch, str) or not branch:
            raise CollectionError(f"{repo}: GH API returned no default_branch")
        return branch

    def list_artifacts(self, repo: str, *, name: str) -> list[Artifact]:
        """Return all artifacts named ``name`` for ``repo`` (paginated)."""
        out: list[Artifact] = []
        page = 1
        while True:
            query = urllib.parse.urlencode({"name": name, "per_page": 100, "page": page})
            data = self._get_json(f"/repos/{repo}/actions/artifacts?{query}")
            artifacts = data.get("artifacts")
            if not isinstance(artifacts, list):
                break
            for raw in artifacts:
                parsed = _parse_artifact(raw)
                if parsed is not None:
                    out.append(parsed)
            # Total count tells us when to stop; fall back to length check.
            total = data.get("total_count")
            if isinstance(total, int) and len(out) >= total:
                break
            if len(artifacts) < 100:
                break
            page += 1
            if page > 50:  # defensive cap: 5000 artifacts is plenty
                break
        return out

    def get_workflow_run(self, repo: str, run_id: int) -> dict:
        return self._get_json(f"/repos/{repo}/actions/runs/{run_id}")

    def get_file_contents(self, *, repo: str, path: str, ref: str) -> str:
        """Fetch raw file bytes via the contents API, decoded as UTF-8."""
        query = urllib.parse.urlencode({"ref": ref})
        url = f"{self._api_base}/repos/{repo}/contents/{_quote_path(path)}?{query}"
        req = urllib.request.Request(
            url,
            headers={
                **self._auth_headers(),
                "Accept": "application/vnd.github.raw+json",
            },
        )
        with urllib.request.urlopen(req) as resp:
            body = resp.read()
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CollectionError(f"{repo}:{path}@{ref[:7]} is not UTF-8") from exc

    def download_artifact(self, archive_download_url: str) -> bytes:
        """Download an artifact zip. Follows GH's 302 redirect.

        Rejects archives larger than ``MAX_ARCHIVE_BYTES``: up front when the
        response declares a ``Content-Length``, and in any case by never
        reading more than one byte past the limit.
        """
        req = urllib.request.Request(
            archive_download_url,
            headers=self._auth_headers(),
        )
        with urllib.request.urlopen(req) as resp:
            try:
                declared = int(resp.headers.get("Content-Length", ""))
            except ValueError:
                declared = None  # absent or malformed: the capped read still applies
            if declared is not None and declared > MAX_ARCHIVE_BYTES:
                raise CollectionError(
                    f"artifact download Content-Length {declared} exceeds the "
                    f"{MAX_ARCHIVE_BYTES}-byte limit"
                )
            return _read_capped(resp, MAX_ARCHIVE_BYTES)

    # -- internal ---------------------------------------------------------

    def _auth_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT,
        }

    def _get_json(self, path_or_url: str) -> dict:
        url = path_or_url if path_or_url.startswith("http") else f"{self._api_base}{path_or_url}"
        req = urllib.request.Request(url, headers=self._auth_headers())
        try:
            with urllib.request.urlopen(req) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raise CollectionError(f"GH API {exc.code} {exc.reason} for {path_or_url}") from exc
        except urllib.error.URLError as exc:
            raise CollectionError(f"GH API network error for {path_or_url}: {exc}") from exc
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CollectionError(f"GH API returned non-JSON for {path_or_url}: {exc}") from exc
        if not isinstance(data, dict):
            raise CollectionError(f"GH API returned non-object for {path_or_url}")
        return data


def _parse_artifact(raw: object) -> Artifact | None:
    if not isinstance(raw, dict):
        return None
    try:
        aid = int(raw["id"])
        download = str(raw["archive_download_url"])
        created = str(raw["created_at"])
        expired = bool(raw.get("expired", False))
    except (KeyError, TypeError, ValueError):
        return None
    run = raw.get("workflow_run") or {}
    if not isinstance(run, dict):
        run = {}
    run_id_raw = run.get("id")
    try:
        run_id = int(run_id_raw) if run_id_raw is not None else 0
    except (TypeError, ValueError):
        run_id = 0
    head_branch = run.get("head_branch")
    head_sha = run.get("head_sha")
    return Artifact(
        id=aid,
        archive_download_url=download,
        created_at=created,
        expired=expired,
        workflow_run_id=run_id,
        head_branch=head_branch if isinstance(head_branch, str) else None,
        head_sha=head_sha if isinstance(head_sha, str) else None,
    )


def _quote_path(path: str) -> str:
    """URL-encode each path segment while keeping slashes."""
    return "/".join(urllib.parse.quote(seg, safe="") for seg in path.split("/"))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="collect.py",
        description="Fetch Zeppelin scan result artifacts from onboarded repos.",
    )
    p.add_argument(
        "--repos-file",
        type=Path,
        default=Path("repos.toml"),
        help="Path to repos.toml (default: ./repos.toml)",
    )
    p.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results"),
        help="Directory to write <owner>--<repo>.json into (default: ./results)",
    )
    p.add_argument(
        "--allowed-workflow-ref",
        default=os.environ.get("ZEPPELIN_ALLOWED_WORKFLOW_REF", DEFAULT_ALLOWED_WORKFLOW_REF),
        help=(
            "Reusable workflow path the caller workflow must reference "
            f"(default: {DEFAULT_ALLOWED_WORKFLOW_REF})"
        ),
    )
    p.add_argument(
        "--max-age-days",
        type=int,
        default=int(os.environ.get("ZEPPELIN_MAX_ARTIFACT_AGE_DAYS", DEFAULT_MAX_AGE_DAYS)),
        help=(
            "Reject artifacts older than this many days "
            f"(default: {DEFAULT_MAX_AGE_DAYS}; 0 disables the check)"
        ),
    )
    p.add_argument(
        "--token",
        default=None,
        help="GitHub token (falls back to GITHUB_TOKEN env var)",
    )
    return p.parse_args(argv)


if __name__ == "__main__":
    raise SystemExit(main())
