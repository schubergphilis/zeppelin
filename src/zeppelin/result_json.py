"""Result JSON output for central scan management.

Produces a repository-level summary of a scan, without any finding-level
detail. Consumed by the central config repo's collection workflow and
rendered on the dashboard. Schema is defined in
`openspec/changes/central-scan-management/design.md` (Decision 7) and
`docs/ARCHITECTURE.md` (Result JSON Schema).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import zeppelin
from zeppelin.gitutil import git_head_sha, inspect_git
from zeppelin.models import (
    AllowSource,
    Category,
    ScanResult,
    TrustLevel,
    files_not_read_summary,
    narrowing_summary,
)
from zeppelin.plugins.base import registry

SCHEMA_VERSION = 1


def build_result_json(
    result: ScanResult,
    *,
    scan_root: Path,
    org_config_dir: Path | None = None,
    include_timing: bool = False,
    scan_mode: str = "full",
    base_ref: str | None = None,
) -> dict:
    """Build the result JSON payload for a completed scan.

    Args:
        result: The ScanResult from a completed scan. ``plugins_enabled`` and
            ``plugin_versions`` are sourced from ``result.plugins_ran`` (the
            plugins that actually executed); ``plugins_skipped`` is sourced
            from ``result.plugins_skipped`` and ``plugin_errors`` from
            ``result.plugin_errors`` (names only, never the exception text).
        scan_root: The directory that was scanned (used for git inspection).
        org_config_dir: The directory passed via ``--org-config``, or None.
        include_timing: When True, add a top-level ``timing`` block with
            ``total_seconds`` and per-plugin elapsed seconds. Default False
            leaves the payload byte-identical to consumers that don't opt in.
        scan_mode: ``"full"`` when this payload is an authoritative inventory
            of the repository named by its own ``repo``/``ref``/``sha``,
            ``"partial"`` when the scan covered less than that repository (an
            explicit target set — multi-path or single-file — or a full walk
            rooted below the git top level), ``"diff"`` when the scan was
            constrained via ``--changed-since``. Always emitted as ``scan_mode``
            so any consumer can detect a result that is not a full inventory
            and never mistake it for an authoritative one.
        base_ref: The git base ref passed to ``--changed-since``. Emitted as
            ``base_ref`` only when ``scan_mode == "diff"``.

    Returns:
        A JSON-serializable dict matching the schema in design.md Decision 7.
    """
    git = inspect_git(scan_root)
    org_loaded, org_ref = _inspect_org_config(org_config_dir)

    plugins_ran = list(result.plugins_ran)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": git.repo,
        "ref": git.ref,
        "sha": git.sha,
        "scanned_at": _utc_now_iso(),
        "scan_mode": scan_mode,
        "classification": result.tlp_level.value.upper(),
        "zeppelin_version": _zeppelin_version(),
        "org_config_loaded": org_loaded,
        "org_config_ref": org_ref,
        "plugins_enabled": plugins_ran,
        "plugin_versions": _plugin_versions(plugins_ran),
        "plugins_skipped": [
            {"name": skip.name, "reason": skip.reason} for skip in result.plugins_skipped
        ],
        # Name only: exception text is free-form and can embed file paths, which
        # this payload guarantees it never carries.
        "plugin_errors": [{"name": error.name} for error in result.plugin_errors],
        "summary": _build_summary(result),
        "by_category": _build_by_category(result),
        # Counts and names only: this payload never carries a file path or a
        # value of the repository's configuration.
        "scan_coverage": {
            "files_not_read": files_not_read_summary(result.files_not_read),
            "narrowed_by_repo_config": narrowing_summary(result.narrowing),
        },
    }
    if scan_mode == "diff":
        payload["base_ref"] = base_ref
    if include_timing:
        payload["timing"] = {
            "total_seconds": result.total_seconds,
            "phases": dict(result.phase_timings),
            "plugins": dict(result.timings),
        }
    return payload


def write_result_json(payload: dict, stream) -> None:
    """Write the result JSON payload to ``stream`` with a stable layout."""
    json.dump(payload, stream, indent=2, sort_keys=False)
    stream.write("\n")


def _utc_now_iso() -> str:
    """UTC timestamp in ISO-8601 format with ``Z`` suffix (seconds precision)."""
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _zeppelin_version() -> str:
    """Return the installed Zeppelin version or "0.0.0" if unavailable.

    Falling back to "0.0.0" signals to downstream consumers that the scan
    was produced by a non-distribution install (running from source without
    `pip install`). Emit a stderr warning so the fallback surfaces in CI
    job logs rather than silently propagating into result JSON.
    """
    if zeppelin.__version__ == zeppelin.FALLBACK_VERSION:
        import sys

        sys.stderr.write(
            "warning: zeppelin distribution metadata not found; "
            f"stamping result JSON with tool_version={zeppelin.FALLBACK_VERSION}. "
            "Install zeppelin with `pip install` to get a real version.\n"
        )
    return zeppelin.__version__


def _plugin_versions(names: list[str]) -> dict[str, str]:
    """Map plugin name to version for the plugins that ran."""
    versions: dict[str, str] = {}
    for name in names:
        meta = registry.get_metadata(name)
        if meta is None:
            continue
        versions[name] = str(meta.get("version", "?"))
    return versions


def _build_summary(result: ScanResult) -> dict:
    """Build the summary block: trust-level breakdown + org/repo allowed split.

    ``total_findings`` counts every finding reported by the pipeline (active
    + allowed) but excludes findings that fell below the low confidence
    threshold — those are captured under ``suppressed``.
    """
    confirmed = 0
    review = 0
    low = 0
    for f in result.active_findings:
        if f.trust_level == TrustLevel.CONFIRMED:
            confirmed += 1
        elif f.trust_level == TrustLevel.REVIEW:
            review += 1
        elif f.trust_level == TrustLevel.LOW:
            low += 1

    allowed_by_org = 0
    allowed_by_repo = 0
    for f in result.allowed_findings:
        if f.allow_source == AllowSource.ORG_FILE:
            allowed_by_org += 1
        else:
            # FILE, INLINE, or unknown all count as repo-level.
            allowed_by_repo += 1

    return {
        "total_findings": len(result.findings),
        "confirmed": confirmed,
        "review": review,
        "low": low,
        "suppressed": len(result.suppressed),
        "allowed": len(result.allowed_findings),
        "allowed_by_org": allowed_by_org,
        "allowed_by_repo": allowed_by_repo,
    }


def _build_by_category(result: ScanResult) -> dict[str, int]:
    """Active finding counts grouped by Category (uppercase keys).

    Matches the order documented in ARCHITECTURE.md: SECRET, PII,
    INFRASTRUCTURE, CUSTOM. Allowed findings are excluded — they are not
    active.
    """
    counts: dict[str, int] = {
        Category.SECRET.name: 0,
        Category.PII.name: 0,
        Category.INFRASTRUCTURE.name: 0,
        Category.CUSTOM.name: 0,
    }
    for f in result.active_findings:
        key = f.category.name
        if key in counts:
            counts[key] += 1
    return counts


def _inspect_org_config(org_config_dir: Path | None) -> tuple[bool, str | None]:
    """Determine org_config_loaded and org_config_ref.

    ``org_config_loaded`` is true iff the flag was provided AND at least
    one of ``.zeppelin.toml`` or ``.zeppelin-allow`` exists in the directory.
    ``org_config_ref`` is the git commit SHA of the org config directory if
    it is inside a git repository, otherwise null.
    """
    if org_config_dir is None:
        return False, None

    if not org_config_dir.is_dir():
        return False, None

    toml_present = (org_config_dir / ".zeppelin.toml").is_file()
    allow_present = (org_config_dir / ".zeppelin-allow").is_file()
    if not (toml_present or allow_present):
        return False, None

    ref = git_head_sha(org_config_dir)
    return True, ref
