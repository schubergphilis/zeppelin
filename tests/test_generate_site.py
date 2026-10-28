"""Tests for scripts/generate_site.py — the central-scan dashboard generator.

Bound to:
- openspec/changes/central-scan-management/specs/ci-dashboard/spec.md
- openspec/changes/central-scan-management/design.md (Decision 9)
- task §6 in openspec/changes/central-scan-management/tasks.md

The generator must:
1. HTML-escape every value it reaches (untrusted per-repo artifacts).
2. Render null-classification repos as "not scanned".
3. Flag stale scans (>14d warning, >30d critical).
4. Tolerate missing optional fields ("N/A", no KeyError).
5. Be deterministic for a fixed input set.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "generate_site.py"


def _load_module():
    """Import scripts/generate_site.py as a module.

    Done dynamically because `scripts/` is not on the import path. Skips
    the whole test module if Jinja2 is not installed — the script is only
    expected to run in environments with the ``central-scan`` extra.
    """
    pytest.importorskip("jinja2")
    spec = importlib.util.spec_from_file_location("generate_site", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_site"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def gs():
    return _load_module()


@pytest.fixture()
def now():
    return datetime(2026, 4, 17, 12, 0, 0, tzinfo=UTC)


def _full_payload(**overrides):
    payload = {
        "schema_version": 1,
        "repo": "example-org/repo-a",
        "ref": "main",
        "sha": "abc1234",
        "scanned_at": "2026-04-15T14:30:00Z",
        "classification": "AMBER",
        "zeppelin_version": "1.2.0",
        "org_config_loaded": True,
        "org_config_ref": "def5678",
        "plugins_enabled": ["regex_pii"],
        "plugin_versions": {"regex_pii": "2.1.0"},
        "summary": {
            "total_findings": 42,
            "confirmed": 5,
            "review": 12,
            "low": 20,
            "suppressed": 5,
            "allowed": 15,
            "allowed_by_org": 8,
            "allowed_by_repo": 7,
        },
        "by_category": {"SECRET": 0, "PII": 3, "INFRASTRUCTURE": 14, "CUSTOM": 0},
    }
    payload.update(overrides)
    return payload


def _stub_payload(**overrides):
    payload = {
        "repo": "example-org/repo-missing",
        "classification": None,
        "org_config_loaded": None,
        "scanned_at": None,
        "error": "no artifact found",
    }
    payload.update(overrides)
    return payload


def _write_results(tmp_path: Path, payloads: list[dict]) -> Path:
    results = tmp_path / "results"
    results.mkdir(parents=True)
    for i, p in enumerate(payloads):
        (results / f"repo-{i}.json").write_text(json.dumps(p), encoding="utf-8")
    return results


# ---- HTML escaping ---------------------------------------------------------


def test_repo_name_with_script_tag_is_escaped(gs, tmp_path, now):
    """A malicious repo name must not be rendered as raw HTML."""
    payload = _full_payload(repo="<script>alert(1)</script>")
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "<script>alert(1)</script>" not in html, (
        "Raw script payload leaked into the rendered HTML — autoescape broken."
    )
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_ref_with_script_tag_is_escaped(gs, tmp_path, now):
    """Refs come from untrusted artifacts — must also be escaped."""
    payload = _full_payload(ref="<script>x</script>")
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    # The ref is not rendered visibly in the current template (it lives in
    # the RepoRow only), but if it ever gets added we still assert no raw tag
    # can appear anywhere in the output.
    assert "<script>x</script>" not in html


def test_error_message_is_escaped(gs, tmp_path, now):
    """Stub rows carry an error string — must be HTML-escaped."""
    payload = _stub_payload(error="<img src=x onerror=alert(1)>")
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


# ---- Null-classification / "not scanned" ----------------------------------


def test_null_classification_rendered_as_not_scanned(gs, tmp_path, now):
    payload = _stub_payload()
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "badge-grey" in html
    assert "not scanned" in html
    # Row is also tagged for the JS filter so "Not scanned" filter works
    assert 'data-class="__none__"' in html


def test_stub_does_not_render_numeric_counts(gs, tmp_path, now):
    """A stub has no summary — counts render as N/A, not as 0."""
    payload = _stub_payload()
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    # Four N/A cells at minimum from the missing summary + org-config unknown
    assert html.count("N/A") >= 4


# ---- Staleness -------------------------------------------------------------


def test_fresh_repo_has_no_stale_indicator(gs, tmp_path, now):
    payload = _full_payload(scanned_at="2026-04-16T09:00:00Z")  # 1 day old
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert 'data-stale="fresh"' in html
    assert "stale &gt;" not in html


def test_warning_stale_repo_is_flagged(gs, tmp_path, now):
    """>14d but <30d → warning."""
    payload = _full_payload(scanned_at="2026-04-01T00:00:00Z")  # 16 days old
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert 'data-stale="warning"' in html
    assert "stale-warning" in html


def test_critical_stale_repo_is_flagged(gs, tmp_path, now):
    """>30d → critical (spec scenario: 45 days old)."""
    payload = _full_payload(scanned_at="2026-03-03T00:00:00Z")  # 45 days old
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert 'data-stale="critical"' in html
    assert "stale-critical" in html
    assert re.search(r"stale &gt;30d", html)


def test_unparseable_timestamp_is_unknown_not_crash(gs, tmp_path, now):
    payload = _full_payload(scanned_at="not-a-timestamp")
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert 'data-stale="unknown"' in html


# ---- Missing-field tolerance ----------------------------------------------


def test_missing_optional_fields_render_as_na(gs, tmp_path, now):
    """Schema drift: older schemas may lack org_config_ref, summary keys, etc."""
    payload = {
        "schema_version": 1,
        "repo": "example-org/old-repo",
        "classification": "GREEN",
        "scanned_at": "2026-04-16T10:00:00Z",
        # deliberately: no summary, no org_config_loaded, no ref, no sha
    }
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "example-org/old-repo" in html
    assert "N/A" in html
    assert "badge-green" in html


def test_completely_empty_payload_does_not_crash(gs, tmp_path, now):
    """The ultimate schema drift: an empty object. Must render a row, not crash."""
    results = _write_results(tmp_path, [{}])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "N/A" in html
    assert "badge-grey" in html


def test_empty_results_dir_produces_empty_table(gs, tmp_path, now):
    results = tmp_path / "results"
    results.mkdir()
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    # Table exists, but no data rows
    assert '<table id="dash">' in html
    assert "<tbody>" in html
    assert "0 repos" in html


def test_missing_results_dir_does_not_crash(gs, tmp_path, now):
    html = gs.generate(
        tmp_path / "does-not-exist",
        tmp_path / "site" / "index.html",
        now=now,
        generated_at=now,
    )
    assert "0 repos" in html


def test_malformed_json_is_skipped(gs, tmp_path, now, capsys):
    results = tmp_path / "results"
    results.mkdir()
    (results / "good.json").write_text(json.dumps(_full_payload()), encoding="utf-8")
    (results / "bad.json").write_text("{not json", encoding="utf-8")

    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "example-org/repo-a" in html
    assert "1 repo" in html  # only the good one
    captured = capsys.readouterr()
    assert "bad.json" in captured.err


# ---- Determinism -----------------------------------------------------------


def test_same_input_yields_identical_html(gs, tmp_path, now):
    """Golden determinism: same set of payloads + same generated_at → same bytes."""
    payloads = [
        _full_payload(repo="example-org/b-repo", classification="GREEN"),
        _full_payload(repo="example-org/a-repo", classification="RED"),
        _stub_payload(repo="example-org/c-repo"),
    ]

    results_one = _write_results(tmp_path / "one", payloads)
    results_two = _write_results(tmp_path / "two", payloads)

    html_one = gs.generate(
        results_one, tmp_path / "one" / "site" / "index.html", now=now, generated_at=now
    )
    html_two = gs.generate(
        results_two, tmp_path / "two" / "site" / "index.html", now=now, generated_at=now
    )

    assert html_one == html_two


def test_row_order_is_repo_name_alphabetical(gs, tmp_path, now):
    payloads = [
        _full_payload(repo="example-org/charlie", classification="GREEN"),
        _full_payload(repo="example-org/alpha", classification="RED"),
        _full_payload(repo="example-org/Bravo", classification="AMBER"),
    ]
    results = _write_results(tmp_path, payloads)
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    pos_alpha = html.index("example-org/alpha")
    pos_bravo = html.index("example-org/Bravo")
    pos_charlie = html.index("example-org/charlie")
    assert pos_alpha < pos_bravo < pos_charlie


# ---- Color-coded classification coverage ----------------------------------


def test_all_classification_states_rendered(gs, tmp_path, now):
    """Spec scenario: GREEN, AMBER, RED, null must each produce distinct badges."""
    payloads = [
        _full_payload(repo="example-org/green", classification="GREEN"),
        _full_payload(repo="example-org/amber", classification="AMBER"),
        _full_payload(repo="example-org/red", classification="RED"),
        _stub_payload(repo="example-org/none"),
    ]
    results = _write_results(tmp_path, payloads)
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "badge-green" in html
    assert "badge-amber" in html
    assert "badge-red" in html
    assert "badge-grey" in html


# ---- Legacy ORANGE compatibility ------------------------------------------


def test_legacy_orange_classification_normalised_to_amber(gs, tmp_path, now):
    """Pre-rename ORANGE results MUST render as AMBER (no orange badge leaks)."""
    payloads = [_full_payload(repo="example-org/legacy", classification="ORANGE")]
    results = _write_results(tmp_path, payloads)
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "badge-amber" in html
    assert "AMBER" in html
    assert "ORANGE" not in html
    assert "badge-orange" not in html


# ---- Clickable repo links --------------------------------------------------


def test_repo_name_renders_as_github_link(gs, tmp_path, now):
    """Each repo cell must render as a clickable link to its GitHub page."""
    payloads = [_full_payload(repo="example-org/repo-a", classification="GREEN")]
    results = _write_results(tmp_path, payloads)
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert 'href="https://github.com/example-org/repo-a"' in html
    # External link safety attributes
    assert 'target="_blank"' in html
    assert 'rel="noopener noreferrer"' in html


# ---- org_config_loaded flag -----------------------------------------------


def test_org_config_false_is_flagged(gs, tmp_path, now):
    payload = _full_payload(org_config_loaded=False)
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "flag-missing" in html
    assert "missing" in html


def test_org_config_true_shows_loaded(gs, tmp_path, now):
    payload = _full_payload(org_config_loaded=True)
    results = _write_results(tmp_path, [payload])
    html = gs.generate(results, tmp_path / "site" / "index.html", now=now, generated_at=now)

    assert "flag-ok" in html
    assert "loaded" in html
