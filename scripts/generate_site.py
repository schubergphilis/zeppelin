"""Generate the Zeppelin central-scan dashboard.

Reads ``results/*.json`` (one file per onboarded repo, produced by the
collection workflow) and renders a single static ``site/index.html`` page.

Two result shapes are accepted:

1. **Full result JSON** — schema defined in
   ``docs/ARCHITECTURE.md`` "Result JSON Schema".
2. **Null-classification stub** — written by the collection workflow when
   no artifact could be fetched for an onboarded repo. Minimum shape:
   ``{"repo": "owner/name", "classification": null, "scanned_at": null,
   "org_config_loaded": null, "error": "..."}``. Extra keys are tolerated.

Any other missing optional field renders as ``"N/A"`` — schema drift must
not crash the generator.

Rendering uses Jinja2 with ``autoescape=True``. Every value that reaches
the HTML is escaped, because repo names, refs, commit SHAs and error
messages originate from untrusted per-repo artifacts.

Usage:
    python scripts/generate_site.py --results-dir results --out site/index.html
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

STALE_WARNING_DAYS = 14
STALE_CRITICAL_DAYS = 30

NOT_SCANNED = "not scanned"
NA = "N/A"


@dataclass(frozen=True, slots=True)
class RepoRow:
    """A single row rendered in the dashboard table.

    Every field is a pre-computed, display-ready value. The template does
    no arithmetic or date math — it only escapes and emits.
    """

    repo: str
    classification: str | None  # "GREEN" | "AMBER" | "RED" | None
    total_findings: str
    confirmed: str
    review: str
    low: str
    allowed_total: str
    allowed_by_org: str
    allowed_by_repo: str
    scanned_at: str
    scanned_at_sort: str  # ISO-8601 or empty string, for stable column sort
    staleness: str  # "fresh" | "warning" | "critical" | "unknown"
    org_config_loaded: str  # "yes" | "no" | "unknown"
    error: str | None


_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Zeppelin Dashboard</title>
<style>
  :root {
    --bg: #0f1115;
    --panel: #161a22;
    --panel-alt: #1c2230;
    --text: #e6e9ef;
    --text-dim: #9aa3b2;
    --border: #272e3d;
    --green: #2ea043;
    --amber: #d18616;
    --red: #cf222e;
    --grey: #6e7781;
    --warning: #d4a017;
    --critical: #cf222e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
  }
  header {
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
    display: flex;
    gap: 24px;
    align-items: center;
    flex-wrap: wrap;
  }
  header h1 { margin: 0; font-size: 18px; font-weight: 600; }
  header .meta { color: var(--text-dim); font-size: 12px; }
  .controls {
    padding: 12px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-alt);
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
  }
  .controls input, .controls select {
    padding: 6px 10px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--text);
    border-radius: 4px;
    font-size: 13px;
  }
  .controls input { flex: 1; min-width: 200px; }
  main { padding: 16px 24px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--border); }
  th {
    background: var(--panel);
    cursor: pointer;
    user-select: none;
    font-weight: 600;
    white-space: nowrap;
    position: sticky;
    top: 0;
  }
  th:hover { background: var(--panel-alt); }
  th::after { content: ""; display: inline-block; width: 12px; }
  th.sort-asc::after { content: " \\25B2"; }
  th.sort-desc::after { content: " \\25BC"; }
  tr:hover td { background: var(--panel-alt); }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 12px;
    font-weight: 600;
    color: #fff;
  }
  .badge-green { background: var(--green); }
  .badge-amber { background: var(--amber); }
  .badge-red { background: var(--red); }
  .badge-grey { background: var(--grey); }
  .stale-warning { color: var(--warning); font-weight: 600; }
  .stale-critical { color: var(--critical); font-weight: 600; }
  .stale-fresh { color: var(--text-dim); }
  .stale-unknown { color: var(--text-dim); font-style: italic; }
  .flag-ok { color: var(--green); }
  .flag-missing { color: var(--warning); }
  .flag-unknown { color: var(--text-dim); }
  .error-note { color: var(--text-dim); font-style: italic; font-size: 12px; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .repo-name { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  .repo-name a { color: var(--text); text-decoration: none; }
  .repo-name a:hover { color: var(--text); text-decoration: underline; }
  .legend {
    color: var(--text-dim);
    font-size: 12px;
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
  }
  footer {
    padding: 12px 24px;
    border-top: 1px solid var(--border);
    color: var(--text-dim);
    font-size: 12px;
  }
</style>
</head>
<body>
<header>
  <h1>Zeppelin Dashboard</h1>
  <span class="meta">
    {{ repo_count }} repo{{ '' if repo_count == 1 else 's' }}
    &middot; generated {{ generated_at }}
  </span>
  <span class="legend">
    <span><span class="badge badge-green">GREEN</span> safe for AI</span>
    <span><span class="badge badge-amber">AMBER</span> review required</span>
    <span><span class="badge badge-red">RED</span> do not share</span>
    <span><span class="badge badge-grey">{{ not_scanned_label }}</span> no result</span>
  </span>
</header>

<div class="controls">
  <input id="filter" type="text" placeholder="Filter repos...">
  <select id="classFilter">
    <option value="">All classifications</option>
    <option value="GREEN">GREEN</option>
    <option value="AMBER">AMBER</option>
    <option value="RED">RED</option>
    <option value="__none__">Not scanned</option>
  </select>
  <select id="staleFilter">
    <option value="">All ages</option>
    <option value="fresh">Fresh</option>
    <option value="warning">Warning (&gt;{{ stale_warning_days }}d)</option>
    <option value="critical">Critical (&gt;{{ stale_critical_days }}d)</option>
    <option value="unknown">Unknown</option>
  </select>
</div>

<main>
<table id="dash">
  <thead>
    <tr>
      <th data-col="0" data-type="str">Repo</th>
      <th data-col="1" data-type="str">TLP</th>
      <th data-col="2" data-type="num">Findings</th>
      <th data-col="3" data-type="num">Confirmed</th>
      <th data-col="4" data-type="num">Review</th>
      <th data-col="5" data-type="num">Low</th>
      <th data-col="6" data-type="num">Allowed</th>
      <th data-col="7" data-type="num">Org allow</th>
      <th data-col="8" data-type="num">Repo allow</th>
      <th data-col="9" data-type="str">Last scan</th>
      <th data-col="10" data-type="str">Staleness</th>
      <th data-col="11" data-type="str">Org config</th>
    </tr>
  </thead>
  <tbody>
  {% for row in rows %}
    <tr data-class="{{ row.classification or '__none__' }}" data-stale="{{ row.staleness }}">
      <td class="repo-name">
        <a href="https://github.com/{{ row.repo }}"
           target="_blank" rel="noopener noreferrer">{{ row.repo }}</a>
        {% if row.error %}<div class="error-note">{{ row.error }}</div>{% endif %}
      </td>
      <td data-sort="{{ row.classification or 'ZZZ' }}">
        {% if row.classification == 'GREEN' %}
          <span class="badge badge-green">GREEN</span>
        {% elif row.classification == 'AMBER' %}
          <span class="badge badge-amber">AMBER</span>
        {% elif row.classification == 'RED' %}
          <span class="badge badge-red">RED</span>
        {% else %}
          <span class="badge badge-grey">{{ not_scanned_label }}</span>
        {% endif %}
      </td>
      <td class="num">{{ row.total_findings }}</td>
      <td class="num">{{ row.confirmed }}</td>
      <td class="num">{{ row.review }}</td>
      <td class="num">{{ row.low }}</td>
      <td class="num">{{ row.allowed_total }}</td>
      <td class="num">{{ row.allowed_by_org }}</td>
      <td class="num">{{ row.allowed_by_repo }}</td>
      <td data-sort="{{ row.scanned_at_sort }}">{{ row.scanned_at }}</td>
      <td class="stale-{{ row.staleness }}">
        {% if row.staleness == 'critical' %}stale &gt;{{ stale_critical_days }}d
        {% elif row.staleness == 'warning' %}stale &gt;{{ stale_warning_days }}d
        {% elif row.staleness == 'fresh' %}fresh
        {% else %}{{ not_applicable }}{% endif %}
      </td>
      <td>
        {% if row.org_config_loaded == 'yes' %}
          <span class="flag-ok" title="Org config loaded">loaded</span>
        {% elif row.org_config_loaded == 'no' %}
          <span class="flag-missing" title="Org config NOT loaded">missing</span>
        {% else %}
          <span class="flag-unknown">{{ not_applicable }}</span>
        {% endif %}
      </td>
    </tr>
  {% endfor %}
  </tbody>
</table>
</main>

<footer>
  Generated by <code>scripts/generate_site.py</code>. No external resources.
</footer>

<script>
(function(){
  var table = document.getElementById('dash');
  var tbody = table.tBodies[0];
  var rows = Array.prototype.slice.call(tbody.rows);
  var headers = table.tHead.rows[0].cells;

  function cellSortValue(cell, type) {
    var s = cell.getAttribute('data-sort');
    if (s === null) s = cell.textContent.trim();
    if (type === 'num') {
      var n = parseFloat(s);
      return isNaN(n) ? -Infinity : n;
    }
    return s.toLowerCase();
  }

  function sortBy(col, type, asc) {
    rows.sort(function(a, b){
      var va = cellSortValue(a.cells[col], type);
      var vb = cellSortValue(b.cells[col], type);
      if (va < vb) return asc ? -1 : 1;
      if (va > vb) return asc ? 1 : -1;
      return 0;
    });
    rows.forEach(function(r){ tbody.appendChild(r); });
  }

  Array.prototype.forEach.call(headers, function(th){
    th.addEventListener('click', function(){
      var col = parseInt(th.getAttribute('data-col'), 10);
      var type = th.getAttribute('data-type');
      var asc = !th.classList.contains('sort-asc');
      Array.prototype.forEach.call(headers, function(h){
        h.classList.remove('sort-asc');
        h.classList.remove('sort-desc');
      });
      th.classList.add(asc ? 'sort-asc' : 'sort-desc');
      sortBy(col, type, asc);
    });
  });

  var filterInput = document.getElementById('filter');
  var classSelect = document.getElementById('classFilter');
  var staleSelect = document.getElementById('staleFilter');

  function applyFilters() {
    var q = filterInput.value.toLowerCase();
    var cls = classSelect.value;
    var stale = staleSelect.value;
    rows.forEach(function(r){
      var text = r.textContent.toLowerCase();
      var matchesQ = q === '' || text.indexOf(q) !== -1;
      var matchesCls = cls === '' || r.getAttribute('data-class') === cls;
      var matchesStale = stale === '' || r.getAttribute('data-stale') === stale;
      r.style.display = (matchesQ && matchesCls && matchesStale) ? '' : 'none';
    });
  }

  filterInput.addEventListener('input', applyFilters);
  classSelect.addEventListener('change', applyFilters);
  staleSelect.addEventListener('change', applyFilters);
})();
</script>
</body>
</html>
"""


def load_results(results_dir: Path) -> list[dict[str, Any]]:
    """Load and parse every ``*.json`` in ``results_dir``.

    Malformed JSON is skipped with a stderr warning — one bad file should
    not break the whole dashboard. Files are loaded in filename order so
    output is deterministic.
    """
    if not results_dir.is_dir():
        return []
    payloads: list[dict[str, Any]] = []
    for path in sorted(results_dir.glob("*.json")):
        try:
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: skipping {path.name}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            print(f"warning: skipping {path.name}: not a JSON object", file=sys.stderr)
            continue
        payloads.append(data)
    return payloads


def _get(payload: dict[str, Any], key: str, default: Any = None) -> Any:
    """Dict.get that treats an explicit JSON null as 'missing'."""
    value = payload.get(key, default)
    return default if value is None else value


def _summary_field(payload: dict[str, Any], key: str) -> str:
    """Read ``summary[key]`` as a display string, or ``NA`` when absent."""
    summary = payload.get("summary")
    if not isinstance(summary, dict):
        return NA
    value = summary.get(key)
    if value is None:
        return NA
    return str(value)


def _classify(payload: dict[str, Any]) -> str | None:
    """Return the normalised TLP label or None for 'not scanned'.

    An explicit null classification or any unexpected value → None so the
    row is rendered in the grey 'not scanned' treatment.
    """
    value = payload.get("classification")
    if value is None:
        return None
    upper = str(value).upper()
    # Legacy ORANGE results (pre-rename) are normalised to AMBER so the
    # dashboard renders consistently while older artifacts are still in flight.
    if upper == "ORANGE":
        return "AMBER"
    if upper in {"GREEN", "AMBER", "RED"}:
        return upper
    return None


def _org_config_flag(payload: dict[str, Any]) -> str:
    """Map org_config_loaded to 'yes' | 'no' | 'unknown'."""
    value = payload.get("org_config_loaded")
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def _parse_scanned_at(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp (with optional trailing Z) to UTC."""
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.rstrip("Z")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _staleness(scanned: datetime | None, now: datetime) -> str:
    """Classify the row as fresh / warning / critical / unknown."""
    if scanned is None:
        return "unknown"
    age = now - scanned
    if age >= timedelta(days=STALE_CRITICAL_DAYS):
        return "critical"
    if age >= timedelta(days=STALE_WARNING_DAYS):
        return "warning"
    return "fresh"


def _repo_name(payload: dict[str, Any], fallback: str) -> str:
    value = payload.get("repo")
    if isinstance(value, str) and value:
        return value
    return fallback


def build_row(payload: dict[str, Any], *, now: datetime, fallback_repo: str = "") -> RepoRow:
    """Convert a result payload to a display-ready RepoRow."""
    repo = _repo_name(payload, fallback_repo or NA)
    classification = _classify(payload)
    scanned_dt = _parse_scanned_at(payload.get("scanned_at"))
    scanned_at_display = (
        scanned_dt.strftime("%Y-%m-%d %H:%M UTC") if scanned_dt is not None else NOT_SCANNED
    )
    scanned_at_sort = scanned_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if scanned_dt is not None else ""
    staleness = _staleness(scanned_dt, now)
    org_flag = _org_config_flag(payload)

    error_raw = payload.get("error")
    error = str(error_raw) if isinstance(error_raw, str) and error_raw else None

    return RepoRow(
        repo=repo,
        classification=classification,
        total_findings=_summary_field(payload, "total_findings"),
        confirmed=_summary_field(payload, "confirmed"),
        review=_summary_field(payload, "review"),
        low=_summary_field(payload, "low"),
        allowed_total=_summary_field(payload, "allowed"),
        allowed_by_org=_summary_field(payload, "allowed_by_org"),
        allowed_by_repo=_summary_field(payload, "allowed_by_repo"),
        scanned_at=scanned_at_display,
        scanned_at_sort=scanned_at_sort,
        staleness=staleness,
        org_config_loaded=org_flag,
        error=error,
    )


def build_rows(
    payloads: Iterable[dict[str, Any]],
    *,
    now: datetime,
) -> list[RepoRow]:
    """Build sorted rows from a set of payloads.

    Sort is by repo name (case-insensitive) so the rendered HTML is
    deterministic for the same input set — tests rely on this.
    """
    rows = [build_row(p, now=now) for p in payloads]
    rows.sort(key=lambda r: r.repo.lower())
    return rows


def render_html(
    rows: list[RepoRow],
    *,
    generated_at: datetime,
) -> str:
    """Render the dashboard HTML.

    Jinja2 autoescape is enabled — every ``{{ … }}`` expression is
    HTML-escaped, which is why we can safely accept untrusted strings
    (repo names, error messages, refs) from the input JSON.
    """
    env = Environment(
        autoescape=select_autoescape(enabled_extensions=("html",), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.from_string(_TEMPLATE)
    return template.render(
        rows=rows,
        repo_count=len(rows),
        generated_at=generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        stale_warning_days=STALE_WARNING_DAYS,
        stale_critical_days=STALE_CRITICAL_DAYS,
        not_scanned_label=NOT_SCANNED,
        not_applicable=NA,
    )


def generate(
    results_dir: Path,
    out_path: Path,
    *,
    now: datetime | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Load results, render HTML, write to ``out_path``. Returns the HTML.

    ``now`` and ``generated_at`` are injectable so tests can produce
    deterministic output. Default: the current UTC time.
    """
    current = now or datetime.now(UTC)
    stamp = generated_at or current
    payloads = load_results(results_dir)
    rows = build_rows(payloads, now=current)
    html = render_html(rows, generated_at=stamp)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    return html


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate the Zeppelin dashboard.")
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path("results"),
        help="Directory containing per-repo result JSON files (default: results/).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("site/index.html"),
        help="Output HTML path (default: site/index.html).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    generate(args.results_dir, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
