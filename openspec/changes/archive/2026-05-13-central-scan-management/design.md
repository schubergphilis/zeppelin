## Context

Zeppelin scans individual repos but has no way to share configuration or see the state of all repos at once. The org has a dedicated central config repo (default name: `zeppelin-configs`, configurable per org). All repos are private within the same GitHub org. The engineering team is the audience.

## Goals / Non-Goals

**Goals:** Org-wide config and allow-lists merged with per-repo config at scan time. Explicit onboarding list. Reusable GH Actions workflow. Scheduled result collection (read-only). Static HTML dashboard on GitHub Pages. Finding counts stored per repo.

**Non-Goals:** Finding-level drill-down in dashboard. Real-time scanning. Governance enforcement (repos can relax org config). Multi-org. Per-team dashboards.

## Decisions

### Decision 1: Pull model — central repo fetches results

Each repo's CI uploads a scan result as a workflow artifact. The central config repo fetches the latest artifact from each onboarded repo via the GH API on a schedule.

No repo writes to the central config repo. Cross-repo access is read-only.

Artifacts expire (default 90 days, configurable up to 400 days). Expired = "not scanned" on the dashboard. Honest about staleness.

### Decision 2: Auth via fine-grained PAT

A **fine-grained PAT** (not classic) with minimum permissions:
- `contents: read` — fetch org config, access repo contents
- `actions: read` — fetch workflow artifacts

Stored as an org-level secret with **selected repository visibility** — only onboarded repos + the central config repo. Contributors in non-onboarded repos cannot access it.

**PR workflows do not receive the PAT.** Only push-to-main runs use it. PR scans run with local config only — no cross-repo access. This prevents PAT exfiltration via modified workflow files on feature branches.

**Failure mode:** If org config is unavailable (expired PAT, unreachable repo), the scan proceeds with local config only and warns in workflow output. The result JSON records `"org_config_loaded": false` so the dashboard can flag it.

### Decision 3: Config merge

```
Built-in defaults → Org .zeppelin.toml → Repo .zeppelin.toml → CLI flags
```

| Config type | Merge behavior |
|---|---|
| Scalars (`cache`, `scan_history`, `use_default_excludes`) | Later layer overrides |
| Lists (`exclude_paths`, `plugins_enabled`) | Later layer replaces entirely |
| Nested sections (`thresholds`, `context_adjustment`) | Field-level merge — repo overrides individual fields, unset fields retain previous layer's value |
| `plugin_configs` | One-level merge per plugin — repo keys override org keys; nested dicts within a plugin are replaced, not recursively merged |
| `.zeppelin-allow` entries | **Union** — both org and repo entries apply |

Example: org sets `[thresholds] high = 0.9`, repo sets `[thresholds] low = 0.3` → final: `high=0.9, medium=0.6 (default), low=0.3`.

The `--org-config <path>` flag points to a directory. Zeppelin looks for `.zeppelin.toml` and `.zeppelin-allow` inside it — same convention as a repo root.

### Decision 4: Allow-list union

The allow-list loader accepts an optional org config directory. Org and repo `.zeppelin-allow` entries are loaded independently and both applied. A finding matching either source is marked as allowed.

`AllowSource` enum gains a new value: `ORG_FILE`. This appears in JSON output, SARIF output, and the TUI. The allow-list spec (`pipeline/allow-list`, Requirement: source-attribution) must be updated.

Org allow entries with `path` scoping resolve relative to the **scanned repo root**, not the org config directory.

### Decision 5: Explicit onboarding via repos.toml

```toml
[[repos]]
name = "example-org/repo-a"

[[repos]]
name = "example-org/repo-b"
```

Single source of truth for managed repos. The collection workflow iterates this list. Repos not listed are ignored.

### Decision 6: Dual-trigger workflow

| Event | Org config | Artifact upload | Purpose |
|---|---|---|---|
| `pull_request` | No (local only) | No | Developer feedback |
| `push` to main | Yes (via PAT) | Yes | Dashboard truth |

PR scans give early feedback without cross-repo access. Main scans are the ground truth.

### Decision 7: Scan result JSON

```json
{
  "schema_version": 1,
  "repo": "example-org/repo-a",
  "ref": "main",
  "sha": "abc1234",
  "scanned_at": "2026-04-15T14:30:00Z",
  "classification": "ORANGE",
  "zeppelin_version": "0.8.0",
  "org_config_loaded": true,
  "org_config_ref": "def5678",
  "plugins_enabled": ["regex_pii", "gitleaks", "infrastructure", "secrets_regex"],
  "plugin_versions": {
    "regex_pii": "2.1.0",
    "gitleaks": "1.3.0",
    "infrastructure": "1.0.0",
    "secrets_regex": "1.2.0"
  },
  "summary": {
    "total_findings": 42,
    "confirmed": 5,
    "review": 12,
    "low": 20,
    "suppressed": 5,
    "allowed": 15,
    "allowed_by_org": 8,
    "allowed_by_repo": 7
  },
  "by_category": {
    "SECRET": 0,
    "PII": 3,
    "INFRASTRUCTURE": 14,
    "CUSTOM": 0
  }
}
```

No finding-level detail — findings may contain sensitive matched values. Teams drill into findings via `zeppelin interactive` in the repo.

### Decision 8: Artifact provenance verification

The collection workflow does not blindly trust artifact JSON. Before accepting a result, it verifies via the GH API that the artifact was produced by a workflow run that used the expected reusable workflow ref (`schubergphilis/zeppelin/.github/workflows/scan.yml`). Results from arbitrary workflows are rejected.

This prevents a compromised or malicious repo from uploading a hand-crafted "GREEN" result.

### Decision 9: Dashboard — static HTML on GitHub Pages (private)

Generated by a Python script (`generate_site.py`) using Jinja2 with `autoescape=True`. All values from result JSON are HTML-escaped before rendering — result files are sourced from untrusted repo artifacts.

Dashboard shows:
- Sortable/filterable table: repo name, TLP (color-coded), finding counts, confirmed/review breakdown, last scan timestamp
- Staleness indicator for repos not scanned recently
- "Not scanned" for repos in `repos.toml` with no result
- Flag for repos where `org_config_loaded` is false
- Org-level vs repo-level allowed counts (visible suppression)

GitHub Pages visibility MUST be set to **private** (org members only). This requires GitHub Enterprise Cloud. If the org plan does not support private Pages, use an alternative (internal static hosting, or restrict dashboard to repo-level access only). The dashboard exposes repo names, security classifications, and finding counts — this is reconnaissance-grade information that must not be public.

### Decision 10: Scheduled collection

Daily at 06:00 UTC + manual `workflow_dispatch`. Freshness is bounded by when repos merge, not collection frequency.

### Decision 11: Trust model for the central config repo

Write access to the central config repo is equivalent to security-team-level privilege. It controls:
- Org allow-list (suppress findings across all repos)
- `repos.toml` (add/remove repos from dashboard)
- Org `.zeppelin.toml` (thresholds, plugins)
- Collection and generation scripts
- Dashboard content

Requirements:
- **CODEOWNERS** on `zeppelin/` — require security/platform team approval for changes
- **Branch protection** on default branch — no direct pushes, require PR reviews
- The dashboard shows org-level vs repo-level allowed counts separately, making org-level suppression visible

## Architecture

```
  Onboarded Repos (private, same GH org)
  ┌─────────────────┐  ┌─────────────────┐  ┌──────────┐
  │ Repo A          │  │ Repo B          │  │ Repo N   │
  │                 │  │                 │  │          │
  │ PR:             │  │ PR:             │  │ ...      │
  │  local scan     │  │  local scan     │  │          │
  │  status check   │  │  status check   │  │          │
  │                 │  │                 │  │          │
  │ Push to main:   │  │ Push to main:   │  │          │
  │  checkout org   │  │  checkout org   │  │          │
  │   config repo   │  │   config repo   │  │          │
  │  merge config   │  │  merge config   │  │          │
  │  scan           │  │  scan           │  │          │
  │  upload artifact│  │  upload artifact│  │          │
  └────────┬────────┘  └────────┬────────┘  └────┬─────┘
           │                    │                 │
           │  read org config   │                 │
           ▼                    ▼                 ▼
  ┌───────────────────────────────────────────────────────┐
  │ Central config repo (e.g. zeppelin-configs)             │
  │                                                        │
  │ zeppelin/                                              │
  │  ├── .zeppelin.toml       (org scanner config)         │
  │  ├── .zeppelin-allow      (org allow entries)          │
  │  ├── repos.toml           (onboarded repo list)        │
  │  ├── results/             (fetched, one per repo)      │
  │  ├── site/                (generated dashboard)        │
  │  └── scripts/             (collect.py, generate.py)    │
  │                                                        │
  │ Daily workflow:                                        │
  │  1. Read repos.toml                                    │
  │  2. Fetch + verify artifacts from each repo            │
  │  3. Write results/                                     │
  │  4. Generate dashboard                                 │
  │  5. Deploy to GitHub Pages (private)                   │
  │                                                        │
  │ Auth: fine-grained PAT (contents:read, actions:read)   │
  │ Access: CODEOWNERS + branch protection                 │
  └───────────────────────────────────────────────────────┘
```

## Risks / Trade-offs

- **PAT rotation.** Must be manually rotated. Failure mode is defined (scan proceeds with local config, dashboard flags it) but rotation is still operational burden. Revisit GitHub App if this becomes painful.
- **Artifact expiry.** Repos inactive for >90 days lose their artifact. Dashboard shows "not scanned." Mitigation: configure org-level retention up to 400 days.
- **Config drift.** Repos can override org config to be less strict. No governance enforcement in v1. Dashboard visibility (`plugins_enabled` in result JSON) is the compensating control.
- **No trend storage.** The collection workflow overwrites `results/<repo>.json` on each run. Historical data lives only in git history. Sufficient for now; dedicated trend storage deferred.
- **No finding detail in dashboard.** Deliberate — findings may contain sensitive matched values.
- **Provenance verification is not cryptographic.** We verify the artifact came from the expected workflow via GH API metadata, not via a signed attestation. A compromised GitHub Actions environment could still forge results. Cryptographic attestation (e.g., Sigstore) is a future hardening step.
