## Why

Zeppelin currently scans individual repos with per-repo configuration. As adoption grows across the GitHub org, this creates two problems:

1. **No central visibility.** There is no single place to see which repos are GREEN, ORANGE, or RED. The engineering team has to check each repo individually.
2. **No shared configuration.** Org-wide decisions (e.g., "AWS Account IDs are not sensitive for us") must be duplicated in every repo's `.zeppelin-allow` and `.zeppelin.toml`. This creates drift, inconsistency, and onboarding friction.

The goal is a centralized management layer that gives the engineering team a single dashboard of all onboarded repos' scan state, backed by org-wide configuration that individual repos inherit.

## What Changes

### 1. Org-level configuration in a central config repo

A dedicated config repo (default: `zeppelin-configs`, configurable per org) holds org-wide Zeppelin configuration:
- **Org `.zeppelin.toml`**: default scanner config (thresholds, enabled plugins, plugin settings)
- **Org `.zeppelin-allow`**: org-wide allow entries (e.g., suppressing AWS Account ID findings org-wide)
- **`repos.toml`**: explicit list of onboarded repos

### 2. Config merge in the scanner

Zeppelin gains the ability to load and merge an external (org-level) configuration with the local (repo-level) configuration:
- `.zeppelin.toml`: repo values override org values (repo wins for scalars; plugin configs deep-merged with repo keys winning)
- `.zeppelin-allow`: union of org and repo entries (both apply; neither replaces the other)

### 3. Reusable GitHub Actions workflow for scanning

A reusable workflow in the Zeppelin repo that onboarded repos call. It handles:
- On PRs: scan with local config only, report status check (no cross-repo access)
- On push to main: fetch org config, merge with local, scan, upload result artifact

### 4. Central result collection and dashboard

A scheduled workflow in the central config repo that:
- Reads `repos.toml` to get the list of onboarded repos
- Fetches the latest scan result artifact from each repo via the GitHub API (read-only)
- Verifies artifact provenance (must come from expected reusable workflow)
- Stores results as one JSON file per repo in `results/`
- Generates a static HTML dashboard (Jinja2 with autoescape)
- Deploys to GitHub Pages (private, org members only)

## Capabilities

### New Capabilities

- `shared/config` (extended): org-level config layer with merge semantics
- `pipeline/allow-list` (extended): org-level allow entries unioned with repo entries
- `ci/reusable-workflow`: reusable GH Actions workflow for scanning with org config
- `ci/result-collection`: scheduled workflow to fetch and aggregate scan results
- `ci/dashboard`: static site generation and deployment from aggregated results

### Modified Capabilities

- `shared/config`: new config merge layer (org -> repo -> CLI)
- `pipeline/allow-list`: support loading allow entries from an external (non-local) path

## Impact

### Zeppelin core (Python)

- `src/zeppelin/config.py` - support loading and merging two config layers (org + repo)
- `src/zeppelin/allowlist.py` - support loading allow entries from an additional external directory
- CLI - new flags to point to org config (e.g., `--org-config <path>`)

### GitHub Actions (new files)

- `.github/workflows/scan.yml` - reusable workflow for onboarded repos
- (In the central config repo) scheduled workflow for result collection
- (In the central config repo) dashboard generation script

### Central config repo structure

```
zeppelin/
  .zeppelin.toml       # org-wide scanner config
  .zeppelin-allow      # org-wide allow entries
  repos.toml           # onboarded repo list
  results/
    <repo-name>.json   # latest scan result per repo
  site/
    index.html         # generated dashboard
  scripts/
    collect.py         # fetch results from onboarded repos
    generate_site.py   # generate static dashboard
```
