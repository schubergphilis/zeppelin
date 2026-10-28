## 1. Org config merge in Zeppelin core (engine)

- [x] 1.1 Add `--org-config <path>` CLI flag to `scan` and `baseline` commands in `src/zeppelin/cli.py`
- [x] 1.2 Extend `load_config()` in `src/zeppelin/config.py` to accept an optional org config path and apply the three-layer merge (defaults → org → repo)
- [x] 1.3 Implement one-level merge for `plugin_configs` (repo keys override org keys per plugin)
- [x] 1.4 Add tests: org overrides defaults, repo overrides org, list replacement, field-level merge for thresholds/context_adjustment, plugin config merge, missing org dir, invalid org TOML

## 2. Org allow-list union (engine)

- [x] 2.1 Extend `apply_allow_list()` in `src/zeppelin/allowlist.py` to accept an optional org allow-list directory and load entries from both sources
- [x] 2.2 Ensure org allow entries with `path` scoping resolve relative to the scanned repo root
- [x] 2.3 Add `ORG_FILE` to `AllowSource` enum in `src/zeppelin/models.py`
- [x] 2.4 Update JSON, SARIF, and TUI output to handle `ORG_FILE` allow source
- [x] 2.5 Add tests: org entry suppresses finding, union of org + repo entries, path scoping against repo root, ORG_FILE source attribution, org precedence over repo when both match

## 3. Result JSON output (engine)

- [x] 3.1 Implement result JSON generation: `schema_version`, `repo`, `ref`, `sha`, `scanned_at`, `classification`, `zeppelin_version`, `org_config_loaded`, `org_config_ref`, `plugins_enabled`, `plugin_versions`, `summary` (with trust-level breakdown and org/repo allowed split), `by_category`
- [x] 3.2 Add CLI mechanism to produce result JSON (new `--format result-json` or post-scan assembly)
- [x] 3.3 Add tests: all fields present with correct types, summary counts match scan output

## 4. Reusable GH Actions workflow (engine)

- [x] 4.1 Create `.github/workflows/scan.yml` as a reusable workflow with inputs: `org-config-repo`, `org-config-path`, `python-version`, and secret `CONFIG_PAT`
- [x] 4.2 Implement PR trigger path: install Zeppelin, scan with local config only, report status check. No PAT usage
- [x] 4.3 Implement push-to-main trigger path: checkout org config repo using PAT, scan with `--org-config`, upload `zeppelin-result` artifact
- [x] 4.4 Implement org config fetch failure handling: warn and proceed with local config, set `org_config_loaded: false`
- [x] 4.5 Ensure all actions are SHA-pinned with version comments, no third-party actions, pinned tool versions

## 5. Collection workflow (lives in central config repo, template here)

- [x] 5.1 Create `scripts/collect.py`: read `repos.toml`, fetch latest `zeppelin-result` artifact per repo via GH API, verify provenance (workflow ref check), write `results/<repo>.json`
- [x] 5.2 Handle missing artifacts: write null-classification result for repos with no artifact
- [x] 5.3 Create collection workflow template (for central config repo): scheduled cron + workflow_dispatch, run collect.py, commit results, trigger dashboard generation
- [x] 5.4 Add tests for collect.py: provenance verification accepts/rejects correct/incorrect workflow refs, null result for missing artifacts, repo name sanitization

## 6. Dashboard generation (lives in central config repo, template here)

- [x] 6.1 Create `scripts/generate_site.py`: read `results/*.json`, generate `site/index.html` using Jinja2 with `autoescape=True`
- [x] 6.2 Dashboard content: sortable/filterable table with repo name, TLP (color-coded), finding counts, allowed breakdown (org/repo), last scan, staleness indicator, org-config-loaded flag
- [x] 6.3 Handle schema backwards compatibility: missing optional fields rendered as "N/A"
- [x] 6.4 Create GitHub Pages deployment step in collection workflow template
- [x] 6.5 Add tests for generate_site.py: HTML escaping of untrusted values, null-classification repos, stale repos, missing optional fields

## 7. Documentation (quality)

- [x] 7.1 Update `docs/ARCHITECTURE.md`: config merge hierarchy, org allow-list union, `AllowSource.ORG_FILE`, result JSON schema
- [x] 7.2 Update `docs/USERMANUAL.md`: `--org-config` flag, multi-repo setup guide, central config repo structure
- [x] 7.3 Add `docs/examples/central-config/`: example `repos.toml`, org `.zeppelin.toml`, org `.zeppelin-allow`, caller workflow YAML

## 8. Verify

- [x] 8.1 Run `zeppelin scan sample_data/ --no-cache` with and without `--org-config` and verify output matches `docs/SAMPLE_DATA.md`
- [x] 8.2 Run `zeppelin scan sample_data/ --no-cache --org-config <test-org-dir>` with org allow entries and verify union behavior
- [x] 8.3 Verify result JSON output contains all required fields with correct values
- [x] 8.4 Run `ruff check` and `ruff format` on all changed files
