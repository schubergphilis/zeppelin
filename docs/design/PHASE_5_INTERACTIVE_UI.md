# Phase 5: Interactive UI (`zeppelin interactive`)

## Overview

Terminal UI for interactive scanning and allow-list management. Built with [Textual](https://textual.textualize.io/). Main focus: usability — users should be able to use it quickly without reading the manual.

## Command

```
zeppelin interactive [PATH]    # defaults to cwd
zeppelin ui [PATH]             # alias
```

## Flow

```
MAIN MENU
    │
    ├─ [1] Scan & Review ──► SCANNING ──► RESULTS VIEW
    │                                         │
    │                                    ┌────┼─────┐
    │                                    ▼    ▼     ▼
    │                                 Inspect  Select  Allow-list
    │                                 finding  bulk    finding
    │
    ├─ [2] Manage Allow-list ──► ALLOW-LIST BROWSER
    │
    ├─ [3] Settings (greyed out — future)
    │
    └─ [q] Quit
```

## Screens

### Main Menu

Shown on startup. Displays the scan target prominently so the user knows what they're working with.

```
╭─ Zeppelin ──────────────────────────────────╮
│                                             │
│  Directory: /Users/me/project               │
│                                             │
│  [1] Scan & Review                          │
│  [2] Manage Allow-list                      │
│  [3] Settings                (coming soon)  │
│                                             │
│  [q] Quit                                   │
│                                             │
╰─────────────────────────────────────────────╯
```

Settings option is visible but greyed out / disabled — prevents the menu from looking empty and signals future capability.

### Scanning

Progress indicator while the scan runs. Shows file count as files are processed.

### Results View

The core screen where users spend most of their time.

**Status bar at the top** — always visible, even when scrolling through a long findings list:

```
TLP: RED │ 12 active, 5 accepted, 3 suppressed
```

TLP classification shown with color (green/yellow/red). This stays pinned so the user always has context while navigating.

**Table columns:**

| Category | Rule | File:Line | Trust | Confidence | Match |
|----------|------|-----------|-------|------------|-------|

- Category colored: red for SECRET/PII, yellow for INFRASTRUCTURE/CUSTOM
- `[test]` flag shown inline on the rule column
- Matches masked by default; `m` toggles reveal on selected row
- Sorted: RED-category findings first, then AMBER

Active findings are shown in the table. Allow-listed findings are counted in the status bar but not shown in the table by default (consistent with `zeppelin scan`).

**Keybindings bar at the bottom:**

```
↑↓ Navigate │ Enter Inspect │ Space Select │ a Allow-list │ m Unmask │ r Re-scan │ Esc Menu │ q Quit
```

**Keyboard:**

| Key | Action |
|-----|--------|
| `↑/↓` or `j/k` | Navigate findings |
| `Enter` | Open finding inspector (context view) |
| `Space` | Toggle selection for bulk operations |
| `a` | Allow-list the current finding |
| `A` | Allow-list all selected findings (bulk) |
| `m` | Toggle match masking on current row |
| `M` | Toggle match masking on all rows |
| `p` | Toggle path display (truncated / full) |
| `f` | Filter (by category, rule, file, status) |
| `g` | Group by (rule / file / category) |
| `r` | Re-scan |
| `Esc` | Back to menu |
| `q` | Quit |

### Finding Inspector (`Enter`)

Full-screen view of a single finding:

- 5+ lines of source context with the match highlighted
- All metadata: plugin, original confidence, adjustments applied, trust level
- Allow-list status and reason (if accepted)
- `a` to allow-list from this view
- `Esc` to return to results

### Allow-listing Flow (`a` key)

Dialog overlay on the results view:

```
┌─ Allow-list ──────────────────────────────────────┐
│                                                   │
│  Finding: BSN "1234****" in src/[..]/users.csv:3  │
│                                                   │
│  Reason (required):                               │
│    > Test fixture with synthetic data             │
│      False positive — not actually sensitive data  │
│      Custom reason...                             │
│                                                   │
│  Scope:                                           │
│    > Entire project                               │
│      src/                                         │
│      src/data/users.csv                           │
│      Custom...                                    │
│                                                   │
│  Stored in: .zeppelin-allow (project root)   l    │
│                                                   │
│  Enter Confirm │ Esc Cancel                       │
└───────────────────────────────────────────────────┘
```

**Contextual reason suggestions**: The dialog proposes relevant reasons based on the finding's properties. The user selects a suggested reason (Enter on a reason confirms immediately) or picks "Custom reason..." to type their own. Suggestions are context-aware:

| Context | Suggested reason |
|---------|-----------------|
| Test file (`test_context` metadata) | "Test fixture with synthetic data" |
| PII dataset flag | "Reviewed PII dataset — contains anonymized data" |
| INFRASTRUCTURE category | "Internal infrastructure reference — no external exposure risk" |
| Connection string rule | "Development/local connection string — not production" |
| Hardcoded secret rule | "Configuration key, not an actual secret" |
| Column/key-inferred PII | "Anonymized or synthetic sample data" |
| Email PII | "Generic or role-based email address, not personal" |
| Person name PII | "Not a person's name in this context" |
| Always present (last) | "False positive — not actually sensitive data" |
| Always present (last) | "Custom reason..." (opens text input) |

**Scope selector**: Controls the `path` field written to the allow entry. Determines where the acceptance applies:

| Option | `path` value | Meaning |
|--------|-------------|---------|
| Entire project | *(omitted)* | Matches this finding in any file |
| `tests/` | `path = "tests/"` | Matches only in this directory tree |
| `tests/fixtures/data.csv` | `path = "tests/fixtures/data.csv"` | Matches only in this exact file |
| Custom... | *(user input)* | Arbitrary path scope |

"Entire project" is the default (first option, pre-selected). For bulk operations with findings from multiple files, only "Entire project" and "Custom..." are offered.

**Storage**: The `.zeppelin-allow` file always goes in the project root by default. Press `l` to change the storage location to a different directory.

**Propagation**: After accepting a finding, all other findings with the same `(rule_id, match)` that fall within the chosen scope are automatically marked as accepted (green) in the results table. No re-scan needed.

After confirming, the allow entry is appended to the `.zeppelin-allow` file in TOML format:

```toml
[[allow]]
rule_id = "bsn"
match = "123456782"
reason = "User-provided reason"
path = "tests/fixtures/"       # optional — omitted for project-wide scope
```

### Allow-list Management Screen

Browse and manage existing `.zeppelin-allow` files:

- Tree view: entries grouped by file location
- See which entries are stale (no longer matching any finding)
- Edit reason, remove entries
- Navigate with arrow keys, `d` to delete, `e` to edit reason

## CLI Output Change: Summary at Bottom

For non-interactive `zeppelin scan` output, the summary line moves from the top to the **bottom** of the output — so it's the last thing you see when the scan finishes:

```
  Category  Rule         File                    Trust  Confidence  Match
  SECRET    conn-string  config/.env:5           CONF   92%         post****
  PII       email        csv/users.csv:2         CONF   95%         jan@****
  PII       bsn          csv/users.csv:2         REV    72%         1234****
  ...

  TLP: RED │ 12 active, 5 accepted, 3 suppressed
```

Additionally, a `--show-allowed` flag shows accepted findings in the table with an `[accepted]` tag in green. Default: off (CI/CD pipelines see only actionable findings).

## Implementation Steps

### Step 1: MVP — Menu + Scan + Results Display

**Goal**: Validate the UX direction.

Scope:
- `zeppelin interactive` CLI command + `zeppelin ui` alias
- Textual app with main menu screen (Settings greyed out)
- Scan execution with progress indicator
- Results table (read-only): navigate with arrow keys, toggle match masking
- Status bar at top of results with TLP + counts
- Keybindings bar at bottom
- CLI output change: move summary to bottom of `zeppelin scan` output
- `--show-allowed` flag on `zeppelin scan`

Not in scope: allow-listing from UI, bulk operations, finding inspector, allow-list management, grouping, filtering.

### Step 2: Allow-listing from Results + Path Truncation

**Allow-listing:**
- `a` key: reason input + depth picker dialog
- `A` key: bulk allow-listing for selected findings
- Re-scan (`r`) after allow-listing to verify
- Finding inspector view (full context + metadata)

**Path truncation:**
- Long paths in the File:Line column are truncated: `a/b/[..]/f/g.yaml:12` — show the first element, two dots in brackets, and the last two path elements. Keeps the table compact while preserving the most useful context (root context + filename + parent dir)
- Status bar shows the full `file:line` of the currently selected row, so the complete path is always visible
- `p` key toggles between truncated and full paths in the table

### Step 3: Allow-list Management

- Browse existing allow entries across all `.zeppelin-allow` files
- Remove/edit entries
- Stale entry detection (entries that don't match any current finding)

### Step 4: Polish

- Filter and grouping views (by file, by rule, by category — collapses duplicate findings naturally)
- Settings screen (edit `.zeppelin.toml`)
- Performance for large result sets
- Edge cases (empty scans, no config, scan errors)

## Technology

- **Textual** — Python TUI framework. Pip-installable, no external deps.
- Added as a dependency in `pyproject.toml` (required for `zeppelin interactive`, not for `zeppelin scan`)
- Textual provides: widgets (DataTable, Input, Button), CSS-like styling, keyboard handling, screen management, reactive data binding

## Design Decisions

- **Status bar at top in UI, summary at bottom in CLI**: UI needs a persistent status bar visible while scrolling; CLI output should end with the summary so it's immediately visible after the scan completes
- **Accepted findings hidden by default in scan output**: CI/CD pipelines need actionable findings only; the summary count provides awareness. Interactive UI is where you review accepted findings
- **Unlimited allow-list depth**: user picks any directory level from finding's location to project root. No artificial limit
- **Settings greyed out initially**: signals future capability without blocking the menu layout
