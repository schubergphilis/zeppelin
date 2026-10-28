# Phase 5 Step 3: Allow-list Management Screen — Design Spec

## Purpose

Let users browse, inspect, edit, and remove allow-list entries from the TUI. Detect stale entries (entries that no longer match any finding in the most recent scan) so users can clean up their allow files over time.

## Entry Point

`MainMenuScreen` option `[2] Manage Allow-list` currently pushes `ComingSoonScreen`. Replace with a two-step flow:

1. If no scan results exist yet for this session, run a scan first (reuse `ScanningScreen`). Scan results are needed for stale detection.
2. Push `AllowListManagementScreen` with the scan results.

The screen stores a reference to the `ScanResult` so it can cross-reference entries against findings. If the user already ran a scan via option `[1]`, pass those cached results instead of re-scanning.

### Caching scan results at the app level

Add a `last_scan_result: ScanResult | None` attribute to `ZeppelinApp`. `ScanningScreen._on_scan_complete` sets it before pushing `ResultsScreen`. `MainMenuScreen.action_manage_allowlist` checks it: if present and recent enough, skip the scan; otherwise trigger one. "Recent enough" means it exists (no staleness timer needed for MVP — the user can always re-scan from the management screen).

## Data Model

### `AllowEntry` (new dataclass)

```python
@dataclass
class AllowEntry:
    """A single parsed [[allow]] entry with its source location."""
    rule_id: str
    match: str
    reason: str
    path: str | None          # scope path, if present
    source_file: Path         # absolute path to the .zeppelin-allow file
    source_file_rel: str      # relative path for display (e.g. "src/tests/.zeppelin-allow")
    index_in_file: int        # 0-based index among [[allow]] entries in this file
    is_stale: bool = False    # True when no finding matches this entry
    affected_count: int = 0   # Number of findings this entry covers
```

This dataclass lives in a new module `src/zeppelin/tui/allowlist_ops.py` (not in `models.py` — it is TUI-specific, coupling source file location and staleness which are presentation concerns).

## Data Flow

### Loading

```
1. Discover all .zeppelin-allow files under scan_path (reuse glob from allowlist._load_allow_files)
2. Parse each file with tomllib → extract [[allow]] entries
3. Build list[AllowEntry], preserving source file and index
4. Cross-reference against ScanResult to flag stale entries
```

New function in `allowlist_ops.py`:

```python
def load_allow_entries(root: Path) -> list[AllowEntry]:
    """Find and parse all .zeppelin-allow files, returning structured entries."""
```

### Stale Detection

An entry is **stale** when no finding in `ScanResult.findings` (including allowed ones) matches it on `(rule_id, match)` within its applicable scope.

```python
def mark_stale_entries(
    entries: list[AllowEntry],
    findings: list[Finding],
    root: Path,
) -> None:
    """Set is_stale=True on entries that match no finding."""
```

Matching logic (must mirror `allowlist._match_allow_entry`):

1. For each entry, check if any finding satisfies:
   - `finding.rule_id == entry.rule_id`
   - `finding.match == entry.match`
   - If `entry.path` is set: finding's `file_path` falls within that scope (directory prefix or exact file match)
   - The finding's `file_path` is under the directory where the `.zeppelin-allow` file lives (or the allow file is at root)
2. If no finding matches, `entry.is_stale = True`

Important: we check `ScanResult.findings` (not just `active_findings`) because an entry that successfully suppressed a finding is not stale — it is doing its job. We also check `ScanResult.suppressed` because an entry might match a low-confidence finding that ended up suppressed. If the entry matches something in either list, it is not stale.

### Editing (reason field)

When the user edits a reason:

1. Read the entire `.zeppelin-allow` file as text
2. Parse with `tomllib` to locate the entry by index
3. Rewrite the file, replacing only the `reason` line of the target entry
4. The simplest approach: re-serialize the full file from the parsed TOML data, but this loses comments and formatting

**Chosen approach**: line-level surgery. Since our TOML format is simple and consistent (always `[[allow]]` blocks with known keys on separate lines), we can:

1. Read all lines of the file
2. Find the Nth `[[allow]]` header (matching `entry.index_in_file`)
3. Within that block, find the `reason = "..."` line and replace it
4. Write back all lines

This preserves comments and whitespace outside the target entry. New function:

```python
def edit_entry_reason(entry: AllowEntry, new_reason: str) -> None:
    """Rewrite the reason field of an allow entry in its source file."""
```

### Removing

When the user removes an entry:

1. Read all lines of the file
2. Find the Nth `[[allow]]` header
3. Remove all lines from that header to the next `[[allow]]` header (or end of file), including any preceding blank line
4. Write back
5. If the file is now empty (or contains only whitespace/comments with no `[[allow]]` entries), delete the file

```python
def remove_entry(entry: AllowEntry) -> bool:
    """Remove an allow entry from its source file. Returns True if the file was deleted."""
```

### Bulk Remove (stale entries)

The `D` keybinding removes all stale entries in a single operation. Implementation: group stale entries by source file (in reverse index order so indices remain valid as we remove), then call `remove_entry` for each. Since we process in reverse index order within each file, a single file read + line manipulation + write per file is more efficient:

```python
def remove_entries_bulk(entries: list[AllowEntry]) -> list[Path]:
    """Remove multiple entries. Returns list of deleted files (if any became empty)."""
```

## Screen Layout

```
┌─ Allow-list Management ─────────────────────────────────────────────────┐
│                                                                         │
│  12 entries across 3 files │ 2 stale                                    │  ← status bar
│                                                                         │
│  ▸ .zeppelin-allow  (project root)                         3 entries    │  ← group header
│      bsn         1234****   "Test fixture with syn..."   LOCAL      │
│      email       jan@****   "RFC 2606 reserved dom..."   LOCAL      │
│    ⚠ phone       +31 6****  "Old test phone number"  LOCAL ⚠ STALE  │  ← stale indicator
│                                                                         │
│  ▸ src/tests/.zeppelin-allow                               2 entries    │  ← group header
│      ssn         123-4****  "Anonymized test fixtu..."               │
│      bsn         9876****   "Synthetic BSN for int..."               │
│                                                                         │
│  (remaining entries scroll)                                             │
│                                                                         │
├─────────────────────────────────────────────────────────────────────────┤
│  Entry: bsn "1234****" — reason: "Test fixture with synthetic data"     │  ← detail bar
├─────────────────────────────────────────────────────────────────────────┤
│  ↑↓ Navigate │ e Edit reason │ d Delete │ D Delete all stale            │
│  m Unmask │ r Re-scan │ Esc Menu │ q Quit                               │  ← keybindings
└─────────────────────────────────────────────────────────────────────────┘
```

### Widget Breakdown

| Widget | Textual type | ID | Position |
|--------|-------------|-----|----------|
| Status bar | `Static` | `#allowmgmt-status` | `dock: top` |
| Entry table | `DataTable` | `#allowmgmt-table` | Main area, `height: 1fr` |
| Detail bar | `Static` | `#allowmgmt-detail` | `dock: bottom`, above keybindings |
| Keybindings bar | `Static` | `#allowmgmt-keybindings` | `dock: bottom` |

### DataTable Columns

| Column | Key | Content |
|--------|-----|---------|
| (blank/icon) | `status` | `⚠` for stale entries, blank otherwise. Width 2. |
| Rule | `rule` | `entry.rule_id` |
| Match | `match` | `entry.match`, masked by default (reuse `Finding.redacted_match` logic: first 4 chars + asterisks) |
| Reason | `reason` | Truncated to ~40 chars with `...` |
| Scope | `scope` | `entry.path` if set, otherwise `—` (entire project) |
| Source | `source` | `LOCAL` for repo allow-list entries (dim), `LOCAL ⚠ STALE` in yellow for stale local entries, `ORG` for org-level entries, `INLINE` for inline source comments |

### Grouping

Entries are displayed in a flat `DataTable` but visually grouped by source file. Each group is preceded by a **header row** — a row spanning the table with the file path and entry count. The header row is non-selectable (use `DataTable` row styling to distinguish it, e.g. dim text, no cursor highlight when navigated past).

Implementation: insert header rows into the DataTable as regular rows but with a special key prefix (e.g., `header-0`, `header-1`). Track which row keys are headers to skip them in delete/edit operations and to auto-advance the cursor past them.

### Detail Bar

When the cursor is on an entry row, the detail bar shows:
- Full rule_id and unmasked match (if unmasked) or masked match
- Full reason text (no truncation)
- Scope path if set
- Source file path
- **Affected findings count**: how many findings in the current scan this entry covers (e.g., "affects 5 findings"). Computed by counting findings that match the entry's `(rule_id, match)` within its scope. This makes the impact of editing/removing an entry immediately visible.

This mirrors the status-bar-shows-full-path pattern from `ResultsScreen`.

### Empty States

- **No allow files found**: Show a centered message: "No .zeppelin-allow files found in {scan_path}. Use Scan & Review to allow-list findings." with a hint to press Esc.
- **All entries stale**: The status bar highlights this: "4 entries across 1 file | 4 stale (all entries are stale)".
- **File becomes empty after deletion**: `remove_entry` / `remove_entries_bulk` deletes the file. The screen refreshes and the group header disappears.

## Keybindings

| Key | Action | Context |
|-----|--------|---------|
| `Up/Down` or `j/k` | Navigate entries | Always (skips header rows) |
| `e` | Edit reason | On an entry row; opens `EditReasonDialog` |
| `d` | Delete entry | On an entry row; shows confirmation dialog |
| `D` | Delete all stale | Always; shows confirmation with count |
| `m` | Toggle mask on current row | On an entry row |
| `M` | Toggle mask on all rows | Always |
| `r` | Re-scan and refresh | Pops screen, runs scan, pushes fresh screen |
| `Esc` | Back to main menu | Always |
| `q` | Quit app | Always |

## Dialogs

### EditReasonDialog (new ModalScreen)

```
┌─ Edit Reason ──────────────────────────────────────┐
│                                                     │
│  Entry: bsn "1234****"                              │
│                                                     │
│  Current: Test fixture with synthetic data          │
│                                                     │
│  New reason:                                        │
│  ┌─────────────────────────────────────────────┐    │
│  │ Test fixture with synthetic data             │    │  ← pre-filled Input
│  └─────────────────────────────────────────────┘    │
│                                                     │
│  Enter Confirm │ Esc Cancel                         │
└─────────────────────────────────────────────────────┘
```

- `ModalScreen[str | None]` — returns new reason on confirm, `None` on cancel.
- `Input` widget pre-filled with current reason.
- Empty reason is rejected (reason is mandatory per architecture).

### DeleteConfirmDialog (new ModalScreen)

```
┌─ Confirm Delete ───────────────────────────────────┐
│                                                     │
│  Remove this allow entry?                           │
│                                                     │
│  bsn "1234****"                                     │
│  from .zeppelin-allow (project root)                │
│  Currently covers 5 findings.                       │
│                                                     │
│  This cannot be undone (use git to restore).        │
│                                                     │
│  y Confirm │ n/Esc Cancel                           │
└─────────────────────────────────────────────────────┘
```

For bulk stale deletion (`D`):

```
┌─ Confirm Delete ───────────────────────────────────┐
│                                                     │
│  Remove 3 stale entries?                            │
│                                                     │
│  These entries no longer match any finding:         │
│    bsn "1234****" in .zeppelin-allow                │
│    phone "+31 6****" in .zeppelin-allow             │
│    ssn "123-4****" in src/tests/.zeppelin-allow     │
│                                                     │
│  This cannot be undone (use git to restore).        │
│                                                     │
│  y Confirm │ n/Esc Cancel                           │
└─────────────────────────────────────────────────────┘
```

- `ModalScreen[bool]` — returns `True` on confirm, `False` on cancel.
- `y` and `Enter` confirm. `n`, `Esc` cancel.

## File Structure

### New file: `src/zeppelin/tui/allowlist_ops.py`

Contains all the data loading, stale detection, and file manipulation logic:

```python
# Public API
def load_allow_entries(root: Path) -> list[AllowEntry]
def mark_stale_entries(entries: list[AllowEntry], findings: list[Finding], root: Path) -> None
def edit_entry_reason(entry: AllowEntry, new_reason: str) -> None
def remove_entry(entry: AllowEntry) -> bool  # returns True if file deleted
def remove_entries_bulk(entries: list[AllowEntry]) -> list[Path]  # returns deleted file paths
def redact_match(match: str, visible_chars: int = 4) -> str  # standalone version of Finding.redacted_match
```

This module has no Textual dependency — it is pure data operations on TOML files and can be tested independently.

### New screen class: `AllowListManagementScreen` in `src/zeppelin/tui/screens.py`

### New dialog classes in `src/zeppelin/tui/dialogs.py`

- `EditReasonDialog(ModalScreen[str | None])`
- `DeleteConfirmDialog(ModalScreen[bool])`

## Interaction Sequences

### Opening the screen

```
User presses [2] on MainMenu
  → Check app.last_scan_result
  → If None: push ScanningScreen, on completion store result and push AllowListManagementScreen
  → If present: push AllowListManagementScreen directly
  → Screen.__init__ calls load_allow_entries() and mark_stale_entries()
  → Populate DataTable
```

### Editing a reason

```
User presses 'e' on an entry row
  → Open EditReasonDialog with current reason
  → User edits and presses Enter
  → Dialog returns new reason string
  → Call edit_entry_reason(entry, new_reason)
  → Update entry.reason in memory
  → Refresh the row in the DataTable
  → Show notification: "Reason updated"
```

### Deleting an entry

```
User presses 'd' on an entry row
  → Open DeleteConfirmDialog for single entry
  → User presses 'y'
  → Call remove_entry(entry)
  → Remove entry from in-memory list
  → If file was deleted, remove the group header too
  → Refresh DataTable (rebuild from entries list)
  → Update status bar counts
  → Show notification: "Entry removed" or "Entry removed, file deleted"
```

### Deleting all stale entries

```
User presses 'D'
  → If no stale entries: show notification "No stale entries"
  → Open DeleteConfirmDialog for bulk (lists all stale entries)
  → User presses 'y'
  → Call remove_entries_bulk(stale_entries)
  → Remove all stale entries from in-memory list
  → Clean up any empty group headers
  → Refresh DataTable
  → Update status bar counts
  → Show notification: "Removed N stale entries"
```

### Re-scan

```
User presses 'r'
  → Pop AllowListManagementScreen
  → Push ScanningScreen
  → On completion: store result in app.last_scan_result, push fresh AllowListManagementScreen
```

## Edge Cases

| Scenario | Behavior |
|----------|----------|
| No `.zeppelin-allow` files exist | Show empty-state message, only Esc and q bindings active |
| File has comments or non-`[[allow]]` content | Preserved during edit/remove (line-level surgery) |
| File becomes empty after last entry removed | File is deleted, group disappears from table |
| Entry has no `reason` field (malformed) | Display as `(no reason)`, allow editing to add one |
| Entry has no `match` field (malformed) | Display as `(no match)`, cannot reliably do stale detection — mark as stale with a note |
| TOML parse error on a file | Skip file, show warning notification: "Could not parse {file}, skipping" |
| All entries in a file are stale | Group header shows "3 entries (all stale)" |
| Concurrent file modification | Not handled (MVP). User should re-scan after external changes. The screen operates on an in-memory snapshot |
| Very large number of entries | DataTable handles scrolling natively. No pagination needed for MVP |
| Entry with `path` scope | Shown in the Scope column. Stale detection respects scope. Deletion removes the entry including its `path` line |

## Line-level TOML Surgery — Algorithm Detail

The `.zeppelin-allow` format is constrained: only `[[allow]]` table arrays with known keys (`rule_id`, `match`, `reason`, `path`). No nested tables, no inline tables. This makes line-level manipulation safe.

### Finding the Nth entry block

```
entry_count = 0
for line_idx, line in enumerate(lines):
    if line.strip() == "[[allow]]":
        if entry_count == target_index:
            block_start = line_idx
            # Scan forward to find block end (next [[allow]] or EOF)
            ...
        entry_count += 1
```

### Replacing a reason line

Within the block (from `block_start` to `block_end`), find the line matching `reason = "..."` and replace it with `reason = "{escaped_new_reason}"`.

### Removing a block

Remove lines from `block_start` to `block_end` (exclusive). Also remove one preceding blank line if present (the separator between entries). After removal, if remaining content is only whitespace/comments (no `[[allow]]` headers), delete the file.

## What This Design Does NOT Include

These are explicitly out of scope for Step 3:

- **Creating new entries from this screen** — that is the Scan & Review flow (Step 2, already done).
- **Moving entries between files** — complex operation, low value. Users can delete and re-create.
- **Editing rule_id or match fields** — these are the identity of the entry. Changing them is effectively a delete + create. Keep it simple: if wrong, delete and re-create from a scan.
- **Editing the path/scope field** — same reasoning as rule_id/match. Delete and re-create.
- **Inline allow comment management** — this screen manages `.zeppelin-allow` files only. Inline comments are edited in the source file directly.
- **Undo** — Git is the undo mechanism. The confirmation dialog makes this explicit.

## Implementation Order

1. `allowlist_ops.py` — data loading, stale detection, file manipulation (testable independently)
2. `EditReasonDialog` and `DeleteConfirmDialog` in `dialogs.py`
3. `AllowListManagementScreen` in `screens.py`
4. Wire up `MainMenuScreen` to push the new screen (replace `ComingSoonScreen`)
5. Add `last_scan_result` to `ZeppelinApp`
6. Tests for `allowlist_ops.py` (unit tests for load, stale detection, edit, remove, bulk remove, edge cases)
