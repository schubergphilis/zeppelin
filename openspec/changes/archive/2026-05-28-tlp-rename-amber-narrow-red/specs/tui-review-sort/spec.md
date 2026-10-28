## MODIFIED Requirements

### Requirement: scan-results-sort-default

When the scan-results screen renders without an explicit sort selection from a prior session (initial mount, or after rescan with no carried-over sort), the active sort SHALL be Category ascending. This is rendered with `Category ▲` on the column header from the very first paint.

Category ascending sorts findings by category rank (RED → AMBER → GREEN, broken by file path then by `rule_id`). Allow-listed findings rank as GREEN regardless of their underlying category, so they are pushed to the bottom of the table — a strict improvement over the prior default for users who allow-list findings during triage.

The default sort is reachable from any other sort by entering sort mode, moving the selection cursor (if needed) to Category, and pressing `Space` until the direction is ascending. There is no separate "reset to default" command.

#### Scenario: initial mount shows Category ▲

- **GIVEN** a scan completes and the scan-results screen is opened for the first time
- **WHEN** the screen renders
- **THEN** the active sort is Category ascending
- **AND** the Category column header shows `▲`
- **AND** no other column header shows `▲` or `▼`
- **AND** findings appear in RED-first order broken by file path then `rule_id`

#### Scenario: rescan with no prior sort restores Category ▲

- **GIVEN** the user has not changed the sort in the current session
- **WHEN** the user presses `r` to rescan and the screen rebuilds
- **THEN** the table renders in Category-ascending order with `Category ▲` on the column header

### Requirement: scan-results-sort-semantics-per-column

Each sortable column SHALL define its ascending order as follows; descending SHALL be the reverse of ascending. All columns SHALL break ties stably using `(file_path, rule_id)`, except File (which breaks ties by `rule_id` after `file_path` and `line_number`).

| Column | Ascending order |
|---|---|
| Category | RED → AMBER → GREEN (severity order, defined by the classification rule) |
| Trust | HIGH → MEDIUM → LOW, with `None` last |
| Rule | `rule_id` lexicographic (case-sensitive) |
| File | `file_path` lexicographic, then `line_number` numeric ascending |
| Confidence | `confidence` numeric ascending (0.0 → 1.0) |
| Match | `finding.match` lexicographic (case-insensitive) |

The Category rank for a finding SHALL be derived from the same classification rule used by `_natural_tlp` (SECRET or PCI rule_id → RED; everything else → AMBER; allow-listed findings rank as GREEN). It SHALL NOT use alphabetical order on the enum's string value.

#### Scenario: Category ascending puts RED before AMBER before GREEN

- **GIVEN** the scan contains at least one finding ranking RED (e.g. SECRET), one ranking AMBER (e.g. INFRASTRUCTURE), and one ranking GREEN (e.g. an allow-listed finding)
- **WHEN** the user activates Category-ascending via sort mode
- **THEN** RED-ranked findings appear above AMBER-ranked findings
- **AND** AMBER-ranked findings appear above GREEN-ranked findings

#### Scenario: Category descending reverses severity order

- **WHEN** the user flips Category to descending via `Space`
- **THEN** GREEN findings appear first, then AMBER, then RED

#### Scenario: Trust ascending puts HIGH first and None last

- **GIVEN** the scan contains findings with `trust_level` values HIGH, MEDIUM, LOW, and None
- **WHEN** the user activates Trust-ascending via sort mode
- **THEN** HIGH findings appear first, then MEDIUM, then LOW, with None-trust findings last

#### Scenario: Confidence ascending sorts numerically low-to-high

- **WHEN** the user activates Confidence-ascending via sort mode
- **THEN** the finding with the lowest `confidence` value appears at the top of the table
- **AND** rows with equal `confidence` are ordered by `(file_path, rule_id)` for stability

#### Scenario: File ascending sorts by path then by line number

- **GIVEN** two findings with the same `file_path` but different `line_number` values
- **WHEN** the user activates File-ascending via sort mode
- **THEN** the finding with the lower `line_number` appears above the one with the higher `line_number`

#### Scenario: Match ascending is case-insensitive

- **GIVEN** two findings whose `match` strings differ only in case (e.g. `"AKIA..."` and `"akia..."`)
- **WHEN** the user activates Match-ascending via sort mode
- **THEN** the two findings are ordered as if their match strings were lowercased before comparison
