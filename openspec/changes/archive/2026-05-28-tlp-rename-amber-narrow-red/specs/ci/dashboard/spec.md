## MODIFIED Requirements

### Requirement: dashboard-content

The dashboard SHALL display a table with one row per onboarded repo, showing:
- Repo name, rendered as a clickable link to the repo's GitHub page (`https://github.com/<repo>`)
- TLP classification (GREEN / AMBER / RED), color-coded
- Total finding count
- Confirmed and review finding counts
- Allowed count (org-level vs repo-level breakdown)
- Last scan timestamp
- Staleness indicator for repos not scanned within 30 days
- "Not scanned" for repos with no result
- Warning indicator for repos where `org_config_loaded` is false

The dashboard SHALL accept and normalise legacy `ORANGE` classification
values in result JSON payloads to `AMBER` at render time. This preserves
correct rendering of in-flight artifacts produced by scanner versions
predating the `ORANGE` → `AMBER` rename. Any other classification value
outside `{GREEN, AMBER, RED, null}` SHALL be rendered as "Not scanned".

The table SHALL be sortable by any column and filterable.

#### Scenario: all states represented

- GIVEN repos with GREEN, AMBER, RED, and null (not scanned) classifications
- WHEN the dashboard renders
- THEN each state is visually distinct and color-coded

#### Scenario: legacy ORANGE payload is normalised to AMBER

- GIVEN a result JSON with `"classification": "ORANGE"`
- WHEN the dashboard renders
- THEN the row is shown with the AMBER badge and AMBER colour, not as "Not scanned"

#### Scenario: repo name is a clickable link

- GIVEN any rendered repo row with `repo` value `"example-org/payments-api"`
- WHEN the dashboard renders
- THEN the repo cell contains an `<a>` element whose `href` is `https://github.com/example-org/payments-api`
- AND the anchor has `target="_blank"` and `rel="noopener noreferrer"`

#### Scenario: stale repo is flagged

- GIVEN a repo last scanned 45 days ago
- WHEN the dashboard renders
- THEN the repo row shows a staleness indicator
