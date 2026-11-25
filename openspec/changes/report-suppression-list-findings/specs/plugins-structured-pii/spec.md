## MODIFIED Requirements

### Requirement: false-positive-hints-suppression

The plugin SHALL suppress a finding when any word from `false_positive_hints` appears (case-insensitive, word-level) in the value. Suppression applies in CSV, JSON, and YAML paths. Multi-word hint entries require ALL words to be present (AND semantics).

A suppressed finding SHALL NOT be discarded. The plugin SHALL return it as it would without the hint — same rule, location, match and confidence — with `false_positive_hints` set to the boolean `true` in its metadata, so that the pipeline reports it as suppressed (`confidence-determines-trust` in `pipeline-classification`) and it is counted and can be listed. A value that produces no finding without the hint (a placeholder, a value that fails the heuristic) still produces none. The key SHALL NOT be set on a finding no hint matched.

Because the value is processed as without the hint, the findings that follow it in a JSON or YAML file get the line numbers they have without the hint. Before, a skipped value left the line search where it was, and a later finding with the same key could be reported on the line of the skipped value.

#### Scenario: single-word hint suppresses matching value

- GIVEN false_positive_hints configured to ["acme"]
- AND a JSON file with key "name" and value "Acme Corp"
- WHEN the plugin scans
- THEN the finding for that value is returned with metadata `false_positive_hints` = `true`
- AND a scan of the file reports it as suppressed, with no active finding for that value

#### Scenario: multi-word hint requires all words present

- GIVEN false_positive_hints configured to ["acme corp"]
- AND a JSON file with key "name" and value "Acme"
- WHEN the plugin scans
- THEN a finding IS produced without the `false_positive_hints` key (partial match does not suppress)
- AND given the same config and value "Acme Corp"
- THEN the finding is returned with metadata `false_positive_hints` = `true`

#### Scenario: CSV value matched by a hint

- GIVEN false_positive_hints configured to ["exampleco"]
- AND a CSV file with a `full_name` column holding "Exampleco Treasury" and "Jan de Vries"
- WHEN the plugin scans
- THEN the finding for "Exampleco Treasury" has metadata `false_positive_hints` = `true`
- AND the finding for "Jan de Vries" does not have the key

#### Scenario: a hint does not create a finding

- GIVEN false_positive_hints configured to ["acme"]
- AND a JSON file with key "name" and a value holding "acme" that the plugin's placeholder rules reject without the hint
- WHEN the plugin scans
- THEN no finding is produced for that value

#### Scenario: a hint does not move later findings

- GIVEN false_positive_hints configured to ["acme"]
- AND a JSON file with a list of two objects on separate lines, the first with `"full_name": "Acme Treasury Desk"` on line 2 and the second with `"full_name": "Jan de Vries"` on line 3
- WHEN the plugin scans
- THEN the finding for "Jan de Vries" is on line 3, as it is without the hint
- AND the finding for "Acme Treasury Desk" is on line 2 with metadata `false_positive_hints` = `true`
