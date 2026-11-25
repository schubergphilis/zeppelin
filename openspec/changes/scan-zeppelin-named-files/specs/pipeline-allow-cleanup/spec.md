# Spec Delta

## MODIFIED Requirements

### Requirement: cleanup-org-subsumption

When `--org-config <path>` is supplied, the system SHALL load the org-level `.zeppelin-allow` file from that directory — the same file `scan` and `baseline` load — and, when it is an allow file (`allow-file-recognition` in `pipeline-allow-list`), treat each of its structurally valid entries as a candidate subsumer of repo-level entries, under the same predicate as `cleanup-subsumption`: the same `rule_id`, the org entry's `match` no narrower than the repo entry's, and the org entry's effective scope a superset of, or equal to, the repo entry's effective scope. An org entry's effective scope is derived from its `path` alone — absent or empty admits everything, a trailing `/` admits that subtree, anything else admits exactly one file — with no directory-of-allow-file constraint, since the org allow file does not live inside the scanned repository tree.

An org-level entry the allow-list engine would reject as structurally invalid SHALL NOT be loaded as a candidate subsumer, matching how such an entry is already excluded from scan-time resolution.

Org-level entries SHALL be read-only in this process: never loaded as duplicates, never a candidate for removal, never rewritten, and never themselves a target that another entry — org-level or repo-level — can subsume. They act solely as a subsumer source for repo-level entries.

A repo-level entry an org-level entry subsumes SHALL be removed and reported as **org-subsumed**, distinct from a removal reported as subsumed by a repo-level entry. The report SHALL name the covering org entry by its `rule_id`, redacted `match`, and `path`.

The system SHALL classify org-subsumption before stale detection. An entry an org-level entry subsumes needs no scan to justify its removal and SHALL NOT depend on one — it is removed on structural grounds even when stale removal is refused for the run.

When a repo-level entry is subsumed by another repo-level entry whose only removal reason is that an org-level entry subsumes it in turn, the subsumed entry SHALL be reclassified as org-subsumed, naming the same covering org entry, per `cleanup-scope-preservation`.

When the org `.zeppelin-allow` file is not an allow file, which includes a file that cannot be parsed, the system SHALL report the file and the reason, and SHALL proceed as if it held no entries — no repo-level entry is removed as org-subsumed on the strength of a file the scan does not use.

Without `--org-config`, this requirement does not apply: `cleanup-repo-scope-only` governs, and no org entry is loaded or consulted.

#### Scenario: org-wide entry subsumes a path-scoped repo entry

- GIVEN an org-level entry with `rule_id` "aws-account-id", `match` "123456789012", and no `path`
- AND a repo-level entry with the same `rule_id` and `match` and `path` "src/"
- WHEN cleanup runs with `--org-config` pointing at that org entry's directory
- THEN the repo-level entry is removed and reported as org-subsumed
- AND the report names the org entry as its cover

#### Scenario: org entry with a narrower match does not subsume a wildcard repo entry

- GIVEN an org-level entry with `rule_id` "public-ip", `path` "terraform/", and `match` "203.0.113.7"
- AND a repo-level entry with the same `rule_id` and `path`, and no `match`
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is not removed as org-subsumed

#### Scenario: a structurally invalid org entry is not a subsumer

- GIVEN an org-level entry with a `rule_id` and `match` but no `reason`
- AND a repo-level entry that the invalid org entry would otherwise subsume
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is not removed as org-subsumed

#### Scenario: org allow file is never written

- GIVEN an org config directory containing a `.zeppelin-allow` with an entry that subsumes a repo-level entry
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the repo-level entry is removed
- AND the org `.zeppelin-allow` file is byte-for-byte unchanged

#### Scenario: an org-subsumed repo entry is never removed without the flag

- GIVEN the same allow files as the previous scenario
- WHEN cleanup runs without `--org-config`
- THEN the repo-level entry is retained, per `cleanup-repo-scope-only`

#### Scenario: a repo entry subsumed only through another repo entry's org-subsumption is still reported org-subsumed

- GIVEN a repo-wide entry A with `rule_id` "bsn" and `match` "123456782"
- AND a path-scoped repo entry B with the same `rule_id` and `match`, subsumed by A
- AND an org-level entry with the same `rule_id` and `match`, and no `path`, subsuming A
- WHEN cleanup runs with `--org-config`
- THEN both A and B are removed
- AND B is reported as org-subsumed, naming the org entry as its cover — not as subsumed by A, and not as stale

#### Scenario: org-subsumption does not require a scan

- GIVEN a scan result that carries a stale-removal refusal because a plugin errored
- AND a repo-level entry an org-level entry subsumes
- WHEN cleanup runs with `--org-config`
- THEN the repo-level entry is still removed and reported as org-subsumed

#### Scenario: an unparseable org allow file is reported and treated as empty

- GIVEN an org config directory whose `.zeppelin-allow` contains invalid TOML
- AND a repo-level entry that a valid entry in that file would have subsumed
- WHEN cleanup runs with `--org-config` pointing at that directory
- THEN the report names the org file and the parse error
- AND the repo-level entry is retained

#### Scenario: an org file that is not an allow file subsumes nothing

- GIVEN an org config directory whose `.zeppelin-allow` holds `version = 1` above an entry that would subsume a repo-level entry
- WHEN the user runs `zeppelin clean --org-config <path>`
- THEN the repo-level entry is not removed as org-subsumed
- AND the report names the org file and the key `version`
