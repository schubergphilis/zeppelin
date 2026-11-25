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
- AND the report names the org file and says it holds a top-level key other than `allow`

### Requirement: cleanup-file-preservation

The system SHALL preserve the formatting, comments, key order, and entry order of every retained entry, rewriting only the regions occupied by removed entries. Cleanup is not a reformatter.

A contiguous run of comment lines documents the block of `[[allow]]` entries that follows it, up to the next comment run or end of file — not only the first entry of that block. A comment run separated from the entry below it by a blank line documents nothing: it is a file header, and SHALL always be retained while the file exists.

The system SHALL remove a comment run only when every entry in the block it documents is also being removed. Otherwise the run SHALL be retained.

Both directions of this rule matter. Removing a run whose block still has survivors destroys the note explaining the retained entries: this repository's own `.zeppelin-allow` opens a group of sibling `hardcoded-secret` entries with a three-line note stating why they are global, and removing only the first entry would delete the justification for the rest. Retaining a run whose block is entirely gone leaves the note to re-attach itself to the next unrelated entry, silently becoming that entry's apparent justification.

The region removed for an entry SHALL span that entry's own lines only. It SHALL NOT extend forward past the end of the entry's key lines into the blank lines and comment run that precede the following entry, and SHALL NOT extend backward over a retained comment run. An entry's removal region is therefore bounded on both sides, not merely at its `[[allow]]` header.

When removing an entry leaves a `.zeppelin-allow` file with no remaining entries, the system SHALL delete the file.

Entries are located by their position among the `[[allow]]` blocks in their file, and that position is established when the file is read, before the scan that stale detection needs. Before removing an entry the system SHALL re-read its file and confirm the entry still at that position has the same `rule_id`, `match`, `reason`, and `path`. When it does not, the system SHALL leave that file unchanged and report it as skipped. On a repository large enough for the scan to take minutes, an entry added or removed by someone else in the meantime shifts every later position, and deleting by stale positions removes live entries.

Positions come from a header scan while identities come from a TOML parse, and the two can disagree on a file the header scan misreads. The system SHALL therefore locate blocks as the `file-writing` requirement of the allow-list capability specifies: every `[[allow]]` block has to parse on its own to the entry at its position. A file where that does not hold SHALL be left unchanged and reported as skipped, and so SHALL a file that holds a table other than an entry after its entries; the report SHALL say which of the two it is. A file that holds such a table when cleanup reads it is not an allow file (`allow-file-recognition` in `pipeline-allow-list`): none of its entries is loaded and it is reported as that. This check therefore catches a table that appears between reading the file and rewriting it.

The same requirement decides which lines are an entry's own: a line inside a multi-line string that reads as a comment or as blank is part of the entry. It SHALL be removed with its entry and SHALL NOT be removed, as if it were the comment above it, with the entry below.

Before a rewritten file replaces the one on disk the system SHALL parse the result and confirm it holds exactly the retained entries, and SHALL confirm that the lines cut for each removed entry parse on their own to that entry, so that no part of it is left behind as a line that reads as a comment. When either does not hold, the system SHALL NOT write it, SHALL leave the file unchanged, and SHALL report it as failed. A rewrite that leaves a file that no longer parses makes the engine drop every entry in it silently.

#### Scenario: comments on retained entries survive

- GIVEN a `.zeppelin-allow` file where a retained entry is preceded by a comment
- WHEN cleanup removes a different entry from that file
- THEN the retained entry and its comment are unchanged

#### Scenario: comment run is removed when its whole block goes

- GIVEN a `.zeppelin-allow` file with two entries, the second preceded by a three-line comment and being the only entry that comment heads
- WHEN cleanup removes the second entry
- THEN the three comment lines are removed with it
- AND the first entry is unchanged

#### Scenario: comment run heading survivors is retained

- GIVEN a comment run followed by eight sibling entries it documents
- WHEN cleanup removes the first of those eight
- THEN the comment run is retained
- AND the seven remaining entries and the comment are unchanged

#### Scenario: comment run is removed only once its last entry goes

- GIVEN a comment run followed by three entries it documents
- WHEN cleanup removes all three
- THEN the comment run is removed with them

#### Scenario: removing an entry does not consume the next entry's comment

- GIVEN a `.zeppelin-allow` file with an entry, then a blank line, then a two-line comment, then a second entry the comment documents
- WHEN cleanup removes the first entry
- THEN the two comment lines are retained
- AND they still immediately precede the second entry

#### Scenario: file header comment is not attached to the first entry

- GIVEN a `.zeppelin-allow` file opening with a comment, then a blank line, then two entries
- WHEN cleanup removes the first of those entries
- THEN the opening comment is retained
- AND the second entry is unchanged

#### Scenario: deleting the file takes its header comment with it

- GIVEN a `.zeppelin-allow` file opening with a comment, then a blank line, then a single entry
- WHEN cleanup removes that entry
- THEN the file is deleted, header comment included, because no entry remains

#### Scenario: emptied allow file is deleted

- GIVEN a `.zeppelin-allow` file whose only entry is removed
- WHEN cleanup runs
- THEN the file is deleted

#### Scenario: file with remaining entries stays valid TOML

- GIVEN a `.zeppelin-allow` file with four entries, two of which are removed
- WHEN cleanup runs
- THEN the file remains valid TOML containing exactly the two retained entries

#### Scenario: a file changed since it was read is skipped

- GIVEN cleanup has classified entries in a `.zeppelin-allow` file
- AND the file is modified so the entry at a removal position no longer matches the entry classified there
- WHEN cleanup applies its removals
- THEN that file is left unchanged
- AND it is reported as skipped

#### Scenario: a rewrite that would damage the file is not written

- GIVEN a `.zeppelin-allow` file whose rewrite would leave content that no longer parses, or would lose a retained entry
- WHEN cleanup applies its removals
- THEN the file is byte-for-byte unchanged
- AND it is reported as failed
- AND its entries are not reported as removed

#### Scenario: a removed entry leaves nothing of its match behind

- GIVEN a stale entry whose last key is a multi-line `match` with the last line `# tail-9f8e7d'''`, followed by a retained entry
- WHEN cleanup runs
- THEN the stale entry is removed and no line of its `match` remains in the file
- AND the retained entry is unchanged

#### Scenario: the entry below a value ending in a comment-shaped line is removed

- GIVEN a retained entry whose last key is such a multi-line `match`, followed by a stale entry
- WHEN cleanup runs
- THEN the stale entry is removed and the retained entry is byte-for-byte unchanged

#### Scenario: a file with another table after its entries is skipped by name

- GIVEN a `.zeppelin-allow` file with a stale entry, to which `[settings]` is added after cleanup has read it
- WHEN cleanup removes the stale entry
- THEN that file is left unchanged and reported as skipped, naming the table `settings`

#### Scenario: a file that holds another table when it is read is not an allow file

- GIVEN a `.zeppelin-allow` file whose entries are followed by `[settings]`, one of them stale
- WHEN cleanup runs
- THEN that file is left unchanged and reported as not an allow file, with the number of its top-level keys other than `allow`
- AND none of its entries is listed as removed or as skipped

#### Scenario: a file whose blocks cannot be located is skipped

- GIVEN a `.zeppelin-allow` file with a `[[allow]]`-shaped line inside a multi-line string, or one that writes its entries as an inline array
- WHEN cleanup applies its removals
- THEN that file is left unchanged
- AND it is reported as skipped
