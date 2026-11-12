## ADDED Requirements

### Requirement: undecodable-name-persistence

The cache file SHALL always be valid UTF-8 and SHALL key a file whose name is not valid UTF-8 losslessly: each surrogate escape in such a name is written as the JSON escape `\udcNN`, which loading restores to the original name. Every other character is written as before, so the cache file of a repository without such names is unchanged.

#### Scenario: file name that is not valid UTF-8 round-trips

- GIVEN a cache entry for a file whose name holds the surrogate escape U+DCFC
- WHEN the cache is saved and loaded back
- THEN the saved file decodes as strict UTF-8
- AND a lookup with the original name is a hit with the finding's file_path unchanged
