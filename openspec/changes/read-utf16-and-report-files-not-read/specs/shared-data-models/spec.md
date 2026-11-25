## ADDED Requirements

### Requirement: scan-result-files-not-read

`ScanResult` SHALL carry `files_not_read`, a list of `FileNotRead` that defaults to empty and is ordered by path: every scanned file whose content at least one plugin that ran asked the shared reader for and did not get. It is diagnostic only: it MUST NOT affect the TLP level, the findings, `counts` or the exit code. It tells a consumer which files the findings do not cover, next to `plugins_skipped` and `plugin_errors`, which tell it which detectors they do not cover.

#### Rule: FileNotRead

`FileNotRead` is a frozen dataclass with `path` (relative path, in the operating-system spelling of `Finding.file_path`), `reason` (one of the codes below) and `plugins` (the names of the plugins that did not read the file, in execution order).

#### Rule: reasons

- `binary`: the content is binary (`binary-detection` in `shared-fileutil`).
- `too_large`: the file is larger than the size limit of the plugin that asked.
- `unreadable`: the file could not be opened or read (no permission, an I/O error, no longer a regular file).

When plugins have different reasons for one file, the file gets the first of `binary`, `too_large`, `unreadable`.

#### Rule: only what a plugin asked for

A file that no plugin asked for is not listed: a plugin that reads only files with certain names does not ask for the others. A tool that reads files itself (gitleaks) is not covered. The pipeline's later re-reads of a file that plugins did read (CSV column assignment, context adjustment) are not covered either.

#### Rule: every scan mode

The list covers the files of the scan at hand: a full scan, a `changed_files` scan, an explicit-target scan and a single-file scan.

#### Rule: same list from the cache

A scan served from the cache SHALL give the same list as a scan without the cache (see `json-persistence` in `pipeline-cache`).

#### Rule: a plugin that raised

A plugin that raised a non-fatal exception contributes nothing to the list, as it contributes no findings; `plugin_errors` reports it.

#### Scenario: default is empty

- GIVEN a `ScanResult` constructed with only `tlp_level`
- WHEN `files_not_read` is inspected
- THEN it is an empty list

#### Scenario: FileNotRead is immutable

- GIVEN a `FileNotRead` instance
- WHEN an attempt is made to modify a field
- THEN the modification is rejected (frozen dataclass)

#### Scenario: binary file is listed

- GIVEN a repository with a text file and a PNG image, scanned with the default plugins
- WHEN the scan completes
- THEN the list holds the PNG with reason `binary` and the plugins that asked for it
- AND the text file is not listed

#### Scenario: file over one plugin's size limit is listed

- GIVEN a text file of 200 bytes with an e-mail address and `max_file_size = 100` set for `regex_pii` only
- WHEN the scan completes
- THEN the file is listed with reason `too_large` and plugins `["regex_pii"]`
- AND findings of the other plugins in that file are still reported

#### Scenario: unreadable file is listed

- GIVEN a file the scanning user has no permission to read
- WHEN the scan completes
- THEN the file is listed with reason `unreadable`

#### Scenario: binary outranks too large

- GIVEN a binary file that is over one plugin's size limit and within another's
- WHEN the scan completes
- THEN the file is listed once, with reason `binary`, and both plugins

#### Scenario: nothing listed when every file was read

- GIVEN a repository of text files within every size limit
- WHEN the scan completes
- THEN the list is empty

#### Scenario: a file no plugin asks for is not listed

- GIVEN a scan with only `credential_files` enabled and a repository holding a PNG image
- WHEN the scan completes
- THEN the list is empty

#### Scenario: warm cache gives the same list

- GIVEN a repository with a binary file and a file over a plugin's size limit, scanned once so that the cache is written
- WHEN it is scanned again and every cached plugin is served from the cache
- THEN the list is equal to the list of the first scan

#### Scenario: diff and explicit-target scans list only their own files

- GIVEN a repository with two binary files, of which one is in the changed-file set
- WHEN a `changed_files` scan runs
- THEN the list holds that one file

#### Scenario: a plugin that raised adds nothing

- GIVEN a plugin that asks for a binary file and then raises a non-fatal exception, and no other plugin that asks for the file
- WHEN the scan completes
- THEN the list is empty and `plugin_errors` names the plugin

#### Scenario: the list does not change the classification

- GIVEN two scans of the same text files, one with an added binary file
- WHEN the TLP level, the findings and the counts are compared
- THEN they are identical
