## Context

Python decodes a file-name byte that is not valid UTF-8 to a "surrogate escape": byte `0xNN` becomes the lone surrogate U+DCNN (`os.fsdecode`, `os.walk`, `Path`; `gitutil` decodes `git diff -z` output the same way for diff mode). Such a string round-trips to the original bytes, so the file can be opened, but a strict UTF-8 encode raises.

Where such a name flows, before this change:

| Where | Behaviour |
|---|---|
| Discovery, file hash, plugins, context adjustment, CSV columns, inline-allow check | open `root / file_path`: worked |
| `Finding.id` (both deduplication passes) | strict `encode()`: crashed the scan |
| Scan cache | `json.dumps(ensure_ascii=False)` then a UTF-8 write: raised inside the save's own `try`, so the cache was silently never written |
| `baseline`, TUI allow entries | would write invalid UTF-8 into `.zeppelin-allow` |
| Terminal, JSON, SARIF | crashed (terminal) or emitted lone-surrogate JSON escapes |
| `clean`, warnings | wrote the raw byte (stdout not valid UTF-8) or `\udcNN` (stderr) |
| gitleaks | reports U+FFFD per undecodable byte; the in-scope filter dropped the finding |
| Crash handler | a strict UTF-8 write of a traceback quoting the name could fail |

The same crash happens for a lone surrogate inside a finding's match, for example from a JSON or YAML `\ud83d` escape in a value: the mechanism below handles it without special casing.

## Goals / Non-Goals

**Goals**

- A file whose name is not valid UTF-8 is scanned and reported, never skipped and never a crash.
- One readable spelling of such a name appears in every report, and the same spelling works when copied into an allow entry or an exclude pattern.
- Nothing writes invalid UTF-8 into a report, allow file or cache file.
- No id, report byte or cache byte changes for any validly named file.

**Non-Goals**

- Escaping control characters (newline, tab) in printed names: a separate problem with its own trade-offs.
- Unicode normalisation of names: an NFD name and its NFC twin are two files on Linux and stay two files.
- SARIF `uri` percent-encoding: the existing code does not percent-encode, and this change keeps one spelling everywhere.

## Decisions

### Decision 1: two spellings — the raw name inside, the printable `\xNN` form at every boundary

`Finding.file_path` holds the operating-system name (with surrogate escapes). Everything that touches the file or identifies it uses it: file access, the cache key, both deduplication passes, the finding id, the gitleaks in-scope filter.

`escape_undecodable(text)` defines the printable spelling: each surrogate escape U+DC80..U+DCFF becomes `\xNN` (the original byte), any other lone surrogate becomes `\uNNNN`, every other character is kept. Valid text is returned unchanged (and ASCII text in constant time via `str.isascii()`). `Finding.display_path` is the printable spelling of `file_path`. Every output, written allow entry, allow-list comparison and exclude match uses it.

**Why not one spelling.** No single spelling can be both lossless and leave every valid name alone. Any valid Unicode string can itself be a file name, so a lossless escaping that is the identity on all valid names would need an output alphabet outside valid Unicode — which is exactly the surrogate form that cannot be written as UTF-8. Making the printable form lossless would mean also escaping the backslash, which changes the spelling (and the id) of every existing name that contains one.

**The documented collision.** A file literally named `a\xfc` (with a backslash) and a file named `a` plus the byte `0xfc` share a printable spelling. They remain two files with two ids, scanned, cached and deduplicated separately; only an allow entry or exclude pattern written in that spelling applies to both. A review found that this gives such an entry no reach a literal file name does not already have.

Rejected: converting `file_path` to the printable form at discovery. Every consumer that reopens the file (context adjustment, CSV columns, inline-allow comments, the TUI source preview, gitleaks attribution) would then fail for these files, and the cache would have to key on a non-injective spelling.

### Decision 2: finding ids hash with `surrogatepass`

`Finding.id` is `sha256(f"{file_path}:{line_number}:{commit}:{match}:{rule_id}".encode("utf-8", "surrogatepass"))[:16]`.

- **Never raises**: `surrogatepass` encodes any surrogate (as its 3-byte form).
- **Unchanged for valid names**: the error handler is consulted only for code points UTF-8 cannot encode; for every valid string the bytes are exactly the plain UTF-8 encoding, so the hash, and the id, are identical. Proven three ways: golden ids computed with the previous implementation are asserted in the test suite (including an NFC directory name, an NFD name and a literal backslash); no-cache JSON scans of the sample corpus (721 findings including suppressed) and of a copy of the test tree (1,110 findings) give identical id multisets before and after; cached result files written by either version read back identically in the other.
- **Lossless**: `surrogatepass` output for a surrogate (bytes `ED B0..BF ..`) never occurs in valid UTF-8, so no undecodable name collides with any valid name — in particular not with its own printable spelling.

Rejected: `surrogateescape`. It restores the raw bytes, but raises on a surrogate outside U+DC80..U+DCFF (for example U+D800 from a JSON value), and `"\udcc3\udcbc"` would encode to the same bytes as `"ü"`.

### Decision 3: the cache stores the raw name as a JSON escape

The cache must key such a file losslessly, so it stores the raw name. `json.dumps(..., ensure_ascii=False)` is encoded with `backslashreplace`: inside a JSON string json.dumps has already escaped every backslash, so the only characters `backslashreplace` sees are surrogates, each written as exactly the JSON escape `\udcNN`. `json.loads` restores the original name. The file is valid UTF-8 and every other character is written as before, so the cache of an ordinary repository is byte-identical and the cache version does not change.

Rejected: `ensure_ascii=True` (rewrites every non-ASCII character in every existing cache); storing the printable spelling (not injective, so two files could share an entry).

### Decision 4: allow-list and exclude matching use the printable spelling

An allow file is UTF-8 TOML, so it can only name such a file by its printable spelling; `entry_covers` compares `path` and `match` with the printable spelling of the finding's path and match. Resolution computes those spellings once per finding, not once per entry–finding pair (a first version paid this per pair and was a third slower on a 10,000-entry allow file; the final version is within a few percent of the previous code: median 5.55 s against 5.41 s on 500 files, 10,000 findings and 10,000 entries). `exclude_paths` matching tries the raw path and, only when it differs, the printable one, so a name copied from a report into `.zeppelin.toml` takes effect. Names are never Unicode-normalised.

### Decision 5: gitleaks lossy-name attribution

gitleaks writes its report through Go's JSON encoder, which replaces each byte that is not valid UTF-8 with U+FFFD, one per byte. Python's surrogate escapes are also one per byte, so the "report spelling" of an on-disk name is the name with each surrogate escape replaced by U+FFFD. A reported name without U+FFFD lost nothing and is compared with the in-scope file list exactly, as before. For a reported name with U+FFFD (`_LossyNameResolver`), per report item:

1. **Candidates** are the in-scope files whose report spelling equals the reported name — including a file literally named with U+FFFD. With no candidate the item belongs to no file this scan covers and is dropped, as any finding in an out-of-scope file is.
2. **The only file with its reported name** takes the finding without a content check. "Only" counts every path under the scan root, in scope or not: a candidate with a twin outside the scan is not alone, and its items are checked like any other.
3. **Candidates holding the secret on the reported line** take it. Confirmation reads raw bytes through `mmap`, so neither size nor binary content defeats it (the text reader gives up on files over 1 MB and on files with a NUL early on; a first version used it). The reported line matters: the same secret on line 1 of one twin and line 5 of the other produces two report items, and each belongs to one twin; matching anywhere copied each item to both.
4. **Candidates holding it anywhere** take it next. gitleaks reports the line where its match starts, which need not be the line of the secret (`api_key =` on one line and the quoted value on the next is reported on the first), and gitleaks and the check can count lines differently (CR-only line endings).
5. **Ambiguous fallback.** Otherwise the finding is reported against every candidate with a note in `description`, `metadata["file_attribution"] = "ambiguous-file-name"` and `metadata["file_attribution_candidates"]` (printable spellings of the in-scope candidates only — a report never names a file the user excluded), and an `[ambiguous-file]` tag in terminal and TUI output. When a path outside the scan shares the reported name, the note adds that such a file may be the one that holds the secret. Confidence is unchanged.

**The flag is printed.** Reports print a projection of `metadata` in which a key the producing plugin has not declared public reads `[redacted]` (`shared-data-models` / `finding-report-projection`). The plugin therefore declares `file_attribution` and `file_attribution_candidates` in `public_metadata_keys`, next to `gitleaks_rule`, `entropy` and `fingerprint`. Both fit the rule for a declared value: the first is a fixed word, the second holds file names in their printable spelling — locations, each of which every report already prints as the file path of one of the flagged findings — and never text from inside a file. The note in `description` is fixed text plus the reported name and passes the projection's scrub unchanged. The `[ambiguous-file]` tag is derived from the finding's own metadata, not from the projection.

**The guarantee.** A report item with at least one candidate is never dropped, and a guess is always flagged: a finding is unflagged only when its file holds the secret or is the only file with that reported name. A file outside the scan is never read and never takes an item away.

**The cost of the guarantee.** When a secret really sits only in an excluded twin, or in a twin a diff scan did not touch, the clean in-scope twin gets a flagged finding and the scan is RED. That is a false positive a person can see, understand from the note and dismiss with an allow entry, in a situation that needs two files whose names differ only in undecodable bytes, one of them outside the scan.

**Absorption: tried and removed.** Earlier versions of this change avoided that false positive: an out-of-scope candidate holding the secret on the reported line "absorbed" the item, which was dropped as that file's finding. It was the only place the change dropped a finding, and every review round found a way it dropped a real one, because absorption is only right when gitleaks itself reported the out-of-scope file, and Zeppelin cannot know that:

- an in-scope file holding the secret base64-encoded beside an excluded twin holding it literally (fixed by tying absorption to the reported line and to one item per file, line, rule and secret);
- an excluded twin whose line carried `gitleaks:allow`, or that was a symbolic link or behind a symbolic-link directory — gitleaks skips all three (fixed by checking each);
- an excluded twin muted by an allow-list in the repository's `.gitleaks.toml` (fixed for encoded copies by never absorbing an item gitleaks tagged `decoded:*`, which needed the tag carried beside the findings);
- and still open after all that: the same muted twin beside an in-scope file with the key on one line and the value on the next. gitleaks reports that item, undecoded, on the muted twin's line; it was absorbed, and the scan was GREEN.

Closing the last case means evaluating `.gitleaksignore` and gitleaks' configuration allow-lists (paths, regexes, stop words, commits, per rule or global, extended configurations) the way one version of gitleaks does, and a near-miss silently restores the false GREEN. The step guarded a dismissable false positive at the price of an unbounded list of ways to miss a secret. The project's rule is that a false positive a person can dismiss is better than a false negative nobody sees, so on review the step was removed, with the symbolic-link check, the inline-comment check, the decoded-tag bookkeeping, the commit exception and the per-item accounting that existed only for it. All the cases above now end RED on the in-scope file.

Candidates that are not regular files are never opened in a way that can block: the type is checked with `stat`, the open is `O_NONBLOCK`, and `fstat` re-checks the descriptor. A FIFO twin used to hang the scan. Such a candidate counts as not holding the secret.

Cost: the in-scope spelling index and the per-directory listings (grouped by report spelling, used to tell whether a candidate is the only file with its reported name) are built once per scan; only path components that contain U+FFFD need a listing. A first version re-spelled every in-scope name and re-listed the directory per finding: 3,000 files named `kunde_NNNN_m\xfcller.env` took 13.3 s against 1.0 s now (and before the mapping existed); 200 such files in a 30,000-file tree, 4.7 s against 1.8 s. A test counts `os.listdir` and spelling calls instead of timing.

An absolute reported path is made relative to the scan root, or to the root's own report spelling when the root's name is not valid UTF-8.

### Decision 6: the printable spelling as the stream error handler

Report paths are escaped where they are formatted. As a safety net, `_cli_entry` reconfigures stdout and stderr with a registered codec error handler (`zeppelin-printable`) that writes a surrogate exactly as `escape_undecodable` does. Log messages and exception text quoting a path therefore use the same `\xNN` spelling, and the CLI's streams are always valid UTF-8. For UTF-8 output it changes nothing else: the handler is only consulted for characters the stream cannot encode. Scope: the installed `zeppelin` entry point only; in-process callers (tests using Click's runner, library use) do not get it and rely on the explicit escapes. On a non-UTF-8 stream any other unencodable character is written as a Python backslash escape, which can then look like an escaped byte; Python's C-locale coercion makes such streams rare.

Rejected: editing every log call (many sites, easy to miss one); `backslashreplace` (no crash, but a second spelling `\udcfc`).

### Decision 7: crash reports use `backslashreplace`

The crash report is diagnostic, not a copy source, so it keeps Python's own escape. The point is that writing it cannot raise.

## Risks / Trade-offs

- **Collision of printable spellings** (Decision 1): accepted and documented.
- **Ambiguous gitleaks copies** may put a flagged finding on a clean file, including the clean in-scope twin of an excluded or unchanged file that holds the secret (Decision 5). Mitigated by content and line confirmation, the explicit flag and the note; accepted over dropping a secret.
- **History mode**: a secret removed from the working tree cannot be confirmed by content; such items stay with the in-scope candidates, flagged.

## Migration Plan

None. Ids, outputs and the cache are unchanged for validly named files; the cache version is unchanged. Repositories that contain undecodable names could not be scanned before, so there are no existing allow entries or baselines for them.

## Open Questions

- **Trust level of ambiguous gitleaks copies.** A flagged `ambiguous-file-name` copy keeps gitleaks' confidence, so a clean twin can read `CONFIRMED (90%)`. Recommendation: cap such copies at the REVIEW trust level, derived from the configured thresholds, never lower. TLP stays RED because a REVIEW secret still classifies RED. That is a confidence decision for the PII expert and the maintainer, and it belongs in trust assignment rather than in the plugin, so it is a separate change.
