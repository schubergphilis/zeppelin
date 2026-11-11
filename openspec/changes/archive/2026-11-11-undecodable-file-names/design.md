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

1. **Candidates** are every path under the scan root, in scope or not, whose report spelling equals the reported name — including a file literally named with U+FFFD. Out-of-scope files must be candidates: otherwise the secret of an excluded (or, in a diff scan, unchanged) file is pinned on its clean in-scope twin. A first version considered only in-scope files and did exactly that.
2. **One candidate**: the finding is that file's (kept when in scope, dropped otherwise). No content check.
3. **In-scope candidates holding the secret on the reported line** take it. Confirmation reads raw bytes through `mmap`, so neither size nor binary content defeats it (the text reader gives up on files over 1 MB and on files with a NUL early on; a first version used it). The reported line matters: the same secret on line 1 of one twin and line 5 of the other produces two report items, and each belongs to one twin; matching anywhere copied each item to both.
4. **Out-of-scope absorption.** Otherwise an out-of-scope candidate holding the secret on the reported line absorbs the item (it is that file's finding and is dropped) — but only an item without a commit (a history finding cannot be explained by what a file holds now), and each out-of-scope file absorbs at most one item per (line, rule, secret), because gitleaks reports each such identity once per file. A second-round review showed that letting an out-of-scope twin absorb an item whenever it held the secret anywhere lost a real finding: an in-scope file holding the secret base64-encoded on line 3 (which gitleaks decodes) beside an excluded twin holding it literally was reported GREEN. The reviewer asked for "at most one item per out-of-scope file"; keying on (file, line, rule, secret) is that rule made precise, and it additionally lets one excluded file account for several distinct secrets it really holds.

   **Only a file gitleaks can have reported absorbs.** Absorption rests on an assumption: gitleaks itself reported the out-of-scope holder, so one of the report items is that file's. A third-round review built two cases where it did not, each with an in-scope `conf\xe9.env` holding the token base64-encoded on line 1: the excluded twin's line carried `gitleaks:allow` (gitleaks skips such a line), or the excluded twin was a symbolic link to an excluded file (gitleaks does not follow links). gitleaks then reports the secret once, for the in-scope file; the twin absorbed it and the scan was GREEN. Two reasons gitleaks skips a file are visible in the tree and are now checked before a candidate may absorb:
   - the candidate, or a directory on the way to it below the scan root, is a symbolic link (the directory case was found while fixing the reported one and failed the same way);
   - the lines the secret spans in the candidate, from the reported line, contain `gitleaks:allow`. gitleaks tests the lines its whole match spans; the plugin keeps only the secret, and a secret that starts on the reported line starts on the match's first line, so the secret's lines are the part of the match that can be checked.

   A candidate that fails either check is passed over, and the next out-of-scope candidate may still absorb. Both checks err towards keeping the item: with `--follow-symlinks` or `--ignore-gitleaks-allow` in `extra_args` gitleaks does report such a file, and its item is then reported against the in-scope candidates, flagged, instead of absorbed.

   **A decoded item is never absorbed.** gitleaks tags a report item whose secret it found only after decoding the file's text: `decoded:base64`, `decoded:hex`, `decoded:percent` or `decoded:unicode` (observed with 8.30.0, beside `decode-depth:N`); the rule is any tag starting with `decoded:`. Such an item cannot have come from a file that holds the secret literally, and absorption confirms the out-of-scope holder on raw bytes, so an out-of-scope candidate never absorbs it. This is a property of the item, not a guess about gitleaks' configuration, and it closes the cases above for any reason gitleaks skipped the literal twin, including the unevaluated ones below (reproduced with a `regexTarget = "line"` allow-list in `.gitleaks.toml`: GREEN before, the in-scope file flagged and RED after). The tag travels beside the findings (the plugin keeps the identities of the decoded findings of the report it is processing, since a decoded item and its literal double share a finding id) and reaches only the resolver: it is not in `metadata` or any output.

   **Residual assumption, stated rather than solved.** gitleaks also skips a finding because of a `.gitleaksignore` entry or an allow-list in a repository `.gitleaks.toml` (paths, regexes, stop words, commits, per rule or global, possibly extending another configuration). Reproducing that evaluation means re-implementing gitleaks' configuration semantics for one version of it, and a near-miss would be worse than none: a wrong "gitleaks reported this file" silently restores the false GREEN, while the cost of the unsolved case is bounded and can be written down. So the rule is not attempted. What remains after the decoded-item rule: an out-of-scope candidate muted by such a rule holds the secret literally on line L, and gitleaks reports an undecoded item on line L for an in-scope candidate that holds the secret on another line — gitleaks reports the line where its match starts, so `api_key =` on line L with the quoted value on line L+1 does this, as does a line count the two disagree on. The single item is absorbed (reproduced with a line allow-list in `.gitleaks.toml` muting `api_key = "<value>"` in the excluded twin: GREEN). `lossy-name-never-dropped` and the user manual state exactly this instead of claiming that a finding is never dropped.
5. **In-scope candidates holding it anywhere** take it next. gitleaks reports the line where its match starts, which need not be the line of the secret (`api_key =` on one line and the quoted value on the next is reported on the first), and gitleaks and the check can count lines differently (CR-only line endings).
6. **Ambiguous fallback.** Otherwise the finding is reported against every in-scope candidate with a note in `description`, `metadata["file_attribution"] = "ambiguous-file-name"` and `metadata["file_attribution_candidates"]` (printable spellings of the in-scope candidates only — a report never names a file the user excluded), and an `[ambiguous-file]` tag in terminal and TUI output. Confidence is unchanged. A finding reported against one file too many is reviewable; a dropped secret is not.

Candidates that are not regular files are never opened in a way that can block: the type is checked with `stat`, the open is `O_NONBLOCK`, and `fstat` re-checks the descriptor. A FIFO twin used to hang the scan.

Cost: the in-scope spelling index and the per-directory listings (grouped by report spelling) are built once per scan; only path components that contain U+FFFD need a listing. A first version re-spelled every in-scope name and re-listed the directory per finding: 3,000 files named `kunde_NNNN_m\xfcller.env` took 13.3 s against 1.0 s now (and before the mapping existed); 200 such files in a 30,000-file tree, 4.7 s against 1.8 s. A test counts `os.listdir` and spelling calls instead of timing.

An absolute reported path is made relative to the scan root, or to the root's own report spelling when the root's name is not valid UTF-8.

### Decision 6: the printable spelling as the stream error handler

Report paths are escaped where they are formatted. As a safety net, `_cli_entry` reconfigures stdout and stderr with a registered codec error handler (`zeppelin-printable`) that writes a surrogate exactly as `escape_undecodable` does. Log messages and exception text quoting a path therefore use the same `\xNN` spelling, and the CLI's streams are always valid UTF-8. For UTF-8 output it changes nothing else: the handler is only consulted for characters the stream cannot encode. Scope: the installed `zeppelin` entry point only; in-process callers (tests using Click's runner, library use) do not get it and rely on the explicit escapes. On a non-UTF-8 stream any other unencodable character is written as a Python backslash escape, which can then look like an escaped byte; Python's C-locale coercion makes such streams rare.

Rejected: editing every log call (many sites, easy to miss one); `backslashreplace` (no crash, but a second spelling `\udcfc`).

### Decision 7: crash reports use `backslashreplace`

The crash report is diagnostic, not a copy source, so it keeps Python's own escape. The point is that writing it cannot raise.

## Risks / Trade-offs

- **Collision of printable spellings** (Decision 1): accepted and documented.
- **Ambiguous gitleaks copies** may put a flagged finding on a clean file. Mitigated by content and line confirmation and the explicit flag; accepted over dropping a secret.
- **History mode**: a secret removed from the working tree cannot be confirmed by content; such items stay with the in-scope candidates, flagged.
- **Out-of-scope absorption trusts gitleaks to have reported the absorbing file** (Decision 5, step 4). Symbolic links and inline `gitleaks:allow` comments are checked and decoded items are never absorbed; `.gitleaksignore` and gitleaks configuration allow-lists are not evaluated, and in one constellation (an undecoded item reported on the muted twin's line for an in-scope file holding the secret on another line) an in-scope finding is dropped. Accepted and documented in the requirement and the user manual.

## Migration Plan

None. Ids, outputs and the cache are unchanged for validly named files; the cache version is unchanged. Repositories that contain undecodable names could not be scanned before, so there are no existing allow entries or baselines for them.

## Open Questions

- **Trust level of ambiguous gitleaks copies.** A flagged `ambiguous-file-name` copy keeps gitleaks' confidence, so a clean twin can read `CONFIRMED (90%)`. Recommendation: cap such copies at the REVIEW trust level, derived from the configured thresholds, never lower. TLP stays RED because a REVIEW secret still classifies RED. That is a confidence decision for the PII expert and the maintainer, and it belongs in trust assignment rather than in the plugin, so it is a separate change.
