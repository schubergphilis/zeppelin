## Context

A `Finding` carries three pieces of text that come from a plugin: `match`,
`description` and `metadata`. `match` has always been printed only in masked
form (`Finding.redacted_match()`: the first four characters, then asterisks).
The other two were handed to the renderers as they were. `metadata` is a free
dict by design — wrapper plugins keep the source tool's details there, the
pipeline keeps flags there — and nobody had written down what may go into it.

The reported defect was one key: the host finding of a connection string kept
the matched URL under `source_url`, and JSON output printed it. Looking at every
key of every plugin, and at every place a finding is printed, showed that the
field was an instance of a class, and fixing the instance would have left the
class open:

- other keys held the matched string too (`source_connection_string`, the
  Docker `auths` key under `registry` / `registry_key`);
- nothing prevented the next plugin from doing the same;
- a value that *looks* harmless — a host name — can be a piece of a password
  when it was parsed out of a credentialed URL;
- logs printed candidates in full at `--verbose`.

Who consumes metadata matters for the design. Inside the pipeline exactly three
keys are read: `co_occurrence_applied` (context adjustment), `test_context` and
`pii_dataset` (the `[test]` / `[pii-dataset]` flags in the CLI and the TUI).
Deduplication uses `Finding.id`. Nothing reads a host, a URL or a host class
from metadata. Outside the pipeline, the maintainer's position is: no consumer
uses the unmasked metadata for automated triage; what consumers do rely on is
`match_redacted` together with `match_length`; and there is no central store of
exact findings, nor should there be one.

## Goals / Non-Goals

**Goals**

- No output — any format, stdout, stderr, the summary file, the TUI inspector's
  metadata — carries a finding's own match, or data a plugin attached to the
  finding, in a form that defeats the masking of the match.
- The guarantee holds for plugins that do not exist yet, without relying on
  their authors remembering a rule.
- Non-secret context that helps a reader (scheme, classification, entropy,
  adjustment reasons) stays in the output.
- `match_redacted` and `match_length` do not change for any finding, in any
  format. Finding sets, ids, trust levels and confidences do not change.
- Unmasking in the TUI keeps working exactly as it does: the results table
  reveals the raw match on request, the inspector shows it in full.

**Non-Goals**

- Changing what the scan cache stores. It keeps raw matches so that it can
  replay them; that file has its own requirement.
- Changing `.zeppelin-allow`, which identifies a finding by its match.
- Sanitising the text of exceptions raised by plugins.
- Fixing the detection gaps found along the way (see Open Questions).
- Changing how much of a match the mask reveals.

## Decisions

### Decision 1: two layers — reduce at the source *and* project at the boundary

Three designs were on the table: (a) plugins keep whatever they like and the
renderers print a safe projection; (b) plugins store only non-secret values and
the renderers stay as they are; (c) both.

**(b) alone** fixes the plugins that exist. The next author who writes
`metadata["raw_line"] = line` leaks again, and no test notices until someone
reads a report.

**(a) with a value-based rule** — mask whatever looks like the match — cannot
work for the defect that was actually reported: the leaking finding's match was
the *host*; the password belonged to a sibling finding. A renderer has no way to
recognise a value that is somebody else's secret. Only a rule keyed on *where*
the value sits can stop it.

**(a) with a key-based default-deny, alone**, has an obvious failure mode, and
review of the first version of this change demonstrated it: the author sees
`[redacted]`, adds the key to the declared set because the value "is a host",
and the leak is back. Two of the keys declared public in the first version held
scanned text as written.

So the design is (c), and the two layers are not redundant: the boundary is what
makes the guarantee hold for code not yet written; the source rule is what makes
a declaration mean something.

### Decision 2: default-deny by key, declared on the plugin class

A plugin declares the metadata keys reports may print in an optional class
attribute, `public_metadata_keys: frozenset[str]`, read with `getattr` like
`supports_cache`. Absent means empty: every value the plugin stores is withheld.

Alternatives rejected:

- **One central list of public keys.** Simpler, but a key declared for one
  plugin would be public for every plugin; `hostname` would mean "printable" no
  matter who wrote it or what they put there.
- **Typed metadata** (a dataclass per plugin, or a schema). A larger change to
  the finding format, the cache round-trip and every plugin, for the same
  guarantee.
- **Printing booleans and numbers regardless of key.** A number can be an
  identifier (a BSN, a card number). The rule has no type exception.

The declared sets of the built-in plugins are listed key by key in the
`shared-plugin-system` spec, each with what its value is, and pinned by a test,
so widening one is a reviewable change.

What a declared value may be is part of the contract: a boolean or number the
plugin computed, a word from a fixed vocabulary, or scanned text *reduced at the
source* to a form that cannot hold a credential. "Text copied from the file as
written" is excluded whatever it is expected to contain — a Docker registry key
is "a host" until someone writes `user:password@host` there; a JWT `alg` is "an
algorithm name" until a header says otherwise.

### Decision 3: an undeclared entry is printed as `"[redacted-key-N]": "[redacted]"`

Neither the value nor the name. The first version kept the name, on the grounds
that it is a literal from the plugin's code; review pointed out that nothing
guarantees that — a plugin can build a key from content. One entry per withheld
key remains, numbered in insertion order, so the omission is visible to a plugin
author and to a reader, and a drift test can detect it.

Dropping undeclared entries silently was rejected: the context would vanish
from reports with nothing to notice.

### Decision 4: keys the pipeline writes are reserved

Context adjustment writes its own keys on findings of every plugin
(`confidence_boost`, `boost_reason`, `file_type_context`, `test_context`, ...).
They have to be public for all plugins, which made them a way around Decision 2:
a plugin could store a string under `boost_reason`.

The scanner now discards whatever a plugin stored under those keys when its
findings enter the pipeline (fresh, or replayed from the cache), before any pass
writes them. Two keys cannot be reserved because plugins legitimately write them
and the pipeline reads them (`co_occurrence_applied`, `pii_dataset`); they are
printed only while their value is a boolean.

Alternative rejected: validating the *shape* of each pipeline value at the
boundary (fixed sentences, `key=<name>` patterns). It needs a vocabulary kept in
step with the adjustment code and still lets an identifier-like token through.
Provenance — the pipeline wrote it — is the property that matters, and
discarding at ingestion gives exactly that.

### Decision 5: what the boundary scrubs, and what it does not

Declared values and descriptions pass through a scrub that masks every
occurrence of the finding's own raw match, and in every URL the userinfo (up to
the *last* `@` of the token) and everything from the first `?` or `#`. It
recurses into lists and mappings.

This is a safety net for the two mistakes a declaration most easily hides —
copying the match under a declared key, keeping a credentialed URL — and it is
deliberately not presented as more. **Under a key a plugin has declared public,
and in a description, the following is printed:**

- a credential that is neither the finding's own match nor in a URL credential
  position: another secret, a `key=value` pair, a scheme-less
  `user:password@host`, a token in a URL path;
- a transformed copy of the match: other letter case, percent- or
  base64-encoded, split across values;
- a URL whose password contains whitespace or a quote;
- the keys of a mapping stored as a value.

Two extensions were considered and rejected. A scheme-less `user:password@`
rule would also mask the gitleaks fingerprint of any file under a scoped package
directory (`commit:packages/@scope/x.js:rule:12`). Case-insensitive masking of
the match mangles ordinary words when the match is short. The spec states the
limits so nobody relies on the scrub for more; the weight is on Decision 2's
rule about what may be stored.

The URL scan locates `://` and reads the scheme backwards instead of trying a
pattern at every position. The pattern was quadratic on a long run of letters
(one second at 40,000 characters); the scan is linear and returns the same
result (checked on 200,000 random strings).

### Decision 6: `description` has no declaration mechanism

A description is one sentence of free text; there is no key to declare. It gets
the scrub of Decision 5 and nothing else, so a plugin that writes scanned text
into a description can leak whatever the scrub does not catch. This is a known
limit, accepted because the built-in plugins put only fixed text, a classifier
word or a registry keyword there, and because JSON and SARIF both need a
description to be useful. Making descriptions default-deny too (a fixed
catalogue per rule, say) is a separate design.

### Decision 7: a credential finding carries no host

A connection string, a `.pgpass` line and a Docker registry entry each produce
two findings: a SECRET finding for the credential and an INFRASTRUCTURE finding
for the host. The SECRET finding used to name the host in metadata (`hostname`,
`host`, `registry`, with `host_class`), so that a reader could see which system
the credential belongs to.

That host is parsed out of text that contains a password, and a password may
contain the characters a parser splits on. Three rounds of review each found
another shape in which the text after an `@` *inside the password* was stored as
the host, in clear:

1. `@` then `/` — the authority ends at the slash. Fixed by refusing an `@` in
   the path.
2. `@` then `#` or `?` — the authority ends there too. Fixed by refusing an `@`
   anywhere after the authority.
3. `@` then a quote, a backtick, `<`, `>` or a blank — the *detector's pattern*
   stops there, so the match is cut off inside the password and looks like a
   complete URL. Fixed by refusing an `@` anywhere on the rest of the line.

and then a fourth that no rule about one line can decide: a string literal split
across two lines after an `@` in the password. Its first line reads as a
complete credentialed URL, and nothing on that line says otherwise.

Each fix was a rule about parsing, and each was correct for the cases it was
written for. The decision that ends the class is not about parsing: **the SECRET
finding stores no host and nothing derived from one.** The host is reported by
the INFRASTRUCTURE sibling, where it is the match — masked in every report by
the mechanism that has always masked matches. With no host on the credential
finding there is nothing left to get wrong.

This was the maintainer's decision, taken with three constraints that define
what "done" means:

- `match_redacted` and `match_length` are the fields consumers rely on. They
  must not change, for any finding, in any format. (They do not: they are a
  function of the raw match alone, and tests pin that.)
- Unmasking in the TUI must keep working exactly as it does.
- There is no central store of exact findings, and there should not be one — so
  nothing is lost downstream by a credential finding no longer naming its host.

`host_class` goes with the host: it is derived from the guessed host, and
nothing in the pipeline reads it from a SECRET finding.

The cost is context: a reader of JSON output no longer sees, on the credential
finding itself, which system it is for. They see it on the INFRASTRUCTURE
finding on the same file and line (masked), or in the TUI (unmasked on request).
Decision 8 takes the same step for the host finding's own metadata.

### Decision 8: a host finding stores nothing positional

The host finding's match is the host. Earlier versions of this change let its
metadata keep a credential-free pointer to where the host came from —
`source_url` as `scheme://host[:port]`, `source_connection_string` as
`Server=<host>`, `registry_key` as `host[:port]` — on the argument that the host
inside those values is the finding's own match and is masked by the scrub.

The final review pass showed what that argument missed. In the split-literal
case of Decision 7, when the fragment of the password is host-shaped and is
followed by `:` and digits, the first line reads as a complete URL with a host
*and a port*. The fragment became the match of a host finding — masked, as every
match is — and `source_url` printed the "port" in clear: four characters of the
password. No rule about one line can tell that port from a real one.

So the host finding stores nothing positional: no source URL, no connection
string, no registry key, no port, no copy of the host. What remains — `scheme`
or `format`, and `host_class` — are words from fixed vocabularies and cannot
contain password characters whatever the match turns out to be. This follows the
maintainer's position that unmasked metadata is not something consumers rely on,
and it means no rule has to guess whether a port is really a port. Nothing in
the pipeline, the scripts or the TUI read the removed keys.

The same reasoning removed `registry_key` from the Docker registry finding. A
JSON key cannot be cut off the way a matched URL can, but it embeds whatever
follows the host in the key, and a key of the form `name:digits` is not always
host and port.

**Why the certainty rules remain.** They no longer protect anything from being
printed in clear — a class is a fixed word. They decide whether the host finding
*claims* a class for its match: when an `@` occurs anywhere after the authority
(inside the match or on the rest of the line), when the host is not a plain name
or a bracketed IPv6 literal, when the port is invalid, or when an ODBC server
value carries credentials, the match may be a piece of a password, and the
finding records the scheme only. Removing the rules would make the finding
assert "internal" or "public" about text that is not a host, and would change
the INFRASTRUCTURE findings' metadata, which the decision to drop hosts from
credential findings did not ask for. The finding itself is always emitted;
detection does not depend on any of this.

`credential_free_host()` and `is_plain_host()` are the two helpers behind that
decision. The host is taken after the *last* `@` of the authority, which keeps
the answer correct for an unencoded `@` in a password. Their result is a test,
not something to store.

The split-literal case with a host-shaped fragment still gets a class: its first
line contains nothing that makes the host uncertain. That misidentification is
part of the detection problem of passwords that contain URL delimiters, and is
recorded as a known limit in the plugin spec. What it prints is a masked match
and a class word.

### Decision 9: reduce other scanned text at the source

Applying Decision 2's question — is any part of this value copied from scanned
text without being reduced? — to every declared key found three more:

- JWT `alg` and `typ` are decoded from the token header. They are stored only
  when they are a known JOSE algorithm or type name; anything else, of any JSON
  type, is stored as the word `other`.
- `file_type_context` names the key that triggered an adjustment. Key
  classification looks for a keyword *within* a key, so the rest of a classified
  key is free text: a JSON key that is itself a connection URL was recorded, and
  logged at `--verbose`. A key name is now recorded only when it is at most 64
  characters and contains none of the characters that structure a URL, a path, a
  key-value pair or a quoted string; otherwise the generic label is recorded.
  CSV column names need no such rule — a column is classified only on an exact
  keyword match.
- The gitleaks `fingerprint` is left as it is: it is the file path, rule and
  line, which every format prints anyway.

A key name that is an ordinary identifier is recorded as written even if a
secret-like string is part of it. Names are locations, like file paths, and are
not masked.

### Decision 10: logs name a candidate in masked form

`--verbose` sets the root logger to DEBUG. The NER plugin logged every candidate
it accepted or rejected in full. Those lines now use the same mask as the
report. The rule is stated for all levels: a plugin logs what it matched or
considered in redacted form.

### Decision 11: the TUI inspector uses the same projection

The inspector shows the match in full, by design and by documentation: it is the
review surface on the operator's own terminal. It printed metadata verbatim. It
now prints the projection, so metadata cannot be a second, unintended copy of
the match or carry another finding's credential. The match section and the
source-context section are unchanged.

### Decision 12: plugin versions, and what the cache replays

Stored metadata changed for `secrets_regex` and `credential_files`, so both
versions are bumped once, relative to the last release: a cache entry written by
a released version is rescanned, not replayed. (Intermediate versions of this
change were never released; a cache written by one of them is replayed, and the
keys it still carries are no longer declared, so the boundary withholds them.
A test covers that too.) A test rewrites a real cache to the earlier versions with the old
keys and raw values injected and checks that none of it reaches the output and
that the cache is rewritten without it. The boundary is a second line here: a
replayed `source_url` is no longer a declared key, so it is printed as a
withheld entry, whatever it holds.

## Risks / Trade-offs

- **A consumer that read `hostname`, `host` or `registry` from a credential
  finding loses it.** → None is known; the keys were undocumented apart from the
  credential-files spec. The change is listed as breaking in the proposal, with
  the table of what moved where.
- **An out-of-tree plugin's metadata turns into `[redacted-key-N]`.** → Plugin
  discovery only imports modules from the package, so there are none today. The
  plugin-interface documentation says what to declare.
- **A plugin author declares a key that holds scanned text.** → The declared
  sets are pinned by a test and listed in the spec, so the declaration is
  visible in review; the scrub catches the two commonest mistakes; the limits
  are written down.
- **A host finding no longer points at where its host came from** (no source
  URL, no connection string, no registry key). → Accepted: nothing read those
  keys, the finding's file and line say where it is, and the alternative printed
  password characters.
- **A host finding with an uncertain host carries no class**, including for a
  harmless URL with an `@` in its path or an e-mail address later on the line.
  → Accepted: the finding is still emitted with the same match and confidence.
- **Own-match masking can mangle a declared value** when a short match happens
  to occur in it. → Cosmetic, and in the safe direction. Not observed on the
  sample corpus.

## Migration Plan

Nothing to migrate in configuration. Caches are invalidated for the two plugins
by their version bump on the first scan.

What a consumer of JSON output sees change:

| Finding | Key | Before | After |
|---|---|---|---|
| `connection-string`, `odbc-connection-string` (SECRET) | `hostname`, `host_class` | present | removed |
| `pgpass-password` (SECRET) | `host` | field 1 of the line | removed |
| `docker-auth-password` (SECRET) | `registry` | the `auths` key as written | removed |
| `connection-string-host` | `source_url` | the full matched URL | removed |
| `odbc-connection-string-host` | `source_connection_string` | the full matched string | removed |
| `docker-auth-registry` | `registry_key` | the `auths` key as written | removed |
| `connection-string-host`, `odbc-connection-string-host` | `host_class` | always present | omitted when the host is not certain |
| `jwt` | `alg`, `typ` | the header value | a known JOSE name, else `other` |
| any | `file_type_context` | `key=<key as written>` | unchanged for ordinary names, else `key_match` |
| any | an entry the plugin has not declared | key and value | `"[redacted-key-N]": "[redacted]"` |

`match_redacted`, `match_length`, `id`, `rule_id`, `category`, `trust_level` and
`confidence` are unchanged for every finding. A consumer that used a removed key
reads the host from the INFRASTRUCTURE finding on the same file and line
instead; its match is masked there as every match is.

## Open Questions

- **Default-deny for descriptions?** See Decision 6.
- **The scan cache** stores raw matches and metadata in a world-readable file in
  the scanned root. Out of scope here; it has its own requirement.
- **Exception text** from a failing plugin is logged at ERROR level and written
  to the crash report as raised.
- **Detection gaps found while tracing**, none addressed here: a host-shaped
  fragment of a password in a URL literal split across lines is reported as a
  host; a URI password containing an unencoded `/` produces no SECRET finding; a bracket in a
  password makes the URL unparseable; IPv6 unique-local addresses are classified
  public; an ODBC `tcp:` server prefix is taken for the host; a Docker registry
  key written with credentials yields no registry finding.
- **Output order is not stable** between two runs of the same code, so reports
  cannot be compared byte for byte.
