# Plugins: Presidio PII

## Purpose

Detects unstructured PII that regex cannot catch -- person names and locations -- using Named Entity Recognition (NER) via Microsoft Presidio backed by spaCy. Complements regex_pii which handles structured PII (national IDs, email, phone, IBAN). presidio-analyzer is a hard runtime dependency of zeppelin (not an optional extra); a spaCy model must still be installed separately. Init failures are fatal under the strict-init policy: a configured plugin that cannot start raises PluginInitError, and the CLI translates that into a non-zero exit. Silent degradation is rejected -- a missed PII finding in a tool that signals AI-readiness can mean a data breach.

## Requirements

### Requirement: person-name-detection

The system SHALL detect multi-word PERSON entities returned by the Presidio NER model that pass post-NER validation.

The system SHALL reject single-word PERSON entities before confidence mapping. Presidio's flat score provides zero signal to differentiate "Lars" (name) from "Heb" (Dutch verb) from "Okta" (brand).

The system SHALL assign rule_id "person-name", category PII, severity MEDIUM to all PERSON findings.

The system SHALL record entity_type, presidio_score, and recognizer in finding metadata.

The system SHALL compute line numbers as 1-indexed based on newline count before the match start.

Detects multi-word person names via NER-based PERSON entity recognition followed by post-NER structural validation. Single-word PERSON detections are rejected entirely because Presidio returns a flat 0.85 score for real names, Dutch verbs, and brand names alike -- with no signal to differentiate, single words are noise.

#### Scenario: multi-word Dutch name detected

- GIVEN text containing "Patient record for Jan de Vries, admitted 2024-01-15"
- WHEN the Presidio scanner runs with default config
- THEN a finding with rule_id "person-name" containing "Jan de Vries" is produced

#### Scenario: single-word name rejected

- GIVEN text containing "# Fixed by Jan\nreturn result"
- WHEN the Presidio scanner runs
- THEN no person-name finding is produced

#### Scenario: German name detected

- GIVEN text containing "Employee: Klaus Mueller, department head"
- WHEN the Presidio scanner runs
- THEN a finding with rule_id "person-name" containing "Klaus Mueller" is produced

#### Scenario: English name detected

- GIVEN text containing "Reviewed by John Smith on Tuesday"
- WHEN the Presidio scanner runs
- THEN a finding with rule_id "person-name" containing "John Smith" is produced

#### Scenario: multiple names in one file

- GIVEN text containing "Approved by John Smith\nReviewed by Klaus Mueller\n"
- WHEN the Presidio scanner runs
- THEN at least 2 distinct person-name findings are produced

#### Boundary: NER is probabilistic

NER detection is model-dependent. The spaCy en_core_web_lg model trained on English text may miss names embedded in fully Dutch or German prose where surrounding context provides no English signal. Tests for NER detection must accept "at least one finding" rather than asserting exact match counts.

- True positive: "The request was submitted by Jan de Vries on March 15." (English context helps NER)
- True positive: "Neem contact op met Pieter van den Broek voor meer informatie." (may or may not be detected depending on NER model)
- True negative: "# Fixed by Jan" (single word, rejected by single-word filter)
- True negative: binary files (`read_text` returns None for them; see `binary-detection` in `shared-fileutil`)
- True positive: a name in a UTF-16 file, or in a text file with a stray NUL byte in front
- True negative: files exceeding max_file_size

#### Known tradeoff: lowercase names invisible

Names written in all lowercase ("jan de vries") will not be detected. The NER model itself relies on capitalization to identify named entities, so lowercase names rarely reach the validator. This is a shared limitation of all NER-based detection. Future improvement: context-aware detection in structured formats (CSV columns, log fields) where casing is unreliable.
### Requirement: confidence-tiers

The system SHALL assign Tier 1 confidence (0.85 after adjustment) when a multi-word name has context confirmation -- a high-signal keyword on the same line (e.g., "Patient:", "Name:", "Reviewed by").

The system SHALL assign Tier 2 confidence (0.70 after adjustment) when a name has 3+ total words OR 2+ significant words (after removing connectors). "Jan de Vries" (3 words, 2 significant) and "Klaus Mueller" (2 words, 2 significant) both qualify.

The system SHALL assign Tier 3 confidence (0.52 after adjustment) when a name has exactly 2 total words with only 1 significant word after removing connectors. "Van Halen" (connector + 1 significant) and "De Vries" qualify.

The system SHALL clamp all confidence values to the range [0.0, 0.99].

Assigns PERSON entity confidence based on structural evidence tiers rather than Presidio's uninformative flat score. Presidio returns 0.85 for essentially all PERSON entities regardless of quality. The tier model uses independent structural signals to determine confidence.

#### Scenario: Tier 1 context-confirmed

- GIVEN presidio_score 0.85, matched_text "Jan de Vries", line "Patient: Jan de Vries"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.85

#### Scenario: Tier 2 strong structural

- GIVEN presidio_score 0.85, matched_text "Jan de Vries", no context keyword
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.70

#### Scenario: Tier 2 two significant words

- GIVEN presidio_score 0.85, matched_text "Klaus Mueller"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.70

#### Scenario: Tier 3 moderate structural

- GIVEN presidio_score 0.85, matched_text "Van Halen"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.52

#### Boundary: trust level placement

- Tier 1 (0.85) lands in CONFIRMED band (>= 0.8)
- Tier 2 (0.70) lands in REVIEW band (0.6-0.8)
- Tier 3 (0.52) lands in LOW band (< 0.6)
- These placements are deliberate: they control whether findings affect TLP classification

#### Boundary: context keywords

Context keywords are language-specific field labels and attribution phrases:

- English labels: patient, name, author, contact, employee, owner, creator, requestor, reporter + colon/equals
- English attributions: submitted by, created by, assigned to, reviewed by, approved by, requested by, reported by, modified by, updated by, signed by
- Dutch labels: naam, medewerker, klant, contactpersoon, gebruiker, aanvrager, behandelaar, verantwoordelijke + colon/equals
- German labels: mitarbeiter, ansprechpartner, kontakt, bearbeiter, sachbearbeiter, antragsteller + colon/equals
- Universal: user + colon/equals

Matching is case-insensitive. Keywords require either colon/equals suffix or "by"/"to" preposition. "patient was discharged" does NOT match (no colon). "name_str =" does NOT match (underscore makes it a variable, not a label).
### Requirement: name-validation

The system SHALL reject matches containing zero words (empty/whitespace-only).

The system SHALL reject matches consisting entirely of connectors with no significant words.

The system SHALL reject matches where any word contains a digit. Person names do not contain numbers; this catches codes like "IGA001", "GEN001", "JML008".

The system SHALL reject matches where any significant word exceeds 20 characters. Real name components rarely exceed this length; long words are Dutch/German compounds swept into a PERSON span.

The system SHALL reject multi-word matches where any significant word is not capitalized (first character not uppercase). This Title Case rule is the primary false-positive filter. Connectors (van, de, von, etc.) are excluded from this check.

The system SHALL accept single-word matches regardless of capitalization (confidence handled by single-name penalty in _map_confidence).

Post-NER validation rejects PERSON entities that are structurally implausible as Western person names. Applied after Presidio returns a PERSON entity but before creating a Finding. Language-agnostic by design -- replaces per-language stoplists with structural rules that work for any language capitalizing proper nouns.

#### Scenario: Dutch name with tussenvoegsel passes

- GIVEN matched_text "Jan de Vries"
- WHEN _validate_person_name runs
- THEN True (significant words "Jan", "Vries" are both capitalized; "de" is a connector)

#### Scenario: Dutch sentence fragment rejected

- GIVEN matched_text "Je toegangsverzoek"
- WHEN _validate_person_name runs
- THEN False (significant words "Je", "toegangsverzoek"; "toegangsverzoek" is lowercase)

#### Scenario: alphanumeric code rejected

- GIVEN matched_text "IGA001"
- WHEN _validate_person_name runs
- THEN False (contains digit)

#### Scenario: all-connectors rejected

- GIVEN matched_text "van de"
- WHEN _validate_person_name runs
- THEN False (no significant words)

#### Boundary: connector set

Supported connectors (case-insensitive comparison): van, de, der, den, het, ter, ten, te, in, 't (Dutch); von, zu, vom (German); le, la, du, des (French); di, da, del, el, al (Italian/Spanish); af, av (Nordic).

#### Boundary: Title Case rule language-agnostic coverage

- True positive: "Jan de Vries" -- Dutch, significant words capitalized
- True positive: "Klaus Mueller" -- German
- True positive: "Maria Elena Rodriguez" -- Spanish
- True positive: "JAN DE VRIES" -- all caps accepted (first char uppercase)
- True positive: "'t Hart" -- apostrophe connector
- True negative: "Je toegangsverzoek" -- Dutch phrase, lowercase significant word
- True negative: "Bedankt voor" -- Dutch phrase
- True negative: "Su solicitud" -- Spanish phrase
- True negative: "Seu pedido" -- Portuguese phrase
- True negative: "Il sistema" -- Italian phrase
- True negative: "The system" -- English phrase

#### Known tradeoff: "der Benutzer" passes validation

German "der Benutzer" has "der" as connector, "Benutzer" capitalized. Passes validation because "Benutzer" looks structurally like a surname. The single-word confidence penalty in _map_confidence reduces confidence appropriately. This is acceptable: flagging it at low confidence is better than maintaining a German stoplist.
### Requirement: technical-term-penalty

The system SHALL apply a single -0.25 penalty when any word (case-insensitive) in the matched text appears in the technical terms set. Multiple matching terms still apply only one penalty.

The system SHALL NOT reject the finding outright -- the penalty reduces confidence but keeps the finding visible for review.

The system SHALL apply the penalty AFTER tier adjustment, not before.

Applies a -0.25 confidence penalty when any word in a PERSON match is a known technical term. Applied AFTER tier assignment, not instead of it. Findings remain visible (not rejected) but signal uncertainty. This handles cases like "Het IAM" where the NER model misclassifies cloud/infrastructure terms as PERSON entities.

#### Scenario: Tier 3 + technical term

- GIVEN matched_text "Het IAM" (Tier 3 = 0.52, "iam" is a technical term)
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.27 (0.52 - 0.25)

#### Scenario: Tier 2 + technical term

- GIVEN matched_text "API Manager" (Tier 2 = 0.70, "api" is a technical term)
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.45 (0.70 - 0.25)

#### Scenario: multiple technical terms still single penalty

- GIVEN matched_text "API Token Manager" (Tier 2, contains "api", "token", "manager")
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.45 (0.70 - 0.25, not 0.70 - 0.75)

#### Scenario: real name not penalized

- GIVEN matched_text "Jan de Vries" (no words in technical terms set)
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.70 (Tier 2, no penalty)

#### Scenario: context boost + penalty stack

- GIVEN matched_text "Token Manager", line "Employee: Token Manager"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.60 (Tier 1 0.85 - 0.25 penalty)

#### Boundary: technical term categories (72 terms)

- Cloud/infrastructure: iam, aws, s3, ec2, vpc, cdn, nat, dns, ssl, tls, sqs, sns, rds, eks, ecs, emr, etl, lambda, gcp, gcloud, azure
- Container/orchestration: k8s, kube, kubernetes, docker
- Infrastructure as Code: terraform
- Auth/security: sso, ldap, oauth, saml, jwt, mfa, acl, rbac
- General tech: sdk, cli, url, uri, http, https, ssh, vpn, ci, cd, cicd
- Code nouns that look like names: token, api, key, admin, user, system, config, manager, handler, controller, service, cache, session, request, response, client, server, policy, bucket, queue, topic, cluster, instance, volume, snapshot, image, container

#### Known tradeoff: real names with technical surnames

"Jan Lambda" is a legitimate name where "Lambda" happens to be a technical term. The penalty reduces confidence to 0.45 (visible for review in LOW band) rather than suppressing. This is the correct tradeoff: a false positive at low confidence that a human can dismiss is better than a false negative that nobody sees.
### Requirement: presidio-score-floor

The system SHALL cap PERSON confidence at 0.55 when presidio_score < 0.5, regardless of the structural tier.

The system SHALL NOT cap confidence when presidio_score >= 0.5 (the threshold is strictly less than).

The system SHALL produce 0.0 confidence when presidio_score is 0.0 (hard floor).

Caps PERSON confidence at 0.55 when the Presidio NER model's own score is below 0.5. The NER model's uncertainty is real signal -- it means the internal features (word embeddings, surrounding context) didn't strongly support the entity classification. Even when structural checks pass, weak NER signal should not graduate to CONFIRMED or REVIEW.

#### Scenario: low NER score caps confidence

- GIVEN presidio_score 0.4, matched_text "Jan de Vries" (would be Tier 2 = 0.70)
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.55 (capped, stays in LOW band)

#### Scenario: low NER score caps even with context

- GIVEN presidio_score 0.4, matched_text "Jan de Vries", line "Patient: Jan de Vries"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.55 (capped despite Tier 1 context)

#### Scenario: borderline NER score not capped

- GIVEN presidio_score 0.5, matched_text "Jan de Vries"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.70 (Tier 2, not capped because >= 0.5)

#### Scenario: zero NER score

- GIVEN presidio_score 0.0, matched_text "Jan de Vries"
- WHEN _map_confidence computes PERSON confidence
- THEN confidence is 0.0

#### Boundary: cap interaction with penalty

The floor check (cap at 0.55) is applied BEFORE the technical term penalty. If presidio_score < 0.5 and a technical term is present, the result can go below 0.55 (0.55 - 0.25 = 0.30). The cap prevents graduation to REVIEW/CONFIRMED, but the penalty can push it further down.
### Requirement: location-detection

The system SHALL NOT detect LOCATION entities with default configuration (enabled_entities = ["PERSON"]).

The system SHALL detect LOCATION entities when explicitly enabled via enabled_entities = ["PERSON", "LOCATION"].

The system SHALL assign rule_id "location", category PII, severity LOW to LOCATION findings.

The system SHALL compute LOCATION confidence as presidio_score * ner_confidence_factor (default 0.65).

The system SHALL apply single_name_penalty (default 0.5) multiplicatively for single-word LOCATION entities.

The system SHALL validate LOCATION entities via _validate_location() before creating findings.

Detects LOCATION entities via NER with opt-in activation and post-NER validation. Disabled by default because the false positive rate on code repositories is too high (timezone strings, AWS regions, config values). Uses the legacy discount confidence model (not the tier model).

#### Scenario: location detected when opted in

- GIVEN text "The office is located in Amsterdam, Netherlands"
- WHEN Presidio scanner runs with enabled_entities = ["PERSON", "LOCATION"]
- THEN at least one location finding is produced

#### Scenario: location not detected by default

- GIVEN text "The office is located in Amsterdam, Netherlands"
- WHEN Presidio scanner runs with default config
- THEN no location findings are produced

#### Scenario: single-word location confidence

- GIVEN presidio_score 0.85, matched_text "Amsterdam" (single word)
- WHEN _map_confidence computes LOCATION confidence
- THEN confidence is 0.85 * 0.65 * 0.5 = 0.27625

#### Scenario: multi-word location confidence

- GIVEN presidio_score 0.85, matched_text "The Hague" (multi-word)
- WHEN _map_confidence computes LOCATION confidence
- THEN confidence is 0.85 * 0.65 = 0.5525

#### Boundary: location validation rules (applied in order)

1. Very short matches (< 3 chars) rejected: "US", "NL", "A" are too ambiguous
2. Timezone patterns (contains "/") rejected: "Europe/Amsterdam", "America/New_York", "US/Eastern"
3. Alphanumeric codes (digits + uppercase) rejected: "JML008", "AMS01", "US-EAST-1"
4. Infrastructure context on the line rejected: timezone=, tz=, region=, locale=, AWS_REGION, AWS_DEFAULT_REGION, TIMEZONE, TZ=, time_zone=, availability.zone, location=, data.center
5. Single-word locations pass validation but receive confidence penalty via _map_confidence

#### Boundary: location true positives vs true negatives

- True positive: "Amsterdam" in "Patient lives in Amsterdam" (city in prose, no config context)
- True positive: "Netherlands" in "Based in Netherlands"
- True positive: "New York" in "Office in New York"
- True positive: "NYC" in "Office in NYC" (3 chars, no digits, no config context)
- True negative: "Europe/Amsterdam" (slash = timezone)
- True negative: "JML008" (alphanumeric code)
- True negative: "AMS01" (alphanumeric code)
- True negative: "US-EAST-1" (alphanumeric code)
- True negative: "US" (< 3 chars)
- True negative: "Amsterdam" in 'timezone = "Amsterdam"' (infra context)
- True negative: "Frankfurt" in 'region = "Frankfurt"' (infra context)
- True negative: "Frankfurt" in "AWS_REGION=Frankfurt" (infra context)

### Requirement: strict-init

The system SHALL raise PluginInitError when the spaCy model cannot be loaded (OSError).

The system SHALL raise PluginInitError when spaCy's auto-download of a missing model fails by raising SystemExit. SystemExit is a BaseException; without explicit handling it would bypass `except Exception` and tear down caller threads (e.g., the Textual TUI worker).

The system SHALL raise PluginInitError when Presidio's NLP engine fails to initialize for any other reason (e.g., corrupted registry, runtime error during engine construction).

The system SHALL include the originating exception as `__cause__` so debug output preserves the root cause without exposing it to end users.

The system SHALL use lazy initialization (_init_analyzer) to defer Presidio/spaCy loading until the first scan() call.

The system SHALL raise PluginInitError when presidio-analyzer is not importable (ImportError). presidio-analyzer is a hard runtime dependency of zeppelin, so a failed import represents a broken install rather than an expected runtime condition; the error message instructs the user to reinstall. Catching it here (rather than letting it propagate raw) is deliberate: a raw ImportError would be swallowed by the scanner's per-plugin `except Exception` handler and silently degrade the scan, the exact failure mode strict-init exists to prevent.

When the plugin is in the enabled set (default-enabled or explicit), any failure during initialization is fatal to the scan operation. The plugin raises PluginInitError, which propagates out of Scanner.scan(). The non-interactive CLI (`scan`, `baseline`) translates this into a non-zero exit with a one-line stderr message; the interactive TUI surfaces it as an error notification and returns to the main menu (preserving access to features that don't depend on scan results, such as the allow-list editor). Silent skip is not permitted in either context: a configured detector that did not run must not be invisible to the user, since false negatives are the highest-cost error mode for a tool that gates AI-readiness on a "GREEN" verdict.

#### Scenario: presidio-analyzer not importable

- GIVEN presidio-analyzer cannot be imported (broken or incomplete install)
- WHEN scan() is called and _init_analyzer attempts to import AnalyzerEngine
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and a message instructing the user to reinstall zeppelin
- AND the ImportError is preserved as `__cause__`

#### Scenario: spaCy model missing

- GIVEN presidio-analyzer is importable but the configured spaCy model is not installed
- WHEN scan() is called and _init_analyzer attempts to construct the NLP engine
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and a message instructing the user to run `python -m spacy download en_core_web_lg`

#### Scenario: spaCy auto-download fails with SystemExit

- GIVEN presidio-analyzer is importable but a configured spaCy model cannot be installed (e.g., bogus language code, no network, sandboxed environment)
- AND spaCy's cli.download invokes pip and exits with a non-zero status, raising SystemExit
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and a message naming the auto-download failure
- AND the SystemExit does not propagate to the caller

#### Scenario: unexpected init failure

- GIVEN NlpEngineProvider.create_engine() raises an unexpected exception (e.g., RuntimeError)
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii"

#### Scenario: scan() propagates init failure

- GIVEN a configured PresidioPiiPlugin whose _init_analyzer will raise
- WHEN scan() is called with a non-empty ScanContext
- THEN PluginInitError propagates out of scan() without files being processed

### Requirement: shared-nlp-engine

The system SHALL cache the Presidio NLP engine process-wide and reuse it across plugin instances, keyed on the resolved set of `(lang_code, model_name)` pairs.

A loaded `en_core_web_lg` spaCy pipeline costs roughly 600 MB of resident memory, almost all of it static word vectors. Building one per plugin instance is unbounded waste: measured RSS was 750 MB for one live instance and 1359 MB for two, and a CI run of the plugin's own test suite exhausted an 8 GiB runner and was OOM-killed. The engine is read-only during analysis, so instances configured with the same models can share one copy.

The system SHALL key the cache on the model names resolved via `_get_model_name()`, not on the raw `languages` list, so that a future change to the language-to-model mapping cannot make two genuinely different model sets collide on one cached engine.

The system SHALL NOT share the `AnalyzerEngine` wrapper. Only the NLP engine is cached; each plugin instance keeps its own analyzer, recognizer registry, and context enhancer. Measured at roughly 0.03 MB per instance, the wrapper is not worth the coupling.

The system SHALL NOT memoise a failed engine construction. Caching stores a result only on successful return, so every `strict-init` outcome above is preserved unchanged: a user who installs a missing spaCy model gets a working engine on the next scan rather than a replayed failure, and a transient failure is never upgraded to "engine ready".

Engine sharing assumes single-threaded scanning. The scanner runs plugins sequentially with no thread or process pool, so concurrent use of the shared pipeline cannot arise. spaCy pipelines are not documented as thread-safe for concurrent use; if scanning ever moves to threads, this cache requires a lock or per-thread engines.

This is a memory optimisation only. Detection behaviour -- entities, scoring, chunking, confidence -- is unaffected, and `version` is therefore not bumped: the scan cache keys on `plugin.version`, and invalidating every cached result for a change that cannot alter a finding would be pure cost.

#### Scenario: instances with identical model sets share one engine

- GIVEN two PresidioPiiPlugin instances both configured with languages = ["en"]
- WHEN _init_analyzer() is called on each
- THEN both analyzers reference the same NLP engine object
- AND the engine was constructed exactly once

#### Scenario: instances with different model sets do not share

- GIVEN one instance configured with languages = ["en"] and another with ["nl"]
- WHEN _init_analyzer() is called on each
- THEN the two analyzers reference different NLP engine objects
- AND each engine was constructed with its own resolved model name

#### Scenario: analyzer wrapper remains per-instance

- GIVEN two identically configured PresidioPiiPlugin instances
- WHEN _init_analyzer() is called on each
- THEN they share one NLP engine but hold distinct AnalyzerEngine objects

#### Scenario: failed engine construction is not cached as success

- GIVEN engine construction fails with OSError (spaCy model not installed)
- WHEN _init_analyzer() is called, fails, and the model is then installed
- THEN each failing call raises PluginInitError with the model-not-loadable message
- AND the first call after the model becomes available constructs the engine successfully

### Requirement: plugin-configuration

The system SHALL expose a config_schema() classmethod returning ConfigOption entries for: enabled_entities, ner_confidence_factor, single_name_penalty, min_score, max_file_size, languages.

The system SHALL default enabled_entities to ["PERSON"] (LOCATION opt-in only).

The system SHALL default ner_confidence_factor to 0.65, single_name_penalty to 0.5, min_score to 0.3, max_file_size to 16000000 (16 MB), languages to ["en"].

The system SHALL accept partial configuration -- only provided keys are updated, others retain defaults.

The system SHALL silently ignore unknown configuration keys (forward compatibility).

The system SHALL be registered as default-enabled in the plugin registry.

The system SHALL satisfy the ScannerPlugin protocol (name, version, categories, scan, configure).

Exposes configurable options via config_schema() for the TUI settings screen and accepts runtime configuration via configure(). Ships with sensible defaults.

#### Scenario: default configuration

- GIVEN a freshly instantiated plugin with configure({})
- WHEN inspecting internal state
- THEN enabled_entities is ["PERSON"], ner_confidence_factor is 0.65, single_name_penalty is 0.5, max_file_size is 16000000

#### Scenario: custom entities

- GIVEN configure({"enabled_entities": ["PERSON", "LOCATION"]})
- WHEN inspecting _enabled_entities
- THEN ["PERSON", "LOCATION"]

#### Scenario: unknown keys ignored

- GIVEN configure({"unknown_future_option": True})
- WHEN configure runs
- THEN no exception is raised

#### Scenario: last configure wins

- GIVEN configure({"ner_confidence_factor": 0.5}) then configure({"ner_confidence_factor": 0.9})
- WHEN inspecting _ner_confidence_factor
- THEN 0.9
### Requirement: minimum-confidence-floor

The system SHALL discard any finding whose final confidence is below 0.05 (return None from _make_finding).

Findings with computed confidence below 0.05 are filtered out entirely -- they are too weak to report even as suppressed findings. This applies after all confidence mapping (tier assignment, Presidio score floor, technical term penalty).

#### Scenario: confidence below absolute floor discarded

- GIVEN a PERSON entity whose confidence computes to 0.02 after all adjustments (e.g., Tier 3 0.52 - 0.25 tech penalty - 0.25 would be negative, clamped to 0.0)
- WHEN _make_finding processes the result
- THEN no Finding is produced

#### Scenario: confidence at 0.05 is retained

- GIVEN a PERSON entity whose confidence computes to exactly 0.05
- WHEN _make_finding processes the result
- THEN a Finding is produced

#### Boundary: floor check placement

The 0.05 floor check runs after _map_confidence returns, in _make_finding. It is the final gate before a Finding is created. The [0.0, 0.99] clamp in _map_confidence runs first, so confidence entering the floor check is always non-negative.
