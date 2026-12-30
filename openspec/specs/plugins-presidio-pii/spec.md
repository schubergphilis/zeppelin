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

The system SHALL raise PluginInitError when a configured language or its spaCy model fails the checks of `installed-models-only`. Those checks run before the NLP engine is built, so a missing model never reaches Presidio or spaCy.

The system SHALL raise PluginInitError when an installed spaCy model cannot be loaded (OSError). The message SHALL name the configured model or models, carry the reason, and give the command that reinstalls a model over an installed one: `python -m spacy download <model> --force-reinstall`. Without the flag the installer treats a package of the same version as already satisfied and changes nothing.

The system SHALL raise PluginInitError when Presidio's NLP engine fails to initialize for any other reason (e.g., corrupted registry, runtime error during engine construction).

The system SHALL NOT let a SystemExit raised while the NLP engine is built propagate; it SHALL raise PluginInitError instead. SystemExit is a BaseException; without explicit handling it would bypass `except Exception` and tear down caller threads (e.g., the Textual TUI worker).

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

- GIVEN presidio-analyzer is importable but a configured spaCy model is not an installed package
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and the message of `installed-models-only`: it names the missing model and instructs the user to run `python -m spacy download <model>` for it (`python -m spacy download en_core_web_lg` for the default configuration)
- AND the message is the check's own, not wrapped in the text of another init failure
- AND the NLP engine is not built

#### Scenario: spaCy auto-download fails with SystemExit

- GIVEN presidio-analyzer is importable but a configured spaCy model is not an installed package, in an environment where spaCy's downloader would end in SystemExit (e.g., no network, sandboxed environment, no installer)
- WHEN scan() is called
- THEN spaCy's downloader is not called, so it cannot exit the process
- AND PluginInitError is raised with plugin_name == "presidio_pii" by the `installed-models-only` check
- AND no SystemExit reaches the caller

#### Scenario: installed model cannot be loaded

- GIVEN the configured spaCy model is an installed package but loading it raises OSError (e.g., a damaged package whose files cannot be read)
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and a message that names the model, carries the reason and gives `python -m spacy download <model> --force-reinstall`
- AND spaCy's downloader is not called

#### Scenario: SystemExit during engine construction

- GIVEN NlpEngineProvider.create_engine() raises SystemExit
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii"
- AND the SystemExit does not propagate to the caller

#### Scenario: unexpected init failure

- GIVEN NlpEngineProvider.create_engine() raises an unexpected exception (e.g., RuntimeError)
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii"

#### Scenario: scan() propagates init failure

- GIVEN a configured PresidioPiiPlugin whose _init_analyzer will raise
- WHEN scan() is called with a non-empty ScanContext
- THEN PluginInitError propagates out of scan() without files being processed

#### Scenario: missing model in a non-interactive scan

- GIVEN `en_core_web_lg` is not an installed package
- WHEN the user runs `zeppelin scan . --non-interactive --no-cache --format json`
- THEN the exit code is 255, stdout is empty and stderr is the single line `Error: plugin 'presidio_pii' failed: ...` with the install command
- AND the same repository scanned with `--disable-plugin presidio_pii` completes with a TLP exit code and the warning that `presidio_pii` did not run

#### Scenario: missing model in the interactive TUI

- GIVEN `en_core_web_lg` is not an installed package
- WHEN the user starts a scan from the TUI
- THEN an error notification shows the plugin name and the install command
- AND the TUI returns to the main menu instead of exiting

### Requirement: shared-nlp-engine

The system SHALL cache the Presidio NLP engine process-wide and reuse it across plugin instances, keyed on the resolved set of `(lang_code, model_name)` pairs.

A loaded `en_core_web_lg` spaCy pipeline costs roughly 600 MB of resident memory, almost all of it static word vectors. Building one per plugin instance is unbounded waste: measured RSS was 750 MB for one live instance and 1359 MB for two, and a CI run of the plugin's own test suite exhausted an 8 GiB runner and was OOM-killed. The engine is read-only during analysis, so instances configured with the same models can share one copy.

The system SHALL key the cache on the model names resolved via `_get_model_name()`, not on the raw `languages` list, so that a future change to the language-to-model mapping cannot make two genuinely different model sets collide on one cached engine.

The system SHALL NOT share the `AnalyzerEngine` wrapper. Only the NLP engine is cached; each plugin instance keeps its own analyzer, recognizer registry, and context enhancer. Measured at roughly 0.03 MB per instance, the wrapper is not worth the coupling.

The system SHALL NOT memoise a failed engine construction or a failed `installed-models-only` check. Caching stores a result only on successful return, so every `strict-init` outcome above is preserved unchanged: a user who installs a missing spaCy model gets a working engine on the next scan rather than a replayed failure, and a transient failure is never upgraded to "engine ready".

Engine sharing assumes single-threaded scanning. The scanner runs plugins sequentially with no thread or process pool, so concurrent use of the shared pipeline cannot arise. spaCy pipelines are not documented as thread-safe for concurrent use; if scanning ever moves to threads, this cache requires a lock or per-thread engines.

Engine sharing is a memory optimisation only: it does not change detection behaviour -- entities, scoring, chunking, confidence.

#### Scenario: instances with identical model sets share one engine

- GIVEN two PresidioPiiPlugin instances both configured with languages = ["en"]
- WHEN _init_analyzer() is called on each
- THEN both analyzers reference the same NLP engine object
- AND the engine was constructed exactly once

#### Scenario: instances with different model sets do not share

- GIVEN one instance configured with languages = ["en"] and another with ["nl"], both models installed
- WHEN _init_analyzer() is called on each
- THEN the two analyzers reference different NLP engine objects
- AND each engine was constructed with its own resolved model name

#### Scenario: analyzer wrapper remains per-instance

- GIVEN two identically configured PresidioPiiPlugin instances
- WHEN _init_analyzer() is called on each
- THEN they share one NLP engine but hold distinct AnalyzerEngine objects

#### Scenario: failed engine construction is not cached as success

- GIVEN engine construction fails with OSError (an installed spaCy model that cannot be loaded)
- WHEN _init_analyzer() is called, fails, and the cause is then fixed
- THEN each failing call raises PluginInitError naming the model
- AND the first call after the cause is fixed constructs the engine successfully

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

### Requirement: installed-models-only

The system SHALL use a spaCy model only when it is an installed Python package in the environment Zeppelin runs in. It SHALL NOT download or install a model, and SHALL NOT load a model from a directory or any other path. When a model that a configured language needs is not an installed package, the scan SHALL stop with PluginInitError before the NLP engine is built.

#### Rule: language codes

Each `languages` entry SHALL be a language code of two or three lowercase ASCII letters, such as `en`, `nl`, `de` or `xx`. Any other entry, and an empty `languages` list, SHALL raise PluginInitError with a message that names the `[plugins.presidio_pii] languages` option and shows the rejected entry in escaped form; nothing is looked up or loaded for it.

The model name is derived from the code alone: `en` → `en_core_web_lg`, `nl` → `nl_core_news_lg`, `de` → `de_core_news_lg`, `xx` → `xx_ent_wiki_sm`, any other code → `<code>_core_news_lg`. A model name therefore never contains a path separator, a dot or a colon, and no configuration value names a model or a path directly.

#### Rule: no download and no install

To obtain a model, the plugin SHALL NOT call spaCy's downloader, SHALL NOT start an installer or any other process, and SHALL NOT open a network connection. This holds for the default model `en_core_web_lg` exactly as for a model named by the repository's or the org's configuration: the default model has no exception.

#### Rule: no model from a path

A directory named like a model SHALL NOT be loaded, wherever it is: in the scanned tree, in the working directory, or elsewhere. A model whose package is not installed is missing, whether or not such a directory exists.

#### Rule: the message for a missing model

The PluginInitError message SHALL name every missing model with its language code, SHALL give the install command `python -m spacy download <model>` for each, and SHALL say how to scan without person-name detection (`--disable-plugin presidio_pii`). The outcome is the same whichever configuration layer set the language.

#### Boundary: what "installed" means

A model is installed when the Python interpreter running Zeppelin finds a distribution of that name on its import path. The `zeppelin` command does not put the working directory or the scanned tree on that path, so a model package committed to the scanned repository, complete with its metadata, is not installed. A launcher or environment that does put them there (`python -c` or `python -m` with the repository as working directory, a `PYTHONPATH` entry that is relative or empty, an application embedding Zeppelin) has already let that repository supply any module, Zeppelin's own included; this requirement does not defend against that.

#### Boundary: models only

This requirement is about how a model is obtained. It makes no statement about recognizers that a configuration enables beyond the default `PERSON`: what those do while they analyse text is theirs (Presidio's e-mail recognizer, for one, has its domain library fetch a public-suffix list when its cache is empty).

#### Boundary: model version

Any installed version of a model that spaCy loads is used. Pinning and verifying the model version is the job of whoever installs it; the scan action does so for CI (`ci-scan-action`). A model built for another spaCy version that still loads is used, with spaCy's own compatibility warning on stderr; one that does not load is an init failure under `strict-init`.

#### Boundary: when the check runs

The check runs each time the plugin is asked to scan, before the first file is read. A scan in which every file is served from the scan cache does not invoke the plugin (`pipeline-cache`), so it does not run the check either. The plugin version was raised with this requirement, so results cached by an earlier version are not replayed.

#### Scenario: default model missing

- GIVEN `en_core_web_lg` is not an installed package and `languages` is not configured
- WHEN scan() is called
- THEN PluginInitError is raised with plugin_name == "presidio_pii" and a message that names `en_core_web_lg` and contains `python -m spacy download en_core_web_lg` and `--disable-plugin presidio_pii`
- AND with the default `enabled_entities`, spaCy's downloader is not called, no process is started and no network connection is opened
- AND no NLP engine is built

#### Scenario: repository-set language whose model is missing

- GIVEN the scanned repository's `.zeppelin.toml` sets `[plugins.presidio_pii] languages = ["en", "xx"]`, `en_core_web_lg` is installed and `xx_ent_wiki_sm` is not
- WHEN the user runs `zeppelin scan . --non-interactive --no-cache --format json`
- THEN the exit code is 255 and stderr names `xx_ent_wiki_sm` and `python -m spacy download xx_ent_wiki_sm`
- AND stdout is empty
- AND nothing is downloaded or installed

#### Scenario: org-config language whose model is missing

- GIVEN an org config that sets `[plugins.presidio_pii] languages = ["en", "nl"]` and `nl_core_news_lg` is not an installed package
- WHEN the user runs `zeppelin scan . --non-interactive --org-config <dir>`
- THEN the exit code is 255 and stderr names `nl_core_news_lg` and `python -m spacy download nl_core_news_lg`
- AND nothing is downloaded or installed

#### Scenario: several models missing

- GIVEN `languages = ["en", "nl", "de"]`, `en_core_web_lg` is installed, `nl_core_news_lg` and `de_core_news_lg` are not
- WHEN scan() is called
- THEN one PluginInitError names both missing models and gives the install command for each
- AND it does not name `en_core_web_lg`

#### Scenario: model directory planted in the scanned repository

- GIVEN the scanned repository holds a directory `acm_core_news_lg/` containing a spaCy pipeline and sets `languages = ["acm"]`
- AND the scan runs with the repository root as the working directory
- WHEN the user runs `zeppelin scan . --non-interactive --no-cache`
- THEN the exit code is 255 and stderr says that `acm_core_news_lg` is not installed
- AND the directory is not loaded

#### Scenario: entry that is not a language code

- GIVEN `languages` holds one of "acme", "EN", "e", "en_core_web_lg", "blank:en", "../models/en", "/srv/models/en", "en/", "", " en", or "en" followed by a newline
- WHEN scan() is called
- THEN PluginInitError is raised with a message naming `[plugins.presidio_pii] languages` and the rejected entry
- AND no installed-package lookup, model load or NLP engine build takes place

#### Scenario: empty languages list

- GIVEN `languages = []`
- WHEN scan() is called
- THEN PluginInitError is raised with a message saying that `languages` is empty
- AND no file is processed

#### Scenario: installed model for a non-default language is used

- GIVEN `languages = ["nl"]` and `nl_core_news_lg` is an installed package
- WHEN scan() is called on a file containing a name that model recognises
- THEN the NLP engine is built with `nl_core_news_lg` and the person-name finding is produced

#### Scenario: model installed after a failed scan in the same process

- GIVEN a scan failed because `en_core_web_lg` was not installed
- WHEN the model is installed and scan() is called again in the same process
- THEN the scan runs; the earlier failure is not remembered

### Requirement: name-recovery

When a multi-word PERSON entity fails `name-validation`, the system SHALL report each name run inside that entity that has two or more words and passes `name-validation` on its own, as a `person-name` finding whose text is the run. The entity as a whole stays rejected. A PERSON entity that passes `name-validation` SHALL be reported by this plugin as before, with its text unchanged: recovery does not run for it.

#### Rule: what a word is

- A **word** is an unbroken sequence of letters. A combining mark after a letter belongs to that letter, so a name stored in decomposed form (`ä` as `a` followed by U+0308) is one word. An apostrophe (`'` or `’`) or a hyphen between two letters is part of the word (`O'Brien`, `Bakker-de`). The connector `'t` is a word.
- When everything before an apostrophe in a word is lower case and the letter after it is upper case, the apostrophe is not part of a word: it separates the two. A prefixed string literal such as `u'Klaus Mueller'` or `rb'Klaus Mueller'` therefore holds the words `Klaus` and `Mueller`, not `u'Klaus`. A surname with a capitalised first part stays one word (`Dell'Orto`, `O'Brien`).
- Letters joined to a digit or an underscore, directly or through a hyphen, are not a word (`Zq8R7x`, `SEEN_PRS`, the `RFC` of `RFC-2231`).
- **Emphasis underscores**: one or two underscores at the outer edge of a word, with no letter, digit or underscore on their other side, are Markdown emphasis. They separate like punctuation (`_Klaus Mueller_` and `__Klaus Mueller__` hold the words `Klaus` and `Mueller`).
- **Initials**: upper-case letters that are each followed by a period, optionally joined by a hyphen, are one word that includes the periods (`H.`, `J.P.`, `K.-H.`), whatever follows them (`Klaus M., Jan J.` holds `Klaus M.` and `Jan J.`).
- **Possessive**: a word that ends in `'s` or `’s` is taken without that ending, and ends the run it is in (`Jan de Vries's code` gives `Jan de Vries`).
- **Written-out escapes**: a backslash followed by `n`, `r` or `t` is a separator, not a letter. It ends a run (`"line\nJan de Vries"` in a string literal gives `Jan de Vries`).

#### Rule: what a name run is

- A word is **name-like** when its first letter is upper case or it is one of the connectors of `name-validation` (compared case-insensitively), and it is not longer than the word length `name-validation` allows.
- A **name run** is a longest possible sequence of name-like words on one line with only whitespace between them (space, tab, no-break space). Initials written directly against the next word stay joined to it (`J.de Vries`, `Klaus M.Bakker`). A word that is not name-like, any other character between two words, and the end of the line each end the run.
- Lower-case connectors at the end of a run are dropped (`Jan de Vries van` gives `Jan de Vries`). Connectors at the start are kept (`van der Berg`).
- The run's text is taken from the file as written, from the first character of its first word to the last character of its last word.

#### Rule: the finding for a name run

- The line number is the line the run is on, which differs from the entity's first line when the entity spans lines.
- Confidence follows `confidence-tiers`, `technical-term-penalty`, `presidio-score-floor` and `minimum-confidence-floor`, applied to the run's text and to the line the run is on, with the NER score of the entity.
- Rule id, category, severity and metadata are those of any other PERSON finding (`person-name-detection`).
- An entity that holds several name runs gives one finding per run.

#### Boundary: what recovery does not do

- It does not find a name the model did not tag: with no PERSON entity there is nothing to recover from.
- It does not look outside the entity. When the model ends the entity inside a name (`Pieter van '` of `Pieter van 't Hof`), only the part inside the entity is considered.
- A run of one word is not reported, as for any single-word PERSON match. Initials written against a single surname (`J.Bakker`) are not reported either: that text has no whitespace, so it is a single-word match, as it is when the model tags exactly that text.
- A name in lower case gives no run.
- A name written as `Surname, Given` is split at the comma. Each side is reported only if it is a run of two words on its own: `Mueller, Klaus` gives nothing, `de Vries, Jan` gives `de Vries`, `Mueller, Klaus Peter` gives `Klaus Peter`.
- A particle that is not a connector of `name-validation` ends the run (`Jan aan de Stegge` gives `de Stegge`), and so does a word over the length limit, including a long hyphenated surname. `’t` written with a typographic apostrophe is not a connector, as in `name-validation`: `Pieter van ’t Hof` gives no run.
- A name with a written-out Unicode escape, as JSON and source code write a non-ASCII letter, is cut at the escape: `Lars J\u00f8rgensen` gives `Lars J`, where `\u00f8` stands for a backslash, the letter u and four hex digits.
- An upper-case string prefix stays glued to the name (`# N'Klaus Mueller'` gives `N'Klaus Mueller`).
- A capitalised word next to the name is part of the run and of the reported text (`TODO Klaus Mueller`).
- An entity that passes `name-validation` is not narrowed: `REM Klaus Mueller` stays the reported text when the model tagged it that way.
- LOCATION entities are not recovered.

#### Boundary: recovered names in the rest of the pipeline

A recovered name is an ordinary `person-name` finding for every later step. Three consequences:

- `cross-plugin-dedup` applies. When another plugin reports the same text at the same place (for example `structured_pii` for a name cell in a CSV file), one of the two findings survives, and it can be the recovered one. The place is still reported; its rule id can change from the other plugin's to `person-name`.
- Context adjustment applies, so the final confidence can be higher than the tier value stated here.
- The recovered name counts for `co-occurrence-boosting` of `pipeline-context-adjustment`. Findings of other plugins near it can gain confidence, and with that a higher trust level, as next to any other `person-name` finding. A finding can also lose confidence: when a recovered name replaces another plugin's finding (first consequence), a `person-name` finding near that place no longer has a neighbour with a different rule id, so it loses that boost and can drop a trust level.

With several configured languages, two models can tag the same name with different boundaries. A run recovered from one model's entity and a different text reported from the other model's entity are then both reported.

#### Scenario: name behind a comment marker

- GIVEN a file whose only line is `# Klaus von Braun`, for which the model returns the PERSON entity `# Klaus von Braun`
- WHEN the Presidio scanner runs with default config
- THEN one person-name finding is produced with text `Klaus von Braun`, line 1 and confidence 0.70

#### Scenario: comment and list markers in front of a name

- GIVEN each of the PERSON entities `-- Klaus Mueller`, `// Klaus Mueller`, `* Klaus Mueller`, `- Klaus Mueller`, `--Klaus Mueller`, `#Klaus Mueller` and `@Klaus Mueller`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: marker on both sides

- GIVEN the PERSON entity `/* Klaus von Braun */`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun`

#### Scenario: name followed by the start of an e-mail address

- GIVEN the line `Klaus Mueller <klaus@example.com>` and the PERSON entity `Klaus Mueller <klaus`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: entity that runs into the next line

- GIVEN the text `Klaus Mueller\nreturn result` (two lines) and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 1

#### Scenario: name on the second line of an entity

- GIVEN the text `see below\nKlaus Mueller` (two lines) and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller` on line 2

#### Scenario: two names in one entity

- GIVEN the PERSON entity `Klaus Mueller, Jan Jansen and`
- WHEN the entity is processed
- THEN two findings are produced, with texts `Klaus Mueller` and `Jan Jansen`

#### Scenario: initials

- GIVEN each of the PERSON entities `Klaus H. Mueller <`, `-- J.P. de Vries` and `# K.-H. Mueller`
- WHEN the entity is processed
- THEN one finding is produced, with text `Klaus H. Mueller`, `J.P. de Vries` and `K.-H. Mueller` respectively

#### Scenario: initials written against the name or before punctuation

- GIVEN each of the PERSON entities `# J.de Vries` and `# Klaus M., Jan J.`
- WHEN the entity is processed
- THEN the first gives one finding with text `J.de Vries`
- AND the second gives two findings, with text `Klaus M.` and `Jan J.`

#### Scenario: name in Markdown emphasis

- GIVEN each of the PERSON entities `_Klaus Mueller_ (owner)` and `__Klaus Mueller__ (owner)`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: token with digits next to a name

- GIVEN the PERSON entity `Klaus Mueller Zq8R7x`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: capitalised stub of a numbered identifier

- GIVEN the PERSON entity `An RFC-2231-formatted`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: name inside call syntax

- GIVEN the line `author = get("Jan de Vries")` and the PERSON entity `get("Jan de Vries")`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries` and confidence 0.85

#### Scenario: written-out newline in a string literal

- GIVEN a line holding the string literal `"line\nJan de Vries"`, where `\n` is a backslash and the letter n, and a PERSON entity covering the literal's content
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: possessive

- GIVEN the PERSON entity `# Jan de Vries's code`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: over-long word next to a name

- GIVEN the PERSON entity `Klaus Mueller Softwareentwicklungsabteilung`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: string literal with a prefix

- GIVEN the line `author=u'Klaus Mueller',` and the PERSON entity `u'Klaus Mueller'`
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus Mueller`

#### Scenario: apostrophe inside a surname

- GIVEN each of the PERSON entities `# Sean O'Brien wrote` and `-- Rosa Dell'Orto`
- WHEN the entity is processed
- THEN one finding is produced, with text `Sean O'Brien` and `Rosa Dell'Orto` respectively

#### Scenario: no-break space between name parts

- GIVEN the PERSON entity `# Klaus Mueller` in which the character between `Klaus` and `Mueller` is U+00A0
- WHEN the entity is processed
- THEN one finding is produced whose text is `Klaus`, U+00A0, `Mueller`

#### Scenario: name stored in decomposed form

- GIVEN the PERSON entity `-- Klaus Müller` in which `ü` is stored as `u` followed by U+0308
- WHEN the entity is processed
- THEN one finding is produced whose text is the full name as stored, not `Klaus Mu`

#### Scenario: lower-case connector after the name

- GIVEN the PERSON entity `Jan de Vries van afdeling`
- WHEN the entity is processed
- THEN one finding is produced with text `Jan de Vries`

#### Scenario: surname before given name

- GIVEN the PERSON entity `# de Vries, Jan`
- WHEN the entity is processed
- THEN one finding is produced with text `de Vries` and confidence 0.52

#### Scenario: label on the line gives Tier 1

- GIVEN the line `# Author: Klaus von Braun` and a PERSON entity covering all of it
- WHEN the entity is processed
- THEN one finding is produced with text `Klaus von Braun` and confidence 0.85

#### Scenario: a technical term is penalised

- GIVEN the PERSON entity `# Jan Lambda` with default `technical_terms`
- WHEN the entity is processed
- THEN the finding for `Jan Lambda` has confidence 0.45

#### Scenario: low NER score caps a recovered name

- GIVEN the PERSON entity `# Klaus von Braun` with NER score 0.4
- WHEN the entity is processed
- THEN the finding for `Klaus von Braun` has confidence 0.55

#### Scenario: only one name word is left

- GIVEN the PERSON entity `# Jan`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: sentence fragment stays rejected

- GIVEN the PERSON entity `Bedankt voor uw medewerking`
- WHEN the entity is processed
- THEN no finding is produced

#### Scenario: entity that passes validation is untouched

- GIVEN the PERSON entity `REM Klaus Mueller`
- WHEN the entity is processed
- THEN one finding is produced with text `REM Klaus Mueller`
