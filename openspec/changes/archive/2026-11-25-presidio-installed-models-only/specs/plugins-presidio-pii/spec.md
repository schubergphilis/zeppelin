# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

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
