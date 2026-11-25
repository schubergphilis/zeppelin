# Design

## Context

See proposal.md for the two defects and the maintainer's decisions. What shapes the fix is how the libraries behave; each point below was read in the installed sources (presidio-analyzer 2.2.366, spaCy 3.8.18) and run.

`PresidioPiiPlugin._init_analyzer` maps each `languages` entry to a model name (`en` → `en_core_web_lg`, …, any unknown code → `<code>_core_news_lg`) and hands the list to `NlpEngineProvider(...).create_engine()`. Inside Presidio, `SpacyNlpEngine.load()` does, per model:

```python
if not (spacy.util.is_package(model_name) or Path(model_name).exists()):
    spacy.cli.download(model_name)        # compatibility table over HTTPS, then `pip install` (or `uv pip install`)
self.nlp[lang_code] = spacy.load(model_name)
```

and `spacy.load(name)` tries, in order: the `blank:` prefix, `is_package(name)` (import the package), `Path(name).exists()` (load the directory, relative to the working directory).

- **Download.** This is the only place a download starts. `spacy.cli.download` fetches spaCy's compatibility table and runs an installer as a subprocess; on failure it ends in `SystemExit`. Run on the base with `languages = ["en", "xx"]` in the scanned repository: the installer subprocess was started (it failed in the test environment only because that environment has no usable installer; the issue records the successful install in a normal one).
- **Directory.** `spacy.util.is_package("xyz_core_news_lg")` is False and `spacy.load("xyz_core_news_lg")` returns the pipeline stored in `./xyz_core_news_lg/` when run with the hostile repository as the working directory. Run on the base through the CLI: three synthetic names scan AMBER; with `languages = ["acme"]` and a committed `acme_core_news_lg/` blank pipeline the scan is GREEN, exit 0.
- **`is_package`** is `importlib.metadata.distribution(name)` found or not: a distribution on the interpreter's import path. The `zeppelin` console script has its own directory as `sys.path[0]`, not the working directory, so a `*.dist-info` planted in the scanned repository is not found (checked: False).
- **Empty list.** `languages = []` is rejected by Presidio's own validation ("Models must be a non-empty list") and surfaces as a generic init failure. Presidio's `SpacyNlpEngine` would fall back to `en_core_web_lg` for an empty model list, so this is a second way into the download branch if that validation ever changed.
- **Installed but not usable.** A model package whose `meta.json` names another spaCy version still loads; spaCy prints warning W095 to stderr and the scan runs (checked with a package built for `>=3.6,<3.7`). A package whose pipeline cannot be built raises (a `ValueError` subclass with a multi-line text, checked); a package whose module is gone raises `ImportError`.
- **Other languages work.** With an installed `nl_core_news_lg` (a test package whose pipeline tags one name), `languages = ["nl"]` produces the person-name finding. The option is functional, not dead.
- **Cache.** The scanner calls `plugin.scan()` only for files that miss the cache; a fatal plugin error propagates before the cache is saved. Entries are keyed on `plugin.version`.
- **Error surface.** `PluginInitError` → CLI: `Error: plugin 'presidio_pii' failed: <message>` on stderr, exit 255, nothing on stdout. TUI: an error notification titled "Scan aborted" / "Rescan aborted" and a return to the main menu. Both exist and are unchanged.

## Goals / Non-Goals

**Goals:**

- No code path from a scan to spaCy's downloader, an installer process or the network.
- No code path from a configuration value to a model directory.
- One check, run before Presidio is asked for an engine, that both properties rest on.
- A failure message a user can act on without opening the manual.

**Non-Goals:**

- Reporting a non-default `languages` list as scan narrowing. Decided in the issue to be part of the scan-narrowing report, which is its own issue.
- Moving `languages` to the org layer. Decided against in the issue.
- Verifying the model *version* in the CLI or TUI. The scan action does that for CI.
- Defending a launcher or environment that puts the working directory or the scanned repository on `sys.path`: `python -c` or `python -m` run inside the repository, a relative or empty `PYTHONPATH` entry, an embedding application. There a model package planted with its `dist-info` counts as installed and is imported (run during review: GREEN, and the package's code ran). The same setup lets the repository replace any module, `zeppelin`, `spacy` and `presidio_analyzer` included, so the model check is not where it can be closed; it is reported separately. The `zeppelin` console script is not affected (same repository: exit 255, nothing imported).
- Changing how the engine is built, the TUI notification, or the scanner's cache behaviour.
- Reworking the handling of failures other than a missing model. Two weaknesses of the existing handlers were seen while reading them and are left as they are, to be reported separately: an `ImportError` raised while an installed model package is imported is reported as a broken Zeppelin install, and the text of a spaCy exception can span several lines although the CLI promises one line.

## Decisions

### 1. Three checks before the engine, in this order

1. `languages` is not empty.
2. Every entry is a language code: `[a-z]{2,3}` matched with `re.fullmatch`. Not `^…$` with `re.match`: `$` also matches before a trailing newline, and `"en\n"` would pass and put a line break into the model name and the message.
3. Every resolved model name is an installed package.

Each failure raises `PluginInitError` from `_init_analyzer`, before `_shared_nlp_engine` is called. `PluginInitError` is an `Exception`, and the existing `except Exception` handler around the engine build would wrap it as "Presidio NLP engine failed to initialize: …"; the checks' errors therefore pass through that block unchanged, and the tests assert the start of the message, not only that it contains the command. The check lives in the plugin, not in the configuration loader, so it covers every way configuration reaches the plugin: `.zeppelin.toml`, the org config, the TUI settings screen and a caller using `Scanner` as a library. The maintainer's comment names the plugin error (exit 255) as the outcome; a configuration error would have had the same exit code but would not cover the library path.

*Why a shape check, not a list of known languages.* spaCy's language codes are ISO 639-1 or 639-3: two or three lowercase letters (`en`, `nl`, `xx`, `grc`, `dsb`). The fallback `<code>_core_news_lg` is a real package for many of them, and a fixed list would turn "spaCy published a model for another language" into a Zeppelin release. The shape is what matters for safety: with only lowercase letters in the code, the derived model name is `[a-z_]+` and cannot contain `/`, `\`, `.`, `:` or the `blank:` prefix, so nothing a configuration can write names a path. A well-formed code with no such model (`zz`) fails check 3 like any other missing model.

*Why reject an empty list.* It would otherwise mean "the plugin ran and looked at nothing". The visible ways to scan without name detection are `--disable-plugin presidio_pii` and `[plugins] disabled`, both of which are reported as "plugin did not run".

*Alternative: keep the fallback and only add check 3.* Rejected: `spacy.load` would still be handed whatever the configuration wrote, and the safety of the whole path would rest on check 3 being evaluated the same way in three libraries' worth of code. With check 2 the model name is harmless by construction.

### 2. "Installed" is `spacy.util.is_package`, the predicate Presidio and spaCy use themselves

The check calls `spacy.util.is_package(model_name)` through one module-level helper. Presidio's download condition and `spacy.load`'s first branch call the same function, so "our check passed" implies "Presidio does not download" and "`spacy.load` imports the package and never reaches its path branch" — by identity of the predicate, not by two implementations agreeing.

*Alternative: `importlib.metadata.distribution` directly.* Equivalent today and avoids importing spaCy before failing, but leaves two predicates that must stay equal. Rejected.

*Alternative: load the pipeline ourselves (`spacy.util.load_model_from_package`) and hand Presidio a loaded engine.* Structurally the strongest, but it bypasses `SpacyNlpEngine.load()`, which also selects the device (GPU/MPS when present). The engine would no longer be the one the current code builds, on exactly the machines we cannot test here. Rejected for a fix that must not change findings.

*Alternative: override Presidio's private `_download_spacy_model_if_needed`.* Rejected: a private name; if Presidio renames it the override silently does nothing.

The tests therefore prove the property at the boundary instead: with the model hidden, `spacy.cli.download` is replaced by a recorder and a Python audit hook records every `subprocess.Popen`, `os.system`, `os.exec*`, `os.posix_spawn`, `socket.connect` and `socket.getaddrinfo` event; both must stay empty at plugin level. A change in Presidio that opened another download path would fail them.

Through the CLI the record cannot simply be empty: plugins run in name order, so `gitleaks` runs (and starts its own process) before `presidio_pii`. The CLI tests and the real run therefore assert an empty record with `--disable-plugin gitleaks`, and without that flag assert that the download recorder is empty, that no connection was opened and that every process started is `git` or `gitleaks`.

### 3. What happens in each case

| Case | Outcome |
|---|---|
| Default `en`, `en_core_web_lg` not installed | `PluginInitError`: model missing, install command. No download. |
| Language set by the repository, model not installed | Same. |
| Language set by the org config, model not installed | Same. The plugin sees merged configuration and does not know the layer; the message names the model and the language. |
| Several models missing | One error naming all of them, one install command each. |
| Entry is not a language code (`acme`, `EN`, `en_core_web_lg`, `blank:en`, `../x`, `/abs/x`, `""`) | `PluginInitError`: invalid entry in `[plugins.presidio_pii] languages`, shown with `repr()` so control characters are escaped. No install command: there is nothing to install. |
| `languages = []` | `PluginInitError`: the list is empty. |
| A directory named like the model in the scanned tree or the working directory | Not looked at. The model is "not installed". |
| Model installed, built for another spaCy version, loads | Scan runs; spaCy's W095 warning on stderr, as today. |
| Model installed, loading raises `OSError` | `PluginInitError`: names the configured model(s), carries spaCy's text, gives `python -m spacy download <model> --force-reinstall`. |
| Engine build raises anything else | `PluginInitError`: "Presidio NLP engine failed to initialize" with the text (unchanged). |
| Engine build raises `SystemExit` | `PluginInitError`; the exit does not propagate. The message no longer speaks of an auto-download. |
| presidio-analyzer not importable | `PluginInitError`: broken install, reinstall Zeppelin (unchanged). |

The existing handlers stay as they are apart from their text: the `OSError` message named `en_core_web_lg` whatever the configured language was and advised a plain `spacy download`, and the `SystemExit` message described a failed auto-download.

`SystemExit` stays handled although no known path raises it once the downloader is unreachable. It is a `BaseException`; if a library ever exits there, the TUI worker would take the application down with a crash report instead of a notification.

### 4. The messages

Missing (one model):

```
spaCy model en_core_web_lg (language 'en') is not installed, and Zeppelin never downloads a model during a scan. Install it with `python -m spacy download en_core_web_lg`, or scan without person-name detection (CLI: --disable-plugin presidio_pii; TUI: Settings screen)
```

Missing (several): `spaCy models nl_core_news_lg (language 'nl'), de_core_news_lg (language 'de') are not installed, … Install them with `python -m spacy download nl_core_news_lg` and `python -m spacy download de_core_news_lg`, or …`.

The command comes right after the statement so that it is readable in the TUI notification, which stays on screen for ten seconds. The disable hint mirrors the one the gitleaks plugin gives for a missing binary.

Installed but not loadable (`OSError`):

```
spaCy model en_core_web_lg is installed but could not be loaded: <spaCy's text>. Reinstall it with `python -m spacy download en_core_web_lg --force-reinstall`
```

*Why `--force-reinstall` here and not in the first message.* spaCy hands the wheel URL to pip (or uv) and passes extra arguments through. For a version that is already installed, pip answers "Requirement already satisfied" and changes nothing, so the plain command would leave a damaged package as it is and the next scan would fail the same way. A missing model needs no flag. The published model wheels declare no dependencies, so the flag reinstalls the model only.

*Why `python -m spacy download <model>` and not the pinned wheel URL.* It is the command the README, the Quick Start and the user manual give, it is the same shape for every language, and it picks the model version that matches the installed spaCy. The wheel URL with a checksum is pinned for `en_core_web_lg` only, in the scan action; putting it in the message would mean a second copy of that pin in the plugin and nothing to offer for other languages. Run by the user, the command is an explicit install, not something a scan does.

### 5. Version 0.3.2 → 0.4.0

A minor bump (pre-1.0): behaviour changes for existing setups. It invalidates every `presidio_pii` cache entry written by the earlier version, so the first scan after the upgrade invokes the plugin for every file and the check runs; a cache written while the model was being downloaded cannot answer for a scan in an environment without it.

Unchanged and stated in the spec as a boundary: a scan in which every file is a cache hit *for the new version* does not invoke the plugin and so does not check for the model. That is how the cache works for every plugin (gitleaks and its binary included), the findings replayed are the ones the installed model produced, and CI scans run with `--no-cache`.

### 6. Tests hide the model by patching `spacy.util.is_package`

Returning False for the model under test hides it from the plugin's check, from Presidio's download condition and from `spacy.load` at once, without uninstalling anything. On the base this makes Presidio call `spacy.cli.download`, so the regression tests fail there and pass here.

Because of that, no test of the new file may reach the real downloader: an autouse fixture replaces `spacy.cli.download` with a recorder in every test of the file, whether or not the test asserts on it. Run against the base, or against a later regression, a test then records a call instead of installing a package into the environment it runs in. For the same reason the base reproduction of the download is not repeated by hand with a real installer: the issue records it, and the base run made here uses the recorder.

Tests that need a second, installed model build a small model package (a blank pipeline, or one with an entity ruler) in a temporary directory with its `dist-info` and put that directory on `sys.path`: a real installed package as far as spaCy is concerned, without the 400 MB download. The same builder provides the planted directory and a package that cannot be loaded.

Existing unit tests that inject a fake Presidio and configure `nl` or `de` get the helper patched to "installed": they test engine sharing, not the check.

The new tests go into one new file, `tests/test_presidio_model_packages.py`, for the plugin, CLI and TUI level together. `tests/test_cli.py` and `tests/test_tui.py` are edited by other open pull requests; a new file cannot conflict with them and keeps the builder and the audit helper next to their only users.

### 7. A scenario name the CLI will not let go

`openspec validate` rejects a MODIFIED requirement that drops a scenario of the current spec. `strict-init` therefore keeps a scenario named "spaCy auto-download fails with SystemExit"; it now states that in that situation the downloader is not called.

## Risks / Trade-offs

- [A setup that relied on the download fails with exit 255 after the upgrade] → Decided by the maintainer as a fix of the default path. The message gives the command; the scan action, the reusable workflow and the documented GitLab job already install the model.
- [The release notes do not name the change by themselves] → The draft release is built from pull-request titles, and only a `!` title is listed as breaking (and forces a major version). The pull-request description carries the release-notes text and leaves the maintainer the choice between adding it to the draft by hand and a `!` title; see the workflow follow-up in tasks.md.
- [The scan action's `Verify spaCy model` step and this check overlap] → They answer different questions: the action checks the exact pinned version, the plugin checks presence. The action's comment and the sentence of the `ci-scan-action` spec that mention the auto-download are corrected; the step stays.
- [With gitleaks and the model both missing, the user meets the two errors one after the other] → Plugins run in name order and the first fatal error ends the scan. Unchanged; the README lists both prerequisites together.
- [A fully cached scan does not notice that the model was removed] → Existing cache semantics, see decision 5.
- [Presidio or spaCy grows another download path] → The audit-hook tests fail on any process start or connection during plugin initialization.
- [The audit-hook tests cover the default `enabled_entities` only] → That is what the requirement covers: models. A recognizer enabled on top of `PERSON` can use the network by itself; Presidio's e-mail recognizer makes `tldextract` fetch the public-suffix list when its cache is empty. Seen during review of this change, outside both issues, reported separately and not changed here.
- [`python -m spacy download` needs pip or uv in the environment] → It is spaCy's own installer and the documented command; an environment without either gets spaCy's own message, at install time and not during a scan.
- [Three-letter codes let a repository name a model that exists but is weaker than the default] → Accepted by the maintainer's decision: the repository's configuration is reviewed and may narrow its scan; the model must still have been installed by whoever runs the scan.

## Migration Plan

No data migration. On upgrade, environments without the model add the install line from the message. Rollback is reverting the commit; cache entries written by 0.4.0 are then ignored by 0.3.2 and rescanned.
