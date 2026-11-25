# Tasks

## 1. Reproduce on the base

- [ ] 1.1 (quality) Run the real CLI on the base in a scratch repository with three synthetic names: default configuration scans AMBER; `languages = ["acme"]` plus a committed `acme_core_news_lg/` blank pipeline scans GREEN, exit 0; `languages = ["en", "xx"]` starts spaCy's installer. Verify: the three outputs are recorded for the pull request.
- [ ] 1.2 (quality) Write the regression tests of group 3 first and run them against the base. Verify: the no-download tests fail there because the download recorder was called, and the planted-directory test fails because the scan completes.

## 2. The check (`plugins-presidio-pii`: `installed-models-only`, `strict-init`)

- [ ] 2.1 (plugins) In `src/zeppelin/plugins/presidio_pii.py`, validate `languages` at the start of `_init_analyzer`: not empty; every entry matches `^[a-z]{2,3}$` in full. Raise `PluginInitError` with the messages of design decisions 3 and 4 (rejected entry shown with `repr()`). Verify: unit tests for every entry of the "entry that is not a language code" scenario and for the empty list pass, and assert that neither the installed-package helper nor the engine builder was called.
- [ ] 2.2 (plugins) Add the module-level helper that answers "is this model an installed package" with `spacy.util.is_package`, and call it for every resolved model before `_shared_nlp_engine`. Raise one `PluginInitError` naming every missing model with its language and install command, plus the disable hint. Verify: unit tests for one missing model, several missing models (the installed one is not named), and the exact command text pass.
- [ ] 2.3 (plugins) Split the error handling: one `try` for importing presidio-analyzer and spaCy (broken install → reinstall Zeppelin), one for the engine build, where any exception, `ImportError` and `SystemExit` included, becomes a `PluginInitError` that names the model(s), carries the exception type and its text collapsed to one line, and gives the reinstall command. Remove the auto-download message. Verify: parametrized unit test over `OSError`, `ValueError`, `ImportError`, `RuntimeError` and `SystemExit` passes, each with `__cause__` set, and the `ImportError` case does not say "reinstall zeppelin".
- [ ] 2.4 (plugins) Bump `version` to `0.4.0` with a one-line reason; correct the module and class docstrings and the `PluginInitError` docstring in `plugins/base.py` that mention the auto-download. Verify: the version tests pin `0.4.0`; `grep -rn "auto-download" src` returns nothing.
- [ ] 2.5 (quality) Give the existing fake-Presidio tests (`TestSharedNlpEngine`, `TestStrictInit`) a fixture that makes the helper answer "installed", and update the assertions on message text. Add the "model installed after a failed scan in the same process" test (helper answers False, then True: first call raises, second builds the engine). Verify: `tests/test_presidio_pii.py` passes.

## 3. Proof that nothing is downloaded and no directory is loaded

- [ ] 3.1 (quality) Add a test helper that records, through a Python audit hook, every `subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `socket.connect` and `socket.getaddrinfo` event while it is armed, and a recorder that replaces `spacy.cli.download`. Verify: a self-test shows the helper records a real `subprocess.run` and a real `socket.getaddrinfo` call, so an empty record means something.
- [ ] 3.2 (quality) Plugin level, real Presidio and spaCy: with `spacy.util.is_package` answering False for the model, `scan()` raises `PluginInitError` for the default language and for `["en", "xx"]`; the download recorder and the audit record are empty; `NlpEngineProvider.create_engine` was not called. Verify: the tests pass here and fail on the base (task 1.2).
- [ ] 3.3 (quality) Add a test builder for a small installed model package (blank pipeline or entity ruler, with `dist-info`) in a temporary directory on `sys.path`. Verify with it: `languages = ["nl"]` with the package installed builds the engine with `nl_core_news_lg` and produces the person-name finding; a package whose pipeline cannot be built raises the "could not be loaded" error naming the model, with the download recorder empty.
- [ ] 3.4 (quality) Planted directory: a scratch repository holding `acm_core_news_lg/` (a real spaCy pipeline on disk) with `languages = ["acm"]`, scanned with the repository as the working directory through the CLI. Verify: exit 255, stderr says `acm_core_news_lg` is not installed, `spacy.load` was never called with that name, and the same test with `languages = ["acme"]` and `acme_core_news_lg/` fails on the entry check.
- [ ] 3.5 (quality) CLI in `tests/test_cli.py`, real scanner, model hidden: `scan --non-interactive --no-cache --format json` exits 255, stdout is empty, stderr is the one `Error: plugin 'presidio_pii' failed:` line with the install command, the download recorder and the audit record hold no installer and no connection; repository-set `["en", "xx"]` and org-config `["en", "nl"]` give the same with their model named; `--disable-plugin presidio_pii` on the same repository exits with a TLP code and the "did not run" warning; no cache file is written by the failing scan. Verify: tests pass here; the no-download ones fail on the base.
- [ ] 3.6 (quality) Cache: a cache file whose `presidio_pii` entries carry version `0.3.2` and no findings does not hide the failure — with the model hidden and the cache enabled the scan still exits 255. Verify: test passes; with the version bump reverted locally it fails.
- [ ] 3.7 (quality) TUI in `tests/test_tui.py`: run the scanning screen's real worker with the model hidden. Verify: an error notification carries the plugin name and `python -m spacy download en_core_web_lg`, and the active screen is the main menu.

## 4. Documentation

- [ ] 4.1 (quality) `README.md` Quickstart: one sentence under the model step saying that a scan never downloads the model and stops with exit 255 and the install command when it is missing. Leave the exit-code sentence and tables alone. Verify: every statement about the model in the README matches the behaviour of the branch.
- [ ] 4.2 (quality) `docs/QUICKSTART.md` and `docs/USERMANUAL.md`: the same statement where the model install is described; in the manual's Presidio section document `languages` (entries are language codes; each needs its model installed as a package; never downloaded, never loaded from a directory; the error and the two ways out). Leave the exit-code tables alone. Verify: `grep -n "languages" docs/USERMANUAL.md` shows the option documented, and the documented commands are the ones the message prints.
- [ ] 4.3 (quality) `docs/design/ARCHITECTURE.md`: replace "failed auto-download" in the plugin overview with the installed-package rule. Verify: `grep -rn -i "auto-download" README.md docs` returns nothing.
- [ ] 4.4 (engine) `.github/actions/scan/action.yml`: correct the comment on the `Verify spaCy model` step, which says presidio would auto-download a model. Comment only; no step changes. Verify: `tests/test_scan_action_cache.py` and `tests/test_download_digests.py` pass.

## 5. Verify

- [ ] 5.1 (quality) Confirm, by reading and by the tests that exercise them, that the scan action, the reusable workflow, `code-ci.yml` and the documented GitLab job install the model before the scan. Verify: the list of install steps is recorded for the pull request.
- [ ] 5.2 (quality) Run `pytest tests/test_corpus_regression.py`. Verify: it passes with `tests/corpus/expected-findings.tsv` unchanged (same model, no detection change).
- [ ] 5.3 (quality) Scan the private sample corpus with the base source and with the branch, `--no-cache --format json`. Verify: identical findings.
- [ ] 5.4 (quality) Real run with the model truly absent: an environment whose import path lacks `en_core_web_lg`, network available, the console entry point, an audit hook writing to a file. Verify: exit 255, the message, no process started, no connection, and the environment's package list unchanged; `zeppelin interactive` in the same environment starts and shows the notification on scan.
- [ ] 5.5 (pii-expert) Review the change for false-negative risk: any `languages` value or filesystem layout that still reaches `spacy.load` with a path, a `blank:` name or a directory; any way a repository still gets a weaker model loaded than the one installed. Verify: findings are fixed or recorded with a reason.
- [ ] 5.6 (engine) `ruff check` and `ruff format --check` on `src`, `tests`, `scripts`; `openspec validate presidio-installed-models-only --strict`; the repository's own scan of the changed files shows 0 active findings. Verify: all four commands succeed.

## Workflow follow-up

- Archive the change and sync the delta into `openspec/specs/plugins-presidio-pii/spec.md`; compare the synced spec with the delta requirement by requirement.
- Add the allow entries the archived scenarios need, at the agreed position in `.zeppelin-allow`, in a separate commit.
- Open the pull request as a draft, stacked on the Quickstart documentation branch.
