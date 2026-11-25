# Proposal

Issues: [#109](https://github.com/schubergphilis/zeppelin/issues/109) (a repository can replace the spaCy model used for name detection) and [#121](https://github.com/schubergphilis/zeppelin/issues/121) (a scan downloads and installs a missing spaCy model, and the scanned repository can trigger it). The maintainer decided both in the issue comments and asked for one change: the same check closes both.

## Why

`presidio_pii` hands the model names of the configured `languages` to Presidio, which downloads and installs a model that is missing and loads a model from a directory when no package of that name exists. Reproduced with the real CLI:

- A repository with three synthetic person names scans AMBER. With `languages = ["acme"]` in its `.zeppelin.toml` and a committed `acme_core_news_lg/` directory holding a blank spaCy pipeline, the same repository scans GREEN, exit 0. The scanned repository replaced the detector's model.
- With the default model absent, a scan fetches spaCy's compatibility table, runs `pip install` for a 400 MB wheel in the scanner's own environment and reports a TLP level. With `languages = ["en", "xx"]` set by the scanned repository the same happens for `xx_ent_wiki_sm`: repository configuration makes the scanner reach the network and install a package, and pip's output on stdout breaks `--format json`.

A false GREEN from a repository-supplied model is a missed finding by design of the attacker. An install triggered by the scanned repository breaks the rule that repository configuration never makes Zeppelin run or install a program, and a download breaks "all scanning runs fully locally". The README, the Quick Start and the manual already say that a missing model stops the scan.

This fits the project's principles: "A missed finding is not a bug — it is a data breach waiting to happen", fail loud instead of degrading, EU data residency ("all scanning runs fully locally, no data sent to external services"), and CI/CD first (a scan's result does not depend on what a download returns that day).

## What Changes

- Before the NLP engine is built, `presidio_pii` checks every model the configured `languages` need: is it an installed package? If not, the scan stops with the plugin error (exit 255) and the message gives the install command for each missing model.
- **BREAKING** A scan never downloads or installs a model, the default `en_core_web_lg` included. A setup that never installed the model and relied on the download gets exit 255 after the upgrade until it adds the install line. The scan action is not affected: it already installs a pinned, checksum-verified model before the scan.
- **BREAKING** A model is never loaded from a directory. A `languages` entry is a language code (two or three lowercase letters); anything else, and an empty `languages` list, is a plugin error. The model name is derived from the code alone, so it cannot name a path.
- A repository may still set `languages` (decided: its configuration is committed and reviewed and may change what is scanned; it may not make Zeppelin load or install something). `languages` does not move to the org layer.
- The message for an installed model that cannot be loaded names the configured model, not `en_core_web_lg` regardless, and gives a command that reinstalls it (`--force-reinstall`; without it the installer leaves a package of the same version alone).
- `presidio_pii` version 0.3.2 → 0.4.0, so that results cached by the previous version are rescanned and the check runs.
- Docs say what happens: README, Quick Start, user manual (including the `languages` option, which was undocumented), architecture.

Detection quality: no detection rule, confidence value or model changes; findings for an installed model are identical (the sample corpus expectation does not change). The change removes one false-negative path (a blank or weakened model supplied by the scanned repository) and adds no false positives. The cost is a new loud failure for an environment without the model, which the maintainer decided is a fix of the default path and belongs in the release notes.

Not in this change: reporting a non-default `languages` list as scan narrowing (its own issue); pinning or verifying the model *version* in the CLI (the scan action does that for CI); any change to the scan action or the workflows.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plugins-presidio-pii`: `strict-init` no longer covers a failed auto-download (there is none) and now requires the installed-package check before the engine is built; a new requirement states that models are installed packages only, never downloaded and never loaded from a path, and what a `languages` entry may be; `shared-nlp-engine` drops its reference to the old "model-not-loadable" message.
- `ci-scan-action`: the rationale of `dependency-caching` says a venv without the model makes presidio auto-download one at scan time. It now says the scan stops. No behaviour of the action changes.

## Impact

- Code: `src/zeppelin/plugins/presidio_pii.py` (init path, messages, version). No change to the scanner, the CLI, the TUI or the cache.
- Tests: `tests/test_presidio_pii.py` (existing init tests) and a new `tests/test_presidio_model_packages.py` (plugin, CLI and TUI level).
- Specs: `openspec/specs/plugins-presidio-pii/spec.md`, `openspec/specs/ci-scan-action/spec.md` (one sentence of rationale).
- Docs: `README.md`, `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, `docs/design/ARCHITECTURE.md`; one comment in `.github/actions/scan/action.yml` that describes the auto-download.
- Users: environments without the spaCy model fail with exit 255 and the install command instead of downloading it. CI through the scan action, the reusable workflow and the documented GitLab job install the model before scanning and are unaffected.
