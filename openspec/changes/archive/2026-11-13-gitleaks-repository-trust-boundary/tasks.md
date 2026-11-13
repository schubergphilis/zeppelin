## 1. Reproduce

- [x] 1.1 (plugins) A repository with an executable `tools/gitleaks` and `binary = "./tools/gitleaks"` gets the script run by `zeppelin scan`, GREEN; the same with `PATH=tools:$PATH` and no configuration.
- [x] 1.2 (plugins) With gitleaks 8.30.0, a base64 GitHub token is RED, and GREEN with each of `gitleaks:allow`, `.gitleaksignore` and `.gitleaks.toml`, in the working-tree run and in the history run.
- [x] 1.3 (plugins) Establish with the binary which flags turn each mechanism off; `<source>/.gitleaksignore` cannot be turned off.

## 2. Implement

- [x] 2.1 (engine) `TRUSTED_LAYER_ONLY_OPTIONS`; configuration error when the repository file sets one.
- [x] 2.2 (engine) Settings screen: such options read-only, never written.
- [x] 2.3 (plugins) Binary lookup in absolute `PATH` entries only; environment overrides.
- [x] 2.4 (plugins) `--ignore-gitleaks-allow`, empty `--gitleaks-ignore-path`, default `--config`, history through `GIT_DIR`, refuse a matching working-tree `.gitleaksignore`.
- [x] 2.5 (plugins) Bump the gitleaks plugin version to 0.4.0.

## 3. Test and document

- [x] 3.1 (quality) Real-gitleaks tests for each mechanism in both runs; configuration, binary lookup, environment and Settings tests. Each fails on the unfixed code.
- [x] 3.2 (quality) USERMANUAL: trusted options, gitleaks suppressions not applied and how to convert them, "Way of working for teams"; QUICKSTART link; ARCHITECTURE.
- [x] 3.3 (quality) Verify: `pytest tests/test_corpus_regression.py`; `--no-cache` scan of the sample corpus before and after; repository dogfood scan.
