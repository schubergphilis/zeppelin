# Spec Delta

## MODIFIED Requirements

### Requirement: dependency-caching

Heavy dependencies (presidio + spaCy model, ~500 MB) SHALL be cached as a virtual environment keyed on the Zeppelin source hash, the exact resolved Python patch version (e.g. `3.13.14`, as reported by the Python setup step — not the requested minor `python-version` input such as `3.13`), and every action input that changes what the venv-build steps install — today `presidio`, `spacy-model-version` and `spacy-model-sha256`. A cache miss SHALL occur when Zeppelin or its dependency declaration (`pyproject.toml`) changes, when the runner's Python patch version changes, OR when any of those inputs changes. The restore and save steps SHALL use the identical key.

The venv-build steps are skipped on a cache hit, so whatever the restored venv contains is what the scan runs with. An input missing from the key lets a venv built for one configuration be replayed for another: a venv saved by a `presidio: false` run lacks the spaCy model, and replaying it for a `presidio: true` run leaves the scan without the model: a scan never downloads one, so it stops with a fatal plugin-init error (`plugins-presidio-pii` / `installed-models-only`); a changed `spacy-model-version` would never be installed while the entry lives.

The cache SHALL be saved even when the scan fails (RED/AMBER) so subsequent runs are not penalised by first-run classification, but SHALL NOT be saved unless the dependency installation completed successfully. A venv left half-built by a failed install (for example a transient error fetching the model wheel) would otherwise be saved under the correct key and replayed on every later run.

When `presidio` is enabled, the action SHALL verify before scanning, on both cache hits and misses, that the venv's own interpreter reports the installed `en_core_web_lg` version as exactly `spacy-model-version`. A missing model, a different version, or an interpreter that cannot run SHALL fail the job with an error naming the expected version, rather than let the scan proceed with a different model than the one pinned.

The Python patch version is part of the key because the cached venv's interpreter is a symlink into the runner's Python tool-cache (`/opt/hostedtoolcache/Python/<patch>/...`). When a runner image bumps the patch release, the old patch directory disappears and the cached venv's `bin/python` symlink dangles; replaying it makes `pip` unrunnable (exit 127, "cannot execute: required file not found"). Keying on the patch forces a clean rebuild instead of restoring a broken venv.

#### Scenario: dependency cache survives a failing scan

- GIVEN the scan action runs for the first time and produces a RED classification
- WHEN the action exits
- THEN the dependency cache is saved and subsequent runs against the same Zeppelin version hit the cache

#### Scenario: presidio-disabled venv is not reused when presidio is enabled

- GIVEN a run with `presidio: false` saved a venv without the spaCy model
- WHEN a later run in the same repository uses `presidio: true` with the same Zeppelin version and Python patch
- THEN the cache key differs, the presidio-disabled venv is not restored, and the pinned spaCy model is installed into a fresh venv

#### Scenario: changing the spaCy model version installs the new model

- GIVEN a venv was cached with `spacy-model-version: 3.8.0`
- WHEN a later run sets `spacy-model-version` to a different version
- THEN the cache key differs and the newly pinned model is installed rather than the cached one replayed

#### Scenario: failed dependency install is not cached

- GIVEN a cache miss, and the dependency installation fails partway (for example the model wheel download returns a server error)
- WHEN the action finishes
- THEN no cache entry is saved, and the next run misses the cache and installs again

#### Scenario: cached venv without the pinned model fails loud

- GIVEN `presidio: true` and a restored venv whose `en_core_web_lg` is missing or is not `spacy-model-version`
- WHEN the action runs
- THEN the job fails before the scan with an error naming the expected model version, and no scan runs with another model

#### Scenario: runner Python patch bump invalidates the cached venv

- GIVEN a venv was cached against Python patch `3.13.13`
- WHEN a later run executes on a runner image whose Python 3.13 has been bumped to `3.13.14`
- THEN the cache key differs, the cached venv is not restored, and a fresh venv is built against the current interpreter rather than replaying a venv with a dangling Python symlink
