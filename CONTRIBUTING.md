# Contributing to Zeppelin

Thanks for helping. Zeppelin gates a codebase before it reaches AI tooling, so a missed finding is a data breach waiting to happen. The bar for detection quality and tests is high for that reason.

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). To report a vulnerability or a missed detection, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## Setup

You need Python 3.13 or later and [uv](https://docs.astral.sh/uv/) or plain `pip`.

```bash
git clone https://github.com/schubergphilis/zeppelin.git
cd zeppelin
uv sync --frozen --extra test --extra tui
```

`uv sync --frozen` installs exactly the versions in `uv.lock`, which is what CI installs. `pip install -e ".[test,tui]"` also works, but takes the newest release of every dependency, so the sample corpus test may not match (see below).

Install the two external pieces the default scan needs:

```bash
# spaCy model for name detection (presidio_pii)
uv pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl

# gitleaks for secret detection; the version is the gitleaks-version default in
# .github/actions/scan/action.yml
brew install gitleaks    # or download the release binary from github.com/gitleaks/gitleaks
```

With `uv`, run the commands below as `uv run --frozen <command>`, or activate `.venv`. When you run `uv sync` again later, add `--inexact`: by default it removes everything not in `uv.lock`, the spaCy model included.

### Dependencies

CI installs the versions in `uv.lock`, hash-checked, and fails when `uv.lock` is out of date with `pyproject.toml`. To add or bump a dependency, change `pyproject.toml` if needed and run `uv lock` (or `uv lock --upgrade-package <name>` to move one package to its newest allowed release), then commit `uv.lock` with the change. If the package is one of the detection libraries named on the `libraries` line of `tests/corpus/expected-findings.tsv`, regenerate that expectation as well (see below).

Dependabot (`.github/dependabot.yml`) proposes weekly updates for the GitHub Actions in the workflows and in the scan action, for `uv.lock`, and for the hash-pinned ruff and uv installs in `ci/`. Its pull requests wait a week after a release (security updates do not wait) and come grouped. When one bumps a detection library, regenerate the corpus expectation on that branch before merging.

## Running the checks

CI lints with the ruff version pinned in `ci/requirements-ruff.txt`. Install that version into your environment:

```bash
pip install --require-hashes -r ci/requirements-ruff.txt
# or, in the uv-managed .venv:
uv pip install --require-hashes -r ci/requirements-ruff.txt
```

Then run the same checks as CI:

```bash
ruff check ./src ./tests ./scripts
ruff format --check ./src ./tests ./scripts
pytest tests/test_gitleaks_plugin.py       # run the tests for what you touched
```

Optionally, `pre-commit install` (with [pre-commit](https://pre-commit.com/) installed) runs the two ruff commands above when a commit touches `src/`, `tests/`, `scripts/`, `pyproject.toml` or a root `ruff.toml` or `.ruff.toml`. The hooks in `.pre-commit-config.yaml` download nothing and run the `ruff` found on PATH when you commit, so commit from the environment where you installed the pinned ruff (with `uv`, activate `.venv` first). They are a convenience only: CI stays the gate.

The full test suite is heavy because it loads spaCy and runs gitleaks, and it can exhaust memory on a small machine. Run targeted tests locally and let CI run the full suite on your pull request.

### The sample corpus

`tests/corpus/synthetic-sensitive-data/` is a synthetic codebase full of fake secrets, PII and infrastructure details. A regression test scans it and compares every finding with the committed expectation `tests/corpus/expected-findings.tsv`, so a change in detection is visible in your pull request as a diff of that file:

```bash
pytest tests/test_corpus_regression.py                               # after any change that can affect detection
pytest tests/test_corpus_regression.py --update-corpus-expectation   # the change is intended: regenerate, then review the diff
```

The expectation is tied to the gitleaks and spaCy model versions pinned in `.github/actions/scan/action.yml` and to the detection library versions (`phonenumbers`, `email-validator`, `presidio-analyzer`, `spacy`, `pyyaml`) pinned in `uv.lock`. Without the two detectors installed the test is skipped on your machine (CI always runs it, and fails there if anything is missing or of another version), and the expectation cannot be regenerated with other versions. [tests/corpus/README.md](tests/corpus/README.md) describes the corpus, the expectation format, and the rules for changing either.

## Pull requests

- Work on a branch named `<type>/<short-description>`, for example `feat/iban-detector` or `fix/config-validation`. Do not commit to `main`.
- The PR title must follow [Conventional Commits](https://www.conventionalcommits.org/) such as `fix(scanner): handle empty files`. CI rejects other titles. The release drafter takes the version bump and the release-note entry from the titles of merged pull requests, not from commit subjects, which CI does not check. This works the same for merge, squash, and rebase merges. A merge commit whose pull request the lookup does not return is matched by the number in its `Merge pull request #N` subject. Changes that reach `main` without a pull request fall back to commit subjects: a merge commit lists the subjects of the commits it merged, any other commit its own subject.
- Keep commits focused: one logical change each.
- New behaviour goes through an OpenSpec change under `openspec/` (proposal, design, tasks, implementation). Bug fixes need no change, but must update the relevant spec in `openspec/specs/` if they alter specified behaviour. Specs use a flat layout: `openspec/specs/<capability>/spec.md`.
- Update the docs when user-visible behaviour changes: `docs/QUICKSTART.md`, `docs/USERMANUAL.md`, and `docs/design/ARCHITECTURE.md` as relevant.
- Bump the plugin `version` whenever its detection logic changes: new rules, changed validation, changed confidence. The scan cache keys on it, and stale cached findings would otherwise be replayed.
- When a change moves what the sample corpus scan reports, commit the regenerated `tests/corpus/expected-findings.tsv` with it and explain the moved findings in the pull request. Do not edit that file by hand or change corpus content to make a test pass.
- Use synthetic data only in code, tests, fixtures, docs, and specs. Never commit a real secret, real personal data, or a real customer or company name. The repository's placeholders are Exampleco, Fictitious Holdings, Acme, and `example-org/<repo>`.
- Do not reference issue or PR numbers in docs or specs.

A maintainer reviews and merges. Contributors do not merge their own pull requests.

## Adding a detector

Read [docs/design/ARCHITECTURE.md](docs/design/ARCHITECTURE.md) first. It describes the plugin interface, the finding format, and the TLP classification. Every plugin must implement `config_schema()` so the settings screen can render its options.

Two independent dimensions drive classification, and they must not be mixed up. Confidence says how sure the detector is that the match is what it claims to be. Category and rule ID determine the impact: secrets and payment-card numbers are RED, other findings are AMBER.

A detector is done when it meets the Definition of Done in [CLAUDE.md](CLAUDE.md):

1. Each confidence value has a documented rationale: why this number, not higher or lower.
2. The tests cover true positives, true negatives, and edge cases that would break a naive regex, for example a number that fails its checksum or a placeholder in an example file.
3. The tests include real-world file contexts, such as a Terraform plan, a Django settings file, a CSV export, a `.env.example`, or a log file, not just one-line strings.
4. You can say what the detector catches, what it misses, and why that tradeoff is acceptable.

When in doubt, flag it: a false positive a human can dismiss is better than a false negative nobody sees. Earn trust by using checksums, structure validation, and context to be precise, not by suppressing uncertain findings.

Tests live in `tests/`, named after the module they cover, for example `tests/test_fileutil.py`.
