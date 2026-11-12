"""Every GitHub Actions reference must be pinned to a SHA with an exact release comment.

A full commit SHA makes the reference immutable; the trailing comment tells a
reviewer which release that SHA is. A moving major tag (`# v5`) in that comment
is misleading: it stops describing the pinned commit as soon as the major tag
moves. So every `uses:` line in a tracked YAML file, including commented-out
lines in example snippets that readers copy, must read
`owner/repo[/path]@<40-hex sha> # vX.Y.Z`.

Exempt: local actions (`./...`) and references to this repository
(`schubergphilis/zeppelin/...@<ref>`), which consumers deliberately track by
branch or tag.

This test is offline; it checks the format only. Whether a SHA really is the
named release is verified with `gh api repos/<owner>/<repo>/commits/<tag>`
when a pin is changed.
"""

import re
import subprocess
from pathlib import Path

import pytest

from tests.corpus_paths import CORPUS_ROOT, CORPUS_ROOT_RELATIVE

REPO_ROOT = Path(__file__).resolve().parent.parent

SELF_PREFIX = "schubergphilis/zeppelin/"

# A `uses:` key, optionally behind a YAML comment marker and/or a list dash.
_USES_LINE = re.compile(
    r"""^\s*(?:\#\s*)?(?:-\s+)?uses:\s*['"]?(?P<ref>[^\s'"#]+)['"]?\s*(?:\#\s*(?P<comment>.*))?$"""
)
_PINNED_REF = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")
_EXACT_RELEASE = re.compile(r"^v\d+\.\d+\.\d+(?:\s|$)")


def pin_violation(line: str) -> str | None:
    """Return why ``line`` is an unacceptable `uses:` reference, or None."""
    match = _USES_LINE.match(line)
    if match is None:
        return None
    ref = match["ref"]
    if ref.startswith("./") or ref.startswith(SELF_PREFIX):
        return None
    if not _PINNED_REF.match(ref):
        return f"{ref!r} is not pinned to a full 40-character commit SHA"
    comment = (match["comment"] or "").strip()
    if not _EXACT_RELEASE.match(comment):
        return f"{ref!r} needs a trailing '# vX.Y.Z' naming the exact release, got {comment!r}"
    return None


def _tracked_yaml_files(root: Path = REPO_ROOT) -> list[Path]:
    """Every tracked YAML file under ``root``, except the sample corpus.

    The corpus is scan input for Zeppelin's detectors: a fake codebase whose CI
    files imitate careless workflows, with deliberately unpinned actions. They
    are never executed and must stay as they are, so they are not checked. The
    exempt tree is the one definition the corpus regression test uses, and it
    is matched by path component: ``tests/corpusx/`` or a ``tests/corpus.yml``
    next to it is checked like any other file.
    """
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.yml", "*.yaml"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [
        root / name
        for name in out.split("\0")
        if name and not Path(name).is_relative_to(CORPUS_ROOT_RELATIVE)
    ]


def _pin_violations(root: Path = REPO_ROOT) -> list[str]:
    return [
        f"{path.relative_to(root).as_posix()}:{lineno}: {reason}"
        for path in _tracked_yaml_files(root)
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if (reason := pin_violation(line)) is not None
    ]


SHA = "93cb6efe18208431cddfb8368fd83d5badbf9bfd"


@pytest.mark.parametrize(
    "line",
    [
        f"      - uses: actions/checkout@{SHA} # v5.0.1",
        f"        uses: actions/cache/restore@{SHA} # v5.0.4",
        f"#   uses: actions/deploy-pages@{SHA} # v4.0.5",
        f"  uses: 'actions/checkout@{SHA}' # v5.0.1",
        "      - uses: ./.github/actions/local",
        "      - uses: schubergphilis/zeppelin/.github/actions/scan@main",
        "    uses: schubergphilis/zeppelin/.github/workflows/scan.yml@v4.0.0",
        "#    (`uses: some-org/some-action@v1`) prose, not a uses key",
        "        run: echo uses: actions/checkout@v5",
    ],
)
def test_accepts(line: str) -> None:
    assert pin_violation(line) is None


@pytest.mark.parametrize(
    "line",
    [
        # Moving major or minor tag in the comment: the drift this test exists for.
        f"        uses: actions/checkout@{SHA} # v5",
        f"        uses: actions/setup-python@{SHA} # v6.2",
        # No comment, or a comment that is not a version.
        f"        uses: actions/checkout@{SHA}",
        f"        uses: actions/checkout@{SHA} # latest",
        # Tag or branch instead of a SHA, even with an exact-looking comment.
        "      - uses: actions/checkout@v5",
        "      - uses: actions/checkout@v5.0.1 # v5.0.1",
        "      - uses: example-org/some-action@main",
        # Abbreviated or upper-case SHA.
        f"        uses: actions/checkout@{SHA[:12]} # v5.0.1",
        f"        uses: actions/checkout@{SHA.upper()} # v5.0.1",
        # Commented-out snippets are copied by readers, so they count.
        "#   - uses: actions/checkout@v5",
        f"#   uses: actions/deploy-pages@{SHA} # v4",
        # A fork named like this repository is not a self-reference.
        "      - uses: schubergphilis/zeppelin-fork/action@main",
    ],
)
def test_rejects(line: str) -> None:
    assert pin_violation(line) is not None


def test_scans_the_files_that_hold_pins() -> None:
    """Guard against the file discovery silently finding nothing."""
    files = {p.relative_to(REPO_ROOT).as_posix() for p in _tracked_yaml_files()}
    assert {
        ".github/workflows/code-ci.yml",
        ".github/actions/scan/action.yml",
        "docs/examples/central-config/pages-deploy-snippet.yml",
    } <= files


def test_all_tracked_yaml_pins_name_exact_release() -> None:
    violations = _pin_violations()
    assert not violations, "\n".join(violations)


UNPINNED_WORKFLOW = "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v5\n"
PINNED_WORKFLOW = f"jobs:\n  build:\n    steps:\n      - uses: actions/checkout@{SHA} # v5.0.1\n"


def test_only_the_sample_corpus_is_exempt(tmp_path: Path) -> None:
    """Both directions, through the real file discovery, in a scratch repository.

    An unpinned ``uses:`` under the corpus path is not reported. The same line
    anywhere else, including elsewhere in ``tests/`` and ``docs/`` and in
    paths that merely look like the corpus path, still is.
    """
    corpus = CORPUS_ROOT_RELATIVE.as_posix()
    exempt = [
        f"{corpus}/synthetic-sensitive-data/ci/github_actions_deploy.yml",
        f"{corpus}/another-dataset/pipeline.yaml",
    ]
    checked = [
        "tests/fixtures/workflow.yml",
        "tests/workflow.yaml",
        "docs/examples/workflow.yml",
        ".github/workflows/unpinned.yml",
        f"{corpus}x/workflow.yml",  # a sibling that shares the prefix
        f"{corpus}.yml",  # a file named like the directory
        f"vendored/{corpus}/workflow.yml",  # the same path below another root
    ]
    for name in (*exempt, *checked):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(UNPINNED_WORKFLOW, encoding="utf-8")
    (tmp_path / ".github/workflows/pinned.yml").write_text(PINNED_WORKFLOW, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)

    reported = sorted(violation.split(":")[0] for violation in _pin_violations(tmp_path))

    assert reported == sorted(checked)


def test_the_corpus_exemption_is_load_bearing() -> None:
    """The real corpus workflow fixture is unpinned, and is the reason for the exemption."""
    fixture = CORPUS_ROOT / "synthetic-sensitive-data" / "ci" / "github_actions_deploy.yml"
    lines = fixture.read_text(encoding="utf-8").splitlines()

    assert any(pin_violation(line) is not None for line in lines)
    assert not any(path.is_relative_to(CORPUS_ROOT) for path in _tracked_yaml_files())
