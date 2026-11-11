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


def _tracked_yaml_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.yml", "*.yaml"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [REPO_ROOT / name for name in out.split("\0") if name]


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
    violations = [
        f"{path.relative_to(REPO_ROOT)}:{lineno}: {reason}"
        for path in _tracked_yaml_files()
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if (reason := pin_violation(line)) is not None
    ]
    assert not violations, "\n".join(violations)
