"""Guard against hatch-vcs silently shipping a placeholder version.

If the installed distribution's version looks like a fallback (0.0.0 or
similar), something went wrong at build time — most likely a shallow
CI checkout that hid the git tag from hatch-vcs. This test catches
that regression before the bad version reaches scan result JSON.
"""

from __future__ import annotations

import re

import zeppelin


def test_version_resolved_from_tag() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+.*", zeppelin.__version__), (
        f"__version__ does not look like PEP 440: {zeppelin.__version__!r}"
    )
    assert not zeppelin.__version__.startswith("0.0.0"), (
        f"__version__ looks like a hatch-vcs fallback: {zeppelin.__version__!r} — "
        "check that the install had full git history (fetch-depth: 0)."
    )
