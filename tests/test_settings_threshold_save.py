"""A thresholds edit on the TUI settings screen saves a file that loads again.

Bound to: openspec/specs/shared-config/spec.md (config-number-ranges) and
openspec/specs/pipeline-context-adjustment/spec.md (configuration): no
threshold combination valid on the screen may conflict with the default
``boost_cap`` at the next load.
"""

import pytest

pytest.importorskip("textual")

from tests.test_tui import _read_repo_toml, _save_via_screen
from zeppelin.config import load_config


def test_high_then_medium_above_default_boost_cap_saves_a_loadable_file(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    def _edit(screen):
        screen._on_threshold_edited("high", 0.99)
        screen._on_threshold_edited("medium", 0.97)

    notifications, _ = _save_via_screen(repo, None, edit=_edit)

    assert not [m for m, severity in notifications if severity == "error"], notifications
    assert _read_repo_toml(repo)["thresholds"] == {"high": 0.99, "medium": 0.97}
    cfg = load_config(repo)
    assert (cfg.thresholds.high, cfg.thresholds.medium) == (0.99, 0.97)
    assert cfg.context_adjustment.boost_cap == 0.95
