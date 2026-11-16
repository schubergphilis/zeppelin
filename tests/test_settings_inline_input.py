"""Inline value entry on the TUI settings screen.

Bound to: openspec/specs/shared-config/spec.md (plugin-option-validation):
the screen must not accept a value the loader would reject on the next load.
"""

from types import SimpleNamespace

import pytest

pytest.importorskip("textual")

from zeppelin.tui.settings import SettingsScreen


def _submit_float(text: str, *, min_val=0.0, max_val=1.0):
    errors: list[str] = []
    accepted: list[float] = []
    screen = SimpleNamespace(
        _inline_edit_type="float",
        _inline_edit_callback=accepted.append,
        _inline_edit_min=min_val,
        _inline_edit_max=max_val,
        _show_inline_error=errors.append,
        _remove_inline_edit=lambda: None,
    )
    event = SimpleNamespace(input=SimpleNamespace(id="inline-edit-input", value=text))
    SettingsScreen.on_input_submitted(screen, event)
    return accepted, errors


@pytest.mark.parametrize("text", ["nan", "NaN", "-nan"])
@pytest.mark.parametrize(("min_val", "max_val"), [(0.0, 1.0), (None, None)])
def test_nan_is_refused(text, min_val, max_val):
    """NaN passes every min/max comparison; saved, it made the next load fail."""
    accepted, errors = _submit_float(text, min_val=min_val, max_val=max_val)
    assert accepted == []
    assert errors == ["Must be a number"]


def test_in_range_value_is_accepted():
    accepted, errors = _submit_float("0.7")
    assert accepted == [0.7]
    assert errors == []


def test_out_of_range_value_is_still_refused():
    accepted, errors = _submit_float("inf")
    assert accepted == []
    assert errors == ["Must be <= 1.0"]
