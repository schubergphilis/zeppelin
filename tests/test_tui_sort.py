"""Tests for the tui-review-sort feature (tasks 6.1 - 6.18).

Covers:
  - Unit tests for _sort_keys and _recompute_display_order (6.1, 6.2)
  - Textual integration tests for sort mode entry/exit, column cycling,
    direction flip, cursor preservation, selection/mask stability,
    navigation suppression, q swallow, Esc exit, hide-allowed compose,
    rescan persistence, empty-state, and header arrows (6.3 - 6.17).

All test data uses obviously fake values -- no real secrets or PII.
"""

import asyncio
from pathlib import Path

import pytest

from zeppelin.config import ZeppelinConfig
from zeppelin.models import (
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.tui.screens import ResultsScreen

# ---------------------------------------------------------------------------
# Helpers shared across the module
# ---------------------------------------------------------------------------


def _run(coro):
    """Run an async coroutine synchronously — avoids requiring pytest-asyncio."""
    return asyncio.run(coro)


def _finding(**kwargs) -> Finding:
    """Build a Finding with sensible defaults; override any field via kwargs."""
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.90,
        file_path="config.py",
        line_number=1,
        match="f4k3_s3cr3t_v4lu3",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _result(findings: list[Finding], tlp: TLPLevel = TLPLevel.RED) -> ScanResult:
    return ScanResult(tlp_level=tlp, findings=findings, suppressed=[])


def _make_results_app(
    findings: list[Finding],
    *,
    hide_allowed: bool = False,
    scan_path: Path | None = None,
):
    """Return an App that pushes ResultsScreen with the given findings."""
    from textual.app import App

    cfg = ZeppelinConfig()
    cfg.tui.hide_allowed_after_action = hide_allowed
    result = _result(findings)
    path = scan_path if scan_path is not None else Path("/tmp/fake")

    class _DriverApp(App):
        def on_mount(self) -> None:
            self.push_screen(ResultsScreen(path, cfg, result))

    return _DriverApp()


def _column_headers(screen) -> dict[str, str]:
    """Return {col_key: label_str} for a ResultsScreen's DataTable."""
    from textual.widgets import DataTable

    try:
        table = screen.query_one("#results-table", DataTable)
    except Exception:
        return {}
    return {col_key: str(col.label) for col_key, col in table.columns.items()}


def _column_has_reverse_highlight(screen, col_key: str) -> bool:
    """Check whether a column header label has a Rich `reverse` style span.

    The selection cursor is painted via `[reverse]…[/reverse]` markup;
    str(label) returns plain text, so we have to inspect Text.spans
    directly.
    """
    from textual.widgets import DataTable

    try:
        table = screen.query_one("#results-table", DataTable)
    except Exception:
        return False
    col = table.columns.get(col_key)
    if col is None:
        return False
    label = col.label  # rich.text.Text
    spans = getattr(label, "spans", None) or []
    for span in spans:
        # Rich Span style can be a str (e.g. "reverse") or a Style object.
        style = getattr(span, "style", "")
        if "reverse" in str(style).lower():
            return True
    return False


# ---------------------------------------------------------------------------
# 6.1 — Unit tests for _sort_keys
# ---------------------------------------------------------------------------


class TestSortKeys:
    """_sort_keys returns per-column key functions that sort findings correctly."""

    def _keys_(self):
        return ResultsScreen._SORT_KEYS

    def _category_key(self, f):
        return self._keys_()["category"](f)

    def _trust_key(self, f):
        return self._keys_()["trust"](f)

    def _rule_key(self, f):
        return self._keys_()["rule"](f)

    def _file_key(self, f):
        return self._keys_()["file"](f)

    def _confidence_key(self, f):
        return self._keys_()["confidence"](f)

    def _match_key(self, f):
        return self._keys_()["match"](f)

    # --- Category ordering: RED < AMBER < GREEN ---
    def test_category_red_before_amber(self):
        red = _finding(category=Category.SECRET, file_path="a.py", rule_id="x")
        amber = _finding(category=Category.INFRASTRUCTURE, file_path="b.py", rule_id="y")
        assert self._category_key(red) < self._category_key(amber)

    def test_category_amber_before_green(self):
        amber = _finding(category=Category.INFRASTRUCTURE, file_path="a.py", rule_id="x")
        green = _finding(
            category=Category.SECRET,
            file_path="b.py",
            rule_id="y",
            allowed=True,
            allow_reason="fixture",
        )
        assert self._category_key(amber) < self._category_key(green)

    def test_category_pci_pii_ranks_red(self):
        """PII findings with a PCI (cardholder PAN) rule_id rank as RED.

        Non-PCI PII (e.g. names, BSN, IBAN) ranks AMBER alongside infrastructure.
        """
        pci = _finding(category=Category.PII, file_path="a.py", rule_id="credit_card")
        infra = _finding(category=Category.INFRASTRUCTURE, file_path="b.py", rule_id="y")
        assert self._category_key(pci) < self._category_key(infra)

    def test_category_non_pci_pii_ranks_amber(self):
        """Non-PCI PII (BSN/SSN/email/name) ranks at AMBER, not RED."""
        pii = _finding(category=Category.PII, file_path="a.py", rule_id="bsn")
        infra = _finding(category=Category.INFRASTRUCTURE, file_path="b.py", rule_id="y")
        # Same rank → secondary tiebreaker decides
        assert self._category_key(pii)[0] == self._category_key(infra)[0]

    # --- Trust ordering: CONFIRMED < REVIEW < LOW < SUPPRESSED < None ---
    def test_trust_confirmed_before_review(self):
        confirmed = _finding(trust_level=TrustLevel.CONFIRMED, file_path="a.py", rule_id="x")
        review = _finding(trust_level=TrustLevel.REVIEW, file_path="b.py", rule_id="y")
        assert self._trust_key(confirmed) < self._trust_key(review)

    def test_trust_review_before_low(self):
        review = _finding(trust_level=TrustLevel.REVIEW, file_path="a.py", rule_id="x")
        low = _finding(trust_level=TrustLevel.LOW, file_path="b.py", rule_id="y")
        assert self._trust_key(review) < self._trust_key(low)

    def test_trust_none_last_in_asc(self):
        low = _finding(trust_level=TrustLevel.LOW, file_path="a.py", rule_id="x")
        none_trust = _finding(trust_level=None, file_path="b.py", rule_id="y")
        assert self._trust_key(low) < self._trust_key(none_trust)

    # --- Rule: lexicographic on rule_id ---
    def test_rule_lexicographic_order(self):
        a = _finding(rule_id="aaa-rule", file_path="a.py")
        z = _finding(rule_id="zzz-rule", file_path="b.py")
        assert self._rule_key(a) < self._rule_key(z)

    # --- File: file_path then line_number ---
    def test_file_sorts_by_path_then_line(self):
        f1 = _finding(file_path="aaa.py", line_number=1, rule_id="r")
        f2 = _finding(file_path="aaa.py", line_number=99, rule_id="r")
        assert self._file_key(f1) < self._file_key(f2)

    def test_file_sorts_by_path_before_line(self):
        f1 = _finding(file_path="aaa.py", line_number=99, rule_id="r")
        f2 = _finding(file_path="zzz.py", line_number=1, rule_id="r")
        assert self._file_key(f1) < self._file_key(f2)

    # --- Confidence: numeric ascending ---
    def test_confidence_numeric_order(self):
        low = _finding(confidence=0.50, file_path="a.py", rule_id="r")
        high = _finding(confidence=0.95, file_path="b.py", rule_id="r")
        assert self._confidence_key(low) < self._confidence_key(high)

    # --- Match: case-insensitive ---
    def test_match_case_insensitive(self):
        upper = _finding(match="ZZZZ_TOKEN", file_path="a.py", rule_id="r")
        lower = _finding(match="aaaa_token", file_path="b.py", rule_id="r")
        assert self._match_key(lower) < self._match_key(upper)

    def test_match_same_case_insensitive_value_equal(self):
        a = _finding(match="Token123", file_path="a.py", rule_id="r")
        b = _finding(match="TOKEN123", file_path="b.py", rule_id="r")
        # Lower-cased primary key is equal; secondary (file_path) breaks tie.
        assert self._match_key(a)[0] == self._match_key(b)[0]


# ---------------------------------------------------------------------------
# 6.2 — Unit tests for _recompute_display_order
# ---------------------------------------------------------------------------


class TestRecomputeDisplayOrder:
    """_recompute_display_order produces the correct index permutation per column."""

    def _screen(self, findings: list[Finding]) -> ResultsScreen:
        """Build a ResultsScreen without a running Textual app."""
        cfg = ZeppelinConfig()
        result = _result(findings)
        return ResultsScreen(Path("/tmp/fake"), cfg, result)

    def test_default_sort_is_category_ascending(self):
        # The new default sort is Category ascending — matches the prior
        # implicit order (RED → AMBER → GREEN by category rank, file,
        # rule) and is rendered with a visible ▲ from first paint.
        f1 = _finding(category=Category.SECRET, file_path="a.py", rule_id="r1")
        f2 = _finding(category=Category.SECRET, file_path="b.py", rule_id="r2")
        s = self._screen([f1, f2])
        assert s._sort_column == "category"
        assert s._sort_direction == "asc"
        # Display order is the canonical Category-asc order; with two
        # SECRET findings only the secondary tiebreaker (file, rule)
        # decides — and those are already monotonic in input.
        assert s._display_order == list(range(len(s._sorted_findings)))

    def test_category_asc_order_red_amber_green(self):
        red = _finding(category=Category.SECRET, file_path="z.py", rule_id="r1")
        amber = _finding(category=Category.INFRASTRUCTURE, file_path="a.py", rule_id="r2")
        s = self._screen([amber, red])  # amber first in input

        s._sort_column = "category"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        cats = [f.category for f in ordered]
        assert cats.index(Category.SECRET) < cats.index(Category.INFRASTRUCTURE)

    def test_category_desc_order_reverses(self):
        red = _finding(category=Category.SECRET, file_path="a.py", rule_id="r1")
        amber = _finding(category=Category.INFRASTRUCTURE, file_path="b.py", rule_id="r2")
        s = self._screen([red, amber])

        s._sort_column = "category"
        s._sort_direction = "desc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        cats = [f.category for f in ordered]
        assert cats.index(Category.INFRASTRUCTURE) < cats.index(Category.SECRET)

    def test_confidence_asc_low_to_high(self):
        low = _finding(confidence=0.30, file_path="a.py", rule_id="r1")
        high = _finding(confidence=0.95, file_path="b.py", rule_id="r2")
        s = self._screen([high, low])

        s._sort_column = "confidence"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        assert ordered[0].confidence < ordered[1].confidence

    def test_confidence_desc_high_to_low(self):
        low = _finding(confidence=0.30, file_path="a.py", rule_id="r1")
        high = _finding(confidence=0.95, file_path="b.py", rule_id="r2")
        s = self._screen([low, high])

        s._sort_column = "confidence"
        s._sort_direction = "desc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        assert ordered[0].confidence > ordered[1].confidence

    def test_rule_asc_lexicographic(self):
        fa = _finding(rule_id="aaa-rule", file_path="a.py")
        fz = _finding(rule_id="zzz-rule", file_path="b.py")
        s = self._screen([fz, fa])

        s._sort_column = "rule"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        assert ordered[0].rule_id == "aaa-rule"

    def test_file_asc_by_path_then_line(self):
        f1 = _finding(file_path="same.py", line_number=1, rule_id="r")
        f2 = _finding(file_path="same.py", line_number=99, rule_id="r")
        s = self._screen([f2, f1])

        s._sort_column = "file"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        assert ordered[0].line_number == 1

    def test_trust_asc_confirmed_first_none_last(self):
        confirmed = _finding(trust_level=TrustLevel.CONFIRMED, file_path="a.py", rule_id="r1")
        none_trust = _finding(trust_level=None, file_path="b.py", rule_id="r2")
        low = _finding(trust_level=TrustLevel.LOW, file_path="c.py", rule_id="r3")
        s = self._screen([none_trust, low, confirmed])

        s._sort_column = "trust"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        tl = [f.trust_level for f in ordered]
        assert tl[0] == TrustLevel.CONFIRMED
        assert tl[-1] is None

    def test_match_asc_case_insensitive(self):
        upper = _finding(match="ZZZ_TOKEN", file_path="a.py", rule_id="r1")
        lower = _finding(match="aaa_token", file_path="b.py", rule_id="r2")
        s = self._screen([upper, lower])

        s._sort_column = "match"
        s._sort_direction = "asc"
        s._recompute_display_order()

        ordered = [s._sorted_findings[i] for i in s._display_order]
        assert ordered[0].match.lower() < ordered[1].match.lower()


# ---------------------------------------------------------------------------
# Integration test helpers
# ---------------------------------------------------------------------------


def _active_binding_descriptions(screen) -> set[str]:
    """Collect all binding descriptions that are currently shown."""
    return {ab.binding.description for ab in screen.active_bindings.values() if ab.binding.show}


# ---------------------------------------------------------------------------
# 6.3 — Enter sort mode: footer flips
# ---------------------------------------------------------------------------


class TestEnterExitSortMode:
    """Pressing s enters sort mode; s/Esc exits; footer labels flip."""

    def test_pressing_s_enters_sort_mode(self):
        findings = [_finding(rule_id="r1"), _finding(rule_id="r2")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert not screen._sort_mode

                await pilot.press("s")
                await pilot.pause()

                assert screen._sort_mode

        _run(_test())

    def test_sort_mode_hides_normal_bindings(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()

                screen = app.screen
                descs = _active_binding_descriptions(screen)
                # Normal mode bindings must be hidden
                for hidden in ("Inspect", "Select", "Allow-list", "Re-scan", "Menu"):
                    assert hidden not in descs, f"'{hidden}' should be hidden in sort mode"

        _run(_test())

    def test_sort_mode_shows_sort_bindings(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()

                screen = app.screen
                descs = _active_binding_descriptions(screen)
                # Sort-mode specific bindings must appear
                assert "Next column" in descs or "Prev column" in descs or "Flip" in descs

        _run(_test())

    def test_pressing_s_again_exits_sort_mode(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                assert app.screen._sort_mode

                await pilot.press("s")
                await pilot.pause()
                assert not app.screen._sort_mode

        _run(_test())

    def test_normal_bindings_restored_after_exit(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()

                screen = app.screen
                descs = _active_binding_descriptions(screen)
                assert "Sort" in descs

        _run(_test())


# ---------------------------------------------------------------------------
# 6.4 — Column cycling with Right/Left
# ---------------------------------------------------------------------------


class TestColumnCycling:
    """Right/Left move the selection cursor; the active sort only
    changes when the user presses Space."""

    def test_right_moves_selection_not_active_sort(self):
        findings = [_finding(rule_id="r1"), _finding(rule_id="r2")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Default active sort is Category asc; selection seeds
                # at "category" on entering sort mode.
                assert screen._sort_column == "category"

                await pilot.press("s")
                await pilot.pause()
                assert screen._sort_selection == "category"

                await pilot.press("right")
                await pilot.pause()
                # Selection moved; active sort unchanged.
                assert screen._sort_selection == "rule"
                assert screen._sort_column == "category"

                await pilot.press("right")
                await pilot.pause()
                assert screen._sort_selection == "file"
                assert screen._sort_column == "category"

        _run(_test())

    def test_right_cycles_all_six_columns(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)
        cols = ResultsScreen._SORTABLE_COLUMNS  # category, rule, file, trust, confidence, match

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                # Selection starts at the active sort (category). Six
                # right-presses must walk through rule → match and wrap
                # back to category.
                expected_walk = [*cols[1:], cols[0]]
                for expected in expected_walk:
                    await pilot.press("right")
                    await pilot.pause()
                    assert screen._sort_selection == expected
                # Active sort never changed during cursor movement.
                assert screen._sort_column == "category"

        _run(_test())

    def test_right_wraps_from_match_to_category(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                # Walk selection cursor to "match" (5 rights from
                # "category").
                for _ in range(5):
                    await pilot.press("right")
                    await pilot.pause()
                assert screen._sort_selection == "match"
                # One more right wraps back to category.
                await pilot.press("right")
                await pilot.pause()
                assert screen._sort_selection == "category"

        _run(_test())

    def test_left_wraps_from_category_to_match(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                # Selection is on "category" (active sort). Left wraps
                # backwards to "match".
                await pilot.press("left")
                await pilot.pause()
                assert screen._sort_selection == "match"
                assert screen._sort_column == "category"

        _run(_test())

    def test_left_steps_selection_backward(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection: category → rule
                await pilot.pause()
                await pilot.press("left")  # selection: rule → category
                await pilot.pause()
                assert screen._sort_selection == "category"

        _run(_test())

    def test_space_after_arrow_movement_applies_selection(self):
        # Right twice (selection: category → rule → file), then Space
        # commits "file" ascending as the active sort.
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")
                await pilot.pause()
                await pilot.press("right")
                await pilot.pause()
                assert screen._sort_selection == "file"
                assert screen._sort_column == "category"  # not yet applied

                await pilot.press("space")
                await pilot.pause()
                assert screen._sort_column == "file"
                assert screen._sort_direction == "asc"

        _run(_test())

    def test_arrow_movement_alone_does_not_change_active_sort(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                # Walk the cursor through every column without pressing Space
                for _ in range(len(ResultsScreen._SORTABLE_COLUMNS)):
                    await pilot.press("right")
                    await pilot.pause()
                # Active sort is unchanged from the screen default.
                assert screen._sort_column == "category"
                assert screen._sort_direction == "asc"

        _run(_test())

    def test_header_arrow_does_not_move_until_space(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()

                # Move selection cursor to "rule" — arrow stays on category
                await pilot.press("right")
                await pilot.pause()
                headers = _column_headers(screen)
                assert "\u25b2" in headers.get("category", "")
                assert "\u25b2" not in headers.get("rule", "")

                # Space applies → arrow now on rule, gone from category
                await pilot.press("space")
                await pilot.pause()
                headers = _column_headers(screen)
                assert "\u25b2" not in headers.get("category", "")
                assert "\u25b2" in headers.get("rule", "")

        _run(_test())


# ---------------------------------------------------------------------------
# 6.5 — Space flips sort direction
# ---------------------------------------------------------------------------


class TestDirectionFlip:
    """Space applies the selection: flips direction when on the active
    sort column, sets a new column ascending otherwise."""

    def test_space_on_active_column_flips_asc_to_desc(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Active is Category asc by default, selection seeds at
                # category — Space flips direction.
                await pilot.press("s")
                await pilot.pause()
                assert screen._sort_direction == "asc"
                await pilot.press("space")
                await pilot.pause()
                assert screen._sort_column == "category"
                assert screen._sort_direction == "desc"

        _run(_test())

    def test_space_on_active_column_flips_desc_to_asc(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # asc → desc
                await pilot.pause()
                await pilot.press("space")  # desc → asc
                await pilot.pause()
                assert screen._sort_direction == "asc"

        _run(_test())

    def test_space_on_different_column_sets_ascending(self):
        # Selection moves to "rule" but Space should commit "rule" asc,
        # not flip direction (since selection differs from active).
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Pre-flip the active sort to desc so we can verify
                # Space does NOT inherit the prior direction.
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # category asc → desc
                await pilot.pause()
                assert screen._sort_direction == "desc"

                await pilot.press("right")  # selection: category → rule
                await pilot.pause()
                await pilot.press("space")  # apply: rule ascending
                await pilot.pause()
                assert screen._sort_column == "rule"
                assert screen._sort_direction == "asc"

        _run(_test())

    def test_space_updates_header_arrow_to_down(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # category asc → desc
                await pilot.pause()
                headers = _column_headers(app.screen)
                assert "\u25bc" in headers.get("category", ""), (
                    "category header should show ▼ after Space flip"
                )

        _run(_test())

    def test_space_outside_sort_mode_toggles_selection(self):
        findings = [_finding(rule_id="r1"), _finding(rule_id="r2")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert not screen._sort_mode
                # Space in normal mode selects the current row, not
                # apply a sort change.
                col_before = screen._sort_column
                dir_before = screen._sort_direction
                await pilot.press("space")
                await pilot.pause()
                # _selected_rows must be non-empty — selection happened
                assert len(screen._selected_rows) == 1
                # Active sort must not have changed
                assert screen._sort_column == col_before
                assert screen._sort_direction == dir_before

        _run(_test())


# ---------------------------------------------------------------------------
# 6.6 — Moving to a new column resets direction (no per-column memory)
# ---------------------------------------------------------------------------


class TestNoDirectionMemory:
    """When the user applies a different column via Space, direction
    always resets to asc — no per-column direction memory."""

    def test_direction_resets_when_applying_new_column(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # category asc → desc
                await pilot.pause()
                assert screen._sort_direction == "desc"
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule
                await pilot.pause()
                assert screen._sort_column == "rule"
                assert screen._sort_direction == "asc"

        _run(_test())

    def test_revisiting_column_via_space_does_not_remember_direction(self):
        """Apply category desc, jump to rule, then come back to category
        and apply: must start asc, not the previous desc."""
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # category asc → desc
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()
                assert screen._sort_direction == "asc"

                await pilot.press("left")  # selection → category
                await pilot.pause()
                await pilot.press("space")  # apply category (different from rule)
                await pilot.pause()
                assert screen._sort_column == "category"
                assert screen._sort_direction == "asc"  # NOT remembered desc

        _run(_test())


# ---------------------------------------------------------------------------
# 6.7 — Cursor stays at display-row position across sort changes
# ---------------------------------------------------------------------------


class TestCursorStaysPut:
    """After a sort change the cursor remains at the same display-row index."""

    def test_cursor_row_unchanged_after_column_switch(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"rule-{i:02d}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Move cursor to row 3
                table.move_cursor(row=3)
                await pilot.pause()
                assert table.cursor_row == 3

                # Enter sort mode and apply a different column.
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule
                await pilot.pause()

                # Cursor must still be on row 3
                assert table.cursor_row == 3

        _run(_test())

    def test_cursor_row_unchanged_after_direction_flip(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"rule-{i:02d}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=2)
                await pilot.pause()

                await pilot.press("s")
                await pilot.pause()
                # Active sort is already category asc; Space flips it.
                await pilot.press("space")
                await pilot.pause()

                assert table.cursor_row == 2

        _run(_test())

    def test_finding_under_cursor_changes_after_sort(self):
        # Create findings with distinct rule_ids so we can distinguish them.
        red = _finding(
            rule_id="zzz-secret",
            category=Category.SECRET,
            file_path="a.py",
            line_number=1,
        )
        amber = _finding(
            rule_id="aaa-infra",
            category=Category.INFRASTRUCTURE,
            file_path="b.py",
            line_number=2,
        )
        app = _make_results_app([red, amber])

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Default sort: RED first → zzz-secret is at display row 0
                # After rule-asc sort: aaa-infra < zzz-secret → aaa-infra at display row 0
                initial_first_rule = screen._sorted_findings[screen._display_order[0]].rule_id

                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()

                new_first_rule = screen._sorted_findings[screen._display_order[0]].rule_id
                assert new_first_rule != initial_first_rule, (
                    "After sort by rule asc, the finding at display row 0 should change"
                )
                assert new_first_rule == "aaa-infra", "aaa-infra should be first under rule-asc"

        _run(_test())


# ---------------------------------------------------------------------------
# 6.8 — Selection persists across sort changes
# ---------------------------------------------------------------------------


class TestSelectionPersistsAcrossSort:
    """_selected_rows (indexed by original index) survives sort reordering."""

    def test_selected_finding_shows_star_at_new_display_row(self):
        from textual.widgets import DataTable

        red = _finding(
            rule_id="zzz-secret",
            category=Category.SECRET,
            file_path="a.py",
            line_number=1,
            match="t0k3n_aaa",
        )
        amber = _finding(
            rule_id="aaa-infra",
            category=Category.INFRASTRUCTURE,
            file_path="b.py",
            line_number=2,
            match="t0k3n_bbb",
        )
        app = _make_results_app([red, amber])

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#results-table", DataTable)

                # Select the first visible row (red, zzz-secret) using Space
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_rows) == 1
                selected_orig_idx = next(iter(screen._selected_rows))
                selected_rule = screen._sorted_findings[selected_orig_idx].rule_id

                # Sort by rule ascending — zzz-secret moves to row 1
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                # The selected finding must still be in _selected_rows
                assert selected_orig_idx in screen._selected_rows

                # Find which display row it's now on and verify the * marker
                for disp_row, (orig_idx, _) in enumerate(screen._visible_findings()):
                    if orig_idx == selected_orig_idx:
                        sel_cell = table.get_cell(str(orig_idx), "sel")
                        assert "*" in str(sel_cell), (
                            f"Finding {selected_rule} should show * at row {disp_row}"
                        )
                        break
                else:
                    pytest.fail("Selected finding not found in visible findings")

        _run(_test())


# ---------------------------------------------------------------------------
# 6.9 — Unmasked finding stays unmasked after sort
# ---------------------------------------------------------------------------


class TestUnmaskedPersistsAcrossSort:
    """_unmasked_rows (indexed by original index) survives sort reordering."""

    def test_unmasked_match_visible_at_new_display_row(self):
        from textual.widgets import DataTable

        red = _finding(
            rule_id="zzz-secret",
            category=Category.SECRET,
            file_path="a.py",
            line_number=1,
            match="cl34r_t3xt_s3cr3t",
        )
        amber = _finding(
            rule_id="aaa-infra",
            category=Category.INFRASTRUCTURE,
            file_path="b.py",
            line_number=2,
            match="cl34r_t3xt_infra",
        )
        app = _make_results_app([red, amber])

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#results-table", DataTable)

                # Unmask the first row (zzz-secret)
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == "cl34r_t3xt_s3cr3t"

                # Sort by rule ascending — zzz-secret moves to row 1
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()

                # After sort, find which row has zzz-secret and check its match cell
                for orig_idx, finding in screen._visible_findings():
                    if finding.rule_id == "zzz-secret":
                        match_cell = str(table.get_cell(str(orig_idx), "match"))
                        assert match_cell == "cl34r_t3xt_s3cr3t", (
                            "Unmasked match must remain visible after sort"
                        )
                        break
                else:
                    pytest.fail("zzz-secret not found in visible findings after sort")

        _run(_test())


# ---------------------------------------------------------------------------
# 6.10 — Navigation keys are suppressed in sort mode
# ---------------------------------------------------------------------------


class TestNavKeysIgnoredInSortMode:
    """Up/Down/j/k do not move the cursor or change sort while in sort mode."""

    def test_j_does_not_move_cursor_in_sort_mode(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"r{i}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=3)
                await pilot.pause()

                await pilot.press("s")  # enter sort mode
                await pilot.pause()
                await pilot.press("j")
                await pilot.pause()

                assert table.cursor_row == 3, "j must not move cursor in sort mode"

        _run(_test())

    def test_k_does_not_move_cursor_in_sort_mode(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"r{i}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=3)
                await pilot.pause()

                await pilot.press("s")  # enter sort mode
                await pilot.pause()
                await pilot.press("k")
                await pilot.pause()

                assert table.cursor_row == 3, "k must not move cursor in sort mode"

        _run(_test())

    def test_up_does_not_move_cursor_in_sort_mode(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"r{i}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=3)
                await pilot.pause()

                await pilot.press("s")
                await pilot.pause()
                await pilot.press("up")
                await pilot.pause()

                assert table.cursor_row == 3, "up must not move cursor in sort mode"

        _run(_test())

    def test_down_does_not_move_cursor_in_sort_mode(self):
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"r{i}", line_number=i + 1) for i in range(10)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=3)
                await pilot.pause()

                await pilot.press("s")
                await pilot.pause()
                await pilot.press("down")
                await pilot.pause()

                assert table.cursor_row == 3, "down must not move cursor in sort mode"

        _run(_test())

    def test_nav_keys_do_not_change_sort_column_or_selection(self):
        findings = [_finding(rule_id=f"r{i}", line_number=i + 1) for i in range(5)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection: category → rule
                await pilot.pause()
                col_before = screen._sort_column
                sel_before = screen._sort_selection

                for key in ("j", "k", "up", "down"):
                    await pilot.press(key)
                    await pilot.pause()

                assert screen._sort_column == col_before, (
                    "Active sort column must not change on nav keys in sort mode"
                )
                assert screen._sort_selection == sel_before, (
                    "Selection cursor must not move on nav keys in sort mode"
                )

        _run(_test())


# ---------------------------------------------------------------------------
# 6.11 — q swallows once in sort mode
# ---------------------------------------------------------------------------


class TestQSwallowsOnceInSortMode:
    """q exits sort mode on first press; on second press it quits."""

    def test_q_in_sort_mode_exits_sort_not_app(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                assert app.screen._sort_mode

                await pilot.press("q")
                await pilot.pause()

                # Sort mode must be off; app must still be running
                assert not app.screen._sort_mode
                assert app.is_running is not False  # app is still alive

        _run(_test())

    def test_screen_still_displayed_after_q_in_sort_mode(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("q")
                await pilot.pause()

                # Should still be on the ResultsScreen
                assert isinstance(app.screen, ResultsScreen)

        _run(_test())


# ---------------------------------------------------------------------------
# 6.12 — Esc exits sort mode without leaving the screen
# ---------------------------------------------------------------------------


class TestEscExitsSortMode:
    """Esc in sort mode exits sort mode; the results screen remains."""

    def test_esc_exits_sort_mode(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                assert app.screen._sort_mode

                await pilot.press("escape")
                await pilot.pause()

                assert not app.screen._sort_mode

        _run(_test())

    def test_esc_does_not_leave_results_screen(self):
        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("escape")
                await pilot.pause()

                # Must still be on ResultsScreen, not pushed back to menu
                assert isinstance(app.screen, ResultsScreen)

        _run(_test())

    def test_sort_preserved_after_esc(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                # Active is already category asc; Space flips to desc.
                await pilot.press("space")
                await pilot.pause()
                await pilot.press("escape")  # exit sort mode
                await pilot.pause()

                screen = app.screen
                assert screen._sort_column == "category"
                assert screen._sort_direction == "desc"

        _run(_test())


# ---------------------------------------------------------------------------
# 6.13 — Hide-allowed toggle preserves active sort
# ---------------------------------------------------------------------------


class TestHideAllowedPreservesSort:
    """Toggling h preserves the active sort column/direction."""

    def test_sort_preserved_after_h_toggle(self):
        findings = [
            _finding(rule_id="active-rule", confidence=0.80, file_path="a.py"),
            _finding(
                rule_id="allowed-rule",
                confidence=0.90,
                file_path="b.py",
                allowed=True,
                allow_reason="fixture",
            ),
        ]
        app = _make_results_app(findings, hide_allowed=False)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Sort by confidence descending
                await pilot.press("s")
                await pilot.pause()
                # Walk selection cursor to "confidence" (4 right presses
                # from "category": → rule → file → trust → confidence)
                for _ in range(4):
                    await pilot.press("right")
                    await pilot.pause()
                assert screen._sort_selection == "confidence"
                await pilot.press("space")  # apply confidence asc
                await pilot.pause()
                await pilot.press("space")  # flip on active → desc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"

                # Toggle hide-allowed
                await pilot.press("h")
                await pilot.pause()

                # Sort state must be unchanged
                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"

                # Header arrow must still be ▼
                headers = _column_headers(screen)
                assert "\u25bc" in headers.get("confidence", ""), (
                    "Confidence header should still show ▼ after h toggle"
                )

        _run(_test())

    def test_allowed_findings_hidden_while_sort_active(self, tmp_path):
        """After in-memory allow-list, toggling _hide_allowed hides the row; sort stays."""
        from textual.widgets import DataTable

        f1 = _finding(rule_id="active-rule", file_path="a.py", line_number=1)
        f2 = _finding(rule_id="bsn", match="123456782", file_path="b.py", line_number=2)
        app = _make_results_app([f1, f2], hide_allowed=False, scan_path=tmp_path)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#results-table", DataTable)

                # Sort by rule ascending before doing anything
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert screen._sort_column == "rule"
                rows_before = table.row_count  # 2 findings visible

                # Allow-list f2 via in-memory re-resolve
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                screen._refresh_after_allowlist_write()
                await pilot.pause()

                # Now f2 is allowed but still shown (_hide_allowed=False)
                assert table.row_count == rows_before  # both still shown

                # Toggle hide-allowed: f2 (allowed) should disappear
                await pilot.press("h")
                await pilot.pause()

                assert table.row_count < rows_before, (
                    "Allowed finding must disappear after h toggle"
                )
                # Sort state must be preserved
                assert screen._sort_column == "rule"

        _run(_test())


class TestTrustFilterPreservesSort:
    """Trust-facet toggles (1/2/3 and the l alias) preserve the active sort;
    the four bindings are normal-mode-only and inert while sort mode is
    active, and return the instant sort mode exits."""

    def test_sort_preserved_after_l_toggle(self):
        findings = [
            _finding(
                rule_id="confirmed-rule",
                confidence=0.95,
                file_path="a.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="low-rule",
                confidence=0.30,
                file_path="b.py",
                trust_level=TrustLevel.LOW,
            ),
        ]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Sort by confidence descending via the explicit-confirm flow.
                await pilot.press("s")
                await pilot.pause()
                for _ in range(4):
                    await pilot.press("right")
                    await pilot.pause()
                assert screen._sort_selection == "confidence"
                await pilot.press("space")  # apply confidence asc
                await pilot.pause()
                await pilot.press("space")  # flip on active → desc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"

                # Toggle the LOW facet via its l alias.
                await pilot.press("l")
                await pilot.pause()

                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"
                headers = _column_headers(screen)
                assert "▼" in headers.get("confidence", ""), (
                    "Confidence header should still show ▼ after l toggle"
                )

        _run(_test())

    def test_l_in_sort_mode_is_a_noop(self):
        """Regression: the LOW-facet toggle (l, and its 3 counterpart) must be
        filtered off in sort mode. Migrated from the deleted
        ``_hide_low_trust`` boolean / ``toggle_hide_low_trust*`` actions to
        ``_visible_trust`` / ``toggle_trust_low``."""
        findings = [
            _finding(
                rule_id="confirmed-rule",
                file_path="a.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="low-rule",
                file_path="b.py",
                trust_level=TrustLevel.LOW,
            ),
        ]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                await pilot.press("s")
                await pilot.pause()
                assert screen._sort_mode

                # The trust-filter actions carry static labels and have no
                # check_action branch of their own; _NORMAL_MODE_ONLY is
                # what filters them off while sort mode is active.
                assert screen.check_action("toggle_trust_low", ()) is False

                visible_before = set(screen._visible_trust)
                await pilot.press("l")
                await pilot.pause()

                # State must not have flipped.
                assert screen._visible_trust == visible_before
                assert screen._sort_mode

                # Its 3 counterpart is equally inert.
                await pilot.press("3")
                await pilot.pause()
                assert screen._visible_trust == visible_before
                assert screen._sort_mode

        _run(_test())

    # ---- 7.1: 1/2/3 (and l) are filtered off in sort mode ----

    def test_1_2_3_are_hidden_and_inert_in_sort_mode(self):
        """1/2/3 are absent from the footer and do not toggle any facet while
        sort mode is active; they return when sort mode exits."""
        findings = [
            _finding(
                rule_id="confirmed-rule",
                file_path="a.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="review-rule",
                confidence=0.7,
                file_path="b.py",
                trust_level=TrustLevel.REVIEW,
            ),
            _finding(
                rule_id="low-rule",
                file_path="c.py",
                trust_level=TrustLevel.LOW,
            ),
        ]
        app = _make_results_app(findings)
        action_for_key = {
            "1": "toggle_trust_confirmed",
            "2": "toggle_trust_review",
            "3": "toggle_trust_low",
        }

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                await pilot.press("s")
                await pilot.pause()
                assert screen._sort_mode

                descs = _active_binding_descriptions(screen)
                for label in ("CONFIRMED", "REVIEW", "LOW"):
                    assert label not in descs

                visible_before = set(screen._visible_trust)
                for key, action in action_for_key.items():
                    assert screen.check_action(action, ()) is False
                    await pilot.press(key)
                    await pilot.pause()
                    assert screen._visible_trust == visible_before

        _run(_test())

    def test_facet_bindings_return_when_sort_mode_exits(self):
        """After exiting sort mode with Esc, the footer shows the facet
        labels again and pressing 3 toggles the LOW facet."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.LOW)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                await pilot.press("s")
                await pilot.pause()
                assert screen._sort_mode

                await pilot.press("escape")
                await pilot.pause()
                assert not screen._sort_mode

                descs = _active_binding_descriptions(screen)
                for label in ("CONFIRMED", "REVIEW", "LOW"):
                    assert label in descs

                assert TrustLevel.LOW in screen._visible_trust
                await pilot.press("3")
                await pilot.pause()
                assert TrustLevel.LOW not in screen._visible_trust

        _run(_test())

    # ---- 7.2: toggling a facet outside sort mode preserves the active sort ----

    def test_toggling_facet_preserves_active_sort(self):
        """A non-default sort (Confidence descending) survives a facet toggle
        outside sort mode — column, direction, header arrow, and the
        remaining rows' relative order are all unchanged."""
        findings = [
            _finding(
                rule_id="z-rule",
                confidence=0.95,
                file_path="a.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="m-rule",
                confidence=0.60,
                file_path="b.py",
                trust_level=TrustLevel.REVIEW,
            ),
            _finding(
                rule_id="a-rule",
                confidence=0.30,
                file_path="c.py",
                trust_level=TrustLevel.LOW,
            ),
        ]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Activate Confidence-descending via the sort-mode flow.
                await pilot.press("s")
                await pilot.pause()
                for _ in range(4):
                    await pilot.press("right")
                    await pilot.pause()
                assert screen._sort_selection == "confidence"
                await pilot.press("space")  # apply asc
                await pilot.pause()
                await pilot.press("space")  # flip to desc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"

                rows_before = [screen._sorted_findings[i].rule_id for i in screen._display_order]

                await pilot.press("2")  # hide REVIEW
                await pilot.pause()

                assert screen._sort_column == "confidence"
                assert screen._sort_direction == "desc"
                headers = _column_headers(screen)
                assert "▼" in headers.get("confidence", "")

                # The remaining rows (z-rule, a-rule) keep their relative order.
                remaining = [
                    screen._sorted_findings[i].rule_id for i, _ in screen._visible_findings()
                ]
                assert remaining == [r for r in rows_before if r != "m-rule"]

        _run(_test())

    # ---- 7.3: sorting while a facet is hidden re-sorts only visible rows ----

    def test_sorting_while_facet_hidden_reorders_only_visible_rows(self):
        """With the LOW facet hidden, changing the sort column re-sorts the
        visible rows and the hidden LOW row stays hidden."""
        findings = [
            _finding(
                rule_id="conf-b",
                confidence=0.50,
                file_path="b.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="conf-a",
                confidence=0.90,
                file_path="a.py",
                trust_level=TrustLevel.CONFIRMED,
            ),
            _finding(
                rule_id="low-c",
                confidence=0.20,
                file_path="c.py",
                trust_level=TrustLevel.LOW,
            ),
        ]
        app = _make_results_app(findings)

        async def _test():
            from textual.widgets import DataTable

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                await pilot.press("3")  # hide LOW
                await pilot.pause()
                table = screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                # Change sort column to Confidence ascending via sort mode.
                await pilot.press("s")
                await pilot.pause()
                for _ in range(4):
                    await pilot.press("right")
                    await pilot.pause()
                assert screen._sort_selection == "confidence"
                await pilot.press("space")  # apply asc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert table.row_count == 2
                visible_rule_ids = [f.rule_id for _, f in screen._visible_findings()]
                assert visible_rule_ids == ["conf-b", "conf-a"]
                assert TrustLevel.LOW not in screen._visible_trust

        _run(_test())


# ---------------------------------------------------------------------------
# 6.14 — Sort persists across rescan (via restore_view_state)
# ---------------------------------------------------------------------------


class TestSortPersistsAcrossRescan:
    """restore_view_state carries sort_column/sort_direction to the rebuilt screen."""

    def test_restore_view_state_with_sort_column_applies_sort(self):
        """Constructing ResultsScreen with sort_column in restore_view_state pre-sorts."""
        findings = [
            _finding(rule_id="zzz-rule", confidence=0.30, file_path="a.py"),
            _finding(rule_id="aaa-rule", confidence=0.90, file_path="b.py"),
        ]
        cfg = ZeppelinConfig()
        result = _result(findings)
        restore = {"sort_column": "confidence", "sort_direction": "asc", "cursor_row": 0}

        screen = ResultsScreen(Path("/tmp/fake"), cfg, result, restore_view_state=restore)

        assert screen._sort_column == "confidence"
        assert screen._sort_direction == "asc"
        # Display order should be low-confidence first
        ordered = [screen._sorted_findings[i] for i in screen._display_order]
        assert ordered[0].confidence <= ordered[-1].confidence

    def test_restore_view_state_desc_applied_correctly(self):
        findings = [
            _finding(rule_id="aaa-rule", confidence=0.90, file_path="a.py"),
            _finding(rule_id="zzz-rule", confidence=0.30, file_path="b.py"),
        ]
        cfg = ZeppelinConfig()
        result = _result(findings)
        restore = {"sort_column": "confidence", "sort_direction": "desc", "cursor_row": 0}

        screen = ResultsScreen(Path("/tmp/fake"), cfg, result, restore_view_state=restore)

        ordered = [screen._sorted_findings[i] for i in screen._display_order]
        assert ordered[0].confidence >= ordered[-1].confidence

    def test_restore_view_state_invalid_column_falls_back_to_default(self):
        """An unknown sort_column (or legacy None) in restore_view_state
        must be ignored silently and fall back to the default (Category
        ascending)."""
        findings = [_finding(rule_id="r1")]
        cfg = ZeppelinConfig()
        result = _result(findings)
        restore = {"sort_column": "not_a_real_column", "sort_direction": "asc"}

        screen = ResultsScreen(Path("/tmp/fake"), cfg, result, restore_view_state=restore)

        # Bad column rejected → fall back to the default Category asc
        assert screen._sort_column == "category"
        assert screen._sort_direction == "asc"

    def test_restore_view_state_legacy_none_falls_back_to_default(self):
        """A legacy `sort_column = None` (from sessions before the new
        default-visible behaviour) must restore as Category asc."""
        findings = [_finding(rule_id="r1")]
        cfg = ZeppelinConfig()
        result = _result(findings)
        restore = {"sort_column": None, "sort_direction": "asc"}

        screen = ResultsScreen(Path("/tmp/fake"), cfg, result, restore_view_state=restore)

        assert screen._sort_column == "category"
        assert screen._sort_direction == "asc"

    def test_action_rescan_includes_sort_in_view_state(self):
        """action_rescan captures sort_column/sort_direction in restore_view_state."""
        from unittest.mock import patch

        findings = [_finding(rule_id="r1")]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Set a sort state directly
                screen._sort_column = "rule"
                screen._sort_direction = "desc"

                # Capture what view state gets passed to ScanningScreen
                captured = {}

                def _fake_push(scanning_screen):
                    # Extract the restore_view_state from the ScanningScreen
                    rvs = getattr(scanning_screen, "_restore_view_state", None)
                    if rvs:
                        captured.update(rvs)

                with (
                    patch.object(app, "pop_screen"),
                    patch.object(app, "push_screen", side_effect=_fake_push),
                ):
                    screen.action_rescan()

                assert captured.get("sort_column") == "rule"
                assert captured.get("sort_direction") == "desc"

        _run(_test())


# ---------------------------------------------------------------------------
# 6.15 — Empty table hides Sort binding and s does not enter sort mode
# ---------------------------------------------------------------------------


class TestEmptyTableSort:
    """When visible findings is empty, Sort is hidden and s is a no-op."""

    def test_sort_binding_hidden_when_no_findings(self):
        app = _make_results_app([])  # empty result

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # enter_sort_mode must be filtered off for empty table
                assert screen.check_action("enter_sort_mode", ()) is False

        _run(_test())

    def test_sort_binding_not_in_footer_when_empty(self):
        app = _make_results_app([])

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                descs = _active_binding_descriptions(app.screen)
                assert "Sort" not in descs

        _run(_test())

    def test_s_does_not_enter_sort_mode_when_empty(self):
        app = _make_results_app([])

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # The ResultsScreen shows no DataTable when empty; _sort_mode
                # must stay False even if the user presses s.
                screen = app.screen
                # Pressing s on an empty table must be a no-op
                await pilot.press("s")
                await pilot.pause()
                assert not screen._sort_mode

        _run(_test())


# ---------------------------------------------------------------------------
# 6.16 — s binding is scoped to ResultsScreen; not active on MainMenuScreen
# ---------------------------------------------------------------------------


class TestSortBindingScopedToResultsScreen:
    """Pressing s on the main menu does not enter sort mode."""

    def test_main_menu_has_no_sort_mode(self):
        from textual.app import App

        from zeppelin.tui.screens import MainMenuScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(MainMenuScreen(Path("/tmp"), ZeppelinConfig()))

        app = _DriverApp()

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"
                await pilot.press("s")
                await pilot.pause()
                # Still on the main menu — no crash, no sort mode pushed
                assert type(app.screen).__name__ == "MainMenuScreen"
                # MainMenuScreen has no _sort_mode attr
                assert not hasattr(app.screen, "_sort_mode")

        _run(_test())


# ---------------------------------------------------------------------------
# 6.17 — Header arrow persists after exiting sort mode
# ---------------------------------------------------------------------------


class TestHeaderArrowPersistsAfterExit:
    """The sort arrow stays on the header column after exiting sort mode."""

    def test_arrow_still_on_column_after_exiting_sort_mode_via_s(self):
        # Switch sort to "rule" so we can verify the arrow follows the
        # commit, then exit and confirm it persists outside sort mode.
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()
                await pilot.press("s")  # exit sort mode
                await pilot.pause()

                assert not app.screen._sort_mode
                headers = _column_headers(app.screen)
                assert "\u25b2" in headers.get("rule", ""), (
                    "Rule header arrow ▲ must persist after exiting sort mode"
                )
                assert "\u25b2" not in headers.get("category", "")

        _run(_test())

    def test_arrow_still_on_column_after_exiting_sort_mode_via_esc(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("space")  # category asc → desc
                await pilot.pause()
                await pilot.press("escape")  # exit sort mode
                await pilot.pause()

                assert not app.screen._sort_mode
                headers = _column_headers(app.screen)
                assert "\u25bc" in headers.get("category", ""), (
                    "Category header arrow ▼ must persist after exiting sort mode"
                )

        _run(_test())

    def test_default_sort_renders_category_arrow_from_first_paint(self):
        """On the very first paint of the screen — without any user
        interaction — Category ▲ must already be rendered."""
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()

                screen = app.screen
                # Default sort state is Category ascending.
                assert screen._sort_column == "category"
                assert screen._sort_direction == "asc"
                # And no user has entered sort mode yet.
                assert not screen._sort_mode

                headers = _column_headers(screen)
                assert "\u25b2" in headers.get("category", ""), (
                    "Category header must show ▲ on first paint"
                )
                # No other column shows an arrow.
                for col_key, label in headers.items():
                    if col_key in ("sel", "category"):
                        continue
                    assert "\u25b2" not in label and "\u25bc" not in label, (
                        f"Column '{col_key}' must not show an arrow under default sort"
                    )

        _run(_test())

    def test_arrow_only_on_active_column(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Default already shows the category arrow — confirm
                # only one column has it.
                headers = _column_headers(app.screen)
                arrow_cols = [k for k, v in headers.items() if "\u25b2" in v or "\u25bc" in v]
                assert arrow_cols == ["category"], (
                    f"Only category should show an arrow, got: {arrow_cols}"
                )

        _run(_test())


# ---------------------------------------------------------------------------
# Selection indicator: [reverse] highlight on the sort-mode cursor
# ---------------------------------------------------------------------------


class TestSelectionIndicator:
    """The [reverse] highlight tracks the sort-mode selection cursor.

    Outside sort mode the highlight is suppressed regardless of
    `_sort_selection`; inside sort mode it follows arrow movements and
    appears alongside the arrow on the active sort column when the
    selection has not moved away.
    """

    def test_no_reverse_highlight_outside_sort_mode(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert not screen._sort_mode
                for col_key in ResultsScreen._SORTABLE_COLUMNS:
                    assert not _column_has_reverse_highlight(screen, col_key), (
                        f"Column '{col_key}' must not show reverse highlight outside sort mode"
                    )

        _run(_test())

    def test_reverse_highlight_appears_on_selected_column_in_sort_mode(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                # Selection seeds at "category"; reverse highlight should
                # appear there (on the active sort, alongside the arrow).
                assert _column_has_reverse_highlight(screen, "category")
                # Other columns: no reverse.
                for col_key in ("rule", "file", "trust", "confidence", "match"):
                    assert not _column_has_reverse_highlight(screen, col_key)

        _run(_test())

    def test_column_grows_to_fit_arrow_when_data_is_narrower_than_label(self):
        """Regression: the Confidence column's data ("97%") is narrower than
        its label, so DataTable's auto_width sized the column to len("Confidence")
        at column-creation time. Sorting on Confidence later changes the label
        to "Confidence ▲" but DataTable only re-measures cells, never labels,
        so the trailing arrow was clipped. ``_update_column_headers`` must grow
        ``content_width`` whenever the new label is wider than the cached width.
        """
        from textual.widgets import DataTable

        findings = [
            _finding(rule_id="r1", confidence=0.95, file_path="a.py"),
            _finding(rule_id="r2", confidence=0.50, file_path="b.py"),
        ]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#results-table", DataTable)
                conf_col = table.columns["confidence"]
                # Apply Confidence ascending (4 right presses + space).
                await pilot.press("s")
                await pilot.pause()
                for _ in range(4):
                    await pilot.press("right")
                    await pilot.pause()
                await pilot.press("space")
                await pilot.pause()

                # Active sort is now Confidence with ▲ in the label.
                assert screen._sort_column == "confidence"
                arrow_label = "Confidence \u25b2"
                # content_width must accommodate the full label, not just
                # the bare "Confidence" or the short data.
                assert conf_col.content_width >= len(arrow_label), (
                    f"Confidence column content_width {conf_col.content_width} "
                    f"is less than {len(arrow_label)} ({arrow_label!r}); "
                    "the trailing ▲ would be clipped"
                )

        _run(_test())

    def test_entering_sort_mode_invalidates_datatable_render_cache(self):
        """Header repaint regression: mutating Column.label is not enough
        on its own — Textual's DataTable caches its rendered output keyed
        on ``_update_count``. Without invalidation, the selection highlight
        only became visible after a path that already bumps the counter
        (e.g. pressing Space, which calls ``table.clear()``).
        """
        from textual.widgets import DataTable

        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#results-table", DataTable)
                before = table._update_count
                await pilot.press("s")
                await pilot.pause()
                assert table._update_count > before, (
                    "_update_column_headers must bump DataTable._update_count "
                    "so the new column labels actually paint"
                )

        _run(_test())

    def test_reverse_highlight_follows_selection_cursor(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()

                await pilot.press("right")  # selection: category → rule
                await pilot.pause()
                # Reverse moves with the cursor; arrow stays on category.
                assert _column_has_reverse_highlight(screen, "rule")
                assert not _column_has_reverse_highlight(screen, "category")
                headers = _column_headers(screen)
                assert "\u25b2" in headers.get("category", "")
                assert "\u25b2" not in headers.get("rule", "")

                await pilot.press("right")  # selection: rule → file
                await pilot.pause()
                assert _column_has_reverse_highlight(screen, "file")
                assert not _column_has_reverse_highlight(screen, "rule")

        _run(_test())

    def test_reverse_highlight_cleared_after_exiting_sort_mode(self):
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection: category → rule
                await pilot.pause()
                assert _column_has_reverse_highlight(screen, "rule")

                await pilot.press("escape")  # exit sort mode
                await pilot.pause()
                assert not screen._sort_mode
                # Highlight gone. Active-sort arrow on category remains.
                for col_key in ResultsScreen._SORTABLE_COLUMNS:
                    assert not _column_has_reverse_highlight(screen, col_key), (
                        f"Reverse highlight on '{col_key}' must be cleared after exiting sort mode"
                    )
                headers = _column_headers(screen)
                assert "\u25b2" in headers.get("category", "")

        _run(_test())

    def test_active_and_selected_renders_both_arrow_and_reverse(self):
        # After applying a non-default sort, the selection cursor still
        # sits on that column on next entry. The header label must show
        # BOTH the arrow and the reverse highlight.
        findings = [_finding(rule_id=f"r{i}") for i in range(3)]
        app = _make_results_app(findings)

        async def _test():
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("s")
                await pilot.pause()
                await pilot.press("right")  # selection → rule
                await pilot.pause()
                await pilot.press("space")  # apply rule asc
                await pilot.pause()
                # After apply, _sort_column == _sort_selection == "rule"
                assert screen._sort_column == "rule"
                assert screen._sort_selection == "rule"
                # Both indicators on rule.
                assert _column_has_reverse_highlight(screen, "rule")
                headers = _column_headers(screen)
                assert "\u25b2" in headers.get("rule", "")

        _run(_test())
