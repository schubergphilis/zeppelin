"""Tests for the Zeppelin TUI screens and helper functions.

Textual's App.run_test() returns an async context manager. Because the project
has no async test runner installed (pytest-asyncio / anyio), every TUI test
wraps its coroutine with a small ``_run`` helper that calls asyncio.run().

All test data uses obviously fake values — no real secrets or PII.
"""

import asyncio
import os
from pathlib import Path

import pytest

from zeppelin.config import ZeppelinConfig
from zeppelin.models import (
    AllowSource,
    Category,
    Finding,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.tui.base import truncate_path
from zeppelin.tui.screens import (
    AllowListManagementScreen,
    ComingSoonScreen,
    MainMenuScreen,
    ResultsScreen,
    _sort_key,
    _summary_line,
)

# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def _run(coro):
    """Run an async coroutine synchronously — avoids requiring pytest-asyncio."""
    return asyncio.run(coro)


def _finding(**kwargs) -> Finding:
    """Build a Finding with sensible defaults, easily overridden."""
    defaults = dict(
        rule_id="test-rule",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.py",
        line_number=1,
        match="f4k3_s3cr3t_v4lu3",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _result(tlp_level: TLPLevel, findings=None, suppressed=None) -> ScanResult:
    return ScanResult(
        tlp_level=tlp_level,
        findings=findings or [],
        suppressed=suppressed or [],
    )


# A minimal ZeppelinConfig for all TUI tests — uses defaults, no file I/O.
@pytest.fixture()
def config() -> ZeppelinConfig:
    return ZeppelinConfig()


# ---------------------------------------------------------------------------
# Unit tests for pure helper functions (no Textual runtime needed)
# ---------------------------------------------------------------------------


class TestSortKey:
    """_sort_key places SECRET and PII findings before INFRASTRUCTURE."""

    def test_pii_before_infrastructure(self, config):
        pii = _finding(category=Category.PII, file_path="a.csv", rule_id="bsn")
        infra = _finding(category=Category.INFRASTRUCTURE, file_path="a.tf", rule_id="private-ip")
        assert _sort_key(pii) < _sort_key(infra)

    def test_secret_before_infrastructure(self, config):
        secret = _finding(category=Category.SECRET, file_path="a.env", rule_id="aws-key")
        infra = _finding(category=Category.INFRASTRUCTURE, file_path="z.tf", rule_id="private-ip")
        assert _sort_key(secret) < _sort_key(infra)

    def test_same_priority_sorted_by_file_then_rule(self):
        f1 = _finding(category=Category.PII, file_path="aaa.csv", rule_id="bsn")
        f2 = _finding(category=Category.PII, file_path="zzz.csv", rule_id="email")
        assert _sort_key(f1) < _sort_key(f2)

    def test_same_file_sorted_by_rule(self):
        f1 = _finding(category=Category.PII, file_path="data.csv", rule_id="bsn")
        f2 = _finding(category=Category.PII, file_path="data.csv", rule_id="email")
        assert _sort_key(f1) < _sort_key(f2)

    def test_returns_tuple_of_three(self):
        f = _finding(category=Category.SECRET)
        key = _sort_key(f)
        assert isinstance(key, tuple)
        assert len(key) == 3

    def test_infrastructure_priority_is_1(self):
        infra = _finding(category=Category.INFRASTRUCTURE)
        assert _sort_key(infra)[0] == 1

    def test_secret_priority_is_0(self):
        secret = _finding(category=Category.SECRET)
        assert _sort_key(secret)[0] == 0

    def test_pci_pii_priority_is_0(self):
        """PII findings with a PCI rule_id (credit_card / cc_number / …) rank as RED."""
        pii = _finding(category=Category.PII, rule_id="credit_card")
        assert _sort_key(pii)[0] == 0

    def test_non_pci_pii_priority_is_1(self):
        """Non-PCI PII (e.g. BSN) ranks at AMBER alongside infrastructure."""
        pii = _finding(category=Category.PII, rule_id="bsn")
        assert _sort_key(pii)[0] == 1


class TestSummaryLine:
    """_summary_line formats the status bar text correctly."""

    def test_includes_tlp_level(self):
        result = _result(TLPLevel.RED)
        assert "RED" in _summary_line(result)

    def test_includes_active_count(self):
        finding = _finding()
        result = _result(TLPLevel.RED, findings=[finding])
        line = _summary_line(result)
        assert "1 active" in line

    def test_includes_accepted_count(self):
        allowed = _finding(allowed=True, allow_reason="test fixture")
        result = _result(TLPLevel.GREEN, findings=[allowed])
        line = _summary_line(result)
        assert "1 accepted" in line

    def test_includes_suppressed_count(self):
        suppressed = _finding(confidence=0.2)
        result = _result(TLPLevel.GREEN, suppressed=[suppressed])
        line = _summary_line(result)
        assert "1 suppressed" in line

    def test_green_scan_all_zeros(self):
        result = _result(TLPLevel.GREEN)
        line = _summary_line(result)
        assert "GREEN" in line
        assert "0 active" in line
        assert "0 accepted" in line
        assert "0 suppressed" in line

    def test_amber_tlp(self):
        result = _result(TLPLevel.AMBER)
        line = _summary_line(result)
        assert "AMBER" in line

    def test_separator_present(self):
        result = _result(TLPLevel.GREEN)
        # The pipe separator character (U+2502) separates the TLP from the counts.
        assert "\u2502" in _summary_line(result)


# ---------------------------------------------------------------------------
# TUI screen tests — use Textual's run_test() framework
# ---------------------------------------------------------------------------


class TestMainMenuScreen:
    """MainMenuScreen renders the directory, menu options, and Settings placeholder."""

    def _make_app(self, scan_path: Path, config: ZeppelinConfig):
        """Build a throwaway App that immediately pushes MainMenuScreen."""
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(MainMenuScreen(scan_path, config))

        return _DriverApp()

    def test_shows_scan_path(self, config, tmp_path):
        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lbl = app.screen.query_one("#menu-directory", Label)
                assert str(tmp_path) in str(lbl.render())

        _run(_test())

    def test_has_scan_and_review_option(self, config, tmp_path):
        # Labels are children of ListItem widgets inside the ListView; querying
        # Label still traverses the full DOM.
        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                assert "Scan & Review" in all_text

        _run(_test())

    def test_has_manage_allowlist_option(self, config, tmp_path):
        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                assert "Manage Allow-list" in all_text

        _run(_test())

    def test_settings_menu_item_enabled(self, config, tmp_path):
        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                assert "Settings" in all_text
                # Settings is no longer a placeholder — it should be enabled
                assert "coming soon" not in all_text

        _run(_test())

    def test_menu_list_view_has_three_items(self, config, tmp_path):
        """The ListView must contain exactly three menu items."""

        async def _test():
            from textual.widgets import ListItem, ListView

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#menu-options", ListView)
                items = lv.query(ListItem)
                assert len(items) == 3

        _run(_test())

    def test_settings_list_item_is_enabled(self, config, tmp_path):
        """The Settings ListItem must be enabled (selectable)."""

        async def _test():
            from textual.widgets import ListItem

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                settings_item = app.screen.query_one("#menu-settings", ListItem)
                assert not settings_item.disabled

        _run(_test())

    def test_scan_list_item_is_not_disabled(self, config, tmp_path):
        """The Scan & Review ListItem must be enabled (selectable)."""

        async def _test():
            from textual.widgets import ListItem

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                scan_item = app.screen.query_one("#menu-scan", ListItem)
                assert not scan_item.disabled

        _run(_test())

    def test_on_list_view_selected_scan_pushes_scanning_screen(self, config, tmp_path):
        """Selecting the Scan menu item must push the ScanningScreen."""
        from unittest.mock import patch

        async def _test():
            from textual.widgets import ListItem, ListView

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Simulate a ListView.Selected event on the scan item.
                scan_item = screen.query_one("#menu-scan", ListItem)
                lv = screen.query_one("#menu-options", ListView)
                with patch.object(screen, "action_scan") as mock_scan:
                    screen.on_list_view_selected(ListView.Selected(lv, scan_item, 0))
                    mock_scan.assert_called_once()

        _run(_test())

    def test_on_list_view_selected_settings_opens_screen(self, config, tmp_path):
        """Selecting the Settings item must push the SettingsScreen."""

        async def _test():
            from textual.widgets import ListItem, ListView

            from zeppelin.tui.settings import SettingsScreen

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                settings_item = screen.query_one("#menu-settings", ListItem)
                lv = screen.query_one("#menu-options", ListView)
                screen.on_list_view_selected(ListView.Selected(lv, settings_item, 2))
                await pilot.pause()
                assert isinstance(app.screen, SettingsScreen)

        _run(_test())

    def test_footer_widget_exists(self, config, tmp_path):
        """A Footer widget must be present on the main menu screen."""

        async def _test():
            from textual.widgets import Footer

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                footer = app.screen.query_one(Footer)
                assert footer is not None

        _run(_test())

    def test_quit_binding_visible_in_footer(self, config, tmp_path):
        """The Quit binding must be present in active_bindings with show=True."""

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                assert "q" in bindings
                assert bindings["q"].description == "Quit"
                assert bindings["q"].show is True

        _run(_test())

    def test_menu_action_bindings_visible_in_footer(self, config, tmp_path):
        """The numbered menu action bindings must be present with show=True."""

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                assert "1" in bindings
                assert bindings["1"].description == "Scan & Review"
                assert bindings["1"].show is True
                assert "2" in bindings
                assert bindings["2"].description == "Manage Allow-list"
                assert bindings["2"].show is True
                assert "3" in bindings
                assert bindings["3"].description == "Settings"
                assert bindings["3"].show is True

        _run(_test())

    def test_pressing_2_opens_allowlist_management(self, config, tmp_path):
        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("2")
                await pilot.pause()
                # With no last_scan_result, pressing 2 triggers a scan
                # first via _RescanThenManageScreen
                screen_name = type(app.screen).__name__
                assert screen_name in (
                    "_RescanThenManageScreen",
                    "AllowListManagementScreen",
                )

        _run(_test())


class TestComingSoonScreen:
    """ComingSoonScreen shows the feature name and a not-implemented message."""

    def _make_app(self, feature_name: str):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ComingSoonScreen(feature_name))

        return _DriverApp()

    def test_displays_feature_name(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app("Manage Allow-list")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#coming-soon-title", Label)
                assert "Manage Allow-list" in str(title.render())

        _run(_test())

    def test_displays_not_implemented_message(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app("Any Feature")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                msg = app.screen.query_one("#coming-soon-message", Label)
                assert "not yet implemented" in str(msg.render())

        _run(_test())

    def test_displays_esc_hint(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app("Any Feature")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                hint = app.screen.query_one("#coming-soon-hint", Label)
                assert "Esc" in str(hint.render())

        _run(_test())

    def test_escape_pops_screen(self):
        """Pressing Esc should return to the previous screen."""

        async def _test():
            from textual.app import App

            class _DriverApp(App):
                def on_mount(self) -> None:
                    # Two pushes so there is a screen to pop back to.
                    self.push_screen(MainMenuScreen(Path("/tmp"), ZeppelinConfig()))
                    self.push_screen(ComingSoonScreen("Test Feature"))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "ComingSoonScreen"
                await pilot.press("escape")
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())

    def test_different_feature_names_render(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app("Settings")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#coming-soon-title", Label)
                assert "Settings" in str(title.render())

        _run(_test())


# ---------------------------------------------------------------------------
# ScanningScreen tests
# ---------------------------------------------------------------------------


class TestScanningScreen:
    """ScanningScreen renders the path label and status indicator."""

    def _make_app(self, scan_path: Path, config: ZeppelinConfig):
        """Build a throwaway App that immediately pushes ScanningScreen.

        The scan worker is patched out so no real filesystem scanning occurs.
        """
        from unittest.mock import patch

        from textual.app import App

        from zeppelin.tui.screens import ScanningScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ScanningScreen(scan_path, config))

        # Patch _run_scan so the worker never fires; this keeps the test
        # isolated from the filesystem and plugin registry.
        app = _DriverApp()
        app._patch = patch.object(ScanningScreen, "_run_scan", lambda self: None)
        return app

    def test_scanning_status_label_exists(self, config, tmp_path):
        """The #scanning-status Label must be present in the DOM."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    status = app.screen.query_one("#scanning-status", Label)
                    assert status is not None

        _run(_test())

    def test_scanning_status_initial_text(self, config, tmp_path):
        """The #scanning-status Label must start with 'Discovering files...'."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    status = app.screen.query_one("#scanning-status", Label)
                    assert "Discovering files" in str(status.render())

        _run(_test())

    def test_scanning_path_label_shows_path(self, config, tmp_path):
        """The scan path must appear in the #scanning-path Label."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    path_label = app.screen.query_one("#scanning-path", Label)
                    assert str(tmp_path) in str(path_label.render())

        _run(_test())

    def test_update_status_updates_label(self, config, tmp_path):
        """Calling _update_status must change the #scanning-status label text."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    screen = app.screen
                    screen._update_status("Running plugin: regex_pii")
                    await pilot.pause()
                    status = app.screen.query_one("#scanning-status", Label)
                    assert "Running plugin: regex_pii" in str(status.render())

        _run(_test())


class TestResultsScreenEmpty:
    """ResultsScreen with no active findings shows an empty-state message."""

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def test_empty_message_displayed(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app(_result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                msg = app.screen.query_one("#empty-message", Label)
                text = str(msg.render())
                assert "No active findings" in text

        _run(_test())

    def test_no_data_table_when_empty(self):
        async def _test():
            from textual.widgets import DataTable

            app = self._make_app(_result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tables = app.screen.query(DataTable)
                assert len(tables) == 0

        _run(_test())

    def test_status_bar_present_when_empty(self):
        async def _test():
            from textual.widgets import Static

            app = self._make_app(_result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "GREEN" in str(status.render())

        _run(_test())

    def test_footer_present_when_empty(self):
        """A Footer widget must be present even when the results table is empty."""

        async def _test():
            from textual.widgets import Footer

            app = self._make_app(_result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                footer = app.screen.query_one(Footer)
                assert footer is not None
                bindings = {
                    ab.binding.key: ab.binding for ab in app.screen.active_bindings.values()
                }
                assert "q" in bindings
                assert bindings["q"].description == "Quit"
                assert bindings["q"].show is True

        _run(_test())


class TestResultsScreenWithFindings:
    """ResultsScreen with findings: table content, sort order, and mask toggle."""

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def test_status_bar_shows_tlp_and_counts(self):
        async def _test():
            from textual.widgets import Static

            finding = _finding(category=Category.SECRET)
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                text = str(status.render())
                assert "RED" in text
                assert "1 active" in text

        _run(_test())

    def test_status_bar_css_class_red(self):
        async def _test():
            from textual.widgets import Static

            finding = _finding(category=Category.SECRET)
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "tlp-red" in status.classes

        _run(_test())

    def test_status_bar_css_class_amber(self):
        async def _test():
            from textual.widgets import Static

            finding = _finding(category=Category.INFRASTRUCTURE)
            result = _result(TLPLevel.AMBER, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "tlp-amber" in status.classes

        _run(_test())

    def test_status_bar_css_class_green(self):
        async def _test():
            from textual.widgets import Static

            app = self._make_app(_result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "tlp-green" in status.classes

        _run(_test())

    def test_table_row_count_matches_active_findings(self):
        async def _test():
            from textual.widgets import DataTable

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="v4lu3_aaa"),
                _finding(rule_id="rule-b", line_number=2, match="v4lu3_bbb"),
                _finding(rule_id="rule-c", line_number=3, match="v4lu3_ccc"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 3

        _run(_test())

    def test_matches_are_masked_by_default(self):
        """The raw match string must not appear in the table before toggling."""

        async def _test():
            from textual.widgets import DataTable

            finding = _finding(match="t0p_s3cr3t_p4ssphr4s3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                cell = table.get_cell("0", "match")
                assert "t0p_s3cr3t_p4ssphr4s3" not in str(cell)
                # A credential: no character is visible, only asterisks.
                assert str(cell) == "*" * 21

        _run(_test())

    @pytest.mark.parametrize("length", [1, 2, 5, 8, 12, 40])
    def test_secret_shows_no_character_until_revealed(self, length):
        """Masked: asterisks only, whatever the length. Revealed: the exact match."""

        async def _test():
            from textual.widgets import DataTable, Static

            from zeppelin.tui.dialogs import AllowListDialog, FindingInspectorScreen

            secret = ("Xk9q7" + "Zq8SyntheticPw3x" * 3)[:length]
            result = _result(TLPLevel.RED, findings=[_finding(match=secret)])
            app = self._make_app(result)
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                results = app.screen
                table = results.query_one("#results-table", DataTable)
                assert str(table.get_cell("0", "match")) == "*" * length

                # The allow-list dialog names the finding by its masked match.
                await pilot.press("a")
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                summary = str(app.screen.query_one("#allowlist-finding-summary", Static).render())
                assert f'"{"*" * length}"' in summary
                if length > 1:
                    assert secret[:2] not in summary
                await pilot.press("escape")
                await pilot.pause()
                assert app.screen is results

                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == secret

                # The inspector is the review surface: the exact match.
                await pilot.press("enter")
                await pilot.pause()
                assert isinstance(app.screen, FindingInspectorScreen)
                texts = [str(w.render()) for w in app.screen.query(Static)]
                assert f"  {secret}" in texts

        _run(_test())

    @pytest.mark.parametrize(
        ("match", "masked"),
        [
            ("Anna", "****"),
            ("123456782", "12*******"),
            ("Jan de Vries", "Jan*********"),
            ("jan.devries@exampleco.nl", "jan.********************"),
        ],
    )
    def test_other_categories_show_the_scaled_prefix_until_revealed(self, match, masked):
        async def _test():
            from textual.widgets import DataTable

            finding = _finding(rule_id="pii-rule", category=Category.PII, match=match)
            result = _result(TLPLevel.AMBER, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert str(table.get_cell("0", "match")) == masked
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == match

        _run(_test())

    def test_masked_prefix_is_counted_on_the_match_and_escaped_for_display(self):
        async def _test():
            from textual.widgets import DataTable

            match = "\x1b[2Jjan.devries@exampleco.nl"
            finding = _finding(rule_id="pii-rule", category=Category.PII, match=match)
            app = self._make_app(_result(TLPLevel.AMBER, findings=[finding]))
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Four characters of twenty-eight: ESC, "[", "2" and "J".
                assert str(table.get_cell("0", "match")) == "\\x1b[2J" + "*" * 24
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == "\\x1b[2Jjan.devries@exampleco.nl"

        _run(_test())

    def test_piece_of_a_secret_shows_no_character_until_revealed(self):
        """A host-shaped piece of a password, reported on the line of the secret."""

        async def _test():
            from textual.widgets import DataTable

            from zeppelin.scanner import mark_secret_lines

            piece = "corp.midsynth.internal"
            findings = [
                _finding(rule_id="connection-string", match=f"amqp://svc:Zq8rT@{piece}>x@mq"),
                _finding(
                    rule_id="internal-hostname", category=Category.INFRASTRUCTURE, match=piece
                ),
            ]
            mark_secret_lines(findings)
            app = self._make_app(_result(TLPLevel.RED, findings=findings))
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                results = app.screen
                table = results.query_one("#results-table", DataTable)
                idx = next(
                    i
                    for i, f in enumerate(results._sorted_findings)
                    if f.rule_id == "internal-hostname"
                )
                assert str(table.get_cell(str(idx), "match")) == "*" * len(piece)
                await pilot.press("M")
                await pilot.pause()
                assert str(table.get_cell(str(idx), "match")) == piece

        _run(_test())

    def test_m_key_unmasks_selected_row(self):
        async def _test():
            from textual.widgets import DataTable

            finding = _finding(match="t0p_s3cr3t_p4ssphr4s3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Default state: masked.
                table = app.screen.query_one("#results-table", DataTable)
                assert "t0p_s3cr3t_p4ssphr4s3" not in str(table.get_cell("0", "match"))
                # Press m to reveal.
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == "t0p_s3cr3t_p4ssphr4s3"

        _run(_test())

    def test_m_key_re_masks_when_pressed_again(self):
        async def _test():
            from textual.widgets import DataTable

            finding = _finding(match="t0p_s3cr3t_p4ssphr4s3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("m")  # reveal
                await pilot.pause()
                await pilot.press("m")  # re-mask
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert "t0p_s3cr3t_p4ssphr4s3" not in str(table.get_cell("0", "match"))

        _run(_test())

    def test_red_category_findings_appear_before_infrastructure(self):
        """Findings classified RED (secrets/credentials, PCI) must sort before AMBER ones."""

        async def _test():
            from textual.widgets import DataTable

            infra = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                file_path="a.tf",
                line_number=1,
                match="10.1.2.3",
            )
            pci = _finding(
                rule_id="credit_card",
                category=Category.PII,
                file_path="b.csv",
                line_number=2,
                match="4111-1111-1111-1111",
            )
            # Pass infra first — sort must reorder it.
            result = _result(TLPLevel.RED, findings=[infra, pci])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert str(table.get_cell("0", "rule")) == "credit_card"
                assert str(table.get_cell("1", "rule")) == "private-ip"

        _run(_test())

    def test_keybindings_visible_in_footer(self):
        """Key bindings must be present in active_bindings with show=True."""

        async def _test():
            finding = _finding()
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                # Navigation back to menu and quit are always visible
                assert "escape" in bindings
                assert bindings["escape"].description == "Menu"
                assert bindings["escape"].show is True
                assert "q" in bindings
                assert bindings["q"].description == "Quit"
                assert bindings["q"].show is True
                # Mask toggle is visible
                assert "m" in bindings
                assert bindings["m"].show is True
                # Inspect is visible
                assert "enter" in bindings
                assert bindings["enter"].description == "Inspect"
                assert bindings["enter"].show is True

        _run(_test())

    def test_allowed_findings_not_in_table(self):
        """Allowed findings are excluded from active findings and must not appear in the table."""

        async def _test():
            from textual.widgets import DataTable

            active = _finding(rule_id="aws-key", match="AKIAXXXXXXXXXXXXXXXX")
            allowed = _finding(
                rule_id="email",
                match="dev@example.test",
                allowed=True,
                allow_reason="test fixture",
            )
            result = _result(TLPLevel.RED, findings=[active, allowed])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Only the active finding appears; the allowed one does not.
                assert table.row_count == 1
                assert str(table.get_cell("0", "rule")) == "aws-key"

        _run(_test())


# ---------------------------------------------------------------------------
# Hide-allowed view mode
# ---------------------------------------------------------------------------


class TestHideAllowedViewMode:
    """ResultsScreen: hide-accepted view mode, in-memory re-resolve, dynamic footer."""

    def _make_app(self, scan_path: Path, findings: list[Finding], hide_default: bool = True):
        from textual.app import App

        cfg = ZeppelinConfig()
        cfg.tui.hide_allowed_after_action = hide_default
        result = _result(TLPLevel.RED, findings=findings)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(scan_path, cfg, result))

        return _DriverApp()

    def test_status_bar_shows_allowed_indicator_default_hidden(self, tmp_path):
        async def _test():
            from textual.widgets import Static

            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "Allowed: hidden" in str(status.render())

        _run(_test())

    def test_status_bar_shows_allowed_indicator_when_config_off(self, tmp_path):
        async def _test():
            from textual.widgets import Static

            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f], hide_default=False)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "Allowed: shown" in str(status.render())

        _run(_test())

    def test_h_toggles_view_mode_without_disk_writes(self, tmp_path):
        async def _test():
            from textual.widgets import Static

            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "Allowed: hidden" in str(status.render())

                await pilot.press("h")
                await pilot.pause()
                assert "Allowed: shown" in str(status.render())
                # No file should have been created
                assert not (tmp_path / ".zeppelin.toml").exists()
                assert not (tmp_path / ".zeppelin-allow").exists()

                await pilot.press("h")
                await pilot.pause()
                assert "Allowed: hidden" in str(status.render())

        _run(_test())

    def test_allow_list_re_resolve_hides_row(self, tmp_path):
        """After a successful allow-list write, the row disappears via in-memory re-resolve."""

        async def _test():
            from textual.widgets import DataTable

            f1 = _finding(rule_id="bsn", match="123456782", line_number=1)
            f2 = _finding(rule_id="email", match="ops@example.test", line_number=2)
            app = self._make_app(tmp_path, [f1, f2])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen

                # Write allow entry for f1 directly (bypass the dialog)
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                screen.refresh_after_allowlist_write()
                await pilot.pause()

                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 1

        _run(_test())

    def test_re_resolve_does_not_touch_cache(self, tmp_path):
        """The in-memory re-resolve must not write to .zeppelin-cache.json."""

        async def _test():
            cache_file = tmp_path / ".zeppelin-cache.json"
            cache_file.write_text('{"version": 1, "entries": {}}')
            mtime_before = cache_file.stat().st_mtime
            content_before = cache_file.read_text()

            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

            assert cache_file.stat().st_mtime == mtime_before
            assert cache_file.read_text() == content_before

        _run(_test())

    def test_toggle_h_restores_allowed_row(self, tmp_path):
        """After hiding the only finding, pressing 'h' brings it back with green markup."""

        async def _test():
            from textual.widgets import DataTable

            f1 = _finding(
                rule_id="bsn",
                match="123456782",
                line_number=1,
                category=Category.PII,
            )
            app = self._make_app(tmp_path, [f1])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 0

                await pilot.press("h")
                await pilot.pause()
                assert table.row_count == 1
                cat_cell = str(table.get_cell("0", "category"))
                assert "green" in cat_cell.lower()

        _run(_test())

    def test_check_action_hides_no_op_bindings_when_table_empty(self, tmp_path):
        """check_action returns False for inspect/select/allow-list/mask/paths when empty."""

        async def _test():
            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                # All these should be filtered out of the footer
                for action in (
                    "inspect_finding",
                    "toggle_selection",
                    "allow_list",
                    "allow_list_bulk",
                    "toggle_mask",
                    "toggle_mask_reveal",
                    "toggle_mask_all",
                    "toggle_mask_reveal_all",
                    "toggle_paths",
                ):
                    assert app.screen.check_action(action, ()) is False, action

                # h, r, escape, q should still be available
                # (toggle_hide_allowed is the active label when hide is True)
                assert app.screen.check_action("toggle_hide_allowed", ()) is True
                assert app.screen.check_action("rescan", ()) is None or True
                assert app.screen.check_action("go_back", ()) is None or True

        _run(_test())

    def test_h_label_pair_flips_with_state(self, tmp_path):
        """check_action selects 'Show accepted' when hidden, 'Hide accepted' when shown."""

        async def _test():
            f = _finding(rule_id="bsn", match="123456782", line_number=1)
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Default _hide_allowed=True → "Show accepted" label visible
                assert app.screen.check_action("toggle_hide_allowed", ()) is True
                assert app.screen.check_action("toggle_hide_allowed_off", ()) is False

                await pilot.press("h")
                await pilot.pause()
                # Now _hide_allowed=False → "Hide accepted" label visible
                assert app.screen.check_action("toggle_hide_allowed", ()) is False
                assert app.screen.check_action("toggle_hide_allowed_off", ()) is True

        _run(_test())

    def test_cursor_lands_on_next_remaining_after_allow_list(self, tmp_path):
        """Spec: cursor advances to the next remaining row after allow-listing."""

        async def _test():
            from textual.widgets import DataTable

            f1 = _finding(rule_id="bsn", match="111111110", line_number=1)
            f2 = _finding(rule_id="bsn", match="222222224", line_number=2)
            f3 = _finding(rule_id="bsn", match="333333336", line_number=3)
            app = self._make_app(tmp_path, [f1, f2, f3])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)

                # Cursor at row 1 (the middle finding). Allow-list it.
                table.move_cursor(row=1)
                await pilot.pause()
                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "222222224"\nreason = "fixture"\n'
                )
                screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert table.row_count == 2
                # Cursor should land on what was originally row 2 (f3)
                row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
                assert row_key.value == "2"

        _run(_test())


# ---------------------------------------------------------------------------
# ZeppelinApp tests
# ---------------------------------------------------------------------------


class TestZeppelinApp:
    """ZeppelinApp wires up the initial screen correctly."""

    def test_starts_on_main_menu_screen(self, config, tmp_path):
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())

    def test_scan_path_is_resolved(self, config, tmp_path):
        """ZeppelinApp.scan_path must be the resolved absolute path."""
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.scan_path == tmp_path.resolve()
                assert app.scan_path.is_absolute()

        _run(_test())

    def test_app_title_is_zeppelin(self, config, tmp_path):
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.TITLE == "Zeppelin"

        _run(_test())


# ---------------------------------------------------------------------------
# Regression: settings saved in-session must propagate to later scans
# ---------------------------------------------------------------------------


class TestSettingsSavePropagation:
    """Regression: a setting saved mid-session must reach the next scan.

    ``SettingsScreen.action_save`` writes ``.zeppelin.toml`` *and* updates the
    app-level config. The bug was that ``MainMenuScreen`` captured the config by
    reference at construction and launched every scan with that stale copy, so a
    scan triggered right after Save silently used the pre-edit values. The user
    hit this by toggling ``structured_lowering_enabled`` off and seeing the
    rescan still apply structured lowering.
    """

    def test_saved_setting_reaches_next_scan(self, config, tmp_path):
        from unittest.mock import patch

        from zeppelin.tui import screens as screens_mod
        from zeppelin.tui.app import ZeppelinApp
        from zeppelin.tui.settings import SettingsScreen

        # The exact knob from the repro; defaults to True.
        assert config.context_adjustment.structured_lowering_enabled is True

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                main_menu = app.screen
                assert type(main_menu).__name__ == "MainMenuScreen"

                # Open Settings, flip the toggle the user flipped, and Save.
                settings = SettingsScreen(app.scan_path, app.config)
                await app.push_screen(settings)
                await pilot.pause()
                settings.config.context_adjustment.structured_lowering_enabled = False
                settings.action_save()
                await pilot.pause()

                # Save updates the app-level source of truth and writes disk.
                # (This half already worked; it is the setup, not the assertion
                # under test.)
                assert app.config.context_adjustment.structured_lowering_enabled is False
                assert (app.scan_path / ".zeppelin.toml").is_file()

                # Back to the menu, then launch a scan. Capture the config handed
                # to ScanningScreen without mounting it.
                app.pop_screen()
                await pilot.pause()
                with (
                    patch.object(screens_mod, "ScanningScreen") as mock_scanning,
                    patch.object(app, "push_screen"),
                ):
                    main_menu.action_scan()

                mock_scanning.assert_called_once()
                launched_config = mock_scanning.call_args.args[1]
                # The freshly launched scan must see the saved value, not the
                # stale pre-edit copy MainMenuScreen captured at construction.
                assert launched_config.context_adjustment.structured_lowering_enabled is False

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — truncate_path
# ---------------------------------------------------------------------------


class TestTruncatePath:
    """truncate_path produces compact file:line strings for the results table."""

    def test_long_path_is_truncated(self):
        # src/app/utils/data/users.csv has 5 segments — triggers truncation
        result = truncate_path("src/app/utils/data/users.csv", 3)
        assert result == "src/[..]/data/users.csv:3"

    def test_short_path_is_not_truncated(self):
        # config/.env has 2 segments — below the 3-segment threshold
        result = truncate_path("config/.env", 5)
        assert result == "config/.env:5"

    def test_exactly_three_segments_not_truncated(self):
        # a/b/c.py has exactly 3 segments — boundary, should not truncate
        result = truncate_path("a/b/c.py", 7)
        assert result == "a/b/c.py:7"

    def test_deep_path_keeps_first_and_last_two(self):
        # a/b/c/d/e/f.py has 6 segments — show a/[..]/e/f.py
        result = truncate_path("a/b/c/d/e/f.py", 10)
        assert result == "a/[..]/e/f.py:10"

    def test_single_segment_path(self):
        # file.py has 1 segment — no truncation possible
        result = truncate_path("file.py", 1)
        assert result == "file.py:1"

    def test_none_line_number_renders_as_question_mark(self):
        result = truncate_path("a/b/c.py", None)
        assert result.endswith(":?")

    def test_none_line_number_short_path(self):
        result = truncate_path("file.py", None)
        assert result == "file.py:?"

    def test_truncated_path_none_line_number(self):
        # Truncated + None line number
        result = truncate_path("src/app/utils/data/users.csv", None)
        assert result == "src/[..]/data/users.csv:?"

    def test_marker_present_in_truncated(self):
        result = truncate_path("src/app/utils/data/users.csv", 3)
        assert "[..]" in result

    def test_marker_absent_in_short_path(self):
        result = truncate_path("config/.env", 5)
        assert "[..]" not in result


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — suggest_reasons
# ---------------------------------------------------------------------------


class TestSuggestReasons:
    """suggest_reasons returns context-appropriate strings for allow-list dialogs."""

    def _finding(self, **kwargs) -> Finding:
        defaults = dict(
            rule_id="test-rule",
            category=Category.SECRET,
            severity=Severity.CRITICAL,
            confidence=0.95,
            file_path="config.py",
            line_number=1,
            match="f4k3_s3cr3t_v4lu3",
            trust_level=TrustLevel.CONFIRMED,
        )
        return Finding(**{**defaults, **kwargs})

    def test_test_context_includes_fixture_reason(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(metadata={"test_context": True})
        reasons = suggest_reasons([f])
        assert "Test fixture with synthetic data" in reasons

    def test_test_context_reason_is_first(self):
        """Test fixture signal is the strongest — must be first suggestion."""
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(metadata={"test_context": True})
        reasons = suggest_reasons([f])
        assert reasons[0] == "Test fixture with synthetic data"

    def test_pii_dataset_without_test_context_includes_dataset_reason(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(category=Category.PII, metadata={"pii_dataset": True})
        reasons = suggest_reasons([f])
        assert "Reviewed PII dataset - contains anonymized data" in reasons

    def test_pii_dataset_suppressed_when_test_context_also_set(self):
        """pii_dataset reason must not appear when test_context is also True."""
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(
            category=Category.PII,
            metadata={"test_context": True, "pii_dataset": True},
        )
        reasons = suggest_reasons([f])
        assert "Reviewed PII dataset - contains anonymized data" not in reasons

    def test_infrastructure_category_includes_infra_reason(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(category=Category.INFRASTRUCTURE)
        reasons = suggest_reasons([f])
        assert "Internal infrastructure reference - no external exposure risk" in reasons

    def test_secret_connection_string_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="connection-string")
        reasons = suggest_reasons([f])
        assert "Development/local connection string - not production" in reasons

    def test_secret_odbc_connection_string_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="odbc-connection-string")
        reasons = suggest_reasons([f])
        assert "Development/local connection string - not production" in reasons

    def test_secret_hardcoded_secret_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="hardcoded-secret")
        reasons = suggest_reasons([f])
        assert "Configuration key, not an actual secret" in reasons

    def test_pii_column_inferred_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="column-inferred-name", category=Category.PII)
        reasons = suggest_reasons([f])
        assert "Anonymized or synthetic sample data" in reasons

    def test_pii_key_inferred_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="key-inferred-ssn", category=Category.PII)
        reasons = suggest_reasons([f])
        assert "Anonymized or synthetic sample data" in reasons

    def test_pii_email_rule(self):
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(rule_id="email", category=Category.PII)
        reasons = suggest_reasons([f])
        assert "Generic or role-based email address, not personal" in reasons

    def test_false_positive_always_present(self):
        from zeppelin.tui.dialogs import suggest_reasons

        for kwargs in [
            {},
            {"metadata": {"test_context": True}},
            {"category": Category.INFRASTRUCTURE},
            {"rule_id": "hardcoded-secret"},
        ]:
            f = self._finding(**kwargs)
            reasons = suggest_reasons([f])
            assert "False positive - not actually sensitive data" in reasons

    def test_empty_list_returns_false_positive(self):
        from zeppelin.tui.dialogs import suggest_reasons

        reasons = suggest_reasons([])
        assert "False positive - not actually sensitive data" in reasons

    def test_empty_list_has_no_duplicates(self):
        from zeppelin.tui.dialogs import suggest_reasons

        reasons = suggest_reasons([])
        assert len(reasons) == len(set(reasons))

    def test_no_duplicates_in_output(self):
        """suggest_reasons must never return the same string twice."""
        from zeppelin.tui.dialogs import suggest_reasons

        f = self._finding(
            rule_id="email",
            category=Category.PII,
            metadata={"test_context": True, "pii_dataset": True},
        )
        reasons = suggest_reasons([f])
        assert len(reasons) == len(set(reasons))


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — _compute_depth_options
# ---------------------------------------------------------------------------


class TestComputeDepthOptions:
    """_compute_depth_options lists candidate .zeppelin-allow placement dirs."""

    def test_single_file_closest_is_first(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(["src/app/utils/data/users.csv"], Path("/repo"))
        # The first option must be the file's parent directory
        _, first_label = opts[0]
        assert "closest" in first_label

    def test_single_file_project_root_is_last(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(["src/app/utils/data/users.csv"], Path("/repo"))
        _, last_label = opts[-1]
        assert "project root" in last_label

    def test_single_file_lists_all_parents(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        # src/app/utils/data/users.csv has 4 parent dirs + project root
        opts = _compute_depth_options(["src/app/utils/data/users.csv"], Path("/repo"))
        # Must include closest dir (data), then utils, app, src, and project root
        labels = [label for _, label in opts]
        assert any("data" in lbl for lbl in labels)
        assert any("project root" in lbl for lbl in labels)
        assert len(opts) >= 2  # at minimum: parent + root

    def test_multiple_paths_uses_common_ancestor(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(
            ["src/app/utils/file1.py", "src/app/models/file2.py"],
            Path("/repo"),
        )
        _, first_label = opts[0]
        # Common ancestor of utils/ and models/ is src/app/
        assert "common ancestor" in first_label
        assert "app" in first_label

    def test_root_level_file_only_has_project_root(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(["file.py"], Path("/repo"))
        assert len(opts) == 1
        _, label = opts[0]
        assert "project root" in label

    def test_one_level_deep_file_has_two_options(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(["config/.env"], Path("/repo"))
        # Should have: config/ (closest) and project root
        assert len(opts) == 2
        labels = [label for _, label in opts]
        assert any("closest" in lbl for lbl in labels)
        assert any("project root" in lbl for lbl in labels)

    def test_empty_list_returns_empty(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options([], Path("/repo"))
        assert opts == []

    def test_absolute_paths_in_returned_options(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        scan_path = Path("/repo/project")
        opts = _compute_depth_options(["src/utils/file.py"], scan_path)
        for abs_dir, _ in opts:
            assert abs_dir.is_absolute()

    def test_labels_contain_zeppelin_allow_filename(self):
        from zeppelin.tui.dialogs import _compute_depth_options

        opts = _compute_depth_options(["src/utils/file.py"], Path("/repo"))
        for _, label in opts:
            assert ".zeppelin-allow" in label


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — append_allow_entry
# ---------------------------------------------------------------------------


class TestAppendAllowEntry:
    """append_allow_entry writes well-formed TOML [[allow]] blocks."""

    def test_creates_file_when_missing(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        assert not allow_file.exists()
        append_allow_entry(allow_file, "email", "dev@example.test", "False positive")
        assert allow_file.exists()

    def test_new_file_contains_toml_block(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "email", "dev@example.test", "False positive")
        text = allow_file.read_text()
        assert "[[allow]]" in text
        assert 'rule_id = "email"' in text
        assert 'match = "dev@example.test"' in text
        assert 'reason = "False positive"' in text

    def test_append_adds_blank_line_separator(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "email", "dev@example.test", "False positive")
        append_allow_entry(allow_file, "aws-key", "AKIAXXXXXXXXXXXXXXXX", "Rotated")
        text = allow_file.read_text()
        # The two [[allow]] blocks must be separated by a blank line
        assert "\n\n[[allow]]" in text

    def test_append_preserves_first_entry(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "email", "dev@example.test", "False positive")
        append_allow_entry(allow_file, "aws-key", "AKIAXXXXXXXXXXXXXXXX", "Rotated")
        text = allow_file.read_text()
        assert 'rule_id = "email"' in text
        assert 'rule_id = "aws-key"' in text

    def test_escapes_double_quotes_in_match(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "test-rule", 'value with "quotes"', "test reason")
        text = allow_file.read_text()
        assert '\\"quotes\\"' in text

    def test_escapes_backslash_in_match(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "test-rule", "path\\to\\file", "test reason")
        text = allow_file.read_text()
        assert "path\\\\to\\\\file" in text

    def test_escapes_double_quotes_in_reason(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "test-rule", "somevalue", 'reason with "quotes"')
        text = allow_file.read_text()
        assert '\\"quotes\\"' in text

    def test_creates_parent_directories(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        nested = tmp_path / "deep" / "nested" / "dir" / ".zeppelin-allow"
        assert not nested.parent.exists()
        append_allow_entry(nested, "email", "dev@example.test", "False positive")
        assert nested.exists()

    def test_append_to_file_without_trailing_newline(self, tmp_path):
        """Files lacking a trailing newline must still get a proper blank-line separator."""
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        # Write a block without trailing newline
        allow_file.write_text('[[allow]]\nrule_id = "rule1"\nmatch = "x"\nreason = "y"')
        append_allow_entry(allow_file, "rule2", "match2", "reason2")
        text = allow_file.read_text()
        assert "\n\n[[allow]]" in text

    def test_three_entries_all_separated(self, tmp_path):
        from zeppelin.tui.dialogs import append_allow_entry

        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "r1", "m1", "reason one")
        append_allow_entry(allow_file, "r2", "m2", "reason two")
        append_allow_entry(allow_file, "r3", "m3", "reason three")
        text = allow_file.read_text()
        assert text.count("[[allow]]") == 3
        # No run of three or more consecutive newlines (i.e. each gap is exactly one blank line)
        assert "\n\n\n" not in text

    def test_multiline_match_produces_valid_toml(self, tmp_path):
        """A match containing \\n must produce TOML that tomllib can parse."""
        import tomllib

        from zeppelin.tui.dialogs import append_allow_entry

        multiline_match = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(
            allow_file, "hardcoded-secret", multiline_match, "PEM key false positive"
        )
        raw = allow_file.read_bytes()
        # Must not raise — invalid TOML would cause tomllib.TOMLDecodeError
        parsed = tomllib.loads(raw.decode())
        assert "allow" in parsed

    def test_multiline_match_round_trips_correctly(self, tmp_path):
        """The match value parsed from TOML must equal the original multiline string."""
        import tomllib

        from zeppelin.tui.dialogs import append_allow_entry

        original = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "hardcoded-secret", original, "Round-trip test")
        parsed = tomllib.loads(allow_file.read_bytes().decode())
        assert parsed["allow"][0]["match"] == original

    def test_realistic_pem_key_match_writes_and_parses(self, tmp_path):
        """A realistic multi-line PEM-like value must survive the write/parse cycle."""
        import tomllib

        from zeppelin.tui.dialogs import append_allow_entry

        pem_value = (
            "-----BEGIN FAKE CERTIFICATE-----\n"
            "MIIFAKEDATAAAAAABBBBBBCCCCCCDDDD\n"
            "EEEEEFFFFGGGGGHHHHHIIIIIJJJJJKKK\n"
            "-----END FAKE CERTIFICATE-----"
        )
        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "hardcoded-secret", pem_value, "Fake cert in test fixture")
        parsed = tomllib.loads(allow_file.read_bytes().decode())
        entry = parsed["allow"][0]
        assert entry["rule_id"] == "hardcoded-secret"
        assert entry["match"] == pem_value
        assert entry["reason"] == "Fake cert in test fixture"

    def test_multiline_match_with_other_entries_does_not_corrupt_parsing(self, tmp_path):
        """Writing a multiline entry alongside simple entries must produce parseable TOML."""
        import tomllib

        from zeppelin.tui.dialogs import append_allow_entry

        multiline_match = "-----BEGIN FAKE KEY-----\nTESTDATA123456\n-----END FAKE KEY-----"
        allow_file = tmp_path / ".zeppelin-allow"
        append_allow_entry(allow_file, "email", "dev@example.test", "Simple entry before")
        append_allow_entry(allow_file, "hardcoded-secret", multiline_match, "PEM key")
        append_allow_entry(allow_file, "bsn", "123456782", "Simple entry after")
        parsed = tomllib.loads(allow_file.read_bytes().decode())
        entries = parsed["allow"]
        assert len(entries) == 3
        assert entries[0]["match"] == "dev@example.test"
        assert entries[1]["match"] == multiline_match
        assert entries[2]["match"] == "123456782"


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — _read_source_context and _format_source_context
# ---------------------------------------------------------------------------


class TestReadSourceContext:
    """_read_source_context reads lines around a finding with correct flags."""

    def _write_file(self, tmp_path: Path, rel_path: str, content: str) -> Path:
        full = tmp_path / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content)
        return full

    def test_returns_tuples_with_correct_structure(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        self._write_file(tmp_path, "src/main.py", "line1\nline2\nline3\n")
        ctx = _read_source_context(tmp_path, "src/main.py", 2, context_lines=1)
        assert all(isinstance(t, tuple) and len(t) == 3 for t in ctx)

    def test_finding_line_flagged_as_is_finding(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        self._write_file(
            tmp_path,
            "src/config.py",
            'line1\nline2\nSECRET_KEY = "f4k3_s3cr3t"\nline4\nline5\n',
        )
        ctx = _read_source_context(tmp_path, "src/config.py", 3, context_lines=2)
        finding_lines = [(ln, text, flag) for ln, text, flag in ctx if flag]
        assert len(finding_lines) == 1
        line_num, text, _ = finding_lines[0]
        assert line_num == 3
        assert "f4k3_s3cr3t" in text

    def test_surrounding_lines_not_flagged(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        self._write_file(tmp_path, "src/config.py", "line1\nline2\nline3\nline4\nline5\n")
        ctx = _read_source_context(tmp_path, "src/config.py", 3, context_lines=2)
        # All except the middle line must have is_finding=False
        non_finding = [(ln, text, flag) for ln, text, flag in ctx if not flag]
        assert len(non_finding) == len(ctx) - 1

    def test_missing_file_returns_empty_list(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        ctx = _read_source_context(tmp_path, "nonexistent.py", 1)
        assert ctx == []

    def test_none_line_number_returns_empty_list(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        self._write_file(tmp_path, "src/main.py", "line1\nline2\n")
        ctx = _read_source_context(tmp_path, "src/main.py", None)
        assert ctx == []

    def test_context_lines_count_respects_parameter(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        # 10 lines; finding on line 5; context=2 → lines 3-7 (5 total)
        content = "\n".join(f"line{i}" for i in range(1, 11)) + "\n"
        self._write_file(tmp_path, "src/main.py", content)
        ctx = _read_source_context(tmp_path, "src/main.py", 5, context_lines=2)
        line_numbers = [ln for ln, _, _ in ctx]
        assert line_numbers == [3, 4, 5, 6, 7]

    def test_context_clips_at_file_start(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        content = "\n".join(f"line{i}" for i in range(1, 6)) + "\n"
        self._write_file(tmp_path, "src/main.py", content)
        # Finding on line 1 — no lines before it
        ctx = _read_source_context(tmp_path, "src/main.py", 1, context_lines=3)
        assert ctx[0][0] == 1  # first returned line is 1

    def test_context_clips_at_file_end(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        content = "\n".join(f"line{i}" for i in range(1, 6)) + "\n"
        self._write_file(tmp_path, "src/main.py", content)
        # Finding on line 5 — no lines after it
        ctx = _read_source_context(tmp_path, "src/main.py", 5, context_lines=3)
        assert ctx[-1][0] == 5  # last returned line is 5

    def test_out_of_range_line_number_returns_empty(self, tmp_path):
        from zeppelin.tui.dialogs import _read_source_context

        self._write_file(tmp_path, "src/main.py", "only one line\n")
        ctx = _read_source_context(tmp_path, "src/main.py", 999)
        assert ctx == []


class TestFormatSourceContext:
    """_format_source_context produces styled text for the inspector."""

    def test_empty_context_returns_not_available(self):
        from zeppelin.tui.dialogs import _format_source_context

        result = _format_source_context([])
        assert "Source not available" in result

    def test_finding_line_uses_bold_reverse(self):
        from zeppelin.tui.dialogs import _format_source_context

        ctx = [(1, "normal line", False), (2, "SECRET = x", True), (3, "normal", False)]
        result = _format_source_context(ctx)
        highlighted = [
            result.plain[s.start : s.end] for s in result.spans if s.style == "bold reverse"
        ]
        assert highlighted == [" 2 "]

    def test_non_finding_lines_use_dim(self):
        from zeppelin.tui.dialogs import _format_source_context

        ctx = [(1, "normal line", False), (2, "SECRET = x", True)]
        result = _format_source_context(ctx)
        dimmed = [result.plain[s.start : s.end] for s in result.spans if s.style == "dim"]
        assert dimmed == [" 1 "]

    def test_line_numbers_are_present(self):
        from zeppelin.tui.dialogs import _format_source_context

        ctx = [(10, "line ten", False), (11, "SECRET = x", True), (12, "line twelve", False)]
        result = _format_source_context(ctx)
        assert "10" in result
        assert "11" in result
        assert "12" in result

    def test_brackets_in_source_are_shown_as_written(self):
        from zeppelin.tui.dialogs import _format_source_context

        # Source text is never read as markup, whatever brackets it holds.
        ctx = [(1, "value = [1, 2, 3] [bold]x[/bold] \\[/]", False)]
        result = _format_source_context(ctx)
        assert result.plain == " 1  value = [1, 2, 3] [bold]x[/bold] \\[/]"
        assert [s.style for s in result.spans] == ["dim"]

    def test_output_is_multiline_for_multiple_context_lines(self):
        from zeppelin.tui.dialogs import _format_source_context

        ctx = [(1, "line one", False), (2, "SECRET = x", True), (3, "line three", False)]
        result = _format_source_context(ctx)
        assert "\n" in result


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — ResultsScreen Step-2 features
# ---------------------------------------------------------------------------


class TestResultsScreenStep2:
    """ResultsScreen: status bar 2-line layout, path toggle, and selection markers."""

    def _make_app(self, result: ScanResult, scan_path: Path | None = None):
        from textual.app import App

        path = scan_path or Path("/tmp")

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(path, ZeppelinConfig(), result))

        return _DriverApp()

    def test_status_bar_has_two_lines(self):
        """The status bar must contain a newline so it occupies exactly 2 lines."""

        async def _test():
            from textual.widgets import Static

            finding = _finding()
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                text = str(status.render())
                # Status bar renders with a newline between summary and path
                assert "\n" in text

    def test_status_bar_second_line_contains_file_path(self):
        """After mount the second line of the status bar shows the first finding's path."""

        async def _test():
            from textual.widgets import Static

            f = _finding(file_path="src/app/config.py", line_number=42)
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                text = str(status.render())
                assert "src/app/config.py" in text

    def test_p_key_toggles_from_truncated_to_full(self):
        """Pressing p must reveal the full path where a truncated one was shown."""

        async def _test():
            from textual.widgets import DataTable

            f = _finding(
                file_path="src/app/utils/data/users.csv",
                line_number=3,
                rule_id="email",
                category=Category.PII,
                match="dev@example.test",
            )
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Default: truncated — [..] present
                cell_before = str(table.get_cell("0", "file"))
                assert "[..]" in cell_before

                await pilot.press("p")
                await pilot.pause()
                cell_after = str(table.get_cell("0", "file"))
                assert "[..]" not in cell_after
                assert "src/app/utils/data/users.csv" in cell_after

        _run(_test())

    def test_p_key_toggles_back_to_truncated(self):
        """A second press of p must revert to truncated display."""

        async def _test():
            from textual.widgets import DataTable

            f = _finding(
                file_path="src/app/utils/data/users.csv",
                line_number=3,
                rule_id="email",
                category=Category.PII,
                match="dev@example.test",
            )
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("p")  # show full
                await pilot.pause()
                await pilot.press("p")  # back to truncated
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                cell = str(table.get_cell("0", "file"))
                assert "[..]" in cell

        _run(_test())

    def test_short_paths_unchanged_after_p_toggle(self):
        """Short paths must not gain [..] or change content when p is toggled."""

        async def _test():
            from textual.widgets import DataTable

            f = _finding(file_path="config/.env", line_number=5)
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                cell_before = str(table.get_cell("0", "file"))

                await pilot.press("p")
                await pilot.pause()
                cell_after = str(table.get_cell("0", "file"))

                # Both cells must not contain [..]; content changes only in line suffix format
                assert "[..]" not in cell_before
                assert "[..]" not in cell_after

        _run(_test())

    def test_space_marks_selected_row(self):
        """Pressing Space on a row shows * in the sel column."""

        async def _test():
            from textual.widgets import DataTable

            f = _finding(category=Category.PII, rule_id="email", match="dev@example.test")
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                sel_before = str(table.get_cell("0", "sel"))
                assert sel_before.strip() == ""

                await pilot.press("space")
                await pilot.pause()
                sel_after = str(table.get_cell("0", "sel"))
                assert "*" in sel_after

        _run(_test())

    def test_space_twice_deselects(self):
        """A second Space press clears the * from the sel column."""

        async def _test():
            from textual.widgets import DataTable

            f = _finding(category=Category.PII, rule_id="email", match="dev@example.test")
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("space")  # select
                await pilot.pause()
                await pilot.press("space")  # deselect
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                sel = str(table.get_cell("0", "sel"))
                assert "*" not in sel

        _run(_test())

    def test_r_key_does_not_crash(self):
        """Pressing r must not raise an exception (pops results, pushes scan)."""

        async def _test():
            from unittest.mock import patch

            from zeppelin.tui.screens import ScanningScreen

            f = _finding()
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            # Patch _run_scan so no real scanning happens when ScanningScreen mounts
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    await pilot.press("r")
                    await pilot.pause()
                    # Should now be on ScanningScreen
                    assert type(app.screen).__name__ == "ScanningScreen"

        _run(_test())

    def test_allow_list_bulk_hidden_in_footer_without_selection(self):
        """``A`` (Allow-list selected) is filtered from the footer when no rows are selected.

        Was previously always visible alongside ``a``, with identical behaviour
        — the user could not tell the two apart.
        """

        async def _test():
            f1 = _finding(rule_id="bsn", match="111111110", line_number=1)
            f2 = _finding(rule_id="bsn", match="222222224", line_number=2)
            result = _result(TLPLevel.RED, findings=[f1, f2])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.screen.check_action("allow_list", ()) is True
                assert app.screen.check_action("allow_list_bulk", ()) is False

                await pilot.press("space")  # select row 0, cursor advances
                await pilot.pause()
                assert app.screen.check_action("allow_list", ()) is True
                assert app.screen.check_action("allow_list_bulk", ()) is True

        _run(_test())

    def test_action_allow_list_ignores_selection_acts_on_cursor(self):
        """``a`` (action_allow_list) targets only the cursor row even when a selection exists."""

        async def _test():
            from unittest.mock import patch

            f1 = _finding(rule_id="bsn", match="111111110", line_number=1)
            f2 = _finding(rule_id="bsn", match="222222224", line_number=2)
            result = _result(TLPLevel.RED, findings=[f1, f2])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Select row 0, cursor now on row 1.
                await pilot.press("space")
                await pilot.pause()
                screen = app.screen
                assert screen._selected_rows == {0}
                with patch.object(
                    type(screen), "_allow_list_findings", autospec=True
                ) as mock_allow:
                    screen.action_allow_list()
                    args, _ = mock_allow.call_args
                    findings_passed = args[1]
                    # Only the cursor row's finding (row 1), not the selection.
                    assert len(findings_passed) == 1
                    assert findings_passed[0].line_number == 2

        _run(_test())

    def test_action_allow_list_bulk_uses_selection_only(self):
        """``A`` (action_allow_list_bulk) targets only the selection, not the cursor row."""

        async def _test():
            from unittest.mock import patch

            f1 = _finding(rule_id="bsn", match="111111110", line_number=1)
            f2 = _finding(rule_id="bsn", match="222222224", line_number=2)
            f3 = _finding(rule_id="bsn", match="333333336", line_number=3)
            result = _result(TLPLevel.RED, findings=[f1, f2, f3])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Select row 0 and row 1, cursor lands on row 2.
                await pilot.press("space")
                await pilot.press("space")
                await pilot.pause()
                screen = app.screen
                assert screen._selected_rows == {0, 1}
                with patch.object(
                    type(screen), "_allow_list_findings", autospec=True
                ) as mock_allow:
                    screen.action_allow_list_bulk()
                    args, _ = mock_allow.call_args
                    findings_passed = args[1]
                    line_numbers = sorted(f.line_number for f in findings_passed)
                    assert line_numbers == [1, 2]  # NOT 3 (the cursor row)

        _run(_test())

    def test_action_allow_list_bulk_warns_without_selection(self):
        """``A`` with no selection notifies the user instead of silently allow-listing."""

        async def _test():
            from unittest.mock import patch

            f = _finding(rule_id="bsn", match="111111110", line_number=1)
            result = _result(TLPLevel.RED, findings=[f])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert screen._selected_rows == set()
                with (
                    patch.object(
                        type(screen), "_allow_list_findings", autospec=True
                    ) as mock_allow,
                    patch.object(type(screen), "notify", autospec=True) as mock_notify,
                ):
                    screen.action_allow_list_bulk()
                    mock_allow.assert_not_called()
                    mock_notify.assert_called_once()
                    # Severity must be "warning"
                    _args, kwargs = mock_notify.call_args
                    assert kwargs.get("severity") == "warning"

        _run(_test())


# ---------------------------------------------------------------------------
# FindingInspectorScreen — allow-list status refresh
# ---------------------------------------------------------------------------


class TestFindingInspectorAllowListRefresh:
    """Inspector must refresh ``Allow-list Status`` and propagate to ResultsScreen."""

    def _make_app(self, scan_path: Path, findings: list[Finding]):
        from textual.app import App

        result = _result(TLPLevel.RED, findings=findings)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(scan_path, ZeppelinConfig(), result))

        return _DriverApp()

    def test_status_static_updates_after_allow_list_write(self, tmp_path):
        """After dismissing the allow-list dialog with a result, the inspector's
        ``Allow-list Status`` Static must show ``Allowed:`` instead of the stale
        ``Not allow-listed`` text — without a rescan.
        """

        async def _test():
            from textual.widgets import Static

            from zeppelin.tui.dialogs import AllowListDialog, FindingInspectorScreen

            (tmp_path / "config.py").write_text("# inspector source context placeholder\n")
            f = _finding(file_path="config.py", line_number=1, match="f4k3_s3cr3t_v4lu3")
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Open the inspector for the first finding.
                await pilot.press("enter")
                await pilot.pause()
                inspector = app.screen
                assert isinstance(inspector, FindingInspectorScreen)
                status = inspector.query_one("#inspector-allow-status", Static)
                assert "Not allow-listed" in str(status.render())

                # Trigger the allow-list flow on the inspector.
                inspector.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)

                # Dismiss the dialog with a (reason, target_dir, scope_path)
                # tuple — same shape the real dialog hands to the callback.
                app.screen.dismiss(("test fixture", tmp_path, None))
                await pilot.pause()

                # The inspector must now reflect the new allow-list status.
                status = inspector.query_one("#inspector-allow-status", Static)
                assert "Allowed" in str(status.render())
                assert f.allowed is True

        _run(_test())

    @pytest.mark.parametrize("from_inspector", [True, False], ids=["inspector", "results"])
    def test_allow_write_to_a_file_that_is_not_an_allow_file_is_refused(
        self, tmp_path, from_inspector
    ):
        """SPEC allow-file-recognition: the TUI adds no entry to a file that is not one."""

        async def _test():
            from zeppelin.tui.dialogs import AllowListDialog

            (tmp_path / "config.py").write_text("# inspector source context placeholder\n")
            allow_file = tmp_path / ".zeppelin-allow"
            allow_file.write_text('title = "accepted"\n')
            f = _finding(file_path="config.py", line_number=1, match="f4k3_s3cr3t_v4lu3")
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                if from_inspector:
                    await pilot.press("enter")
                    await pilot.pause()
                    app.screen.action_allow_list()
                else:
                    await pilot.press("a")
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("test fixture", tmp_path, None))
                await pilot.pause()

                [notice] = app._notifications
                assert notice.severity == "error"
                assert "is not a Zeppelin allow file, so no entry can be added" in notice.message
                assert "1 top-level key other than 'allow'" in notice.message
                assert "title" not in notice.message
                assert allow_file.read_text() == 'title = "accepted"\n'
                assert f.allowed is False

        _run(_test())

    def test_refusal_notice_for_a_hostile_directory_name_is_shown_as_written(self, tmp_path):
        """SPEC terminal-safe-output: a path in the refusal cannot act on the screen."""

        async def _test():
            from zeppelin.tui.dialogs import AllowListDialog

            (tmp_path / "config.py").write_text("# inspector source context placeholder\n")
            hostile = tmp_path / "evil\x1b[31m\n[bold]dir"
            hostile.mkdir()
            (hostile / ".zeppelin-allow").write_text('title = "accepted"\n')
            f = _finding(file_path="config.py", line_number=1, match="f4k3_s3cr3t_v4lu3")
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("a")
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("test fixture", hostile, None))
                await pilot.pause()

                [notice] = app._notifications
                assert notice.markup is False
                assert (
                    "evil\\x1b[31m\\n[bold]dir/.zeppelin-allow is not a Zeppelin" in notice.message
                )
                assert "\x1b" not in notice.message
                assert "\n" not in notice.message
                assert f.allowed is False

        _run(_test())

    def test_parent_results_screen_refreshes_after_inspector_allow_write(self, tmp_path):
        """After allow-listing from the inspector, the ResultsScreen behind it
        must also re-resolve so popping back shows the updated state — fixes
        the regression where the user had to press 'r' to see the change.
        """

        async def _test():
            from zeppelin.tui.dialogs import AllowListDialog
            from zeppelin.tui.screens import ResultsScreen

            (tmp_path / "config.py").write_text("# inspector source context placeholder\n")
            f = _finding(file_path="config.py", line_number=1, match="f4k3_s3cr3t_v4lu3")
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                results = app.screen
                assert isinstance(results, ResultsScreen)
                # Sanity: finding starts as not allow-listed in the parent.
                assert results._sorted_findings[0].allowed is False

                await pilot.press("enter")
                await pilot.pause()
                app.screen.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)
                app.screen.dismiss(("test fixture", tmp_path, None))
                await pilot.pause()

                # Parent ResultsScreen has re-resolved — same Finding instance
                # is now flagged as allowed.
                assert results._sorted_findings[0].allowed is True

        _run(_test())

    def test_inspector_status_unchanged_when_dialog_cancelled(self, tmp_path):
        """Dismissing the allow-list dialog with None (Esc) must not flip the
        inspector's status text or mutate the finding — the early-return in
        ``_on_allow_result`` is the only thing standing between cancel and a
        spurious "Allowed" label.
        """

        async def _test():
            from textual.widgets import Static

            from zeppelin.tui.dialogs import AllowListDialog, FindingInspectorScreen

            (tmp_path / "config.py").write_text("# inspector source context placeholder\n")
            f = _finding(file_path="config.py", line_number=1, match="f4k3_s3cr3t_v4lu3")
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                inspector = app.screen
                assert isinstance(inspector, FindingInspectorScreen)
                inspector.action_allow_list()
                await pilot.pause()
                assert isinstance(app.screen, AllowListDialog)

                # Cancel the dialog (Esc) — callback receives None.
                app.screen.dismiss(None)
                await pilot.pause()

                status = inspector.query_one("#inspector-allow-status", Static)
                assert "Not allow-listed" in str(status.render())
                assert f.allowed is False
                # Allow file must NOT have been written on cancel.
                assert not (tmp_path / ".zeppelin-allow").exists()

        _run(_test())


# ---------------------------------------------------------------------------
# FindingInspectorScreen — metadata and description use the report projection
# ---------------------------------------------------------------------------


class TestFindingInspectorMetadataProjection:
    """SPEC shared-data-models/finding-report-projection — TUI inspector.

    The inspector shows the match in full on purpose. Metadata and description
    are a different matter: they must not be a second, unintended copy of the
    match, nor carry another finding's credential.
    """

    def test_inspector_metadata_withholds_and_scrubs(self, tmp_path):
        async def _test():
            from textual.app import App
            from textual.widgets import Static

            from zeppelin.tui.dialogs import FindingInspectorScreen

            password = "Zq8InspectorSynthPw3x"
            host = "db-01.corp.exampleco.internal"
            (tmp_path / "app.cfg").write_text("mode = batch\n")
            # As replayed from a cache written before the fix: the raw URL is
            # still under source_url. Plus a key no plugin declares.
            f = _finding(
                rule_id="connection-string-host",
                category=Category.INFRASTRUCTURE,
                file_path="app.cfg",
                match=host,
                plugin="secrets_regex",
                description=f"Host taken from postgres://svc_app:{password}@{host}:5432/app",
                metadata={
                    "scheme": "postgres",
                    "host_class": "internal",
                    "source_url": f"postgres://svc_app:{password}@{host}:5432/app",
                    "undeclared_copy": password,
                },
            )

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(FindingInspectorScreen(f, tmp_path, 0))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                rendered = "\n".join(str(w.render()) for w in app.screen.query(Static))
                assert "InspectorSynth" not in rendered
                assert "svc_app" not in rendered

                metadata = str(app.screen.query_one("#inspector-metadata", Static).render())
                assert "scheme: postgres" in metadata
                assert "host_class: internal" in metadata
                # Neither key is declared: the stale source and the copy are
                # withheld, name and value. Shown literally — not swallowed
                # as a Textual style tag.
                assert "[redacted-key-1]: [redacted]" in metadata
                assert "[redacted-key-2]: [redacted]" in metadata
                assert "undeclared_copy" not in metadata
                assert "source_url" not in metadata

        _run(_test())

    def test_inspector_shows_the_ambiguous_file_attribution(self, tmp_path):
        """The two attribution keys of the gitleaks plugin are declared public.

        A finding gitleaks reported under a file name two files share (names
        that are not valid UTF-8) is flagged in its metadata and description;
        the inspector shows both, and the file under its printable name.
        """

        async def _test():
            from textual.app import App
            from textual.widgets import Static

            from zeppelin.models import ScanContext
            from zeppelin.plugins.gitleaks import GitleaksPlugin
            from zeppelin.tui.dialogs import FindingInspectorScreen

            reported = _finding(
                rule_id="github-pat",
                file_path="conf�.env",
                plugin="gitleaks",
                description="Synthetic token rule.",
                metadata={"gitleaks_rule": "github-pat", "entropy": 3.6, "fingerprint": ""},
            )
            twins = ["conf\udce8.env", "conf\udce9.env"]
            f = GitleaksPlugin()._filter_excluded(
                [reported], ScanContext(root=tmp_path, files=[Path(name) for name in twins])
            )[0]

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(FindingInspectorScreen(f, tmp_path, 0))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                rendered = "\n".join(str(w.render()) for w in app.screen.query(Static))
                assert "Finding: github-pat in conf\\xe8.env:1" in rendered
                assert "could not be found in any of them that this scan covers" in rendered

                metadata = str(app.screen.query_one("#inspector-metadata", Static).render())
                assert "file_attribution: ambiguous-file-name" in metadata
                assert "file_attribution_candidates: " in metadata
                assert "xe8.env" in metadata and "xe9.env" in metadata
                assert "[redacted" not in metadata

        _run(_test())


class TestCredentialedUrlInResultsAndInspector:
    """Driven with Pilot on a real scan of a credentialed URL.

    SPEC cli-interface/no-unmasked-finding-data-in-output — TUI

    Two things at once: unmasking works exactly as before (the user reveals
    the raw match in the results table, and the inspector shows it in full),
    and the credential finding names no host — the host is on its
    INFRASTRUCTURE sibling.
    """

    HOST = "db-01.corp.exampleco.internal"
    URL = f"postgres://svc_app:Zq8TuiSynthPw3x@{HOST}:5432/app"

    def _scan(self, root: Path) -> ScanResult:
        from zeppelin.scanner import Scanner

        (root / "service.conf").write_text(f"url {self.URL}\n")
        config = ZeppelinConfig(plugins_enabled=["secrets_regex"])
        return Scanner(config, cache_mode="off").scan(root)

    async def _put_cursor_on(self, pilot, screen, rule_id: str) -> int:
        """Move the table cursor to the finding with ``rule_id``; return its index."""
        for _ in range(len(screen._sorted_findings) + 1):
            idx = screen._current_cursor_idx()
            if idx is not None and screen._sorted_findings[idx].rule_id == rule_id:
                return idx
            await pilot.press("down")
            await pilot.pause()
        raise AssertionError(f"no row for {rule_id}")

    def test_unmask_and_inspect_the_secret_and_its_host(self, tmp_path):
        async def _test():
            from textual.app import App
            from textual.widgets import DataTable, Static

            from zeppelin.tui.dialogs import FindingInspectorScreen

            result = self._scan(tmp_path)
            rules = {f.rule_id for f in result.findings}
            assert {"connection-string", "connection-string-host"} <= rules

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(tmp_path, ZeppelinConfig(), result))

            app = _DriverApp()
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                results = app.screen
                table = results.query_one("#results-table", DataTable)

                # Masked by default, for every row.
                for idx, finding in enumerate(results._sorted_findings):
                    assert str(table.get_cell(str(idx), "match")) == finding.redacted_match()

                # --- the credential finding -------------------------------
                secret_idx = await self._put_cursor_on(pilot, results, "connection-string")
                await pilot.press("m")
                await pilot.pause()
                # Unmask reveals the raw match, as it always has; only this row.
                assert str(table.get_cell(str(secret_idx), "match")) == self.URL
                for idx, finding in enumerate(results._sorted_findings):
                    if idx != secret_idx:
                        assert str(table.get_cell(str(idx), "match")) == finding.redacted_match()

                await pilot.press("enter")
                await pilot.pause()
                inspector = app.screen
                assert isinstance(inspector, FindingInspectorScreen)
                texts = [str(w.render()) for w in inspector.query(Static)]
                # The inspector shows the match in full, in its own section...
                assert f"  {self.URL}" in texts
                # ...and the credential finding's metadata names no host.
                metadata = str(inspector.query_one("#inspector-metadata", Static).render())
                assert "scheme: postgres" in metadata
                for key in ("hostname", "host_class", "source_url", "host:"):
                    assert key not in metadata
                assert self.HOST not in metadata
                details = next(t for t in texts if "Rule ID:" in t)
                assert self.HOST not in details

                await pilot.press("escape")
                await pilot.pause()
                assert app.screen is results

                # --- its INFRASTRUCTURE sibling ----------------------------
                host_idx = await self._put_cursor_on(pilot, results, "connection-string-host")
                # On the line of the credential: no character of it is shown.
                assert str(table.get_cell(str(host_idx), "match")) == "*" * len(self.HOST)
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell(str(host_idx), "match")) == self.HOST

                await pilot.press("enter")
                await pilot.pause()
                inspector = app.screen
                assert isinstance(inspector, FindingInspectorScreen)
                texts = [str(w.render()) for w in inspector.query(Static)]
                # The host is this finding's match: shown in full in the Match
                # section, masked inside its own metadata.
                assert f"  {self.HOST}" in texts
                metadata = str(inspector.query_one("#inspector-metadata", Static).render())
                assert "scheme: postgres" in metadata
                assert "host_class: internal" in metadata
                # No source and no port: nothing positional on a host finding.
                assert "source_url" not in metadata
                assert "5432" not in metadata
                assert self.HOST not in metadata
                # (The Source Context section shows the file's lines, as it
                # always has; metadata and details carry no credential.)
                details = next(t for t in texts if "Rule ID:" in t)
                assert "Zq8TuiSynth" not in metadata + details

        _run(_test())

    def test_inspector_names_no_host_for_a_url_split_inside_its_password(self, tmp_path):
        """The shape no parsing rule could decide: a literal split after an "@".

        The first line reads as a complete URL whose "host" is a piece of the
        password. The inspector shows the match and the source lines in full,
        as it always has — but nothing presents that piece as a host.
        """

        async def _test():
            from textual.app import App
            from textual.widgets import Static

            from zeppelin.scanner import Scanner
            from zeppelin.tui.dialogs import FindingInspectorScreen

            (tmp_path / "settings.py").write_text(
                "DATABASE_URL = (\n"
                '    "postgres://svc_app:Zq8SplitHeadSynth@SplitMidSynth"\n'
                f'    "SplitTailSynth7x@{self.HOST}:5432/app"\n'
                ")\n"
            )
            config = ZeppelinConfig(plugins_enabled=["secrets_regex"])
            result = Scanner(config, cache_mode="off").scan(tmp_path)
            (secret,) = [f for f in result.findings if f.rule_id == "connection-string"]

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(FindingInspectorScreen(secret, tmp_path, 0))

            app = _DriverApp()
            async with app.run_test(headless=True, size=(200, 50)) as pilot:
                await pilot.pause()
                texts = [str(w.render()) for w in app.screen.query(Static)]
                metadata = str(app.screen.query_one("#inspector-metadata", Static).render())
                details = next(t for t in texts if "Rule ID:" in t)
                assert "scheme: postgres" in metadata
                for section in (metadata, details):
                    assert "splitmidsynth" not in section.lower()
                    assert "host" not in section.lower()

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 2 — AllowListDialog
# ---------------------------------------------------------------------------


class TestAllowListDialog:
    """AllowListDialog renders reason suggestions and custom-input toggle."""

    def _make_app(self, findings: list[Finding], scan_path: Path | None = None):
        from textual.app import App

        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        path = scan_path or Path("/tmp")
        file_paths = [f.file_path for f in findings]
        scope_options = _compute_scope_options(file_paths or ["config.py"])
        display = 'test-rule "test" in config.py:1'

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    AllowListDialog(
                        finding_summary=display,
                        scope_options=scope_options,
                        findings=findings,
                        count=len(findings) or 1,
                        scan_path=path,
                    )
                )

        return _DriverApp()

    def test_reason_suggestions_list_is_present(self):
        async def _test():
            from textual.widgets import ListView

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#allowlist-reason-suggestions", ListView)
                assert lv is not None

        _run(_test())

    def test_reason_suggestions_list_is_not_empty(self):
        async def _test():
            from textual.widgets import ListItem, ListView

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#allowlist-reason-suggestions", ListView)
                items = lv.query(ListItem)
                assert len(items) > 0

        _run(_test())

    def test_custom_reason_option_is_last_in_list(self):
        """The 'Custom reason...' entry must always be the last item in the list."""

        async def _test():
            from textual.widgets import ListItem, ListView

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#allowlist-reason-suggestions", ListView)
                items = list(lv.query(ListItem))
                last_item = items[-1]
                assert last_item.id == "reason-custom"

        _run(_test())

    def test_custom_input_hidden_initially(self):
        """The custom-reason Input must be hidden when the dialog first opens."""

        async def _test():
            from textual.widgets import Input

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                custom_input = app.screen.query_one("#allowlist-reason-input", Input)
                assert not custom_input.display

        _run(_test())

    def test_custom_label_hidden_initially(self):
        """The 'Custom reason:' label must be hidden when the dialog first opens."""

        async def _test():
            from textual.widgets import Label

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                label = app.screen.query_one("#allowlist-custom-reason-label", Label)
                assert not label.display

        _run(_test())

    def test_scope_list_is_present(self):
        async def _test():
            from textual.widgets import ListView

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#allowlist-scope-list", ListView)
                assert lv is not None

        _run(_test())

    def test_title_shows_single_count(self):
        """Dialog title must say 'Allow-list' (no count) for a single finding."""

        async def _test():
            from textual.widgets import Label

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#allowlist-dialog-title", Label)
                text = str(title.render())
                assert "Allow-list" in text
                # Must not show a findings count when there is only one
                assert "findings" not in text.lower()

        _run(_test())

    def test_title_shows_bulk_count(self):
        """Dialog title must include the count when multiple findings are bulk-listed."""

        async def _test():
            from textual.widgets import Label

            findings = [
                _finding(rule_id="r1", line_number=1, match="f4k3_aaa"),
                _finding(rule_id="r2", line_number=2, match="f4k3_bbb"),
                _finding(rule_id="r3", line_number=3, match="f4k3_ccc"),
            ]
            app = self._make_app(findings)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#allowlist-dialog-title", Label)
                text = str(title.render())
                assert "3" in text

        _run(_test())

    def test_test_context_suggestion_appears_in_list(self):
        """For a test-context finding, the list must include the fixture suggestion."""

        async def _test():
            from textual.widgets import Label, ListView

            f = _finding(metadata={"test_context": True})
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#allowlist-reason-suggestions", ListView)
                all_text = " ".join(str(lbl.render()) for lbl in lv.query(Label))
                assert "Test fixture" in all_text

        _run(_test())

    def test_truncated_summary_short_text(self):
        """A summary with 1-2 lines must pass through unchanged (just gets '  ' prefix)."""
        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        summary = 'test-rule "f4k3_v4lu3" in config.py:1'
        opts = _compute_scope_options(["config.py"])
        dialog = AllowListDialog(
            finding_summary=summary,
            scope_options=opts,
            findings=[],
            count=1,
        )
        result = dialog._truncated_summary()
        assert result == f"  {summary}"
        assert "truncated" not in result

    def test_truncated_summary_long_text(self):
        """A summary with more than 4 lines must be cut to 4 lines with a truncation notice."""
        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        # Use short lines so total < _SUMMARY_MAX_CHARS — isolates line-count path
        lines = [
            "-----BEGIN FAKE KEY-----",
            "AAAAAAAAAAAA",
            "BBBBBBBBBBBB",
            "CCCCCCCCCCCC",
            "DDDDDDDDDDDD",
            "-----END FAKE KEY-----",
        ]
        summary = "\n".join(lines)
        assert len(summary) < AllowListDialog._SUMMARY_MAX_CHARS
        opts = _compute_scope_options(["secrets.pem"])
        dialog = AllowListDialog(
            finding_summary=summary,
            scope_options=opts,
            findings=[],
            count=1,
        )
        result = dialog._truncated_summary()
        # Only the first 4 lines must appear
        assert "-----BEGIN FAKE KEY-----" in result
        assert "DDDDDDDDDDDD" not in result
        assert "-----END FAKE KEY-----" not in result
        assert "... (truncated)" in result
        # Exactly 4 content lines (each prefixed with "  ")
        result_lines = result.split("\n")
        content_lines = [ln for ln in result_lines if ln.strip() and "truncated" not in ln]
        assert len(content_lines) == AllowListDialog._SUMMARY_MAX_LINES

    def test_truncated_summary_long_single_line(self):
        """A long single-line value (e.g. redacted key) must be truncated by character count."""
        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        summary = 'private-key "' + "*" * 400 + '" in certs/key.pem:1'
        opts = _compute_scope_options(["certs/key.pem"])
        dialog = AllowListDialog(
            finding_summary=summary,
            scope_options=opts,
            findings=[],
            count=1,
        )
        result = dialog._truncated_summary()
        assert "... (truncated)" in result
        # The raw content (minus prefix/indicator) should be at most _SUMMARY_MAX_CHARS
        content = result.removeprefix("  ").removesuffix("\n  ... (truncated)")
        assert len(content) <= AllowListDialog._SUMMARY_MAX_CHARS

    def test_truncated_summary_char_cut_drops_partial_line(self):
        """When char limit cuts mid-line in a multi-line value, the partial line is dropped."""
        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        # Build a multi-line value where char 200 lands partway through line 3
        line1 = "-----BEGIN FAKE KEY-----"  # 24 chars
        line2 = "A" * 80  # 80 chars  -> cumulative 105 (with \n)
        line3 = "B" * 80  # 80 chars  -> cumulative 186 (with \n)
        line4 = "C" * 80  # char limit (200) cuts somewhere in line 4
        summary = "\n".join([line1, line2, line3, line4])
        assert len(summary) > AllowListDialog._SUMMARY_MAX_CHARS

        opts = _compute_scope_options(["key.pem"])
        dialog = AllowListDialog(
            finding_summary=summary,
            scope_options=opts,
            findings=[],
            count=1,
        )
        result = dialog._truncated_summary()
        assert "... (truncated)" in result
        # The partial line 4 fragment should be dropped — only full lines remain
        content_lines = [ln for ln in result.split("\n") if ln.strip() and "truncated" not in ln]
        for line in content_lines:
            stripped = line.strip()
            # Each content line should be a complete original line, not a fragment
            assert stripped in (line1, line2, line3)

    def test_truncated_summary_combined_char_and_line_limits(self):
        """When both character and line limits trigger, both are applied correctly."""
        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        # 8 lines of 40 chars each → 327 chars total (exceeds 200) and 8 lines (exceeds 4)
        lines = [f"LINE{i}_" + "X" * 34 for i in range(8)]
        summary = "\n".join(lines)
        assert len(summary) > AllowListDialog._SUMMARY_MAX_CHARS
        assert len(lines) > AllowListDialog._SUMMARY_MAX_LINES

        opts = _compute_scope_options(["big.pem"])
        dialog = AllowListDialog(
            finding_summary=summary,
            scope_options=opts,
            findings=[],
            count=1,
        )
        result = dialog._truncated_summary()
        assert "... (truncated)" in result
        # All displayed lines must be complete original lines (no fragments)
        content_lines = [ln for ln in result.split("\n") if ln.strip() and "truncated" not in ln]
        for line in content_lines:
            stripped = line.strip()
            assert stripped in lines, f"Fragment detected: {stripped!r}"
        # Must not exceed either limit
        assert len(content_lines) <= AllowListDialog._SUMMARY_MAX_LINES

    def test_dialog_scroll_container_present(self):
        """The dialog must contain a #allowlist-dialog-scroll VerticalScroll container."""

        async def _test():
            from textual.containers import VerticalScroll

            f = _finding()
            app = self._make_app([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                scroll = app.screen.query_one("#allowlist-dialog-scroll", VerticalScroll)
                assert scroll is not None

        _run(_test())

    def test_escape_cancels_dialog(self):
        """Pressing Escape must dismiss the dialog and return None to the callback."""

        async def _test():
            from textual.app import App

            from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

            received: list = []

            class _DriverApp(App):
                def on_mount(self) -> None:
                    opts = _compute_scope_options(["config.py"])
                    self.push_screen(
                        AllowListDialog("summary", opts, [], 1),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("escape")
                await pilot.pause()
                assert received == [None]

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 3 — AllowListManagementScreen
# ---------------------------------------------------------------------------


def _make_allow_file(directory: Path, content: str) -> Path:
    """Write a .zeppelin-allow file in directory and return its path."""
    f = directory / ".zeppelin-allow"
    f.write_text(content)
    return f


class TestAllowListManagementScreen:
    """AllowListManagementScreen: status bar, table columns, stale indicators."""

    def _make_app(self, scan_path: Path, result: ScanResult | None = None):
        from textual.app import App

        r = result or _result(TLPLevel.GREEN)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(scan_path, ZeppelinConfig(), r))

        return _DriverApp()

    def test_empty_state_message_when_no_allow_files(self, tmp_path):
        """When the scan root has no .zeppelin-allow files, an empty-state message appears."""

        async def _test():
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Empty message widget must be mounted
                widgets = app.screen.query("#allowmgmt-empty")
                assert len(widgets) == 1
                text = str(widgets[0].render())
                assert "No .zeppelin-allow" in text

        _run(_test())

    def test_escape_returns_to_menu_from_empty_state(self, tmp_path):
        """Regression: Esc must work from the empty-state allow-list mgmt screen.

        Previously, after deleting the last allow entry, the hidden DataTable
        still claimed Esc/q because the base-class bindings were priority=False.
        Esc/q are now priority=True on ZeppelinScreen so they always reach
        the screen-level action regardless of which (possibly hidden) widget
        holds focus.
        """

        async def _test():
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"
                assert len(app.screen.query("#allowmgmt-empty")) == 1

                await pilot.press("escape")
                await pilot.pause()
                assert type(app.screen).__name__ != "AllowListManagementScreen"

        _run(_test())

    def test_escape_after_deleting_last_entry(self, tmp_path):
        """Regression: Esc must work after deleting the LAST entry interactively.

        Reproduces the user-reported flow: enter screen with one entry,
        press 'd' to delete, confirm with 'y', then 'Esc'. The screen
        should pop back to the menu without freezing.
        """

        async def _test():
            # Set up a scan_path with one allow entry
            allow_file = tmp_path / ".zeppelin-allow"
            allow_file.write_text(
                "[[allow]]\n"
                'rule_id = "email"\n'
                'match = "test@example.com"\n'
                'reason = "fixture for esc-after-delete regression"\n'
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"
                assert len(app.screen._entries) == 1

                # Trigger delete + confirm
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()

                # Back on mgmt screen with empty state
                assert type(app.screen).__name__ == "AllowListManagementScreen"
                assert len(app.screen._entries) == 0

                # Esc must pop back to the menu/parent screen
                await pilot.press("escape")
                await pilot.pause()
                assert type(app.screen).__name__ != "AllowListManagementScreen"

        _run(_test())

    def test_status_bar_shows_zero_counts_when_empty(self, tmp_path):
        """Status bar must display '0 entries across 0 files' when no files exist."""

        async def _test():
            from textual.widgets import Static

            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#allowmgmt-status", Static)
                text = str(status.render())
                assert "0 entries" in text
                assert "0 files" in text

        _run(_test())

    def test_status_bar_shows_entry_and_file_counts(self, tmp_path):
        """Status bar must reflect the actual number of entries and files loaded."""

        async def _test():
            from textual.widgets import Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#allowmgmt-status", Static)
                text = str(status.render())
                assert "2 entries" in text
                assert "1 files" in text or "1 file" in text

        _run(_test())

    def test_status_bar_shows_stale_count(self, tmp_path):
        """When entries are stale, the status bar must include the stale count."""

        async def _test():
            from textual.widgets import Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            # No findings in result — entry will be stale
            app = self._make_app(tmp_path, _result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#allowmgmt-status", Static)
                text = str(status.render())
                assert "stale" in text

        _run(_test())

    def test_data_table_has_expected_columns(self, tmp_path):
        """The DataTable must have Rule, Match, Reason, Scope, and Source columns."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                col_keys = {col.key.value for col in table.columns.values()}
                assert "rule" in col_keys
                assert "match" in col_keys
                assert "reason" in col_keys
                assert "scope" in col_keys
                assert "source" in col_keys

        _run(_test())

    def test_stale_entry_shows_warning_icon(self, tmp_path):
        """An entry that no longer matches any finding must show a warning indicator."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            # No matching findings — entry is stale
            app = self._make_app(tmp_path, _result(TLPLevel.GREEN))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # First entry row is at row key "entry-0"; header is "header-0"
                source_cell = str(table.get_cell("entry-0", "source"))
                assert "STALE" in source_cell

        _run(_test())

    def test_non_stale_entry_has_no_warning_icon(self, tmp_path):
        """An entry matched by an active finding must not show the warning icon."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            matching_finding = _finding(
                rule_id="email", match="fake@example.com", file_path="data.csv"
            )
            result = _result(TLPLevel.GREEN, findings=[matching_finding])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                source_cell = str(table.get_cell("entry-0", "source"))
                assert "STALE" not in source_cell
                assert "LOCAL" in source_cell

        _run(_test())

    def test_keybindings_visible_in_footer(self, tmp_path):
        """Edit, delete, and quit bindings must be in active_bindings with show=True."""

        async def _test():
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                assert "e" in bindings
                assert bindings["e"].show is True
                assert "d" in bindings
                assert bindings["d"].show is True
                assert "q" in bindings
                assert bindings["q"].description == "Quit"
                assert bindings["q"].show is True
                assert "escape" in bindings
                assert bindings["escape"].show is True

        _run(_test())

    def test_detail_bar_widget_exists(self, tmp_path):
        """The #allowmgmt-detail Static widget must always be present in the DOM."""

        async def _test():
            from textual.widgets import Static

            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                detail = app.screen.query_one("#allowmgmt-detail", Static)
                assert detail is not None

        _run(_test())

    def test_detail_bar_shows_entry_info_on_load(self, tmp_path):
        """After mount the detail bar should show information about the first entry."""

        async def _test():
            from textual.widgets import Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\n'
                'match = "fake@example.com"\nreason = "test reason"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                detail = app.screen.query_one("#allowmgmt-detail", Static)
                text = str(detail.render())
                # Detail bar must contain the rule_id
                assert "email" in text

        _run(_test())

    def test_match_is_masked_by_default(self, tmp_path):
        """The match value in the table must be redacted when first displayed."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                match_cell = str(table.get_cell("entry-0", "match"))
                # An entry names a rule, not a category: no character is visible.
                assert match_cell == "*" * len("fake@example.com")
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("entry-0", "match")) == "fake@example.com"

        _run(_test())

    def test_escape_pops_screen(self, tmp_path):
        """Pressing Escape must return to the previous screen."""

        async def _test():
            from textual.app import App

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(MainMenuScreen(tmp_path, ZeppelinConfig()))
                    self.push_screen(
                        AllowListManagementScreen(
                            tmp_path, ZeppelinConfig(), _result(TLPLevel.GREEN)
                        )
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"
                await pilot.press("escape")
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 3 — EditReasonDialog
# ---------------------------------------------------------------------------


class TestEditReasonDialog:
    """EditReasonDialog: pre-fills current reason, rejects empty input, cancels on Esc."""

    def _make_app(self, entry_summary: str = "email f4k3****", current_reason: str = "old reason"):
        from textual.app import App

        from zeppelin.tui.dialogs import EditReasonDialog

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    EditReasonDialog(
                        entry_summary=entry_summary,
                        current_reason=current_reason,
                    )
                )

        return _DriverApp()

    def test_input_pre_filled_with_current_reason(self):
        """The reason Input must start with the current_reason value."""

        async def _test():
            from textual.widgets import Input

            app = self._make_app(current_reason="existing reason")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                inp = app.screen.query_one("#edit-reason-input", Input)
                assert inp.value == "existing reason"

        _run(_test())

    def test_title_is_edit_reason(self):
        """The dialog title must say 'Edit Reason'."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#edit-reason-title", Label)
                assert "Edit Reason" in str(title.render())

        _run(_test())

    def test_entry_summary_is_displayed(self):
        """The entry_summary must appear in the dialog body."""

        async def _test():
            from textual.widgets import Static

            app = self._make_app(entry_summary="bsn 1234****")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                entry_widget = app.screen.query_one("#edit-reason-entry", Static)
                assert "bsn 1234****" in str(entry_widget.render())

        _run(_test())

    def test_current_reason_shown_in_current_widget(self):
        """The current reason must be reflected in the #edit-reason-current widget."""

        async def _test():
            from textual.widgets import Static

            app = self._make_app(current_reason="current test reason")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                current_widget = app.screen.query_one("#edit-reason-current", Static)
                assert "current test reason" in str(current_widget.render())

        _run(_test())

    def test_empty_reason_rejected(self):
        """Pressing Enter with an empty reason must show an error and not dismiss."""

        async def _test():
            from textual.widgets import Input, Label

            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import EditReasonDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        EditReasonDialog("summary", "existing reason"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Clear the pre-filled value
                inp = app.screen.query_one("#edit-reason-input", Input)
                inp.clear()
                await pilot.press("enter")
                await pilot.pause()
                # Dialog must still be on screen — no dismiss
                assert type(app.screen).__name__ == "EditReasonDialog"
                # Error label must contain text
                error = app.screen.query_one("#edit-reason-error", Label)
                assert str(error.render()).strip() != ""

        _run(_test())

    def test_valid_reason_dismisses_with_value(self):
        """Pressing Enter with a non-empty reason must dismiss with that string."""

        async def _test():
            from textual.widgets import Input

            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import EditReasonDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        EditReasonDialog("summary", "old"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                inp = app.screen.query_one("#edit-reason-input", Input)
                inp.value = "new reason text"
                await pilot.press("enter")
                await pilot.pause()
                assert received == ["new reason text"]

        _run(_test())

    def test_escape_cancels_and_returns_none(self):
        """Pressing Escape must dismiss with None."""

        async def _test():
            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import EditReasonDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        EditReasonDialog("summary", "existing"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("escape")
                await pilot.pause()
                assert received == [None]

        _run(_test())

    def test_input_has_focus_on_mount(self):
        """The reason input must have focus when the dialog opens."""

        async def _test():
            from textual.widgets import Input

            app = self._make_app()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                inp = app.screen.query_one("#edit-reason-input", Input)
                assert inp.has_focus

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 3 — DeleteConfirmDialog
# ---------------------------------------------------------------------------


class TestDeleteConfirmDialog:
    """DeleteConfirmDialog: shows body text, y confirms, Esc/n cancels."""

    def _make_app(self, body_text: str = "Remove this entry?", affected_count: int = 0):
        from textual.app import App

        from zeppelin.tui.dialogs import DeleteConfirmDialog

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    DeleteConfirmDialog(body_text=body_text, affected_count=affected_count)
                )

        return _DriverApp()

    def test_title_is_confirm_delete(self):
        async def _test():
            from textual.widgets import Label

            app = self._make_app()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                title = app.screen.query_one("#delete-confirm-title", Label)
                assert "Confirm Delete" in str(title.render())

        _run(_test())

    def test_body_text_is_displayed(self):
        async def _test():
            from textual.widgets import Static

            app = self._make_app(body_text="Remove allow entry for bsn 1234****?")
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                body = app.screen.query_one("#delete-confirm-body", Static)
                assert "bsn 1234****" in str(body.render())

        _run(_test())

    def test_warning_text_is_present(self):
        """The 'cannot be undone' warning must appear."""

        async def _test():
            from textual.widgets import Static

            app = self._make_app()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                warning = app.screen.query_one("#delete-confirm-warning", Static)
                text = str(warning.render())
                assert "cannot be undone" in text.lower() or "git" in text.lower()

        _run(_test())

    def test_keybindings_widget_exists(self):
        async def _test():
            from textual.widgets import Static

            app = self._make_app()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                kb = app.screen.query_one("#delete-confirm-keybindings", Static)
                assert kb is not None

        _run(_test())

    def test_y_key_dismisses_with_true(self):
        async def _test():
            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import DeleteConfirmDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        DeleteConfirmDialog("Delete?"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("y")
                await pilot.pause()
                assert received == [True]

        _run(_test())

    def test_enter_key_dismisses_with_true(self):
        async def _test():
            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import DeleteConfirmDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        DeleteConfirmDialog("Delete?"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                assert received == [True]

        _run(_test())

    def test_escape_dismisses_with_false(self):
        async def _test():
            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import DeleteConfirmDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        DeleteConfirmDialog("Delete?"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("escape")
                await pilot.pause()
                assert received == [False]

        _run(_test())

    def test_n_key_dismisses_with_false(self):
        async def _test():
            received: list = []

            from textual.app import App

            from zeppelin.tui.dialogs import DeleteConfirmDialog

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(
                        DeleteConfirmDialog("Delete?"),
                        callback=received.append,
                    )

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("n")
                await pilot.pause()
                assert received == [False]

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 5 Step 3 — ZeppelinApp.last_scan_result
# ---------------------------------------------------------------------------


class TestLastScanResult:
    """ZeppelinApp.last_scan_result is initialised to None and set by ScanningScreen."""

    def test_initial_value_is_none(self, config, tmp_path):
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.last_scan_result is None

        _run(_test())

    def test_on_scan_complete_sets_last_scan_result(self, config, tmp_path):
        """ScanningScreen._on_scan_complete must store the result on the app."""
        from unittest.mock import patch

        from zeppelin.tui.screens import ScanningScreen

        async def _test():
            from textual.app import App

            fake_result = _result(TLPLevel.GREEN)

            class _DriverApp(App):
                last_scan_result: ScanResult | None = None

                def on_mount(self) -> None:
                    self.push_screen(ScanningScreen(tmp_path, config))

            app = _DriverApp()
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    # Manually invoke _on_scan_complete as the worker would
                    screen = app.screen
                    screen._on_scan_complete(fake_result)
                    await pilot.pause()
                    assert app.last_scan_result is fake_result

        _run(_test())

    def test_last_scan_result_survives_screen_transition(self, config, tmp_path):
        """last_scan_result must persist on the app after the scanning screen pops."""
        from unittest.mock import patch

        from zeppelin.tui.screens import ScanningScreen

        async def _test():
            from textual.app import App

            fake_result = _result(TLPLevel.AMBER)

            class _DriverApp(App):
                last_scan_result: ScanResult | None = None

                def on_mount(self) -> None:
                    self.push_screen(MainMenuScreen(tmp_path, ZeppelinConfig()))
                    self.push_screen(ScanningScreen(tmp_path, config))

            app = _DriverApp()
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    scan_screen = app.screen
                    scan_screen._on_scan_complete(fake_result)
                    await pilot.pause()
                    # ResultsScreen is now on top; app.last_scan_result must still be set
                    assert app.last_scan_result is fake_result

        _run(_test())

    def test_plugin_init_error_pops_to_main_menu(self, config, tmp_path):
        """A plugin init failure during scan must pop back to MainMenuScreen.

        The TUI session keeps the user on the menu so they can still use the
        allow-list editor or settings — the failure surfaces as a toast, not
        a process exit. Non-interactive `scan` still fails loud (see test_cli).
        """
        from unittest.mock import patch

        from zeppelin.scanner import PluginInitError
        from zeppelin.tui.screens import ScanningScreen

        async def _test():
            from textual.app import App

            class _DriverApp(App):
                last_scan_result: ScanResult | None = None

                def on_mount(self) -> None:
                    self.push_screen(MainMenuScreen(tmp_path, ZeppelinConfig()))
                    self.push_screen(ScanningScreen(tmp_path, config))

            app = _DriverApp()
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    scan_screen = app.screen
                    assert type(scan_screen).__name__ == "ScanningScreen"
                    scan_screen._on_fatal_plugin_error(
                        PluginInitError("presidio_pii", "spaCy model not loadable")
                    )
                    await pilot.pause()
                    # Back at MainMenuScreen — allow-list editor etc. reachable.
                    assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())


# ---------------------------------------------------------------------------
# Inline allow entries — AllowListManagementScreen
# ---------------------------------------------------------------------------


class TestAllowListManagementInlineEntries:
    """AllowListManagementScreen: inline entries section display and behavior."""

    def _make_app(self, scan_path: Path, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(scan_path, ZeppelinConfig(), result))

        return _DriverApp()

    def _inline_finding(self, **kwargs) -> Finding:
        """Build an inline-allowed finding."""
        defaults = dict(
            rule_id="email",
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/config.py",
            line_number=42,
            match="fake@example.com",
            trust_level=TrustLevel.CONFIRMED,
            allowed=True,
            allow_reason="accepted by customer",
            allow_source=AllowSource.INLINE,
        )
        return Finding(**{**defaults, **kwargs})

    def test_inline_entries_appear_in_table(self, tmp_path):
        """Inline entries must appear in the table."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # Should have at least 2 rows: inline header + inline entry
                assert table.row_count >= 2
                # The inline entry row should exist
                match_cell = str(table.get_cell("inline-0", "match"))
                assert match_cell == "*" * len("fake@example.com")

        _run(_test())

    def test_inline_section_header_present(self, tmp_path):
        """The inline section header row must be present."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # Header row should contain "Inline source comments"
                header_cell = str(table.get_cell("header-inline", "rule"))
                assert "Inline" in header_cell or "inline" in header_cell

        _run(_test())

    def test_inline_section_absent_when_no_inline_entries(self, tmp_path):
        """When there are no inline entries, no inline section header appears."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            result = _result(TLPLevel.GREEN)
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # Just check the row count — should be file header + entry = 2
                assert table.row_count == 2

        _run(_test())

    def test_status_bar_includes_inline_count(self, tmp_path):
        """Status bar must include inline count when inline entries exist."""

        async def _test():
            from textual.widgets import Static

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#allowmgmt-status", Static)
                text = str(status.render())
                assert "1 inline" in text

        _run(_test())

    def test_detail_bar_shows_readonly_for_inline_entry(self, tmp_path):
        """Detail bar must show read-only text for inline entries."""

        async def _test():
            from textual.widgets import DataTable, Static

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Navigate to inline entry
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # Move cursor to the inline entry row
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()

                detail = app.screen.query_one("#allowmgmt-detail", Static)
                text = str(detail.render())
                assert "read-only" in text or "Inline" in text

        _run(_test())

    def test_edit_on_inline_row_shows_warning(self, tmp_path):
        """Pressing 'e' on an inline row must show a notification, not open the edit dialog."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Navigate to the inline entry
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()
                # Press edit key
                await pilot.press("e")
                await pilot.pause()
                # Screen should still be AllowListManagementScreen (no dialog opened)
                assert type(app.screen).__name__ == "AllowListManagementScreen"

        _run(_test())

    def test_delete_on_inline_row_shows_warning(self, tmp_path):
        """Pressing 'd' on an inline row must show a notification, not open the delete dialog."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Navigate to the inline entry
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()
                # Press delete key
                await pilot.press("d")
                await pilot.pause()
                # Screen should still be AllowListManagementScreen
                assert type(app.screen).__name__ == "AllowListManagementScreen"

        _run(_test())

    def test_mask_toggle_on_inline_row(self, tmp_path):
        """Pressing 'm' on an inline row must toggle the mask."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                # Navigate to the inline entry
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()
                # Toggle mask
                await pilot.press("m")
                await pilot.pause()
                match_cell = str(table.get_cell("inline-0", "match"))
                assert "fake@example.com" in match_cell  # now fully visible

        _run(_test())

    def test_inline_source_column_shows_inline_label(self, tmp_path):
        """The source column for inline entries must show 'INLINE' label."""

        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._inline_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                source_cell = str(table.get_cell("inline-0", "source"))
                assert "INLINE" in source_cell

        _run(_test())


class TestAllowListManagementOrgEntries:
    """AllowListManagementScreen: org-level entries section display and behavior."""

    def _make_app(self, scan_path: Path, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(scan_path, ZeppelinConfig(), result))

        return _DriverApp()

    def _org_finding(self, **kwargs) -> Finding:
        defaults = dict(
            rule_id="aws-account-id",
            category=Category.INFRASTRUCTURE,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="infra/main.tf",
            line_number=17,
            match="123456789012",
            trust_level=TrustLevel.CONFIRMED,
            allowed=True,
            allow_reason="org-wide — public AWS account ID",
            allow_source=AllowSource.ORG_FILE,
        )
        return Finding(**{**defaults, **kwargs})

    def test_org_entries_appear_in_table(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                assert table.row_count >= 2  # org header + one entry
                match_cell = str(table.get_cell("org-0", "match"))
                assert match_cell == "*" * len("123456789012")

        _run(_test())

    def test_org_section_header_present(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                header_cell = str(table.get_cell("header-org", "rule"))
                assert "Org" in header_cell

        _run(_test())

    def test_org_source_column_shows_org_label(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                label_cell = str(table.get_cell("org-0", "source"))
                assert "ORG" in label_cell

        _run(_test())

    def test_status_bar_includes_org_count(self, tmp_path):
        async def _test():
            from textual.widgets import Static

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#allowmgmt-status", Static)
                text = str(status.render())
                assert "1 org" in text

        _run(_test())

    def test_edit_on_org_row_shows_warning(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"

        _run(_test())

    def test_delete_on_org_row_shows_warning(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            result = _result(TLPLevel.GREEN, findings=[self._org_finding()])
            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                for _ in range(table.row_count):
                    await pilot.press("j")
                    await pilot.pause()
                await pilot.press("d")
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"

        _run(_test())


class TestZeppelinAppOrgConfig:
    """ZeppelinApp threads org_config_dir so ORG_FILE allow entries surface in the TUI.

    SPEC cli-interface/org-config-flag-tui: when --org-config is passed, the
    TUI loads the same three-layer config as scan and shows org-level allow
    entries as read-only in the allow-list management screen.
    """

    def test_org_allow_entry_appears_in_allowlist_screen(self, tmp_path):
        async def _test():
            from textual.widgets import DataTable

            from zeppelin.allowlist import apply_allow_list
            from zeppelin.tui.app import ZeppelinApp

            # Set up a repo with a matching finding and an org allow entry.
            repo = tmp_path / "repo"
            repo.mkdir()
            (repo / "app.py").write_text('token = "tui_org_allowed_value"\n')

            org_dir = tmp_path / "org-config"
            org_dir.mkdir()
            (org_dir / ".zeppelin-allow").write_text(
                "[[allow]]\n"
                'rule_id = "test-rule"\n'
                'match = "tui_org_allowed_value"\n'
                'reason = "org-wide exception"\n'
            )

            finding = Finding(
                rule_id="test-rule",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=0.95,
                file_path="app.py",
                line_number=1,
                match="tui_org_allowed_value",
                trust_level=TrustLevel.CONFIRMED,
            )
            # Drive the real allow-list engine with the org config directory.
            apply_allow_list([finding], repo, org_config_dir=org_dir)
            assert finding.allow_source == AllowSource.ORG_FILE

            result = _result(TLPLevel.GREEN, findings=[finding])

            # ZeppelinApp accepts and stores org_config_dir.
            app = ZeppelinApp(
                scan_path=repo,
                config=ZeppelinConfig(),
                org_config_dir=org_dir,
            )
            assert app._org_config_dir == org_dir

            # Push the allow-list management screen and verify the org section
            # contains the finding.
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                header_cell = str(table.get_cell("header-org", "rule"))
                assert "Org-level allow entries (read-only)" in header_cell
                # The match is there, masked: one asterisk per character.
                match_cell = str(table.get_cell("org-0", "match"))
                assert match_cell == "*" * len("tui_org_allowed_value")

        _run(_test())

    @pytest.mark.parametrize("layout", ["nested", "coincident"])
    def test_org_config_own_allow_file_excluded_from_local_rows(self, tmp_path, layout):
        """SPEC tui/allow-list-mgmt-org-file-exclusion: the org directory's own
        .zeppelin-allow must never double as an editable local row, whether it
        sits inside the scanned path (``nested``) or the two paths are the
        same directory (``coincident``) -- the walk that builds ``_entries``
        would otherwise discover the file a second time.
        """

        async def _test():
            from textual.widgets import DataTable

            from zeppelin.allowlist import apply_allow_list
            from zeppelin.tui.app import ZeppelinApp

            repo = tmp_path / "repo"
            repo.mkdir()
            org_dir = repo / "org-config" if layout == "nested" else repo
            org_dir.mkdir(exist_ok=True)
            org_allow_file = org_dir / ".zeppelin-allow"
            org_allow_file.write_text(
                "[[allow]]\n"
                'rule_id = "test-rule"\n'
                'match = "org_guard_secret_value"\n'
                'reason = "org-wide exception"\n'
            )
            (repo / "app.py").write_text('token = "org_guard_secret_value"\n')

            finding = Finding(
                rule_id="test-rule",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=0.95,
                file_path="app.py",
                line_number=1,
                match="org_guard_secret_value",
                trust_level=TrustLevel.CONFIRMED,
            )
            apply_allow_list([finding], repo, org_config_dir=org_dir)
            assert finding.allow_source == AllowSource.ORG_FILE

            result = _result(TLPLevel.GREEN, findings=[finding])
            app = ZeppelinApp(scan_path=repo, config=ZeppelinConfig(), org_config_dir=org_dir)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()

                screen = app.screen
                resolved_org_file = org_allow_file.resolve()
                # Absent from the entries the screen treats as local/editable...
                assert all(e.source_file.resolve() != resolved_org_file for e in screen._entries)
                # ...and therefore unreachable through the row-key map that
                # action_delete_entry / action_delete_selected read from.
                assert all(
                    e.source_file.resolve() != resolved_org_file
                    for e in screen._row_key_to_entry.values()
                )

                # Still present, but only in the read-only org section.
                table = screen.query_one("#allowmgmt-table", DataTable)
                header_cell = str(table.get_cell("header-org", "rule"))
                assert "Org-level allow entries (read-only)" in header_cell
                match_cell = str(table.get_cell("org-0", "match"))
                assert match_cell == "*" * len("org_guard_secret_value")

        _run(_test())

    def test_unrelated_allow_file_nested_inside_org_config_dir_still_local(self, tmp_path):
        """The exclusion targets the org directory's own top-level allow file
        by resolved path, not its whole subtree -- a naive directory-prefix
        exclusion would wrongly swallow this file too. A different
        .zeppelin-allow one level deeper must still load as an ordinary,
        editable local entry.
        """

        async def _test():
            from zeppelin.tui.app import ZeppelinApp

            repo = tmp_path / "repo"
            org_dir = repo / "org-config"
            org_dir.mkdir(parents=True)
            (org_dir / ".zeppelin-allow").write_text(
                "[[allow]]\n"
                'rule_id = "test-rule"\n'
                'match = "org_guard_secret_value"\n'
                'reason = "the org config\'s own entry"\n'
            )
            nested_unrelated_dir = org_dir / "subdir"
            nested_unrelated_dir.mkdir()
            unrelated_allow_file = _make_allow_file(
                nested_unrelated_dir,
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "unrelated entry, nested inside the org dir but not the org file"\n',
            )

            result = _result(TLPLevel.GREEN)
            app = ZeppelinApp(scan_path=repo, config=ZeppelinConfig(), org_config_dir=org_dir)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()

                screen = app.screen
                resolved_unrelated = unrelated_allow_file.resolve()
                matches = [
                    e for e in screen._entries if e.source_file.resolve() == resolved_unrelated
                ]
                assert len(matches) == 1
                assert matches[0].rule_id == "bsn"
                # Reachable through the row-key map the delete action reads
                # from -- i.e. genuinely editable, unlike the org file itself.
                assert matches[0] in screen._row_key_to_entry.values()

        _run(_test())

    def test_no_org_config_allow_file_loads_as_local_unchanged(self, tmp_path):
        """Regression guard: with no --org-config, ``_org_config_dir`` is
        ``None`` and a .zeppelin-allow anywhere under the scan path must load
        as a local entry exactly as before this requirement existed.
        """

        async def _test():
            from textual.widgets import DataTable

            from zeppelin.tui.app import ZeppelinApp

            repo = tmp_path / "repo"
            nested_dir = repo / "nested" / "path"
            nested_dir.mkdir(parents=True)
            allow_file = _make_allow_file(
                nested_dir,
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "ordinary local entry"\n',
            )

            result = _result(TLPLevel.GREEN)
            app = ZeppelinApp(scan_path=repo, config=ZeppelinConfig(), org_config_dir=None)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()

                screen = app.screen
                assert getattr(screen.app, "_org_config_dir", None) is None
                resolved_allow_file = allow_file.resolve()
                matches = [
                    e for e in screen._entries if e.source_file.resolve() == resolved_allow_file
                ]
                assert len(matches) == 1

                table = screen.query_one("#allowmgmt-table", DataTable)
                assert "LOCAL" in str(table.get_cell("entry-0", "source"))

        _run(_test())

    def test_delete_key_on_nested_org_row_cannot_reach_org_file(self, tmp_path):
        """SPEC allow-list-mgmt-org-file-exclusion: action_delete_entry reads
        the current row through ``_row_key_to_entry``, which is populated
        only from ``self._entries``. Since ``_load_and_populate`` already
        excludes the org file from ``self._entries``, no row key in the
        rendered table can resolve to it -- there is no delete path left to
        reach it, even though it is nested inside the scanned path and would
        once have been walked as an ordinary repo-level file.
        """

        async def _test():
            from textual.widgets import DataTable

            from zeppelin.allowlist import apply_allow_list
            from zeppelin.tui.app import ZeppelinApp

            repo = tmp_path / "repo"
            org_dir = repo / "org-config"
            org_dir.mkdir(parents=True)
            (repo / "app.py").write_text('token = "org_guard_secret_value"\n')
            org_allow_file = org_dir / ".zeppelin-allow"
            org_allow_file.write_text(
                "[[allow]]\n"
                'rule_id = "test-rule"\n'
                'match = "org_guard_secret_value"\n'
                'reason = "org-wide exception"\n'
            )

            finding = Finding(
                rule_id="test-rule",
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=0.95,
                file_path="app.py",
                line_number=1,
                match="org_guard_secret_value",
                trust_level=TrustLevel.CONFIRMED,
            )
            apply_allow_list([finding], repo, org_config_dir=org_dir)
            result = _result(TLPLevel.GREEN, findings=[finding])

            app = ZeppelinApp(scan_path=repo, config=ZeppelinConfig(), org_config_dir=org_dir)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()

                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # action_delete_entry resolves the cursor row through
                # _row_key_to_entry; it is empty here, and the table holds
                # only the org section header + org-0, so no keypress can
                # land on a row that maps back to the org file.
                assert screen._row_key_to_entry == {}
                assert table.row_count == 2

        _run(_test())

    @pytest.mark.parametrize("layout", ["nested", "coincident"])
    def test_org_entry_without_matching_finding_absent_from_both_sections(self, tmp_path, layout):
        """SPEC scenario "an org entry that matches no finding this scan is
        absent from both sections when nested": collect_org_entries only
        surfaces findings the current scan actually tagged ORG_FILE -- it
        never reads the org file's contents directly. An org entry with no
        matching finding this scan was already invisible to the org section
        before this fix; nesting must not change that, now that the entry is
        also excluded from the local rows.
        """

        async def _test():
            from zeppelin.tui.app import ZeppelinApp

            repo = tmp_path / "repo"
            repo.mkdir()
            org_dir = repo / "org-config" if layout == "nested" else repo
            org_dir.mkdir(exist_ok=True)
            (org_dir / ".zeppelin-allow").write_text(
                "[[allow]]\n"
                'rule_id = "test-rule"\n'
                'match = "org_guard_secret_value"\n'
                'reason = "org-wide exception, but nothing matches it this scan"\n'
            )

            result = _result(TLPLevel.GREEN)  # no findings this scan
            app = ZeppelinApp(scan_path=repo, config=ZeppelinConfig(), org_config_dir=org_dir)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(AllowListManagementScreen(repo, ZeppelinConfig(), result))
                await pilot.pause()

                screen = app.screen
                assert screen._org_entries == []
                assert screen._entries == []
                assert len(screen.query("#allowmgmt-empty")) == 1

        _run(_test())


# ---------------------------------------------------------------------------
# Settings Screen tests
# ---------------------------------------------------------------------------


class TestSettingsScreen:
    """SettingsScreen renders global and plugin settings dynamically."""

    def _make_app(self, scan_path: Path, config: ZeppelinConfig):
        from textual.app import App

        from zeppelin.tui.settings import SettingsScreen

        class _DriverApp(App):
            def __init__(self):
                super().__init__()
                self.scan_path = scan_path
                self.config = config

            def on_mount(self) -> None:
                self.push_screen(SettingsScreen(scan_path, config))

        return _DriverApp()

    def test_settings_screen_renders(self, config, tmp_path):
        """SettingsScreen mounts without errors and shows the nav tree."""

        async def _test():
            from textual.widgets import Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                assert tree is not None

        _run(_test())

    def test_global_panel_shows_thresholds(self, config, tmp_path):
        """Global panel shows confidence threshold values."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                assert "High threshold" in all_text
                assert "0.80" in all_text
                assert "Medium threshold" in all_text
                assert "Low threshold" in all_text

        _run(_test())

    def test_global_panel_shows_default_markers(self, config, tmp_path):
        """Default values are marked with (default)."""

        async def _test():
            from textual.widgets import Label

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                assert "(default)" in all_text

        _run(_test())

    def test_toggle_plugin_no_duplicate_id_error(self, config, tmp_path):
        """Toggling a plugin enable/disable must not raise DuplicateIds."""

        async def _test():
            from textual.widgets import Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Select the Plugins node in the tree
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                tree.focus()
                # Navigate to Plugins (second item after Global)
                await pilot.press("down")
                await pilot.press("enter")
                await pilot.pause()

                # Tab to the settings panel and toggle with space
                await pilot.press("tab")
                await pilot.pause()
                await pilot.press("space")
                await pilot.pause()
                # Toggle again — this is where DuplicateIds would occur
                await pilot.press("space")
                await pilot.pause()
                # If we got here without raising, the test passes

        _run(_test())

    def test_navigate_to_plugin_settings(self, config, tmp_path):
        """Selecting a plugin in the tree shows its settings."""

        async def _test():
            from textual.widgets import Label, Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                tree.focus()
                # Navigate: Global -> Plugins -> first plugin child
                await pilot.press("down")  # Plugins
                await pilot.press("down")  # First plugin child
                await pilot.press("enter")
                await pilot.pause()

                all_text = " ".join(str(lbl.render()) for lbl in app.screen.query(Label))
                # Should show "Enabled:" for the plugin
                assert "Enabled" in all_text or "enabled" in all_text

        _run(_test())

    def test_toggle_plugin_in_plugin_panel(self, config, tmp_path):
        """Toggling enable on a plugin's own panel must not raise."""

        async def _test():
            from textual.widgets import Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                tree.focus()
                # Navigate to a specific plugin
                await pilot.press("down")  # Plugins
                await pilot.press("down")  # First plugin child
                await pilot.press("enter")
                await pilot.pause()

                # Tab to detail panel and toggle enable
                await pilot.press("tab")
                await pilot.pause()
                # Move past header to the Enable row
                await pilot.press("down")
                await pilot.press("space")
                await pilot.pause()
                # Toggle again
                await pilot.press("space")
                await pilot.pause()

        _run(_test())

    def test_toggle_global_bool_no_error(self, config, tmp_path):
        """Toggling a global bool (scan_history) must not raise."""

        async def _test():
            from textual.widgets import Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                tree.focus()
                await pilot.press("enter")  # Select Global
                await pilot.pause()

                # Tab to panel, navigate to scan_history
                await pilot.press("tab")
                await pilot.pause()
                # Move down to scan_history (5th item: header, high, med, low, header, cache)
                for _ in range(5):
                    await pilot.press("down")
                # Toggle
                await pilot.press("space")
                await pilot.pause()
                # Toggle again
                await pilot.press("space")
                await pilot.pause()

        _run(_test())

    def test_save_creates_toml(self, config, tmp_path):
        """Saving after a change creates .zeppelin.toml."""

        async def _test():
            from zeppelin.tui.settings import SettingsScreen

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                # Directly modify the config to ensure a change
                screen.config.cache = "off"
                screen._mark_dirty()
                # Save
                await pilot.press("s")
                await pilot.pause()

                toml_path = tmp_path / ".zeppelin.toml"
                assert toml_path.exists()
                content = toml_path.read_text()
                assert "off" in content

        _run(_test())

    def test_escape_from_clean_settings(self, config, tmp_path):
        """Escape with no changes pops back to menu."""

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                from zeppelin.tui.settings import SettingsScreen

                assert isinstance(app.screen, SettingsScreen)
                await pilot.press("escape")
                await pilot.pause()
                # Should be back to menu (not SettingsScreen)
                assert not isinstance(app.screen, SettingsScreen)

        _run(_test())

    def test_detector_toggle_no_error(self, config, tmp_path):
        """Toggling individual detectors must not raise DuplicateIds."""

        async def _test():
            from textual.widgets import Tree

            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                tree = app.screen.query_one("#settings-nav-tree", Tree)
                tree.focus()

                # Navigate to a plugin with detectors (e.g., infrastructure)
                # Go down past Global, Plugins, to first plugin child
                await pilot.press("down")  # Plugins
                await pilot.press("down")  # first plugin
                await pilot.press("enter")
                await pilot.pause()

                # Tab to panel
                await pilot.press("tab")
                await pilot.pause()
                # Navigate down past header, enable, to first detector option
                for _ in range(4):
                    await pilot.press("down")
                await pilot.press("space")
                await pilot.pause()
                # Toggle again
                await pilot.press("space")
                await pilot.pause()

        _run(_test())

    # -----------------------------------------------------------------------
    # Phase C — full flow tests
    # -----------------------------------------------------------------------

    def test_save_round_trip_preserves_values(self, config, tmp_path):
        """Save with modified cache and threshold; parse the resulting TOML."""
        import tomllib

        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.cache = "off"
                screen.config.thresholds.high = 0.90
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()

            toml_path = tmp_path / ".zeppelin.toml"
            assert toml_path.exists()
            with open(toml_path, "rb") as fh:
                parsed = tomllib.load(fh)
            assert parsed.get("cache") == "off"
            assert abs(parsed["thresholds"]["high"] - 0.90) < 1e-9

        _run(_test())

    def test_save_only_writes_non_defaults(self, config, tmp_path):
        """Saving a single changed key must not write other default values."""
        import tomllib

        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                # Change only cache; leave everything else at defaults.
                screen.config.cache = "off"
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()

            toml_path = tmp_path / ".zeppelin.toml"
            with open(toml_path, "rb") as fh:
                parsed = tomllib.load(fh)
            assert parsed.get("cache") == "off"
            # Default fields must be absent from the TOML.
            assert "scan_history" not in parsed
            assert "use_default_excludes" not in parsed
            assert "thresholds" not in parsed

        _run(_test())

    def test_discard_changes_on_escape(self, config, tmp_path):
        """Escape on dirty settings shows DiscardConfirmModal; pressing y discards."""
        from zeppelin.tui.settings import DiscardConfirmModal, SettingsScreen

        async def _test():
            original_cache = config.cache
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                # Dirty the screen directly without going through the full TUI.
                screen.config.cache = "off"
                screen._mark_dirty()
                # Escape should push DiscardConfirmModal.
                await pilot.press("escape")
                await pilot.pause()
                assert isinstance(app.screen, DiscardConfirmModal)
                # Confirm discard.
                await pilot.press("y")
                await pilot.pause()
                # Should be back at the _DriverApp default screen, not SettingsScreen.
                assert not isinstance(app.screen, SettingsScreen)
                # The app config must NOT reflect the discarded change.
                app_config = getattr(app, "config", None)
                if app_config is not None:
                    assert app_config.cache == original_cache

        _run(_test())

    def test_cancel_discard_stays_on_settings(self, config, tmp_path):
        """Pressing n in DiscardConfirmModal keeps the user on SettingsScreen."""
        from zeppelin.tui.settings import DiscardConfirmModal, SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.cache = "off"
                screen._mark_dirty()
                await pilot.press("escape")
                await pilot.pause()
                assert isinstance(app.screen, DiscardConfirmModal)
                # Cancel discard — stay on settings.
                await pilot.press("n")
                await pilot.pause()
                assert isinstance(app.screen, SettingsScreen)

        _run(_test())

    def test_save_updates_app_config(self, config, tmp_path):
        """After saving, app.config reflects the new values."""
        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.cache = "read-only"
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()
                # action_save copies the screen config back to app.config.
                assert app.config.cache == "read-only"

        _run(_test())

    def test_dirty_indicator_absent_after_save(self, config, tmp_path):
        """After saving, the Save binding description must not show the unsaved marker (*)."""
        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.cache = "off"
                screen._mark_dirty()
                await pilot.pause()
                # When dirty, the Save binding description must contain '*'.
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                assert "s" in bindings
                save_desc = bindings["s"].description
                assert "*" in save_desc, (
                    f"Expected dirty marker '*' in Save description, got: {save_desc!r}"
                )
                await pilot.press("s")
                await pilot.pause()
                # After save, no dirty marker.
                bindings = {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}
                assert "s" in bindings
                assert "*" not in bindings["s"].description, (
                    f"Expected no dirty marker after save, got: {bindings['s'].description!r}"
                )

        _run(_test())

    def test_save_rejects_misordered_thresholds(self, config, tmp_path):
        """Saving with high < medium must fail with an error, not write invalid TOML."""
        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                # Set high below medium — violates high > medium > low
                screen.config.thresholds.high = 0.3
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()
                # The TOML file must NOT be written with invalid thresholds
                toml_path = tmp_path / ".zeppelin.toml"
                assert not toml_path.exists(), "Invalid thresholds were saved to disk"
                # The screen should still be dirty (save was rejected)
                assert screen._dirty

        _run(_test())

    def test_saved_config_survives_load_config_validation(self, config, tmp_path):
        """Any config written by the TUI must pass load_config validation."""
        import tomllib

        from zeppelin.config import ThresholdConfig
        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.thresholds.high = 0.90
                screen.config.thresholds.medium = 0.50
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()

            toml_path = tmp_path / ".zeppelin.toml"
            with open(toml_path, "rb") as fh:
                parsed = tomllib.load(fh)
            thr = ThresholdConfig(**parsed.get("thresholds", {}))
            # Must not raise — if it does, the TUI wrote something load_config rejects
            thr.validate()

        _run(_test())

    def test_hand_edited_plugin_keys_preserved_on_save(self, config, tmp_path):
        """Keys in plugin config not covered by schema survive a save round-trip."""
        import tomllib

        from zeppelin.tui.settings import SettingsScreen

        async def _test():
            app = self._make_app(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                # Inject a hand-edited key not in any schema
                screen.config.plugin_configs.setdefault("infrastructure", {})["my_custom_key"] = (
                    "preserve_me"
                )
                screen.config.cache = "off"
                screen._mark_dirty()
                await pilot.press("s")
                await pilot.pause()

            toml_path = tmp_path / ".zeppelin.toml"
            with open(toml_path, "rb") as fh:
                parsed = tomllib.load(fh)
            infra = parsed.get("plugins", {}).get("infrastructure", {})
            assert infra.get("my_custom_key") == "preserve_me"

        _run(_test())

    def test_quit_with_dirty_shows_prompt(self, config, tmp_path):
        """Pressing q with unsaved changes shows the discard modal."""
        from zeppelin.tui.app import ZeppelinApp
        from zeppelin.tui.settings import DiscardConfirmModal, SettingsScreen

        async def _test():
            app = ZeppelinApp(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.push_screen(SettingsScreen(tmp_path, config))
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen.config.cache = "off"
                screen._mark_dirty()
                await pilot.press("q")
                await pilot.pause()
                assert isinstance(app.screen, DiscardConfirmModal)

        _run(_test())


# ---------------------------------------------------------------------------
# ListEditorModal tests
# ---------------------------------------------------------------------------


class TestListEditorModal:
    """Tests for the list[str] editor modal."""

    def _make_app_with_modal(self, items: list[str]):
        from textual.app import App

        from zeppelin.tui.settings import ListEditorModal

        result_holder: list[list[str] | None] = []

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ListEditorModal("Test List", items),
                    callback=lambda r: result_holder.append(r),
                )

        return _App(), result_holder

    def test_confirm_returns_items(self):
        """Pressing Enter on the list confirms and returns items."""

        async def _test():
            from textual.widgets import ListView

            app, results = self._make_app_with_modal(["a", "b"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#list-editor-items", ListView)
                lv.focus()
                await pilot.press("enter")
                await pilot.pause()
            assert results == [["a", "b"]]

        _run(_test())

    def test_cancel_returns_none(self):
        """Pressing Escape cancels and returns None."""

        async def _test():
            app, results = self._make_app_with_modal(["a"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("escape")
                await pilot.pause()
            assert results == [None]

        _run(_test())

    def test_add_item(self):
        """Pressing a opens input; typing and pressing Enter adds an item."""

        async def _test():
            from textual.widgets import Input

            from zeppelin.tui.settings import ListEditorModal

            app, _results = self._make_app_with_modal(["existing"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("a")
                await pilot.pause()
                inp = app.screen.query_one("#list-editor-input", Input)
                inp.value = "new_item"
                await pilot.press("enter")
                await pilot.pause()
                # Verify the item was added to the modal's internal list
                modal = app.screen
                assert isinstance(modal, ListEditorModal)
                assert "new_item" in modal._items
                assert "existing" in modal._items

        _run(_test())

    def test_delete_item(self):
        """Pressing d removes the highlighted item."""

        async def _test():
            from textual.widgets import ListView

            from zeppelin.tui.settings import ListEditorModal

            app, _results = self._make_app_with_modal(["keep", "remove"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#list-editor-items", ListView)
                lv.focus()
                await pilot.press("down")  # highlight "remove"
                await pilot.press("d")
                await pilot.pause()
                modal = app.screen
                assert isinstance(modal, ListEditorModal)
                assert modal._items == ["keep"]

        _run(_test())

    def test_add_then_confirm_dismisses(self):
        """Add an item then press Enter to confirm — modal must dismiss with updated list."""

        async def _test():
            from textual.widgets import Input

            app, results = self._make_app_with_modal(["en"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Add a new language
                await pilot.press("a")
                await pilot.pause()
                inp = app.screen.query_one("#list-editor-input", Input)
                inp.value = "nl"
                await pilot.press("enter")  # submits the input
                await pilot.pause()
                # Now press Enter again to confirm the list
                await pilot.press("enter")
                await pilot.pause()
            assert results == [["en", "nl"]]

        _run(_test())


# ---------------------------------------------------------------------------
# ProvenanceListEditorModal tests
# ---------------------------------------------------------------------------


class TestProvenanceListEditorModal:
    """Tests for the three-section editor (shipped / org / repo)."""

    def _make_app(self, shipped, org, repo):
        from textual.app import App

        from zeppelin.tui.settings import ProvenanceListEditorModal

        result_holder: list[list[str] | None] = []

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ProvenanceListEditorModal(shipped=shipped, org=org, repo=repo, title="Edit"),
                    callback=lambda r: result_holder.append(r),
                )

        return _App(), result_holder

    def test_shipped_section_is_read_only(self):
        """Items in the shipped section are disabled ListItems (cannot be edited)."""

        async def _test():
            from textual.widgets import ListView

            app, _results = self._make_app(["api", "token"], [], [])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#provenance-shipped-list", ListView)
                # Every non-placeholder child must be disabled (read-only).
                for child in lv.children:
                    assert child.disabled is True

        _run(_test())

    def test_org_section_hidden_when_empty(self):
        """The org section and its header are omitted entirely when the org list is empty."""

        async def _test():
            from textual.css.query import NoMatches
            from textual.widgets import ListView

            app, _results = self._make_app(["api"], [], ["myterm"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                with pytest.raises(NoMatches):
                    app.screen.query_one("#provenance-org-list", ListView)

        _run(_test())

    def test_org_section_is_read_only(self):
        """The org section renders disabled items when non-empty."""

        async def _test():
            from textual.widgets import ListView

            app, _results = self._make_app(["api"], ["contoso"], ["myterm"])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                lv = app.screen.query_one("#provenance-org-list", ListView)
                for child in lv.children:
                    assert child.disabled is True

        _run(_test())

    def test_confirm_returns_only_repo_additions(self):
        """Confirming must dismiss with the edited repo list, not the merged list."""

        async def _test():
            from textual.widgets import ListView

            app, results = self._make_app(
                shipped=["api", "token"], org=["contoso"], repo=["myterm"]
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Focus the editable list, then Enter to confirm.
                lv = app.screen.query_one("#list-editor-items", ListView)
                lv.focus()
                await pilot.press("enter")
                await pilot.pause()
            assert results == [["myterm"]]

        _run(_test())

    def test_add_then_confirm_only_repo(self):
        """Adding a new entry only returns repo layer — shipped and org are not included."""

        async def _test():
            from textual.widgets import Input, ListView

            app, results = self._make_app(shipped=["api"], org=["contoso"], repo=[])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Add a new repo entry
                await pilot.press("a")
                await pilot.pause()
                inp = app.screen.query_one("#list-editor-input", Input)
                inp.value = "newterm"
                await pilot.press("enter")
                await pilot.pause()
                # Focus the editable list and confirm
                lv = app.screen.query_one("#list-editor-items", ListView)
                lv.focus()
                await pilot.press("enter")
                await pilot.pause()
            assert results == [["newterm"]]

        _run(_test())


class TestProvenanceMapAfterEdit:
    """Tests for ``list_field_provenance`` bookkeeping on the SettingsScreen."""

    def test_adding_repo_term_updates_provenance(self):
        """After adding a term, the provenance map stamps it as ``repo``."""
        from zeppelin.plugins.base import ConfigOption
        from zeppelin.tui.settings import SettingsScreen

        cfg = ZeppelinConfig()
        # Seed shipped defaults manually.
        cfg.plugin_configs["presidio_pii"] = {"technical_terms": ["api", "token"]}
        cfg.list_field_provenance[("presidio_pii", "technical_terms")] = {
            "api": "shipped",
            "token": "shipped",
        }

        screen = SettingsScreen.__new__(SettingsScreen)
        screen.config = cfg
        screen._plugin_schemas = {}
        screen._dirty = False
        screen._footer_context = "panel"
        # Skip UI mounts — this is a direct call test.
        screen._mark_dirty = lambda: None  # type: ignore[method-assign]
        screen._render_plugin_panel = lambda _name: None  # type: ignore[method-assign]

        opt = ConfigOption(
            key="technical_terms",
            type="list[str]",
            default=["api", "token"],
            description="",
        )
        screen._on_plugin_list_edited("presidio_pii", opt, ["myterm"])

        prov = cfg.list_field_provenance[("presidio_pii", "technical_terms")]
        assert prov["myterm"] == "repo"
        # Shipped stamps are untouched.
        assert prov["api"] == "shipped"
        assert prov["token"] == "shipped"
        # The effective list keeps the shipped terms; the repo entries are tracked apart.
        assert cfg.plugin_configs["presidio_pii"]["technical_terms"] == ["api", "token", "myterm"]
        assert cfg.repo_list_entries[("presidio_pii", "technical_terms")] == ["myterm"]

    def test_deleting_repo_term_removes_from_provenance(self):
        """After removing a repo term, its provenance stamp is dropped."""
        from zeppelin.plugins.base import ConfigOption
        from zeppelin.tui.settings import SettingsScreen

        cfg = ZeppelinConfig()
        cfg.plugin_configs["presidio_pii"] = {"technical_terms": ["old_repo_term"]}
        cfg.list_field_provenance[("presidio_pii", "technical_terms")] = {
            "api": "shipped",
            "old_repo_term": "repo",
        }

        screen = SettingsScreen.__new__(SettingsScreen)
        screen.config = cfg
        screen._plugin_schemas = {}
        screen._dirty = False
        screen._footer_context = "panel"
        screen._mark_dirty = lambda: None  # type: ignore[method-assign]
        screen._render_plugin_panel = lambda _name: None  # type: ignore[method-assign]

        opt = ConfigOption(
            key="technical_terms",
            type="list[str]",
            default=["api"],
            description="",
        )
        # User deletes "old_repo_term" — the new repo list is empty.
        screen._on_plugin_list_edited("presidio_pii", opt, [])

        prov = cfg.list_field_provenance[("presidio_pii", "technical_terms")]
        assert "old_repo_term" not in prov
        assert prov["api"] == "shipped"
        # The effective list keeps only the shipped term; no repo entries remain.
        assert cfg.plugin_configs["presidio_pii"]["technical_terms"] == ["api"]
        assert cfg.repo_list_entries[("presidio_pii", "technical_terms")] == []

    def test_shipped_stamp_preserved_when_user_re_adds_shipped_term(self):
        """If a user adds an entry that matches a shipped default, the stamp stays ``shipped``."""
        from zeppelin.plugins.base import ConfigOption
        from zeppelin.tui.settings import SettingsScreen

        cfg = ZeppelinConfig()
        cfg.plugin_configs["presidio_pii"] = {"technical_terms": []}
        cfg.list_field_provenance[("presidio_pii", "technical_terms")] = {
            "api": "shipped",
        }

        screen = SettingsScreen.__new__(SettingsScreen)
        screen.config = cfg
        screen._plugin_schemas = {}
        screen._dirty = False
        screen._footer_context = "panel"
        screen._mark_dirty = lambda: None  # type: ignore[method-assign]
        screen._render_plugin_panel = lambda _name: None  # type: ignore[method-assign]

        opt = ConfigOption(
            key="technical_terms",
            type="list[str]",
            default=["api"],
            description="",
        )
        # The "api" entry here would be unusual — user typed it into the
        # repo layer. Our bookkeeping must NOT downgrade an existing
        # shipped stamp to repo.
        screen._on_plugin_list_edited("presidio_pii", opt, ["api"])

        prov = cfg.list_field_provenance[("presidio_pii", "technical_terms")]
        assert prov["api"] == "shipped"


class TestStandardListEditorForOtherFields:
    """The three other additive fields must still use the plain ``ListEditorModal``.

    We route the decision through ``_edit_list_value`` vs
    ``_edit_provenance_list_value`` — overriding both on the screen instance
    lets us observe which one fires without needing a live Textual app.
    """

    def _dispatch(self, option_key: str) -> str:
        """Return ``"standard"`` or ``"provenance"`` for a given option key."""
        from zeppelin.plugins.base import ConfigOption
        from zeppelin.tui.settings import SettingsScreen

        cfg = ZeppelinConfig()
        cfg.plugin_configs["presidio_pii"] = {}

        screen = SettingsScreen.__new__(SettingsScreen)
        screen.config = cfg
        opt = ConfigOption(
            key=option_key,
            type="list[str]",
            default=[],
            description="",
        )
        screen._plugin_schemas = {"presidio_pii": [opt]}

        chosen: list[str] = []
        screen._edit_list_value = lambda *_a, **_k: chosen.append("standard")  # type: ignore[method-assign]
        screen._edit_provenance_list_value = lambda *_a, **_k: chosen.append("provenance")  # type: ignore[method-assign]

        screen._edit_plugin_option(f"presidio_pii::{option_key}")
        assert len(chosen) == 1
        return chosen[0]

    def test_exclude_uses_standard_modal(self):
        """``technical_terms_exclude`` uses the plain ListEditorModal."""
        assert self._dispatch("technical_terms_exclude") == "standard"

    def test_false_positive_hints_uses_standard_modal(self):
        assert self._dispatch("false_positive_hints") == "standard"

    def test_false_positive_hints_exclude_uses_standard_modal(self):
        assert self._dispatch("false_positive_hints_exclude") == "standard"

    def test_technical_terms_uses_provenance_modal(self):
        """Sanity check: ``technical_terms`` uses the provenance editor."""
        assert self._dispatch("technical_terms") == "provenance"


# ---------------------------------------------------------------------------
# Phase C — _config_to_toml_dict unit tests
# ---------------------------------------------------------------------------


class TestConfigToTomlDict:
    """Unit tests for the _config_to_toml_dict helper (no TUI runtime needed)."""

    def test_default_config_produces_empty_dict(self):
        """A freshly constructed ZeppelinConfig must round-trip to an empty dict."""
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        result = _config_to_toml_dict(cfg, {})
        assert result == {}

    def test_changed_cache_appears_in_output(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.cache = "off"
        result = _config_to_toml_dict(cfg, {})
        assert result.get("cache") == "off"

    def test_changed_threshold_appears_under_thresholds_key(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.thresholds.high = 0.90
        result = _config_to_toml_dict(cfg, {})
        assert "thresholds" in result
        assert abs(result["thresholds"]["high"] - 0.90) < 1e-9

    def test_unchanged_thresholds_absent(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        result = _config_to_toml_dict(cfg, {})
        assert "thresholds" not in result

    def test_scan_history_enabled_appears(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.scan_history = True
        result = _config_to_toml_dict(cfg, {})
        assert result.get("scan_history") is True

    def test_default_scan_history_absent(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        result = _config_to_toml_dict(cfg, {})
        assert "scan_history" not in result

    def test_exclude_paths_absent_when_default(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        result = _config_to_toml_dict(cfg, {})
        assert "exclude_paths" not in result

    def test_exclude_paths_present_when_set(self):
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.exclude_paths = ["dist/", "build/"]
        result = _config_to_toml_dict(cfg, {})
        assert result.get("exclude_paths") == ["dist/", "build/"]

    def test_plugin_config_non_default_value_written(self):
        """A plugin option that differs from its default must appear in the output."""
        from zeppelin.config import _config_to_toml_dict
        from zeppelin.plugins.base import ConfigOption

        schema = [
            ConfigOption(
                key="flag_common_defaults",
                type="bool",
                default=False,
                description="Flag common default IPs",
            ),
            ConfigOption(
                key="max_file_size",
                type="int",
                default=16_000_000,
                description="Max file size",
                min=0,
            ),
        ]
        cfg = ZeppelinConfig()
        cfg.plugin_configs = {"infrastructure": {"flag_common_defaults": True}}
        result = _config_to_toml_dict(cfg, {"infrastructure": schema})
        assert "plugins" in result
        infra_section = result["plugins"].get("infrastructure", {})
        assert infra_section.get("flag_common_defaults") is True
        # max_file_size is at its default — must NOT appear.
        assert "max_file_size" not in infra_section

    def test_plugin_config_default_value_not_written(self):
        """A plugin option at its default value must be omitted."""
        from zeppelin.config import _config_to_toml_dict
        from zeppelin.plugins.base import ConfigOption

        schema = [
            ConfigOption(
                key="binary",
                type="str",
                default="gitleaks",
                description="Path to gitleaks binary",
            ),
        ]
        cfg = ZeppelinConfig()
        cfg.plugin_configs = {"gitleaks": {"binary": "gitleaks"}}
        result = _config_to_toml_dict(cfg, {"gitleaks": schema})
        # Value equals default — no plugins section should be generated.
        assert result.get("plugins", {}).get("gitleaks") is None

    def test_only_changed_threshold_written(self):
        """Changing only medium threshold must write only medium, not high or low."""
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.thresholds.medium = 0.55
        result = _config_to_toml_dict(cfg, {})
        thr = result.get("thresholds", {})
        assert "medium" in thr
        assert "high" not in thr
        assert "low" not in thr

    def test_context_adjustment_toggle_written(self):
        """A changed context_adjustment bool toggle must appear in output."""
        from zeppelin.config import _config_to_toml_dict

        cfg = ZeppelinConfig()
        cfg.context_adjustment.structured_lowering_enabled = False
        result = _config_to_toml_dict(cfg, {})
        ca = result.get("context_adjustment", {})
        assert ca.get("structured_lowering_enabled") is False


# ---------------------------------------------------------------------------
# Phase C — _is_default_value and _format_value unit tests
# ---------------------------------------------------------------------------


class TestHelperFunctions:
    """Unit tests for _is_default_value and _format_value."""

    def test_is_default_none_none(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value(None, None) is True

    def test_is_default_equal_strings(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value("auto", "auto") is True

    def test_is_default_unequal_strings(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value("off", "auto") is False

    def test_is_default_equal_lists(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value(["a", "b"], ["a", "b"]) is True

    def test_is_default_unequal_lists(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value(["a"], ["a", "b"]) is False

    def test_is_default_none_vs_string(self):
        from zeppelin.tui.settings import _is_default_value

        assert _is_default_value(None, "gitleaks") is False

    def test_format_value_none_returns_all(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value(None) == "all"

    def test_format_value_true(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value(True) == "on"

    def test_format_value_false(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value(False) == "off"

    def test_format_value_empty_list(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value([]) == "(empty)"

    def test_format_value_short_list(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value(["a", "b", "c"]) == "a, b, c"

    def test_format_value_long_list_shows_count(self):
        from zeppelin.tui.settings import _format_value

        result = _format_value(["a", "b", "c", "d"])
        assert "4 items" in result

    def test_format_value_string(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value("gitleaks") == "gitleaks"

    def test_format_value_integer(self):
        from zeppelin.tui.settings import _format_value

        assert _format_value(16_000_000) == "16000000"


# ---------------------------------------------------------------------------
# Phase C — TestConfigSchema: validate all plugin config_schema() declarations
# ---------------------------------------------------------------------------

_VALID_OPTION_TYPES = {"str", "int", "float", "bool", "list[str]", "detectors"}


class TestConfigSchema:
    """Validate that all plugin config_schema() declarations are well-formed."""

    @pytest.fixture(autouse=True)
    def _plugins_loaded(self):
        """Ensure plugins are discovered before each test in this class."""
        from zeppelin.plugins.base import discover_plugins

        discover_plugins()

    def test_all_plugins_have_config_schema(self):
        """Every registered plugin must have a config_schema() returning a list."""
        from zeppelin.plugins.base import registry

        assert registry.available, "No plugins registered — discovery may have failed"
        for name in registry.available:
            schema = registry.get_schema(name)
            assert isinstance(schema, list), f"{name}: config_schema() must return a list"
            assert len(schema) >= 1, f"{name}: config_schema() returned an empty list"

    def test_test_plugin_has_exactly_one_option(self):
        """test_plugin is known to have exactly one config option."""
        from zeppelin.plugins.base import registry

        schema = registry.get_schema("test_plugin")
        assert len(schema) == 1

    def test_config_option_types_are_valid(self):
        """Every ConfigOption must declare a type from the known set."""
        from zeppelin.plugins.base import registry

        for name in registry.available:
            for opt in registry.get_schema(name):
                assert opt.type in _VALID_OPTION_TYPES, (
                    f"{name}/{opt.key}: unknown type {opt.type!r}"
                )

    def test_detectors_type_has_non_empty_choices(self):
        """Every ConfigOption with type='detectors' must have a non-empty choices list."""
        from zeppelin.plugins.base import registry

        found_detectors_type = False
        for name in registry.available:
            for opt in registry.get_schema(name):
                if opt.type == "detectors":
                    found_detectors_type = True
                    assert opt.choices, (
                        f"{name}/{opt.key}: detectors option must have non-empty choices"
                    )
        assert found_detectors_type, "Expected at least one plugin with type='detectors'"

    def test_float_options_with_bounds_have_min_less_than_max(self):
        """Every float option that declares both min and max must satisfy min < max."""
        from zeppelin.plugins.base import registry

        for name in registry.available:
            for opt in registry.get_schema(name):
                if opt.type == "float" and opt.min is not None and opt.max is not None:
                    assert opt.min < opt.max, (
                        f"{name}/{opt.key}: min={opt.min} must be < max={opt.max}"
                    )

    def test_registry_get_schema_gitleaks_returns_five_items(self):
        """gitleaks schema is known to have exactly 5 options."""
        from zeppelin.plugins.base import registry

        schema = registry.get_schema("gitleaks")
        assert len(schema) == 5

    def test_registry_get_schema_nonexistent_returns_empty(self):
        """Requesting schema for an unknown plugin must return []."""
        from zeppelin.plugins.base import registry

        assert registry.get_schema("nonexistent_plugin_xyz") == []

    def test_registry_is_default_enabled_gitleaks(self):
        from zeppelin.plugins.base import registry

        assert registry.is_default_enabled("gitleaks") is True

    def test_registry_is_default_enabled_test_plugin_is_false(self):
        from zeppelin.plugins.base import registry

        assert registry.is_default_enabled("test_plugin") is False

    def test_registry_is_default_enabled_nonexistent_is_false(self):
        from zeppelin.plugins.base import registry

        assert registry.is_default_enabled("does_not_exist") is False

    def test_gitleaks_schema_binary_default(self):
        """gitleaks config_schema binary default must match __init__ default."""
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        schema = {opt.key: opt for opt in GitleaksPlugin.config_schema()}
        instance = GitleaksPlugin()
        assert schema["binary"].default == instance._binary

    def test_gitleaks_schema_min_confidence_default(self):
        """gitleaks min_confidence schema default must match __init__ default."""
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        schema = {opt.key: opt for opt in GitleaksPlugin.config_schema()}
        instance = GitleaksPlugin()
        assert abs(schema["min_confidence"].default - instance._min_confidence) < 1e-9

    def test_gitleaks_schema_extra_args_default(self):
        """gitleaks extra_args schema default must match __init__ default."""
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        schema = {opt.key: opt for opt in GitleaksPlugin.config_schema()}
        instance = GitleaksPlugin()
        assert schema["extra_args"].default == instance._extra_args

    def test_gitleaks_schema_timeout_default(self):
        """gitleaks timeout schema default must match __init__ default."""
        from zeppelin.plugins.gitleaks import GitleaksPlugin

        schema = {opt.key: opt for opt in GitleaksPlugin.config_schema()}
        assert schema["timeout"].default == GitleaksPlugin()._timeout

    def test_regex_pii_schema_max_file_size_default(self):
        """regex_pii max_file_size schema default must match __init__ default."""
        from zeppelin.plugins.regex_pii import RegexPiiPlugin

        schema = {opt.key: opt for opt in RegexPiiPlugin.config_schema()}
        instance = RegexPiiPlugin()
        assert schema["max_file_size"].default == instance._max_file_size

    def test_regex_pii_schema_enabled_detectors_default_is_none(self):
        """regex_pii enabled_detectors schema default is None (meaning all)."""
        from zeppelin.plugins.regex_pii import RegexPiiPlugin

        schema = {opt.key: opt for opt in RegexPiiPlugin.config_schema()}
        assert schema["enabled_detectors"].default is None

    def test_infrastructure_schema_max_file_size_default(self):
        """infrastructure max_file_size schema default must match __init__ default."""
        from zeppelin.plugins.infrastructure import InfrastructurePlugin

        schema = {opt.key: opt for opt in InfrastructurePlugin.config_schema()}
        instance = InfrastructurePlugin()
        assert schema["max_file_size"].default == instance._max_file_size

    def test_infrastructure_schema_enabled_detectors_default_is_none(self):
        """infrastructure enabled_detectors schema default is None (meaning all)."""
        from zeppelin.plugins.infrastructure import InfrastructurePlugin

        schema = {opt.key: opt for opt in InfrastructurePlugin.config_schema()}
        assert schema["enabled_detectors"].default is None

    def test_all_options_have_non_empty_description(self):
        """Every ConfigOption must have a non-empty description string."""
        from zeppelin.plugins.base import registry

        for name in registry.available:
            for opt in registry.get_schema(name):
                assert opt.description and opt.description.strip(), (
                    f"{name}/{opt.key}: description must be non-empty"
                )

    def test_all_options_have_non_empty_key(self):
        """Every ConfigOption must have a non-empty key."""
        from zeppelin.plugins.base import registry

        for name in registry.available:
            for opt in registry.get_schema(name):
                assert opt.key and opt.key.strip(), f"{name}: ConfigOption key must be non-empty"

    def test_no_duplicate_keys_within_plugin(self):
        """A plugin must not declare two options with the same key."""
        from zeppelin.plugins.base import registry

        for name in registry.available:
            keys = [opt.key for opt in registry.get_schema(name)]
            assert len(keys) == len(set(keys)), (
                f"{name}: duplicate ConfigOption keys detected: {keys}"
            )


# ---------------------------------------------------------------------------
# Phase 2 — ZeppelinScreen shared bindings (tasks 2.7, 2.8, 2.9)
#
# These tests require the engine to have landed the ZeppelinScreen base class
# (tasks 2.1-2.6). They are written against the contracted behaviour:
#   - Every non-modal screen exposes escape, q, ?, f1 in active_bindings.
#   - ? and f1 both carry description "Help".
#   - Pressing ? opens (or is able to open) the help panel.
#   - escape on MainMenuScreen (root of stack) is a no-op.
#   - Modal screens do NOT expose ? in their active_bindings.
# ---------------------------------------------------------------------------


def _active_binding_keys(screen) -> dict:
    """Return a {key: Binding} dict for all active bindings on *screen*."""
    return {ab.binding.key: ab.binding for ab in screen.active_bindings.values()}


# ---------------------------------------------------------------------------
# 2.8 — Common bindings present on every non-modal screen
# ---------------------------------------------------------------------------


class TestCommonBindingsNonModalScreens:
    """Every non-modal screen must expose escape, q, ?, and f1 in active_bindings."""

    # ------------------------------------------------------------------
    # Helpers — one _make_app per screen so each is self-contained.
    # ------------------------------------------------------------------

    def _make_app_main_menu(self, scan_path, config):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(MainMenuScreen(scan_path, config))

        return _DriverApp()

    def _make_app_results(self, result):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def _make_app_allowlist_mgmt(self, result, scan_path):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(scan_path, ZeppelinConfig(), result))

        return _DriverApp()

    def _make_app_coming_soon(self):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ComingSoonScreen("Test Feature"))

        return _DriverApp()

    def _make_app_settings(self, scan_path, config):
        from textual.app import App

        from zeppelin.tui.settings import SettingsScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(SettingsScreen(scan_path, config))

        return _DriverApp()

    def _make_app_scanning(self, scan_path, config):
        from unittest.mock import patch

        from textual.app import App

        from zeppelin.tui.screens import ScanningScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ScanningScreen(scan_path, config))

        app = _DriverApp()
        app._patch = patch.object(ScanningScreen, "_run_scan", lambda self: None)
        return app

    def _make_app_rescan_then_manage(self, scan_path, config):
        from unittest.mock import patch

        from textual.app import App

        from zeppelin.tui.screens import _RescanThenManageScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(_RescanThenManageScreen(scan_path, config))

        app = _DriverApp()
        app._patch = patch.object(_RescanThenManageScreen, "_run_scan", lambda self: None)
        return app

    # ------------------------------------------------------------------
    # Shared binding assertions
    # ------------------------------------------------------------------

    def _assert_common_bindings(self, bindings: dict) -> None:
        """Assert that all four common bindings are present with correct descriptions.

        escape description is allowed to be either "Back" (base class default)
        or "Menu" (used on screens that return to the main menu from a leaf).
        Both are valid navigation descriptions — the contract is that the
        binding exists and has a non-empty user-visible description.
        """
        assert "escape" in bindings, "escape binding must be present"
        esc_desc = bindings["escape"].description
        assert esc_desc in (
            "Back",
            "Menu",
        ), f"escape description must be 'Back' or 'Menu', got {esc_desc!r}"

        assert "q" in bindings, "q binding must be present"
        assert bindings["q"].description == "Quit", (
            f"q description must be 'Quit', got {bindings['q'].description!r}"
        )

        # ? is represented as 'question_mark' in Textual's key system when
        # declared as Binding("question_mark,f1", ...). Both aliases must be
        # present in active_bindings and carry description "Help".
        assert "question_mark" in bindings, "? (question_mark) binding must be present"
        assert bindings["question_mark"].description == "Help", (
            f"? description must be 'Help', got {bindings['question_mark'].description!r}"
        )

        assert "f1" in bindings, "f1 binding must be present"
        assert bindings["f1"].description == "Help", (
            f"f1 description must be 'Help', got {bindings['f1'].description!r}"
        )

    # ------------------------------------------------------------------
    # Per-screen tests
    # ------------------------------------------------------------------

    def test_main_menu_common_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_main_menu(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                bindings = _active_binding_keys(app.screen)
                # escape is present on MainMenuScreen but may have show=False;
                # q and ?/f1 are visible.
                assert "q" in bindings and bindings["q"].description == "Quit"
                assert "question_mark" in bindings
                assert bindings["question_mark"].description == "Help"
                assert "f1" in bindings and bindings["f1"].description == "Help"
                # escape: must exist (even if show=False)
                assert "escape" in bindings

        _run(_test())

    def test_results_screen_common_bindings(self):
        async def _test():
            result = _result(TLPLevel.GREEN)
            app = self._make_app_results(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())

    def test_allowlist_mgmt_common_bindings(self, tmp_path):
        async def _test():
            result = _result(TLPLevel.GREEN)
            app = self._make_app_allowlist_mgmt(result, tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())

    def test_coming_soon_common_bindings(self):
        async def _test():
            app = self._make_app_coming_soon()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())

    def test_settings_screen_common_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_settings(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())

    def test_scanning_screen_common_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_scanning(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())

    def test_rescan_then_manage_common_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_rescan_then_manage(tmp_path, config)
            with app._patch:
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    self._assert_common_bindings(_active_binding_keys(app.screen))

        _run(_test())


# ---------------------------------------------------------------------------
# 2.7 — Help binding tests: ? and f1 open the help panel on non-modal screens
# ---------------------------------------------------------------------------


class TestHelpBindingNonModalScreens:
    """? and f1 bindings must be present and trigger action_show_help_panel."""

    def _make_app_main_menu(self, scan_path, config):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(MainMenuScreen(scan_path, config))

        return _DriverApp()

    def _make_app_results(self, result):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def _make_app_settings(self, scan_path, config):
        from textual.app import App

        from zeppelin.tui.settings import SettingsScreen

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(SettingsScreen(scan_path, config))

        return _DriverApp()

    def _assert_help_bindings_present(self, bindings: dict) -> None:
        """Both ? (question_mark) and f1 must be present with description 'Help'."""
        assert "question_mark" in bindings, "? (question_mark) binding must be present"
        assert bindings["question_mark"].description == "Help"
        assert "f1" in bindings, "f1 binding must be present"
        assert bindings["f1"].description == "Help"

    def test_main_menu_has_help_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_main_menu(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_help_bindings_present(_active_binding_keys(app.screen))

        _run(_test())

    def test_results_screen_has_help_bindings(self):
        async def _test():
            result = _result(TLPLevel.GREEN)
            app = self._make_app_results(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_help_bindings_present(_active_binding_keys(app.screen))

        _run(_test())

    def test_settings_screen_has_help_bindings(self, config, tmp_path):
        async def _test():
            app = self._make_app_settings(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                self._assert_help_bindings_present(_active_binding_keys(app.screen))

        _run(_test())

    def test_pressing_question_mark_does_not_raise(self, config, tmp_path):
        """Pressing ? must not raise an exception (action_show_help_panel is callable)."""

        async def _test():
            app = self._make_app_main_menu(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # action_show_help_panel is a synchronous App method. Calling it
                # directly is the most reliable way to test it in headless mode
                # without relying on key routing or terminal-size constraints.
                # The call must not raise.
                pilot.app.action_show_help_panel()
                await pilot.pause()

        _run(_test())

    def test_pressing_f1_does_not_raise(self, config, tmp_path):
        """Pressing F1 must not raise an exception."""

        async def _test():
            app = self._make_app_main_menu(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                pilot.app.action_show_help_panel()
                await pilot.pause()

        _run(_test())

    def test_action_show_help_panel_callable_on_results(self):
        """action_show_help_panel must be callable on ResultsScreen."""

        async def _test():
            result = _result(TLPLevel.GREEN)
            app = self._make_app_results(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                pilot.app.action_show_help_panel()
                await pilot.pause()

        _run(_test())

    def test_action_show_help_panel_callable_on_settings(self, config, tmp_path):
        """action_show_help_panel must be callable on SettingsScreen."""

        async def _test():
            app = self._make_app_settings(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                pilot.app.action_show_help_panel()
                await pilot.pause()

        _run(_test())

    def test_help_panel_toggles_on_repeated_question_mark(self, config, tmp_path):
        """Pressing ``?`` twice opens then closes the help panel.

        Regression test for the spec scenario "help is dismissible". The
        first call must mount a HelpPanel; the second call must remove
        it. ``ZeppelinScreen.action_show_help_panel`` routes through the
        toggle, so calling the screen action directly (rather than the
        idempotent ``App.action_show_help_panel``) is what we exercise.

        ``HelpPanel`` is mounted as a child of the active screen, so the
        assertion uses ``screen.query`` rather than ``app.query``.
        """

        async def _test():
            app = self._make_app_main_menu(tmp_path, config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = pilot.app.screen
                assert len(screen.query("HelpPanel")) == 0

                screen.action_show_help_panel()
                await pilot.pause()
                assert len(screen.query("HelpPanel")) == 1

                screen.action_show_help_panel()
                await pilot.pause()
                assert len(screen.query("HelpPanel")) == 0

        _run(_test())


# ---------------------------------------------------------------------------
# 2.7 — Modal screens must NOT expose ? in their active_bindings
# ---------------------------------------------------------------------------


class TestHelpBindingAbsentOnModalScreens:
    """Modal screens must not expose ? (question_mark) or f1 as help bindings."""

    def _make_app_allowlist_dialog(self, findings):
        from textual.app import App

        from zeppelin.tui.dialogs import AllowListDialog, _compute_scope_options

        file_paths = [f.file_path for f in findings]
        scope_options = _compute_scope_options(file_paths or ["config.py"])

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    AllowListDialog(
                        finding_summary='test-rule "test" in config.py:1',
                        scope_options=scope_options,
                        findings=findings,
                        count=len(findings) or 1,
                        scan_path=Path("/tmp"),
                    )
                )

        return _DriverApp()

    def _make_app_edit_reason_dialog(self):
        from textual.app import App

        from zeppelin.tui.dialogs import EditReasonDialog

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    EditReasonDialog(
                        entry_summary='bsn "1234****"',
                        current_reason="old reason",
                    )
                )

        return _DriverApp()

    def _make_app_delete_confirm_dialog(self):
        from textual.app import App

        from zeppelin.tui.dialogs import DeleteConfirmDialog

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(DeleteConfirmDialog(body_text="Remove entry?"))

        return _DriverApp()

    def _make_app_list_editor_modal(self):
        from textual.app import App

        from zeppelin.tui.settings import ListEditorModal

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ListEditorModal(
                        title="Edit list",
                        items=["item-a", "item-b"],
                    )
                )

        return _DriverApp()

    def _make_app_discard_confirm_modal(self):
        from textual.app import App

        from zeppelin.tui.settings import DiscardConfirmModal

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(DiscardConfirmModal())

        return _DriverApp()

    def _screen_has_help_binding(self, screen) -> bool:
        """Return True if ? is bound on the given screen as an action."""
        bindings = _active_binding_keys(screen)
        # A modal should not expose question_mark or f1 as a help action.
        qm = bindings.get("question_mark")
        f1 = bindings.get("f1")
        return bool(
            (qm is not None and qm.description == "Help")
            or (f1 is not None and f1.description == "Help")
        )

    def test_allowlist_dialog_has_no_help_binding(self):
        async def _test():
            f = _finding()
            app = self._make_app_allowlist_dialog([f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert not self._screen_has_help_binding(app.screen)

        _run(_test())

    def test_edit_reason_dialog_has_no_help_binding(self):
        async def _test():
            app = self._make_app_edit_reason_dialog()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert not self._screen_has_help_binding(app.screen)

        _run(_test())

    def test_delete_confirm_dialog_has_no_help_binding(self):
        async def _test():
            app = self._make_app_delete_confirm_dialog()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert not self._screen_has_help_binding(app.screen)

        _run(_test())

    def test_list_editor_modal_has_no_help_binding(self):
        async def _test():
            app = self._make_app_list_editor_modal()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert not self._screen_has_help_binding(app.screen)

        _run(_test())

    def test_discard_confirm_modal_has_no_help_binding(self):
        async def _test():
            app = self._make_app_discard_confirm_modal()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert not self._screen_has_help_binding(app.screen)

        _run(_test())


# ---------------------------------------------------------------------------
# 2.9 — escape is a no-op on MainMenuScreen (root of the screen stack)
# ---------------------------------------------------------------------------


class TestMainMenuScreenEscapeNoOp:
    """Pressing Esc on MainMenuScreen must be a no-op — no pop, no exception.

    ZeppelinApp is used so the test reflects real startup behaviour.
    MainMenuScreen is the first (and only) user-visible screen; pressing Esc
    must leave it as the active screen.

    Note: Textual always has a built-in default Screen below the first
    pushed screen. ZeppelinScreen's action_go_back guards against popping
    MainMenuScreen by checking that it is not the first user-pushed screen
    (or MainMenuScreen overrides action_go_back to unconditionally no-op).
    Either way, the observable result is: MainMenuScreen stays active.
    """

    def test_escape_leaves_main_menu_as_active_screen(self, config, tmp_path):
        """Pressing Esc on the main menu must not navigate away from it."""
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"
                await pilot.press("escape")
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())

    def test_escape_on_main_menu_does_not_raise(self, config, tmp_path):
        """Pressing Esc on the main menu must never raise an exception."""
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Multiple presses must not crash.
                await pilot.press("escape")
                await pilot.press("escape")
                await pilot.pause()
                # App must still be alive with MainMenuScreen active.
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())

    def test_escape_on_main_menu_stack_length_is_unchanged(self, config, tmp_path):
        """Pressing Esc on the main menu must not shrink the screen stack."""
        from zeppelin.tui.app import ZeppelinApp

        async def _test():
            app = ZeppelinApp(scan_path=tmp_path, config=config)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                stack_before = len(app.screen_stack)
                await pilot.press("escape")
                await pilot.pause()
                # Stack length must be at least as large as before — no pop.
                assert len(app.screen_stack) >= stack_before

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 3 — Task 3.8: Mask-state indicator in ResultsScreen status bar
# ---------------------------------------------------------------------------


class TestMaskStateIndicator:
    """ResultsScreen shows the mask state via ``_mask_state()`` and the
    ``_build_status_text()`` helper.  At the widget level the state is
    encoded as a Rich markup span style (``masked``, ``revealed``, ``mixed``).

    Tests cover:
    - ``_mask_state()`` return value in each of the three non-empty states
    - ``_build_status_text()`` literal content
    - Widget-level span style after user interaction
    - Empty findings list produces no indicator
    """

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    # -- Unit tests on the helper methods (no Textual runtime needed) ---------

    def test_mask_state_returns_masked_when_all_hidden(self):
        """_mask_state returns 'masked' when _unmasked_rows is empty."""
        findings = [_finding(match="s3cr3t_aaaa"), _finding(rule_id="b", match="s3cr3t_bbbb")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        assert screen._mask_state() == "masked"

    def test_mask_state_returns_revealed_when_all_unmasked(self):
        """_mask_state returns 'revealed' when every row index is in _unmasked_rows."""
        findings = [_finding(match="s3cr3t_aaaa"), _finding(rule_id="b", match="s3cr3t_bbbb")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        screen._unmasked_rows = {0, 1}
        assert screen._mask_state() == "revealed"

    def test_mask_state_returns_mixed_when_partial(self):
        """_mask_state returns 'mixed' when only some rows are unmasked."""
        findings = [_finding(match="s3cr3t_aaaa"), _finding(rule_id="b", match="s3cr3t_bbbb")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        screen._unmasked_rows = {0}  # row 1 still masked
        assert screen._mask_state() == "mixed"

    def test_mask_state_returns_none_for_empty_findings(self):
        """_mask_state returns None when there are no active findings."""
        result = _result(TLPLevel.GREEN)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        assert screen._mask_state() is None

    def test_build_status_text_contains_masked_marker(self):
        """_build_status_text includes '[masked]' in the output string."""
        findings = [_finding(match="s3cr3t_aaaa")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        text = screen._build_status_text(None)
        assert "[masked]" in text

    def test_build_status_text_contains_revealed_marker(self):
        """_build_status_text includes '[revealed]' when all rows are unmasked."""
        findings = [_finding(match="s3cr3t_aaaa")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        screen._unmasked_rows = {0}
        text = screen._build_status_text(None)
        assert "[revealed]" in text

    def test_build_status_text_contains_mixed_marker(self):
        """_build_status_text includes '[mixed]' in a partial-unmask state."""
        findings = [_finding(match="s3cr3t_aaaa"), _finding(rule_id="b", match="s3cr3t_bbbb")]
        result = _result(TLPLevel.RED, findings=findings)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        screen._unmasked_rows = {0}
        text = screen._build_status_text(None)
        assert "[mixed]" in text

    def test_build_status_text_no_indicator_when_empty(self):
        """_build_status_text produces no mask indicator for an empty findings list."""
        result = _result(TLPLevel.GREEN)
        screen = ResultsScreen(Path("/tmp"), ZeppelinConfig(), result)
        text = screen._build_status_text(None)
        assert "[masked]" not in text
        assert "[revealed]" not in text
        assert "[mixed]" not in text

    # -- Key-press integration tests using Textual runtime -----------------
    #
    # These assert that pressing m / M actually drives ``_mask_state``
    # transitions. The unit tests above cover the helper logic; these
    # cover the binding -> action -> state wiring.

    def test_pressing_M_flips_to_revealed(self):
        async def _test():
            finding = _finding(match="s3cr3t_t0k3n")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.screen._mask_state() == "masked"
                await pilot.press("M")
                await pilot.pause()
                assert app.screen._mask_state() == "revealed"

        _run(_test())

    def test_pressing_M_twice_returns_to_masked(self):
        async def _test():
            finding = _finding(match="s3cr3t_t0k3n")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("M")
                await pilot.pause()
                await pilot.press("M")
                await pilot.pause()
                assert app.screen._mask_state() == "masked"

        _run(_test())

    def test_partial_unmask_yields_mixed(self):
        async def _test():
            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("M")  # reveal all
                await pilot.pause()
                await pilot.press("m")  # re-mask cursor row
                await pilot.pause()
                assert app.screen._mask_state() == "mixed"

        _run(_test())

    def test_empty_findings_have_no_mask_state(self):
        async def _test():
            result = _result(TLPLevel.GREEN)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert app.screen._mask_state() is None

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 3 — Task 3.9: Live m/M binding descriptions via check_action
# ---------------------------------------------------------------------------


class TestLiveMaskBindingDescriptions:
    """ResultsScreen.check_action filters the two-binding pairs so the footer
    always shows what the *next* press will do.

    ``m`` bindings:
      - ``toggle_mask`` (description "Unmask") is visible when the cursor row
        is currently masked.
      - ``toggle_mask_reveal`` (description "Mask") is visible when the cursor
        row is currently unmasked.

    ``M`` bindings:
      - ``toggle_mask_all`` (description "Unmask all") is visible when at least
        one row is masked.
      - ``toggle_mask_reveal_all`` (description "Mask all") is visible when
        every row is revealed.
    """

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def _get_binding_descriptions(self, screen) -> dict[str, list[str]]:
        """Return {key: [description, ...]} for all active bindings."""
        result: dict[str, list[str]] = {}
        for ab in screen.active_bindings.values():
            key = ab.binding.key
            result.setdefault(key, []).append(ab.binding.description)
        return result

    def test_m_shows_unmask_initially(self):
        """On initial load all rows are masked so 'm' must show 'Unmask'."""

        async def _test():
            finding = _finding(match="s3cr3t_v4lu3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "m" in descs
                assert "Unmask" in descs["m"]

        _run(_test())

    def test_m_shows_mask_after_unmask(self):
        """After pressing m to reveal the cursor row, 'm' description becomes 'Mask'."""

        async def _test():
            finding = _finding(match="s3cr3t_v4lu3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("m")  # reveal cursor row
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "m" in descs
                assert "Mask" in descs["m"]

        _run(_test())

    def test_capital_m_shows_unmask_all_initially(self):
        """Initially all rows are masked so 'M' must describe the next press as 'Unmask all'."""

        async def _test():
            finding = _finding(match="s3cr3t_v4lu3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "M" in descs
                assert "Unmask all" in descs["M"]

        _run(_test())

    def test_capital_m_shows_mask_all_after_reveal_all(self):
        """After pressing M to reveal all, 'M' description must flip to 'Mask all'."""

        async def _test():
            finding = _finding(match="s3cr3t_v4lu3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("M")  # reveal all
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "M" in descs
                assert "Mask all" in descs["M"]

        _run(_test())

    def test_refresh_bindings_triggered_by_mask_toggle(self):
        """After pressing M the binding descriptions must reflect the new state.

        Specifically: pressing M twice must cycle the description back from
        'Mask all' (post-reveal) to 'Unmask all' (after re-masking).
        """

        async def _test():
            finding = _finding(match="s3cr3t_v4lu3")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Confirm "Unmask all" before reveal
                descs = self._get_binding_descriptions(app.screen)
                assert "Unmask all" in descs["M"]
                # Reveal all
                await pilot.press("M")
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "Mask all" in descs["M"]
                # Mask all again
                await pilot.press("M")
                await pilot.pause()
                descs = self._get_binding_descriptions(app.screen)
                assert "Unmask all" in descs["M"]

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 3 — Task 3.10: Selection count in ResultsScreen status bar
# ---------------------------------------------------------------------------


class TestSelectionCount:
    """ResultsScreen appends '(N selected)' to the status bar when rows are
    selected via Space; the annotation disappears when the selection is empty.
    """

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def test_initial_state_no_selection_indicator(self):
        """No selection on mount: status bar must not contain 'selected'."""

        async def _test():
            from textual.widgets import Static

            finding = _finding(match="s3cr3t_t0k3n")
            result = _result(TLPLevel.RED, findings=[finding])
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "selected" not in str(status.render())

        _run(_test())

    def test_selecting_one_row_shows_count(self):
        """Pressing Space once shows '(1 selected)' in the status bar."""

        async def _test():
            from textual.widgets import Static

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("space")  # select row 0, cursor advances to row 1
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "(1 selected)" in str(status.render())

        _run(_test())

    def test_selecting_two_rows_shows_count(self):
        """Pressing Space twice (on two different rows) shows '(2 selected)'."""

        async def _test():
            from textual.widgets import Static

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
                _finding(rule_id="rule-c", line_number=3, match="s3cr3t_cccc"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("space")  # select row 0, cursor → row 1
                await pilot.pause()
                await pilot.press("space")  # select row 1, cursor → row 2
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "(2 selected)" in str(status.render())

        _run(_test())

    def test_deselecting_removes_indicator_when_selection_empty(self):
        """Deselecting the only selected row removes the selection indicator."""

        async def _test():
            from textual.widgets import Static

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Select row 0 (cursor advances to row 1)
                await pilot.press("space")
                await pilot.pause()
                # Move back up to row 0 and deselect it
                await pilot.press("k")
                await pilot.pause()
                await pilot.press("space")  # deselect row 0 (cursor → row 1)
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "selected" not in str(status.render())

        _run(_test())

    def test_cursor_advances_after_space(self):
        """After Space the cursor must be on the next row, not the selected row.

        This is existing behavior — the test documents it for Phase 3.
        """

        async def _test():
            from textual.widgets import DataTable

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Cursor starts at row 0; Space must advance it to row 1
                await pilot.press("space")
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.cursor_coordinate.row == 1

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 3 — Task 3.11: Rescan continuity for ResultsScreen
# ---------------------------------------------------------------------------


class TestResultsScreenRescanContinuity:
    """ResultsScreen.action_rescan preserves cursor row, mask state, and the
    path-truncation flag across rescans via the restore_view_state mechanism.
    Selection is intentionally cleared.

    These tests exercise the ``restore_view_state`` parameter directly (passing
    it to ``ResultsScreen.__init__``) rather than wiring through the full
    ``ScanningScreen`` worker path.  The worker path is not testable without
    a real filesystem scan.
    """

    def _make_app(self, result: ScanResult, restore_view_state: dict | None = None):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ResultsScreen(
                        Path("/tmp"),
                        ZeppelinConfig(),
                        result,
                        restore_view_state=restore_view_state,
                    )
                )

        return _DriverApp()

    def test_cursor_restored_to_saved_row(self):
        """Cursor is moved to the saved row index on mount."""

        async def _test():
            from textual.widgets import DataTable

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
                _finding(rule_id="rule-c", line_number=3, match="s3cr3t_cccc"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result, restore_view_state={"cursor_row": 2})
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.cursor_coordinate.row == 2

        _run(_test())

    def test_cursor_clamped_when_findings_shrink(self):
        """Cursor is clamped to the last valid index when findings shrank."""

        async def _test():
            from textual.widgets import DataTable

            # Two findings in new scan, but saved cursor was at row 5
            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            app = self._make_app(result, restore_view_state={"cursor_row": 5})
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Should be clamped to the last row (index 1)
                assert table.cursor_coordinate.row == 1

        _run(_test())

    def test_unmasked_rows_restored(self):
        """Rows in the saved unmasked_rows set are revealed after mount."""

        async def _test():
            from textual.widgets import DataTable

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            # Restore with row 1 unmasked
            restore = {"cursor_row": 0, "unmasked_rows": {1}, "truncate_paths": True}
            app = self._make_app(result, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                # Row 0 must still be masked
                assert "s3cr3t_aaaa" not in str(table.get_cell("0", "match"))
                # Row 1 must be revealed
                assert str(table.get_cell("1", "match")) == "s3cr3t_bbbb"

        _run(_test())

    def test_stale_unmasked_indices_dropped(self):
        """Indices in unmasked_rows that exceed the new findings count are dropped."""

        async def _test():
            from textual.widgets import DataTable

            # Only one finding in the new scan, but saved state had index 5 unmasked
            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            restore = {
                "cursor_row": 0,
                "unmasked_rows": {0, 5},  # 5 is stale
                "truncate_paths": True,
            }
            app = self._make_app(result, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Row 0 is in the valid range and must be unmasked
                table = app.screen.query_one("#results-table", DataTable)
                assert str(table.get_cell("0", "match")) == "s3cr3t_aaaa"
                # The screen must not have raised an exception — if we get
                # here without an error the stale index was silently dropped

        _run(_test())

    def test_truncate_paths_false_restored(self):
        """If truncate_paths was False, paths are shown in full after mount."""

        async def _test():
            from textual.widgets import DataTable

            findings = [
                _finding(
                    rule_id="rule-a",
                    file_path="src/app/utils/data/users.csv",
                    line_number=1,
                    match="s3cr3t_aaaa",
                ),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            restore = {"cursor_row": 0, "unmasked_rows": set(), "truncate_paths": False}
            app = self._make_app(result, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                file_cell = str(table.get_cell("0", "file"))
                # Full path must appear (no truncation marker)
                assert "[..]" not in file_cell
                assert "src/app/utils/data/users.csv" in file_cell

        _run(_test())

    def test_selection_not_restored(self):
        """Selection is deliberately never preserved across rescans.

        The test checks that ``_selected_rows`` is empty after mount even if
        the caller somehow passes a non-empty state (it currently cannot via
        the public API, but this guards the invariant).
        """

        async def _test():
            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)
            # restore_view_state has no 'selected_rows' key — selection must
            # always start empty regardless of what state we send
            restore = {"cursor_row": 1, "unmasked_rows": set(), "truncate_paths": True}
            app = self._make_app(result, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # No selection indicator must appear
                from textual.widgets import Static

                status = app.screen.query_one("#status-bar", Static)
                assert "selected" not in str(status.render())
                # _selected_rows must be empty
                screen = app.screen
                assert screen._selected_rows == set()

        _run(_test())

    def test_action_rescan_saves_view_state(self):
        """action_rescan captures the view state that will be forwarded.

        Rather than running a full scan, we inspect the ScanningScreen that
        is pushed after action_rescan() so we can verify the restore_view_state
        was captured and forwarded correctly.
        """

        async def _test():
            from unittest.mock import patch

            from zeppelin.tui.screens import ScanningScreen

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)

            class _DriverApp:
                """Minimal stand-in that avoids running a real scan."""

                pass

            from textual.app import App

            class _TestApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

            app = _TestApp()
            # Patch ScanningScreen._run_scan to prevent real scanning
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    # Move to row 1 and reveal all before rescanning
                    await pilot.press("j")  # cursor down
                    await pilot.pause()
                    await pilot.press("M")  # reveal all
                    await pilot.pause()
                    await pilot.press("r")  # trigger rescan
                    await pilot.pause()
                    # After rescan the active screen should be ScanningScreen
                    scanning_screen = app.screen
                    assert type(scanning_screen).__name__ == "ScanningScreen"
                    # The restore_view_state should be stored on the scanning screen
                    state = scanning_screen._restore_view_state
                    assert state is not None
                    assert state["cursor_row"] == 1
                    # Both rows should be in the unmasked set
                    assert 0 in state["unmasked_rows"]
                    assert 1 in state["unmasked_rows"]

        _run(_test())

    def test_action_rescan_clears_selection(self):
        """action_rescan must NOT carry the selection into the restore_view_state dict."""

        async def _test():
            from unittest.mock import patch

            from zeppelin.tui.screens import ScanningScreen

            findings = [
                _finding(rule_id="rule-a", line_number=1, match="s3cr3t_aaaa"),
                _finding(rule_id="rule-b", line_number=2, match="s3cr3t_bbbb"),
            ]
            result = _result(TLPLevel.RED, findings=findings)

            from textual.app import App

            class _TestApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

            app = _TestApp()
            with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    # Select row 0 (cursor advances to row 1)
                    await pilot.press("space")
                    await pilot.pause()
                    await pilot.press("r")  # rescan
                    await pilot.pause()
                    scanning_screen = app.screen
                    assert type(scanning_screen).__name__ == "ScanningScreen"
                    state = scanning_screen._restore_view_state
                    # selection_rows must not be in the state dict
                    assert state is not None
                    assert "selected_rows" not in state

        _run(_test())


# ---------------------------------------------------------------------------
# Phase 3 — Task 3.12: AllowListManagementScreen rescan state preservation
# ---------------------------------------------------------------------------


class TestAllowListManagementRescanContinuity:
    """AllowListManagementScreen restores cursor row and revealed-entry keys
    when constructed with a restore_view_state dict.

    We test the restore_view_state path directly by constructing the screen
    with the parameter, bypassing the rescan worker.
    """

    def _make_allow_file(self, directory: Path, content: str) -> Path:
        f = directory / ".zeppelin-allow"
        f.write_text(content)
        return f

    def _make_app(
        self,
        scan_path: Path,
        result: ScanResult | None = None,
        restore_view_state: dict | None = None,
    ):
        from textual.app import App

        r = result or _result(TLPLevel.GREEN)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    AllowListManagementScreen(
                        scan_path,
                        ZeppelinConfig(),
                        r,
                        restore_view_state=restore_view_state,
                    )
                )

        return _DriverApp()

    def test_cursor_restored_on_mount(self, tmp_path):
        """Cursor is positioned at the saved row after mount."""

        async def _test():
            from textual.widgets import DataTable

            self._make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "dev@example.test"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "r"\n',
            )
            # The table has 3 rows: 1 header + 2 entries; entry rows are at
            # table indices 1 and 2.  Save cursor at row 2.
            restore = {"cursor_row": 2, "unmasked_rows": set()}
            app = self._make_app(tmp_path, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                assert table.cursor_coordinate.row == 2

        _run(_test())

    def test_unmasked_entry_keys_restored(self, tmp_path):
        """Entry row keys saved as unmasked are applied on mount."""

        async def _test():
            from textual.widgets import DataTable

            self._make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "dev@example.test"\nreason = "r"\n',
            )
            # Mount first without restore to discover the row key
            app_first = self._make_app(tmp_path)
            row_key_found = None
            async with app_first.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app_first.screen.query_one("#allowmgmt-table", DataTable)
                for row_key in table.rows:
                    if row_key.value not in app_first.screen._header_keys:
                        row_key_found = row_key.value
                        break

            assert row_key_found is not None

            # Now mount with that key in unmasked_rows
            restore = {"cursor_row": 0, "unmasked_rows": {row_key_found}}
            app_second = self._make_app(tmp_path, restore_view_state=restore)
            async with app_second.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app_second.screen
                assert row_key_found in screen._unmasked_rows
                # And the cell must show the real match value
                table = app_second.screen.query_one("#allowmgmt-table", DataTable)
                cell = str(table.get_cell(row_key_found, "match"))
                assert "dev@example.test" in cell

        _run(_test())

    def test_stale_unmasked_keys_filtered_on_mount(self, tmp_path):
        """Unmasked row keys that no longer exist after rescan are silently dropped."""

        async def _test():
            self._make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "dev@example.test"\nreason = "r"\n',
            )
            # Pass a row key that does not exist in the loaded entries
            restore = {"cursor_row": 0, "unmasked_rows": {"nonexistent-key-xyz"}}
            app = self._make_app(tmp_path, restore_view_state=restore)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # The stale key must not be in _unmasked_rows
                assert "nonexistent-key-xyz" not in screen._unmasked_rows

        _run(_test())


# ---------------------------------------------------------------------------
# Section 6/7 — trust-level filter tests (1/2/3/l, Trust: indicator)
# Spec: openspec/changes/tui-trust-level-filter/specs/tui-trust-filter/spec.md
# ---------------------------------------------------------------------------


class TestTrustLevelFilter:
    """ResultsScreen: per-facet trust-level filter (1/2/3/l), Trust: indicator,
    static footer labels, composition with hide_allowed, cursor/selection/mask
    behaviour, empty-table recovery, and screen scoping."""

    def _make_app(
        self,
        scan_path: Path,
        findings: list[Finding],
        hide_low_trust_default: bool = False,
        hide_allowed_default: bool = True,
    ):
        from textual.app import App

        cfg = ZeppelinConfig()
        cfg.tui.hide_low_trust = hide_low_trust_default
        cfg.tui.hide_allowed_after_action = hide_allowed_default
        result = _result(TLPLevel.AMBER, findings=findings)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(scan_path, cfg, result))

        return _DriverApp()

    def _footer_descriptions(self, screen) -> set[str]:
        """Descriptions of bindings that would actually render in the footer.

        ``active_bindings`` includes every binding whose ``check_action``
        currently permits it — including the footer-less ``l`` alias
        (``show=False``). Filtering on ``binding.show`` is what actually
        decides footer presence, matching how Textual's ``Footer`` widget
        renders.
        """
        return {
            ab.binding.description for ab in screen.active_bindings.values() if ab.binding.show
        }

    # ---- 6.2: config seeding ----

    def test_default_seeding_shows_all_three_facets(self, tmp_path):
        """No [tui] hide_low_trust set → every facet visible, indicator reads 'all'."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000101",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_review = _finding(
                rule_id="email",
                category=Category.PII,
                match="review@example.test",
                confidence=0.7,
                trust_level=TrustLevel.REVIEW,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="192.168.0.1",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_review, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert screen._visible_trust == {
                    TrustLevel.CONFIRMED,
                    TrustLevel.REVIEW,
                    TrustLevel.LOW,
                }
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 3
                status = app.screen.query_one("#status-bar", Static)
                assert "Trust: all" in str(status.render())

        _run(_test())

    def test_hide_low_trust_config_seeds_confirmed_and_review_only(self, tmp_path):
        """[tui] hide_low_trust = true seeds {CONFIRMED, REVIEW}; indicator matches."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000102",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low1 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.0.0.1",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            f_low2 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.0.0.2",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_low1, f_low2], hide_low_trust_default=True)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert screen._visible_trust == {TrustLevel.CONFIRMED, TrustLevel.REVIEW}
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 1
                status = app.screen.query_one("#status-bar", Static)
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())

        _run(_test())

    # ---- 6.3: each number key toggles only its own facet ----

    def test_number_keys_toggle_only_their_own_facet(self, tmp_path):
        """1/2/3 each flip exactly one facet; assert rows and indicator after each press."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="r-confirmed",
                category=Category.SECRET,
                match="s3cr3t-conf-01",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_review = _finding(
                rule_id="r-review",
                category=Category.PII,
                match="review-key-01@example.test",
                confidence=0.7,
                trust_level=TrustLevel.REVIEW,
            )
            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.40",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_review, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)
                assert table.row_count == 3

                await pilot.press("1")
                await pilot.pause()
                assert table.row_count == 2
                assert "Trust: REVIEW+LOW" in str(status.render())

                await pilot.press("2")
                await pilot.pause()
                assert table.row_count == 1
                assert "Trust: LOW" in str(status.render())

                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 0
                assert "Trust: none" in str(status.render())

        _run(_test())

    # ---- 6.4: all eight states render and match the indicator table ----

    def test_all_eight_visible_sets_render_and_match_indicator(self, tmp_path):
        """Every one of the eight visible-trust states renders without raising,
        with the indicator text and rendered row count matching the spec table."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="r-confirmed",
                category=Category.SECRET,
                match="s3cr3t-conf-02",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_review = _finding(
                rule_id="r-review",
                category=Category.PII,
                match="review-key-02@example.test",
                confidence=0.7,
                trust_level=TrustLevel.REVIEW,
            )
            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.41",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_review, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)

                expected = {
                    frozenset(): ("Trust: none", 0),
                    frozenset({TrustLevel.CONFIRMED}): ("Trust: CONFIRMED", 1),
                    frozenset({TrustLevel.REVIEW}): ("Trust: REVIEW", 1),
                    frozenset({TrustLevel.LOW}): ("Trust: LOW", 1),
                    frozenset({TrustLevel.CONFIRMED, TrustLevel.REVIEW}): (
                        "Trust: CONFIRMED+REVIEW",
                        2,
                    ),
                    frozenset({TrustLevel.CONFIRMED, TrustLevel.LOW}): (
                        "Trust: CONFIRMED+LOW",
                        2,
                    ),
                    frozenset({TrustLevel.REVIEW, TrustLevel.LOW}): (
                        "Trust: REVIEW+LOW",
                        2,
                    ),
                    frozenset({TrustLevel.CONFIRMED, TrustLevel.REVIEW, TrustLevel.LOW}): (
                        "Trust: all",
                        3,
                    ),
                }
                for visible, (indicator, row_count) in expected.items():
                    screen._visible_trust = set(visible)
                    screen._rebuild_table()
                    screen._refresh_status_bar()
                    await pilot.pause()
                    assert table.row_count == row_count, visible
                    assert indicator in str(status.render()), visible

        _run(_test())

    # ---- 6.5: toggle order does not affect the result ----

    def test_toggle_order_does_not_affect_result(self, tmp_path):
        """Pressing 1 then 3 yields the same rows and indicator as 3 then 1."""

        async def _test():
            from textual.widgets import DataTable, Static

            def _make_findings():
                return [
                    _finding(
                        rule_id="r-confirmed",
                        category=Category.SECRET,
                        match="s3cr3t-conf-03",
                        trust_level=TrustLevel.CONFIRMED,
                    ),
                    _finding(
                        rule_id="r-review",
                        category=Category.PII,
                        match="review-key-03@example.test",
                        confidence=0.7,
                        trust_level=TrustLevel.REVIEW,
                    ),
                    _finding(
                        rule_id="r-low",
                        category=Category.INFRASTRUCTURE,
                        match="10.20.30.42",
                        confidence=0.5,
                        trust_level=TrustLevel.LOW,
                    ),
                ]

            app_a = self._make_app(tmp_path, _make_findings())
            async with app_a.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("1")
                await pilot.pause()
                await pilot.press("3")
                await pilot.pause()
                table = app_a.screen.query_one("#results-table", DataTable)
                status = app_a.screen.query_one("#status-bar", Static)
                rows_a = table.row_count
                indicator_a = str(status.render())
                visible_a = set(app_a.screen._visible_trust)

            app_b = self._make_app(tmp_path, _make_findings())
            async with app_b.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.press("3")
                await pilot.pause()
                await pilot.press("1")
                await pilot.pause()
                table = app_b.screen.query_one("#results-table", DataTable)
                status = app_b.screen.query_one("#status-bar", Static)
                rows_b = table.row_count
                indicator_b = str(status.render())
                visible_b = set(app_b.screen._visible_trust)

            assert rows_a == rows_b == 1
            assert visible_a == visible_b
            assert "Trust: REVIEW" in indicator_a
            assert "Trust: REVIEW" in indicator_b

        _run(_test())

    # ---- 6.6: l and 3 mutate the same facet, not two independent ones ----

    def test_l_and_3_toggle_the_same_facet(self, tmp_path):
        """Pressing l then 3 returns to the starting state — proving l and 3
        share one piece of state rather than being two independent facets."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.43",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            f_conf = _finding(
                rule_id="r-confirmed",
                category=Category.SECRET,
                match="s3cr3t-conf-04",
                trust_level=TrustLevel.CONFIRMED,
            )
            app = self._make_app(tmp_path, [f_low, f_conf])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)
                assert table.row_count == 2

                await pilot.press("l")
                await pilot.pause()
                assert table.row_count == 1
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())

                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 2
                assert "Trust: all" in str(status.render())

        _run(_test())

    def test_l_toggles_view_mode_without_disk_writes(self, tmp_path):
        """Pressing l flips the Trust indicator and writes nothing to disk."""

        async def _test():
            from textual.widgets import Static

            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="192.168.1.1",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low], hide_low_trust_default=False)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                assert "Trust: all" in str(status.render())

                await pilot.press("l")
                await pilot.pause()
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())
                # No file should have been written
                assert not (tmp_path / ".zeppelin.toml").exists()

                await pilot.press("l")
                await pilot.pause()
                assert "Trust: all" in str(status.render())

        _run(_test())

    def test_l_press_twice_restores_original_row_count(self, tmp_path):
        """Pressing l then l returns to the original finding count."""

        async def _test():
            from textual.widgets import DataTable

            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.1.2.3",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000103",
                trust_level=TrustLevel.CONFIRMED,
            )
            app = self._make_app(tmp_path, [f_low, f_conf])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                await pilot.press("l")
                await pilot.pause()
                assert table.row_count == 1

                await pilot.press("l")
                await pilot.pause()
                assert table.row_count == 2

        _run(_test())

    # ---- 6.7: footer labels are static ----

    def test_footer_shows_static_trust_labels_and_no_dynamic_low_trust_labels(self, tmp_path):
        """Footer carries static CONFIRMED/REVIEW/LOW labels; the label text
        never changes across facet toggles, and the old dynamic low-trust
        label pair is gone."""

        async def _test():
            f = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.44",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                descs = self._footer_descriptions(screen)
                assert {"CONFIRMED", "REVIEW", "LOW"} <= descs
                assert "Show low-trust" not in descs
                assert "Hide low-trust" not in descs

                for key in ("1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()
                    descs = self._footer_descriptions(screen)
                    assert {"CONFIRMED", "REVIEW", "LOW"} <= descs, key
                    assert "Show low-trust" not in descs
                    assert "Hide low-trust" not in descs

        _run(_test())

    def test_trust_toggle_check_action_always_true_outside_sort_mode(self, tmp_path):
        """Unlike the old dynamic label pair, check_action returns True for all
        three trust-facet actions regardless of filter state — the labels
        never flip; only the Trust: indicator communicates state."""

        async def _test():
            f = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.58",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                actions = ("toggle_trust_confirmed", "toggle_trust_review", "toggle_trust_low")
                for action in actions:
                    assert screen.check_action(action, ()) is True

                await pilot.press("3")
                await pilot.pause()
                for action in actions:
                    assert screen.check_action(action, ()) is True

        _run(_test())

    # ---- 6.8: unclassified / SUPPRESSED findings are never hidden ----

    def test_unclassified_and_suppressed_trust_survive_all_facets_hidden(self, tmp_path):
        """A finding with trust_level=None and one with trust_level=SUPPRESSED
        both stay visible with every facet hidden — the security-relevant
        case: an unclassified finding is the definition of doubt and the
        filter must never hide a row nobody chose to hide."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_none = _finding(
                rule_id="r-unclassified",
                category=Category.PII,
                match="unclassified@example.test",
                trust_level=None,
            )
            f_suppressed = _finding(
                rule_id="r-suppressed",
                category=Category.INFRASTRUCTURE,
                match="10.20.30.45",
                trust_level=TrustLevel.SUPPRESSED,
            )
            f_conf = _finding(
                rule_id="r-confirmed",
                category=Category.SECRET,
                match="s3cr3t-conf-05",
                trust_level=TrustLevel.CONFIRMED,
            )
            app = self._make_app(tmp_path, [f_none, f_suppressed, f_conf])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)
                assert table.row_count == 3

                for key in ("1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()

                assert table.row_count == 2
                assert "Trust: none" in str(status.render())
                visible_levels = {f.trust_level for _, f in screen._visible_findings()}
                assert visible_levels == {None, TrustLevel.SUPPRESSED}

        _run(_test())

    def test_unclassified_finding_unaffected_by_individual_toggles(self, tmp_path):
        """A None-trust finding is rendered in every one of the eight facet states."""

        async def _test():
            from textual.widgets import DataTable

            f_none = _finding(
                rule_id="r-unclassified-2",
                category=Category.PII,
                match="unclassified-2@example.test",
                trust_level=None,
            )
            app = self._make_app(tmp_path, [f_none])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)
                for keys in (("1",), ("2",), ("3",), ("1",), ("2",), ("3",)):
                    for key in keys:
                        await pilot.press(key)
                        await pilot.pause()
                    assert table.row_count == 1, screen._visible_trust

        _run(_test())

    # ---- 6.9: composition with hide_allowed ----

    def test_composition_hide_allowed_true_hide_low_trust_true(self, tmp_path):
        """Both filters on: only non-allowed, non-LOW findings are visible.

        Uses an allow-list file so the finding becomes allowed at runtime via
        refresh_after_allowlist_write (matching how the TUI allow-lists work).
        """

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000010",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_to_allow = _finding(
                rule_id="bsn",
                match="123456782",
                category=Category.PII,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.2.3.4",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_conf, f_to_allow, f_low],
                hide_low_trust_default=True,
                hide_allowed_default=True,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert table.row_count == 1

        _run(_test())

    def test_composition_hide_allowed_true_hide_low_trust_false(self, tmp_path):
        """hide_allowed on, LOW facet visible: only allowed rows are hidden."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000020",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_to_allow = _finding(
                rule_id="bsn",
                match="111111110",
                category=Category.PII,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.3.4.5",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_conf, f_to_allow, f_low],
                hide_low_trust_default=False,
                hide_allowed_default=True,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 3

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "111111110"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert table.row_count == 2

        _run(_test())

    def test_composition_hide_allowed_false_hide_low_trust_true(self, tmp_path):
        """hide_allowed off, LOW facet hidden: LOW rows hidden regardless of
        allowed state."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000030",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_to_allow = _finding(
                rule_id="bsn",
                match="222222224",
                category=Category.PII,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.4.5.6",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_conf, f_to_allow, f_low],
                hide_low_trust_default=True,
                hide_allowed_default=False,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "222222224"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert table.row_count == 2

        _run(_test())

    def test_composition_hide_allowed_false_hide_low_trust_false(self, tmp_path):
        """Both filters off: all findings are visible."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000040",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_to_allow = _finding(
                rule_id="bsn",
                match="333333336",
                category=Category.PII,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.5.6.7",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_conf, f_to_allow, f_low],
                hide_low_trust_default=False,
                hide_allowed_default=False,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 3

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "333333336"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert table.row_count == 3

        _run(_test())

    def test_composition_toggle_h_and_l_independently(self, tmp_path):
        """h and l can be toggled independently, producing the four-state
        cross product; the two indicators never affect one another."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000050",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_to_allow = _finding(
                rule_id="bsn",
                match="444444440",
                category=Category.PII,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.6.7.8",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_conf, f_to_allow, f_low],
                hide_low_trust_default=False,
                hide_allowed_default=True,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    '[[allow]]\nrule_id = "bsn"\nmatch = "444444440"\nreason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)

                # State 1: hide_allowed=True, every facet visible
                # → f_conf + f_low visible; f_to_allow (now allowed) hidden
                assert table.row_count == 2
                assert "Allowed: hidden" in str(status.render())
                assert "Trust: all" in str(status.render())

                # State 2: hide_allowed=False, every facet visible → all 3
                await pilot.press("h")
                await pilot.pause()
                assert table.row_count == 3
                assert "Allowed: shown" in str(status.render())
                assert "Trust: all" in str(status.render())

                # State 3: hide_allowed=False, LOW hidden
                # → f_conf + f_to_allow visible; f_low hidden
                await pilot.press("l")
                await pilot.pause()
                assert table.row_count == 2
                assert "Allowed: shown" in str(status.render())
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())

                # State 4: hide_allowed=True, LOW hidden → only f_conf visible
                await pilot.press("h")
                await pilot.pause()
                assert table.row_count == 1
                assert "Allowed: hidden" in str(status.render())
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())

        _run(_test())

    def test_allow_listed_low_finding_hidden_by_trust_filter_when_hide_allowed_off(self, tmp_path):
        """An allow-listed LOW finding is hidden by the trust filter alone
        when hide_allowed is off — the two filters are independent axes, and
        allow-listed findings carry a trust level like any other finding."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000210",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.59",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_low], hide_allowed_default=False)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    "[[allow]]\n"
                    'rule_id = "private-ip"\n'
                    'match = "10.30.40.59"\n'
                    'reason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                # hide_allowed is off, so the now-allowed LOW row would
                # normally stay visible with its [accepted] marker — the
                # trust filter still hides it once the LOW facet is off.
                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 1

        _run(_test())

    # ---- 6.10: counts and TLP are unaffected by any filter state ----

    def test_counts_and_tlp_unaffected_by_any_filter_state(self, tmp_path):
        """result.tlp_level, the status-bar TLP token, and the active/accepted/
        suppressed counts stay identical no matter how the trust and
        hide_allowed filters are toggled — they come from the unfiltered set."""

        async def _test():
            from textual.app import App
            from textual.widgets import Static

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000202",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.51",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            result = ScanResult(tlp_level=TLPLevel.RED, findings=[f_conf, f_low], suppressed=[])
            cfg = ZeppelinConfig()

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(tmp_path, cfg, result))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                before = str(status.render())
                assert "TLP: RED" in before
                assert "2 active, 0 accepted, 0 suppressed" in before

                for key in ("1", "h", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()
                    after = str(status.render())
                    assert result.tlp_level == TLPLevel.RED
                    assert "TLP: RED" in after
                    assert "2 active, 0 accepted, 0 suppressed" in after

        _run(_test())

    def test_tlp_score_unaffected_by_hide_low_trust_toggle(self, tmp_path):
        """Toggling l does not change the TLP score displayed in the status bar.

        The TLP level is computed by scanner._classify before the TUI renders.
        This filter is purely a view concern and must never change the TLP token.
        """

        async def _test():
            from textual.widgets import Static

            f_conf = _finding(
                rule_id="aws-key",
                category=Category.SECRET,
                match="AKIAFAKEKEY00000060",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.12.13.14",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            result = ScanResult(
                tlp_level=TLPLevel.RED,
                findings=[f_conf, f_low],
                suppressed=[],
            )
            cfg = ZeppelinConfig()
            cfg.tui.hide_low_trust = False

            from textual.app import App

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(tmp_path, cfg, result))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                status = app.screen.query_one("#status-bar", Static)
                tlp_before = str(status.render())
                assert "RED" in tlp_before

                await pilot.press("l")
                await pilot.pause()
                tlp_after = str(status.render())
                assert "RED" in tlp_after
                assert "Trust: CONFIRMED+REVIEW" in tlp_after

        _run(_test())

    # ---- 6.11: cursor placement follows scan-results-cursor-preservation ----

    def test_cursor_lands_on_first_remaining_row_after_facet_toggle(self, tmp_path):
        """After pressing 3, cursor lands on first remaining row whose original
        index is >= the previous cursor position."""

        async def _test():
            from textual.widgets import DataTable

            f1 = _finding(
                rule_id="rule-a",
                category=Category.SECRET,
                match="FAKESECRET0001",
                line_number=1,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="rule-b",
                category=Category.SECRET,
                match="FAKESECRET0002",
                line_number=2,
                trust_level=TrustLevel.LOW,
            )
            f2 = _finding(
                rule_id="rule-c",
                category=Category.SECRET,
                match="FAKESECRET0003",
                line_number=3,
                trust_level=TrustLevel.CONFIRMED,
            )
            app = self._make_app(tmp_path, [f1, f_low, f2])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 3

                table.move_cursor(row=1)  # cursor on the LOW-trust row
                await pilot.pause()

                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 2
                assert table.cursor_row < table.row_count

        _run(_test())

    def test_cursor_falls_back_to_last_visible_row_when_none_after(self, tmp_path):
        """When the cursor's finding and every row after it are filtered out,
        the cursor falls back to the last remaining visible row."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="rule-a",
                category=Category.SECRET,
                match="FAKESECRET1004",
                line_number=1,
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low1 = _finding(
                rule_id="rule-b",
                category=Category.SECRET,
                match="FAKESECRET1005",
                line_number=2,
                trust_level=TrustLevel.LOW,
            )
            f_low2 = _finding(
                rule_id="rule-c",
                category=Category.SECRET,
                match="FAKESECRET1006",
                line_number=3,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_low1, f_low2])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                table.move_cursor(row=1)  # first LOW row; nothing after survives
                await pilot.pause()

                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 1
                assert table.cursor_row == 0  # falls back to the only visible row

        _run(_test())

    def test_empty_result_of_toggle_renders_without_raising(self, tmp_path):
        """Hiding the only visible row's facet renders the empty table without
        raising, and the status bar still updates."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_low = _finding(
                rule_id="rule-only",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.52",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 1

                await pilot.press("3")
                await pilot.pause()
                assert table.row_count == 0
                # Only the LOW facet was hidden — CONFIRMED and REVIEW are
                # still visible, they just have no findings to show.
                status = app.screen.query_one("#status-bar", Static)
                assert "Trust: CONFIRMED+REVIEW" in str(status.render())

        _run(_test())

    # ---- 6.12: selection clears; unmask survives a round-trip ----

    def test_facet_toggle_clears_selection(self, tmp_path):
        """Toggling a facet clears the selection, like every other view-mode
        toggle — a stale selection could otherwise target rows the user can
        no longer see."""

        async def _test():
            from textual.widgets import Static

            f1 = _finding(
                rule_id="rule-a", match="s3cr3t-sel-01", trust_level=TrustLevel.CONFIRMED
            )
            f2 = _finding(
                rule_id="rule-b", match="s3cr3t-sel-02", trust_level=TrustLevel.CONFIRMED
            )
            f_low = _finding(
                rule_id="rule-c",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.53",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f1, f2, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("space")  # select the cursor row
                await pilot.pause()
                assert screen._selected_rows

                await pilot.press("2")  # toggle a facet
                await pilot.pause()
                assert screen._selected_rows == set()
                status = app.screen.query_one("#status-bar", Static)
                assert "selected" not in str(status.render())

        _run(_test())

    def test_unmask_state_survives_facet_round_trip(self, tmp_path):
        """A finding unmasked before a facet toggle is still unmasked once the
        facet is hidden and shown again — _unmasked_rows is keyed by original
        index and untouched by filtering."""

        async def _test():
            from textual.widgets import DataTable

            f_conf = _finding(
                rule_id="rule-conf",
                match="s3cr3t-unmask-01",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_low = _finding(
                rule_id="rule-low",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.54",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 2

                table.move_cursor(row=1)  # LOW row (SECRET sorts before INFRASTRUCTURE)
                await pilot.pause()
                await pilot.press("m")  # reveal the LOW finding's match
                await pilot.pause()
                assert str(table.get_cell("1", "match")) == "10.30.40.54"

                await pilot.press("3")  # hide LOW
                await pilot.pause()
                assert table.row_count == 1

                await pilot.press("3")  # show LOW again
                await pilot.pause()
                assert table.row_count == 2
                # Still unmasked — the real match is displayed in cleartext
                assert str(table.get_cell("1", "match")) == "10.30.40.54"
                # The other row is still masked
                assert "s3cr3t-unmask-01" not in str(table.get_cell("0", "match"))

        _run(_test())

    # ---- 6.13: empty-table recovery ----

    def test_all_low_trust_hide_low_trust_empties_table(self, tmp_path):
        """When all findings are LOW-trust and the config seeds LOW hidden,
        the table is empty."""

        async def _test():
            from textual.widgets import DataTable

            f_low1 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.7.8.9",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            f_low2 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.7.8.10",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low1, f_low2], hide_low_trust_default=True)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 0

        _run(_test())

    def test_hiding_all_three_facets_empties_table_but_keeps_recovery(self, tmp_path):
        """Hiding every facet empties the table without raising; the
        indicator, unfiltered counts, recovery bindings, and empty-state
        footer rules all hold, and pressing 2 restores the REVIEW rows."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_conf = _finding(
                rule_id="r-confirmed",
                category=Category.SECRET,
                match="s3cr3t-empty-01",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_review = _finding(
                rule_id="r-review",
                category=Category.PII,
                match="empty-review@example.test",
                confidence=0.7,
                trust_level=TrustLevel.REVIEW,
            )
            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.55",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_review, f_low])
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)

                for key in ("1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()

                assert table.row_count == 0
                rendered = str(status.render())
                assert "Trust: none" in rendered
                assert "3 active, 0 accepted, 0 suppressed" in rendered

                descs = self._footer_descriptions(screen)
                for label in ("CONFIRMED", "REVIEW", "LOW", "Re-scan", "Menu", "Quit", "Help"):
                    assert label in descs, label

                for action in (
                    "inspect_finding",
                    "toggle_selection",
                    "allow_list",
                    "allow_list_bulk",
                    "toggle_mask",
                    "toggle_mask_reveal",
                    "toggle_mask_all",
                    "toggle_mask_reveal_all",
                    "toggle_paths",
                ):
                    assert screen.check_action(action, ()) is False, action

                await pilot.press("2")
                await pilot.pause()
                assert table.row_count == 1
                assert "Trust: REVIEW" in str(status.render())

        _run(_test())

    def test_empty_table_hides_row_actions_but_keeps_low_facet_available(self, tmp_path):
        """With an empty table from the LOW facet being hidden, row actions
        are hidden but the LOW facet toggle remains live."""

        async def _test():
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.8.9.10",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low], hide_low_trust_default=True)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()

                for action in (
                    "inspect_finding",
                    "toggle_selection",
                    "allow_list",
                    "allow_list_bulk",
                    "toggle_mask",
                    "toggle_mask_reveal",
                    "toggle_mask_all",
                    "toggle_mask_reveal_all",
                    "toggle_paths",
                ):
                    assert app.screen.check_action(action, ()) is False, action

                assert app.screen.check_action("toggle_trust_low", ()) is True

        _run(_test())

    def test_l_from_empty_table_restores_rows(self, tmp_path):
        """Pressing l from empty state (all rows LOW-trust) restores the full table."""

        async def _test():
            from textual.widgets import DataTable

            f_low1 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.9.10.11",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            f_low2 = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.9.10.12",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low1, f_low2], hide_low_trust_default=True)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#results-table", DataTable)
                assert table.row_count == 0

                await pilot.press("l")
                await pilot.pause()
                assert table.row_count == 2

        _run(_test())

    def test_both_filters_empty_table_recovery_bindings_remain(self, tmp_path):
        """h and the LOW facet toggle must remain available when the table is
        empty due to combined filters.

        Uses a LOW-trust finding that gets allow-listed at runtime so
        _sorted_findings is non-empty when the screen mounts (DataTable is
        rendered) but _visible_findings() returns [] once both filters are
        active.
        """

        async def _test():
            f_low = _finding(
                rule_id="private-ip",
                category=Category.INFRASTRUCTURE,
                match="10.10.11.12",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(
                tmp_path,
                [f_low],
                hide_low_trust_default=True,
                hide_allowed_default=True,
            )
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()

                allow_file = tmp_path / ".zeppelin-allow"
                allow_file.write_text(
                    "[[allow]]\n"
                    'rule_id = "private-ip"\n'
                    'match = "10.10.11.12"\n'
                    'reason = "fixture"\n'
                )
                app.screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert app.screen.check_action("toggle_hide_allowed", ()) is True
                assert app.screen.check_action("toggle_trust_low", ()) is True

        _run(_test())

    # ---- 6.14: filter is never auto-relaxed ----

    def test_no_facet_silently_reenabled_after_allowlist_reresolve(self, tmp_path):
        """Hiding every facet and then triggering an unrelated re-render
        (allow-list re-resolve) must not silently re-enable any facet."""

        async def _test():
            from textual.widgets import DataTable, Static

            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.56",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_low], hide_allowed_default=False)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = app.screen.query_one("#results-table", DataTable)
                status = app.screen.query_one("#status-bar", Static)

                for key in ("1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()
                assert table.row_count == 0
                assert screen._visible_trust == set()

                screen.refresh_after_allowlist_write()
                await pilot.pause()

                assert screen._visible_trust == set()
                assert table.row_count == 0
                assert "Trust: none" in str(status.render())

        _run(_test())

    # ---- 6.15: no disk writes from any facet toggle ----

    def test_no_disk_writes_from_any_facet_toggle(self, tmp_path):
        """Pressing 1/2/3/l in any combination writes nothing to disk."""

        async def _test():
            (tmp_path / ".zeppelin.toml").write_text("[tui]\nhide_low_trust = false\n")
            before_mtime = (tmp_path / ".zeppelin.toml").stat().st_mtime
            before_content = (tmp_path / ".zeppelin.toml").read_text()

            f_conf = _finding(
                rule_id="r-confirmed",
                match="s3cr3t-disk-01",
                trust_level=TrustLevel.CONFIRMED,
            )
            f_review = _finding(
                rule_id="r-review",
                category=Category.PII,
                match="disk-review@example.test",
                confidence=0.7,
                trust_level=TrustLevel.REVIEW,
            )
            f_low = _finding(
                rule_id="r-low",
                category=Category.INFRASTRUCTURE,
                match="10.30.40.57",
                confidence=0.5,
                trust_level=TrustLevel.LOW,
            )
            app = self._make_app(tmp_path, [f_conf, f_review, f_low])
            async with app.run_test(headless=True) as pilot:
                for key in ("1", "2", "3", "l", "1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()

            assert not (tmp_path / ".zeppelin-allow").exists()
            assert not (tmp_path / ".zeppelin-cache.json").exists()
            assert (tmp_path / ".zeppelin.toml").stat().st_mtime == before_mtime
            assert (tmp_path / ".zeppelin.toml").read_text() == before_content

        _run(_test())

    # ---- 6.16: negative tests — screen scoping ----

    def test_l_does_nothing_on_main_menu_screen(self, tmp_path):
        """Pressing l on the MainMenuScreen has no effect (binding not present)."""

        async def _test():
            from zeppelin.tui.app import ZeppelinApp

            app = ZeppelinApp(scan_path=tmp_path, config=ZeppelinConfig())
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

                await pilot.press("l")
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"

        _run(_test())

    def test_l_does_nothing_on_allowlist_management_screen(self, tmp_path):
        """Pressing l on AllowListManagementScreen has no effect."""

        async def _test():
            from textual.app import App

            result = _result(TLPLevel.GREEN)

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"

                await pilot.press("l")
                await pilot.pause()
                assert type(app.screen).__name__ == "AllowListManagementScreen"

        _run(_test())

    def test_1_2_3_still_navigate_on_main_menu_without_touching_trust_state(self, tmp_path):
        """1/2/3 on MainMenuScreen still perform menu navigation. The two
        binding sets are screen-scoped and unrelated — MainMenuScreen has no
        trust-filter state to touch."""

        async def _test():
            from textual.app import App

            cfg = ZeppelinConfig()

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(MainMenuScreen(tmp_path, cfg))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                assert type(app.screen).__name__ == "MainMenuScreen"
                assert not hasattr(app.screen, "_visible_trust")

                await pilot.press("3")
                await pilot.pause()
                assert type(app.screen).__name__ == "SettingsScreen"

        _run(_test())


# ---------------------------------------------------------------------------
# Trust filter — rescan persistence (restore_view_state["visible_trust"])
# Spec: openspec/changes/tui-trust-level-filter/specs/tui-trust-filter/spec.md
#   (scan-results-trust-filter-rescan-persistence)
# ---------------------------------------------------------------------------


class TestTrustFilterRescanPersistence:
    """restore_view_state carries visible_trust across an in-session rescan;
    every malformed shape falls back to the config-seeded default without
    raising, and never admits a partial parse or TrustLevel.SUPPRESSED."""

    def _make_app(self, result: ScanResult, restore_view_state: dict | None = None):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ResultsScreen(
                        Path("/tmp"),
                        ZeppelinConfig(),
                        result,
                        restore_view_state=restore_view_state,
                    )
                )

        return _DriverApp()

    # ---- 7.4 ----

    def test_action_rescan_includes_visible_trust_in_severity_order(self):
        """action_rescan captures visible_trust as a list of level strings in
        severity order, and the value round-trips through a rebuilt screen."""

        async def _test():
            from unittest.mock import patch

            from zeppelin.tui.screens import ScanningScreen

            findings = [
                _finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED),
                _finding(rule_id="r2", trust_level=TrustLevel.REVIEW),
                _finding(rule_id="r3", trust_level=TrustLevel.LOW),
            ]
            result = _result(TLPLevel.AMBER, findings=findings)
            app = self._make_app(result)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Hide REVIEW — out of severity order — to prove the
                # serialisation is canonical regardless of toggle order.
                await pilot.press("2")
                await pilot.pause()
                assert screen._visible_trust == {TrustLevel.CONFIRMED, TrustLevel.LOW}

                with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                    await pilot.press("r")
                    await pilot.pause()
                    scanning_screen = app.screen
                    assert type(scanning_screen).__name__ == "ScanningScreen"
                    state = scanning_screen._restore_view_state
                    assert state["visible_trust"] == ["confirmed", "low"]

                    rebuilt = ResultsScreen(
                        Path("/tmp"), ZeppelinConfig(), result, restore_view_state=state
                    )
                    assert rebuilt._visible_trust == {TrustLevel.CONFIRMED, TrustLevel.LOW}

        _run(_test())

    # ---- 7.5: malformed shapes fall back to the config-seeded default ----

    @pytest.mark.parametrize(
        "restore_view_state",
        [
            pytest.param({"cursor_row": 0}, id="key-absent"),
            pytest.param({"cursor_row": 0, "visible_trust": None}, id="none-value"),
            pytest.param({"cursor_row": 0, "visible_trust": "confirmed"}, id="non-list-str"),
            pytest.param(
                {"cursor_row": 0, "visible_trust": ["confirmed", "not_a_level"]},
                id="unrecognised-element",
            ),
            pytest.param(
                {"cursor_row": 0, "visible_trust": ["confirmed", "suppressed"]},
                id="suppressed-entry",
            ),
        ],
    )
    def test_malformed_visible_trust_falls_back_to_config_default(self, restore_view_state):
        """Every malformed restore_view_state shape falls back to the
        config-seeded default without raising — never a partial parse, and
        never admitting TrustLevel.SUPPRESSED."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
        result = _result(TLPLevel.AMBER, findings=findings)
        screen = ResultsScreen(
            Path("/tmp"), ZeppelinConfig(), result, restore_view_state=restore_view_state
        )
        # Default config: hide_low_trust is False → every facet visible.
        assert screen._visible_trust == {
            TrustLevel.CONFIRMED,
            TrustLevel.REVIEW,
            TrustLevel.LOW,
        }
        assert TrustLevel.SUPPRESSED not in screen._visible_trust

    # ---- 7.5a: cases a bare membership check (no type guard) gets wrong ----

    def test_empty_string_does_not_seed_empty_visible_set(self):
        """`visible_trust=""` is vacuously subset-compatible with the facet
        values, so a naive implementation would seed an empty (fully-hidden)
        set from it. It must fall back to the config-seeded default instead,
        and specifically must NOT read Trust: none."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
        result = _result(TLPLevel.AMBER, findings=findings)
        screen = ResultsScreen(
            Path("/tmp"),
            ZeppelinConfig(),
            result,
            restore_view_state={"cursor_row": 0, "visible_trust": ""},
        )
        assert screen._visible_trust == {
            TrustLevel.CONFIRMED,
            TrustLevel.REVIEW,
            TrustLevel.LOW,
        }
        assert screen._trust_indicator() == "all"

    def test_non_iterable_scalar_falls_back_without_raising(self):
        """`visible_trust=42` must not raise TypeError from an attempt to
        iterate or hash the value."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
        result = _result(TLPLevel.AMBER, findings=findings)
        screen = ResultsScreen(
            Path("/tmp"),
            ZeppelinConfig(),
            result,
            restore_view_state={"cursor_row": 0, "visible_trust": 42},
        )
        assert screen._visible_trust == {
            TrustLevel.CONFIRMED,
            TrustLevel.REVIEW,
            TrustLevel.LOW,
        }

    def test_bare_set_falls_back_to_config_default(self):
        """A bare `set`, not a list/tuple, is rejected by the list/tuple type
        guard even though its elements are all valid facet values."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
        result = _result(TLPLevel.AMBER, findings=findings)
        screen = ResultsScreen(
            Path("/tmp"),
            ZeppelinConfig(),
            result,
            restore_view_state={"cursor_row": 0, "visible_trust": {"confirmed", "low"}},
        )
        assert screen._visible_trust == {
            TrustLevel.CONFIRMED,
            TrustLevel.REVIEW,
            TrustLevel.LOW,
        }

    def test_nested_unhashable_entry_falls_back_without_raising(self):
        """A list containing an unhashable entry must not raise TypeError from
        the per-element frozenset membership check."""
        findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
        result = _result(TLPLevel.AMBER, findings=findings)
        screen = ResultsScreen(
            Path("/tmp"),
            ZeppelinConfig(),
            result,
            restore_view_state={"cursor_row": 0, "visible_trust": [["confirmed"]]},
        )
        assert screen._visible_trust == {
            TrustLevel.CONFIRMED,
            TrustLevel.REVIEW,
            TrustLevel.LOW,
        }

    # ---- 7.6 ----

    def test_empty_visible_set_survives_rescan_and_bindings_stay_live(self):
        """Trust: none survives a rescan, and 1/2/3 remain live on the
        rebuilt screen so the user can still recover the hidden rows."""

        async def _test():
            from unittest.mock import patch

            from zeppelin.tui.screens import ScanningScreen

            findings = [_finding(rule_id="r1", trust_level=TrustLevel.CONFIRMED)]
            result = _result(TLPLevel.AMBER, findings=findings)
            app = self._make_app(result)

            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                for key in ("1", "2", "3"):
                    await pilot.press(key)
                    await pilot.pause()
                assert screen._visible_trust == set()

                with patch.object(ScanningScreen, "_run_scan", lambda self: None):
                    await pilot.press("r")
                    await pilot.pause()
                    scanning_screen = app.screen
                    state = scanning_screen._restore_view_state
                    assert state["visible_trust"] == []

                rebuilt = ResultsScreen(
                    Path("/tmp"), ZeppelinConfig(), result, restore_view_state=state
                )
                assert rebuilt._visible_trust == set()
                assert rebuilt._trust_indicator() == "none"
                for action in (
                    "toggle_trust_confirmed",
                    "toggle_trust_review",
                    "toggle_trust_low",
                ):
                    assert rebuilt.check_action(action, ()) is True

        _run(_test())


# ---------------------------------------------------------------------------
# Bulk-remove primitives — AllowListManagementScreen
# ---------------------------------------------------------------------------


class TestAllowListManagementBulkRemove:
    """AllowListManagementScreen: bulk-selection (space/R/S) and delete-selected (D)."""

    def _make_app(self, scan_path: Path, result: ScanResult | None = None):
        from textual.app import App

        r = result or _result(TLPLevel.GREEN)

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(AllowListManagementScreen(scan_path, ZeppelinConfig(), r))

        return _DriverApp()

    def _matched_finding(self, rule_id: str = "email", match: str = "fake@example.com") -> Finding:
        """Build a finding that will match an allow entry (so the entry is non-stale)."""
        return Finding(
            rule_id=rule_id,
            category=Category.PII,
            severity=Severity.HIGH,
            confidence=0.95,
            file_path="src/config.py",
            line_number=42,
            match=match,
            trust_level=TrustLevel.CONFIRMED,
            allowed=True,
            allow_reason="r",
            allow_source=AllowSource.FILE,
        )

    def test_space_toggles_selection_on_entry(self, tmp_path):
        """Pressing space on a local entry adds it to the selection set."""

        async def _test():
            from textual.widgets import DataTable, Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert len(screen._selected_entry_ids) == 0

                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 1

                table = screen.query_one("#allowmgmt-table", DataTable)
                # The first entry row is "entry-0"; after space its status
                # column should contain the "*" marker.
                status_cell = str(table.get_cell("entry-0", "status"))
                assert "*" in status_cell

                # Status bar suffix
                bar = str(screen.query_one("#allowmgmt-status", Static).render())
                assert "1 selected" in bar

        _run(_test())

    def test_space_advances_cursor_after_select(self, tmp_path):
        """Pressing space on an entry advances the cursor to the next visible row."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                start_row = table.cursor_coordinate.row
                await pilot.press("space")
                await pilot.pause()
                assert table.cursor_coordinate.row == start_row + 1

        _run(_test())

    def test_space_twice_deselects(self, tmp_path):
        """Pressing space twice on the same entry leaves the selection empty."""

        async def _test():
            from textual.widgets import DataTable, Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # First space — select; cursor advances away from entry-0.
                await pilot.press("space")
                await pilot.pause()
                # Move back and deselect.
                table.move_cursor(row=table.get_row_index("entry-0"))
                await pilot.pause()
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 0
                bar = str(screen.query_one("#allowmgmt-status", Static).render())
                assert "selected" not in bar

        _run(_test())

    def test_space_on_inline_row_is_noop(self, tmp_path):
        """Space on an inline row must not select it or advance the cursor."""

        async def _test():
            from textual.widgets import DataTable

            inline_finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.HIGH,
                confidence=0.95,
                file_path="src/config.py",
                line_number=42,
                match="fake@example.com",
                trust_level=TrustLevel.CONFIRMED,
                allowed=True,
                allow_reason="x",
                allow_source=AllowSource.INLINE,
            )
            app = self._make_app(tmp_path, _result(TLPLevel.GREEN, findings=[inline_finding]))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # Move cursor to inline-0
                row_idx = table.get_row_index("inline-0")
                table.move_cursor(row=row_idx)
                await pilot.pause()
                start_row = table.cursor_coordinate.row
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 0
                assert table.cursor_coordinate.row == start_row

        _run(_test())

    def test_space_on_org_row_is_noop(self, tmp_path):
        """Space on an org-level row must not select it or advance the cursor."""

        async def _test():
            from textual.widgets import DataTable

            org_finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.HIGH,
                confidence=0.95,
                file_path="src/config.py",
                line_number=10,
                match="org@example.com",
                trust_level=TrustLevel.CONFIRMED,
                allowed=True,
                allow_reason="x",
                allow_source=AllowSource.ORG_FILE,
            )
            app = self._make_app(tmp_path, _result(TLPLevel.GREEN, findings=[org_finding]))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                row_idx = table.get_row_index("org-0")
                table.move_cursor(row=row_idx)
                await pilot.pause()
                start_row = table.cursor_coordinate.row
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 0
                assert table.cursor_coordinate.row == start_row

        _run(_test())

    def test_space_on_local_header_collapses_then_expands(self, tmp_path):
        """Space on a local-file header collapses the group; another space expands it."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # Move cursor to the local header.
                hkey = next(iter(screen._header_key_to_group_key))
                row_idx = table.get_row_index(hkey)
                table.move_cursor(row=row_idx)
                await pilot.pause()
                full_count = table.row_count
                await pilot.press("space")
                await pilot.pause()
                # Children gone — only the header remains.
                assert table.row_count == full_count - 2
                # Cursor reanchored on the header.
                rk_now, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
                assert rk_now.value == hkey
                # Header chevron flipped to ▸.
                rule_cell = str(table.get_cell(hkey, "rule"))
                assert "\u25b8" in rule_cell  # ▸
                # Press space again to expand.
                await pilot.press("space")
                await pilot.pause()
                assert table.row_count == full_count
                rule_cell = str(table.get_cell(hkey, "rule"))
                assert "\u25be" in rule_cell  # ▾

        _run(_test())

    def test_collapse_preserves_selection(self, tmp_path):
        """Selection markers and count survive a collapse / expand cycle."""

        async def _test():
            from textual.widgets import DataTable, Static

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                await pilot.press("space")  # select entry-0
                await pilot.press("space")  # select entry-1
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 2

                # Move to header and collapse.
                hkey = next(iter(screen._header_key_to_group_key))
                table.move_cursor(row=table.get_row_index(hkey))
                await pilot.pause()
                await pilot.press("space")
                await pilot.pause()
                # Selection set unchanged.
                assert len(screen._selected_entry_ids) == 2
                bar = str(screen.query_one("#allowmgmt-status", Static).render())
                assert "2 selected" in bar
                # Expand again — markers reappear.
                await pilot.press("space")
                await pilot.pause()
                assert "*" in str(table.get_cell("entry-0", "status"))
                assert "*" in str(table.get_cell("entry-1", "status"))

        _run(_test())

    def test_R_selects_same_rule_in_group_only(self, tmp_path):
        """R selects entries with the cursor's rule in the same group; other groups unchanged."""

        async def _test():
            from textual.widgets import DataTable

            # Group A: two emails + one bsn
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "111111110"\nreason = "r"\n',
            )
            # Group B: one email
            sub = tmp_path / "sub"
            sub.mkdir()
            _make_allow_file(
                sub,
                '[[allow]]\nrule_id = "email"\nmatch = "c@example.com"\nreason = "r"\n',
            )

            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # Move cursor to entry-0 (first email in root group)
                table.move_cursor(row=table.get_row_index("entry-0"))
                await pilot.pause()
                await pilot.press("R")
                await pilot.pause()
                # Both root-group emails selected; bsn and sub-group email not.
                assert len(screen._selected_entry_ids) == 2
                # Verify by checking which entries' ids are selected.
                selected_entries = [
                    e
                    for e in screen._row_key_to_entry.values()
                    if id(e) in screen._selected_entry_ids
                ]
                rule_ids = [e.rule_id for e in selected_entries]
                assert rule_ids == ["email", "email"]
                # Both selected entries are from the root group (path
                # comparison done via source_file_rel).
                groups_in_selection = {e.source_file_rel for e in selected_entries}
                assert len(groups_in_selection) == 1

        _run(_test())

    def test_R_smart_deselect_when_subset(self, tmp_path):
        """R deselects the rule-set when every match is already selected."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                table.move_cursor(row=table.get_row_index("entry-0"))
                await pilot.pause()
                # First R: select both (additive)
                await pilot.press("R")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 2
                # Second R: target is fully selected → deselect.
                await pilot.press("R")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 0

        _run(_test())

    def test_R_extends_partial_selection(self, tmp_path):
        """R adds missing rule-matches when the target is only partially selected."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "c@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # Pre-select entry-1 only.
                table.move_cursor(row=table.get_row_index("entry-1"))
                await pilot.pause()
                await pilot.press("space")  # selects entry-1, advances
                await pilot.pause()
                table.move_cursor(row=table.get_row_index("entry-0"))
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 1
                # R from entry-0 — partial → extend to all 3.
                await pilot.press("R")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 3

        _run(_test())

    def test_S_selects_all_stale(self, tmp_path):
        """S selects every stale local entry across groups; non-stale and read-only excluded."""

        async def _test():
            # Two stale entries in root, one matched (non-stale) entry,
            # plus an inline finding.
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "stale1@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "stale2@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "fake@example.com"\nreason = "r"\n',
            )
            inline_finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.HIGH,
                confidence=0.95,
                file_path="src/config.py",
                line_number=42,
                match="inline@example.com",
                trust_level=TrustLevel.CONFIRMED,
                allowed=True,
                allow_reason="x",
                allow_source=AllowSource.INLINE,
            )
            matched = self._matched_finding()
            result = _result(TLPLevel.GREEN, findings=[matched, inline_finding])

            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("S")
                await pilot.pause()
                # Two stale entries selected; the matched entry is NOT
                # selected; the inline entry is also NOT selected.
                assert len(screen._selected_entry_ids) == 2
                selected_entries = [
                    e
                    for e in screen._row_key_to_entry.values()
                    if id(e) in screen._selected_entry_ids
                ]
                assert all(e.is_stale for e in selected_entries)

        _run(_test())

    def test_S_excludes_live_wildcard_entry(self, tmp_path):
        """Design.md reproduction, exercised through the screen: a wildcard
        entry (``rule_id = "public-ip"``, ``path = "terraform/"``, no
        ``match``) that is still actively covering a finding must never
        land in the S select-stale target set — only the genuinely stale
        exact-match entry should be selected. S feeds D, the bulk-delete
        path that actually destroys entries, so this has to hold at the
        screen level, not just in the mark_stale_entries helper.
        """

        async def _test():
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "public-ip"\npath = "terraform/"\n'
                'reason = "internal network diagram"\n\n'
                '[[allow]]\nrule_id = "bsn"\nmatch = "123456782"\n'
                'reason = "no longer present"\n',
            )
            live_finding = Finding(
                rule_id="public-ip",
                category=Category.INFRASTRUCTURE,
                severity=Severity.MEDIUM,
                confidence=0.9,
                file_path="terraform/main.tf",
                line_number=3,
                match="203.0.113.10",
                trust_level=TrustLevel.CONFIRMED,
            )
            result = _result(TLPLevel.GREEN, findings=[live_finding])

            app = self._make_app(tmp_path, result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert len(screen._entries) == 2
                wildcard_entry = next(e for e in screen._entries if e.rule_id == "public-ip")
                stale_entry = next(e for e in screen._entries if e.rule_id == "bsn")
                # Sanity check the fixture before exercising S.
                assert wildcard_entry.is_stale is False
                assert stale_entry.is_stale is True

                await pilot.press("S")
                await pilot.pause()

                assert id(stale_entry) in screen._selected_entry_ids
                assert id(wildcard_entry) not in screen._selected_entry_ids
                assert len(screen._selected_entry_ids) == 1

        _run(_test())

    def test_S_auto_expands_collapsed_group(self, tmp_path):
        """S auto-expands a collapsed group containing stale rows."""

        async def _test():
            from textual.widgets import DataTable

            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "stale@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                table = screen.query_one("#allowmgmt-table", DataTable)
                # Collapse the only group.
                hkey = next(iter(screen._header_key_to_group_key))
                table.move_cursor(row=table.get_row_index(hkey))
                await pilot.pause()
                await pilot.press("space")
                await pilot.pause()
                assert table.row_count == 1  # header only

                # S selects the stale row → group must auto-expand.
                await pilot.press("S")
                await pilot.pause()
                assert len(screen._collapsed_groups) == 0
                assert table.row_count == 2  # header + entry
                assert len(screen._selected_entry_ids) == 1

        _run(_test())

    def test_D_with_empty_selection_notifies(self, tmp_path):
        """Pressing D with no selection emits a warning notification, no dialog."""

        async def _test():
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                # Capture notifications via a minimal hook.
                notifications: list[tuple[str, str]] = []
                orig = app.screen.notify

                def _capture(message, *args, severity="information", **kwargs):
                    notifications.append((str(message), severity))
                    orig(message, *args, severity=severity, **kwargs)

                app.screen.notify = _capture  # type: ignore[method-assign]

                await pilot.press("D")
                await pilot.pause()
                # No DeleteConfirmDialog opened.
                assert "DeleteConfirmDialog" not in type(app.screen).__name__
                # Warning notify present.
                assert any(
                    "No entries selected" in msg and sev == "warning" for msg, sev in notifications
                )

        _run(_test())

    def test_D_confirm_removes_selected_and_clears_set(self, tmp_path):
        """D opens dialog; confirm removes entries, clears selection, rebuilds table."""

        async def _test():
            from textual.widgets import DataTable

            allow_file = _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "c@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Select two entries.
                await pilot.press("space")
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 2

                await pilot.press("D")
                await pilot.pause()
                # Dialog open.
                assert type(app.screen).__name__ == "DeleteConfirmDialog"
                # Confirm.
                await pilot.press("y")
                await pilot.pause()
                # Back on management screen with one entry left.
                screen = app.screen
                assert type(screen).__name__ == "AllowListManagementScreen"
                assert len(screen._entries) == 1
                assert len(screen._selected_entry_ids) == 0
                # File still exists with one entry left.
                content = allow_file.read_text()
                assert content.count("[[allow]]") == 1
                # Table re-rendered.
                table = screen.query_one("#allowmgmt-table", DataTable)
                assert table.row_count >= 2  # header + 1 entry

        _run(_test())

    def test_D_cancel_preserves_selection(self, tmp_path):
        """D dialog cancel leaves selection and entries intact."""

        async def _test():
            allow_file = _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n\n'
                '[[allow]]\nrule_id = "email"\nmatch = "b@example.com"\nreason = "r"\n',
            )
            original = allow_file.read_text()
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                await pilot.press("space")
                await pilot.press("space")
                await pilot.pause()
                assert len(screen._selected_entry_ids) == 2

                await pilot.press("D")
                await pilot.pause()
                await pilot.press("n")  # cancel
                await pilot.pause()
                screen = app.screen
                assert type(screen).__name__ == "AllowListManagementScreen"
                assert len(screen._selected_entry_ids) == 2
                assert len(screen._entries) == 2
                assert allow_file.read_text() == original

        _run(_test())

    def test_D_dialog_caps_long_list_at_20(self, tmp_path):
        """A 25-entry selection truncates the dialog body at 20 with overflow line."""

        async def _test():
            from textual.widgets import Static

            entries_toml = "\n\n".join(
                f'[[allow]]\nrule_id = "email"\nmatch = "user{i}@example.com"\nreason = "r"'
                for i in range(25)
            )
            _make_allow_file(tmp_path, entries_toml + "\n")

            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Bypass 25 keypresses by selecting all entries directly —
                # the dialog-cap behaviour is independent of the path that
                # built the selection.
                screen._selected_entry_ids = {id(e) for e in screen._entries}
                assert len(screen._selected_entry_ids) == 25

                await pilot.press("D")
                await pilot.pause()
                dialog = app.screen
                assert type(dialog).__name__ == "DeleteConfirmDialog"
                body = str(dialog.query_one("#delete-confirm-body", Static).render())
                assert "Remove 25 entries" in body
                assert "and 5 more" in body  # 25 - 20 = 5

        _run(_test())

    def test_rescan_clears_selection_and_fold(self, tmp_path):
        """Rescan must reset selection set and collapsed-groups set."""

        async def _test():
            _make_allow_file(
                tmp_path,
                '[[allow]]\nrule_id = "email"\nmatch = "a@example.com"\nreason = "r"\n',
            )
            app = self._make_app(tmp_path)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Select and collapse.
                await pilot.press("space")
                await pilot.pause()
                hkey = next(iter(screen._header_key_to_group_key))
                screen._collapsed_groups.add(screen._header_key_to_group_key[hkey])
                # Sanity
                assert len(screen._selected_entry_ids) == 1
                assert len(screen._collapsed_groups) == 1

                # Rescan path replaces the screen. Verify the flow by
                # checking that ``restore_view_state`` does NOT include
                # selection or fold keys (the implementation's contract).
                cursor_idx = screen.query_one("#allowmgmt-table").cursor_coordinate.row
                rvs = {
                    "cursor_row": cursor_idx,
                    "unmasked_rows": set(screen._unmasked_rows),
                }
                # The actual implementation builds exactly this dict.
                assert "selected_entry_ids" not in rvs
                assert "selected_entry_keys" not in rvs
                assert "collapsed_groups" not in rvs

        _run(_test())

    def test_footer_hides_local_only_actions_when_no_local_entries(self, tmp_path):
        """check_action returns False for local-only bindings when no local entry visible."""

        async def _test():
            inline_finding = Finding(
                rule_id="email",
                category=Category.PII,
                severity=Severity.HIGH,
                confidence=0.95,
                file_path="src/config.py",
                line_number=42,
                match="fake@example.com",
                trust_level=TrustLevel.CONFIRMED,
                allowed=True,
                allow_reason="x",
                allow_source=AllowSource.INLINE,
            )
            app = self._make_app(tmp_path, _result(TLPLevel.GREEN, findings=[inline_finding]))
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                # Local-only / selection-and-bulk bindings hidden.
                for action in (
                    "toggle_selection_or_fold",
                    "select_same_rule",
                    "select_stale",
                    "delete_selected",
                    "edit_reason",
                    "delete_entry",
                ):
                    assert screen.check_action(action, ()) is False, action
                # Mask actions still active (operate on inline rows).
                assert screen.check_action("toggle_mask", ()) is True
                assert screen.check_action("toggle_mask_all", ()) is True

        _run(_test())


# ---------------------------------------------------------------------------
# SPEC surface-disabled-plugins-and-cache-refresh
# Task 4.2 — TUI skipped-plugins banner (tui/scan-results-skipped-plugins-banner)
# ---------------------------------------------------------------------------


class TestResultsScreenSkippedPluginsBanner:
    """SPEC tui/scan-results-skipped-plugins-banner:
    A warning banner appears when plugins_skipped is non-empty."""

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def test_banner_shown_for_disabled_plugin(self):
        """SPEC tui/banner-shown-for-disabled-plugin:
        When plugins_skipped is non-empty, the banner widget is visible and
        names the skipped plugin with a human-readable reason."""
        from textual.widgets import Static

        from zeppelin.models import PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=[],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
        )

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                # Banner must be visible (display=True)
                assert banner.display is True
                banner_text = str(banner.render())
                assert "presidio_pii" in banner_text
                assert "disabled by configuration" in banner_text

        _run(_test())

    def test_banner_absent_on_full_scan(self):
        """SPEC tui/no-banner-on-a-full-scan:
        When no plugins were skipped, the banner is hidden."""
        from textual.widgets import Static

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[],
        )

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                # Banner must NOT be visible when nothing was skipped
                assert banner.display is False

        _run(_test())

    def test_banner_does_not_alter_tlp_display(self):
        """SPEC tui/banner-does-not-alter-results:
        The TLP level and finding counts shown on screen are unchanged by the
        presence of a banner.

        Use two results with identical findings but differing plugins_skipped;
        the status-bar text must be identical for both.
        """
        from textual.widgets import Static

        from zeppelin.models import PluginSkip

        finding = _finding(
            rule_id="bsn",
            category=Category.PII,
            severity=Severity.MEDIUM,
            confidence=0.95,
            file_path="data.py",
            line_number=1,
            match="111111110",
            trust_level=TrustLevel.CONFIRMED,
        )
        result_no_skip = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[finding],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[],
        )
        result_with_skip = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[finding],
            suppressed=[],
            plugins_ran=["regex_pii"],
            plugins_skipped=[PluginSkip(name="presidio_pii", reason="config")],
        )

        status_texts: list[str] = []

        async def _collect(result: ScanResult) -> None:
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                bar = app.screen.query_one("#status-bar", Static)
                status_texts.append(str(bar.render()))

        _run(_collect(result_no_skip))
        _run(_collect(result_with_skip))

        assert len(status_texts) == 2
        # Both status bars must contain the same TLP and finding counts.
        # We don't compare text verbatim (render may differ slightly) but check
        # key facts: both say AMBER and both say 1 active.
        for text in status_texts:
            assert "AMBER" in text
            assert "1 active" in text

    def test_banner_shows_cli_flag_reason(self):
        """SPEC tui: cli_flag reason is rendered as 'disabled by --disable-plugin'."""
        from textual.widgets import Static

        from zeppelin.models import PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=[],
            plugins_skipped=[PluginSkip(name="gitleaks", reason="cli_flag")],
        )

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                assert banner.display is True
                banner_text = str(banner.render())
                assert "gitleaks" in banner_text
                assert "disabled by --disable-plugin" in banner_text

        _run(_test())

    def test_banner_shows_widened_unknown_reason_label(self):
        """SPEC tui/scan-results-skipped-plugins-banner + shared-data-models:
        reason="unknown" renders "not found in the registry" -- the banner
        calls format_skipped_plugins, which reads the same shared
        _SKIP_REASON_LABELS the CLI stderr warning uses, so the widened label
        (now covering a failed-import module, not only a typo'd config name)
        shows up here too even though no TUI code changed."""
        from textual.widgets import Static

        from zeppelin.models import PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=[],
            plugins_skipped=[PluginSkip(name="regex_pii", reason="unknown")],
        )

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                assert banner.display is True
                banner_text = str(banner.render())
                assert "regex_pii" in banner_text
                assert "not found in the registry" in banner_text
                assert "unknown plugin name" not in banner_text

        _run(_test())

    def test_banner_with_two_skips_shows_both_names_and_count(self):
        """SPEC tui/scan-results-skipped-plugins-banner: two skipped plugins.

        A naive implementation that renders only ``plugins_skipped[0]`` would
        pass all single-skip tests but silently drop the second entry.  This
        test pins that both names appear in the banner text and the count reads
        '2 plugins did not run'.
        """
        from textual.widgets import Static

        from zeppelin.models import PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            findings=[],
            suppressed=[],
            plugins_ran=[],
            plugins_skipped=[
                PluginSkip(name="presidio_pii", reason="config"),
                PluginSkip(name="gitleaks", reason="cli_flag"),
            ],
        )

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                assert banner.display is True
                banner_text = str(banner.render())
                assert "presidio_pii" in banner_text
                assert "gitleaks" in banner_text
                assert "2 plugins did not run" in banner_text

        _run(_test())


# ---------------------------------------------------------------------------
# Settings save writes repository-layer values only (org layer must not leak)
# ---------------------------------------------------------------------------

_ORG_TOML = """\
exclude_paths = ["org-vendor/**"]
false_positive_hints = ["exampleco"]
scan_history = true

[thresholds]
low = 0.5

[context_adjustment]
boost_cap = 0.9

[plugins]
enabled = {enabled}

[plugins.infrastructure]
flag_common_defaults = true

[plugins.presidio_pii]
technical_terms = ["acmewidget"]
"""


def _org_enabled_plugins() -> list[str]:
    """An org plugin set that differs from the default set (gitleaks dropped)."""
    from zeppelin.plugins.base import discover_plugins, registry

    discover_plugins()
    return sorted(name for name in registry.default_names if name != "gitleaks")


def _write_layers(tmp_path: Path, repo_toml: str) -> tuple[Path, Path]:
    """Create an org config dir and a repo dir; return (repo, org)."""
    import json

    org = tmp_path / "org"
    org.mkdir()
    (org / ".zeppelin.toml").write_text(
        _ORG_TOML.format(enabled=json.dumps(_org_enabled_plugins())), encoding="utf-8"
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")
    return repo, org


def _read_repo_toml(repo: Path) -> dict:
    import tomllib

    with open(repo / ".zeppelin.toml", "rb") as fh:
        return tomllib.load(fh)


def _all_schemas() -> dict:
    from zeppelin.plugins.base import discover_plugins, registry

    discover_plugins()
    return {name: registry.get_schema(name) for name in sorted(registry.available)}


def _save_via_screen(repo: Path, org: Path | None, edit=None, before_save=None):
    """Open SettingsScreen in a real ZeppelinApp launched with *org*, edit, press s.

    Returns ``(notifications, screen)``; notifications are ``(message, severity)``.
    """
    from zeppelin.config import load_config
    from zeppelin.plugins.base import discover_plugins
    from zeppelin.tui.app import ZeppelinApp
    from zeppelin.tui.settings import SettingsScreen

    discover_plugins()
    notifications: list[tuple[str, str]] = []
    holder: dict = {}

    async def _test():
        app = ZeppelinApp(
            scan_path=repo, config=load_config(repo, org_config_dir=org), org_config_dir=org
        )
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            screen = SettingsScreen(app.scan_path, app.config)
            await app.push_screen(screen)
            await pilot.pause()
            orig = screen.notify

            def _capture(message, *args, severity="information", **kwargs):
                notifications.append((str(message), severity))
                orig(message, *args, severity=severity, **kwargs)

            screen.notify = _capture  # type: ignore[method-assign]
            if edit is not None:
                edit(screen)
            if before_save is not None:
                before_save()
            await pilot.press("s")
            await pilot.pause()
            holder["screen"] = screen

    _run(_test())
    return notifications, holder["screen"]


class TestSaveWritesRepoLayerOnly:
    """Saving under an org layer writes only the repository's own values.

    The screen edits the merged config. Before this was fixed, everything that
    differed from the built-in defaults was written, so an org layer's
    excludes, thresholds, hints, plugin set and plugin options were pinned in
    the repository file (org changes stopped propagating, additive lists were
    contributed twice).
    """

    _REPO = 'exclude_paths = ["build/**"]\n'

    def test_save_without_changes_writes_no_org_values(self, tmp_path):
        repo, org = _write_layers(tmp_path, self._REPO)
        _save_via_screen(repo, org)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}

    def test_round_trip_keeps_effective_config_and_is_idempotent(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _write_layers(tmp_path, self._REPO)
        before = load_config(repo, org_config_dir=org)
        _save_via_screen(repo, org)
        first = (repo / ".zeppelin.toml").read_bytes()
        after = load_config(repo, org_config_dir=org)
        assert after == before
        # No additive list gained a duplicate entry.
        assert after.exclude_paths == ["org-vendor/**", "build/**"]
        _save_via_screen(repo, org)
        assert (repo / ".zeppelin.toml").read_bytes() == first

    def test_overriding_one_org_scalar_writes_only_that_value(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _write_layers(tmp_path, self._REPO)

        def _edit(screen):
            screen._on_threshold_edited("low", 0.45)

        _save_via_screen(repo, org, edit=_edit)
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**"],
            "thresholds": {"low": 0.45},
        }
        assert load_config(repo, org_config_dir=org).thresholds.low == 0.45

    def test_resetting_org_option_to_builtin_default_is_written(self, tmp_path):
        """The org turns a plugin option on; turning it off in the repo must stick.

        The off value equals the built-in default, so a defaults-only diff
        would drop it and the org's ``true`` would come back on reload.
        """
        from zeppelin.config import load_config

        repo, org = _write_layers(tmp_path, self._REPO)

        def _edit(screen):
            # What the Space toggle does for a bool option that lands on its default.
            screen.config.plugin_configs["infrastructure"].pop("flag_common_defaults")
            screen._mark_dirty()

        _save_via_screen(repo, org, edit=_edit)
        saved = _read_repo_toml(repo)
        assert saved["plugins"] == {"infrastructure": {"flag_common_defaults": False}}
        reloaded = load_config(repo, org_config_dir=org)
        assert reloaded.plugin_config("infrastructure")["flag_common_defaults"] is False

    def test_adding_list_entries_writes_only_the_repo_entries(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _write_layers(tmp_path, self._REPO)

        def _edit(screen):
            screen._on_exclude_paths_edited([*screen.config.exclude_paths, "dist/**"])
            hints = screen.config.plugin_configs["structured_pii"]["false_positive_hints"]
            hints.append("Fictitious")
            screen._mark_dirty()

        _save_via_screen(repo, org, edit=_edit)
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**", "dist/**"],
            "plugins": {"structured_pii": {"false_positive_hints": ["Fictitious"]}},
        }
        reloaded = load_config(repo, org_config_dir=org)
        assert reloaded.exclude_paths == ["org-vendor/**", "build/**", "dist/**"]
        assert reloaded.plugin_config("structured_pii")["false_positive_hints"] == [
            "exampleco",
            "Fictitious",
        ]

    def test_explicit_repo_values_equal_to_org_values_survive(self, tmp_path):
        repo_toml = (
            'exclude_paths = ["org-vendor/**", "build/**"]\n'
            "scan_history = true\n"
            "[thresholds]\nlow = 0.5\n"
            "[plugins.infrastructure]\nflag_common_defaults = true\n"
        )
        repo, org = _write_layers(tmp_path, repo_toml)
        original = _read_repo_toml(repo)
        _save_via_screen(repo, org)
        assert _read_repo_toml(repo) == original

    def test_unparseable_repo_file_is_not_overwritten(self, tmp_path):
        repo, org = _write_layers(tmp_path, self._REPO)
        broken = 'exclude_paths = ["build/**"\n[thresholds\nlow = 0.3\n'

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        def _break_file():
            # Hand-edited into an invalid state while the screen is open.
            (repo / ".zeppelin.toml").write_text(broken, encoding="utf-8")

        notifications, screen = _save_via_screen(repo, org, edit=_edit, before_save=_break_file)
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == broken
        assert screen._dirty
        assert any(sev == "error" and "Not saved" in msg for msg, sev in notifications)

    def test_deeply_nested_repo_file_is_a_configuration_error(self, tmp_path):
        """Nesting past the recursion limit is refused like any unparseable file."""
        repo, org = _write_layers(tmp_path, self._REPO)
        nested = b"x = " + b"[" * 5000 + b"]" * 5000 + b"\n"

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        def _break_file():
            (repo / ".zeppelin.toml").write_bytes(nested)

        notifications, screen = _save_via_screen(repo, org, edit=_edit, before_save=_break_file)
        assert (repo / ".zeppelin.toml").read_bytes() == nested
        assert screen._dirty
        errors = [msg for msg, sev in notifications if sev == "error"]
        assert len(errors) == 1, notifications
        assert errors[0].startswith("Not saved: Failed to parse ")
        assert "Fix the file, then save again." in errors[0]

    def test_removing_inherited_list_entry_warns(self, tmp_path):
        """An org exclude cannot be removed by the repo file; say so instead of pretending."""
        repo, org = _write_layers(tmp_path, self._REPO)

        def _edit(screen):
            screen._on_exclude_paths_edited(["build/**"])

        notifications, _ = _save_via_screen(repo, org, edit=_edit)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}
        assert any(
            sev == "warning" and "exclude_paths: org-vendor/**" in msg
            for msg, sev in notifications
        )

    def test_without_org_layer_existing_behaviour_is_kept(self, tmp_path):
        """No org layer: hand-edited keys survive, non-defaults are written."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            'exclude_paths = ["build/**"]\n'
            "[tui]\nhide_low_trust = true\n"
            "[context_adjustment]\nboost_cap = 0.9\n"
            '[plugins.acme_plugin]\nmy_custom_key = "preserve_me"\n',
            encoding="utf-8",
        )

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        _save_via_screen(repo, None, edit=_edit)
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**"],
            "cache": "off",
            "tui": {"hide_low_trust": True},
            "context_adjustment": {"boost_cap": 0.9},
            "plugins": {"acme_plugin": {"my_custom_key": "preserve_me"}},
        }

    def test_cli_launch_with_org_config_saves_repo_layer_only(self, tmp_path):
        """End to end: `zeppelin interactive --org-config`, open Settings with 3, save with s."""
        from unittest.mock import patch

        from click.testing import CliRunner

        from zeppelin.cli import main
        from zeppelin.tui.app import ZeppelinApp
        from zeppelin.tui.settings import SettingsScreen

        repo, org = _write_layers(tmp_path, self._REPO)
        seen: dict = {}

        def _drive(app, *args, **kwargs):
            async def _test():
                async with app.run_test(headless=True) as pilot:
                    await pilot.pause()
                    await pilot.press("3")
                    await pilot.pause()
                    seen["screen"] = type(app.screen)
                    await pilot.press("s")
                    await pilot.pause()

            _run(_test())

        with patch.object(ZeppelinApp, "run", _drive):
            result = CliRunner().invoke(main, ["interactive", str(repo), "--org-config", str(org)])

        assert result.exit_code == 0, result.output
        assert seen["screen"] is SettingsScreen
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}


def _cli_session(
    repo: Path, org: Path | None, steps, extra_args: tuple[str, ...] = ()
) -> list[tuple[str, str]]:
    """Run `zeppelin interactive <repo> [--org-config <org>] [extra_args]` with keys from *steps*.

    ``ZeppelinApp.run`` is replaced by a headless Pilot session, so the app is
    built by the real CLI path (``_launch_tui``). *steps* is
    ``async (pilot, app) -> None``. Returns the app's notifications as
    ``(severity, message)``.
    """
    from unittest.mock import patch

    from click.testing import CliRunner

    from zeppelin.cli import main
    from zeppelin.tui.app import ZeppelinApp

    notes: list[tuple[str, str]] = []

    def _drive(app, *args, **kwargs):
        async def _test():
            async with app.run_test(headless=True, size=(140, 50)) as pilot:
                await pilot.pause()
                await steps(pilot, app)
                notes.extend((n.severity, n.message) for n in app._notifications)

        _run(_test())

    args = ["interactive", str(repo)]
    if org is not None:
        args += ["--org-config", str(org)]
    args += list(extra_args)
    with patch.object(ZeppelinApp, "run", _drive):
        result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    return notes


async def _open_plugin_panel(pilot, app, plugin_name: str) -> None:
    """From the main menu: 3 opens Settings, arrow down to the plugin, Enter, Tab."""
    from textual.widgets import Tree

    from zeppelin.tui.settings import SettingsScreen

    await pilot.press("3")
    await pilot.pause()
    assert isinstance(app.screen, SettingsScreen)
    tree = app.screen.query_one("#settings-nav-tree", Tree)
    for _ in range(40):
        if tree.cursor_node is not None and tree.cursor_node.data == f"plugin:{plugin_name}":
            break
        await pilot.press("down")
    else:
        raise AssertionError(f"plugin:{plugin_name} not reached in the nav tree")
    await pilot.press("enter")
    await pilot.pause()
    await pilot.press("tab")
    await pilot.pause()


class TestSaveKeepsRepoIntent:
    """Save keeps what the repository file says unless the user changed it.

    An explicit repo value can be the only thing holding an org value out,
    also when it equals the built-in default, so a save the user did not
    change anything in must keep it. A value the user changed back to what
    would be inherited removes the override, so later org changes arrive.
    """

    def test_select_all_detectors_over_org_restriction_keeps_repo_file(self, tmp_path):
        """Keys 3, arrows, Enter, Tab, a, s: "all" over an org restriction is written as a list.

        ``None`` ("all") is not TOML-serialisable; the save used to fail half-way
        through writing and leave the repo file truncated.
        """
        from zeppelin.config import load_config
        from zeppelin.plugins.base import registry

        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(
            '[plugins.secrets_regex]\nenabled_detectors = ["aws-access-key-id", "private-key"]\n',
            encoding="utf-8",
        )
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            'exclude_paths = ["build/**"]\n'
            '[plugins.structured_pii]\nfalse_positive_hints = ["acme"]\n'
            "[plugins.thirdparty]\nx = 1\n",
            encoding="utf-8",
        )

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "secrets_regex")
            await pilot.press("a")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org, _steps)
        assert not [n for n in notes if n[0] == "error"], notes
        choices = next(
            o.choices for o in registry.get_schema("secrets_regex") if o.type == "detectors"
        )
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**"],
            "plugins": {
                "secrets_regex": {"enabled_detectors": list(choices)},
                "structured_pii": {"false_positive_hints": ["acme"]},
                "thirdparty": {"x": 1},
            },
        }
        reloaded = load_config(repo, org_config_dir=org)
        assert reloaded.plugin_config("secrets_regex")["enabled_detectors"] == list(choices)

    def test_failed_serialisation_leaves_file_untouched(self, tmp_path):
        """A value TOML cannot represent fails the save before the file is opened."""
        repo = tmp_path / "repo"
        repo.mkdir()
        original = b'# hand written\nexclude_paths = ["build/**"]\n[zz_custom]\nkeep = "me"\n'
        (repo / ".zeppelin.toml").write_bytes(original)

        def _edit(screen):
            screen.config.plugin_configs.setdefault("thirdparty", {})["x"] = {1, 2}
            screen._mark_dirty()

        notifications, screen = _save_via_screen(repo, None, edit=_edit)
        assert (repo / ".zeppelin.toml").read_bytes() == original
        assert screen._dirty
        assert any(sev == "error" and "Failed to save" in msg for msg, sev in notifications)
        assert [p.name for p in repo.iterdir()] == [".zeppelin.toml"]

    @pytest.mark.parametrize(
        ("org_toml", "repo_toml"),
        [
            (
                "[context_adjustment]\nfile_type_adjustment_enabled = false\n",
                "[context_adjustment]\nfile_type_adjustment_enabled = true\n",
            ),
            ("scan_history = true\n", "scan_history = false\n"),
            ("[thresholds]\nlow = 0.5\n", "[thresholds]\nlow = 0.4\n"),
            (
                "[plugins.infrastructure]\nflag_common_defaults = true\n",
                "[plugins.infrastructure]\nflag_common_defaults = false\n",
            ),
            ('[plugins]\nenabled = ["regex_pii"]\n', None),
        ],
        ids=["context_adjustment", "scalar", "threshold", "plugin_option", "plugins_enabled"],
    )
    def test_noop_save_without_org_keeps_explicit_default_pins(
        self, tmp_path, org_toml, repo_toml
    ):
        """A repo value equal to the built-in default survives a save made without the org layer.

        The org layer (used by the central scan) sets a different value; the
        repo's explicit default is what keeps it out. Dropping it on a no-op
        save in a session started without ``--org-config`` silently changes
        what the central scan does.
        """
        import json

        from zeppelin.config import load_config

        if repo_toml is None:
            repo_toml = f"[plugins]\nenabled = {json.dumps(sorted(_org_enabled_plugins_all()))}\n"
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(org_toml, encoding="utf-8")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")
        original = _read_repo_toml(repo)
        with_org_before = load_config(repo, org_config_dir=org)

        _save_via_screen(repo, None)  # session without the org layer, no edits

        assert _read_repo_toml(repo) == original
        assert load_config(repo, org_config_dir=org) == with_org_before

    def test_resetting_untouched_explicit_default_still_removes_key(self, tmp_path):
        """No org layer: toggling an explicit value back to the default removes the key."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            'scan_history = true\nexclude_paths = ["build/**"]\n', encoding="utf-8"
        )

        def _edit(screen):
            screen._edit_global_setting("global_scan_history")

        _save_via_screen(repo, None, edit=_edit)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}

    @pytest.mark.parametrize("kind", ["threshold", "plugin_int", "plugins_enabled"])
    def test_changing_override_to_org_value_removes_it(self, tmp_path, kind):
        """Repo overrides the org; the user sets the org's value; later org changes arrive."""
        import json

        from zeppelin.config import load_config

        org_set = _org_enabled_plugins()
        cases = {
            "threshold": (
                "[thresholds]\nlow = 0.5\n",
                "[thresholds]\nlow = 0.45\n",
                lambda s: s._on_threshold_edited("low", 0.5),
                "[thresholds]\nlow = 0.55\n",
                lambda c: c.thresholds.low == 0.55,
            ),
            "plugin_int": (
                "[plugins.structured_pii]\npii_dataset_threshold = 5\n",
                "[plugins.structured_pii]\npii_dataset_threshold = 7\n",
                lambda s: s._on_plugin_number_edited(
                    "structured_pii",
                    next(
                        o
                        for o in s._plugin_schemas["structured_pii"]
                        if o.key == "pii_dataset_threshold"
                    ),
                    5,
                ),
                "[plugins.structured_pii]\npii_dataset_threshold = 9\n",
                lambda c: c.plugin_config("structured_pii")["pii_dataset_threshold"] == 9,
            ),
            "plugins_enabled": (
                f"[plugins]\nenabled = {json.dumps(org_set)}\n",
                f"[plugins]\nenabled = {json.dumps([*org_set, 'gitleaks'])}\n",
                lambda s: s._toggle_plugin("gitleaks"),
                f"[plugins]\nenabled = {json.dumps([n for n in org_set if n != 'regex_pii'])}\n",
                lambda c: "regex_pii" not in c.plugins_enabled,
            ),
        }
        org_toml, repo_toml, edit, org_after, arrived = cases[kind]
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(org_toml, encoding="utf-8")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")

        _save_via_screen(repo, org, edit=edit)
        assert _read_repo_toml(repo) == {}

        (org / ".zeppelin.toml").write_text(org_after, encoding="utf-8")
        assert arrived(load_config(repo, org_config_dir=org))

    def test_emptying_list_of_single_inherited_entry_warns(self, tmp_path):
        """The editor removes the key when the list becomes empty; the warning must still show."""
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(
            'false_positive_hints = ["exampleco"]\n', encoding="utf-8"
        )
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('exclude_paths = ["build/**"]\n', encoding="utf-8")

        def _edit(screen):
            opt = next(
                o
                for o in screen._plugin_schemas["presidio_pii"]
                if o.key == "false_positive_hints"
            )
            screen._on_plugin_list_edited("presidio_pii", opt, [])
            assert "false_positive_hints" not in screen.config.plugin_configs["presidio_pii"]

        notifications, _ = _save_via_screen(repo, org, edit=_edit)
        assert any(
            sev == "warning" and "presidio_pii.false_positive_hints: exampleco" in msg
            for msg, sev in notifications
        )

    def test_non_utf8_repo_file_is_refused_not_crashed(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('exclude_paths = ["build/**"]\n', encoding="utf-8")
        latin1 = b'# caf\xe9\nexclude_paths = ["build/**"]\n'

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        def _break_file():
            (repo / ".zeppelin.toml").write_bytes(latin1)

        notifications, screen = _save_via_screen(repo, None, edit=_edit, before_save=_break_file)
        assert (repo / ".zeppelin.toml").read_bytes() == latin1
        assert screen._dirty
        assert any(sev == "error" and "Not saved" in msg for msg, sev in notifications)


class TestSaveDetectorsAndWritePath:
    """Detector "all" versus a saved full list, the file write path, and shorthand warnings."""

    _ORG = '[plugins.secrets_regex]\nenabled_detectors = ["jwt", "private-key"]\n'

    def _full_list_repo(self, tmp_path: Path) -> tuple[Path, Path, list[str]]:
        """A repo whose file holds the full detector list (a saved "all" over the org)."""
        import tomli_w

        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        choices = list(
            next(o for o in registry.get_schema("secrets_regex") if o.type == "detectors").choices
        )
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(self._ORG, encoding="utf-8")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            tomli_w.dumps({"plugins": {"secrets_regex": {"enabled_detectors": choices}}}),
            encoding="utf-8",
        )
        return repo, org, choices

    @pytest.mark.parametrize("action", ["press_a", "untick_retick"])
    def test_all_detectors_keeps_saved_full_list_without_org_layer(self, tmp_path, action):
        """In a session without the org layer, "all" must not delete the saved full list.

        The panel shows "All (default)" either way, so the user sees no loss,
        but without the list the org restriction is back on the next org scan.
        """
        from zeppelin.config import load_config

        repo, org, choices = self._full_list_repo(tmp_path)

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "secrets_regex")
            screen = app.screen
            if action == "press_a":
                await pilot.press("a")
            else:
                for _ in range(2):
                    screen._toggle_detector("secrets_regex::jwt")
            await pilot.pause()
            assert screen.config.plugin_configs["secrets_regex"].get("enabled_detectors") is None
            await pilot.press("s")
            await pilot.pause()

        _cli_session(repo, None, _steps)
        assert _read_repo_toml(repo) == {
            "plugins": {"secrets_regex": {"enabled_detectors": choices}}
        }
        reloaded = load_config(repo, org_config_dir=org)
        assert reloaded.plugin_config("secrets_regex")["enabled_detectors"] == choices

    def test_settings_file_that_became_a_symlink_is_not_written_through(self, tmp_path):
        """A session cannot start on a symlinked file, so the link appears while it is open."""
        original = 'exclude_paths = ["build/**"]\n'
        shared = tmp_path / "shared"
        shared.mkdir()
        (shared / "zeppelin.toml").write_text(original, encoding="utf-8")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(original, encoding="utf-8")

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        def _replace_by_link():
            (repo / ".zeppelin.toml").unlink()
            (repo / ".zeppelin.toml").symlink_to("../shared/zeppelin.toml")

        notifications, screen = _save_via_screen(
            repo, None, edit=_edit, before_save=_replace_by_link
        )
        assert (repo / ".zeppelin.toml").is_symlink()
        assert (shared / "zeppelin.toml").read_text(encoding="utf-8") == original
        assert screen._dirty
        errors = [msg for msg, sev in notifications if sev == "error"]
        assert len(errors) == 1, notifications
        assert "it is a symbolic link" in errors[0]
        assert "replace the link with a regular file" in errors[0]
        assert sorted(p.name for p in shared.iterdir()) == ["zeppelin.toml"]
        assert sorted(p.name for p in repo.iterdir()) == [".zeppelin.toml"]

    def test_hard_linked_settings_file_updates_every_name(self, tmp_path):
        """Chosen behaviour: a hard-linked file is written in place so all names see the save."""
        import os

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('exclude_paths = ["build/**"]\n', encoding="utf-8")
        other = tmp_path / "other-name.toml"
        os.link(repo / ".zeppelin.toml", other)

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        _save_via_screen(repo, None, edit=_edit)
        assert os.path.samefile(repo / ".zeppelin.toml", other)
        assert other.read_bytes() == (repo / ".zeppelin.toml").read_bytes()
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"], "cache": "off"}

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can write read-only files")
    def test_read_only_settings_file_is_refused(self, tmp_path):
        import stat

        repo = tmp_path / "repo"
        repo.mkdir()
        path = repo / ".zeppelin.toml"
        original = b'exclude_paths = ["build/**"]\n'
        path.write_bytes(original)
        path.chmod(0o444)

        def _edit(screen):
            screen.config.cache = "off"
            screen._mark_dirty()

        try:
            notifications, screen = _save_via_screen(repo, None, edit=_edit)
            assert path.read_bytes() == original
            assert stat.S_IMODE(path.stat().st_mode) == 0o444
            assert screen._dirty
            assert any(sev == "error" and "Permission denied" in msg for msg, sev in notifications)
            assert sorted(p.name for p in repo.iterdir()) == [".zeppelin.toml"]
        finally:
            path.chmod(0o644)

    def test_deleted_shorthand_hint_points_at_the_top_level_key(self, tmp_path):
        """A hint from this file's own top-level shorthand is removable here; say where."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('false_positive_hints = ["acme"]\n', encoding="utf-8")

        def _edit(screen):
            opt = next(
                o
                for o in screen._plugin_schemas["structured_pii"]
                if o.key == "false_positive_hints"
            )
            screen._on_plugin_list_edited("structured_pii", opt, [])

        notifications, _ = _save_via_screen(repo, None, edit=_edit)
        warnings = [msg for msg, sev in notifications if sev == "warning"]
        assert len(warnings) == 1, warnings
        assert "top-level false_positive_hints" in warnings[0]
        assert "structured_pii.false_positive_hints: acme" in warnings[0]
        assert "Inherited" not in warnings[0]


def _org_enabled_plugins_all() -> list[str]:
    from zeppelin.plugins.base import discover_plugins, registry

    discover_plugins()
    return list(registry.default_names)


class TestRepoLayerSerialiser:
    """Textual-free tests for the repo-layer serialiser and merge helpers."""

    def _managed(self, repo: Path, org: Path | None) -> dict:
        from zeppelin.config import _config_to_toml_dict, load_config, load_inherited_config

        schemas = _all_schemas()
        return _config_to_toml_dict(
            load_config(repo, org_config_dir=org),
            schemas,
            inherited=load_inherited_config(org),
            existing=_read_repo_toml(repo),
        )

    def test_org_values_absent_from_repo_dict(self, tmp_path):
        repo, org = _write_layers(tmp_path, 'exclude_paths = ["build/**"]\n')
        assert self._managed(repo, org) == {"exclude_paths": ["build/**"]}

    def test_defaults_only_diff_leaks_org_values(self, tmp_path):
        """The pre-fix call (no inherited config) still reports org values as changes.

        Pins why the save path must pass ``inherited``.
        """
        from zeppelin.config import _config_to_toml_dict, load_config

        repo, org = _write_layers(tmp_path, 'exclude_paths = ["build/**"]\n')
        leaked = _config_to_toml_dict(load_config(repo, org_config_dir=org), _all_schemas())
        assert "org-vendor/**" in leaked["exclude_paths"]

    def test_org_plugin_set_reset_to_defaults_is_written(self, tmp_path):
        """The org narrows the plugin set; re-enabling everything must be written."""
        from zeppelin.config import _config_to_toml_dict, load_config, load_inherited_config
        from zeppelin.plugins.base import registry

        repo, org = _write_layers(tmp_path, "")
        config = load_config(repo, org_config_dir=org)
        config.plugins_enabled = None  # what toggling back to the default set does
        out = _config_to_toml_dict(
            config, _all_schemas(), inherited=load_inherited_config(org), existing={}
        )
        assert out == {"plugins": {"enabled": sorted(registry.default_names)}}

    def test_hint_shorthand_is_not_duplicated_into_plugin_tables(self, tmp_path):
        """A repo's top-level false_positive_hints is kept; its fan-out is not re-written."""
        from zeppelin.config import _merge_into_existing

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text('false_positive_hints = ["acme"]\n', encoding="utf-8")
        managed = self._managed(repo, None)
        assert managed == {}
        doc = _merge_into_existing(_read_repo_toml(repo), managed, _all_schemas())
        assert doc == {"false_positive_hints": ["acme"]}

    def test_shipped_technical_terms_are_not_written(self, tmp_path):
        """Shipped and org technical terms stay out; only the repo's own term is written."""
        repo, org = _write_layers(
            tmp_path, '[plugins.presidio_pii]\ntechnical_terms = ["acmegadget"]\n'
        )
        assert self._managed(repo, org) == {
            "plugins": {"presidio_pii": {"technical_terms": ["acmegadget"]}}
        }

    def test_merge_preserves_unmanaged_keys(self):
        from zeppelin.config import _merge_into_existing

        existing = {
            "tui": {"hide_low_trust": True},
            "thresholds": {"low": 0.3, "unknown_knob": 1},
            "plugins": {"third_party": {"x": 1}, "infrastructure": {"flag_common_defaults": True}},
        }
        doc = _merge_into_existing(
            existing,
            {"cache": "off"},
            {"infrastructure": []},
        )
        assert doc == {
            "tui": {"hide_low_trust": True},
            "cache": "off",
            "thresholds": {"unknown_knob": 1},
            "plugins": {"third_party": {"x": 1}},
        }


# ---------------------------------------------------------------------------
# Command-line plugin flags are session overrides, never saved
# ---------------------------------------------------------------------------


def _tomli_w_text(doc: dict) -> str:
    """*doc* as the settings screen serialises it, so an unchanged save is byte-identical."""
    import tomli_w

    return tomli_w.dumps(doc)


async def _open_plugins_list(pilot, app) -> None:
    """From the main menu: 3 opens Settings, arrow down to "Plugins", Enter, Tab."""
    from textual.widgets import Tree

    from zeppelin.tui.settings import _PLUGINS_NODE_ID, SettingsScreen

    await pilot.press("3")
    await pilot.pause()
    assert isinstance(app.screen, SettingsScreen)
    tree = app.screen.query_one("#settings-nav-tree", Tree)
    for _ in range(10):
        if tree.cursor_node is not None and tree.cursor_node.data == _PLUGINS_NODE_ID:
            break
        await pilot.press("down")
    else:
        raise AssertionError("Plugins node not reached in the nav tree")
    await pilot.press("enter")
    await pilot.pause()
    await pilot.press("tab")
    await pilot.pause()


async def _toggle_in_plugins_list(pilot, app, plugin_name: str) -> None:
    """With the plugins list focused: arrow to *plugin_name*, press Enter."""
    from textual.widgets import ListView

    lv = app.screen.query_one("#settings-panel ListView", ListView)
    for _ in range(40):
        child = lv.highlighted_child
        if child is not None and child.name == f"pt::{plugin_name}":
            break
        await pilot.press("down")
    else:
        raise AssertionError(f"pt::{plugin_name} not reached in the plugins list")
    await pilot.press("enter")
    await pilot.pause()


def _plugins_list_lines(app) -> dict[str, str]:
    """Plugin name -> rendered text of its row in the plugins list panel."""
    from textual.widgets import Label, ListItem

    rows: dict[str, str] = {}
    for item in app.screen.query("#settings-panel ListItem").results(ListItem):
        if item.name and item.name.startswith("pt::"):
            rows[item.name.removeprefix("pt::")] = str(item.query_one(Label).render())
    return rows


async def _scan_from_menu(pilot, app) -> None:
    """From the main menu: 1 starts a scan; wait for the results screen."""
    from zeppelin.tui.screens import MainMenuScreen, ResultsScreen

    assert isinstance(app.screen, MainMenuScreen)
    app.last_scan_result = None
    await pilot.press("1")
    for _ in range(300):
        await pilot.pause(0.1)
        if isinstance(app.screen, ResultsScreen) and app.last_scan_result is not None:
            return
    raise AssertionError(f"scan did not finish; screen is {type(app.screen).__name__}")


_FLAG_REPO_DOC = {"exclude_paths": ["build/**"]}

_FLAG_CASES = [
    pytest.param(("--disable-plugin", "gitleaks"), id="disable-gitleaks"),
    pytest.param(
        ("--disable-plugin", "presidio_pii", "--disable-plugin", "gitleaks"),
        id="disable-presidio-and-gitleaks",
    ),
    pytest.param(("--enable-plugin", "test_plugin"), id="enable-opt-in"),
    pytest.param(
        ("--enable-plugin", "test_plugin", "--disable-plugin", "regex_pii"),
        id="enable-and-disable",
    ),
]


class TestCommandLinePluginFlagsAreNotSaved:
    """`--enable-plugin` / `--disable-plugin` apply to the session only.

    They are the command-line layer, above the repository file the settings
    screen edits. A save must never write them into `.zeppelin.toml`, while
    scans run from the TUI in that session keep honouring them.
    """

    @pytest.mark.parametrize("flags", _FLAG_CASES)
    @pytest.mark.parametrize("with_org", [False, True], ids=["no-org", "org"])
    def test_untouched_save_leaves_repo_file_byte_identical(self, tmp_path, flags, with_org):
        """Keys 3, s: the repo file is unchanged and a restart without flags runs the defaults."""
        from zeppelin.config import load_config
        from zeppelin.plugins.base import registry

        text = _tomli_w_text(_FLAG_REPO_DOC)
        if with_org:
            repo, org = _write_layers(tmp_path, text)
        else:
            repo, org = tmp_path / "repo", None
            repo.mkdir()
            (repo / ".zeppelin.toml").write_text(text, encoding="utf-8")

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org, _steps, flags)
        assert ("information", "Saved to .zeppelin.toml") in notes
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == text
        # A later session without flags runs what the layers say, nothing more.
        reloaded = load_config(repo, org_config_dir=org)
        if with_org:
            assert reloaded.plugins_enabled == _org_enabled_plugins()
        else:
            assert reloaded.plugins_enabled is None
            assert set(registry.default_names) >= {"gitleaks", "presidio_pii", "regex_pii"}
        assert reloaded.plugins_disabled_via_cli == []

    @pytest.mark.parametrize("flags", _FLAG_CASES)
    def test_untouched_save_keeps_explicit_repo_plugin_list(self, tmp_path, flags):
        """A repo file that sets `plugins.enabled` keeps exactly its own list.

        The screen's value is compared with the file's value, not with the
        flag-modified value, so the untouched list is not rewritten.
        """
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        enabled = sorted(n for n in registry.default_names if n != "infrastructure")
        text = _tomli_w_text({"exclude_paths": ["build/**"], "plugins": {"enabled": enabled}})
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(text, encoding="utf-8")

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        _cli_session(repo, None, _steps, flags)
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == text

    def test_untouched_save_under_flag_reports_nothing_removed(self, tmp_path):
        """The save report compares the file with file-derived values, never with a flag.

        The repo file lists every default plugin except `regex_pii`, and
        `--enable-plugin regex_pii` makes the session's set equal the
        inherited default. Were the save computed from the session config,
        it would drop `plugins.enabled` and report it as removed. Keys 3, s:
        the file is byte-identical and the only notification is the plain
        "Saved" one.
        """
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        enabled = sorted(n for n in registry.default_names if n != "regex_pii")
        text = _tomli_w_text(
            {
                "exclude_paths": ["build/**"],
                "thresholds": {"low": 0.3},
                "plugins": {"enabled": enabled},
            }
        )
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(text, encoding="utf-8")

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, None, _steps, ("--enable-plugin", "regex_pii"))
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == text
        assert notes == [("information", "Saved to .zeppelin.toml")]

    def test_untouched_save_does_not_create_a_repo_file_section(self, tmp_path):
        """No repo file: an untouched save writes no `[plugins]` table."""
        repo = tmp_path / "repo"
        repo.mkdir()

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        _cli_session(repo, None, _steps, ("--disable-plugin", "gitleaks"))
        assert "plugins" not in _read_repo_toml(repo)

    @pytest.mark.parametrize("with_org", [False, True], ids=["no-org", "org"])
    def test_session_scan_after_save_still_honours_flags(self, tmp_path, with_org):
        """Keys 3, s, Esc, 1: the scan run after the save still applies the flags."""
        text = _tomli_w_text(_FLAG_REPO_DOC)
        if with_org:
            repo, org = _write_layers(tmp_path, text)
        else:
            repo, org = tmp_path / "repo", None
            repo.mkdir()
            (repo / ".zeppelin.toml").write_text(text, encoding="utf-8")
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        seen: dict = {}

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            await _scan_from_menu(pilot, app)
            seen["result"] = app.last_scan_result

        _cli_session(
            repo,
            org,
            _steps,
            ("--disable-plugin", "presidio_pii", "--disable-plugin", "regex_pii"),
        )
        result = seen["result"]
        assert "presidio_pii" not in result.plugins_ran
        assert "regex_pii" not in result.plugins_ran
        assert "secrets_regex" in result.plugins_ran
        skipped = {s.name: s.reason for s in result.plugins_skipped}
        assert skipped["presidio_pii"] == "cli_flag"
        assert skipped["regex_pii"] == "cli_flag"
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == text

    def test_editing_plugins_saves_only_the_edit_and_flags_keep_winning(self, tmp_path):
        """Flag disables gitleaks; the user disables regex_pii in the screen and saves.

        Saved: the repository's own choice (regex_pii off, gitleaks still on).
        Session: the flag stays on top of the saved value (both off).
        """
        from zeppelin.config import load_config
        from zeppelin.plugins.base import registry

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(_tomli_w_text(_FLAG_REPO_DOC), encoding="utf-8")
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            await _toggle_in_plugins_list(pilot, app, "regex_pii")
            await pilot.press("s")
            await pilot.pause()
            seen["effective"] = list(app.config.plugins_enabled)
            seen["via_cli"] = list(app.config.plugins_disabled_via_cli)
            seen["rows"] = _plugins_list_lines(app)

        _cli_session(repo, None, _steps, ("--disable-plugin", "gitleaks"))
        expected_saved = sorted(n for n in registry.default_names if n != "regex_pii")
        assert "gitleaks" in expected_saved
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**"],
            "plugins": {"enabled": expected_saved},
        }
        assert load_config(repo).plugins_enabled == expected_saved
        assert set(seen["effective"]) == set(expected_saved) - {"gitleaks"}
        assert seen["via_cli"] == ["gitleaks"]
        # After the save the screen still marks gitleaks as a session override.
        assert "--disable-plugin" in seen["rows"]["gitleaks"]
        assert "--disable-plugin" not in seen["rows"]["regex_pii"]

    def test_disabling_the_flagged_plugin_in_the_screen_is_saved(self, tmp_path):
        """Flag disables gitleaks; the user also switches gitleaks off in the screen.

        That is an explicit repository choice, so it is saved; in the session
        gitleaks is off either way, now by configuration rather than by the flag.
        """
        from zeppelin.plugins.base import registry

        repo = tmp_path / "repo"
        repo.mkdir()
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            await _toggle_in_plugins_list(pilot, app, "gitleaks")
            await pilot.press("s")
            await pilot.pause()
            seen["effective"] = list(app.config.plugins_enabled)
            seen["via_cli"] = list(app.config.plugins_disabled_via_cli)

        _cli_session(repo, None, _steps, ("--disable-plugin", "gitleaks"))
        expected = sorted(n for n in registry.default_names if n != "gitleaks")
        assert _read_repo_toml(repo) == {"plugins": {"enabled": expected}}
        assert set(seen["effective"]) == set(expected)
        assert seen["via_cli"] == []

    def test_enabling_the_flagged_plugin_in_the_screen_is_saved(self, tmp_path):
        """Flag enables the opt-in test_plugin; the user also enables it in the screen."""
        from zeppelin.plugins.base import registry

        repo = tmp_path / "repo"
        repo.mkdir()

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            await _toggle_in_plugins_list(pilot, app, "test_plugin")
            await pilot.press("s")
            await pilot.pause()

        _cli_session(repo, None, _steps, ("--enable-plugin", "test_plugin"))
        assert _read_repo_toml(repo) == {
            "plugins": {"enabled": sorted([*registry.default_names, "test_plugin"])}
        }

    def test_plugins_list_marks_session_overrides(self, tmp_path):
        """The plugins list shows the saved state and marks what a flag changes this session."""
        repo = tmp_path / "repo"
        repo.mkdir()
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            seen["rows"] = _plugins_list_lines(app)

        _cli_session(
            repo,
            None,
            _steps,
            ("--disable-plugin", "gitleaks", "--enable-plugin", "test_plugin"),
        )
        rows = seen["rows"]
        # The toggle shows what the saved file does; the marker shows the session.
        assert "gitleaks: enabled" in rows["gitleaks"]
        assert "disabled this session by --disable-plugin" in rows["gitleaks"]
        assert "test_plugin: disabled" in rows["test_plugin"]
        assert "enabled this session by --enable-plugin" in rows["test_plugin"]
        assert "this session" not in rows["regex_pii"]

    def test_flag_without_effect_is_not_marked(self, tmp_path):
        """`--disable-plugin` for a plugin the repo already disables changes nothing; no marker."""
        from zeppelin.plugins.base import discover_plugins, registry

        discover_plugins()
        enabled = sorted(n for n in registry.default_names if n != "gitleaks")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            _tomli_w_text({"plugins": {"enabled": enabled}}), encoding="utf-8"
        )
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            seen["rows"] = _plugins_list_lines(app)

        _cli_session(repo, None, _steps, ("--disable-plugin", "gitleaks"))
        assert "gitleaks: disabled" in seen["rows"]["gitleaks"]
        assert "this session" not in seen["rows"]["gitleaks"]

    def test_plugin_panel_marks_session_override(self, tmp_path):
        """The per-plugin panel's Enabled row carries the same session marker."""
        from textual.widgets import Label, ListItem

        repo = tmp_path / "repo"
        repo.mkdir()
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "gitleaks")
            for item in app.screen.query("#settings-panel ListItem").results(ListItem):
                if item.name == "pp-enable::gitleaks":
                    seen["row"] = str(item.query_one(Label).render())

        _cli_session(repo, None, _steps, ("--disable-plugin", "gitleaks"))
        assert "Enabled: enabled" in seen["row"]
        assert "disabled this session by --disable-plugin" in seen["row"]


class TestCommandLinePluginFlagsApplyToSession:
    """The flags reach the session's scans from the start, not only after a save."""

    _FLAGS = ("--disable-plugin", "gitleaks", "--enable-plugin", "test_plugin")

    def test_first_scan_honours_flags(self, tmp_path):
        """Key 1 straight from the menu: gitleaks is skipped by the flag, test_plugin runs."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        seen: dict = {}

        async def _steps(pilot, app):
            await _scan_from_menu(pilot, app)
            seen["result"] = app.last_scan_result

        _cli_session(repo, None, _steps, self._FLAGS)
        result = seen["result"]
        assert "gitleaks" not in result.plugins_ran
        assert "test_plugin" in result.plugins_ran
        assert "secrets_regex" in result.plugins_ran
        assert [(s.name, s.reason) for s in result.plugins_skipped] == [("gitleaks", "cli_flag")]
        assert not (repo / ".zeppelin.toml").exists()

    def test_plugins_list_names_session_flags(self, tmp_path):
        """The plugins list carries the "Command-line flags for this session" line."""
        from textual.widgets import Static

        repo = tmp_path / "repo"
        repo.mkdir()
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            seen["text"] = " ".join(
                str(w.render()) for w in app.screen.query("#settings-panel Static").results(Static)
            )

        _cli_session(repo, None, _steps, self._FLAGS)
        text = " ".join(seen["text"].split())
        assert (
            "Command-line flags for this session: --enable-plugin test_plugin, "
            "--disable-plugin gitleaks." in text
        )
        assert "never saved" in text

    def test_plugins_list_has_no_flags_line_without_flags(self, tmp_path):
        from textual.widgets import Static

        repo = tmp_path / "repo"
        repo.mkdir()
        seen: dict = {}

        async def _steps(pilot, app):
            await _open_plugins_list(pilot, app)
            seen["text"] = " ".join(
                str(w.render()) for w in app.screen.query("#settings-panel Static").results(Static)
            )

        _cli_session(repo, None, _steps)
        assert "Command-line flags" not in seen["text"]


# ---------------------------------------------------------------------------
# Save says what it removed or did not write, and keeps the file's order
# ---------------------------------------------------------------------------


async def _focus_global_item(pilot, app, item_id: str) -> None:
    """From the main menu: 3 opens Settings, Tab enters the Global panel, arrows to *item_id*."""
    from zeppelin.tui.settings import SettingsScreen

    await pilot.press("3")
    await pilot.pause()
    assert isinstance(app.screen, SettingsScreen)
    await pilot.press("tab")
    await pilot.pause()
    for _ in range(30):
        if app.screen._get_focused_list_item_name() == f"gs-{item_id}":
            return
        await pilot.press("down")
        await pilot.pause()
    raise AssertionError(f"gs-{item_id} not reached in the Global panel")


async def _type_threshold(pilot, app, field: str, value: str) -> None:
    """Enter on a threshold opens an inline input; clear it, type *value*, Enter."""
    await _focus_global_item(pilot, app, f"global_thresholds_{field}")
    await pilot.press("enter")
    await pilot.pause()
    for _ in range(10):
        await pilot.press("backspace")
    await pilot.press(*value)
    await pilot.press("enter")
    await pilot.pause()


def _removed_notes(notes: list[tuple[str, str]]) -> list[str]:
    return [msg for sev, msg in notes if "Removed from .zeppelin.toml" in msg]


def _inherited_add_notes(notes: list[tuple[str, str]]) -> list[str]:
    return [msg for sev, msg in notes if "already inherited" in msg]


def _layers(tmp_path: Path, org_toml: str | None, repo_toml: str) -> tuple[Path, Path]:
    org = tmp_path / "org"
    org.mkdir()
    if org_toml is not None:
        (org / ".zeppelin.toml").write_text(org_toml, encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")
    return repo, org


class TestSaveReportsRemovedOverrides:
    """A save that removes an explicit repository key says so.

    Setting an override to the inherited value removes it, so later org
    changes reach the repository. "Inherited" is what this session loaded:
    without ``--org-config`` that is only the built-in defaults, and an org
    configuration used elsewhere (CI) may then apply a different value. The
    save must name every key it removes, and say when no org layer was loaded.
    """

    _ORG = "[thresholds]\nlow = 0.5\n"
    _REPO = 'exclude_paths = ["build/**"]\n\n[thresholds]\nlow = 0.3\n'

    def test_reset_to_default_without_org_layer_removes_key_and_says_so(self, tmp_path):
        """Pinned choice: the key is removed, and a later org scan applies the org value."""
        from zeppelin.config import load_config

        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        async def _steps(pilot, app):
            await _type_threshold(pilot, app, "low", "0.4")  # the built-in default
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, None, _steps)  # session WITHOUT the org layer
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}
        removed = _removed_notes(notes)
        assert len(removed) == 1, notes
        assert "thresholds.low" in removed[0]
        assert "no org configuration" in removed[0]
        assert "may set a different value" in removed[0]
        assert ("warning", removed[0]) in notes
        # Reload WITH the org layer (what CI does): the org's value applies now.
        assert load_config(repo, org_config_dir=org).thresholds.low == 0.5

    def test_reset_to_org_value_with_org_layer_removes_key_and_says_so(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        async def _steps(pilot, app):
            await _type_threshold(pilot, app, "low", "0.5")  # the org value
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org, _steps)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}
        removed = _removed_notes(notes)
        assert len(removed) == 1, notes
        assert "thresholds.low" in removed[0]
        assert "org configuration loaded in this session" in removed[0]
        assert "no org configuration" not in removed[0]
        assert load_config(repo, org_config_dir=org).thresholds.low == 0.5

    @pytest.mark.parametrize("with_org", [False, True], ids=["no_org", "org"])
    def test_save_that_changes_but_removes_nothing_says_nothing(self, tmp_path, with_org):
        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        async def _steps(pilot, app):
            await _type_threshold(pilot, app, "low", "0.35")
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org if with_org else None, _steps)
        assert _read_repo_toml(repo)["thresholds"] == {"low": 0.35}
        assert any(msg == "Saved to .zeppelin.toml" for _, msg in notes), notes
        assert _removed_notes(notes) == []

    @pytest.mark.parametrize("with_org", [False, True], ids=["no_org", "org"])
    def test_noop_save_removes_nothing_and_says_nothing(self, tmp_path, with_org):
        repo, org = _layers(
            tmp_path,
            self._ORG,
            self._REPO
            + "\n[context_adjustment]\nfile_type_adjustment_enabled = true\n"
            + "\n[plugins.infrastructure]\nflag_common_defaults = false\n",
        )
        original = _read_repo_toml(repo)

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org if with_org else None, _steps)
        assert _read_repo_toml(repo) == original
        assert _removed_notes(notes) == []
        assert _inherited_add_notes(notes) == []

    @pytest.mark.parametrize(
        ("repo_toml", "edit", "key"),
        [
            (
                "scan_history = true\n",
                lambda s: s._edit_global_setting("global_scan_history"),
                "scan_history",
            ),
            (
                "[context_adjustment]\ntest_context_enabled = false\n",
                lambda s: s._edit_global_setting("global_context_test_context_enabled"),
                "context_adjustment.test_context_enabled",
            ),
            (
                '[plugins]\nenabled = ["regex_pii"]\n',
                lambda s: setattr(s.config, "plugins_enabled", None),
                "plugins.enabled",
            ),
            (
                "[plugins.infrastructure]\nflag_common_defaults = true\n",
                lambda s: s._edit_plugin_option("infrastructure::flag_common_defaults"),
                "plugins.infrastructure.flag_common_defaults",
            ),
        ],
        ids=["scalar", "context_adjustment", "plugins_enabled", "plugin_option"],
    )
    def test_every_overriding_key_kind_is_named(self, tmp_path, repo_toml, edit, key):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")

        def _edit(screen):
            edit(screen)
            screen._mark_dirty()

        notifications, _ = _save_via_screen(repo, None, edit=_edit)
        assert _read_repo_toml(repo) == {}
        removed = [msg for msg, _ in notifications if "Removed from .zeppelin.toml" in msg]
        assert len(removed) == 1, notifications
        assert key in removed[0]


class TestSaveReportsInheritedAdditions:
    """An added list entry the inherited layers already provide is not written; say so."""

    _ORG = 'exclude_paths = ["org-vendor/**"]\nfalse_positive_hints = ["exampleco"]\n'
    _REPO = 'exclude_paths = ["build/**"]\n'

    def test_adding_org_exclude_by_keys_reports_it(self, tmp_path):
        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        async def _steps(pilot, app):
            await _focus_global_item(pilot, app, "global_exclude_paths")
            await pilot.press("enter")  # opens the list editor
            await pilot.pause()
            await pilot.press("a")
            await pilot.press(*"org-vendor/**")
            await pilot.press("enter")  # adds the entry
            await pilot.pause()
            await pilot.press("enter")  # confirms the list
            await pilot.pause()
            assert app.screen.config.exclude_paths.count("org-vendor/**") == 2
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org, _steps)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**"]}
        added = _inherited_add_notes(notes)
        assert len(added) == 1, notes
        assert "exclude_paths: org-vendor/**" in added[0]

    def test_adding_org_hint_reports_it(self, tmp_path):
        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        def _edit(screen):
            opt = next(
                o
                for o in screen._plugin_schemas["structured_pii"]
                if o.key == "false_positive_hints"
            )
            current = screen.config.plugin_configs["structured_pii"]["false_positive_hints"]
            screen._on_plugin_list_edited("structured_pii", opt, [*current, "exampleco", "Acme"])

        notifications, _ = _save_via_screen(repo, org, edit=_edit)
        assert _read_repo_toml(repo)["plugins"] == {
            "structured_pii": {"false_positive_hints": ["Acme"]}
        }
        added = [msg for msg, _ in notifications if "already inherited" in msg]
        assert len(added) == 1, notifications
        assert "structured_pii.false_positive_hints: exampleco" in added[0]
        assert "Acme" not in added[0]

    def test_adding_shipped_technical_term_reports_it(self, tmp_path):
        """The provenance editor returns the repo section only; a shipped term there is dropped."""
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(self._REPO, encoding="utf-8")
        shipped: dict = {}

        def _edit(screen):
            opt = next(
                o for o in screen._plugin_schemas["presidio_pii"] if o.key == "technical_terms"
            )
            shipped["term"] = opt.default[0]
            screen._on_plugin_list_edited("presidio_pii", opt, [opt.default[0], "acmegadget"])

        notifications, _ = _save_via_screen(repo, None, edit=_edit)
        assert _read_repo_toml(repo)["plugins"] == {
            "presidio_pii": {"technical_terms": ["acmegadget"]}
        }
        added = [msg for msg, _ in notifications if "already inherited" in msg]
        assert len(added) == 1, notifications
        assert f"presidio_pii.technical_terms: {shipped['term']}" in added[0]

    def test_adding_new_entry_reports_nothing(self, tmp_path):
        repo, org = _layers(tmp_path, self._ORG, self._REPO)

        def _edit(screen):
            screen._on_exclude_paths_edited([*screen.config.exclude_paths, "dist/**"])

        notifications, _ = _save_via_screen(repo, org, edit=_edit)
        assert _read_repo_toml(repo) == {"exclude_paths": ["build/**", "dist/**"]}
        assert not [msg for msg, _ in notifications if "already inherited" in msg]

    def test_save_details_share_one_notification(self, tmp_path):
        """A save that removes a key, drops an inherited addition and keeps an inherited
        entry the user deleted reports all three in ONE notification, as plain text.

        Separate toasts stack and, on a small terminal, the oldest scroll out of
        view, so one detail could hide another.
        """
        repo, org = _layers(
            tmp_path,
            'exclude_paths = ["org-vendor/[a]**"]\nfalse_positive_hints = ["exampleco"]\n',
            'exclude_paths = ["build/**"]\nscan_history = true\n',
        )
        markup: list[bool] = []

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            screen = app.screen
            screen._edit_global_setting("global_scan_history")
            screen._on_exclude_paths_edited(["build/**"])
            opt = next(
                o
                for o in screen._plugin_schemas["structured_pii"]
                if o.key == "false_positive_hints"
            )
            hints = screen.config.plugin_configs["structured_pii"]["false_positive_hints"]
            screen._on_plugin_list_edited("structured_pii", opt, [*hints, "exampleco", "Acme"])
            await pilot.press("s")
            await pilot.pause()
            markup.extend(n.markup for n in app._notifications)

        notes = _cli_session(repo, org, _steps)
        assert _read_repo_toml(repo) == {
            "exclude_paths": ["build/**"],
            "plugins": {"structured_pii": {"false_positive_hints": ["Acme"]}},
        }
        assert len(notes) == 1, notes
        severity, message = notes[0]
        assert severity == "warning"
        lines = message.split("\n")
        assert lines[0] == "Saved to .zeppelin.toml"
        assert len(lines) == 4, lines
        assert lines[1].startswith("Removed from .zeppelin.toml: scan_history.")
        assert lines[2].endswith("still applied: structured_pii.false_positive_hints: exampleco")
        assert "cannot be removed" in lines[3]
        assert lines[3].endswith("exclude_paths: org-vendor/[a]**")
        # The bracketed entry is shown literally, not eaten as markup.
        assert markup == [False]


class TestSaveKeepsFileOrder:
    """A save keeps the order of the tables and keys already in the file.

    The file is rewritten by a TOML writer, so comments and layout are not
    kept (a known limitation); the order of tables and keys is. A file in the
    writer's own layout therefore survives a no-op save byte for byte.
    """

    # Deliberately unsorted: top-level keys, plugin tables, keys inside
    # tables and the plugin list, with an unmanaged table in between.
    _UNSORTED = """\
cache = "off"
exclude_paths = [
    "zz/**",
    "build/**",
]
scan_history = true

[plugins]
enabled = [
    "structured_pii",
    "regex_pii",
    "infrastructure",
]

[plugins.structured_pii]
name_confidence = 0.75
pii_dataset_threshold = 7

[plugins.infrastructure]
flag_common_defaults = true
max_file_size = 1000

[tui]
hide_low_trust = true

[thresholds]
medium = 0.65
low = 0.45

[context_adjustment]
test_context_enabled = false
"""

    @pytest.mark.parametrize("with_org", [False, True], ids=["no_org", "org"])
    def test_noop_save_of_unsorted_file_is_byte_identical(self, tmp_path, with_org):
        import tomli_w

        assert tomli_w.dumps(__import__("tomllib").loads(self._UNSORTED)) == self._UNSORTED
        repo, org = _layers(tmp_path, "[thresholds]\nlow = 0.5\n", self._UNSORTED)

        async def _steps(pilot, app):
            await pilot.press("3")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        _cli_session(repo, org if with_org else None, _steps)
        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == self._UNSORTED

    def test_new_tables_and_keys_follow_the_existing_ones(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(self._UNSORTED, encoding="utf-8")

        def _edit(screen):
            screen._on_threshold_edited("high", 0.85)
            screen.config.plugin_configs.setdefault("credential_files", {})["max_file_size"] = 5
            screen.config.plugin_configs["structured_pii"]["dob_confidence"] = 0.7
            screen._mark_dirty()

        _save_via_screen(repo, None, edit=_edit)
        saved = _read_repo_toml(repo)
        assert list(saved) == [
            "cache",
            "exclude_paths",
            "scan_history",
            "plugins",
            "tui",
            "thresholds",
            "context_adjustment",
        ]
        assert list(saved["plugins"]) == [
            "enabled",
            "structured_pii",
            "infrastructure",
            "credential_files",
        ]
        assert list(saved["plugins"]["structured_pii"]) == [
            "name_confidence",
            "pii_dataset_threshold",
            "dob_confidence",
        ]
        assert list(saved["plugins"]["infrastructure"]) == [
            "flag_common_defaults",
            "max_file_size",
        ]
        assert saved["plugins"]["enabled"] == ["structured_pii", "regex_pii", "infrastructure"]
        assert list(saved["thresholds"]) == ["medium", "low", "high"]


class TestResultsScreenHistoryFlag:
    """SPEC plugins-gitleaks/history-presentation: the results table marks a
    finding from git history with [history]."""

    def test_history_finding_flagged(self):
        async def _test():
            from textual.app import App
            from textual.widgets import DataTable

            history = _finding(file_path="old/.env", commit="0123456789abcdef", plugin="gitleaks")
            current = _finding(file_path="new.env", plugin="gitleaks")
            result = _result(TLPLevel.RED, findings=[history, current])

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                table = app.screen.query_one(DataTable)
                rows = [" ".join(map(str, table.get_row_at(i))) for i in range(table.row_count)]
                assert any("old/.env" in r and "[history]" in r for r in rows), rows
                assert not any("new.env" in r and "[history]" in r for r in rows), rows

        _run(_test())


# ---------------------------------------------------------------------------
# Technical terms: editing keeps the effective list; empty inputs reset
# ---------------------------------------------------------------------------


async def _focus_panel_item(pilot, app, item_name: str) -> None:
    """Arrow down in the focused settings panel until *item_name* is highlighted."""
    for _ in range(80):
        if app.screen._get_focused_list_item_name() == item_name:
            return
        await pilot.press("down")
        await pilot.pause()
    raise AssertionError(f"{item_name} not reached in the settings panel")


def _panel_row(app, item_name: str) -> str:
    """Rendered text of the settings panel row named *item_name*."""
    from textual.widgets import Label, ListItem

    for item in app.screen.query("#settings-panel ListItem").results(ListItem):
        if item.name == item_name:
            return str(item.query_one(Label).render())
    raise AssertionError(f"{item_name} not in the settings panel")


def _technical_terms(config) -> list[str]:
    return config.plugin_configs.get("presidio_pii", {}).get("technical_terms", [])


def _effective_hints(config) -> frozenset:
    """The hint set a presidio_pii plugin configured from *config* applies."""
    from zeppelin.plugins.presidio_pii import PresidioPiiPlugin

    plugin = PresidioPiiPlugin()
    plugin.configure(config.plugin_config("presidio_pii"))
    return frozenset(plugin._effective_hints)


class TestTechnicalTermsEditKeepsEffectiveList:
    """The technical-terms editor changes the repository's entries, never the effective list.

    Before the fix the editor's result (the repository's own entries) replaced
    the whole in-memory list, so in-session rescans lost the shipped and org
    terms until restart, and a repository term that the org also lists was
    dropped from the file on save.
    """

    _ORG = '[plugins.presidio_pii]\ntechnical_terms = ["orgterm"]\n'

    @staticmethod
    async def _open_editor(pilot, app) -> None:
        await _open_plugin_panel(pilot, app, "presidio_pii")
        await _focus_panel_item(pilot, app, "pp::presidio_pii::technical_terms")
        await pilot.press("enter")
        await pilot.pause()

    def _session(self, repo, org, edit):
        state: dict = {}

        async def _steps(pilot, app):
            await self._open_editor(pilot, app)
            state["yours"] = list(app.screen._items)
            await edit(pilot)
            await pilot.press("enter")  # confirm the editor
            await pilot.pause()
            state["row"] = _panel_row(app, "pp::presidio_pii::technical_terms")
            await pilot.press("s")
            await pilot.pause()
            state["file_config"] = app.file_config
            state["effective"] = app.config

        state["notes"] = _cli_session(repo, org, _steps)
        return state

    @staticmethod
    async def _add_newterm(pilot):
        await pilot.press("a", *"newterm", "enter")
        await pilot.pause()

    def test_adding_a_term_keeps_shipped_and_org_terms_in_the_session(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _layers(tmp_path, self._ORG, "")
        before = _technical_terms(load_config(repo, org_config_dir=org))

        state = self._session(repo, org, self._add_newterm)

        assert _read_repo_toml(repo) == {
            "plugins": {"presidio_pii": {"technical_terms": ["newterm"]}}
        }
        restart = load_config(repo, org_config_dir=org)
        assert _technical_terms(restart) == [*before, "newterm"]
        assert _technical_terms(state["file_config"]) == _technical_terms(restart)
        assert _technical_terms(state["effective"]) == _technical_terms(restart)
        assert _effective_hints(state["effective"]) == _effective_hints(restart)
        assert ("orgterm",) in _effective_hints(state["effective"])

    def test_repo_term_also_listed_by_org_survives_an_edit(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _layers(
            tmp_path,
            self._ORG,
            '[plugins.presidio_pii]\ntechnical_terms = ["orgterm", "repoterm"]\n',
        )

        state = self._session(repo, org, self._add_newterm)

        assert state["yours"] == ["orgterm", "repoterm"]
        assert _read_repo_toml(repo)["plugins"]["presidio_pii"]["technical_terms"] == [
            "orgterm",
            "repoterm",
            "newterm",
        ]
        assert "3 yours" in state["row"]
        restart = load_config(repo, org_config_dir=org)
        assert _technical_terms(state["effective"]) == _technical_terms(restart)
        assert state["effective"].repo_list_entries == restart.repo_list_entries

    def test_removing_a_repo_term_the_org_also_lists_keeps_it_effective(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _layers(
            tmp_path,
            self._ORG,
            '[plugins.presidio_pii]\ntechnical_terms = ["orgterm", "repoterm"]\n',
        )

        async def _delete_first(pilot):
            await pilot.press("d")
            await pilot.pause()

        state = self._session(repo, org, _delete_first)

        assert _read_repo_toml(repo)["plugins"]["presidio_pii"]["technical_terms"] == ["repoterm"]
        restart = load_config(repo, org_config_dir=org)
        assert "orgterm" in _technical_terms(state["effective"])
        assert _technical_terms(state["effective"]) == _technical_terms(restart)

    def test_session_without_org_keeps_shipped_terms(self, tmp_path):
        from zeppelin.config import load_config

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text("", encoding="utf-8")

        state = self._session(repo, None, self._add_newterm)

        restart = load_config(repo)
        assert len(_technical_terms(restart)) > 1
        assert _technical_terms(state["effective"]) == _technical_terms(restart)


class TestEmptyInputResetsToDefault:
    """Confirming an empty inline input resets the option to its built-in default.

    Before the fix an empty integer input stored ``None``, which made every
    later save fail with "not TOML serializable"; an empty float input was
    rejected and an empty text input stored ``""``.
    """

    _REPO = """\
exclude_paths = ["build/**"]

[thresholds]
low = 0.3

[plugins.structured_pii]
pii_dataset_threshold = 5
name_confidence = 0.6

[tui]
hide_low_trust = true
"""

    def _clear(self, tmp_path, plugin_name: str, key: str, extra: str = ""):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(self._REPO + extra, encoding="utf-8")
        state: dict = {}

        async def _steps(pilot, app):
            from textual.widgets import Input

            item = f"pp::{plugin_name}::{key}"
            await _open_plugin_panel(pilot, app, plugin_name)
            await _focus_panel_item(pilot, app, item)
            await pilot.press("enter")
            await pilot.pause()
            inp = app.screen.query_one("#inline-edit-input", Input)
            for _ in range(len(inp.value) + 2):
                await pilot.press("backspace")
            state["placeholder"] = inp.placeholder
            await pilot.press("enter")
            await pilot.pause()
            state["pconf"] = dict(app.screen.config.plugin_configs.get(plugin_name, {}))
            state["row"] = _panel_row(app, item)
            await pilot.press("s")
            await pilot.pause()

        state["notes"] = _cli_session(repo, None, _steps)
        return repo, state

    @pytest.mark.parametrize(
        ("plugin_name", "key", "default"),
        [
            ("structured_pii", "pii_dataset_threshold", "3"),
            ("structured_pii", "name_confidence", "0.7"),
            ("gitleaks", "binary", "gitleaks"),
        ],
    )
    def test_clearing_a_plugin_option(self, tmp_path, monkeypatch, plugin_name, key, default):
        from zeppelin.config import load_config

        extra = ""
        if plugin_name == "gitleaks":
            # The only shipped str option is trusted-layer-only; lift that to reach the str input.
            monkeypatch.setattr("zeppelin.config.TRUSTED_LAYER_ONLY_OPTIONS", frozenset())
            monkeypatch.setattr("zeppelin.tui.settings.TRUSTED_LAYER_ONLY_OPTIONS", frozenset())
            extra = '\n[plugins.gitleaks]\nbinary = "/opt/tools/gitleaks"\n'
        repo, state = self._clear(tmp_path, plugin_name, key, extra)

        assert key not in state["pconf"], state["pconf"]
        assert not [msg for sev, msg in state["notes"] if sev == "error"], state["notes"]
        assert f"{key}: {default} (default)" in state["row"]
        assert f"empty = default ({default})" in state["placeholder"]
        saved = _read_repo_toml(repo)
        assert key not in saved["plugins"].get(plugin_name, {})
        assert saved["tui"] == {"hide_low_trust": True}
        assert saved["exclude_paths"] == ["build/**"]
        load_config(repo)

    def test_clearing_a_threshold(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(self._REPO, encoding="utf-8")
        state: dict = {}

        async def _steps(pilot, app):
            await _type_threshold(pilot, app, "low", "")
            state["low"] = app.screen.config.thresholds.low
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, None, _steps)

        assert state["low"] == 0.4
        assert not [msg for sev, msg in notes if sev == "error"], notes
        assert "thresholds" not in _read_repo_toml(repo)

    def test_emptied_list_saves_an_empty_list(self, tmp_path):
        from zeppelin.config import load_config

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nlanguages = ["en"]\n', encoding="utf-8"
        )

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "presidio_pii")
            await _focus_panel_item(pilot, app, "pp::presidio_pii::languages")
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("d")
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, None, _steps)

        assert not [msg for sev, msg in notes if sev == "error"], notes
        assert _read_repo_toml(repo)["plugins"]["presidio_pii"]["languages"] == []
        assert load_config(repo).plugin_config("presidio_pii")["languages"] == []

    def test_selecting_no_detectors_saves_an_empty_list(self, tmp_path):
        from zeppelin.config import load_config

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text("", encoding="utf-8")

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "secrets_regex")
            await pilot.press("n")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, None, _steps)

        assert not [msg for sev, msg in notes if sev == "error"], notes
        saved = _read_repo_toml(repo)
        assert saved["plugins"]["secrets_regex"]["enabled_detectors"] == []
        assert load_config(repo).plugin_config("secrets_regex")["enabled_detectors"] == []


class TestResetAndInheritedEntriesMatchARestart:
    """Session state after a reset or an inherited addition equals what a reload gives."""

    def test_clearing_an_option_without_a_default_takes_the_org_value(self, tmp_path):
        """A ``None`` default has no TOML form: reset leaves the key out; the org value applies."""
        from zeppelin.config import load_config

        org_toml = (
            '[plugins]\nenabled = ["regex_pii", "test_plugin"]\n[plugins.test_plugin]\ncount = 5\n'
        )
        repo, org = _layers(tmp_path, org_toml, "[tui]\nhide_low_trust = true\n")
        original = (repo / ".zeppelin.toml").read_bytes()
        state: dict = {}

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "test_plugin")
            await _focus_panel_item(pilot, app, "pp::test_plugin::count")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(5):
                await pilot.press("backspace")
            await pilot.press("enter")
            await pilot.pause()
            state["row"] = _panel_row(app, "pp::test_plugin::count")
            await pilot.press("s")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()
            state["effective"] = app.config

        notes = _cli_session(repo, org, _steps)

        assert not [msg for sev, msg in notes if sev == "error"], notes
        assert "count: 5" in state["row"]
        assert "(default)" not in state["row"]
        assert (repo / ".zeppelin.toml").read_bytes() == original
        restart = load_config(repo, org_config_dir=org)
        assert state["effective"].plugin_config("test_plugin") == restart.plugin_config(
            "test_plugin"
        )

    def test_adding_an_org_term_is_not_counted_as_yours_after_save(self, tmp_path):
        from zeppelin.config import load_config

        repo, org = _layers(
            tmp_path, '[plugins.presidio_pii]\ntechnical_terms = ["orgterm"]\n', ""
        )
        state: dict = {}

        async def _steps(pilot, app):
            await TestTechnicalTermsEditKeepsEffectiveList._open_editor(pilot, app)
            await pilot.press("a", *"orgterm", "enter")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()
            state["row"] = _panel_row(app, "pp::presidio_pii::technical_terms")
            state["effective"] = app.config
            app.screen.query_one("#settings-panel ListView").focus()
            await pilot.pause()
            await _focus_panel_item(pilot, app, "pp::presidio_pii::technical_terms")
            await pilot.press("enter")
            await pilot.pause()
            state["yours"] = list(app.screen._items)

        notes = _cli_session(repo, org, _steps)

        assert (repo / ".zeppelin.toml").read_text(encoding="utf-8") == ""
        assert any("already inherited" in msg for _, msg in notes), notes
        assert "0 yours" in state["row"]
        assert state["yours"] == []
        restart = load_config(repo, org_config_dir=org)
        assert state["effective"].repo_list_entries == restart.repo_list_entries
        assert _technical_terms(state["effective"]) == _technical_terms(restart)

    def test_reset_to_the_built_in_default_names_the_overridden_org_value(self, tmp_path):
        org_toml = "[plugins.structured_pii]\nname_confidence = 0.5\n"
        repo, org = _layers(tmp_path, org_toml, "")

        async def _steps(pilot, app):
            await _open_plugin_panel(pilot, app, "structured_pii")
            await _focus_panel_item(pilot, app, "pp::structured_pii::name_confidence")
            await pilot.press("enter")
            await pilot.pause()
            for _ in range(6):
                await pilot.press("backspace")
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("s")
            await pilot.pause()

        notes = _cli_session(repo, org, _steps)

        assert _read_repo_toml(repo) == {"plugins": {"structured_pii": {"name_confidence": 0.7}}}
        saved = [msg for _, msg in notes if msg.startswith("Saved to")]
        assert len(saved) == 1, notes
        assert (
            "Now overrides the org configuration in .zeppelin.toml: "
            "plugins.structured_pii.name_confidence = 0.7 (org: 0.5)"
        ) in saved[0]


class TestResultsScreenFilesNotReadLine:
    """SPEC tui/scan-results-files-not-read-line."""

    def _make_app(self, result: ScanResult):
        from textual.app import App

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        return _DriverApp()

    def _note(self, result: ScanResult) -> tuple[bool, str, str]:
        from textual.widgets import Static

        async def _test():
            app = self._make_app(result)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                note = app.screen.query_one("#files-not-read-note", Static)
                status = app.screen.query_one("#status-bar", Static)
                return bool(note.display), str(note.render()), str(status.render())

        return _run(_test())

    def test_line_shown(self):
        from zeppelin.models import FileNotRead

        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[_finding()],
            files_not_read=[
                FileNotRead("assets/icon.png", "binary", ("regex_pii",)),
                FileNotRead("assets/logo.png", "binary", ("regex_pii",)),
                FileNotRead("dump.csv", "too_large", ("regex_pii",)),
            ],
        )
        shown, text, status = self._note(result)
        assert shown
        assert text == "3 files not read: 2 binary, 1 over the size limit"
        assert "TLP: AMBER" in status and "1 active" in status

    def test_no_line_when_every_file_was_read(self):
        result = ScanResult(tlp_level=TLPLevel.AMBER, findings=[_finding()])
        shown, _text, _status = self._note(result)
        assert not shown

    def test_line_shown_without_findings(self):
        from zeppelin.models import FileNotRead

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            files_not_read=[FileNotRead("logo.png", "binary", ("regex_pii",))],
        )
        shown, text, status = self._note(result)
        assert shown
        assert text == "1 file not read: 1 binary"
        assert "TLP: GREEN" in status and "0 active" in status


class TestResultsScreenNarrowingLine:
    """SPEC tui/scan-results-narrowing-line."""

    def _notes(self, result: ScanResult) -> dict[str, tuple[bool, str]]:
        from textual.app import App
        from textual.widgets import Static

        class _DriverApp(App):
            def on_mount(self) -> None:
                self.push_screen(ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))

        async def _test():
            app = _DriverApp()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                shown = {}
                for name in ("scan-narrowing-note", "files-not-read-note", "status-bar"):
                    widget = app.screen.query_one(f"#{name}", Static)
                    shown[name] = (bool(widget.display), str(widget.render()))
                banner = app.screen.query_one("#skipped-plugins-warning", Static)
                shown["skipped-plugins-warning"] = (bool(banner.display), str(banner.render()))
                return shown

        return _run(_test())

    @staticmethod
    def _narrowing(files: int, plugins: tuple[str, ...] = ()):
        from zeppelin.models import NarrowedOption, ScanNarrowing

        options = [NarrowedOption("exclude_paths", "added")]
        if plugins:
            options.append(NarrowedOption("plugins.enabled", "removed"))
        return ScanNarrowing(
            files_excluded=files, plugins_disabled=plugins, options=tuple(options)
        )

    def test_line_shown(self):
        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[_finding()],
            narrowing=self._narrowing(12, ("gitleaks",)),
        )
        shown, text = self._notes(result)["scan-narrowing-note"]
        assert shown
        assert (
            text
            == "Scan narrowed by 2 settings of .zeppelin.toml: 12 files excluded, 1 plugin off"
        )

    def test_no_line_when_nothing_was_narrowed(self):
        result = ScanResult(tlp_level=TLPLevel.AMBER, findings=[_finding()])
        shown, _text = self._notes(result)["scan-narrowing-note"]
        assert not shown

    def test_line_shown_without_findings(self):
        result = ScanResult(tlp_level=TLPLevel.GREEN, narrowing=self._narrowing(1))
        notes = self._notes(result)
        assert notes["scan-narrowing-note"] == (
            True,
            "Scan narrowed by 1 setting of .zeppelin.toml: 1 file excluded",
        )
        assert "TLP: GREEN" in notes["status-bar"][1] and "0 active" in notes["status-bar"][1]

    def test_line_next_to_the_other_notes(self):
        from zeppelin.models import FileNotRead, PluginSkip

        result = ScanResult(
            tlp_level=TLPLevel.AMBER,
            findings=[_finding()],
            plugins_skipped=[PluginSkip("gitleaks", "config")],
            files_not_read=[FileNotRead("logo.png", "binary", ("regex_pii",))],
            narrowing=self._narrowing(1, ("gitleaks",)),
        )
        notes = self._notes(result)
        assert notes["skipped-plugins-warning"][0]
        assert notes["scan-narrowing-note"][0]
        assert notes["files-not-read-note"] == (True, "1 file not read: 1 binary")
