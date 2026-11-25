"""TUI screens for Zeppelin interactive mode."""

import contextlib
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar, Literal

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Center, Container
from textual.render import measure
from textual.widgets import (
    DataTable,
    Footer,
    Label,
    ListItem,
    ListView,
    LoadingIndicator,
    Static,
)

from zeppelin.allow_entries import AllowEntry, NotAnAllowFileError
from zeppelin.allowlist import apply_allow_list
from zeppelin.config import ZeppelinConfig, suppressing_option
from zeppelin.models import (
    Finding,
    ScanResult,
    TLPLevel,
    TrustLevel,
    format_files_not_read,
    format_narrowing,
    format_skipped_plugins,
)
from zeppelin.pathutil import escape_undecodable, printable_path, terminal_safe
from zeppelin.plugins.base import discover_plugins
from zeppelin.scanner import FatalPluginError, Scanner, SymlinkRefusedError, is_red
from zeppelin.tui.allowlist_ops import InlineAllowEntry, OrgAllowEntry
from zeppelin.tui.base import ZeppelinScreen, literal, truncate_path

SortColumn = Literal["category", "rule", "file", "trust", "confidence", "match"]
SortDirection = Literal["asc", "desc"]

# -- Helpers -------------------------------------------------------------------

_TLP_COLORS = {
    TLPLevel.GREEN: "green",
    TLPLevel.AMBER: "yellow",
    TLPLevel.RED: "red",
}

# The three reportable trust levels the results-screen trust filter
# governs, in severity order. A set of visible levels cannot supply its
# own canonical ordering, so this tuple is the single source of it for
# the ``1``/``2``/``3`` dispatch, the ``Trust:`` status-bar indicator,
# and ``restore_view_state`` serialisation — two sessions that arrive at
# the same visible set therefore render and serialise identically.
# ``TrustLevel.SUPPRESSED`` is deliberately absent: the filter does not
# govern it, so a SUPPRESSED finding is never hidden by it.
_TRUST_FILTER_ORDER: tuple[TrustLevel, ...] = (
    TrustLevel.CONFIRMED,
    TrustLevel.REVIEW,
    TrustLevel.LOW,
)
_TRUST_FILTER_LEVELS: frozenset[TrustLevel] = frozenset(_TRUST_FILTER_ORDER)
# Serialised facet values accepted from ``restore_view_state``.
# Validation is membership here and NOT ``TrustLevel(value)``
# construction, which would accept ``"suppressed"`` and admit a level
# the filter does not govern into ``_visible_trust``.
_TRUST_FACET_VALUES: frozenset[str] = frozenset(level.value for level in _TRUST_FILTER_ORDER)


def _sort_key(finding: Finding) -> tuple[int, str, str]:
    """Sort findings: RED first, then AMBER, then by file.

    Uses ``scanner.is_red`` so the TUI sort and the scanner's TLP
    classification share a single source of truth for what counts as RED.
    """
    priority = 0 if is_red(finding) else 1
    return (priority, finding.file_path, finding.rule_id)


def _summary_line(result: ScanResult) -> str:
    """Build the status bar summary text."""
    counts = result.counts
    return (
        f"TLP: {result.tlp_level.value.upper()} "
        f"\u2502 {counts['active']} active, "
        f"{counts['allowed']} accepted, "
        f"{counts['suppressed']} suppressed"
    )


def _below_threshold(suppressed: list[Finding]) -> list[Finding]:
    """The suppressed findings an allow entry can cover: not those a suppression list set aside."""
    return [f for f in suppressed if suppressing_option(f) is None]


def _finding_in_scope(finding: Finding, scope_path: str | None) -> bool:
    """Check whether a finding falls within the given scope path.

    ``scope_path`` is None for project-wide scope, a directory path
    (ends with ``/``) for directory scope, or a file path for file scope —
    in the printable spelling an allow entry holds, so it is compared with
    ``finding.display_path``.
    """
    if scope_path is None:
        return True
    if scope_path.endswith("/"):
        return finding.display_path.startswith(scope_path)
    return finding.display_path == scope_path


def _allow_errors_warning(count: int) -> str:
    """Banner text for ``.zeppelin-allow`` files that are not allow files."""
    what = "file is not a valid allow file" if count == 1 else "files are not valid allow files"
    return f"Warning: {count} .zeppelin-allow {what}; no entry of such a file is used"


# -- Main Menu -----------------------------------------------------------------


class MainMenuScreen(ZeppelinScreen):
    """Startup screen with scan, allow-list, and settings options."""

    _MENU_SCAN = "menu-scan"
    _MENU_ALLOWLIST = "menu-allowlist"
    _MENU_SETTINGS = "menu-settings"

    CSS = """
    MainMenuScreen {
        align: center middle;
    }

    #menu-box {
        width: 56;
        height: auto;
        border: round $accent;
        padding: 1 2;
    }

    #menu-title {
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #menu-directory {
        text-align: center;
        margin-bottom: 1;
    }

    #menu-options {
        height: auto;
        margin: 0 1;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("1", "scan", "Scan & Review"),
        Binding("2", "manage_allowlist", "Manage Allow-list"),
        Binding("3", "settings", "Settings"),
        # Override the inherited ``escape`` binding: the menu is the
        # root of the screen stack so ``escape`` has nothing to pop.
        # ``action_go_back`` already no-ops at the root, but hiding the
        # binding keeps the footer honest.
        Binding("escape", "go_back", "Back", show=False),
    ]

    def __init__(self, scan_path: Path, config: ZeppelinConfig) -> None:
        super().__init__()
        self.scan_path = scan_path
        self.config = config

    def on_screen_resume(self) -> None:
        """Re-sync from the app-level config whenever the menu regains focus.

        ``SettingsScreen.action_save`` writes the new config through to
        ``self.app.config`` but cannot reach back into the screens that
        captured a config reference at construction time. The menu is the
        root screen and the launch point for every downstream action (scan,
        allow-list, settings), so refreshing here is what makes a Save
        propagate to the running session — a scan started right after Save
        uses the saved values, not the pre-edit copy. Settings is the
        only child that can mutate the config, and returning from it always
        fires a resume, so this is the single point that needs the refresh.
        """
        app_config = getattr(self.app, "config", None)
        if app_config is not None:
            self.config = app_config

    def compose(self) -> ComposeResult:
        yield Container(
            Label("Zeppelin", id="menu-title"),
            Label(literal(f"Directory: {self.scan_path}"), id="menu-directory"),
            ListView(
                ListItem(Label("[b]1[/b]  Scan & Review"), id=self._MENU_SCAN),
                ListItem(Label("[b]2[/b]  Manage Allow-list"), id=self._MENU_ALLOWLIST),
                ListItem(
                    Label("[b]3[/b]  Settings"),
                    id=self._MENU_SETTINGS,
                ),
                id="menu-options",
            ),
            id="menu-box",
        )
        yield Footer(show_command_palette=False, compact=True)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        """Handle Enter on the highlighted menu item."""
        item_id = event.item.id
        if item_id == self._MENU_SCAN:
            self.action_scan()
        elif item_id == self._MENU_ALLOWLIST:
            self.action_manage_allowlist()
        elif item_id == self._MENU_SETTINGS:
            self.action_settings()

    def action_scan(self) -> None:
        """Launch the scanning screen."""
        self.app.push_screen(ScanningScreen(self.scan_path, self.config))

    def action_manage_allowlist(self) -> None:
        """Open the allow-list management screen.

        If no scan results exist yet, run a scan first (results are
        needed for stale detection).
        """
        last_result = getattr(self.app, "last_scan_result", None)
        if last_result is not None:
            self.app.push_screen(
                AllowListManagementScreen(self.scan_path, self.config, last_result)
            )
        else:
            # Need to scan first -- use the rescan-then-manage helper
            self.app.push_screen(_RescanThenManageScreen(self.scan_path, self.config))

    def action_settings(self) -> None:
        """Open the settings screen."""
        from zeppelin.tui.settings import SettingsScreen

        # Settings edits the file-derived configuration, never the effective
        # one: command-line overrides must not be saved to the repository.
        file_config = getattr(self.app, "file_config", self.config)
        self.app.push_screen(SettingsScreen(self.scan_path, file_config))

    def action_go_back(self) -> None:
        """No-op: the menu is the user-visible root of the screen stack.

        Textual mounts a hidden ``_default`` screen at index 0, so the
        base class' ``len(screen_stack) > 1`` guard would still pop the
        menu off and reveal that empty screen. Explicitly no-op here so
        ``escape`` is harmless even if the user discovers the binding
        despite ``show=False`` in :attr:`BINDINGS`.
        """
        return


# -- Coming Soon placeholder ---------------------------------------------------


class ComingSoonScreen(ZeppelinScreen):
    """Temporary placeholder screen for unimplemented features."""

    CSS = """
    ComingSoonScreen {
        align: center middle;
    }

    #coming-soon-box {
        width: 48;
        height: auto;
        border: round $accent;
        padding: 1 2;
    }

    #coming-soon-title {
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #coming-soon-message {
        text-align: center;
        margin-bottom: 1;
    }

    #coming-soon-hint {
        text-align: center;
        color: $text-muted;
    }
    """

    def __init__(self, feature_name: str) -> None:
        super().__init__()
        self.feature_name = feature_name

    def compose(self) -> ComposeResult:
        yield Container(
            Label(self.feature_name, id="coming-soon-title"),
            Label("This feature is not yet implemented.", id="coming-soon-message"),
            Label("Press Esc to go back", id="coming-soon-hint"),
            id="coming-soon-box",
        )
        yield Footer(show_command_palette=False, compact=True)


# -- Scanning screen -----------------------------------------------------------


class ScanningScreen(ZeppelinScreen):
    """Shown while the scan is running. Displays a spinner and progress status."""

    CSS = """
    ScanningScreen {
        align: center middle;
    }

    #scanning-box {
        width: 48;
        height: auto;
        border: round $accent;
        padding: 1 2;
        align: center middle;
    }

    #scanning-label {
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #scanning-path {
        text-align: center;
        color: $text-muted;
        margin-bottom: 1;
    }

    #scanning-status {
        text-align: center;
        color: $text-muted;
        margin-top: 1;
    }

    LoadingIndicator {
        height: 3;
    }
    """

    def __init__(
        self,
        scan_path: Path,
        config: ZeppelinConfig,
        *,
        restore_view_state: dict | None = None,
    ) -> None:
        super().__init__()
        self.scan_path = scan_path
        self.config = config
        # When a rescan is initiated from ``ResultsScreen`` we forward
        # the captured view state through this screen to the new
        # ``ResultsScreen`` so the user lands back on the same row /
        # mask / paths context.
        self._restore_view_state: dict | None = restore_view_state

    def compose(self) -> ComposeResult:
        yield Container(
            Label("Scanning...", id="scanning-label"),
            Label(literal(str(self.scan_path)), id="scanning-path"),
            Center(LoadingIndicator()),
            Label("Discovering files...", id="scanning-status"),
            id="scanning-box",
        )
        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        self._run_scan()

    def _update_status(self, message: str) -> None:
        """Update the progress status label (must be called from the main thread)."""
        self.query_one("#scanning-status", Label).update(literal(message))

    @work(thread=True)
    def _run_scan(self) -> None:
        """Run the scan in a worker thread to keep the UI responsive."""
        try:

            def progress_callback(message: str) -> None:
                self.app.call_from_thread(self._update_status, message)

            discover_plugins()
            org_config_dir = getattr(self.app, "_org_config_dir", None)
            scanner = Scanner(
                self.config,
                cache_mode=self.config.cache,
                org_config_dir=org_config_dir,
            )
            result = scanner.scan(self.scan_path, progress_callback=progress_callback)
            self.app.call_from_thread(self._on_scan_complete, result)
        except KeyboardInterrupt:
            raise
        except FatalPluginError as exc:
            # In a TUI session, surface the fatal plugin failure as a toast and
            # pop back to the main menu so other features (allow-list editor,
            # settings) remain reachable. Non-interactive `scan` still exits 255.
            self.app.call_from_thread(self._on_fatal_plugin_error, exc)
        except SymlinkRefusedError as exc:
            self.app.call_from_thread(self._on_symlink_refused, exc)
        except BaseException as exc:
            self.app._pending_crash = exc  # type: ignore[attr-defined]
            self.app.exit()

    def _on_fatal_plugin_error(self, exc: FatalPluginError) -> None:
        self.app.notify(
            terminal_safe(f"Plugin '{exc.plugin_name}' failed: {exc}"),
            title="Scan aborted",
            severity="error",
            timeout=10,
            markup=False,
        )
        self.app.pop_screen()

    def _on_symlink_refused(self, exc: SymlinkRefusedError) -> None:
        self.app.notify(
            terminal_safe(str(exc)),
            title="Scan aborted",
            severity="error",
            timeout=10,
            markup=False,
        )
        self.app.pop_screen()

    def _on_scan_complete(self, result: ScanResult) -> None:
        """Replace this screen with the results screen."""
        self.app.last_scan_result = result  # type: ignore[attr-defined]
        self.app.pop_screen()
        self.app.push_screen(
            ResultsScreen(
                self.scan_path,
                self.config,
                result,
                restore_view_state=self._restore_view_state,
            )
        )


# -- Results screen ------------------------------------------------------------


class ResultsScreen(ZeppelinScreen):
    """Display scan results in a navigable DataTable."""

    CSS = """
    #status-bar {
        dock: top;
        height: 2;
        padding: 0 1;
        text-style: bold;
    }

    #status-bar.tlp-green {
        background: green;
        color: white;
    }

    #status-bar.tlp-amber {
        background: darkorange;
        color: white;
    }

    #status-bar.tlp-red {
        background: red;
        color: white;
    }

    #results-table {
        height: 1fr;
    }

    #empty-message {
        text-align: center;
        margin-top: 3;
        color: $text-muted;
    }

    #allow-error-warning {
        dock: top;
        height: auto;
        padding: 0 1;
        background: darkorange;
        color: white;
        display: none;
    }

    #skipped-plugins-warning {
        dock: top;
        height: auto;
        padding: 0 1;
        background: darkorange;
        color: white;
        display: none;
    }

    #scan-narrowing-note {
        dock: top;
        height: auto;
        padding: 0 1;
        color: $text-muted;
        display: none;
    }

    #files-not-read-note {
        dock: top;
        height: auto;
        padding: 0 1;
        color: $text-muted;
        display: none;
    }
    """

    # Several keys carry two bindings each so the footer label can flip
    # based on state (``check_action`` filters to exactly one): ``escape``
    # (Done/Menu), ``space`` (Apply/Select), ``m``/``M`` (Unmask/Mask),
    # ``h`` (Show accepted/Hide accepted), ``s`` (Sort/Done).
    # The trust-filter keys ``1``/``2``/``3`` deliberately do NOT follow
    # that pattern: their labels are the static trust-level names and the
    # current filter state is reported by the ``Trust:`` status-bar
    # indicator instead. Dynamic pairs would repaint all three footer
    # entries on every single facet toggle, on a bar the user reads for
    # orientation. ``l`` is a footer-less alias for the LOW facet, kept
    # for compatibility — ``3 LOW`` is its canonical representation.
    # ``up``/``down`` need priority screen-level bindings so DataTable
    # doesn't move the cursor in sort mode — ``action_cursor_*``
    # early-returns instead.
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "exit_sort_mode", "Done", priority=True),
        Binding("escape", "go_back", "Menu"),
        Binding("enter", "inspect_finding", "Inspect", priority=True),
        Binding("space", "sort_apply_selection", "Apply", priority=True),
        Binding("space", "toggle_selection", "Select", priority=True),
        Binding("a", "allow_list", "Allow-list row", priority=True),
        Binding("A", "allow_list_bulk", "Allow-list selected", priority=True),
        Binding("m", "toggle_mask", "Unmask", priority=True),
        Binding("m", "toggle_mask_reveal", "Mask", priority=True),
        Binding("M", "toggle_mask_all", "Unmask all", priority=True),
        Binding("M", "toggle_mask_reveal_all", "Mask all", priority=True),
        Binding("p", "toggle_paths", "Paths", priority=True),
        Binding("h", "toggle_hide_allowed", "Show accepted", priority=True),
        Binding("h", "toggle_hide_allowed_off", "Hide accepted", priority=True),
        Binding("1", "toggle_trust_confirmed", "CONFIRMED", priority=True),
        Binding("2", "toggle_trust_review", "REVIEW", priority=True),
        Binding("3", "toggle_trust_low", "LOW", priority=True),
        # Legacy alias for the LOW facet: same action, same state, no
        # footer entry of its own.
        Binding("l", "toggle_trust_low", "LOW", priority=True, show=False),
        Binding("r", "rescan", "Re-scan", priority=True),
        Binding("s", "enter_sort_mode", "Sort", priority=True),
        Binding("s", "exit_sort_mode", "Done", priority=True),
        Binding("right", "sort_next_column", "Next column", priority=True),
        Binding("left", "sort_prev_column", "Prev column", priority=True),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("down", "cursor_down", show=False, priority=True),
        Binding("up", "cursor_up", show=False, priority=True),
    ]

    def __init__(
        self,
        scan_path: Path,
        config: ZeppelinConfig,
        result: ScanResult,
        *,
        restore_view_state: dict | None = None,
    ) -> None:
        super().__init__()
        self.scan_path = scan_path
        self.config = config
        self.result = result
        self._unmasked_rows: set[int] = set()
        # Canonical, immutable findings list. Reordering is expressed via
        # _display_order so _unmasked_rows / _selected_rows / row-keys
        # (= str(orig_idx)) / restore_view_state.cursor_row keep indexing
        # into the original positions across sorts.
        self._sorted_findings: list[Finding] = sorted(result.active_findings, key=_sort_key)
        self._display_order: list[int] = list(range(len(self._sorted_findings)))
        # Path truncation toggle (True = truncated by default)
        self._truncate_paths: bool = True
        # Selection tracking for bulk operations
        self._selected_rows: set[int] = set()
        # Last known mask state of the cursor row, used to skip
        # ``refresh_bindings()`` when scrolling across rows in the same
        # state (the common case: every row is masked).
        self._last_cursor_unmasked: bool | None = None
        # View state to restore on mount (after rescan). None means
        # default behavior: cursor at row 0, nothing unmasked, paths
        # truncated.
        self._restore_view_state: dict | None = restore_view_state
        # When True, allow-listed findings are excluded from the rendered
        # table. Initialised from config; toggled at runtime via ``h``
        # without persisting to disk.
        self._hide_allowed: bool = config.tui.hide_allowed_after_action
        # The trust levels currently rendered in the table. This set is
        # the ONLY representation of trust-filter state on the screen —
        # no companion boolean — so ``l``, ``3``, and the config key can
        # never disagree about which levels are visible. Seeded from
        # config: LOW is present iff ``hide_low_trust`` is falsy.
        # Toggled at runtime via ``1``/``2``/``3`` (and the ``l`` alias)
        # without persisting to disk. ``LOW``-trust findings are reported
        # but do not affect TLP classification (see ``scanner._classify``);
        # the filter lets the user focus on rows that actually drive the
        # outcome.
        self._visible_trust: set[TrustLevel] = set(_TRUST_FILTER_ORDER)
        if config.tui.hide_low_trust:
            self._visible_trust.discard(TrustLevel.LOW)
        # Default sort: Category ascending — matches the prior implicit
        # default (RED → AMBER → GREEN by category rank, file_path,
        # rule_id) and is rendered with a visible Category ▲ arrow from
        # the first paint.
        self._sort_column: SortColumn = "category"
        self._sort_direction: SortDirection = "asc"
        # Sort-mode-only selection cursor. Initialised to the active
        # sort column; reset on every entry so a single Space flip is
        # always available without prior cursor movement. Not persisted
        # across rescans — purely a UI cursor.
        self._sort_selection: SortColumn = "category"
        self._sort_mode: bool = False
        if restore_view_state is not None:
            saved_col = restore_view_state.get("sort_column")
            # Legacy sessions may carry sort_column = None (the previous
            # "default sort" sentinel). Treat any non-recognised value
            # as "fall back to the new default" rather than failing.
            if isinstance(saved_col, str) and saved_col in self._SORTABLE_COLUMNS:
                self._sort_column = saved_col  # type: ignore[assignment]
            saved_dir = restore_view_state.get("sort_direction")
            if saved_dir in ("asc", "desc"):
                self._sort_direction = saved_dir
            # Rehydrate the trust filter carried across an in-session
            # rescan, overriding the config seeding above. Both type
            # guards precede the membership test, and both are
            # load-bearing rather than decoration:
            #   * without the container guard, a non-iterable scalar
            #     (``42``) makes iterating the value raise ``TypeError``
            #     — the spec requires a silent fallback, never a raise —
            #     and the empty string ``""`` is vacuously
            #     element-compatible, so it would PASS and seed an empty
            #     visible set: the fully-hidden state, arrived at from a
            #     malformed value. A corrupt restore value must always
            #     err toward showing more rows, never fewer;
            #   * without the per-element ``str`` guard, an unhashable
            #     entry (``[["confirmed"]]``) raises ``TypeError:
            #     unhashable type`` from the frozenset lookup — the same
            #     no-raise violation one level deeper.
            # Membership is tested against the three governed facet
            # values rather than ``TrustLevel(value)``, which would admit
            # ``"suppressed"``. All-or-nothing: one unrecognised element
            # falls back to the config seed instead of a partial parse
            # that would be stricter than anything the user chose. An
            # explicit ``[]`` is legitimate ("every facet off") and
            # round-trips unchanged.
            saved_trust = restore_view_state.get("visible_trust")
            if isinstance(saved_trust, (list, tuple)) and all(
                isinstance(value, str) and value in _TRUST_FACET_VALUES for value in saved_trust
            ):
                self._visible_trust = {
                    level for level in _TRUST_FILTER_ORDER if level.value in saved_trust
                }
        self._sort_selection = self._sort_column
        self._recompute_display_order()

    def compose(self) -> ComposeResult:
        # Status bar (2 lines: summary + selected file path)
        tlp_class = f"tlp-{self.result.tlp_level.value}"
        status_text = _summary_line(self.result) + "\n"
        yield Static(literal(*status_text.split("\n")), id="status-bar", classes=tlp_class)
        yield Static("", id="allow-error-warning")
        yield Static("", id="skipped-plugins-warning")
        yield Static("", id="scan-narrowing-note")
        yield Static("", id="files-not-read-note")

        if self._sorted_findings:
            table = DataTable(id="results-table", cursor_type="row")
            yield table
        else:
            yield Label("No active findings. Repository is clean.", id="empty-message")

        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        if self.result.allow_errors:
            warning = self.query_one("#allow-error-warning", Static)
            warning.update(_allow_errors_warning(len(self.result.allow_errors)))
            warning.display = True

        if self.result.plugins_skipped:
            banner = self.query_one("#skipped-plugins-warning", Static)
            banner.update(literal(f"⚠ {format_skipped_plugins(self.result.plugins_skipped)}"))
            banner.display = True

        if self.result.narrowing:
            note = self.query_one("#scan-narrowing-note", Static)
            note.update(literal(format_narrowing(self.result.narrowing)))
            note.display = True

        if self.result.files_not_read:
            note = self.query_one("#files-not-read-note", Static)
            note.update(literal(format_files_not_read(self.result.files_not_read)))
            note.display = True

        if not self._sorted_findings:
            return

        # Apply rescan-restored view state BEFORE building the table so
        # ``_row_values`` sees the correct unmask / path-toggle state on
        # the first pass and we avoid a second ``_refresh_all_rows`` walk.
        cursor_row = 0
        if self._restore_view_state is not None:
            saved_unmasked = self._restore_view_state.get("unmasked_rows", set())
            n = len(self._sorted_findings)
            self._unmasked_rows = {idx for idx in saved_unmasked if 0 <= idx < n}
            self._truncate_paths = bool(self._restore_view_state.get("truncate_paths", True))
            cursor_row = max(0, min(int(self._restore_view_state.get("cursor_row", 0)), n - 1))

        table = self.query_one("#results-table", DataTable)
        # Column labels come through ``_column_label`` so the restored
        # sort selection (if any) shows its arrow on the very first
        # render.
        table.add_column(self._column_label("sel"), key="sel", width=1)
        for col_key in self._SORTABLE_COLUMNS:
            table.add_column(self._column_label(col_key), key=col_key)

        self._populate_visible_rows(table)

        if cursor_row:
            # cursor_row is an original-list index from the restore-view-state
            # path; only move the cursor if that row is currently visible.
            visible_keys = [orig_idx for orig_idx, _ in self._visible_findings()]
            if cursor_row in visible_keys:
                table.move_cursor(row=visible_keys.index(cursor_row))
        self._refresh_status_bar(cursor_row)

    def _row_values(self, idx: int, finding: Finding) -> tuple[str | Text, ...]:
        """Build the cell values for a single table row.

        Cells that quote the repository are ``literal``: shown as written.
        """
        # Selection indicator — always-present column, no width changes
        sel = "*" if idx in self._selected_rows else ""

        # Category with color — green for accepted findings, red for
        # secrets/credentials and PCI rules, yellow otherwise.
        if finding.allowed:
            cat = f"[green]{finding.category.value.upper()}[/green]"
        elif is_red(finding):
            cat = f"[red]{finding.category.value.upper()}[/red]"
        else:
            cat = f"[yellow]{finding.category.value.upper()}[/yellow]"

        # Rule with optional flags
        flags = ""
        if finding.metadata.get("test_context"):
            flags += " [dim]\\[test][/dim]"
        if finding.metadata.get("pii_dataset"):
            flags += " [dim]\\[pii-dataset][/dim]"
        if finding.metadata.get("file_attribution"):
            flags += " [yellow]\\[ambiguous-file][/yellow]"
        if finding.commit:
            flags += " [yellow]\\[history][/yellow]"
        rule = Text.assemble(literal(finding.rule_id), Text.from_markup(flags))

        # File:Line — truncated or full
        if self._truncate_paths:
            file_loc = truncate_path(finding.file_path, finding.line_number)
        else:
            file_loc = f"{finding.display_path}:{finding.line_number or '?'}"

        # Trust level
        trust = finding.trust_level.value.upper() if finding.trust_level else "?"

        # Confidence
        confidence = f"{finding.confidence:.0%}"

        # Match — masked or revealed
        match_text = finding.match if idx in self._unmasked_rows else finding.redacted_match()

        return (sel, cat, rule, literal(file_loc), trust, confidence, literal(match_text))

    _COL_KEYS: ClassVar[list[str]] = [
        "sel",
        "category",
        "rule",
        "file",
        "trust",
        "confidence",
        "match",
    ]

    # Columns that participate in sort-mode cycling, in on-screen order.
    # The selection-mark column ("sel") is intentionally excluded.
    _SORTABLE_COLUMNS: ClassVar[list[str]] = [
        "category",
        "rule",
        "file",
        "trust",
        "confidence",
        "match",
    ]

    _COL_BASE_LABELS: ClassVar[dict[str, str]] = {
        "sel": " ",
        "category": "Category",
        "rule": "Rule",
        "file": "File:Line",
        "trust": "Trust",
        "confidence": "Confidence",
        "match": "Match",
    }

    # Severity ranks used by the Category and Trust sort keys.
    # Lower number = higher severity = earlier in asc order.
    _CATEGORY_RANK_RED: ClassVar[int] = 0
    _CATEGORY_RANK_AMBER: ClassVar[int] = 1
    _CATEGORY_RANK_GREEN: ClassVar[int] = 2

    _TRUST_ORDER: ClassVar[dict[TrustLevel, int]] = {
        TrustLevel.CONFIRMED: 0,
        TrustLevel.REVIEW: 1,
        TrustLevel.LOW: 2,
        TrustLevel.SUPPRESSED: 3,
    }
    _TRUST_RANK_NONE: ClassVar[int] = 4

    @staticmethod
    def _category_rank(finding: Finding) -> int:
        if finding.allowed:
            return ResultsScreen._CATEGORY_RANK_GREEN
        if is_red(finding):
            return ResultsScreen._CATEGORY_RANK_RED
        return ResultsScreen._CATEGORY_RANK_AMBER

    @classmethod
    def _trust_rank(cls, finding: Finding) -> int:
        if finding.trust_level is None:
            return cls._TRUST_RANK_NONE
        return cls._TRUST_ORDER.get(finding.trust_level, cls._TRUST_RANK_NONE)

    # Per-column key functions. Stable secondary tiebreaker is
    # (file_path, rule_id) for every column except File (which already
    # breaks ties by line_number then rule_id) and Rule (where rule_id
    # is the primary, so the spec's chained tiebreaker reduces).
    _SORT_KEYS: ClassVar[dict[str, Callable[[Finding], tuple]]] = {
        "category": lambda f: (ResultsScreen._category_rank(f), f.file_path, f.rule_id),
        "rule": lambda f: (f.rule_id, f.file_path),
        "file": lambda f: (f.file_path, f.line_number or 0, f.rule_id),
        "trust": lambda f: (ResultsScreen._trust_rank(f), f.file_path, f.rule_id),
        "confidence": lambda f: (f.confidence, f.file_path, f.rule_id),
        "match": lambda f: (f.match.lower(), f.file_path, f.rule_id),
    }

    def _recompute_display_order(self) -> None:
        n = len(self._sorted_findings)
        key_fn = self._SORT_KEYS[self._sort_column]
        self._display_order = sorted(
            range(n),
            key=lambda i: key_fn(self._sorted_findings[i]),
            reverse=self._sort_direction == "desc",
        )

    def _column_label(self, name: str) -> Text:
        """Build a column header label with arrow and selection markup.

        Four visual states for sortable columns:

        - Plain (not active sort, not selected) → ``Category``
        - Active sort, not selected             → ``Category ▲``
        - Selected, not active sort (sort mode) → ``[reverse]Category[/reverse]``
        - Active and selected (sort mode)       → ``[reverse]Category ▲[/reverse]``

        Outside sort mode the [reverse] highlight is suppressed
        regardless of ``_sort_selection`` — the arrow alone communicates
        the active sort.
        """
        base = self._COL_BASE_LABELS[name]
        is_sortable = name in self._SORTABLE_COLUMNS
        is_active = is_sortable and name == self._sort_column
        is_selected = is_sortable and self._sort_mode and name == self._sort_selection

        if is_active:
            arrow = "\u25b2" if self._sort_direction == "asc" else "\u25bc"
            label_text = f"{base} {arrow}"
        else:
            label_text = base

        if is_selected:
            label_text = f"[reverse]{label_text}[/reverse]"

        return Text.from_markup(label_text)

    def _update_column_headers(self) -> None:
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return
        for col_key in self._COL_KEYS:
            col = table.columns.get(col_key)
            if col is None:
                continue
            new_label = self._column_label(col_key)
            col.label = new_label
            # Grow content_width to fit the new label. DataTable sets
            # content_width at column-creation time and only grows it
            # when CELLS change, not when labels change. Columns whose
            # data is narrower than the label (e.g. Confidence: "97%"
            # vs "Confidence ▲") would otherwise clip the trailing
            # arrow. Never shrink — keeps width stable when an arrow
            # later disappears.
            if col.auto_width:
                new_width = measure(self.app.console, new_label, 1)
                if new_width > col.content_width:
                    col.content_width = new_width
        # Textual's DataTable caches its rendered output keyed on
        # ``_update_count``. Mutating ``Column.label`` does not bump that
        # counter, so without this nudge the painted header stays stale
        # until something else (e.g. table.clear) invalidates the cache —
        # which is why the selection highlight previously only appeared
        # after pressing Space.
        with contextlib.suppress(Exception):
            table._update_count += 1
            table.refresh(layout=True)

    def _visible_findings(self) -> list[tuple[int, Finding]]:
        """Return ``(original_index, finding)`` pairs to render.

        Iterates ``_display_order`` to honour the active sort, then
        applies the ``_hide_allowed`` and trust filters as a logical AND.
        Filtering only removes rows; it never reorders them.

        A finding whose ``trust_level`` is not one of the three governed
        levels — ``None``, or ``SUPPRESSED`` should one ever reach this
        screen — is ALWAYS rendered, including when ``_visible_trust`` is
        empty. A row the scanner could not classify is the definition of
        doubt, and the filter must never be able to hide a row the user
        did not choose to hide. Hence the "is this level governed at
        all?" test before the membership test: a bare
        ``f.trust_level in self._visible_trust`` would drop those rows.
        """
        pairs = ((orig_idx, self._sorted_findings[orig_idx]) for orig_idx in self._display_order)
        # Fast path = "neither filter is active". For the trust filter
        # that means every facet is visible — NOT ``not
        # self._visible_trust``, which is the fully-hidden ``Trust: none``
        # state and would render every row.
        if not self._hide_allowed and self._visible_trust >= _TRUST_FILTER_LEVELS:
            return list(pairs)
        return [
            (i, f)
            for i, f in pairs
            if (not self._hide_allowed or not f.allowed)
            and (f.trust_level not in _TRUST_FILTER_LEVELS or f.trust_level in self._visible_trust)
        ]

    def _populate_visible_rows(self, table: DataTable) -> None:
        """Add table rows for the currently-visible findings."""
        for idx, finding in self._visible_findings():
            table.add_row(*self._row_values(idx, finding), key=str(idx))

    def _rebuild_table(self) -> None:
        """Clear and repopulate the table from the current visible-findings set.

        Used by visibility-changing operations (allow-list re-resolve,
        view-mode toggle). Resets selection state because filtered-out
        rows can no longer be selected.
        """
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return
        table.clear()
        self._populate_visible_rows(table)
        self._selected_rows.clear()

    def _restore_cursor(self, previous_index: int | None) -> None:
        """Place the cursor on a sensible row after a rebuild.

        Strategy: if the previously-cursored finding is still visible,
        cursor onto its current display row. Otherwise pick the first
        visible row whose display-position is at or after where the
        previous finding *would* have been. Falls back to the last
        visible row when no other heuristic applies. Empty table leaves
        the cursor where DataTable parks it; the keybindings bar and
        status bar still update via the surrounding refresh calls.
        """
        visible = self._visible_findings()
        if not visible:
            return
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return

        # Prefer "same finding still visible" — works under any sort
        # because we look up by original index, not by display order.
        target_pos = len(visible) - 1
        if previous_index is not None:
            for pos, (orig_idx, _) in enumerate(visible):
                if orig_idx == previous_index:
                    target_pos = pos
                    break
            else:
                # Finding no longer visible (e.g. allow-list filter took
                # it out). Fall back to the next visible orig_idx >=
                # previous_index in display order — same heuristic the
                # screen used before the sort indirection landed.
                for pos, (orig_idx, _) in enumerate(visible):
                    if orig_idx >= previous_index:
                        target_pos = pos
                        break
        table.move_cursor(row=target_pos)
        self._refresh_status_bar(visible[target_pos][0])

    def refresh_after_allowlist_write(self) -> None:
        """Re-resolve the allow-list against the in-memory findings and redraw.

        Reads ``.zeppelin-allow`` files fresh from disk, applies the same
        matching logic the scanner uses, rebuilds the visible table,
        updates the status bar and footer, and preserves cursor position.
        Does NOT re-execute scanner plugins or invalidate the cache.
        """
        previous_index = self._current_cursor_idx()
        org_config_dir = getattr(self.app, "_org_config_dir", None)
        apply_allow_list(
            self._sorted_findings,
            self.scan_path,
            org_config_dir=org_config_dir,
        )
        self._rebuild_table()
        self._refresh_status_bar()
        self.refresh_bindings()
        self._restore_cursor(previous_index)

    def _refresh_all_rows(self) -> None:
        """Refresh all visible table rows from current state.

        Iterates only over rows currently present in the table — hidden
        (allow-listed when ``_hide_allowed=True``) findings have no row
        to update. Visibility-changing operations call ``_rebuild_table``
        instead.
        """
        if not self._sorted_findings:
            return
        table = self.query_one("#results-table", DataTable)
        for idx, finding in self._visible_findings():
            row_key = str(idx)
            values = self._row_values(idx, finding)
            for col_idx, col_key in enumerate(self._COL_KEYS):
                table.update_cell(row_key, col_key, values[col_idx])

    def _refresh_row(self, idx: int) -> None:
        """Refresh a single table row from current state."""
        if not self._sorted_findings:
            return
        table = self.query_one("#results-table", DataTable)
        finding = self._sorted_findings[idx]
        values = self._row_values(idx, finding)
        row_key = str(idx)
        for col_idx, col_key in enumerate(self._COL_KEYS):
            table.update_cell(row_key, col_key, values[col_idx])

    def _mask_state(self) -> str | None:
        """Return ``"masked"``, ``"revealed"``, ``"mixed"``, or ``None``.

        ``None`` is returned when there are no active findings (the
        indicator is omitted from the status bar in that case).
        """
        if not self._sorted_findings:
            return None
        if not self._unmasked_rows:
            return "masked"
        if len(self._unmasked_rows) == len(self._sorted_findings):
            return "revealed"
        return "mixed"

    def _trust_indicator(self) -> str:
        """Render the value of the status-bar ``Trust:`` indicator.

        Four shapes: ``all`` when every facet is visible, ``none`` when
        none is, and otherwise the enabled facet names upper-cased and
        joined with ``+`` in severity order (``CONFIRMED+LOW``, ``LOW``,
        …) — fixed order, so the same visible set always renders the same
        text regardless of the order the user toggled the facets.

        ``all`` and ``none`` are words rather than enumerations on
        purpose: the enumerated full set is the default state, so the
        longest token on the line would be the one carrying the least
        information, and the enumeration of an empty set is the empty
        string, which would render as a bare ``Trust:`` and look like a
        bug rather than like "you have hidden everything".
        """
        if self._visible_trust >= _TRUST_FILTER_LEVELS:
            return "all"
        if not self._visible_trust:
            return "none"
        return "+".join(
            level.value.upper() for level in _TRUST_FILTER_ORDER if level in self._visible_trust
        )

    def _build_status_text(self, idx: int | None) -> str:
        """Compose the two-line status bar text.

        Line 1 is the summary line followed by the accepted-view-mode
        indicator (``Allowed: hidden`` / ``Allowed: shown``), the
        trust-filter indicator (``Trust: all`` / ``Trust: none`` /
        ``Trust: CONFIRMED+REVIEW`` / any other subset in severity
        order), the mask state (``[masked]`` / ``[revealed]`` /
        ``[mixed]``), and an optional selection count (``(N selected)``).
        Line 2 is the file:line of the finding at ``idx``, when supplied
        and valid.

        The counts in the summary line come from the unfiltered finding
        set: the view filters change what is rendered, never what was
        found.
        """
        summary = _summary_line(self.result)
        view_mode = "hidden" if self._hide_allowed else "shown"
        summary = f"{summary} \u2502 Allowed: {view_mode}"
        summary = f"{summary} \u2502 Trust: {self._trust_indicator()}"
        mask_state = self._mask_state()
        if mask_state is not None:
            summary = f"{summary} [{mask_state}]"
        if self._selected_rows:
            summary = f"{summary} ({len(self._selected_rows)} selected)"
        if idx is not None and self._sorted_findings and 0 <= idx < len(self._sorted_findings):
            finding = self._sorted_findings[idx]
            full_path = terminal_safe(f"{finding.display_path}:{finding.line_number or '?'}")
            return f"{summary}\n{full_path}"
        return summary

    def _refresh_status_bar(self, idx: int | None = None) -> None:
        """Recompute and rewrite the status bar.

        ``idx`` is the row index whose file:line should be shown on the
        second line; when ``None`` the current cursor row is used (when
        the table exists) so callers that mutate state without changing
        the cursor (mask toggle, selection toggle) keep the path line.
        """
        if idx is None:
            idx = self._current_cursor_idx()
        text = self._build_status_text(idx)
        self.query_one("#status-bar", Static).update(literal(*text.split("\n")))

    def _current_cursor_idx(self) -> int | None:
        """Return the cursor row index, or ``None`` when unavailable."""
        if not self._sorted_findings:
            return None
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return None
        try:
            row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        except Exception:
            return None
        value = row_key.value
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Update the status bar when the cursor moves to a new row."""
        if event.row_key and event.row_key.value is not None:
            idx = int(event.row_key.value)
            self._refresh_status_bar(idx)
            # The ``m`` label depends on whether the cursor row is
            # currently unmasked. Refresh bindings only when crossing
            # that boundary -- holding ``j`` over a uniformly-masked
            # scan would otherwise re-render the footer N times.
            now_unmasked = idx in self._unmasked_rows
            if now_unmasked != self._last_cursor_unmasked:
                self._last_cursor_unmasked = now_unmasked
                self.refresh_bindings()

    # -- Key actions -----------------------------------------------------------

    def action_toggle_mask(self) -> None:
        """Toggle masking on the currently selected row."""
        idx = self._current_cursor_idx()
        if idx is None:
            return

        if idx in self._unmasked_rows:
            self._unmasked_rows.discard(idx)
        else:
            self._unmasked_rows.add(idx)

        self._refresh_row(idx)
        self._refresh_status_bar(idx)
        # Cursor row's mask state just flipped. Sync the cursor-state
        # cache so the next ``j``/``k`` correctly detects the boundary,
        # then refresh the footer to flip the "Mask"/"Unmask" label.
        self._last_cursor_unmasked = idx in self._unmasked_rows
        self.refresh_bindings()

    def action_toggle_mask_reveal(self) -> None:
        self.action_toggle_mask()

    def action_toggle_mask_all(self) -> None:
        """Toggle masking on all rows at once."""
        if not self._sorted_findings:
            return

        if len(self._unmasked_rows) == len(self._sorted_findings):
            self._unmasked_rows.clear()
        else:
            self._unmasked_rows = set(range(len(self._sorted_findings)))

        self._refresh_all_rows()
        self._refresh_status_bar()
        # ``M`` flips every row's state in unison, so the cursor row's
        # state changed too. Reset the cache and refresh.
        self._last_cursor_unmasked = None
        self.refresh_bindings()

    def action_toggle_mask_reveal_all(self) -> None:
        self.action_toggle_mask_all()

    def action_toggle_paths(self) -> None:
        """Toggle between truncated and full paths in the table."""
        self._truncate_paths = not self._truncate_paths
        self._refresh_all_rows()

    def action_toggle_selection(self) -> None:
        """Toggle selection on the currently highlighted row, then advance."""
        idx = self._current_cursor_idx()
        if idx is None:
            return

        had_selection = bool(self._selected_rows)
        if idx in self._selected_rows:
            self._selected_rows.discard(idx)
        else:
            self._selected_rows.add(idx)
        # The ``A`` (Allow-list selected) footer entry depends on whether
        # a selection exists at all — refresh bindings only when that
        # truthy state actually flipped.
        if had_selection != bool(self._selected_rows):
            self.refresh_bindings()

        self._refresh_row(idx)
        self._refresh_status_bar(idx)

        # Advance to the next display row unless we're already on the
        # last visible row. ``idx`` is an original-list index so
        # comparing it against ``len(_sorted_findings)`` would be wrong
        # under any non-default sort — use the table's own cursor_row /
        # row_count instead.
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return
        if table.cursor_row < table.row_count - 1:
            table.action_cursor_down()

    def action_inspect_finding(self) -> None:
        """Open the finding inspector for the currently highlighted finding."""
        from zeppelin.tui.dialogs import FindingInspectorScreen

        idx = self._current_cursor_idx()
        if idx is None:
            return

        finding = self._sorted_findings[idx]
        self.app.push_screen(FindingInspectorScreen(finding, self.scan_path, idx))

    def action_allow_list(self) -> None:
        """Allow-list the finding under the cursor. Ignores any selection.

        ``a`` always targets the cursor row so its scope is predictable;
        ``A`` is the strict-bulk variant that operates on the selection.
        ``a`` stays visible whenever the table is non-empty — when a
        selection exists, ``A`` joins it in the footer rather than
        replacing it.
        """
        idx = self._current_cursor_idx()
        if idx is not None:
            self._allow_list_findings([self._sorted_findings[idx]])

    def action_allow_list_bulk(self) -> None:
        """Allow-list all selected findings.

        Strict bulk: requires a non-empty selection. ``check_action``
        hides this binding when no rows are selected.
        """
        if not self._selected_rows:
            self.notify("No findings selected", severity="warning")
            return
        self._allow_list_findings([self._sorted_findings[i] for i in sorted(self._selected_rows)])

    def _allow_list_findings(self, findings_to_allow: list[Finding]) -> None:
        """Open the allow-list dialog for the given findings."""
        from zeppelin.tui.dialogs import (
            AllowListDialog,
            _compute_scope_options,
            append_allow_entry,
            append_failure_notice,
            append_refusal_notice,
        )

        file_paths = [f.file_path for f in findings_to_allow]
        scope_options = _compute_scope_options(file_paths)
        count = len(findings_to_allow)

        if count == 1:
            f = findings_to_allow[0]
            display = terminal_safe(
                f"{f.rule_id} "
                f'"{f.redacted_match()}" in '
                f"{truncate_path(f.file_path, f.line_number)}"
            )
        else:
            display = f"{count} findings selected"

        def _on_allow_result(result: tuple[str, Path, str | None] | None) -> None:
            if result is None:
                return
            reason, target_dir, scope_path = result
            allow_file = target_dir / ".zeppelin-allow"
            refusal = append_refusal_notice(allow_file)
            if refusal is not None:
                self.notify(refusal, title="Not added", severity="error", timeout=10, markup=False)
                return
            try:
                for finding in findings_to_allow:
                    append_allow_entry(
                        allow_file,
                        finding.rule_id,
                        finding.match,
                        reason,
                        scope_path,
                    )
            except (NotAnAllowFileError, OSError) as exc:
                self.notify(
                    append_failure_notice(allow_file, exc),
                    title="Not added",
                    severity="error",
                    timeout=10,
                    markup=False,
                )
                # Entries written before the failure already apply.
                self.refresh_after_allowlist_write()
                return
            # Re-resolve the allow-list against the in-memory finding set —
            # picks up exact matches, rule-scoped wildcards, org entries,
            # and inline comments without re-executing plugins or touching
            # the scan cache. Replaces the previous (rule_id, match)-only
            # in-memory propagation.
            self.refresh_after_allowlist_write()
            self.notify(
                terminal_safe(f"Allow-listed: {findings_to_allow[0].rule_id}")
                if count == 1
                else f"Allow-listed {count} findings",
                markup=False,
            )

        self.app.push_screen(
            AllowListDialog(
                finding_summary=display,
                scope_options=scope_options,
                findings=findings_to_allow,
                count=count,
                scan_path=self.scan_path,
            ),
            callback=_on_allow_result,
        )

    def action_rescan(self) -> None:
        """Pop this screen and trigger a new scan to pick up allow-list changes.

        Capture cursor row, mask state, path-truncation toggle, and the
        active sort selection so the user lands back on the same triage
        context after the rescan. Selection is intentionally NOT
        preserved (Decision 4 in design.md): row indices change across
        rescans, so carrying a selection set would silently re-target
        unrelated findings.

        ``sort_column``/``sort_direction``/``visible_trust`` are
        in-memory only — never written to disk or to user config (per the
        spec's rescan-persistence requirement).
        """
        cursor_idx = self._current_cursor_idx()
        cursor_row = cursor_idx if cursor_idx is not None else 0
        restore_view_state = {
            "cursor_row": cursor_row,
            "unmasked_rows": set(self._unmasked_rows),
            "truncate_paths": self._truncate_paths,
            "sort_column": self._sort_column,
            "sort_direction": self._sort_direction,
            # JSON-safe list of level strings in severity order rather
            # than the live set: canonical for equality assertions, and
            # the rebuilt screen constructs a fresh set from it instead
            # of aliasing this screen's mutable state across the rescan.
            "visible_trust": [
                level.value for level in _TRUST_FILTER_ORDER if level in self._visible_trust
            ],
        }
        self.app.pop_screen()
        self.app.push_screen(
            ScanningScreen(
                self.scan_path,
                self.config,
                restore_view_state=restore_view_state,
            )
        )

    def action_toggle_hide_allowed(self) -> None:
        """Flip the hide-allowed view mode and redraw the table.

        Pure render concern: never modifies ``.zeppelin.toml`` or any
        allow file, never re-runs plugins, never re-resolves the
        allow-list. The full finding set is retained in memory so
        toggling back restores previously-hidden allowed rows with
        their ``[accepted]`` markers.
        """
        previous_index = self._current_cursor_idx()
        self._hide_allowed = not self._hide_allowed
        self._rebuild_table()
        self._refresh_status_bar()
        self.refresh_bindings()
        self._restore_cursor(previous_index)

    # The dual binding pattern (see BINDINGS) routes both labels to the
    # same toggle so pressing ``h`` always flips the view mode.
    action_toggle_hide_allowed_off = action_toggle_hide_allowed

    def _toggle_trust(self, level: TrustLevel) -> None:
        """Flip one trust facet and redraw the table.

        Pure render concern: never modifies ``.zeppelin.toml``, never
        re-runs plugins, never re-resolves the allow-list, and never
        affects TLP classification or the status-bar counts — those are
        computed from the unfiltered finding set.

        Every facet key routes through here, which is what makes ``3``
        and its ``l`` alias mutate one piece of state rather than two
        that can drift apart. The call sequence mirrors
        ``action_toggle_hide_allowed``: rebuild, status bar, footer,
        cursor.
        """
        previous_index = self._current_cursor_idx()
        if level in self._visible_trust:
            self._visible_trust.discard(level)
        else:
            self._visible_trust.add(level)
        self._rebuild_table()
        self._refresh_status_bar()
        self.refresh_bindings()
        self._restore_cursor(previous_index)

    def action_toggle_trust_confirmed(self) -> None:
        """Toggle visibility of ``CONFIRMED``-trust findings (``1``)."""
        self._toggle_trust(TrustLevel.CONFIRMED)

    def action_toggle_trust_review(self) -> None:
        """Toggle visibility of ``REVIEW``-trust findings (``2``)."""
        self._toggle_trust(TrustLevel.REVIEW)

    def action_toggle_trust_low(self) -> None:
        """Toggle visibility of ``LOW``-trust findings (``3``, or ``l``)."""
        self._toggle_trust(TrustLevel.LOW)

    def action_cursor_down(self) -> None:
        # j/k/Up/Down must not move the cursor or cycle the sort in
        # sort mode. The action stays bound (so DataTable doesn't see
        # the key) but no-ops here.
        if self._sort_mode:
            return
        if self._sorted_findings:
            table = self.query_one("#results-table", DataTable)
            table.action_cursor_down()

    def action_cursor_up(self) -> None:
        if self._sort_mode:
            return
        if self._sorted_findings:
            table = self.query_one("#results-table", DataTable)
            table.action_cursor_up()

    # -- Sort mode -----------------------------------------------------------

    def action_enter_sort_mode(self) -> None:
        # Guard against programmatic/race entry over an empty table even
        # though check_action also filters the binding off in that state.
        if not self._visible_findings():
            return
        self._sort_mode = True
        # Seed the selection cursor on the active sort column so a
        # single Space flips direction without prior arrow movement.
        self._sort_selection = self._sort_column
        self._update_column_headers()
        self.refresh_bindings()

    def action_exit_sort_mode(self) -> None:
        self._sort_mode = False
        # Clear the [reverse] selection highlight from the previously
        # selected column header. The active-sort arrow stays.
        self._update_column_headers()
        self.refresh_bindings()

    def action_quit_app(self) -> None:
        # Swallow the first press in sort mode so q exits sort mode
        # instead of quitting the app. The next press quits as usual.
        if self._sort_mode:
            self.action_exit_sort_mode()
            return
        super().action_quit_app()

    def _apply_sort_change(self) -> None:
        # Cursor stays at its display-row index across sorts (the
        # finding under it changes). _selected_rows and _unmasked_rows
        # are keyed by original index, so they follow findings to their
        # new rows without explicit remapping.
        self._recompute_display_order()
        try:
            table = self.query_one("#results-table", DataTable)
        except Exception:
            return
        cursor_row = table.cursor_row
        table.clear()
        self._populate_visible_rows(table)
        self._update_column_headers()
        if table.row_count:
            target = max(0, min(cursor_row, table.row_count - 1))
            table.move_cursor(row=target)
        self._refresh_status_bar()

    def _step_sort_selection(self, step: int) -> None:
        # Move the sort-mode-only selection cursor across the sortable
        # columns. The active sort (_sort_column / _sort_direction) is
        # NOT changed — that only happens when the user presses Space.
        cols = self._SORTABLE_COLUMNS
        try:
            pos = cols.index(self._sort_selection)
        except ValueError:
            pos = 0 if step > 0 else len(cols) - 1
        self._sort_selection = cols[(pos + step) % len(cols)]
        # Repaint the headers so the [reverse] highlight follows the
        # selection cursor without re-sorting the table.
        self._update_column_headers()

    def action_sort_next_column(self) -> None:
        self._step_sort_selection(1)

    def action_sort_prev_column(self) -> None:
        self._step_sort_selection(-1)

    def action_sort_apply_selection(self) -> None:
        # Space confirms the selection cursor:
        #   - same column as active sort → flip direction
        #   - different column           → set sort to selection ascending
        if self._sort_selection == self._sort_column:
            self._sort_direction = "desc" if self._sort_direction == "asc" else "asc"
        else:
            self._sort_column = self._sort_selection
            self._sort_direction = "asc"
        self._apply_sort_change()

    # -- Dynamic footer visibility ------------------------------------------

    # Actions that operate on a finding — meaningless when the visible
    # table is empty AND filtered off in sort mode.
    _FINDING_ACTIONS: ClassVar[frozenset[str]] = frozenset(
        {
            "inspect_finding",
            "toggle_selection",
            "allow_list",
            "allow_list_bulk",
            "toggle_mask",
            "toggle_mask_reveal",
            "toggle_mask_all",
            "toggle_mask_reveal_all",
            "toggle_paths",
        }
    )

    _EMPTY_TABLE_HIDDEN: ClassVar[frozenset[str]] = _FINDING_ACTIONS | frozenset(
        {"enter_sort_mode"}
    )

    _SORT_MODE_ONLY: ClassVar[frozenset[str]] = frozenset(
        {
            "exit_sort_mode",
            "sort_next_column",
            "sort_prev_column",
            "sort_apply_selection",
        }
    )

    _NORMAL_MODE_ONLY: ClassVar[frozenset[str]] = _FINDING_ACTIONS | frozenset(
        {
            "go_back",
            "toggle_hide_allowed",
            "toggle_hide_allowed_off",
            # The three trust-filter facets (and the ``l`` alias, which
            # shares ``toggle_trust_low``) are inert in sort mode.
            # Deliberately NOT in _EMPTY_TABLE_HIDDEN: the empty table is
            # reachable through these controls, so they must stay usable
            # from it.
            "toggle_trust_confirmed",
            "toggle_trust_review",
            "toggle_trust_low",
            "rescan",
            "enter_sort_mode",
        }
    )

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Filter binding visibility for the dynamic Footer."""
        if self._sort_mode:
            return action not in self._NORMAL_MODE_ONLY
        if action in self._SORT_MODE_ONLY:
            return False
        if not self._visible_findings() and action in self._EMPTY_TABLE_HIDDEN:
            return False
        if action == "allow_list_bulk":
            # ``A`` is only relevant when a selection exists; hide the
            # binding from the footer (and make it inert) otherwise so
            # the footer doesn't claim a bulk action that has no target.
            return bool(self._selected_rows)
        if action == "toggle_hide_allowed":
            return self._hide_allowed
        if action == "toggle_hide_allowed_off":
            return not self._hide_allowed
        # The trust-filter toggles need no branch here: their labels are
        # static, so they are always visible outside sort mode — which
        # the _NORMAL_MODE_ONLY check above already handles.
        if action == "toggle_mask":
            cursor_idx = self._current_cursor_idx()
            if cursor_idx is None:
                return True
            return cursor_idx not in self._unmasked_rows
        if action == "toggle_mask_reveal":
            cursor_idx = self._current_cursor_idx()
            if cursor_idx is None:
                return False
            return cursor_idx in self._unmasked_rows
        if action == "toggle_mask_all":
            if not self._sorted_findings:
                return True
            return len(self._unmasked_rows) != len(self._sorted_findings)
        if action == "toggle_mask_reveal_all":
            if not self._sorted_findings:
                return False
            return len(self._unmasked_rows) == len(self._sorted_findings)
        return True


# -- Allow-list Management screen ----------------------------------------------


class AllowListManagementScreen(ZeppelinScreen):
    """Browse, inspect, edit, and remove allow-list entries."""

    _HEADER_PREFIX = "header-"

    CSS = """
    #allowmgmt-status {
        dock: top;
        height: 1;
        padding: 0 1;
        text-style: bold;
        background: $accent;
        color: $text;
    }

    #allowmgmt-table {
        height: 1fr;
    }

    #allowmgmt-empty {
        text-align: center;
        margin-top: 3;
        color: $text-muted;
    }

    #allowmgmt-detail {
        dock: bottom;
        height: 2;
        padding: 0 1;
        background: $surface-darken-1;
    }

    #allowmgmt-allow-error-warning {
        dock: top;
        height: auto;
        padding: 0 1;
        background: darkorange;
        color: white;
        display: none;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        # Override the inherited ``escape`` description so the footer
        # reads ``Esc Menu`` for this screen instead of ``Esc Back``.
        Binding("escape", "go_back", "Menu"),
        Binding("space", "toggle_selection_or_fold", "Select", priority=True),
        Binding("R", "select_same_rule", "Same rule", priority=True),
        Binding("S", "select_stale", "Stale", priority=True),
        Binding("e", "edit_reason", "Edit reason", priority=True),
        Binding("d", "delete_entry", "Delete", priority=True),
        Binding("D", "delete_selected", "Delete selected", priority=True),
        Binding("m", "toggle_mask", "Unmask", priority=True),
        Binding("M", "toggle_mask_all", "Unmask all", priority=True),
        Binding("r", "rescan", "Re-scan", priority=True),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("down", "cursor_down", show=False, priority=True),
        Binding("up", "cursor_up", show=False, priority=True),
    ]

    def __init__(
        self,
        scan_path: Path,
        config: ZeppelinConfig,
        result: ScanResult,
        *,
        restore_view_state: dict | None = None,
    ) -> None:
        super().__init__()
        self.scan_path = scan_path
        self.config = config
        self.result = result
        self._unmasked_rows: set[str] = set()  # row keys that are unmasked
        self._entries: list[AllowEntry] = []
        self._header_keys: set[str] = set()  # row keys that are group headers
        self._row_key_to_entry: dict[str, AllowEntry] = {}
        self._inline_entries: list[InlineAllowEntry] = []
        self._inline_row_keys: set[str] = set()  # row keys for inline entries
        self._inline_row_key_to_entry: dict[str, InlineAllowEntry] = {}
        self._org_entries: list[OrgAllowEntry] = []
        self._org_row_keys: set[str] = set()  # row keys for org-level entries
        self._org_row_key_to_entry: dict[str, OrgAllowEntry] = {}
        # Selection keyed by ``id(entry)`` (not row-key strings) so it
        # survives ``_rebuild_table`` — entry-{N} keys get re-minted on
        # every rebuild but the entry objects themselves persist.
        self._selected_entry_ids: set[int] = set()
        # Collapsed local-file groups, keyed by ``source_file_rel``.
        self._collapsed_groups: set[str] = set()
        # Maps a local-file header row-key back to its group key,
        # populated during ``_rebuild_table``.
        self._header_key_to_group_key: dict[str, str] = {}
        # View state to restore after rescan. Selection and fold state
        # are intentionally NOT carried across — entries may shift
        # stale/non-stale, so silent re-targeting could mistarget.
        self._restore_view_state: dict | None = restore_view_state

    def compose(self) -> ComposeResult:
        yield Static("", id="allowmgmt-status")
        yield Static("", id="allowmgmt-allow-error-warning")
        # Table or empty message -- decided in on_mount
        yield Static(
            "",
            id="allowmgmt-detail",
        )
        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        self._load_and_populate()
        self._apply_restore_view_state()

    def _apply_restore_view_state(self) -> None:
        """Apply ``_restore_view_state`` after the table is populated.

        Restores the set of revealed-entry keys (filtered against keys
        that still exist after the rescan) and the cursor row (clamped
        to the new row count).
        """
        if self._restore_view_state is None:
            return

        # Filter unmasked keys to those that still exist post-rescan.
        saved_unmasked = self._restore_view_state.get("unmasked_rows", set())
        valid_keys = (
            set(self._row_key_to_entry.keys())
            | set(self._inline_row_key_to_entry.keys())
            | set(self._org_row_key_to_entry.keys())
        )
        self._unmasked_rows = {key for key in saved_unmasked if key in valid_keys}

        # Refresh visible match cells so restored unmask state shows up.
        for key in list(self._unmasked_rows):
            self._update_row(key)

        # Restore cursor row index, clamped to the new row count.
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        if table.row_count == 0:
            return
        cursor_row = int(self._restore_view_state.get("cursor_row", 0))
        cursor_row = max(0, min(cursor_row, table.row_count - 1))
        table.move_cursor(row=cursor_row)
        # If the saved row landed on a header, slide forward to the
        # next entry so the detail bar has something to show.
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        if row_key.value in self._header_keys:
            self._skip_to_next_entry(table)
        else:
            self._update_detail_bar(row_key.value)

    def _load_and_populate(self) -> None:
        """Load entries, mark stale, and populate the DataTable."""
        from zeppelin.allow_entries import load_allow_entries, mark_stale_entries
        from zeppelin.tui.allowlist_ops import collect_inline_entries, collect_org_entries

        self._entries = load_allow_entries(self.scan_path)
        org_config_dir = getattr(self.app, "_org_config_dir", None)
        if org_config_dir is not None:
            # An --org-config directory under the scan path — including the scan
            # path itself — has its own .zeppelin-allow walked here as a
            # repo-level file, making entries this screen shows as read-only
            # deletable through the local-row delete path. Matching the resolved
            # file path, not the directory's subtree, leaves an unrelated allow
            # file nested deeper inside it an ordinary local file.
            org_allow_file = (org_config_dir / ".zeppelin-allow").resolve()
            self._entries = [
                entry for entry in self._entries if entry.source_file.resolve() != org_allow_file
            ]
        mark_stale_entries(
            self._entries,
            self.result.findings,
            _below_threshold(self.result.suppressed),
            self.scan_path,
        )

        self._inline_entries = collect_inline_entries(self.result)
        self._org_entries = collect_org_entries(self.result)

        self._refresh_allow_warning()

        if not self._entries and not self._inline_entries and not self._org_entries:
            self._show_empty_state()
            return

        self._rebuild_table()

    def _refresh_allow_warning(self) -> None:
        """Show or hide the warning line: unparseable files and invalid entries.

        Called on load and after every action that rewrites an allow file, so
        the invalid count never describes a file as it used to be.
        """
        warnings: list[str] = []
        if self.result.allow_errors:
            warnings.append(_allow_errors_warning(len(self.result.allow_errors)))
        invalid = sum(1 for entry in self._entries if entry.invalid is not None)
        if invalid:
            what = (
                "entry is invalid and suppresses"
                if invalid == 1
                else ("entries are invalid and suppress")
            )
            warnings.append(f"Warning: {invalid} .zeppelin-allow {what} nothing (marked INVALID)")
        warning = self.query_one("#allowmgmt-allow-error-warning", Static)
        warning.update("\n".join(warnings))
        warning.display = bool(warnings)

    def _show_empty_state(self) -> None:
        """Display the empty-state message when no allow files exist."""
        status = self.query_one("#allowmgmt-status", Static)
        status.update("0 entries across 0 files")

        # Remove any existing table
        for widget in self.query("#allowmgmt-table"):
            widget.remove()
        for widget in self.query("#allowmgmt-empty"):
            widget.remove()

        empty = Static(
            literal(
                f"No .zeppelin-allow files found in {self.scan_path}.",
                "Use Scan & Review to allow-list findings.",
                "",
                "Press Esc to go back.",
            ),
            id="allowmgmt-empty",
        )
        self.mount(empty, before=self.query_one("#allowmgmt-detail"))

        detail = self.query_one("#allowmgmt-detail", Static)
        detail.update("")

        # When the DataTable is removed mid-flight from a delete action,
        # Textual's ``app.focused`` still points at the removed widget,
        # which silently swallows Esc/q until the user clicks elsewhere.
        # Defer the focus clear to after the remove() has actually run
        # so we don't get pre-empted by a re-focus on the removed table.
        self.call_after_refresh(self._clear_focus_after_empty)

    def _clear_focus_after_empty(self) -> None:
        """Drop any stale focus reference left over from the deleted DataTable."""
        with contextlib.suppress(Exception):
            self.set_focus(None)

    def _rebuild_table(self) -> None:
        """(Re)build the DataTable from the in-memory entries list.

        Clears and repopulates existing table rows rather than removing
        and remounting the widget (Textual's remove() is async, causing
        DuplicateIds if a new widget is mounted before removal completes).
        """
        from zeppelin.allow_entries import redact_match

        self._header_keys.clear()
        self._row_key_to_entry.clear()
        self._inline_row_keys.clear()
        self._inline_row_key_to_entry.clear()
        self._org_row_keys.clear()
        self._org_row_key_to_entry.clear()
        self._header_key_to_group_key.clear()

        if not self._entries and not self._inline_entries and not self._org_entries:
            # Hide table, show empty message
            for widget in self.query("#allowmgmt-table"):
                widget.display = False
            self._show_empty_state()
            return

        # Get or verify the table exists
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            # First build — table doesn't exist yet, mount it
            table = DataTable(id="allowmgmt-table", cursor_type="row")
            self.mount(table, before=self.query_one("#allowmgmt-detail"))
            table.add_column("", key="status", width=3)
            table.add_column("Rule", key="rule")
            table.add_column("Match", key="match")
            table.add_column("Reason", key="reason")
            table.add_column("Scope", key="scope")
            table.add_column("Source", key="source")

        # Clear all existing rows
        table.clear()
        table.display = True

        # Group entries by source file (preserve discovery order)
        seen_files: list[str] = []
        groups: dict[str, list[AllowEntry]] = {}
        for entry in self._entries:
            key = entry.source_file_rel
            if key not in groups:
                seen_files.append(key)
                groups[key] = []
            groups[key].append(entry)

        self.query_one("#allowmgmt-status", Static).update(self._status_bar_text())

        entry_idx = 0
        for header_idx, file_rel in enumerate(seen_files):
            file_entries = groups[file_rel]
            stale_in_group = sum(1 for e in file_entries if e.is_stale)
            group_label = printable_path(file_rel)
            if file_rel == ".zeppelin-allow":
                group_label = ".zeppelin-allow  (project root)"
            group_suffix = f"  ({len(file_entries)} entries)"
            if stale_in_group == len(file_entries):
                group_suffix += " (all stale)"

            # Header row
            hkey = f"{self._HEADER_PREFIX}{header_idx}"
            collapsed = file_rel in self._collapsed_groups
            chevron = "\u25b8" if collapsed else "\u25be"
            table.add_row(
                "",
                literal(f"{chevron} {group_label}{group_suffix}", style="dim bold"),
                "",
                "",
                "",
                "",
                key=hkey,
            )
            self._header_keys.add(hkey)
            self._header_key_to_group_key[hkey] = file_rel

            for entry in file_entries:
                rkey = f"entry-{entry_idx}"
                # Register every entry, including collapsed ones, so
                # the selection map stays addressable across folds.
                self._row_key_to_entry[rkey] = entry
                entry_idx += 1

                if collapsed:
                    continue

                match_display = (
                    entry.match if rkey in self._unmasked_rows else redact_match(entry.match)
                )
                reason_display = entry.reason or "(no reason)"
                if len(reason_display) > 40:
                    reason_display = reason_display[:37] + "..."
                scope_display = entry.path if entry.path else "\u2014"
                if entry.invalid is not None:
                    source_display = "[red]LOCAL \u2717 INVALID[/red]"
                elif entry.is_stale:
                    source_display = "[yellow]LOCAL \u26a0 STALE[/yellow]"
                else:
                    source_display = "[dim]LOCAL[/dim]"
                status_icon = self._compose_status_icon(entry)

                table.add_row(
                    status_icon,
                    literal(entry.rule_id),
                    literal(match_display),
                    literal(reason_display),
                    literal(scope_display),
                    source_display,
                    key=rkey,
                )

        # -- Org-level allow entries section (read-only) --
        if self._org_entries:
            ohkey = f"{self._HEADER_PREFIX}org"
            table.add_row(
                "",
                (
                    "[dim bold]\u25b8 Org-level allow entries (read-only)"
                    f"  ({len(self._org_entries)} entries)[/dim bold]"
                ),
                "",
                "",
                "",
                "",
                key=ohkey,
            )
            self._header_keys.add(ohkey)

            for oidx, oentry in enumerate(self._org_entries):
                okey = f"org-{oidx}"
                match_display = (
                    oentry.match if okey in self._unmasked_rows else redact_match(oentry.match)
                )
                reason_display = oentry.reason or "(no reason)"
                if len(reason_display) > 40:
                    reason_display = reason_display[:37] + "..."
                scope_display = truncate_path(oentry.file_path, oentry.line_number)
                table.add_row(
                    "",
                    literal(oentry.rule_id),
                    literal(match_display),
                    literal(reason_display),
                    literal(scope_display),
                    "[dim]ORG[/dim]",
                    key=okey,
                )
                self._org_row_keys.add(okey)
                self._org_row_key_to_entry[okey] = oentry

        # -- Inline source comments section (read-only) --
        if self._inline_entries:
            ihkey = f"{self._HEADER_PREFIX}inline"
            table.add_row(
                "",
                (
                    "[dim bold]\u25b8 Inline source comments (read-only)"
                    f"  ({len(self._inline_entries)} entries)[/dim bold]"
                ),
                "",
                "",
                "",
                "",
                key=ihkey,
            )
            self._header_keys.add(ihkey)

            for iidx, ientry in enumerate(self._inline_entries):
                ikey = f"inline-{iidx}"
                match_display = (
                    ientry.match if ikey in self._unmasked_rows else redact_match(ientry.match)
                )
                reason_display = ientry.reason or "(no reason)"
                if len(reason_display) > 40:
                    reason_display = reason_display[:37] + "..."
                scope_display = truncate_path(ientry.file_path, ientry.line_number)
                table.add_row(
                    "",
                    literal(ientry.rule_id),
                    literal(match_display),
                    literal(reason_display),
                    literal(scope_display),
                    "[dim]INLINE[/dim]",
                    key=ikey,
                )
                self._inline_row_keys.add(ikey)
                self._inline_row_key_to_entry[ikey] = ientry

        # Move cursor to first non-header row
        self._skip_to_next_entry(table)

    def _skip_to_next_entry(self, table: DataTable | None = None) -> None:
        """Move cursor forward past any header rows."""
        if table is None:
            try:
                table = self.query_one("#allowmgmt-table", DataTable)
            except Exception:
                return
        if table.row_count == 0:
            return

        # Try current position first
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        if row_key.value not in self._header_keys:
            self._update_detail_bar(row_key.value)
            return

        # Move down until we find an entry row
        for _ in range(table.row_count):
            table.action_cursor_down()
            row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
            if row_key.value not in self._header_keys:
                self._update_detail_bar(row_key.value)
                return

    def _get_current_entry(self) -> AllowEntry | None:
        """Return the AllowEntry for the currently highlighted row, or None."""
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return None
        if table.row_count == 0:
            return None
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        key = row_key.value
        if key in self._header_keys:
            return None
        return self._row_key_to_entry.get(key)

    def _update_detail_bar(self, row_key: str | None = None) -> None:
        """Update the detail bar with full information about the current entry."""
        from zeppelin.allow_entries import redact_match as _redact

        detail = self.query_one("#allowmgmt-detail", Static)
        if row_key is None or row_key in self._header_keys:
            detail.update("")
            return

        entry = self._row_key_to_entry.get(row_key)
        if entry is None:
            # Check inline entries
            inline_entry = self._inline_row_key_to_entry.get(row_key)
            if inline_entry is not None:
                match_display = (
                    inline_entry.match
                    if row_key in self._unmasked_rows
                    else _redact(inline_entry.match)
                )
                reason = inline_entry.reason or "(no reason)"
                line1 = (
                    f'Inline: {inline_entry.rule_id} "{match_display}" \u2014 reason: "{reason}"'
                )
                line_num = inline_entry.line_number or "?"
                line2 = (
                    f"Source: {escape_undecodable(inline_entry.file_path)}:{line_num}"
                    "  (read-only \u2014 edit in source code)"
                )
                detail.update(literal(line1, line2))
                return

            # Check org-level entries
            org_entry = self._org_row_key_to_entry.get(row_key)
            if org_entry is not None:
                match_display = (
                    org_entry.match if row_key in self._unmasked_rows else _redact(org_entry.match)
                )
                reason = org_entry.reason or "(no reason)"
                line1 = f'Org: {org_entry.rule_id} "{match_display}" \u2014 reason: "{reason}"'
                line_num = org_entry.line_number or "?"
                line2 = (
                    f"Source: {escape_undecodable(org_entry.file_path)}:{line_num}"
                    "  (read-only \u2014 edit in the org config repo)"
                )
                detail.update(literal(line1, line2))
                return
            detail.update("")
            return

        match_display = entry.match if row_key in self._unmasked_rows else _redact(entry.match)
        reason = entry.reason or "(no reason)"
        scope = f"  scope: {entry.path}" if entry.path else ""
        affected = (
            f"  affects {entry.affected_count} finding{'s' if entry.affected_count != 1 else ''}"
        )
        line1 = f'Entry: {entry.rule_id} "{match_display}" \u2014 reason: "{reason}"{scope}'
        source = printable_path(entry.source_file_rel)
        line2 = f"Source: {source}{affected}"
        if entry.invalid is not None:
            # Says which entry and why, so the user can fix it by hand: the
            # scanner skips it, so it suppresses nothing until then.
            line2 = (
                f"Source: {source} (entry {entry.index_in_file + 1})"
                f"  INVALID: has {entry.invalid} \u2014 suppresses nothing"
            )
        detail.update(literal(line1, line2))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Update detail bar when the cursor moves to a new row.

        Header rows are ignored here — skipping past them is handled by
        ``action_cursor_down`` / ``action_cursor_up`` which know the
        direction of travel.  Doing it here caused two bugs: stale
        queued events from table rebuilds pushed the cursor past the
        first entry, and the always-down skip trapped users navigating
        upward past the inline section header.
        """
        if event.row_key is None or event.row_key.value is None:
            return
        key = event.row_key.value
        if key in self._header_keys:
            return
        self._update_detail_bar(key)

    # -- Key actions -----------------------------------------------------------

    def _is_inline_row(self) -> bool:
        """Return True if the cursor is on an inline entry row."""
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return False
        if table.row_count == 0:
            return False
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        return row_key.value in self._inline_row_keys

    def _is_org_row(self) -> bool:
        """Return True if the cursor is on an org-level entry row."""
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return False
        if table.row_count == 0:
            return False
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        return row_key.value in self._org_row_keys

    def action_edit_reason(self) -> None:
        """Edit the reason of the currently highlighted entry."""
        if self._is_inline_row():
            self.notify(
                "Inline allows are read-only \u2014 edit the source file directly",
                severity="warning",
            )
            return
        if self._is_org_row():
            self.notify(
                "Org-level allows are read-only \u2014 edit them in the org config repo",
                severity="warning",
            )
            return

        from zeppelin.allow_entries import (
            edit_entry_reason,
            mark_stale_entries,
            reason_edit_refusal,
        )
        from zeppelin.allow_entries import redact_match as _redact
        from zeppelin.tui.dialogs import EditReasonDialog

        entry = self._get_current_entry()
        if entry is None:
            return

        refusal = reason_edit_refusal(entry)
        if refusal is not None:
            self.notify(
                terminal_safe(f"Cannot edit this reason: {refusal}"),
                severity="warning",
                markup=False,
            )
            return

        match_display = _redact(entry.match)
        summary = terminal_safe(f'{entry.rule_id} "{match_display}"')

        def _on_result(new_reason: str | None) -> None:
            if new_reason is None:
                return
            try:
                edit_entry_reason(entry, new_reason)
            except ValueError as exc:
                # The file changed since the dialog opened.
                self.notify(
                    terminal_safe(f"Cannot edit this reason: {exc}"),
                    severity="warning",
                    markup=False,
                )
                return
            # edit_entry_reason updated entry.reason and re-read its validity:
            # adding a missing reason can make an INVALID entry live, and its
            # coverage, stale mark and the warning line must say so.
            mark_stale_entries(
                [entry],
                self.result.findings,
                _below_threshold(self.result.suppressed),
                self.scan_path,
            )
            self._refresh_allow_warning()
            self._rebuild_table()
            self.refresh_bindings()
            self.notify("Reason updated")

        self.app.push_screen(
            EditReasonDialog(
                entry_summary=summary,
                current_reason=entry.reason,
            ),
            callback=_on_result,
        )

    def action_delete_entry(self) -> None:
        """Delete the currently highlighted entry after confirmation."""
        if self._is_inline_row():
            self.notify(
                "Inline allows are read-only \u2014 edit the source file directly",
                severity="warning",
            )
            return
        if self._is_org_row():
            self.notify(
                "Org-level allows are read-only \u2014 edit them in the org config repo",
                severity="warning",
            )
            return

        from zeppelin.allow_entries import redact_match as _redact
        from zeppelin.allow_entries import remove_entry, shift_positions
        from zeppelin.tui.dialogs import DeleteConfirmDialog

        entry = self._get_current_entry()
        if entry is None:
            return

        match_display = _redact(entry.match)
        body = "\n".join(
            [
                "  Remove this allow entry?",
                "",
                terminal_safe(f'  {entry.rule_id} "{match_display}"'),
                terminal_safe(f"  from {entry.source_file_rel}"),
                f"  Currently covers {entry.affected_count} finding"
                f"{'s' if entry.affected_count != 1 else ''}.",
            ]
        )

        def _on_result(confirmed: bool) -> None:
            if not confirmed:
                return
            try:
                file_deleted = remove_entry(entry)
            except ValueError as exc:
                self.notify(
                    terminal_safe(f"Cannot remove this entry: {exc}"),
                    severity="warning",
                    markup=False,
                )
                return
            self._entries.remove(entry)
            shift_positions(self._entries, [entry])
            self._selected_entry_ids.discard(id(entry))
            self._refresh_allow_warning()
            self._rebuild_table()
            self.refresh_bindings()
            if file_deleted:
                self.notify("Entry removed, file deleted")
            else:
                self.notify("Entry removed")

        self.app.push_screen(
            DeleteConfirmDialog(body_text=body, affected_count=entry.affected_count),
            callback=_on_result,
        )

    _DIALOG_LIST_CAP: ClassVar[int] = 20

    def action_delete_selected(self) -> None:
        """Delete every selected entry after confirmation.

        Replaces the previous ``delete_all_stale`` shortcut: the
        equivalent flow is now ``S`` (select all stale) then ``D``
        (delete selected), which lets the user exclude individual stale
        entries from the cleanup before confirming.
        """
        from zeppelin.allow_entries import apply_removals, shift_positions
        from zeppelin.allow_entries import redact_match as _redact
        from zeppelin.tui.dialogs import DeleteConfirmDialog

        if not self._selected_entry_ids:
            self.notify("No entries selected", severity="warning")
            return

        # Iterate ``_row_key_to_entry`` (insertion order preserves
        # group-then-row layout) so the dialog list matches table order.
        selected_entries: list[AllowEntry] = [
            entry
            for entry in self._row_key_to_entry.values()
            if id(entry) in self._selected_entry_ids
        ]

        n = len(selected_entries)
        lines = [f"  Remove {n} entr{'ies' if n != 1 else 'y'}?\n"]
        lines.append("  Selected entries:")
        cap = self._DIALOG_LIST_CAP
        for entry in selected_entries[:cap]:
            match_display = _redact(entry.match)
            lines.append(
                terminal_safe(f'    {entry.rule_id} "{match_display}" in {entry.source_file_rel}')
            )
        if n > cap:
            lines.append(f"    \u2026 and {n - cap} more")
        body = "\n".join(lines)

        affected_total = sum(e.affected_count for e in selected_entries)

        def _on_result(confirmed: bool) -> None:
            if not confirmed:
                return
            applied = apply_removals(selected_entries)
            removed = applied.removed_entries
            deleted_ids = {id(e) for e in removed}
            self._entries = [e for e in self._entries if id(e) not in deleted_ids]
            shift_positions(self._entries, removed)
            self._selected_entry_ids.clear()
            self._refresh_allow_warning()
            self._rebuild_table()
            self.refresh_bindings()
            for file in (*applied.skipped, *applied.failed):
                source = printable_path(file.entries[0].source_file_rel)
                self.notify(
                    terminal_safe(f"Nothing removed from {source}: it {file.detail}"),
                    severity="warning",
                    markup=False,
                )
            if not removed:
                return
            msg = f"Removed {len(removed)} entr{'ies' if len(removed) != 1 else 'y'}"
            if applied.deleted:
                k = len(applied.deleted)
                fplural = "s" if k != 1 else ""
                msg += f" ({k} file{fplural} deleted)"
            self.notify(msg)

        self.app.push_screen(
            DeleteConfirmDialog(body_text=body, affected_count=affected_total),
            callback=_on_result,
        )

    # -- Bulk-selection primitives --------------------------------------------

    def action_toggle_selection_or_fold(self) -> None:
        """Dispatch ``space`` based on the cursor row's key prefix.

        On a local entry row → toggle the row's entry in
        ``_selected_entry_ids``, refresh the status column, advance the
        cursor.

        On a local-file group header → toggle the group's membership in
        ``_collapsed_groups`` and rebuild the table.

        On read-only rows (inline / org) and on the org/inline section
        headers → no-op. Selection markers and fold state remain unchanged.
        """
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        if table.row_count == 0:
            return

        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        key = row_key.value
        if key is None:
            return

        if key in self._header_keys:
            group = self._header_key_to_group_key.get(key)
            if group is None:
                return  # org / inline section headers — no fold
            if group in self._collapsed_groups:
                self._collapsed_groups.discard(group)
            else:
                self._collapsed_groups.add(group)
            self._rebuild_table()
            self.refresh_bindings()
            self._reanchor_cursor_on_key(key)
            return

        entry = self._row_key_to_entry.get(key)
        if entry is None:
            return  # inline / org / unknown row

        eid = id(entry)
        if eid in self._selected_entry_ids:
            self._selected_entry_ids.discard(eid)
        else:
            self._selected_entry_ids.add(eid)

        self._refresh_status_icon(key, entry)
        self._refresh_status_bar()
        self.refresh_bindings()

        # Advance to next visible row (skipping headers) unless already last.
        if table.cursor_row < table.row_count - 1:
            table.action_cursor_down()
            new_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
            if new_key.value in self._header_keys and table.cursor_row < table.row_count - 1:
                table.action_cursor_down()

    def action_select_same_rule(self) -> None:
        """Smart-toggle every local entry sharing the cursor row's
        ``(source_file_rel, rule_id)`` pair.

        No-op on header / inline / org rows.
        """
        cursor_entry = self._get_current_entry()
        if cursor_entry is None:
            return

        target_entries = [
            entry
            for entry in self._row_key_to_entry.values()
            if entry.source_file_rel == cursor_entry.source_file_rel
            and entry.rule_id == cursor_entry.rule_id
        ]
        self._apply_smart_toggle(target_entries)

    def action_select_stale(self) -> None:
        """Smart-toggle every stale local entry across all groups.

        Auto-expands any collapsed group containing target rows when
        the action is additive, so newly-selected rows stay visible.
        """
        target_entries = [entry for entry in self._row_key_to_entry.values() if entry.is_stale]
        self._apply_smart_toggle(target_entries, auto_expand=True)

    def _apply_smart_toggle(
        self, target_entries: list[AllowEntry], *, auto_expand: bool = False
    ) -> None:
        """Toggle ``target_entries`` against ``_selected_entry_ids``.

        If every target is already selected, deselect them all.
        Otherwise add the missing ones to the selection.

        ``auto_expand=True`` removes any collapsed groups that contain
        target rows when the action is additive, so the new ``*``
        markers are visible after the toggle.
        """
        if not target_entries:
            return

        target_ids = {id(e) for e in target_entries}
        is_additive = not target_ids.issubset(self._selected_entry_ids)
        if is_additive:
            self._selected_entry_ids |= target_ids
        else:
            self._selected_entry_ids -= target_ids

        rebuild = (
            auto_expand
            and is_additive
            and bool({e.source_file_rel for e in target_entries} & self._collapsed_groups)
        )
        if rebuild:
            self._collapsed_groups -= {e.source_file_rel for e in target_entries}
            self._rebuild_table()
        else:
            for key, entry in self._row_key_to_entry.items():
                if id(entry) in target_ids:
                    self._refresh_status_icon(key, entry)
        self._refresh_status_bar()
        self.refresh_bindings()

    def _compose_status_icon(self, entry: AllowEntry) -> str:
        """Build the status-column glyph: ``*``, ``⚠``, ``*⚠``, or ``""``."""
        selected = id(entry) in self._selected_entry_ids
        if selected and entry.is_stale:
            return "*\u26a0"
        if selected:
            return "*"
        if entry.is_stale:
            return "\u26a0"
        return ""

    def _refresh_status_icon(self, row_key: str, entry: AllowEntry) -> None:
        """Re-render the status column for ``row_key``.

        No-op when the row is currently hidden (group collapsed).
        """
        if entry.source_file_rel in self._collapsed_groups:
            return
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        with contextlib.suppress(Exception):
            table.update_cell(row_key, "status", self._compose_status_icon(entry))

    def _status_bar_text(self) -> str:
        """Compose the status-bar summary string."""
        entry_count = len(self._entries)
        file_count = len({e.source_file_rel for e in self._entries})
        stale_count = sum(1 for e in self._entries if e.is_stale)
        stale_text = f" | {stale_count} stale" if stale_count else ""
        if stale_count == entry_count and entry_count > 0:
            stale_text = f" | {stale_count} stale (all entries are stale)"
        inline_text = f" | {len(self._inline_entries)} inline" if self._inline_entries else ""
        org_text = f" | {len(self._org_entries)} org" if self._org_entries else ""
        sel = len(self._selected_entry_ids)
        sel_text = f" | {sel} selected" if sel else ""
        return (
            f"{entry_count} entries across {file_count} files"
            f"{stale_text}{inline_text}{org_text}{sel_text}"
        )

    def _refresh_status_bar(self) -> None:
        """Re-render the status bar with the current summary."""
        with contextlib.suppress(Exception):
            self.query_one("#allowmgmt-status", Static).update(self._status_bar_text())

    def _reanchor_cursor_on_key(self, target_key: str) -> None:
        """Move the cursor back to the row whose key is ``target_key``.

        Used after ``_rebuild_table`` so a fold toggle on a header row
        leaves the cursor visually anchored on that header.
        """
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        with contextlib.suppress(Exception):
            row_idx = table.get_row_index(target_key)
            table.move_cursor(row=row_idx)

    def action_toggle_mask(self) -> None:
        """Toggle masking on the currently highlighted entry."""
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        if table.row_count == 0:
            return

        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        key = row_key.value
        if key in self._header_keys:
            return

        if key in self._unmasked_rows:
            self._unmasked_rows.discard(key)
        else:
            self._unmasked_rows.add(key)

        self._update_row(key)
        self._update_detail_bar(key)

    def action_toggle_mask_all(self) -> None:
        """Toggle masking on all entry rows at once."""
        all_entry_keys = (
            set(self._row_key_to_entry.keys())
            | set(self._inline_row_key_to_entry.keys())
            | set(self._org_row_key_to_entry.keys())
        )
        if self._unmasked_rows >= all_entry_keys:
            self._unmasked_rows.clear()
        else:
            self._unmasked_rows = set(all_entry_keys)

        for key in all_entry_keys:
            self._update_row(key)

    def _update_row(self, row_key: str) -> None:
        """Update a single row's match column based on mask state."""
        from zeppelin.allow_entries import redact_match

        entry = self._row_key_to_entry.get(row_key)
        inline_entry = self._inline_row_key_to_entry.get(row_key)
        org_entry = self._org_row_key_to_entry.get(row_key)
        if entry is None and inline_entry is None and org_entry is None:
            return

        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return

        if entry is not None:
            match_val = entry.match
        elif inline_entry is not None:
            match_val = inline_entry.match
        else:
            match_val = org_entry.match
        match_display = match_val if row_key in self._unmasked_rows else redact_match(match_val)
        table.update_cell(row_key, "match", literal(match_display))

    def action_rescan(self) -> None:
        """Pop this screen, run a new scan, and push a fresh management screen.

        Capture cursor row and the set of revealed-entry keys so the
        user lands back in the same triage context after the rescan.
        Stale unmasked keys (entries that no longer exist) are filtered
        out by the receiving screen.
        """
        cursor_row = 0
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
            cursor_row = table.cursor_coordinate.row
        except Exception:
            pass
        # AllowListManagementScreen has no path-truncation toggle and
        # no row selection; only cursor row and revealed-entry keys
        # need to round-trip through the rescan.
        restore_view_state = {
            "cursor_row": cursor_row,
            "unmasked_rows": set(self._unmasked_rows),
        }
        self.app.pop_screen()
        # Push a ScanningScreen; on completion it stores the result and
        # we need to open a fresh management screen.
        # Use a special callback flow via the scanning screen.
        self.app.push_screen(
            _RescanThenManageScreen(
                self.scan_path,
                self.config,
                restore_view_state=restore_view_state,
            ),
        )

    def action_cursor_down(self) -> None:
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        if table.row_count == 0:
            return
        table.action_cursor_down()
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        if row_key.value in self._header_keys:
            table.action_cursor_down()

    def action_cursor_up(self) -> None:
        try:
            table = self.query_one("#allowmgmt-table", DataTable)
        except Exception:
            return
        if table.row_count == 0:
            return
        table.action_cursor_up()
        row_key, _ = table.coordinate_to_cell_key(table.cursor_coordinate)
        if row_key.value in self._header_keys:
            table.action_cursor_up()

    # -- Dynamic footer visibility -------------------------------------------

    # Bindings whose actions are no-ops when no local entry rows are
    # currently visible (every entry deleted, or only inline / org rows
    # remain). Hidden from the footer in that state. ``toggle_mask`` /
    # ``toggle_mask_all`` are intentionally NOT hidden — they still
    # operate on inline and org rows.
    _EMPTY_LOCAL_HIDDEN: ClassVar[frozenset[str]] = frozenset(
        {
            "toggle_selection_or_fold",
            "select_same_rule",
            "select_stale",
            "delete_selected",
            "edit_reason",
            "delete_entry",
        }
    )

    def _has_local_entries(self) -> bool:
        """True when at least one local entry exists in the screen.

        Collapsed groups still count — the user can expand them at any
        time, so the corresponding bindings remain useful.
        """
        return bool(self._row_key_to_entry)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        """Filter binding visibility for the dynamic Footer.

        When no local entries exist (every entry deleted, or only
        inline / org rows present), hide every binding whose action is
        a no-op in that state — leaving navigation, rescan, menu,
        quit, help, and the mask actions (which still operate on
        inline / org rows).
        """
        return self._has_local_entries() or action not in self._EMPTY_LOCAL_HIDDEN


# -- Rescan-then-manage helper screen ------------------------------------------


class _RescanThenManageScreen(ZeppelinScreen):
    """Internal screen: runs a scan, then pushes AllowListManagementScreen.

    Reuses the ScanningScreen visuals, but on completion replaces itself
    with the management screen instead of ResultsScreen.
    """

    CSS = """
    _RescanThenManageScreen {
        align: center middle;
    }

    #rescan-box {
        width: 48;
        height: auto;
        border: round $accent;
        padding: 1 2;
        align: center middle;
    }

    #rescan-label {
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #rescan-path {
        text-align: center;
        color: $text-muted;
        margin-bottom: 1;
    }

    #rescan-status {
        text-align: center;
        color: $text-muted;
        margin-top: 1;
    }

    LoadingIndicator {
        height: 3;
    }
    """

    def __init__(
        self,
        scan_path: Path,
        config: ZeppelinConfig,
        *,
        restore_view_state: dict | None = None,
    ) -> None:
        super().__init__()
        self.scan_path = scan_path
        self.config = config
        # When a rescan is initiated from
        # ``AllowListManagementScreen`` we forward the captured view
        # state through this screen to the new management screen so
        # the user lands back on the same row / mask context.
        self._restore_view_state: dict | None = restore_view_state

    def compose(self) -> ComposeResult:
        yield Container(
            Label("Re-scanning...", id="rescan-label"),
            Label(literal(str(self.scan_path)), id="rescan-path"),
            Center(LoadingIndicator()),
            Label("Discovering files...", id="rescan-status"),
            id="rescan-box",
        )
        yield Footer(show_command_palette=False, compact=True)

    def on_mount(self) -> None:
        self._run_scan()

    def _update_status(self, message: str) -> None:
        self.query_one("#rescan-status", Label).update(literal(message))

    @work(thread=True)
    def _run_scan(self) -> None:
        try:

            def progress_callback(message: str) -> None:
                self.app.call_from_thread(self._update_status, message)

            discover_plugins()
            org_config_dir = getattr(self.app, "_org_config_dir", None)
            scanner = Scanner(
                self.config,
                cache_mode=self.config.cache,
                org_config_dir=org_config_dir,
            )
            result = scanner.scan(self.scan_path, progress_callback=progress_callback)
            self.app.call_from_thread(self._on_scan_complete, result)
        except KeyboardInterrupt:
            raise
        except FatalPluginError as exc:
            self.app.call_from_thread(self._on_fatal_plugin_error, exc)
        except SymlinkRefusedError as exc:
            self.app.call_from_thread(self._on_symlink_refused, exc)
        except BaseException as exc:
            self.app._pending_crash = exc  # type: ignore[attr-defined]
            self.app.exit()

    def _on_fatal_plugin_error(self, exc: FatalPluginError) -> None:
        self.app.notify(
            terminal_safe(f"Plugin '{exc.plugin_name}' failed: {exc}"),
            title="Rescan aborted",
            severity="error",
            timeout=10,
            markup=False,
        )
        self.app.pop_screen()

    def _on_symlink_refused(self, exc: SymlinkRefusedError) -> None:
        self.app.notify(
            terminal_safe(str(exc)),
            title="Rescan aborted",
            severity="error",
            timeout=10,
            markup=False,
        )
        self.app.pop_screen()

    def _on_scan_complete(self, result: ScanResult) -> None:
        self.app.last_scan_result = result  # type: ignore[attr-defined]
        self.app.pop_screen()
        self.app.push_screen(
            AllowListManagementScreen(
                self.scan_path,
                self.config,
                result,
                restore_view_state=self._restore_view_state,
            )
        )
