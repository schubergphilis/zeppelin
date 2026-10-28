"""Main Textual application for Zeppelin interactive mode."""

from pathlib import Path

from textual.app import App

from zeppelin.config import ZeppelinConfig
from zeppelin.models import ScanResult

from .screens import MainMenuScreen


class ZeppelinApp(App[None]):
    """Zeppelin interactive TUI application."""

    TITLE = "Zeppelin"

    CSS = """
    Screen {
        background: $surface;
    }
    """

    # No App-level ``q`` binding: every non-modal screen inherits ``q``
    # via :class:`zeppelin.tui.base.ZeppelinScreen`, so ``q`` is the
    # screen's responsibility and renders consistently in the footer.
    # ``Ctrl+Q`` (inherited from :class:`textual.app.App`) keeps working;
    # the override of :meth:`action_quit` below preserves the
    # dirty-state confirmation for ``SettingsScreen`` on that path.

    def __init__(
        self,
        scan_path: Path,
        config: ZeppelinConfig,
        org_config_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self.scan_path = scan_path.resolve()
        self.config = config
        self._org_config_dir = org_config_dir
        self.last_scan_result: ScanResult | None = None
        self._pending_crash: BaseException | None = None

    def on_mount(self) -> None:
        """Push the main menu screen on startup."""
        self.push_screen(MainMenuScreen(self.scan_path, self.config))

    async def action_quit(self) -> None:
        """Quit, but check the screen stack for unsaved Settings first.

        This handles the ``Ctrl+Q`` path (inherited from
        :class:`textual.app.App`). Screen-level ``q`` is routed via
        :meth:`ZeppelinScreen.action_quit_app`, which the
        :class:`SettingsScreen` overrides with the same dirty check.

        ``self.screen`` returns the topmost screen, which may be a modal
        sitting on top of a dirty Settings screen. Walk the stack so a
        modal does not let ``Ctrl+Q`` bypass the confirmation dialog.
        """
        from .settings import SettingsScreen

        for screen in self.screen_stack:
            if isinstance(screen, SettingsScreen) and screen._dirty:
                screen.action_quit_app()
                return
        self.exit()

    def on_exception(self, error: Exception) -> None:
        """Store the exception for the CLI wrapper to report after app exits."""
        self._pending_crash = error
        self.exit()
