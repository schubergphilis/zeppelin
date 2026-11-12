"""Main Textual application for Zeppelin interactive mode."""

from pathlib import Path

from textual.app import App

from zeppelin.config import CommandLineOverrides, ZeppelinConfig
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
        cli_overrides: CommandLineOverrides | None = None,
    ) -> None:
        """*config* is the file-derived configuration (defaults, org, repo).

        Two configurations are kept apart for the whole session:

        - ``file_config``: *config* as loaded from the configuration files,
          without command-line overrides. The settings screen edits and saves
          this one, so a command-line flag can never be written to the
          repository file.
        - ``config``: the effective configuration, ``file_config`` with
          *cli_overrides* applied. Every scan in the session uses this one.

        Update both through :meth:`set_file_config`.
        """
        super().__init__()
        self.scan_path = scan_path.resolve()
        self.cli_overrides = cli_overrides if cli_overrides is not None else CommandLineOverrides()
        self.file_config = config
        self.config = self.cli_overrides.applied(config)
        self._org_config_dir = org_config_dir
        self.last_scan_result: ScanResult | None = None
        self._pending_crash: BaseException | None = None

    def set_file_config(self, config: ZeppelinConfig) -> None:
        """Replace the file-derived configuration and re-derive the effective one.

        Called by the settings screen after a save: the command-line overrides
        stay in force on top of the saved values for the rest of the session.
        """
        self.file_config = config
        self.config = self.cli_overrides.applied(config)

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
