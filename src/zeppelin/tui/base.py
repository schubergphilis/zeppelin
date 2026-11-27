"""Shared base class and helpers for Zeppelin TUI screens."""

from pathlib import Path
from typing import ClassVar

from rich.text import Text
from textual.binding import Binding, BindingType
from textual.screen import Screen

from zeppelin.pathutil import escape_undecodable, terminal_safe


def truncate_path(path: str, line: int | None) -> str:
    """Produce a truncated file:line string for compact display.

    If the path has more than 3 segments, show ``first/[..]/parent/file.ext:line``.
    Short paths are returned unchanged.

    Examples:
        >>> truncate_path("src/app/utils/data/users.csv", 3)
        'src/[..]/data/users.csv:3'
        >>> truncate_path("config/.env", 5)
        'config/.env:5'
        >>> truncate_path("a/b/c/d/e/f.py", 10)
        'a/[..]/e/f.py:10'

    A name that is not valid UTF-8 is shown in its printable spelling.
    """
    path = escape_undecodable(path)
    parts = Path(path).parts
    line_suffix = f":{line}" if line is not None else ":?"

    if len(parts) <= 3:
        return f"{path}{line_suffix}"

    # first / [..] / parent / file
    truncated = f"{parts[0]}/[..]/{parts[-2]}/{parts[-1]}"
    return f"{truncated}{line_suffix}"


def literal(*lines: object, style: str = "") -> Text:
    """Text from the scanned repository, for a widget, a table cell or a dialog.

    Each line is made terminal-safe, and the result is a ``Text``, which is
    shown as written. A ``str`` is read as markup instead, so a file name or a
    matched value could restyle the view, add a link that runs an action, or
    stop the screen from rendering.
    """
    return Text("\n".join(terminal_safe(str(line)) for line in lines), style=style)


def edited(original: str, submitted: str) -> str:
    """The value an edit field stands for when it was prefilled with *original*.

    The field shows the terminal-safe spelling of *original*. Submitted as it
    was shown, it stands for *original* itself, so confirming without typing
    never rewrites a stored value. Changed text is taken as typed. Surrounding
    whitespace is no change: every caller strips it before saving.
    """
    return original if submitted.strip() == terminal_safe(original).strip() else submitted


class ZeppelinScreen(Screen):
    """Common chrome for every non-modal Zeppelin screen.

    Provides the screen-level bindings that the proposal makes universal
    on the TUI: ``escape`` to go back, ``q`` to quit, and ``?`` / ``F1``
    to open Textual's built-in help panel. Subclasses keep responsibility
    for mounting :class:`textual.widgets.Footer` themselves -- the
    explicit ``yield Footer()`` is preserved so that the chrome layout
    remains visible in each screen's ``compose`` rather than hidden in a
    base-class hook.

    ``ModalScreen`` subclasses deliberately do NOT inherit from this
    class: pulling up a help panel on top of an open modal is bad UX.
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        # priority=True so Esc/q always reach the screen-level action even
        # when a child widget has focus — including hidden DataTables left
        # over from emptied lists (e.g. AllowListManagementScreen after
        # deleting the last entry, where the table is hidden but otherwise
        # claims keystrokes).
        Binding("escape", "go_back", "Back", priority=True),
        Binding("q", "quit_app", "Quit", priority=True),
        # Textual splits comma-separated keys into separate bindings, so
        # both ``?`` and ``F1`` appear in the footer and the help panel.
        Binding("question_mark,f1", "show_help_panel", "Help"),
    ]

    def action_go_back(self) -> None:
        """Pop the current screen unless it is the root of the stack."""
        if len(self.app.screen_stack) > 1:
            self.app.pop_screen()

    def action_quit_app(self) -> None:
        """Exit the application."""
        self.app.exit()

    def action_show_help_panel(self) -> None:
        """Toggle Textual's right-docked help panel.

        ``App.action_show_help_panel`` is idempotent: pressing ``?`` while
        the panel is already mounted is a no-op. The panel is mounted as
        a child of the active screen, so detect it via ``self.query``
        and call ``action_hide_help_panel`` instead so the same key
        opens and closes the surface.
        """
        if self.query("HelpPanel"):
            self.app.action_hide_help_panel()
        else:
            self.app.action_show_help_panel()
