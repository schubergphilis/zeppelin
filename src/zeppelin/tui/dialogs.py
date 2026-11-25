"""TUI dialog screens for Zeppelin interactive mode.

Contains the FindingInspectorScreen and AllowListDialog (modal).
"""

from pathlib import Path
from typing import ClassVar

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Container, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Input, Label, ListItem, ListView, Static

from zeppelin.allow_entries import (
    NewAllowEntry,
    NotAnAllowFileError,
    append_allow_entries,
    append_refusal,
)
from zeppelin.fileutil import decode, open_regular
from zeppelin.models import AllowSource, Category, Finding
from zeppelin.pathutil import escape_undecodable, printable_path, terminal_safe
from zeppelin.redaction import public_description, public_metadata
from zeppelin.tui.base import edited, literal, truncate_path

# -- Helpers -------------------------------------------------------------------


def _allow_source_label(source: AllowSource | None) -> str:
    """Return a short human-readable label for an AllowSource value."""
    if source is None:
        return ""
    return {
        AllowSource.FILE: "file",
        AllowSource.ORG_FILE: "org file",
        AllowSource.INLINE: "inline",
    }.get(source, source.value)


def _read_source_context(
    scan_path: Path, file_path: str, line_number: int | None, context_lines: int = 5
) -> list[tuple[int, str, bool]]:
    """Read source lines around a finding's location.

    Returns a list of (line_number, line_text, is_finding_line) tuples.
    Returns an empty list if the file cannot be read.
    """
    if line_number is None:
        return []

    fh = open_regular(scan_path / file_path)
    if fh is None:
        return []

    try:
        with fh:
            lines = decode(fh.read()).splitlines()
    except Exception:
        return []

    if line_number < 1 or line_number > len(lines):
        return []

    start = max(0, line_number - 1 - context_lines)
    end = min(len(lines), line_number + context_lines)

    result = []
    for i in range(start, end):
        is_finding = i == line_number - 1
        result.append((i + 1, lines[i], is_finding))
    return result


def _format_source_context(context: list[tuple[int, str, bool]]) -> Text:
    """Format source context lines for display, the finding's line number highlighted.

    The source lines are shown as written (see ``literal``), with tabs expanded.
    """
    if not context:
        return Text("Source not available", style="dim")

    # Determine the width needed for line numbers
    max_line_num = max(ln for ln, _, _ in context)
    num_width = len(str(max_line_num))

    lines = []
    for line_num, text, is_finding in context:
        num_str = str(line_num).rjust(num_width)
        number = Text(f" {num_str} ", style="bold reverse" if is_finding else "dim")
        lines.append(Text.assemble(number, " ", literal(text.expandtabs())))
    return Text("\n").join(lines)


def _compute_depth_options(file_paths: list[str], scan_path: Path) -> list[tuple[Path, str]]:
    """Compute directory depth options for allow-list placement.

    For a single finding, walks from the finding's parent directory up to
    the scan root. For multiple findings, uses the common ancestor.

    Returns a list of (absolute_dir_path, display_label) tuples, from
    closest to root.
    """
    if not file_paths:
        return []

    # Compute common ancestor of all finding paths
    path_parents = [Path(fp).parent for fp in file_paths]
    if len(path_parents) == 1:
        common = path_parents[0]
    else:
        # Find the common ancestor by comparing path parts
        parts_lists = [p.parts for p in path_parents]
        common_parts: list[str] = []
        for segments in zip(*parts_lists, strict=False):
            if len(set(segments)) == 1:
                common_parts.append(segments[0])
            else:
                break
        common = Path(*common_parts) if common_parts else Path(".")

    # Walk from common ancestor up to project root
    options: list[tuple[Path, str]] = []
    current = common

    while True:
        abs_dir = scan_path / current
        rel_display = str(current / ".zeppelin-allow")
        if rel_display.startswith("./"):
            rel_display = rel_display[2:]

        label = rel_display
        if current == common and len(file_paths) == 1:
            label += "  (closest)"
        elif current == common:
            label += "  (common ancestor)"

        if str(current) == ".":
            label = ".zeppelin-allow  (project root)"

        options.append((abs_dir, label))

        if str(current) == ".":
            break
        parent = current.parent
        if parent == current:
            break
        current = parent

    return options


def _compute_scope_options(file_paths: list[str]) -> list[tuple[str | None, str]]:
    """Compute scope options for the allow-list dialog.

    Returns a list of ``(path_value, display_label)`` tuples.
    ``path_value`` is ``None`` for "Entire project", a directory string
    (ending with ``/``) for directory scope, or a file path string for
    file scope.

    For a single finding, offers: entire project, first directory
    component, and exact file. For multiple findings from different
    files, offers only entire project and custom.

    Every value is in the printable spelling (``escape_undecodable``): it is
    written into a UTF-8 allow file and compared with ``display_path``.
    """
    file_paths = [escape_undecodable(fp) for fp in file_paths]
    options: list[tuple[str | None, str]] = [
        (None, "Entire project"),
    ]

    if not file_paths:
        options.append((None, "Custom..."))
        return options

    unique_paths = list(dict.fromkeys(file_paths))  # deduplicate, preserve order

    if len(unique_paths) == 1:
        fp = unique_paths[0]
        parts = Path(fp).parts

        # Add first directory component if the file is inside a directory
        if len(parts) > 1:
            first_dir = parts[0] + "/"
            options.append((first_dir, first_dir))

        # Add exact file path
        options.append((fp, fp))
    else:
        # Bulk: multiple different files — only entire project + custom
        pass

    options.append((None, "Custom..."))
    return options


def append_refusal_notice(allow_file: Path) -> str | None:
    """The message for refusing to add an entry to *allow_file*, or ``None`` when one may be added.

    Callers check before writing: an entry added to a file that is not an
    allow file would not be used, and the finding would stay active. The text
    is terminal-safe; show it with ``markup=False``.
    """
    problem = append_refusal(allow_file)
    if problem is None:
        return None
    return append_failure_notice(allow_file, NotAnAllowFileError(allow_file, problem))


def append_failure_notice(allow_file: Path, error: NotAnAllowFileError | OSError) -> str:
    """The message for an entry that was not added to *allow_file* because of *error*.

    ``OSError`` is a file or directory that cannot be written: the file is
    replaced through a new file next to it, so its directory has to be
    writable as well. Show it with ``markup=False``.
    """
    shown = printable_path(allow_file)
    if isinstance(error, NotAnAllowFileError):
        return terminal_safe(
            f"{shown} is not a Zeppelin allow file, so no entry can be added "
            f"to it: {error.problem}. Fix or remove the file first."
        )
    return terminal_safe(
        f"No entry can be added to {shown}: {error.strerror or error}. "
        "The file and its directory must be writable."
    )


def location_refusal(scan_path: Path, target_dir: Path) -> str | None:
    """Why no allow file may be written in *target_dir*, or ``None`` when one may.

    A location the user types is refused when it leaves the scanned
    directory, or when a directory on the way from the scan root to it is a
    symlink: such a link is repository content, and an entry written behind
    it would put an unmasked match where the link points.
    """
    root = scan_path.resolve()
    outside = f"it lies outside the scanned directory {printable_path(root)}"
    try:
        parts = target_dir.relative_to(scan_path).parts
    except ValueError:
        return outside
    current = scan_path
    for part in parts:
        current = current / part
        if current.is_symlink():
            return (
                f"{printable_path(current)} is a symbolic link, "
                "and an allow file is not written through a link"
            )
    if not target_dir.resolve().is_relative_to(root):
        return outside
    return None


def append_allow_entry(
    allow_file: Path,
    rule_id: str,
    match: str,
    reason: str,
    path: str | None = None,
) -> None:
    """Append one [[allow]] entry for the allow-list dialog.

    Validates the dialog input (reasons must be ASCII), then delegates the
    write to :func:`zeppelin.allow_entries.append_allow_entries`, the writer
    shared with ``zeppelin baseline``. When *path* is non-empty the entry is
    scoped to that directory (trailing ``/``) or exact file.

    *match* and *path* are written in their printable spelling
    (``escape_undecodable``), the spelling allow-list matching compares
    against: a file name that is not valid UTF-8 cannot be written to the
    UTF-8 allow file as is, and the shared writer refuses it.
    """
    match = escape_undecodable(match)
    path = escape_undecodable(path) if path else path
    if not reason.isascii():
        raise ValueError("Reason must contain only ASCII characters")
    append_allow_entries(allow_file, [NewAllowEntry(rule_id, match, reason, path)])


# -- Finding Inspector ---------------------------------------------------------


class FindingInspectorScreen(Screen):
    """Full-screen view of a single finding with source context and metadata."""

    CSS = """
    FindingInspectorScreen {
        background: $surface;
    }

    #inspector-title {
        dock: top;
        height: 1;
        padding: 0 1;
        text-style: bold;
        background: $accent;
        color: $text;
    }

    #inspector-scroll {
        height: 1fr;
        padding: 0 1;
    }

    .inspector-section-header {
        text-style: bold;
        margin-top: 1;
        color: $accent;
    }

    .inspector-section-body {
        margin-left: 2;
        margin-bottom: 1;
    }

    #inspector-keybindings {
        dock: bottom;
        height: 1;
        padding: 0 1;
        background: $surface-darken-2;
        color: $text-muted;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "go_back", "Back", show=False),
        Binding("q", "quit_app", "Quit", show=False),
        Binding("a", "allow_list", "Allow-list", show=False, priority=True),
    ]

    def __init__(
        self,
        finding: Finding,
        scan_path: Path,
        finding_index: int,
    ) -> None:
        super().__init__()
        self.finding = finding
        self.scan_path = scan_path
        self.finding_index = finding_index

    def compose(self) -> ComposeResult:
        f = self.finding
        title = f"Finding: {f.rule_id} in {f.display_path}:{f.line_number or '?'}"
        yield Static(literal(title), id="inspector-title")

        with VerticalScroll(id="inspector-scroll"):
            # Section 1: Source Context
            yield Static("Source Context", classes="inspector-section-header")
            context = _read_source_context(self.scan_path, f.file_path, f.line_number)
            yield Static(_format_source_context(context), classes="inspector-section-body")

            # Section 2: Match (full, unmasked)
            yield Static("Match", classes="inspector-section-header")
            yield Static(literal(f"  {f.match}"), classes="inspector-section-body")

            # Section 3: Details
            yield Static("Details", classes="inspector-section-header")
            details_lines = [
                f"  Category:    {f.category.value.upper()}",
                f"  Rule ID:     {f.rule_id}",
            ]
            conf_str = f"{f.confidence:.0%}"
            if f.original_confidence is not None:
                conf_str += f" (original: {f.original_confidence:.0%})"
            details_lines.append(f"  Confidence:  {conf_str}")
            trust = f.trust_level.value.upper() if f.trust_level else "?"
            details_lines.append(f"  Trust Level: {trust}")
            details_lines.append(f"  Severity:    {f.severity.value.upper()}")
            details_lines.append(f"  Plugin:      {f.plugin or '?'}")
            description = public_description(f)
            if description:
                details_lines.append(f"  Description: {description}")
            yield Static(literal(*details_lines), classes="inspector-section-body")

            # Section 4: Metadata — the report projection, never the raw dict.
            # The match above is shown in full on purpose; metadata is not the
            # place a second copy of it (or of anything else a plugin stored)
            # should come from.
            if f.metadata:
                yield Static("Metadata", classes="inspector-section-header")
                meta_lines = [f"  {k}: {v}" for k, v in public_metadata(f).items()]
                yield Static(
                    literal(*meta_lines),
                    classes="inspector-section-body",
                    id="inspector-metadata",
                )

            # Section 5: Allow-list status
            yield Static("Allow-list Status", classes="inspector-section-header")
            self._allow_status_widget = Static(
                literal(self._allow_status_text()),
                id="inspector-allow-status",
                classes="inspector-section-body",
            )
            yield self._allow_status_widget

        yield Static(
            "a Allow-list \u2502 Esc Back \u2502 q Quit",
            id="inspector-keybindings",
        )

    def _allow_status_text(self) -> str:
        f = self.finding
        if f.allowed:
            source_label = _allow_source_label(f.allow_source)
            source_suffix = f" ({source_label})" if source_label else ""
            return f"  Allowed{source_suffix}: {f.allow_reason or 'no reason'}"
        return "  Not allow-listed"

    def action_go_back(self) -> None:
        self.app.pop_screen()

    def action_quit_app(self) -> None:
        self.app.exit()

    def action_allow_list(self) -> None:
        """Open the allow-list dialog for this finding."""
        from zeppelin.tui.screens import ResultsScreen

        scope_options = _compute_scope_options([self.finding.file_path])
        display = terminal_safe(
            f"{self.finding.rule_id} "
            f'"{self.finding.redacted_match()}" in '
            f"{truncate_path(self.finding.file_path, self.finding.line_number)}"
        )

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
                append_allow_entry(
                    allow_file,
                    self.finding.rule_id,
                    self.finding.match,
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
                return
            # Re-resolve the allow-list across the parent ResultsScreen's
            # in-memory findings so the inspected finding (and any others
            # caught by a directory-scoped or org-level entry) update
            # without a rescan. Refresh the inspector's own status too.
            for screen in self.app.screen_stack:
                if isinstance(screen, ResultsScreen):
                    screen.refresh_after_allowlist_write()
                    break
            self._allow_status_widget.update(literal(self._allow_status_text()))
            self.notify(terminal_safe(f"Allow-listed: {self.finding.rule_id}"), markup=False)

        self.app.push_screen(
            AllowListDialog(
                finding_summary=display,
                scope_options=scope_options,
                findings=[self.finding],
                count=1,
                scan_path=self.scan_path,
            ),
            callback=_on_allow_result,
        )


# -- Reason suggestions --------------------------------------------------------


def suggest_reasons(findings: list[Finding]) -> list[str]:
    """Suggest contextual allow-list reasons based on finding properties.

    Returns a list of relevant reason strings. The first reason is the
    best contextual match. Always includes a "False positive" option and
    a "Custom reason" sentinel (empty string) at the end.
    """
    reasons: list[str] = []

    # Analyze the findings to pick contextual suggestions
    has_test = any(f.metadata.get("test_context") for f in findings)
    has_pii_dataset = any(f.metadata.get("pii_dataset") for f in findings)
    categories = {f.category for f in findings}

    # Test context — strongest signal, goes first
    if has_test:
        reasons.append("Test fixture with synthetic data")

    # PII dataset flag
    if has_pii_dataset and not has_test:
        reasons.append("Reviewed PII dataset - contains anonymized data")

    # Category-specific suggestions
    if Category.INFRASTRUCTURE in categories:
        reasons.append("Internal infrastructure reference - no external exposure risk")

    if Category.SECRET in categories:
        # Check for common non-secret patterns
        secret_rules = {f.rule_id for f in findings if f.category == Category.SECRET}
        if secret_rules & {"connection-string", "odbc-connection-string"}:
            reasons.append("Development/local connection string - not production")
        if secret_rules & {"hardcoded-secret"}:
            reasons.append("Configuration key, not an actual secret")
        reasons.append("Example or placeholder credential - not a real secret")

    if Category.PII in categories:
        pii_rules = {f.rule_id for f in findings if f.category == Category.PII}
        inferred_rules = {
            r for r in pii_rules if r.startswith(("column-inferred", "key-inferred"))
        }
        if inferred_rules:
            reasons.append("Anonymized or synthetic sample data")
        elif pii_rules & {"email"}:
            reasons.append("Generic or role-based email address, not personal")
        elif pii_rules & {"person-name"}:
            reasons.append("Not a person's name in this context")
        if not any("anonymized" in r.lower() or "synthetic" in r.lower() for r in reasons):
            reasons.append("Anonymized data - not real PII")

    # Always offer "false positive" and custom
    if "False positive - not actually sensitive data" not in reasons:
        reasons.append("False positive - not actually sensitive data")

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            unique.append(r)

    return unique


# -- Allow-list Dialog ---------------------------------------------------------


class AllowListDialog(ModalScreen[tuple[str, Path, str | None] | None]):
    """Modal dialog for adding findings to the allow-list.

    Returns ``(reason, target_directory, scope_path)`` on confirm, or
    ``None`` on cancel.  ``scope_path`` is ``None`` when the entry
    applies to the entire project, a directory string (ending with
    ``/``) for directory scope, or a file path for file scope.
    """

    CSS = """
    AllowListDialog {
        align: center middle;
    }

    #allowlist-dialog-box {
        width: 68;
        max-height: 80%;
        border: thick $accent;
        background: $surface;
    }

    #allowlist-dialog-scroll {
        height: auto;
        max-height: 100%;
        padding: 1 2;
    }

    #allowlist-dialog-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #allowlist-finding-summary {
        max-height: 8;
        margin-bottom: 1;
    }

    #allowlist-already-accepted {
        color: green;
        margin-bottom: 1;
    }

    #allowlist-reason-label {
        margin-top: 1;
    }

    #allowlist-reason-suggestions {
        height: auto;
        max-height: 8;
        margin-bottom: 1;
    }

    #allowlist-custom-reason-label {
        color: $text-muted;
    }

    #allowlist-reason-input {
        margin-bottom: 1;
    }

    #allowlist-scope-label {
        margin-top: 1;
    }

    #allowlist-scope-list {
        height: auto;
        max-height: 10;
        margin-bottom: 1;
    }

    #allowlist-custom-scope-label {
        color: $text-muted;
    }

    #allowlist-custom-scope-input {
        margin-bottom: 1;
    }

    #allowlist-stored-in {
        color: $text-muted;
    }

    #allowlist-location-label {
        color: $text-muted;
    }

    #allowlist-location-input {
        margin-bottom: 1;
    }

    #allowlist-error {
        color: red;
        margin-bottom: 1;
    }

    #allowlist-keybindings {
        color: $text-muted;
        text-align: center;
        margin-top: 1;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
        Binding("l", "toggle_location", "Location", show=False, priority=True),
    ]

    def __init__(
        self,
        finding_summary: str,
        scope_options: list[tuple[str | None, str]],
        findings: list[Finding] | None = None,
        count: int = 1,
        scan_path: Path | None = None,
    ) -> None:
        super().__init__()
        self.finding_summary = finding_summary
        self.scope_options = scope_options
        self.findings = findings or []
        self.count = count
        self.scan_path = scan_path or Path(".")
        self._reason_suggestions = suggest_reasons(self.findings)
        # Track whether user picked a suggestion or is typing custom
        self._using_custom_reason = False
        self._using_custom_scope = False

    _SUMMARY_MAX_LINES = 4
    _SUMMARY_MAX_CHARS = 200

    def _truncated_summary(self) -> str:
        """Return finding summary truncated to a reasonable display size.

        Handles both multi-line values (e.g. PEM keys with embedded
        newlines) and long single-line values that wrap visually.
        """
        text = self.finding_summary
        truncated = False
        # Track whether char slicing produced a partial trailing line
        has_partial_tail = False

        # Truncate by character length first (handles long single-line values)
        if len(text) > self._SUMMARY_MAX_CHARS:
            text = text[: self._SUMMARY_MAX_CHARS]
            truncated = True
            # The last line is partial unless the cut landed on a newline
            has_partial_tail = not text.endswith("\n")

        # Then truncate by line count (handles multi-line values)
        lines = text.splitlines()
        lines_before_trim = len(lines)
        if len(lines) > self._SUMMARY_MAX_LINES:
            lines = lines[: self._SUMMARY_MAX_LINES]
            truncated = True

        # Drop partial trailing line only if it survived line-count trimming
        if has_partial_tail and len(lines) > 1 and len(lines) == lines_before_trim:
            lines = lines[:-1]

        result = "  " + "\n  ".join(lines)
        if truncated:
            result += "\n  ... (truncated)"
        return result

    def compose(self) -> ComposeResult:
        title = "Allow-list" if self.count == 1 else f"Allow-list ({self.count} findings)"
        with Container(id="allowlist-dialog-box"), VerticalScroll(id="allowlist-dialog-scroll"):
            yield Label(title, id="allowlist-dialog-title")
            yield Static(
                literal(*self._truncated_summary().split("\n")), id="allowlist-finding-summary"
            )

            # Already-accepted warning (Static wraps long text)
            yield Static("", id="allowlist-already-accepted")

            yield Label("Reason (required):", id="allowlist-reason-label")

            # Suggested reasons as a selectable list
            items = [
                ListItem(Label(reason), id=f"reason-{i}")
                for i, reason in enumerate(self._reason_suggestions)
            ]
            items.append(
                ListItem(
                    Label("[dim]Custom reason...[/dim]"),
                    id="reason-custom",
                )
            )
            yield ListView(*items, id="allowlist-reason-suggestions")

            # Custom reason input (hidden by default, shown when "Custom" selected)
            yield Label(
                "Custom reason:",
                id="allowlist-custom-reason-label",
            )
            yield Input(
                placeholder="Type your reason here",
                id="allowlist-reason-input",
            )

            yield Label("", id="allowlist-error")

            # Scope selector (replaces depth picker)
            yield Label("Scope:", id="allowlist-scope-label")
            scope_items = []
            for i, (_path_val, label) in enumerate(self.scope_options):
                if label == "Custom...":
                    scope_items.append(ListItem(Label("[dim]Custom...[/dim]"), id="scope-custom"))
                else:
                    scope_items.append(ListItem(Label(literal(label)), id=f"scope-{i}"))
            yield ListView(*scope_items, id="allowlist-scope-list")

            # Custom scope input (hidden by default)
            yield Label(
                "Custom scope path:",
                id="allowlist-custom-scope-label",
            )
            yield Input(
                placeholder="e.g. src/tests/ or src/data.csv",
                id="allowlist-custom-scope-input",
            )

            # Storage location note
            yield Static(
                "[dim]Stored in: .zeppelin-allow (project root)"
                "  \u2502  l = change location[/dim]",
                id="allowlist-stored-in",
            )

            # Custom location input (hidden by default, toggled with 'l')
            yield Label(
                "File location:",
                id="allowlist-location-label",
            )
            yield Input(
                placeholder="Relative path, e.g. src/.zeppelin-allow",
                id="allowlist-location-input",
            )

            yield Static(
                "Enter Confirm \u2502 Esc Cancel \u2502 l Location",
                id="allowlist-keybindings",
            )

    def on_mount(self) -> None:
        """Focus the reason suggestions on mount. Hide custom inputs initially."""
        self.query_one("#allowlist-custom-reason-label").display = False
        self.query_one("#allowlist-reason-input", Input).display = False
        self.query_one("#allowlist-custom-scope-label").display = False
        self.query_one("#allowlist-custom-scope-input", Input).display = False
        self.query_one("#allowlist-location-label").display = False
        self.query_one("#allowlist-location-input", Input).display = False

        # Show already-accepted warning if applicable
        accepted_widget = self.query_one("#allowlist-already-accepted", Static)
        already_accepted = [f for f in self.findings if f.allowed]
        if already_accepted:
            if len(already_accepted) == len(self.findings):
                if self.count == 1:
                    msg = (
                        "Already accepted. Accepting again adds"
                        " a new entry (existing one is kept)."
                    )
                else:
                    msg = (
                        f"All {self.count} findings already accepted."
                        " Accepting again adds new entries."
                    )
            else:
                msg = (
                    f"{len(already_accepted)} of {self.count}"
                    " already accepted. Accepting again"
                    " adds new entries."
                )
            accepted_widget.update(msg)
        else:
            accepted_widget.display = False

        self.query_one("#allowlist-reason-suggestions", ListView).focus()

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        """Handle selection in either the reason or scope list."""
        item_id = event.item.id or ""

        if item_id.startswith("reason-"):
            if item_id == "reason-custom":
                # Show custom input and focus it
                self._using_custom_reason = True
                self.query_one("#allowlist-custom-reason-label").display = True
                custom_input = self.query_one("#allowlist-reason-input", Input)
                custom_input.display = True
                custom_input.focus()
            else:
                # User selected a suggested reason — move to scope list
                idx = int(item_id.split("-")[1])
                self._using_custom_reason = False
                self.query_one("#allowlist-custom-reason-label").display = False
                self.query_one("#allowlist-reason-input", Input).display = False
                self._selected_reason = self._reason_suggestions[idx]
                self._confirm()
        elif item_id.startswith("scope-"):
            if item_id == "scope-custom":
                self._using_custom_scope = True
                self.query_one("#allowlist-custom-scope-label").display = True
                custom_scope = self.query_one("#allowlist-custom-scope-input", Input)
                custom_scope.display = True
                custom_scope.focus()
            else:
                self._using_custom_scope = False
                self.query_one("#allowlist-custom-scope-label").display = False
                self.query_one("#allowlist-custom-scope-input", Input).display = False
                self._confirm()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle Enter key in any text input — confirm."""
        self._confirm()

    def _get_scope_path(self) -> str | None:
        """Resolve the selected scope path value."""
        if self._using_custom_scope:
            custom_input = self.query_one("#allowlist-custom-scope-input", Input)
            value = custom_input.value.strip()
            return value if value else None

        scope_list = self.query_one("#allowlist-scope-list", ListView)
        idx = scope_list.index
        if idx is not None and idx < len(self.scope_options):
            return self.scope_options[idx][0]
        # Default: entire project
        return None

    def _get_target_dir(self) -> Path:
        """Resolve the target directory for the .zeppelin-allow file.

        By default, uses the project root (scan_path). If the user has
        entered a custom location via the ``l`` hotkey, that path is
        used instead (resolved relative to scan_path).
        """
        location_input = self.query_one("#allowlist-location-input", Input)
        if location_input.display and location_input.value.strip():
            custom = location_input.value.strip()
            # Treat as a file path for .zeppelin-allow — parent is the dir
            custom_path = Path(custom)
            if custom_path.name == ".zeppelin-allow":
                return self.scan_path / custom_path.parent
            return self.scan_path / custom_path
        return self.scan_path

    def _confirm(self) -> None:
        """Validate and dismiss with the result."""
        if self._using_custom_reason:
            reason_input = self.query_one("#allowlist-reason-input", Input)
            reason = reason_input.value.strip()
            if not reason:
                error_label = self.query_one("#allowlist-error", Label)
                error_label.update("[red]Reason is required[/red]")
                reason_input.focus()
                return
            if not reason.isascii():
                error_label = self.query_one("#allowlist-error", Label)
                error_label.update("[red]Only ASCII characters are allowed in reasons[/red]")
                reason_input.focus()
                return
        else:
            # Use explicitly selected reason, or fall back to the
            # currently highlighted reason in the suggestions list
            reason = getattr(self, "_selected_reason", "")
            if not reason:
                reason_list = self.query_one("#allowlist-reason-suggestions", ListView)
                idx = reason_list.index
                if idx is not None and idx < len(self._reason_suggestions):
                    reason = self._reason_suggestions[idx]
            if not reason:
                error_label = self.query_one("#allowlist-error", Label)
                error_label.update("[red]Select a reason or choose Custom[/red]")
                return

        scope_path = self._get_scope_path()
        target_dir = self._get_target_dir()
        refusal = location_refusal(self.scan_path, target_dir)
        if refusal is not None:
            self.notify(
                terminal_safe(
                    f"No allow file is written at the location you entered: {refusal}. "
                    "Choose a directory inside the scanned repository."
                ),
                title="Not added",
                severity="error",
                timeout=10,
                markup=False,
            )
            self.query_one("#allowlist-location-input", Input).focus()
            return
        self.dismiss((reason, target_dir, scope_path))

    def action_cancel(self) -> None:
        """Cancel the dialog."""
        self.dismiss(None)

    def action_toggle_location(self) -> None:
        """Toggle visibility of the custom file location input."""
        loc_label = self.query_one("#allowlist-location-label")
        loc_input = self.query_one("#allowlist-location-input", Input)
        if loc_label.display:
            loc_label.display = False
            loc_input.display = False
        else:
            loc_label.display = True
            loc_input.display = True
            loc_input.focus()


# -- Edit Reason Dialog --------------------------------------------------------


class EditReasonDialog(ModalScreen[str | None]):
    """Modal dialog for editing an allow-list entry's reason.

    Returns the new reason string on confirm, or ``None`` on cancel.
    An empty reason is rejected (reason is mandatory).
    """

    CSS = """
    EditReasonDialog {
        align: center middle;
    }

    #edit-reason-box {
        width: 60;
        height: auto;
        border: thick $accent;
        padding: 1 2;
        background: $surface;
    }

    #edit-reason-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #edit-reason-entry {
        margin-bottom: 1;
    }

    #edit-reason-current {
        color: $text-muted;
        margin-bottom: 1;
    }

    #edit-reason-input {
        margin-bottom: 1;
    }

    #edit-reason-error {
        color: red;
        margin-bottom: 1;
    }

    #edit-reason-keybindings {
        color: $text-muted;
        text-align: center;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
    ]

    def __init__(
        self,
        entry_summary: str,
        current_reason: str,
    ) -> None:
        super().__init__()
        self.entry_summary = entry_summary
        self.current_reason = current_reason

    def compose(self) -> ComposeResult:
        with Container(id="edit-reason-box"):
            yield Label("Edit Reason", id="edit-reason-title")
            yield Static(literal(f"  Entry: {self.entry_summary}"), id="edit-reason-entry")
            current_text = (
                f"  Current: {self.current_reason}"
                if self.current_reason
                else "  Current: (no reason)"
            )
            yield Static(literal(current_text), id="edit-reason-current")
            yield Label("New reason:", id="edit-reason-label")
            yield Input(
                value=terminal_safe(self.current_reason),
                placeholder="Reason is required",
                id="edit-reason-input",
            )
            yield Label("", id="edit-reason-error")
            yield Static(
                "Enter Confirm \u2502 Esc Cancel",
                id="edit-reason-keybindings",
            )

    def on_mount(self) -> None:
        self.query_one("#edit-reason-input", Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._confirm()

    def _confirm(self) -> None:
        reason_input = self.query_one("#edit-reason-input", Input)
        reason = edited(self.current_reason, reason_input.value).strip()
        if not reason:
            self.query_one("#edit-reason-error", Label).update("[red]Reason is required[/red]")
            reason_input.focus()
            return
        if not reason.isascii():
            self.query_one("#edit-reason-error", Label).update(
                "[red]Only ASCII characters are allowed in reasons[/red]"
            )
            reason_input.focus()
            return
        self.dismiss(reason)

    def action_cancel(self) -> None:
        self.dismiss(None)


# -- Delete Confirm Dialog -----------------------------------------------------


class DeleteConfirmDialog(ModalScreen[bool]):
    """Modal confirmation dialog for deleting allow-list entries.

    Returns ``True`` on confirm, ``False`` on cancel.
    Supports both single-entry and bulk (stale) deletion display.
    """

    CSS = """
    DeleteConfirmDialog {
        align: center middle;
    }

    #delete-confirm-box {
        width: 60;
        height: auto;
        border: thick $accent;
        padding: 1 2;
        background: $surface;
    }

    #delete-confirm-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #delete-confirm-body {
        margin-bottom: 1;
    }

    #delete-confirm-warning {
        color: $text-muted;
        margin-bottom: 1;
    }

    #delete-confirm-keybindings {
        color: $text-muted;
        text-align: center;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("y", "confirm", "Confirm", show=False, priority=True),
        Binding("enter", "confirm", "Confirm", show=False, priority=True),
        Binding("n", "cancel", "Cancel", show=False, priority=True),
        Binding("escape", "cancel", "Cancel", show=False, priority=True),
    ]

    def __init__(self, body_text: str, affected_count: int = 0) -> None:
        super().__init__()
        self.body_text = body_text
        self.affected_count = affected_count

    def compose(self) -> ComposeResult:
        with Container(id="delete-confirm-box"):
            yield Label("Confirm Delete", id="delete-confirm-title")
            yield Static(literal(*self.body_text.split("\n")), id="delete-confirm-body")
            yield Static(
                "This cannot be undone (use git to restore).",
                id="delete-confirm-warning",
            )
            yield Static(
                "y Confirm \u2502 n/Esc Cancel",
                id="delete-confirm-keybindings",
            )

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)
