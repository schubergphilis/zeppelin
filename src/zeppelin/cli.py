"""CLI interface for Zeppelin."""

import contextlib
import errno
import json
import logging
import os
import sys
from pathlib import Path
from typing import NoReturn

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from zeppelin import __version__, gitutil
from zeppelin.allow_cleanup import (
    STANDING_CONFIG_SKIP,
    CleanupPlan,
    OrgEntry,
    RemovalReason,
    StaleRefusal,
    classify_entries,
    load_org_entries,
)
from zeppelin.allow_entries import (
    AllowEntry,
    ApplyResult,
    NewAllowEntry,
    NotAnAllowFileError,
    append_allow_entries,
    append_refusal,
    apply_removals,
    iter_allow_files,
    load_allow_entries_with_errors,
    read_existing_keys,
    redact_match,
)
from zeppelin.allowlist import NOT_AN_ALLOW_FILE
from zeppelin.config import (
    CommandLineOverrides,
    MultiRootError,
    ZeppelinConfigError,
    find_project_root,
    load_config,
    org_scan_scope_risk,
    resolve_clean_root,
    resolve_scan_root,
    suppressing_option,
    symlink_on_named_path,
)
from zeppelin.crash_handler import format_traceback
from zeppelin.models import (
    Category,
    Finding,
    PluginSkip,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
    files_not_read_summary,
    format_files_not_read,
    format_narrowing,
    format_plugin_errors,
    format_skipped_plugins,
    narrowing_details,
    narrowing_summary,
    not_read_label,
)
from zeppelin.pathutil import STREAM_ERRORS, escape_undecodable, printable_path, terminal_safe
from zeppelin.plugins.base import discover_plugins
from zeppelin.redaction import public_description, public_metadata
from zeppelin.result_json import build_result_json, write_result_json
from zeppelin.scanner import (
    FatalPluginError,
    Scanner,
    SymlinkRefusedError,
    TargetOutsideRootError,
    build_exclude_patterns,
)

logger = logging.getLogger(__name__)
console = Console()

# Exit codes follow the convention 0 = ok, 1 = warning, 2 = error:
#   GREEN (no findings)                        -> 0
#   AMBER (findings, no secrets/PCI)           -> 1
#   RED   (secrets/credentials or PCI present) -> 2
# No classification produced (error or crash) -> 255; interrupted (Ctrl-C) -> 130.
EXIT_CODES = {
    TLPLevel.GREEN: 0,
    TLPLevel.AMBER: 1,
    TLPLevel.RED: 2,
}


def _print_line(line: str) -> None:
    """Print one report line that quotes the scanned repository to stdout."""
    print(terminal_safe(line))


def _echo_err(line: str) -> None:
    """Write one warning or error line that quotes the scanned repository to stderr."""
    click.echo(terminal_safe(line), err=True)


class _TerminalSafeFormatter(logging.Formatter):
    """Makes every log record terminal-safe, whichever logger wrote it.

    A record is one line: a file name or rule id in the message cannot start a
    second one. A traceback follows on its own lines (see ``format_traceback``).
    """

    def formatMessage(self, record: logging.LogRecord) -> str:
        return terminal_safe(super().formatMessage(record))

    def formatException(self, ei) -> str:
        if ei[1] is None:
            return super().formatException(ei)
        return format_traceback(ei[1]).rstrip("\n")


def _configure_logging(verbose: bool) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(_TerminalSafeFormatter("%(name)s: %(message)s"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING, handlers=[handler])


def _exit_fatal_plugin_error(e: FatalPluginError) -> NoReturn:
    """Format a FatalPluginError to stderr and exit 255. Never returns.

    Covers both cannot-start (``PluginInitError``) and failed-to-complete
    (``PluginExecutionError``) failures, so the wording stays neutral.

    Exit 255 is deliberately distinct from the TLP exit codes (0/1/2): a CI
    gate configured to tolerate AMBER (exit 1) must not mistake "the scan
    aborted and a detector never ran" for "findings present but reviewed".
    """
    _echo_err(f"Error: plugin '{e.plugin_name}' failed: {e}")
    raise SystemExit(255) from None


def _exit_config_error(e: ZeppelinConfigError) -> NoReturn:
    """Report an invalid configuration on stderr and exit 255. Never returns.

    Nothing was scanned, so no TLP exit code (0/1/2) may be emitted: exit 1
    would read as AMBER to a CI gate that tolerates AMBER.
    """
    _echo_err(f"Configuration error: {e}")
    raise SystemExit(255) from None


def _warn_own_files(result: ScanResult) -> None:
    """Name, on stderr, each file with a Zeppelin name that is not what the name says."""
    for path, reason in result.allow_errors:
        _echo_err(f"Warning: {NOT_AN_ALLOW_FILE % (printable_path(path), reason)}")
    for path, reason in result.cache_file_errors:
        _echo_err(
            f"Warning: {printable_path(path)} is not a cache this scan uses, "
            f"so it is scanned as an ordinary file: {reason}"
        )


def _preflight_summary_json_out(path: Path) -> None:
    """Reject an unusable --summary-json-out destination before scanning.

    A full scan costs minutes and there is nothing to do with the result once it
    cannot be written, so the target is checked as well as its parent: passing a
    directory is a plausible mistake (--org-config does take one) and would
    otherwise only surface after the scan.

    Advisory, not a guarantee — os.access reports permission bits, not ACLs, a
    read-only mount, free space, or a directory removed mid-scan. The write
    itself keeps its own error path for those.

    Exits 255 directly rather than raising a UsageError: the message is an
    actionable path error, not a usage hint, and 255 says no classification was
    produced — a CI gate must not read "bad output path" as "credentials found" (2).
    """
    parent = path.parent
    try:
        if not parent.is_dir():
            missing = "is not a directory" if parent.exists() else "does not exist"
            reason = f"parent path {printable_path(parent)} {missing}"
        elif not os.access(parent, os.W_OK):
            reason = f"parent directory {printable_path(parent)} is not writable"
        elif path.is_dir():
            reason = "path is a directory, not a file"
        elif path.exists() and not os.access(path, os.W_OK):
            reason = "existing file is not writable"
        else:
            return
    except OSError as e:
        # A path the filesystem rejects outright (over-long component, bad
        # encoding) makes stat raise instead of answering.
        reason = str(e)

    _echo_err(f"Error: cannot write --summary-json-out {printable_path(path)}: {reason}")
    raise SystemExit(255)


@click.group()
@click.version_option(version=__version__, prog_name="zeppelin")
def main() -> None:
    """Zeppelin - scan repositories for sensitive data and classify AI-readiness."""


def _normalise_scan_paths(paths: tuple[Path, ...]) -> list[Path]:
    """Resolve the PATH arguments and drop exact duplicates, first wins.

    Runs before any scoping decision, so the arity that decides between the
    legacy single-target path and explicit-target mode is the *normalised*
    one: ``zeppelin scan . .`` collapses to one entry and therefore keeps
    full-scan behaviour (design Decision 4).

    The "no argument" default lands here rather than on the Click argument
    because ``nargs=-1`` cannot carry a ``default``.

    A PATH that is a symlink to a file, or is reached through a symlink
    inside a project, is left out with a warning (see :func:`_refused_path`);
    when nothing is left the command exits 255.
    """
    normalised: list[Path] = []
    for path in paths or (Path("."),):
        if _refused_path(path):
            continue
        resolved = path.resolve()
        if resolved not in normalised:
            normalised.append(resolved)
    if not normalised:
        _exit_nothing_to_scan()
    return normalised


def _refused_path(path: Path) -> bool:
    """Warn and return True when a named PATH must not be followed."""
    link = symlink_on_named_path(path)
    if link is None:
        return False
    named = printable_path(path)
    reason = (
        "it is a symbolic link"
        if path.is_symlink()
        else f"the way to it goes through the symbolic link {printable_path(link)}"
    )
    _echo_err(
        f"Warning: not scanning {named}: {reason}, and symbolic links are not followed. "
        "Name the path it points to instead."
    )
    return True


def _exit_symlink_refused(e: SymlinkRefusedError) -> NoReturn:
    """Exit 255 when the scanner refused the root or every target as a symlink.

    Reached when a path became a symlink after the CLI's own check.
    """
    _echo_err(f"Error: {e}")
    raise SystemExit(255)


def _exit_no_entry_added(allow_file: Path, error: NotAnAllowFileError | OSError) -> NoReturn:
    """Say in one line why ``baseline`` added no entry to *allow_file*, and exit 1.

    The code ``clean`` uses for an allow file it could not rewrite. Nothing
    was written: the writer refuses before it writes, or replaces the file
    in one step.
    """
    shown = printable_path(allow_file)
    if isinstance(error, NotAnAllowFileError):
        # An entry added to it would not be used, and the file is scanned, so
        # the entry's own match would come back as a new finding.
        line = (
            f"Error: {shown} is not a Zeppelin allow file, so no entry can be added to it: "
            f"{error.problem}. Fix or remove the file, then run baseline again."
        )
    else:
        line = (
            f"Error: no entry can be added to {shown}: {error.strerror or error}. "
            "The file and its directory must be writable; fix that, then run baseline again."
        )
    _echo_err(line)
    raise SystemExit(1)


def _exit_nothing_to_scan() -> NoReturn:
    """Exit 255 when every PATH was refused as a symbolic link.

    Not a UsageError: the message carries no usage hint. Exit 255 says no
    classification was produced; a GREEN scan of nothing would be a false
    negative, and 2 would read as RED.
    """
    click.echo(
        "Error: nothing to scan: every PATH is a symbolic link or is reached through one, "
        "and symbolic links inside a project are not followed.",
        err=True,
    )
    raise SystemExit(255)


def _resolve_scan_mode(
    scan_root: Path,
    *,
    changed_since: str | None,
    explicit_targets: bool,
) -> str:
    """The scan's repository coverage: ``"diff"``, ``"partial"`` or ``"full"``.

    Single source of truth for both scope annotations — the terminal
    partial-scan banner and ``result-json``'s ``scan_mode`` — so a human
    reading a CI log and a consumer reading the artifact can never be told
    different things about the same invocation (design Decision 10).

    ``"full"`` means, and only means, that the payload is an authoritative
    inventory of the repository it names. So an explicitly supplied file set
    (two or more PATH arguments, or a single-file scan) is ``"partial"``, and
    so is a full walk rooted below the git working-tree root. With no git
    working tree there is no repository claim to falsify — ``repo``/``ref``/
    ``sha`` come back empty — so that case stays ``"full"``.

    Shells out to git at most once, and only for the one row of the table
    that needs it; callers evaluate this lazily, since neither annotation
    exists for ``--format json`` or ``sarif``.
    """
    if changed_since is not None:
        return "diff"
    if explicit_targets or scan_root.is_file():
        return "partial"
    toplevel = gitutil.git_toplevel(scan_root)
    if toplevel is None:
        return "full"
    return "full" if Path(toplevel).resolve() == scan_root else "partial"


def _discard_stdout() -> None:
    """Point stdout at the null device, so the flush at shutdown cannot fail again."""
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)


def _discard_stderr() -> None:
    """Point stderr at the null device, so the flush at shutdown cannot fail again."""
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stderr.fileno())
        os.close(devnull)


def _show_error(e: click.ClickException) -> None:
    """Show a Click error without letting a closed stderr pipe change the exit code.

    Click's main() exits 1 on EPIPE, which reads as AMBER, and swallowing the
    OSError alone still exits 120 when the flush at interpreter shutdown fails.
    Redirecting fd 2 at the null device preserves the exit code raised next.
    """
    try:
        e.show()
    except OSError:
        _discard_stderr()


# ctx.meta key: set once scan writes its report, so an OSError after it is lost output.
_WRITING_OUTPUT = "zeppelin.writing_output"


def _flush_stdout(closed: bool) -> None:
    sys.stdout.flush()
    if closed:
        raise OSError(errno.EBADF, "stdout is closed")


class _ScanCommand(click.Command):
    """Keep exit 1 for AMBER: click exits 1 on Ctrl-C, a closed stdout and an abort.

    Ctrl-C exits 130. Output that could not be written (closed pipe, full disk)
    and the other aborts exit 255: the scan output is incomplete. Usage errors
    exit 255 too, so 0, 1 and 2 only ever come from a finished scan.
    """

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        # Parse-time usage errors (unknown option, bad PATH) rise here, before
        # invoke runs; the group's main() would otherwise show them with click's
        # default code, which reads as RED. Show the same message, exit 255.
        try:
            return super().parse_args(ctx, args)
        except click.UsageError as e:
            _show_error(e)
            raise SystemExit(255) from None

    def invoke(self, ctx: click.Context) -> object:
        # A closed fd 1 or 2 leaves the stream None; the null device keeps every
        # write working, and a closed stdout still ends as unwritten output below.
        stdout_closed = sys.stdout is None
        if stdout_closed:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        if sys.stderr is None:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        try:
            try:
                rv = super().invoke(ctx)
            except SystemExit:
                # A write error surfaces here, not as exit 120 at interpreter shutdown.
                ctx.meta[_WRITING_OUTPUT] = True
                _flush_stdout(stdout_closed)
                raise
            ctx.meta[_WRITING_OUTPUT] = True
            _flush_stdout(stdout_closed)
            return rv
        except KeyboardInterrupt:
            click.echo("\nAborted!", err=True)
            raise SystemExit(130) from None
        except OSError as e:
            if not ctx.meta.get(_WRITING_OUTPUT):
                raise
            _discard_stdout()
            with contextlib.suppress(OSError):
                click.echo(
                    f"Error: the scan output could not be written: {e.strerror or e}.", err=True
                )
            raise SystemExit(255) from None
        except (click.Abort, EOFError):
            click.echo("\nAborted!", err=True)
            raise SystemExit(255) from None
        except click.ClickException as e:
            _show_error(e)
            raise SystemExit(255) from None


@main.command(cls=_ScanCommand)
@click.argument(
    "paths",
    nargs=-1,
    type=click.Path(exists=True, path_type=Path),
    metavar="[PATH]...",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["terminal", "json", "sarif", "result-json"]),
    default="terminal",
    help=(
        "Output format. 'result-json' emits a repository-level summary "
        "(no finding detail) for central scan management."
    ),
)
@click.option(
    "--summary-json-out",
    "summary_json_out",
    type=click.Path(path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Also write the result-json repository summary (no finding detail) to PATH. "
        "Independent of --format: stdout still renders the selected format, so one "
        "run can both log masked findings and produce the summary artifact. Fails "
        "loud (exit 255) if PATH cannot be written — a missing summary is "
        "indistinguishable from an unscanned repository."
    ),
)
@click.option(
    "--non-interactive",
    is_flag=True,
    help="Non-interactive mode for CI/CD. Suppresses rich formatting.",
)
@click.option(
    "--show-suppressed",
    is_flag=True,
    help=(
        "Include suppressed findings in output: those with a confidence below "
        "thresholds.low, and those suppressed by a plugin's suppression list."
    ),
)
@click.option(
    "--show-allowed",
    is_flag=True,
    help="Show allow-listed findings in the table with an [accepted] tag.",
)
@click.option(
    "--hide-low-trust",
    is_flag=True,
    help=(
        "Hide LOW-trust findings (between low and medium confidence thresholds) "
        "from terminal output. Pure display filter — does not change TLP, exit code, "
        "or machine-readable formats."
    ),
)
@click.option(
    "--exclude",
    multiple=True,
    metavar="PATTERN",
    help=(
        "Exclude paths matching PATTERN (glob, repeatable). "
        "Added to exclude_paths from .zeppelin.toml. "
        'Use ** for recursive matching: --exclude "vendor/**"'
    ),
)
@click.option(
    "--no-default-excludes",
    is_flag=True,
    help="Disable default path exclusions (.git/). Scan everything.",
)
@click.option(
    "--enable-plugin",
    multiple=True,
    help="Enable a plugin (can be repeated). Adds to the configured or default set.",
)
@click.option(
    "--disable-plugin",
    multiple=True,
    help="Disable a plugin (can be repeated). Removes from the configured or default set.",
)
@click.option(
    "--no-cache",
    is_flag=True,
    help="Disable scan cache — full scan every time.",
)
@click.option(
    "--cache-readonly",
    is_flag=True,
    help="Use cached results but do not update the cache file.",
)
@click.option(
    "--refresh-cache",
    is_flag=True,
    help="Force a full rescan and overwrite the cache (recovers poisoned/stale entries).",
)
@click.option(
    "--changed-since",
    "changed_since",
    default=None,
    metavar="REF",
    help=(
        "Constrain the scan to whole files changed since the given git base ref "
        "(merge-base..HEAD). Forces the cache off. Fails loud (exit 255) if the "
        "ref cannot be resolved — never reports a false GREEN from scanning zero "
        "files. Requires a repository root, not a single file. NOT a full-repo "
        "scan: blind to unchanged files."
    ),
)
@click.option(
    "--org-config",
    "org_config",
    type=click.Path(path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Directory containing org-level configuration "
        "(.zeppelin.toml and .zeppelin-allow). Merged with repo-level config: "
        "defaults -> org -> repo -> CLI."
    ),
)
@click.option(
    "--group-by",
    "group_by",
    type=click.Choice(["rule", "category"]),
    default=None,
    help="Group findings by 'rule' or 'category'. Only applies to --format json.",
)
@click.option(
    "--timing",
    is_flag=True,
    default=False,
    help=(
        "Show per-plugin scan timing (terminal and result-json formats; "
        "most useful with --no-cache)."
    ),
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Enable verbose logging.",
)
def scan(
    paths: tuple[Path, ...],
    output_format: str,
    summary_json_out: Path | None,
    non_interactive: bool,
    show_suppressed: bool,
    show_allowed: bool,
    hide_low_trust: bool,
    exclude: tuple[str, ...],
    no_default_excludes: bool,
    enable_plugin: tuple[str, ...],
    disable_plugin: tuple[str, ...],
    no_cache: bool,
    cache_readonly: bool,
    refresh_cache: bool,
    changed_since: str | None,
    org_config: Path | None,
    group_by: str | None,
    timing: bool,
    verbose: bool,
) -> None:
    """Scan a repository, a file, or several named paths for sensitive data.

    PATH may be repeated, so shell globs work: named files are scanned as
    named (exclude patterns do not drop a path the user asked for) and named
    directories are walked with exclude patterns applied. Two or more paths
    must belong to one Zeppelin project; the scan is framed on that project
    root but covers only the named targets. Defaults to the current directory.
    A symbolic link is not followed unless it is a PATH that names a directory.
    """
    scan_paths = _normalise_scan_paths(paths)

    cache_flags = [
        name
        for name, given in (
            ("--no-cache", no_cache),
            ("--cache-readonly", cache_readonly),
            ("--refresh-cache", refresh_cache),
        )
        if given
    ]
    if len(cache_flags) > 1:
        raise click.UsageError(
            f"Conflicting cache flags: {', '.join(cache_flags)} are mutually exclusive."
        )

    if changed_since is not None:
        if cache_flags:
            raise click.UsageError(
                f"--changed-since forces the cache off; {', '.join(cache_flags)} "
                "cannot be combined with it."
            )
        # The changed-file set already *is* the scope. Intersecting it with a
        # user path list would be two scope mechanisms in one invocation with
        # no defined semantics, and the repository-root restriction below rules
        # out every path shape a target list could usefully add.
        if len(scan_paths) > 1:
            raise click.UsageError(
                f"--changed-since takes at most one PATH argument (the repository "
                f"root); {len(scan_paths)} paths were given. The changed-file set "
                "already defines the scan scope."
            )
        diff_path = scan_paths[0]
        if diff_path.is_file():
            raise click.UsageError(
                "--changed-since requires a repository root, not a single file."
            )
        # Diff mode needs scan root == repo root (design D6): changed_files
        # returns repo-root-relative paths, which the scanner resolves against
        # the scan root. A subdirectory root would double-prefix every path and
        # silently scan nothing (a false GREEN), so reject it as a usage error.
        toplevel = gitutil.git_toplevel(diff_path)
        if toplevel is not None and diff_path != Path(toplevel).resolve():
            raise click.UsageError(
                f"--changed-since must run from the repository root, not a "
                f"subdirectory ({terminal_safe(diff_path)}); the changed-file set is computed "
                "relative to the repository root."
            )

    # Arity decides the scope mechanism (design Decision 4). One normalised
    # path keeps the pre-multi-path code path *unreached* by the new code, not
    # merely equivalent to it: full discovery, missing-file cache eviction, the
    # discovery phase timing, and `--changed-since` eligibility all depend on
    # it. Routing a single directory through `targets` would silently stop
    # evicting deleted files' cache entries on the product's most common
    # invocation.
    targets: list[Path] | None = None
    if len(scan_paths) == 1:
        scan_root = scan_paths[0]
        config_root = find_project_root(scan_root)
    else:
        try:
            scan_root = resolve_scan_root(scan_paths)
        except MultiRootError as e:
            # Exit 255 before load_config and before any scanning, so no cache
            # file is written into a directory the user never named and no
            # two-repository TLP verdict is ever produced.
            raise click.UsageError(terminal_safe(str(e))) from None
        config_root = scan_root
        targets = scan_paths

    if summary_json_out is not None:
        _preflight_summary_json_out(summary_json_out)

    _configure_logging(verbose)

    discover_plugins()

    try:
        config = load_config(config_root, org_config_dir=org_config)
    except ZeppelinConfigError as e:
        _exit_config_error(e)
    if no_default_excludes:
        config.use_default_excludes = False
    if exclude:
        config.exclude_paths = list(config.exclude_paths) + list(exclude)

    CommandLineOverrides(enable_plugins=enable_plugin, disable_plugins=disable_plugin).apply_to(
        config
    )

    if no_cache:
        cache_mode = "off"
    elif cache_readonly:
        cache_mode = "read-only"
    elif refresh_cache:
        cache_mode = "refresh"
    else:
        cache_mode = config.cache

    # Diff mode forces the cache off (design D5): the win comes from scanning
    # few files, not caching, and cache-off keeps the result reproducible.
    if changed_since is not None:
        cache_mode = "off"

    # Resolve the changed-file set BEFORE scanning. A failure must fail loud
    # (exit 255) — never fall through to a GREEN scan of zero files. v1 assumes
    # scan root == repo root (design D6), so pass `path` to changed_files and
    # the resulting repo-relative list straight to the scanner.
    diff_files: list[Path] | None = None
    if changed_since is not None:
        try:
            diff_files = gitutil.changed_files(scan_root, changed_since)
        except gitutil.GitDiffError as e:
            _echo_err(f"Error: {e}")
            raise SystemExit(255) from None

    scanner = Scanner(config, cache_mode=cache_mode, org_config_dir=org_config)
    try:
        if targets is None:
            # Byte-identical to the pre-multi-path call, down to the argument
            # list: the single-argument invocation never touches `targets`.
            result = scanner.scan(
                scan_root,
                project_root=config_root,
                changed_files=diff_files,
                history_base=changed_since,
            )
        else:
            # Explicit-target mode is mutually exclusive with diff mode (the
            # arity check above rejects `--changed-since` with two paths), so
            # `changed_files` is never in play here.
            result = scanner.scan(scan_root, project_root=scan_root, targets=targets)
    except FatalPluginError as e:
        _exit_fatal_plugin_error(e)
    except SymlinkRefusedError as e:
        _exit_symlink_refused(e)
    except TargetOutsideRootError as e:
        # resolve_scan_root returns an ancestor-or-self of every target, so
        # this only fires when a path is replaced by a symlink out of the tree
        # between the CLI resolving it and the scanner re-resolving it. The
        # check runs before any side effect (no cache read or write, no plugin
        # load), so exit 255 naming the path beats a traceback and leaves
        # nothing on disk. Deliberately narrower than `except ValueError`:
        # the scanner's unknown-category guard is a bug report, not a usage
        # error, and must not be dressed up as one.
        raise click.UsageError(terminal_safe(str(e))) from None

    _warn_own_files(result)

    # One stderr line covers every output format — keeps stdout (JSON) parseable.
    if result.plugins_skipped:
        _echo_err(f"Warning: {format_skipped_plugins(result.plugins_skipped)}")

    # Separate line from the one above: a plugin that raised did start (it is in
    # plugins_ran), a skipped one never did. Both can apply to the same run.
    if result.plugin_errors:
        _echo_err(f"Warning: {format_plugin_errors(result.plugin_errors)}")

    if group_by is not None and output_format != "json":
        click.echo(
            f"Warning: --group-by has no effect with --format {output_format}; "
            "it only applies to --format json.",
            err=True,
        )

    if show_suppressed and group_by:
        click.echo(
            "Note: --show-suppressed has no effect with --group-by; "
            "suppressed findings are already in findings.suppressed",
            err=True,
        )

    if hide_low_trust and output_format in ("json", "sarif", "result-json"):
        click.echo(
            f"Note: --hide-low-trust has no effect with --format {output_format}; "
            "the flag is a terminal display filter only.",
            err=True,
        )

    # The plugins that actually executed (execution order, includes cached
    # ones) — the single source of truth for both the terminal timing table
    # and the result-json payload.
    plugins_ran = result.plugins_ran

    # One predicate, two consumers: the terminal banner below and the payload's
    # `scan_mode` both read this one value, so they cannot disagree about the
    # same invocation. Evaluated once (it can shell out to git) and only for
    # the formats that carry a scope annotation.
    scan_mode: str | None = None
    if output_format in ("terminal", "result-json") or summary_json_out is not None:
        scan_mode = _resolve_scan_mode(
            scan_root,
            changed_since=changed_since,
            explicit_targets=targets is not None,
        )
    # Not-None means "print the partial-scan banner, naming this many paths".
    # Derived from scan_mode, never from an arity test of its own.
    partial_named_paths = len(scan_paths) if scan_mode == "partial" else None

    # Built once and shared by both destinations. Two calls would stamp two
    # different `scanned_at` values, so `--format result-json --summary-json-out`
    # would emit two payloads that disagree about the same scan.
    summary_payload: dict | None = None
    if output_format == "result-json" or summary_json_out is not None:
        summary_payload = build_result_json(
            result,
            scan_root=scan_root,
            org_config_dir=org_config,
            include_timing=timing,
            # Never None here: the condition above is a subset of the one that
            # resolved scan_mode.
            scan_mode=scan_mode or "full",
            base_ref=changed_since,
        )

    click.get_current_context().meta[_WRITING_OUTPUT] = True
    if output_format == "json":
        _output_json(result, show_suppressed, group_by=group_by)
    elif output_format == "sarif":
        _output_sarif(result)
    elif output_format == "result-json":
        write_result_json(summary_payload, sys.stdout)
    elif non_interactive:
        _output_plain(
            result,
            show_suppressed,
            show_allowed,
            hide_low_trust,
            verbose,
            timing=timing,
            plugin_names=plugins_ran,
            diff_base_ref=changed_since,
            partial_named_paths=partial_named_paths,
        )
    else:
        _output_rich(
            result,
            show_suppressed,
            show_allowed,
            hide_low_trust,
            verbose,
            timing=timing,
            plugin_names=plugins_ran,
            diff_base_ref=changed_since,
            partial_named_paths=partial_named_paths,
        )

    # After the stdout render, so a write failure still leaves the findings table
    # in the CI log for whoever has to diagnose it.
    if summary_json_out is not None:
        try:
            with summary_json_out.open("w", encoding="utf-8") as fh:
                write_result_json(summary_payload, fh)
        except OSError as e:
            _echo_err(
                "Error: failed to write --summary-json-out "
                f"{printable_path(summary_json_out)}: {e}"
            )
            raise SystemExit(255) from None

    sys.exit(EXIT_CODES[result.tlp_level])


def _suppressed_by(finding: Finding) -> str:
    """What follows a suppressed finding that a suppression list suppressed, else nothing."""
    option = suppressing_option(finding)
    return f" suppressed by {option}" if option else ""


def _narrowing_lines(result: ScanResult, verbose: bool) -> list[str]:
    """The report lines about what the repository's configuration narrowed; none if nothing.

    Used by both the rich and plain renderers so the wording stays identical.
    """
    if not result.narrowing:
        return []
    line = format_narrowing(result.narrowing)
    if not verbose:
        return [f"{line} (--verbose lists them)"]
    return [line, *(f"  {detail}" for detail in narrowing_details(result.narrowing))]


def _files_not_read_lines(result: ScanResult, verbose: bool) -> list[str]:
    """The report lines about files that were not read; none when every file was read.

    Used by both the rich and plain renderers so the wording stays identical.
    The lines quote file names: print them terminal-safe.
    """
    files = result.files_not_read
    if not files:
        return []
    line = format_files_not_read(files)
    if not verbose:
        return [f"{line} (--verbose lists them)"]
    return [line, *(f"  {not_read_label(f.reason)}: {escape_undecodable(f.path)}" for f in files)]


def _diff_banner_text(base_ref: str, scanned_count: int) -> str:
    """Banner wording for a diff scan. Empty and non-empty share one helper.

    Used by both the rich and plain renderers so the wording stays identical.
    """
    base_ref = terminal_safe(base_ref)
    if scanned_count == 0:
        return (
            f"Diff scan — 0 changed files to scan since {base_ref}; this is NOT a full-repo scan."
        )
    # "scanned", not just "changed": the count is the post-exclude set the
    # scanner actually examined, so a changed-but-excluded file is not counted.
    plural = "file" if scanned_count == 1 else "files"
    return (
        f"Diff scan — {scanned_count} changed {plural} scanned since {base_ref}; "
        "this is NOT a full-repo scan."
    )


def _partial_banner_text(named_path_count: int, scanned_count: int) -> str:
    """Banner wording for a partial (non-full-repo) scan.

    Both numbers are reported so "3 paths -> 12 files" is visible at a glance:
    a glob that matched less than the user thought shows up immediately, and
    the zero-file case cannot be mistaken for a clean full scan.

    Used by both the rich and plain renderers so the wording stays identical,
    exactly as ``_diff_banner_text`` is.
    """
    files = "file" if scanned_count == 1 else "files"
    named = "path" if named_path_count == 1 else "paths"
    return (
        f"Partial scan — {scanned_count} {files} scanned from "
        f"{named_path_count} named {named}; this is NOT a full-repo scan."
    )


def _output_rich(
    result: ScanResult,
    show_suppressed: bool,
    show_allowed: bool = False,
    hide_low_trust: bool = False,
    verbose: bool = False,
    *,
    timing: bool = False,
    plugin_names: list[str] | None = None,
    diff_base_ref: str | None = None,
    partial_named_paths: int | None = None,
) -> None:
    """Rich terminal output with colors and tables.

    Summary is printed after the table so it is the last thing visible.
    When ``diff_base_ref`` is set, a diff-scan banner is shown first so a
    GREEN over a subset is never mistaken for a clean full scan.
    ``partial_named_paths`` does the same job for a scan that is not an
    authoritative inventory of its repository; it carries the number of named
    PATH arguments and is set by the caller only when its scope helper says
    ``"partial"``, so the banner and ``result-json``'s ``scan_mode`` cannot
    disagree. The two banners are mutually exclusive.
    """
    if diff_base_ref is not None:
        console.print()
        console.print(
            "  [bold yellow]"
            f"{escape(_diff_banner_text(diff_base_ref, result.scanned_file_count or 0))}[/]",
            emoji=False,
        )

    if partial_named_paths is not None:
        console.print()
        console.print(
            "  [bold yellow]"
            f"{_partial_banner_text(partial_named_paths, result.scanned_file_count or 0)}[/]"
        )

    tlp_colors = {
        TLPLevel.GREEN: "green",
        TLPLevel.AMBER: "yellow",
        TLPLevel.RED: "red",
    }
    color = tlp_colors[result.tlp_level]

    # Build the list of findings to display in the table
    display_findings: list[Finding] = list(result.active_findings)
    if show_allowed:
        display_findings.extend(result.allowed_findings)
    if hide_low_trust:
        display_findings = [f for f in display_findings if f.trust_level != TrustLevel.LOW]

    if display_findings:
        console.print()
        table = Table(show_header=True, padding=(0, 1))
        table.add_column("Category", style="bold")
        table.add_column("Rule")
        table.add_column("File")
        table.add_column("Trust")
        table.add_column("Confidence", justify="right")
        table.add_column("Match")
        if verbose:
            table.add_column("Plugin", style="dim")

        for finding in display_findings:
            cat_style = "red" if finding.category.value in ("secret", "pii") else "yellow"
            trust_label = finding.trust_level.value.upper() if finding.trust_level else "?"
            flags = ""
            if finding.allowed:
                flags += " [green]\\[accepted][/]"
            if finding.metadata.get("test_context"):
                flags += " [dim]\\[test][/]"
            if finding.metadata.get("pii_dataset"):
                flags += " [dim]\\[pii-dataset][/]"
            if finding.metadata.get("file_attribution"):
                flags += " [yellow]\\[ambiguous-file][/]"
            if finding.commit:
                flags += " [yellow]\\[history][/]"
            # Text cells: Rich reads a str cell as markup, and these quote the repository.
            row: list[str | Text] = [
                f"[{cat_style}]{finding.category.value.upper()}[/]",
                Text.assemble(terminal_safe(finding.rule_id), Text.from_markup(flags)),
                Text(terminal_safe(f"{finding.display_path}:{finding.line_number or '?'}")),
                trust_label,
                f"{finding.confidence:.0%}",
                Text(terminal_safe(f"{finding.redacted_match()} (len={len(finding.match)})")),
            ]
            if verbose:
                row.append(Text(terminal_safe(finding.plugin)))
            table.add_row(*row)

        console.print(table)

    if show_suppressed and result.suppressed:
        console.print()
        console.print("  [dim]Suppressed findings:[/]")
        for finding in result.suppressed:
            detail = (
                f"{finding.category.value.upper()} {finding.rule_id} "
                f"({finding.confidence:.0%}) in {finding.display_path}{_suppressed_by(finding)}"
            )
            console.print(f"    [dim]{escape(terminal_safe(detail))}[/]", emoji=False)

    # Summary at the bottom — last thing the user sees
    counts = result.counts
    console.print()
    for line in (*_narrowing_lines(result, verbose), *_files_not_read_lines(result, verbose)):
        console.print(Text(terminal_safe(f"  {line}"), style="dim"))
    console.print(
        f"  TLP: [{color} bold]{result.tlp_level.value.upper()}[/]"
        f" \u2502 {counts['active']} active, {counts['allowed']} accepted,"
        f" {counts['suppressed']} suppressed",
    )
    console.print()

    if timing:
        _output_timing(result, plugin_names or [], plain=False)


def _output_plain(
    result: ScanResult,
    show_suppressed: bool,
    show_allowed: bool = False,
    hide_low_trust: bool = False,
    verbose: bool = False,
    *,
    timing: bool = False,
    plugin_names: list[str] | None = None,
    diff_base_ref: str | None = None,
    partial_named_paths: int | None = None,
) -> None:
    """Plain text output for non-interactive / CI/CD mode.

    Summary is printed after the findings so it is the last thing visible.
    When ``diff_base_ref`` is set, a diff-scan banner is shown first so a
    GREEN over a subset is never mistaken for a clean full scan.
    ``partial_named_paths`` does the same for a scan that is not an
    authoritative inventory of its repository — see ``_output_rich``. Both
    banners come from the shared helpers, so the two renderers cannot drift.
    """
    if diff_base_ref is not None:
        print(_diff_banner_text(diff_base_ref, result.scanned_file_count or 0))

    if partial_named_paths is not None:
        print(_partial_banner_text(partial_named_paths, result.scanned_file_count or 0))

    # Build the list of findings to display
    display_findings: list[Finding] = list(result.active_findings)
    if show_allowed:
        display_findings.extend(result.allowed_findings)
    if hide_low_trust:
        display_findings = [f for f in display_findings if f.trust_level != TrustLevel.LOW]

    for finding in display_findings:
        trust_label = finding.trust_level.value.upper() if finding.trust_level else "?"
        flags = ""
        if finding.allowed:
            flags += " [accepted]"
        if finding.metadata.get("test_context"):
            flags += " [test]"
        if finding.metadata.get("pii_dataset"):
            flags += " [pii-dataset]"
        if finding.metadata.get("file_attribution"):
            flags += " [ambiguous-file]"
        if finding.commit:
            flags += " [history]"
        line = (
            f"  {finding.category.value.upper()} {finding.rule_id}{flags} "
            f"{finding.display_path}:{finding.line_number or '?'} "
            f"{trust_label} ({finding.confidence:.0%}) {finding.redacted_match()} "
            f"(len={len(finding.match)})"
        )
        if verbose:
            line += f" [{finding.plugin}]"
        _print_line(line)

    if show_suppressed:
        for finding in result.suppressed:
            _print_line(
                f"  [suppressed] {finding.category.value.upper()} {finding.rule_id} "
                f"{finding.display_path}:{finding.line_number or '?'} ({finding.confidence:.0%})"
                f"{_suppressed_by(finding)}"
            )

    # Summary at the bottom
    counts = result.counts
    for line in (*_narrowing_lines(result, verbose), *_files_not_read_lines(result, verbose)):
        _print_line(line)
    print(
        f"TLP: {result.tlp_level.value.upper()}"
        f" \u2502 {counts['active']} active, {counts['allowed']} accepted,"
        f" {counts['suppressed']} suppressed"
    )

    if timing:
        _output_timing(result, plugin_names or [], plain=True)


_TIMING_HINT = "Tip: re-run with --no-cache to time every plugin."

# Canonical pipeline order for the scan-phase breakdown. Shown in this order
# (not by duration) so the breakdown reads as the pipeline. A phase absent from
# ``result.phase_timings`` (e.g. discovery in single-file mode) is shown as n/a.
_PHASE_ORDER = (
    "discovery",
    "plugins",
    "deduplication",
    "confidence_adjustment",
    "allow_list",
    "classification",
)


def _output_timing(result: ScanResult, plugin_names: list[str], *, plain: bool) -> None:
    """Print a per-plugin and per-phase scan timing summary after normal output.

    Plugins are sorted by elapsed seconds descending. Plugins absent from
    ``result.timings`` (fully cached, not loaded, or whose ``scan()`` raised)
    are shown as ``cached/not run`` rather than omitted or shown as 0.000s, so
    an absent timing is never misread as "instant". A scan-phase breakdown
    follows, in canonical pipeline order; per-plugin times nest inside the
    ``plugins`` phase.
    """
    total = result.total_seconds
    ordered = sorted(plugin_names, key=lambda n: result.timings.get(n, -1.0), reverse=True)

    if plain:
        print()
        print("  Plugin timing:")
        for name in ordered:
            if name in result.timings:
                secs = result.timings[name]
                pct = secs / total if total else 0.0
                print(f"    {name:<24} {secs:>8.3f}s {pct:>5.0%}")
            else:
                print(f"    {name:<24} {'cached/not run':>14}")
        print(f"    {'total':<24} {total:>8.3f}s")
        print()
        print("  Scan phases:")
        for phase in _PHASE_ORDER:
            if phase in result.phase_timings:
                secs = result.phase_timings[phase]
                pct = secs / total if total else 0.0
                print(f"    {phase:<24} {secs:>8.3f}s {pct:>5.0%}")
            else:
                print(f"    {phase:<24} {'n/a':>14}")
        print(f"  {_TIMING_HINT}")
        return

    console.print()
    table = Table(show_header=True, padding=(0, 1), title="Plugin timing")
    table.add_column("Plugin", style="bold")
    table.add_column("Time", justify="right")
    table.add_column("%", justify="right")
    for name in ordered:
        if name in result.timings:
            secs = result.timings[name]
            pct = secs / total if total else 0.0
            table.add_row(name, f"{secs:.3f}s", f"{pct:.0%}")
        else:
            table.add_row(name, "[dim]cached/not run[/]", "")
    table.add_row("[bold]total[/]", f"[bold]{total:.3f}s[/]", "")
    console.print(table)

    phase_table = Table(show_header=True, padding=(0, 1), title="Scan phases")
    phase_table.add_column("Phase", style="bold")
    phase_table.add_column("Time", justify="right")
    phase_table.add_column("%", justify="right")
    for phase in _PHASE_ORDER:
        if phase in result.phase_timings:
            secs = result.phase_timings[phase]
            pct = secs / total if total else 0.0
            phase_table.add_row(phase, f"{secs:.3f}s", f"{pct:.0%}")
        else:
            phase_table.add_row(phase, "[dim]n/a[/]", "")
    console.print(phase_table)
    console.print(f"  [dim]{_TIMING_HINT}[/]")
    console.print()


def _output_json(
    result: ScanResult,
    show_suppressed: bool,
    group_by: str | None = None,
) -> None:
    """JSON output for machine consumption.

    Emits ``counts_by_category`` and ``counts_by_rule`` aggregation blocks
    alongside the flat ``findings`` array. Both aggregation blocks use three
    sub-keys — ``active``, ``allowed``, ``suppressed`` — consistent with the
    three-bucket model. When ``group_by`` is ``"rule"`` or ``"category"``,
    ``findings`` becomes an object with the same three top-level buckets, each
    containing a dict keyed by rule ID or uppercase category name respectively.
    """
    # counts_by_category: all four category keys always present in all three
    # sub-objects, even when zero.
    counts_by_category: dict[str, dict[str, int]] = {
        "active": {cat.name: 0 for cat in Category},
        "allowed": {cat.name: 0 for cat in Category},
        "suppressed": {cat.name: 0 for cat in Category},
    }
    for f in result.active_findings:
        counts_by_category["active"][f.category.name] += 1
    for f in result.allowed_findings:
        counts_by_category["allowed"][f.category.name] += 1
    for f in result.suppressed:
        counts_by_category["suppressed"][f.category.name] += 1

    # counts_by_rule: only fired rules per sub-object, sorted by count
    # descending with alphabetical tie-break.
    def _rule_counts(findings: list[Finding]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    counts_by_rule: dict[str, dict[str, int]] = {
        "active": _rule_counts(result.active_findings),
        "allowed": _rule_counts(result.allowed_findings),
        "suppressed": _rule_counts(result.suppressed),
    }

    findings_payload: list[dict] | dict[str, dict[str, list[dict]]]
    if group_by == "rule":
        # Three buckets, each keyed by rule ID in the order defined by the
        # corresponding counts_by_rule sub-object.
        def _group_by_rule(
            findings: list[Finding], order: dict[str, int]
        ) -> dict[str, list[dict]]:
            grouped: dict[str, list[dict]] = {rule_id: [] for rule_id in order}
            for f in findings:
                grouped[f.rule_id].append(_finding_to_dict(f))
            return grouped

        findings_payload = {
            "active": _group_by_rule(result.active_findings, counts_by_rule["active"]),
            "allowed": _group_by_rule(result.allowed_findings, counts_by_rule["allowed"]),
            "suppressed": _group_by_rule(result.suppressed, counts_by_rule["suppressed"]),
        }
    elif group_by == "category":
        # Three buckets, each keyed by uppercase category name in canonical
        # order (SECRET -> PII -> INFRASTRUCTURE -> CUSTOM), populated
        # categories only per bucket.
        def _group_by_category(findings: list[Finding]) -> dict[str, list[dict]]:
            present: set[str] = {f.category.name for f in findings}
            grouped: dict[str, list[dict]] = {
                cat.name: [] for cat in Category if cat.name in present
            }
            for f in findings:
                grouped[f.category.name].append(_finding_to_dict(f))
            return grouped

        findings_payload = {
            "active": _group_by_category(result.active_findings),
            "allowed": _group_by_category(result.allowed_findings),
            "suppressed": _group_by_category(result.suppressed),
        }
    else:
        # Flat array: active + allowed (everything in result.findings).
        findings_payload = [_finding_to_dict(f) for f in result.findings]

    output: dict = {
        "tlp_level": result.tlp_level.value,
        "counts": result.counts,
        "counts_by_category": counts_by_category,
        "counts_by_rule": counts_by_rule,
        "findings": findings_payload,
        "scan_coverage": {
            "files_not_read": {
                **files_not_read_summary(result.files_not_read),
                "files": [
                    {
                        "path": escape_undecodable(f.path),
                        "reason": f.reason,
                        "plugins": list(f.plugins),
                    }
                    for f in result.files_not_read
                ],
            },
            "narrowed_by_repo_config": narrowing_summary(result.narrowing),
        },
    }
    if show_suppressed and not group_by:
        output["suppressed"] = [_finding_to_dict(f) for f in result.suppressed]

    print(json.dumps(output, indent=2))


_SARIF_SCHEMA = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json"
_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def _sarif_uri(file_path: str) -> str:
    # Backslashes become "/" on the operating-system name first, so the
    # "\xNN" escapes of a name that is not valid UTF-8 survive intact.
    return escape_undecodable(file_path.replace("\\", "/"))


def _sarif_files_not_read(result: ScanResult) -> dict:
    summary = files_not_read_summary(result.files_not_read)
    return {
        "total": summary["total"],
        "byReason": summary["by_reason"],
        "files": [
            {"uri": _sarif_uri(f.path), "reason": f.reason, "plugins": list(f.plugins)}
            for f in result.files_not_read
        ],
    }


def _sarif_narrowing(result: ScanResult) -> dict:
    summary = narrowing_summary(result.narrowing)
    return {
        "narrowed": summary["narrowed"],
        "filesExcluded": summary["files_excluded"],
        "pluginsDisabled": summary["plugins_disabled"],
        "detectorsDisabled": summary["detectors_disabled"],
        "findingsSuppressed": summary["findings_suppressed"],
        "options": summary["options"],
    }


def _output_sarif(result: ScanResult) -> None:
    """SARIF 2.1.0 output for GitHub Advanced Security and other CI/CD tools.

    Active findings map to SARIF levels (error/warning/note) based on severity.
    Allow-listed findings are included with ``suppressions`` and level ``none``
    so reviewers can see what was acknowledged and why.
    Suppressed (below-threshold) findings are omitted — they are noise, not
    reviewed findings.

    The description is the only plugin-authored text SARIF carries; it goes
    through ``public_description`` like every other report surface.
    """
    tool_version = __version__

    # Collect unique rules from all reported findings (active + allowed)
    rules: dict[str, dict] = {}
    for f in result.findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {
                    "text": public_description(f)
                    or f"{f.category.value.upper()} detection: {f.rule_id}"
                },
                "properties": {"tags": [f.category.value]},
            }

    sarif_results = []
    for f in result.findings:
        uri = _sarif_uri(f.file_path) if f.file_path else ""
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f.line_number or 1},
            }
        }
        entry: dict = {
            "ruleId": f.rule_id,
            "level": "none" if f.allowed else _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": public_description(f) or f.rule_id},
            "locations": [location],
        }
        entry["properties"] = {
            "trustLevel": f.trust_level.value if f.trust_level else None,
        }
        if f.allowed:
            from zeppelin.models import AllowSource

            kind = "inSource" if f.allow_source == AllowSource.INLINE else "external"
            suppression: dict = {
                "kind": kind,
                "justification": f.allow_reason or "allowed",
            }
            if f.allow_source is not None:
                suppression["properties"] = {"allowSource": f.allow_source.value}
            entry["suppressions"] = [suppression]
        sarif_results.append(entry)

    output = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Zeppelin",
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
                "properties": {
                    "tlpLevel": result.tlp_level.value,
                    "scanCoverage": {
                        "filesNotRead": _sarif_files_not_read(result),
                        "narrowedByRepoConfig": _sarif_narrowing(result),
                    },
                },
            }
        ],
    }
    print(json.dumps(output, indent=2))


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--reason",
    required=True,
    help=(
        "Justification written to every baseline entry. "
        "Example: 'Initial baseline — reviewed 2026-03-13'. Required."
    ),
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Preview which entries would be added without modifying .zeppelin-allow.",
)
@click.option(
    "--min-confidence",
    type=float,
    default=None,
    metavar="FLOAT",
    help=(
        "Only baseline findings at or above this confidence level (0.0-1.0). "
        "Default: scanner low threshold (findings that appear in normal scan output)."
    ),
)
@click.option(
    "--org-config",
    "org_config",
    type=click.Path(path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Directory containing org-level configuration "
        "(.zeppelin.toml and .zeppelin-allow). Findings already allowed "
        "by org entries are skipped."
    ),
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging.")
def baseline(
    path: Path,
    reason: str,
    dry_run: bool,
    min_confidence: float | None,
    org_config: Path | None,
    verbose: bool,
) -> None:
    """Add all current findings to .zeppelin-allow in the repository root.

    Runs a full scan and writes an [[allow]] entry for each finding not already
    covered. All entries receive the mandatory --reason as their justification.

    \b
    WARNING: This suppresses every current finding in one operation. It is
    intended for initial onboarding of existing repos, not routine use. Review
    the generated .zeppelin-allow entries before committing. For ongoing
    allow-listing prefer per-finding entries, or use 'zeppelin interactive'.
    """
    if not reason.strip():
        # The scanner skips an entry with a blank reason, so writing one covers nothing.
        raise click.UsageError("--reason must not be blank: every allow entry needs a reason.")
    if _refused_path(path):
        _exit_nothing_to_scan()
    allow_file = path.resolve() / ".zeppelin-allow"
    problem = append_refusal(allow_file)
    if problem is not None:
        _exit_no_entry_added(allow_file, NotAnAllowFileError(allow_file, problem))
    _configure_logging(verbose)

    discover_plugins()
    try:
        config = load_config(path, org_config_dir=org_config)
    except ZeppelinConfigError as e:
        _exit_config_error(e)
    try:
        result = Scanner(config, cache_mode="off", org_config_dir=org_config).scan(path)
    except FatalPluginError as e:
        _exit_fatal_plugin_error(e)
    except SymlinkRefusedError as e:
        _exit_symlink_refused(e)
    _warn_own_files(result)

    min_conf = min_confidence if min_confidence is not None else config.thresholds.low
    candidates = [f for f in result.findings if not f.allowed and f.confidence >= min_conf]

    existing = read_existing_keys(allow_file)
    # Entries hold the printable spelling (the allow file is UTF-8 TOML), so
    # compare with that: a match carrying a file name that is not valid UTF-8
    # is otherwise never recognised as already covered.
    new_entries = [
        f for f in candidates if (f.rule_id, escape_undecodable(f.match)) not in existing
    ]
    already_covered = len(candidates) - len(new_entries)

    if not new_entries:
        parts = ["No new findings to baseline."]
        if already_covered:
            parts.append(f"({already_covered} already covered in .zeppelin-allow)")
        print(" ".join(parts))
        sys.exit(0)

    if dry_run:
        print(f"DRY RUN — would add {len(new_entries)} entries to .zeppelin-allow")
        if already_covered:
            print(f"  ({already_covered} already covered, skipped)")
        for f in new_entries:
            loc = f"{f.display_path}:{f.line_number or '?'}"
            _print_line(f"  [{f.category.value.upper()}] {f.rule_id}  {loc}  ({f.confidence:.0%})")
        sys.exit(0)

    try:
        append_allow_entries(
            allow_file,
            # The printable spelling: the writer refuses text that is not valid
            # UTF-8, and it is the spelling allow-list matching compares with.
            [NewAllowEntry(f.rule_id, escape_undecodable(f.match), reason) for f in new_entries],
        )
    except (NotAnAllowFileError, OSError) as e:
        # Not writable, or no longer an allow file since the check before the scan.
        _exit_no_entry_added(allow_file, e)

    print(f"Added {len(new_entries)} entries to .zeppelin-allow")
    if already_covered:
        print(f"  ({already_covered} already covered, skipped)")
    for f in new_entries:
        loc = f"{f.display_path}:{f.line_number or '?'}"
        _print_line(f"  [{f.category.value.upper()}] {f.rule_id}  {loc}  ({f.confidence:.0%})")

    # A finding a suppression list set aside is not a low-confidence finding.
    below = sum(1 for f in result.suppressed if suppressing_option(f) is None)
    if below:
        print(
            f"\n{below} low-confidence finding(s) were not baselined (below threshold). "
            "Use --min-confidence to include them."
        )

    sys.exit(0)


@main.command()
@click.argument(
    "path",
    default=".",
    # Cleanup acts on the allow files under a directory, so a single file names
    # nothing it could act on — a usage error, not a scan of one file.
    type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path),
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Report what would be removed without modifying any .zeppelin-allow file.",
)
@click.option(
    "--no-cache",
    is_flag=True,
    help="Disable scan cache — full scan every time.",
)
@click.option(
    "--refresh-cache",
    is_flag=True,
    help="Force a full rescan and overwrite the cache (recovers poisoned/stale entries).",
)
@click.option(
    "--org-config",
    "org_config",
    type=click.Path(path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Directory containing org-level configuration "
        "(.zeppelin.toml and .zeppelin-allow). Its config is merged as the org "
        "layer, and its allow entries may subsume repo-level entries. The "
        "directory is never written to."
    ),
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging.")
def clean(
    path: Path,
    dry_run: bool,
    no_cache: bool,
    refresh_cache: bool,
    org_config: Path | None,
    verbose: bool,
) -> None:
    """Remove duplicate, subsumed, invalid, and stale .zeppelin-allow entries.

    PATH locates the repository; it does not bound the operation. Every
    .zeppelin-allow file under the resolved project root is considered, and an
    entry is removed only when a retained entry already covers it or when it
    covers nothing at all. Nothing is ever created, widened, or relocated.

    \b
    A full scan decides staleness. When a plugin errored or was absent for this
    run only, stale removal is skipped: a detector that did not run makes every
    entry for its rules look stale.

    \b
    Without --org-config, repo-level allow files only: no org entry influences
    a removal. With it, an org-level entry may subsume a repo-level one, which
    is reported separately because it leaves that finding's suppression
    conditional on --org-config being supplied on every later run.

    \b
    Exit codes: 0 on completion (including nothing removed, --dry-run, and
    skipped stale removal), 1 on a failed rewrite, 2 on a usage error, 255 on
    a configuration error or when a plugin aborts the scan.
    """
    cache_flags = [
        name
        for name, given in (("--no-cache", no_cache), ("--refresh-cache", refresh_cache))
        if given
    ]
    if len(cache_flags) > 1:
        raise click.UsageError(
            f"Conflicting cache flags: {', '.join(cache_flags)} are mutually exclusive."
        )

    _configure_logging(verbose)

    if _refused_path(path):
        _exit_nothing_to_scan()
    root = resolve_clean_root(path)
    # Named before the scan, so the user sees which tree is at stake before any
    # write — PATH locates the repository, it does not bound the operation.
    _print_line(f"Root: {printable_path(root)}")

    discover_plugins()
    try:
        # The same layered load `scan` performs, so cleanup's view of the
        # repository matches the team's normal scan. It is also what lets an
        # org-supplied plugins.enabled narrow this run's plugin set at all —
        # without it org_scan_scope_risk would have nothing to guard against.
        config = load_config(root, org_config_dir=org_config)
    except ZeppelinConfigError as e:
        _exit_config_error(e)

    # The scan's excludes bound cleanup too: an allow file in a tree no scan
    # visits can only ever read as stale, and vendored trees are not ours to
    # rewrite.
    excludes = build_exclude_patterns(config)
    # A --org-config directory under root — including root itself — would
    # otherwise have its own .zeppelin-allow walked as an ordinary repo-level
    # file: org-subsumed by itself and deleted, exactly the write org entries
    # are supposed to be immune from. Excluding it by exclude-glob pattern
    # cannot cover the root-coincides case: iter_allow_files never applies
    # exclude patterns to a root-level allow file at all, by design, since
    # those patterns describe scan excludes, not the root itself. Filtering
    # by the resolved file path sidesteps that entirely, and is also more
    # precise than a subtree pattern would be: it excludes only the org
    # directory's own top-level file, not an unrelated allow file some other
    # tool happens to have nested deeper inside that same directory.
    org_allow_file = (org_config / ".zeppelin-allow").resolve() if org_config is not None else None
    entries, parse_errors = load_allow_entries_with_errors(root, exclude_patterns=excludes)
    if org_allow_file is not None:
        entries = [e for e in entries if e.source_file.resolve() != org_allow_file]
        parse_errors = [pe for pe in parse_errors if pe[0].resolve() != org_allow_file]
    # Second walk only when there is nothing to report, to tell "no allow files
    # at all" from "allow files that hold no entries".
    allow_files_found = bool(entries or parse_errors) or _has_allow_file(
        root, excludes, org_allow_file
    )

    if no_cache:
        cache_mode = "off"
    elif refresh_cache:
        # Refresh writes results back, so under --dry-run keep its "do not trust
        # the cache" intent without the write by serving no hits either.
        cache_mode = "off" if dry_run else "refresh"
    elif dry_run:
        # --dry-run must leave the working tree alone, and the cache file is
        # part of it: teams commit .zeppelin-cache.json, so a preview run that
        # rewrote it would dirty a tracked file. Reading no more than the real
        # run would matters just as much — a preview computed from a different
        # scan than the run it previews is not a preview.
        cache_mode = "off" if config.cache == "off" else "read-only"
    else:
        cache_mode = config.cache

    # retain_pre_dedup: cross-plugin dedup drops the losing finding's rule_id,
    # and an entry naming it is not stale just because another plugin won.
    #
    # Deliberately no org_config_dir: stale coverage matches an entry against
    # pre_dedup_findings by rule, path and match, never reading a finding's
    # allow_source, so org-level suppression cannot change which entries read
    # as stale. Cleanup's org-awareness stays on one path, the structural
    # subsumption pass below.
    scanner = Scanner(config, cache_mode=cache_mode, retain_pre_dedup=True)
    try:
        result = scanner.scan(root)
    except FatalPluginError as e:
        _exit_fatal_plugin_error(e)
    except SymlinkRefusedError as e:
        _exit_symlink_refused(e)

    org_entries, org_parse_error = (
        load_org_entries(org_config) if org_config is not None else ((), None)
    )
    plan = classify_entries(
        entries,
        root,
        scan_result=result,
        parse_errors=parse_errors,
        org_entries=org_entries,
        org_parse_error=org_parse_error,
        org_scan_scope_risk=org_scan_scope_risk(root, org_config, config, result.plugins_ran),
    )

    # Write first, report second: the report is the only audit trail of a
    # destructive run, so it states what happened rather than what was planned.
    applied = None if dry_run else apply_removals(plan.removed_entries)
    _clean_report(plan, applied, allow_files_found=allow_files_found)

    sys.exit(0 if applied is None or applied.succeeded else 1)


def _has_allow_file(root: Path, exclude_patterns: list[str], org_allow_file: Path | None) -> bool:
    """Whether any ``.zeppelin-allow`` cleanup would consider exists under *root*.

    Same file selection as the loader, so a file cleanup will never touch does
    not turn "no allow files found" into a report about nothing — including
    the org allow file itself, when `--org-config` puts it under *root*: it is
    never a repo-level file cleanup would consider, so its bare presence on
    disk should not be why this reports anything found.
    """
    return any(
        allow_file.resolve() != org_allow_file
        for allow_file in iter_allow_files(root, exclude_patterns)
    )


# Per refusal: the headline completing "Stale removal skipped — ...", then the
# lines telling the user what to do about it. Every refusal explains itself; a
# run that removed nothing as stale otherwise reads like a run that found
# nothing stale.
_CLEAN_REFUSAL_NOTICE: dict[StaleRefusal, tuple[str, tuple[str, ...]]] = {
    StaleRefusal.PLUGIN_ABSENT: (
        "a plugin was absent anomalously",
        (
            "A detector that did not run makes every entry for its rules look stale,",
            "so no entry was removed as stale. Restore these plugins — install a",
            "missing dependency, correct a name in plugins_enabled, or drop the",
            "--org-config whose plugins.enabled dropped them — and run 'zeppelin",
            "clean' again to evaluate stale entries. Other removals were unaffected.",
        ),
    ),
    StaleRefusal.ORG_EXCLUDES_NARROWED: (
        "the org config contributed exclude_paths patterns",
        (
            "Those trees were never scanned, so an entry scoped under one covers",
            "nothing for a reason that has nothing to do with the value being gone.",
            "Exclude patterns accumulate across config layers, so this repository",
            "cannot cancel one whatever its own exclude_paths says — run 'zeppelin",
            "clean' without --org-config to evaluate stale entries. Other removals",
            "were unaffected.",
        ),
    ),
    StaleRefusal.ORG_HINTS_NARROWED: (
        "the org config added structured_pii false-positive hints",
        (
            "A value matching one of these terms is set aside as suppressed and is not",
            "among the findings stale entries are judged from, so an entry covering it",
            "reads as stale while the value is still in the repository. The hint list",
            "accumulates across config layers, so this repository cannot take a term",
            "back — run 'zeppelin clean' without --org-config to evaluate stale entries.",
            "Other removals were unaffected.",
        ),
    ),
    StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED: (
        "the org config set options for plugins this repository's config leaves alone",
        (
            "Plugin options merge one key at a time, so a key this repository never",
            "mentions stands for this run alone. An option like enabled_detectors or",
            "enabled_entities decides which detectors run at all, so an entry for a",
            "detector the org config switched off covers nothing here while a plain",
            "'zeppelin scan' still finds it. Set the same option in this repository's",
            "own .zeppelin.toml, or run 'zeppelin clean' without --org-config, to",
            "evaluate stale entries. Other removals were unaffected.",
        ),
    ),
    StaleRefusal.NO_PLUGIN_RAN: (
        "no plugin ran at all",
        (
            "Nothing detected anything because nothing was there to detect, which makes",
            "every entry in the repository look stale at once. Check that plugins are",
            "installed and that plugins_enabled is not empty, then run 'zeppelin clean'",
            "again. Other removals were unaffected.",
        ),
    ),
    StaleRefusal.NO_FINDINGS: (
        "the scan produced no findings at all",
        (
            "A repository whose allow list has outlived every one of its findings looks",
            "exactly like a scan that never reached them, so no entry was removed as",
            "stale. Run 'zeppelin scan' to confirm the repository really is clean, then",
            "remove the remaining entries by hand. Other removals were unaffected.",
        ),
    ),
    StaleRefusal.FINDINGS_NOT_RETAINED: (
        "the scan kept no pre-deduplication findings",
        (
            "The scan reported findings but retained none for cleanup to judge entries",
            "against — a defect in Zeppelin, not a state of this repository. Please",
            "report it at https://github.com/schubergphilis/zeppelin/issues. Other removals were",
            "unaffected.",
        ),
    ),
}

# What each removal class means, spelled out in the report so the audit trail
# stands on its own.
_CLEAN_REASON_GLOSS = {
    RemovalReason.INVALID: "rejected by the allow-list engine, suppresses nothing",
    RemovalReason.DUPLICATE: "same rule, match and scope as a retained entry",
    RemovalReason.SUBSUMED: "a retained entry covers strictly more",
    RemovalReason.ORG_SUBSUMED: "an org-level allow entry covers strictly more",
    RemovalReason.STALE: "covers no finding in this scan",
}

# The one removal class that changes what a run without --org-config
# suppresses, so the report says so rather than leaving it to be discovered.
_CLEAN_ORG_SUBSUMED_CAVEAT = (
    "These findings are now suppressed only while --org-config is supplied:",
    "a 'zeppelin scan' without it has nothing left covering them.",
)


def _clean_report(
    plan: CleanupPlan,
    applied: ApplyResult | None,
    *,
    allow_files_found: bool,
) -> None:
    """Print the cleanup report to stdout. ``applied`` is None for a dry run."""
    if not allow_files_found:
        print("No .zeppelin-allow files found.")
        # Independent of whether any *repo-level* file exists: a user who
        # passed --org-config needs to know their org file was unreadable
        # even when the repo itself has nothing to report.
        _print_org_parse_error(plan)
        return

    dry_run = applied is None
    removals = (
        plan.removals
        if applied is None
        # Only entries that are actually gone from disk: a file whose rewrite
        # failed still holds its entries and must not be claimed as removed.
        else tuple(removal for removal in plan.removals if applied.was_removed(removal.entry))
    )

    for reason in RemovalReason:
        group = [removal for removal in removals if removal.reason is reason]
        if not group:
            continue
        print()
        heading = reason.value.replace("_", "-").capitalize()
        print(f"{heading} ({len(group)}) — {_CLEAN_REASON_GLOSS[reason]}")
        for removal in group:
            detail = f" — has {removal.detail}" if removal.detail else ""
            _print_line(f"  - {_clean_entry_label(removal.entry)}{detail}")
            if removal.covered_by is not None:
                label = "kept" if reason is RemovalReason.DUPLICATE else "covered by"
                _print_line(f"      {label}: {_clean_cover_label(removal.covered_by)}")
        if reason is RemovalReason.ORG_SUBSUMED:
            for line in _CLEAN_ORG_SUBSUMED_CAVEAT:
                print(f"  {line}")

    print()
    removed = _plural(len(removals), "entry", "entries")
    retained = f"{_plural(plan.retained_count, 'entry', 'entries')} retained"
    if dry_run:
        head = f"would remove {removed}" if removals else "nothing to remove"
        print(f"DRY RUN — {head}. {retained}. No file was modified.")
    elif len(removals) < len(plan.removals):
        # A file was skipped or failed, so its entries are still on disk;
        # "nothing to remove" would read as "there was nothing to do".
        print(f"Removed {len(removals)} of {len(plan.removals)} entries. {retained}.")
    else:
        head = f"Removed {removed}" if removals else "Nothing to remove"
        print(f"{head}. {retained}.")

    if applied is not None and applied.deleted:
        files = _plural(len(applied.deleted), "allow file", "allow files")
        print(f"Deleted {files} left with no entries:")
        for file in applied.deleted:
            _print_line(f"  - {printable_path(file.path)}")

    _clean_report_notices(plan, applied)


def _clean_report_refusals(plan: CleanupPlan) -> None:
    """Print one block per reason staleness could not be judged."""
    for refusal in plan.stale_refusals:
        headline, advice = _CLEAN_REFUSAL_NOTICE[refusal]
        print()
        print(f"Stale removal skipped — {headline}:")
        if refusal is StaleRefusal.PLUGIN_ABSENT:
            for error in plan.blocking_plugin_errors:
                _print_line(f"  - {error.name} — failed during the scan: {error.message}")
            for skip in plan.blocking_plugin_skips:
                _print_line(f"  - {skip.name} — {_clean_skip_label(skip)}")
        elif refusal is StaleRefusal.ORG_EXCLUDES_NARROWED:
            for pattern in plan.org_excluded_paths:
                _print_line(f"  - {pattern}")
        elif refusal is StaleRefusal.ORG_HINTS_NARROWED:
            for term in plan.org_hint_terms:
                _print_line(f"  - structured_pii — {term}")
        elif refusal is StaleRefusal.ORG_PLUGIN_CONFIG_NARROWED:
            for name in plan.org_narrowed_plugin_configs:
                _print_line(f"  - {name}")
        for line in advice:
            print(f"  {line}")


def _clean_skip_label(skip: PluginSkip) -> str:
    """Why a plugin's absence blocks stale removal.

    A "config" skip only reaches this list when the org config's
    plugins.enabled narrowed the set for this run — the repository's own
    plugins.enabled leaves such a skip in the standing-configuration bucket,
    which never blocks. So the raw "disabled by configuration" label would name
    the wrong culprit here.
    """
    if skip.reason == STANDING_CONFIG_SKIP:
        return "dropped by the org config's plugins.enabled for this run"
    return skip.reason_label


def _print_org_parse_error(plan: CleanupPlan) -> None:
    """Print the org allow file's parse error, if it has one.

    Called from both the "no allow files found" early return and the full
    report: a broken org file is news to a user who passed --org-config
    whether or not the repository itself has anything else to report.
    """
    if plan.org_parse_error is None:
        return
    file, message = plan.org_parse_error
    print()
    print("The org allow file is not a Zeppelin allow file — no org entry was used as a subsumer:")
    _print_line(f"  - {printable_path(file)} — {message}")


def _clean_report_notices(plan: CleanupPlan, applied: ApplyResult | None) -> None:
    """Print everything the user has to act on: refusals, parse errors, failures."""
    _clean_report_refusals(plan)

    # Only when staleness was actually judged: naming the basis of a judgement
    # that never happened reads as if entries had been evaluated.
    if plan.not_enabled_plugins and not plan.stale_removal_refused:
        names = ", ".join(skip.name for skip in plan.not_enabled_plugins)
        print()
        _print_line(f"Stale entries were judged without {names} — not enabled by configuration.")

    if plan.parse_errors:
        print()
        errors = _plural(
            len(plan.parse_errors),
            "file is not a Zeppelin allow file",
            "files are not Zeppelin allow files",
        )
        print(f"{errors} — left unchanged:")
        for file, message in plan.parse_errors:
            _print_line(f"  - {printable_path(file)} — {message}")

    _print_org_parse_error(plan)

    if applied is None:
        return

    if applied.skipped:
        print()
        files = _plural(len(applied.skipped), "allow file", "allow files")
        print(f"Skipped {files} — left unchanged, nothing removed:")
        for file in applied.skipped:
            _print_line(f"  - {printable_path(file.path)} — {file.detail}")

    if applied.failed:
        print()
        files = _plural(len(applied.failed), "allow file", "allow files")
        print(f"FAILED to update {files} — the entries below were NOT removed:")
        for file in applied.failed:
            _print_line(f"  - {printable_path(file.path)} — {file.detail}")
            for entry in file.entries:
                _print_line(f"      still present: {_clean_entry_label(entry)}")


def _clean_entry_label(entry: AllowEntry) -> str:
    """One-line identity of an allow entry, with its matched value redacted.

    Cleanup output reaches terminals and CI logs, which are no place to
    reprint the secrets and PII an allow entry names.
    """
    match = redact_match(entry.match) if entry.match else "(any match)"
    scope = f"  path={entry.path}" if entry.path else ""
    # The position disambiguates duplicates, which are identical in every
    # other respect and often live in the same file.
    return (
        f"{entry.rule_id}  {match}{scope}  "
        f"in {printable_path(entry.source_file_rel)} (entry {entry.index_in_file + 1})"
    )


def _clean_cover_label(cover: AllowEntry | OrgEntry) -> str:
    """One-line identity of the entry a removal is credited to.

    An org entry is named as org-sourced rather than by a file path: it has no
    place in the repository, and reading it as one would suggest the user could
    go and edit it here.
    """
    if isinstance(cover, AllowEntry):
        return _clean_entry_label(cover)
    match = redact_match(cover.match) if cover.match else "(any match)"
    scope = f"  path={cover.path}" if cover.path else "  (repo-wide)"
    return f"{cover.rule_id}  {match}{scope}  in the org allow list"


def _plural(count: int, singular: str, plural: str) -> str:
    """Render a count with the noun that agrees with it."""
    return f"{count} {singular if count == 1 else plural}"


def _launch_tui(
    path: Path,
    org_config: Path | None,
    enable_plugin: tuple[str, ...] = (),
    disable_plugin: tuple[str, ...] = (),
) -> None:
    """Launch the Textual TUI app. Factored out so both commands share logic."""
    if _refused_path(path):
        _exit_nothing_to_scan()
    try:
        from zeppelin.tui.app import ZeppelinApp
    except ImportError:
        click.echo(
            "The interactive UI requires the 'tui' extra. "
            'Install with: pip install "zeppelin[tui]"',
            err=True,
        )
        raise SystemExit(255) from None

    discover_plugins()

    try:
        config = load_config(path, org_config_dir=org_config)
    except ZeppelinConfigError as e:
        _exit_config_error(e)

    from zeppelin.crash_handler import handle_crash

    # The command-line flags are handed to the app separately and never
    # applied to ``config``: that is the file-derived configuration the
    # settings screen edits and saves, and a one-off flag must not reach the
    # repository file. The app applies them to the configuration its scans use.
    app = ZeppelinApp(
        scan_path=path,
        config=config,
        org_config_dir=org_config,
        cli_overrides=CommandLineOverrides(
            enable_plugins=enable_plugin, disable_plugins=disable_plugin
        ),
    )
    try:
        app.run()
    except KeyboardInterrupt:
        raise
    except BaseException as exc:
        # Last-resort: Textual may not have restored the terminal.
        # Emit leave-alternate-screen as a best-effort reset before printing.
        print("\033[?1049l", end="", file=sys.stderr)
        handle_crash(exc, context="tui")

    if isinstance(app._pending_crash, BaseException):
        handle_crash(app._pending_crash, context="tui")


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--org-config",
    "org_config",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Directory containing org-level configuration "
        "(.zeppelin.toml and .zeppelin-allow). Merged with repo-level config: "
        "defaults -> org -> repo."
    ),
)
@click.option(
    "--enable-plugin",
    multiple=True,
    help="Enable a plugin (can be repeated). Adds to the configured or default set.",
)
@click.option(
    "--disable-plugin",
    multiple=True,
    help="Disable a plugin (can be repeated). Removes from the configured or default set.",
)
def interactive(
    path: Path,
    org_config: Path | None,
    enable_plugin: tuple[str, ...],
    disable_plugin: tuple[str, ...],
) -> None:
    """Launch the interactive terminal UI for scanning and review."""
    _launch_tui(path, org_config, enable_plugin, disable_plugin)


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--org-config",
    "org_config",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    metavar="PATH",
    help=(
        "Directory containing org-level configuration "
        "(.zeppelin.toml and .zeppelin-allow). Merged with repo-level config: "
        "defaults -> org -> repo."
    ),
)
@click.option(
    "--enable-plugin",
    multiple=True,
    help="Enable a plugin (can be repeated). Adds to the configured or default set.",
)
@click.option(
    "--disable-plugin",
    multiple=True,
    help="Disable a plugin (can be repeated). Removes from the configured or default set.",
)
def ui(
    path: Path,
    org_config: Path | None,
    enable_plugin: tuple[str, ...],
    disable_plugin: tuple[str, ...],
) -> None:
    """Launch the interactive terminal UI (alias for 'interactive')."""
    _launch_tui(path, org_config, enable_plugin, disable_plugin)


def _finding_to_dict(finding: Finding) -> dict:
    """Serialize a Finding to a JSON-safe dict.

    The raw match never appears: ``match_redacted`` carries the masked form,
    and the two free-form fields a plugin fills in — ``description`` and
    ``metadata`` — are emitted as their report projection, not verbatim (see
    ``zeppelin.redaction``).
    """
    d: dict = {
        "id": finding.id,
        "rule_id": finding.rule_id,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "trust_level": finding.trust_level.value if finding.trust_level else None,
        "file_path": finding.display_path,
        "line_number": finding.line_number,
        "commit": finding.commit,
        "match_redacted": finding.redacted_match(),
        "match_length": len(finding.match),
        "description": public_description(finding),
        "plugin": finding.plugin,
        "allowed": finding.allowed,
        "allow_reason": finding.allow_reason,
        "metadata": public_metadata(finding),
    }
    if finding.allow_source is not None:
        d["allow_source"] = finding.allow_source.value
    if finding.original_confidence is not None:
        d["original_confidence"] = finding.original_confidence
    option = suppressing_option(finding)
    if option is not None:
        d["suppressed_by"] = option
    return d


def _printable_std_streams() -> None:
    """Make stdout and stderr write unencodable text in the printable spelling.

    Report paths are escaped where they are formatted; this is the safety net
    for anything that is not — a log message or exception text quoting a file
    name that is not valid UTF-8 — so the CLI never writes invalid UTF-8 or a
    second spelling of the same name (see ``zeppelin.pathutil``).
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors=STREAM_ERRORS)


def _cli_entry() -> None:
    """Entry point that wraps the Click group with a top-level crash handler."""
    _printable_std_streams()
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        raise
    except BaseException as exc:
        from zeppelin.crash_handler import handle_crash

        # Click has already unwound the context stack here, so
        # get_current_context() would raise. "cli" is the best we can do.
        handle_crash(exc, context="cli")
