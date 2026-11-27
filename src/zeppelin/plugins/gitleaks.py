"""Gitleaks wrapper plugin for secret scanning.

Wraps the Gitleaks CLI tool (https://github.com/gitleaks/gitleaks) to detect
secrets in a repository. The working tree is always scanned; with
``scan_history`` the git history is scanned as well, in a second gitleaks run.

The plugin fails loud: if gitleaks cannot start (binary absent) it raises
``PluginInitError``; if it started but could not complete (timeout, error
exit, unexpected subprocess error, a report that is missing, unreadable or
malformed) it raises ``PluginExecutionError``. A configured secret scanner that
did not actually run must never be reported as a clean result — operators opt
out explicitly (``--disable-plugin gitleaks`` on the CLI, or the Settings
screen in the TUI).

Confidence model:
    Gitleaks rules vary enormously in specificity. A flat confidence score
    across all findings would be dishonest — an AKIA-prefixed AWS key match
    is far more certain than a "generic-api-key" hit. This plugin computes
    confidence per finding based on two signals:

    1. Rule specificity — high-specificity rules (unique structural prefixes
       like AKIA, ghp_, sk-live-) start at 0.90. Generic/broad rules start
       at 0.70. Everything else starts at 0.80.
    2. Entropy — real secrets are random (high entropy). A match with
       entropy >= 4.5 gets a +0.05 boost. Entropy < 3.5 (likely a
       placeholder or variable name) gets a -0.15 penalty.

    Final confidence is clamped to [0.1, 0.99].

Placeholder suppression:
    Many repos contain ``.env.example`` or template files with placeholder
    values like ``REDACTED``, ``CHANGEME``, ``YOUR_PASSWORD_HERE``. Gitleaks
    cannot distinguish these from real secrets. The plugin strips surrounding
    quotes and whitespace from each finding's matched value and checks it
    (case-insensitively) against a configurable list of known placeholders.
    Matches are dropped before entering the pipeline — they never produce
    findings.

Installation:
    macOS:  brew install gitleaks
    Linux:  Download from https://github.com/gitleaks/gitleaks/releases

CI/CD:
    Install gitleaks in a setup step before running ``zeppelin scan``.
    The plugin auto-detects the binary via PATH.
"""

import contextlib
import dataclasses
import json
import logging
import mmap
import os
import secrets
import shlex
import shutil
import stat
import string
import subprocess
import tempfile
from pathlib import Path
from typing import Any, ClassVar, NamedTuple

from zeppelin.fileutil import open_regular
from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.pathutil import (
    absolute_path_entries,
    escape_undecodable,
    find_executable,
    match_glob,
)
from zeppelin.plugins.base import (
    ConfigOption,
    PluginExecutionError,
    PluginInitError,
    registry,
)

logger = logging.getLogger(__name__)

# Channel-neutral hint for opting out of secret scanning. The fatal-error
# messages below are surfaced verbatim by both the CLI and the TUI, so they
# must not prescribe a CLI-only flag — name both mechanisms.
_DISABLE_HINT = (
    "disable the gitleaks plugin to scan without secret detection "
    "(CLI: --disable-plugin gitleaks; TUI: Settings screen)"
)


_LOST_BYTE = "\ufffd"

_DEFAULT_TIMEOUT = 300

# Metadata flag on a finding gitleaks reported under a name several files
# share, when the secret could not be pinned to one of them (see
# _LossyNameResolver); the value names the reason.
ATTRIBUTION_KEY = "file_attribution"
ATTRIBUTION_AMBIGUOUS = "ambiguous-file-name"
ATTRIBUTION_CANDIDATES_KEY = "file_attribution_candidates"


def _report_spelling(name: str) -> str:
    """Spell a file name the way gitleaks writes it into its JSON report.

    gitleaks is written in Go, whose JSON encoder replaces every byte that is
    not valid UTF-8 with U+FFFD, one per byte. Python holds such a byte as a
    surrogate escape (byte 0xNN is U+DCNN), so the report spelling replaces
    each surrogate escape with U+FFFD. A valid name is spelled as itself.
    """
    return "".join(_LOST_BYTE if 0xDC80 <= ord(char) <= 0xDCFF else char for char in name)


class _Held(NamedTuple):
    """What a candidate file's raw bytes say about a reported secret."""

    anywhere: bool = False
    on_line: bool = False


def _holds_secret(path: Path, secret: bytes, line: int | None) -> _Held:
    """Whether a regular file's raw bytes contain *secret* anywhere, and starting on *line*.

    Raw bytes, memory-mapped: neither size nor binary content limits the check
    (the text reader gives up on both). A secret gitleaks decoded from an
    encoding (base64, say) is not in the raw bytes and is not confirmed.

    Anything that is not a regular file — a symlink, FIFO, socket or device —
    cannot be confirmed and is never read: the file is opened with the shared
    no-follow reader (``fileutil.open_regular``), which never blocks.
    """
    fh = open_regular(path)
    if fh is None:
        return _Held()
    fd = fh.fileno()
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return _Held()
        with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
            if data.find(secret) < 0:
                return _Held()
            if line is None or line < 1:
                return _Held(anywhere=True)
            start = 0
            for _ in range(line - 1):
                start = data.find(b"\n", start) + 1
                if start == 0:
                    return _Held(anywhere=True)
            end = data.find(b"\n", start)
            hit = data.find(secret, start)
            if hit < 0 or 0 <= end <= hit:
                return _Held(anywhere=True)
            return _Held(anywhere=True, on_line=True)
    except (OSError, ValueError):
        return _Held()
    finally:
        fh.close()


class _LossyNameResolver:
    r"""Attribute findings gitleaks reported under a lossy name, for one scan.

    gitleaks writes each byte of a file name that is not valid UTF-8 as
    U+FFFD, so several files can share one reported name (``conf\xe9.env``
    and ``conf\xe8.env`` both read ``conf�.env``, as does a file
    literally named with U+FFFD). The candidates for a report item are the
    in-scope files with the reported spelling. The item goes, in order, to:

    1. the candidates holding the secret on the reported line;
    2. else, the candidates holding it anywhere (a line count gitleaks and
       this check disagree on, or a value on the line after the one gitleaks
       reports);
    3. else, every candidate, flagged in ``description`` and ``metadata``.

    An item with at least one candidate is never dropped: a finding reported
    against one file too many is reviewable, a dropped secret is not. A file
    outside the scan (excluded, or unchanged in a diff scan) that shares the
    name is never read and never takes an item away. When the secret sits
    only in such a file, no candidate confirms it and step 3 reports it,
    flagged, with a note that names this possibility.

    The one item that needs no check is that of a candidate whose reported
    name no other file on disk shares: there is nothing to tell apart.
    Indexes are built once per scan and directory listings are cached, so
    the cost grows with the number of findings plus files, not their product.
    """

    def __init__(self, root: Path, allowed: set[str]) -> None:
        self._root = root
        self._allowed = allowed
        self._in_scope: dict[str, list[str]] | None = None
        self._listings: dict[str, dict[str, list[str]]] = {}

    def resolve(self, finding: Finding) -> list[Finding]:
        """Return the finding attributed to in-scope file(s); empty only when there is none."""
        reported = finding.file_path
        in_scope = sorted(self._in_scope_index(reported))
        if not in_scope:
            return []
        outside = set(self._on_disk(reported)) - self._allowed
        if len(in_scope) == 1 and not outside:
            return self._assign(finding, in_scope)

        secret = finding.match.encode("utf-8", "surrogatepass")
        checks = {
            name: _holds_secret(self._root / name, secret, finding.line_number)
            if secret
            else _Held()
            for name in in_scope
        }
        on_line = [name for name in in_scope if checks[name].on_line]
        if on_line:
            return self._assign(finding, on_line)
        anywhere = [name for name in in_scope if checks[name].anywhere]
        if anywhere:
            return self._assign(finding, anywhere)
        return self._flag(finding, in_scope, shared_outside=bool(outside))

    @staticmethod
    def _assign(finding: Finding, names: list[str]) -> list[Finding]:
        return [dataclasses.replace(finding, file_path=name) for name in names]

    @staticmethod
    def _flag(finding: Finding, in_scope: list[str], *, shared_outside: bool) -> list[Finding]:
        note = (
            f"gitleaks reported this secret under the name {finding.file_path}, which "
            "several files share because their names are not valid UTF-8, and the secret "
            "could not be found in any of them that this scan covers; it is reported "
            "against each of those"
        )
        if shared_outside:
            note += (
                ". A file outside this scan (excluded, or unchanged in a diff scan) shares "
                "the name and may be the one that holds it"
            )
        description = f"{finding.description} [{note}]" if finding.description else note
        shown = [escape_undecodable(name) for name in in_scope]
        return [
            dataclasses.replace(
                finding,
                file_path=name,
                description=description,
                metadata={
                    **finding.metadata,
                    ATTRIBUTION_KEY: ATTRIBUTION_AMBIGUOUS,
                    ATTRIBUTION_CANDIDATES_KEY: shown,
                },
            )
            for name in in_scope
        ]

    def _in_scope_index(self, reported: str) -> list[str]:
        """In-scope names whose report spelling is *reported* (built once per scan)."""
        if self._in_scope is None:
            self._in_scope = {}
            for name in self._allowed:
                spelled = _report_spelling(name)
                if _LOST_BYTE in spelled:
                    self._in_scope.setdefault(spelled, []).append(name)
        return self._in_scope.get(reported, [])

    def _listing(self, directory: str) -> dict[str, list[str]]:
        """Entries of *directory* by report spelling (listed once per scan)."""
        cached = self._listings.get(directory)
        if cached is None:
            cached = {}
            try:
                entries = os.listdir(self._root / directory if directory else self._root)
            except OSError:
                entries = []
            for entry in entries:
                cached.setdefault(_report_spelling(entry), []).append(entry)
            self._listings[directory] = cached
        return cached

    def _on_disk(self, reported: str) -> list[str]:
        """Every path under the root, in scope or not, whose report spelling is *reported*.

        Only the names matter: they tell whether an in-scope file is the only
        one with its reported name.
        """
        prefixes = [""]
        for part in reported.split("/"):
            found: list[str] = []
            for prefix in prefixes:
                if _LOST_BYTE in part:
                    matches = self._listing(prefix).get(part, [])
                else:
                    base = self._root / prefix if prefix else self._root
                    matches = [part] if os.path.lexists(base / part) else []
                found.extend(f"{prefix}/{match}" if prefix else match for match in matches)
            prefixes = found
        return prefixes


# Longest rendering of a single report field in a log line.
_LOG_FIELD_MAX_CHARS = 80


# Report fields whose types the conversion-failure warning describes. A fixed
# list on purpose: the item's own keys are untrusted and could carry a secret.
_CONVERTED_FIELDS: tuple[str, ...] = (
    "RuleID",
    "File",
    "StartLine",
    "Commit",
    "Secret",
    "Match",
    "Description",
    "Entropy",
    "Fingerprint",
)


def _describe_unconvertible(item: object) -> str:
    """Describe a report item that failed conversion without any of its content.

    An item that fails conversion is malformed by definition, so no field can
    be trusted to hold what its name says: a RuleID, File or StartLine may
    carry the secret or commit author data. Only JSON type names are rendered
    (``str``, ``int``, ``list``, ...), for a fixed list of field names; never a
    value, never one of the item's own keys.
    """
    if not isinstance(item, dict):
        return f"item is {type(item).__name__}"
    return " ".join(
        f"{name}={type(item[name]).__name__ if name in item else 'absent'}"
        for name in _CONVERTED_FIELDS
    )


def _log_safe(value: object) -> str:
    """Render one field of a successfully converted finding for a log message.

    Used for identifying fields (rule id, file path) that are legitimately
    shown, e.g. in the debug line for a suppressed placeholder. The value comes
    from an external process, so strings are escaped (no newlines, terminal
    escapes or other control characters that could forge or corrupt log lines)
    and truncated, numbers are printed as text, and any other type is shown by
    its type name only. Never use it to log a field of an item that failed
    conversion: use ``_describe_unconvertible`` instead.
    """
    if value is None:
        return "-"
    if isinstance(value, str):
        # Escape only a bounded prefix so the cost is bounded; repr() escapes
        # newlines and control characters, [1:-1] drops its quotes. The cap
        # applies to the escaped text, suffix included.
        text = repr(value[:_LOG_FIELD_MAX_CHARS])[1:-1]
        if len(value) <= _LOG_FIELD_MAX_CHARS and len(text) <= _LOG_FIELD_MAX_CHARS:
            return text
        suffix = f"...({len(value)} chars)"
        return text[: _LOG_FIELD_MAX_CHARS - len(suffix)] + suffix
    if isinstance(value, int | float):
        # repr() of a huge int raises ValueError (int max_str_digits); this
        # helper runs inside an exception handler and must never raise.
        with contextlib.suppress(ValueError):
            return repr(value)[:_LOG_FIELD_MAX_CHARS]
    return f"<{type(value).__name__}>"


def _typed_field(
    item: dict[str, Any],
    name: str,
    types: type | tuple[type, ...],
    default: Any,
    *,
    nullable: bool = True,
) -> Any:
    """Return ``item[name]`` if it has one of ``types``, else raise TypeError.

    An absent field yields ``default``, and so does null when ``nullable``.
    ``bool`` is never accepted as a number. The error message names the field
    only, never its value.
    """
    value = item.get(name, default)
    if value is None and nullable:
        return default
    if isinstance(value, bool) or not isinstance(value, types):
        raise TypeError(f"gitleaks report field {name} has the wrong type")
    return value


def _report_error(problem: str) -> PluginExecutionError:
    """The fail-loud error for a report whose findings cannot all be read."""
    return PluginExecutionError(
        "gitleaks",
        f"{problem}; the detected secrets would be lost, so the scan is not "
        f"reported. Re-run the scan, or {_DISABLE_HINT}",
    )


def _as_history_finding(finding: Finding, path: str) -> Finding:
    """*finding* from the history run, at *path* and with its commit in the description."""
    commit = (finding.commit or "")[:12]
    note = f"found in git history, commit {commit}; the file and line are as of that commit"
    description = f"{finding.description} [{note}]" if finding.description else note
    return dataclasses.replace(finding, file_path=path, description=description)


# Trusted-layer overrides of the options a repository's .zeppelin.toml may not
# set (see TRUSTED_LAYER_ONLY_OPTIONS in zeppelin.config).
BINARY_ENV = "ZEPPELIN_GITLEAKS_BINARY"
EXTRA_ARGS_ENV = "ZEPPELIN_GITLEAKS_EXTRA_ARGS"

# gitleaks' built-in rules. Passed with --config so that a .gitleaks.toml in
# the scanned repository is never loaded in its place.
_DEFAULT_RULES_CONFIG = "[extend]\nuseDefault = true\n"
_GITLEAKS_CONFIG_ENVS = ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")


def _find_binary(name: str) -> str | None:
    """Absolute path of the gitleaks executable *name*, or None if there is none.

    A bare command name is looked up in the absolute ``PATH`` entries only:
    relative entries and the current directory (searched first on Windows)
    resolve against the working directory, which is usually the scanned
    repository.
    """
    if os.path.isabs(name):
        return shutil.which(name)
    if os.path.dirname(name):
        raise PluginInitError(
            "gitleaks",
            f"the gitleaks binary {name!r} is a relative path, which would be resolved "
            "against the current directory; set an absolute path or a command name "
            "looked up on PATH",
        )
    return find_executable(name)


def _gitleaks_env(git_dir: str | None = None) -> dict[str, str]:
    """The environment gitleaks runs in: ``PATH`` without relative entries, so
    the ``git`` it starts cannot come from the scanned repository."""
    env = {**os.environ, "PATH": os.pathsep.join(absolute_path_entries())}
    if git_dir is not None:
        env["GIT_DIR"] = git_dir
        env.pop("GIT_WORK_TREE", None)
    return env


def _git_command(root: Path) -> str:
    """The git executable, from an absolute ``PATH`` entry; raises if there is none."""
    git = find_executable("git")
    if git is None:
        raise _git_failure(root, "git could not be run (not found in an absolute PATH entry)")
    return git


def _env_extra_args() -> list[str] | None:
    """``ZEPPELIN_GITLEAKS_EXTRA_ARGS`` split like a shell would, or None if unset."""
    raw = os.environ.get(EXTRA_ARGS_ENV)
    if raw is None:
        return None
    try:
        return shlex.split(raw)
    except ValueError as exc:
        raise PluginInitError(
            "gitleaks", f"{EXTRA_ARGS_ENV} cannot be split into arguments: {exc}"
        ) from None


def _refuse_working_tree_ignores(root: Path) -> None:
    """Fail if the repository's .gitleaksignore could hide a working-tree finding.

    Only used where the scan root cannot be reached through a symbolic link
    (see ``_linked_source``). gitleaks always reads ``<source>/.gitleaksignore``
    and no flag switches that off. A working-tree fingerprint starts with the
    file path gitleaks walked, which starts with *root*, so an entry can only
    match if the file names *root*. The whole text is searched: gitleaks and
    Python do not split lines on the same characters.
    """
    path = root / ".gitleaksignore"
    if not path.is_file():
        return
    try:
        text = path.read_bytes().decode("utf-8", "surrogateescape")
    except OSError:
        return  # gitleaks cannot read it either, and fails on it
    spellings = {str(root), root.as_posix()}
    if any(s in text or s in text.replace("\\", "/") for s in spellings):
        raise PluginInitError(
            "gitleaks",
            f"{escape_undecodable(str(path))} names the scan root, which would make "
            "gitleaks drop working-tree findings without Zeppelin seeing them, and "
            "gitleaks cannot be told to ignore the file. Accept those findings in "
            ".zeppelin-allow instead and remove the entries, or "
            f"{_DISABLE_HINT}",
        )


def _linked_source(binary: str, root: Path, tmpdir: Path, env: dict[str, str]) -> Path | None:
    """A symbolic link to *root* in *tmpdir*, for the working-tree run; None if unusable.

    gitleaks always applies ``<source>/.gitleaksignore``, matching a line
    against the path it walked. Through a link whose name nobody can know in
    advance, no line in the repository can name that path. The link is only
    used after a canary run shows that this gitleaks scans a directory given
    as ``<link>/`` and reports paths under the link; otherwise gitleaks could
    walk nothing and report a clean scan.
    """
    link = tmpdir / "tree"
    canary = tmpdir / "canary"
    try:
        canary.mkdir()
        os.symlink(root, link, target_is_directory=True)
        os.symlink(canary, tmpdir / "canary-link", target_is_directory=True)
    except OSError:
        logger.debug("cannot create symbolic links here; gitleaks scans the root directly")
        return None
    token = "ghp_" + "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(36)
    )
    (canary / "canary.env").write_text(f'GITHUB_TOKEN = "{token}"\n', encoding="utf-8")
    rules = tmpdir / "canary-rules.toml"
    rules.write_text(_DEFAULT_RULES_CONFIG, encoding="utf-8")
    report = tmpdir / "canary-report.json"
    expected = str(tmpdir / "canary-link" / "canary.env")
    cmd = [binary, "detect", "--no-git", "--source", str(tmpdir / "canary-link") + os.sep]
    cmd += ["--config", str(rules), "--report-format", "json", "--report-path", str(report)]
    try:
        subprocess.run(cmd, capture_output=True, timeout=60, check=False, env=env)
        items = json.loads(report.read_text(encoding="utf-8"))
        works = any(isinstance(i, dict) and i.get("File") == expected for i in items)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        works = False
    if not works:
        logger.warning(
            "gitleaks did not scan a directory through a symbolic link; it scans the "
            "root directly, and a .gitleaksignore naming the root fails the scan"
        )
        return None
    return link


# gitleaks 8 reads history with `git log -p -U0` and these options, or with the
# value of --log-opts split on spaces in their place. When git fails there,
# gitleaks still exits 0 with an empty report.
_DEFAULT_LOG_OPTS = ("--full-history", "--all", "--diff-filter=tuxdb")

# Upper bound for the timeout option; subprocess cannot wait much longer.
_MAX_TIMEOUT = 7 * 24 * 3600


def _history_log_opts(args: list[str]) -> list[str]:
    """The `git log` options gitleaks' history walk uses, given its arguments."""
    opts: str | None = None
    for index, arg in enumerate(args):
        if arg.startswith("--log-opts="):
            opts = arg.split("=", 1)[1]
        elif arg == "--log-opts" and index + 1 < len(args):
            opts = args[index + 1]
    return list(_DEFAULT_LOG_OPTS) if opts is None else opts.split()


def _parse_timeout(raw: Any) -> int:
    """The timeout option as whole seconds; anything else raises ``PluginInitError``."""
    try:
        if isinstance(raw, bool):
            raise TypeError
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        value = None
    if value is None or not 1 <= value <= _MAX_TIMEOUT:
        raise PluginInitError(
            "gitleaks",
            f"the gitleaks timeout option must be a whole number of seconds from 1 to "
            f"{_MAX_TIMEOUT}, got {_log_safe(raw)}",
        )
    return value


def _in_git_repository(root: Path) -> bool:
    """Whether *root* or a parent holds ``.git``, decided without running git."""
    if os.environ.get("GIT_DIR"):
        return True
    return any(os.path.lexists(directory / ".git") for directory in (root, *root.parents))


def _git_failure(root: Path, problem: str, *, stderr: str = "") -> PluginExecutionError:
    """The fail-loud error for a repository whose history could not be read."""
    shown = escape_undecodable(str(root))
    hint = ""
    if "dubious ownership" in stderr:
        hint = (
            " git refuses the repository because another user owns it; mark it safe with "
            f"'git config --global --add safe.directory {shown}'."
        )
    return PluginExecutionError(
        "gitleaks",
        f"scan_history is set and {shown} is in a git repository, but {problem}, so its "
        f"history was not scanned.{hint} Fix git access, set scan_history = false, or "
        f"{_DISABLE_HINT}",
    )


def _run_git(root: Path, *args: str) -> str:
    """Run git in *root* and return its output; any failure raises."""
    try:
        proc = subprocess.run(
            [_git_command(root), "-C", str(root), *args],
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _git_failure(root, f"git could not be run ({type(exc).__name__})") from None
    if proc.returncode != 0:
        raise _git_failure(
            root, f"'git {args[0]}' failed with exit code {proc.returncode}", stderr=proc.stderr
        )
    return proc.stdout


# Known high-specificity gitleaks rules (unique prefixes/patterns).
_HIGH_CONFIDENCE_RULES: frozenset[str] = frozenset(
    {
        "aws-access-key-id",
        "aws-secret-access-key",
        "github-pat",
        "github-fine-grained-pat",
        "github-oauth",
        "gitlab-pat",
        "gitlab-pipeline-trigger-token",
        "gcp-service-account",
        "gcp-api-key",
        "private-key",
        "rsa-private-key",
        "stripe-secret-key",
        "stripe-publishable-key",
        "slack-bot-token",
        "slack-webhook-url",
        "twilio-api-key",
        "sendgrid-api-key",
        "npm-access-token",
        "pypi-upload-token",
        "azure-storage-key",
    }
)

# Default placeholder values to suppress. Real codebases are full of
# .env.example and template files with values like "CHANGEME" or "REDACTED".
# Gitleaks flags these because they match password/secret patterns, but they
# carry zero risk. Keeping them out of the active findings avoids noise that
# erodes user trust.
_DEFAULT_PLACEHOLDER_VALUES: list[str] = [
    "REDACTED",
    "CHANGEME",
    "PLACEHOLDER",
    "REPLACE_ME",
    "YOUR_PASSWORD_HERE",
    "TODO",
    "FIXME",
    "EXAMPLE",
    "DUMMY",
    "FAKE",
    "TEST",
    "SAMPLE",
]

# Metadata key set to True on a finding the placeholder list suppressed: the
# option's own name (see SUPPRESSION_LISTS in zeppelin.config).
PLACEHOLDER_KEY = "suppress_placeholder_values"

# Characters stripped from the edges of a matched value before placeholder
# comparison. Gitleaks often captures surrounding quotes as part of the
# Secret field.
_QUOTE_CHARS = "\"' \t"

# Known low-specificity gitleaks rules (broad patterns, high FP rate).
_GENERIC_RULES: frozenset[str] = frozenset(
    {
        "generic-api-key",
        "generic-password",
        "credentials-in-url",
        "password-in-url",
    }
)


@registry.register
class GitleaksPlugin:
    """Secret scanning via the Gitleaks CLI.

    Wraps ``gitleaks detect`` and converts its JSON output to Finding objects.
    Raises ``PluginInitError`` when gitleaks is not installed and
    ``PluginExecutionError`` when it starts but cannot complete — a configured
    secret scanner that did not run must fail the scan, not return ``[]``.

    Confidence is computed per finding from gitleaks rule specificity and
    entropy — see ``_compute_confidence`` and the module docstring.

    gitleaks' own suppressions in the scanned repository (``gitleaks:allow``
    comments, ``.gitleaksignore``, ``.gitleaks.toml``) are not applied:
    Zeppelin's allow-list is the only way to accept a finding.

    Configuration (``[plugins.gitleaks]`` in ``.zeppelin.toml``):
        binary         gitleaks executable: an absolute path, or a command name
                       looked up on the absolute PATH entries (default:
                       ``gitleaks``). Org layer or ``ZEPPELIN_GITLEAKS_BINARY``
                       only, never the repository's own configuration.
        min_confidence Minimum confidence floor for all findings (default: 0.1).
                       Also accepts ``confidence`` for backward compatibility.
        extra_args     Additional CLI arguments passed to ``gitleaks detect``.
                       Org layer or ``ZEPPELIN_GITLEAKS_EXTRA_ARGS`` only.
        timeout        Seconds each gitleaks run may take (default: 300)
        suppress_placeholder_values
                       List of placeholder strings to suppress (case-insensitive).
                       Findings whose matched value — after stripping surrounding
                       quotes and whitespace — matches any entry are returned
                       marked, and the pipeline reports them as suppressed.
                       Replaces the built-in defaults when set. Set to an empty
                       list to disable suppression.
    """

    name = "gitleaks"
    version = "0.5.0"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False
    # Values printed in reports (see zeppelin.redaction): the gitleaks rule id,
    # the entropy number, and gitleaks' own fingerprint (path, rule and line —
    # it does not contain the secret). The two attribution keys are set only
    # on a finding flagged by _LossyNameResolver: a fixed word, and the
    # printable names of the in-scope files the finding is reported against
    # (each is also the file path of one of those findings). The placeholder
    # key is the boolean True on a finding the placeholder list suppressed.
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {
            "entropy",
            "fingerprint",
            "gitleaks_rule",
            ATTRIBUTION_KEY,
            ATTRIBUTION_CANDIDATES_KEY,
            PLACEHOLDER_KEY,
        }
    )

    def __init__(self) -> None:
        self._binary: str = "gitleaks"
        self._min_confidence: float = 0.1
        self._timeout: int = _DEFAULT_TIMEOUT
        self._extra_args: list[str] = []
        self._run_args: list[str] = []
        self._suppress_placeholder_values: frozenset[str] = frozenset(
            v.upper() for v in _DEFAULT_PLACEHOLDER_VALUES
        )

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="binary",
                type="str",
                default="gitleaks",
                description="Path to gitleaks binary",
            ),
            ConfigOption(
                key="min_confidence",
                type="float",
                default=0.1,
                description="Minimum confidence floor for findings",
                min=0.0,
                max=1.0,
            ),
            ConfigOption(
                key="timeout",
                type="int",
                default=_DEFAULT_TIMEOUT,
                description="Seconds each gitleaks run may take before the scan fails",
                min=1,
                max=_MAX_TIMEOUT,
            ),
            ConfigOption(
                key="extra_args",
                type="list[str]",
                default=[],
                description="Additional CLI arguments passed to gitleaks",
            ),
            ConfigOption(
                key="suppress_placeholder_values",
                type="list[str]",
                default=[
                    "REDACTED",
                    "CHANGEME",
                    "PLACEHOLDER",
                    "REPLACE_ME",
                    "YOUR_PASSWORD_HERE",
                    "TODO",
                    "FIXME",
                    "EXAMPLE",
                    "DUMMY",
                    "FAKE",
                    "TEST",
                    "SAMPLE",
                ],
                description="Placeholder values to suppress (replaces defaults when set)",
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        self._binary = config.get("binary", "gitleaks")
        # Accept both "min_confidence" and legacy "confidence" key.
        if "min_confidence" in config:
            self._min_confidence = float(config["min_confidence"])
        elif "confidence" in config:
            self._min_confidence = float(config["confidence"])
        self._timeout = _parse_timeout(config.get("timeout", _DEFAULT_TIMEOUT))
        extra = config.get("extra_args", [])
        self._extra_args = list(extra) if isinstance(extra, (list, tuple)) else []
        self._run_args = self._extra_args

        # Placeholder suppression: when provided in config, fully replaces the
        # default list (not merges). This gives the user complete control — they
        # can set an empty list to disable suppression entirely, or provide a
        # tailored list for their project.
        if "suppress_placeholder_values" in config:
            raw = config["suppress_placeholder_values"]
            if isinstance(raw, (list, tuple)):
                self._suppress_placeholder_values = frozenset(str(v).upper() for v in raw)
            else:
                logger.warning(
                    "suppress_placeholder_values must be a list, got %s — using defaults",
                    type(raw).__name__,
                )

    def scan(self, context: ScanContext) -> list[Finding]:
        """Run gitleaks against the repo root and return secret findings."""
        name = os.environ.get(BINARY_ENV) or self._binary
        binary = _find_binary(name)
        if binary is None:
            raise PluginInitError(
                "gitleaks",
                f"gitleaks binary {name!r} not found (only absolute PATH entries are "
                "searched); install gitleaks (https://github.com/gitleaks/gitleaks), "
                f"or {_DISABLE_HINT}",
            )
        env_args = _env_extra_args()
        self._run_args = self._extra_args if env_args is None else env_args

        version = self._get_version(binary)
        logger.info("gitleaks %s found at %s", version or "unknown", binary)

        return self._run_scan(binary, context)

    def _get_version(self, binary: str) -> str | None:
        """Return the gitleaks version string, or None on failure."""
        try:
            result = subprocess.run(
                [binary, "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return result.stdout.strip() or None
        except Exception:
            return None

    def _run_scan(self, binary: str, context: ScanContext) -> list[Finding]:
        """Scan the working tree and, with ``scan_history``, the git history."""
        findings = self._filter_excluded(
            self._run_gitleaks(binary, context.root, history=False), context
        )
        if not context.scan_history:
            return findings
        return findings + self._history_findings(binary, context, findings)

    def _run_gitleaks(
        self, binary: str, root: Path, *, history: bool, args: list[str] | None = None
    ) -> list[Finding]:
        """Run one ``gitleaks detect`` and return its parsed report.

        ``history=False`` scans the files on disk (``--no-git``); ``True``
        scans the commits of the git repository *root* lies in. *args*
        replaces the effective ``extra_args``.

        No suppression from the scanned repository applies: ``gitleaks:allow``
        is ignored, the working directory's ``.gitleaksignore`` is not read,
        and the built-in rules are passed with ``--config`` (unless the
        environment names a configuration) so ``<source>/.gitleaks.toml`` is
        not loaded. gitleaks always reads ``<source>/.gitleaksignore``: the
        history run therefore gets an empty source and reaches the repository
        through ``GIT_DIR``. The working-tree run scans the root directly when
        it has no ``.gitleaksignore`` (and fails if one appears meanwhile);
        otherwise it walks the root through a randomly named link (see
        ``_linked_source``).
        """
        target = "git history" if history else "working tree"
        repository = self._git_dir(root) if history else None
        env = _gitleaks_env(repository)
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "gitleaks-report.json"
            empty = Path(tmpdir) / "empty"
            empty.mkdir()
            source, base = str(empty), root
            ignore_file = root / ".gitleaksignore"
            unguarded = not history and not os.path.lexists(ignore_file)
            if unguarded:
                source = str(root)
            elif not history:
                link = _linked_source(binary, root, Path(tmpdir), env)
                if link is None:
                    _refuse_working_tree_ignores(root)
                    source = str(root)
                else:
                    # The trailing separator makes gitleaks walk the link's target.
                    source, base = str(link) + os.sep, link
            cmd = [
                binary,
                "detect",
                "--source",
                source,
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--ignore-gitleaks-allow",
                "--gitleaks-ignore-path",
                str(empty),
            ]
            if not any(os.environ.get(name) for name in _GITLEAKS_CONFIG_ENVS):
                rules = Path(tmpdir) / "gitleaks-default.toml"
                rules.write_text(_DEFAULT_RULES_CONFIG, encoding="utf-8")
                cmd.extend(["--config", str(rules)])
            if not history:
                cmd.append("--no-git")
            cmd.extend(self._run_args if args is None else args)

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout,
                    check=False,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise PluginExecutionError(
                    "gitleaks",
                    f"gitleaks timed out after {self._timeout}s scanning the {target}; the "
                    "secret scan did not complete. Raise the timeout option of the gitleaks "
                    f"plugin, or {_DISABLE_HINT}",
                ) from exc
            except Exception as exc:
                raise PluginExecutionError(
                    "gitleaks",
                    f"gitleaks scan failed unexpectedly: {exc}",
                ) from exc

            # Exit code 0 = no findings, 1 = findings found — both are normal.
            # Anything else means gitleaks did not complete: positive codes are
            # gitleaks' own errors, negative codes mean the process was killed
            # by a signal (e.g. OOM-killed on a huge repo). Both must fail loud
            # — falling through would report a silently clean scan.
            if result.returncode not in (0, 1):
                # gitleaks' stderr is not shown: at debug and trace log levels
                # it carries matched values.
                rerun = f"gitleaks detect --source {escape_undecodable(str(root))}"
                if not history:
                    rerun += " --no-git"
                raise PluginExecutionError(
                    "gitleaks",
                    f"gitleaks exited with code {result.returncode} scanning the {target}; "
                    "the secret scan did not complete. Its output is not shown because it "
                    f"can contain matched secrets: run '{rerun}' with the configured "
                    f"extra_args by hand to see it, or {_DISABLE_HINT}",
                )

            if unguarded and os.path.lexists(ignore_file):
                raise PluginExecutionError(
                    "gitleaks",
                    f"{escape_undecodable(str(ignore_file))} appeared during the scan, and "
                    f"gitleaks may have applied it; re-run the scan, or {_DISABLE_HINT}",
                )
            findings = self._parse_report(report_path, base, returncode=result.returncode)
            if base != root:
                if any(Path(f.file_path).is_absolute() for f in findings):
                    raise _report_error("gitleaks reported a file outside the scanned tree")
                # gitleaks' fingerprint starts with the walked path: show the root's.
                linked, real = str(base) + os.sep, _report_spelling(str(root)) + os.sep
                for finding in findings:
                    fingerprint = finding.metadata.get("fingerprint")
                    if isinstance(fingerprint, str) and fingerprint.startswith(linked):
                        finding.metadata["fingerprint"] = real + fingerprint[len(linked) :]
            return findings

    def _verify_history_walk(self, root: Path, args: list[str]) -> None:
        """Run gitleaks' own git history walk and require it to succeed.

        gitleaks turns a git failure during its walk (a missing or corrupt
        object, a packfile gone, a partial clone whose remote is gone) into an
        empty report and exit 0, whatever its log level. Running the same walk
        with the output discarded costs about half of gitleaks' own history
        run and catches exactly those failures.
        """
        git = _git_command(root)
        cmd = [git, "-C", str(root), "log", "-p", "-U0", *_history_log_opts(args)]
        env = _gitleaks_env(self._git_dir(root))
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="surrogateescape",
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise _git_failure(
                root, f"reading it with git took longer than the {self._timeout}s timeout"
            ) from None
        except OSError as exc:
            raise _git_failure(root, f"git could not be run ({type(exc).__name__})") from None
        if proc.returncode != 0:
            raise _git_failure(
                root,
                f"'git log' could not read all of its history (exit code {proc.returncode})",
                stderr=proc.stderr,
            )

    @staticmethod
    def _git_dir(root: Path) -> str:
        """The absolute git directory of the repository *root* is in; any failure raises."""
        found = _run_git(root, "rev-parse", "--absolute-git-dir").strip()
        if not found:
            raise _git_failure(root, "git named no git directory for it")
        return found

    @staticmethod
    def _git_top_level(root: Path) -> str | None:
        """The top level of the repository *root* is in; None when it has no history.

        Only a root with no ``.git`` in it or any parent, or a repository
        without commits, has no history. Every git failure raises.
        """
        if not _in_git_repository(root):
            logger.warning(
                "scan_history is set but %s is not in a git repository: there is no "
                "history to scan, gitleaks scanned the working tree only",
                escape_undecodable(str(root)),
            )
            return None
        top = _run_git(root, "rev-parse", "--show-toplevel").strip()
        if not top:
            raise _git_failure(root, "git named no top level for it")
        if _run_git(root, "rev-list", "--all", "--count").strip() == "0":
            logger.info("The git repository has no commits yet: no history to scan")
            return None
        if _run_git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
            logger.warning(
                "%s is a shallow clone: the history scan covers only the commits it "
                "holds. Fetch the full history (actions/checkout: fetch-depth: 0) to "
                "scan all of it",
                escape_undecodable(str(root)),
            )
        return top

    def _history_findings(
        self, binary: str, context: ScanContext, working_tree: list[Finding]
    ) -> list[Finding]:
        """Findings of the git history that the working-tree findings do not already report.

        gitleaks reports history paths relative to the top of the repository
        and covers the whole repository, so paths are rebased onto the scan
        root and anything outside it is dropped. The file need not exist any
        more: a history finding is filtered by the exclude patterns, never by
        ``context.files``. A history finding with the same file, rule and
        secret as a working-tree finding adds nothing and is dropped.
        """
        top = self._git_top_level(context.root)
        if top is None:
            return []
        try:
            prefix = context.root.resolve().relative_to(Path(top).resolve()).as_posix()
        except ValueError:
            # Only reachable if git names a top level that does not contain the
            # root; fail loud rather than misattribute paths.
            raise PluginExecutionError(
                "gitleaks",
                "could not place the scan root inside its git repository, so the git "
                f"history was not scanned; set scan_history = false, or {_DISABLE_HINT}",
            ) from None
        prefix = "" if prefix == "." else _report_spelling(prefix) + "/"

        known = {
            (_report_spelling(finding.file_path), finding.rule_id, finding.match)
            for finding in working_tree
        }
        kept: list[Finding] = []
        outside = excluded = duplicate = 0
        args = list(self._run_args)
        if context.history_range:
            # Placed last so it is the --log-opts gitleaks and the walk check use.
            args.append(f"--log-opts={context.history_range}")
        self._verify_history_walk(context.root, args)
        for finding in self._run_gitleaks(binary, context.root, history=True, args=args):
            path = finding.file_path
            if prefix:
                if not path.startswith(prefix):
                    outside += 1
                    continue
                path = path[len(prefix) :]
            if any(match_glob(path, pattern) for pattern in context.exclude_patterns):
                excluded += 1
                continue
            if (path, finding.rule_id, finding.match) in known:
                duplicate += 1
                continue
            kept.append(_as_history_finding(finding, path))
        logger.debug(
            "gitleaks history: kept %d finding(s); dropped %d outside the scan root, "
            "%d in excluded paths, %d also in the working tree",
            len(kept),
            outside,
            excluded,
            duplicate,
        )
        return kept

    def _filter_excluded(self, findings: list[Finding], context: ScanContext) -> list[Finding]:
        """Restrict findings to files that are in scope for this scan.

        gitleaks always runs ``gitleaks detect --source <root>`` over the whole
        working tree, ignoring excludes and ``context.files``. This filter is the
        only thing that trims its output back down to the authoritative in-scope
        set (``context.files`` — relative paths, post-exclusion filtering).

        An empty ``context.files`` means "nothing is in scope," so it yields an
        empty result — NOT "keep everything." Treating empty as "no filter" was a
        bug: a diff scan (``--changed-since``) of a PR that only deletes a file
        produces 0 changed files, yet gitleaks still scans the whole tree (which
        in CI includes Zeppelin's own ``.zeppelin-source/`` full of fixture fake
        secrets) — the old short-circuit surfaced all of them as a false RED.
        """
        allowed = {str(p) for p in context.files}
        resolver = _LossyNameResolver(context.root, allowed)
        filtered: list[Finding] = []
        dropped = 0
        for finding in findings:
            if _LOST_BYTE not in finding.file_path:
                # No byte was lost: the reported name is the file's own name.
                if finding.file_path in allowed:
                    filtered.append(finding)
                else:
                    dropped += 1
                continue
            mapped = resolver.resolve(finding)
            if not mapped:
                dropped += 1
            filtered.extend(mapped)
        if dropped:
            logger.debug("Filtered %d gitleaks findings in excluded paths", dropped)
        return filtered

    def _is_placeholder_value(self, value: str) -> bool:
        """Check if a matched value is a known placeholder.

        Strips surrounding quote characters (single, double) and whitespace,
        then compares case-insensitively against the suppression set.
        """
        stripped = value.strip(_QUOTE_CHARS)
        return stripped.upper() in self._suppress_placeholder_values

    def _parse_report(
        self, report_path: Path, root: Path, *, returncode: int = 0
    ) -> list[Finding]:
        """Parse the gitleaks JSON report of a run that exited with *returncode*.

        A report that holds no findings is accepted only after exit 0: exit 1
        means gitleaks found leaks. A report that cannot be read or parsed, or
        an item that cannot be converted, raises: its secrets would be lost.
        """
        if not report_path.exists():
            if returncode == 1:
                raise _report_error(
                    "gitleaks reported findings (exit code 1) but wrote no report file"
                )
            # Some gitleaks versions omit the report when there are zero findings.
            return []
        try:
            content = report_path.read_text(encoding="utf-8")
        except (OSError, ValueError) as exc:
            raise _report_error(
                f"the gitleaks report could not be read ({type(exc).__name__})"
            ) from None
        raw: Any = None
        if content.strip():
            try:
                raw = json.loads(content)
            except (ValueError, RecursionError) as exc:
                raise _report_error(
                    f"the gitleaks report is not valid JSON ({type(exc).__name__})"
                ) from None
        # gitleaks writes "null" or "[]" when there are no findings.
        if raw is not None and not isinstance(raw, list):
            raise _report_error(
                f"the gitleaks report is a JSON {type(raw).__name__}, not a list of findings"
            )
        if not raw:
            if returncode == 1:
                raise _report_error(
                    "gitleaks reported findings (exit code 1) but its report lists none"
                )
            return []

        findings = []
        suppressed_count = 0
        for index, item in enumerate(raw):
            finding = self._convert(item, root, index=index)
            if self._is_placeholder_value(finding.match):
                suppressed_count += 1
                finding.metadata[PLACEHOLDER_KEY] = True
                logger.debug(
                    "Suppressed placeholder finding: rule=%s file=%s match=%r",
                    _log_safe(finding.rule_id),
                    _log_safe(finding.file_path),
                    finding.redacted_match(),
                )
            findings.append(finding)

        if suppressed_count:
            logger.info(
                "Suppressed %d gitleaks finding(s) with placeholder values",
                suppressed_count,
            )
        return findings

    def _compute_confidence(self, rule_id: str, entropy: float) -> float:
        """Compute confidence from gitleaks rule specificity and entropy.

        High-confidence rules have unique structural prefixes (AKIA, ghp_,
        sk-live-). Generic rules match broad patterns and need entropy to
        corroborate. Entropy >= 4.5 is a strong signal of randomness (real
        secrets are random). Entropy < 3.5 suggests a placeholder or
        variable name.
        """
        if rule_id in _HIGH_CONFIDENCE_RULES:
            base = 0.90
        elif rule_id in _GENERIC_RULES:
            base = 0.70
        else:
            base = 0.80

        if entropy >= 4.5:
            base += 0.05
        elif entropy < 3.5:
            base -= 0.15

        return max(self._min_confidence, min(0.99, base))

    def _convert(self, item: dict[str, Any], root: Path, *, index: int | None = None) -> Finding:
        """Convert a single gitleaks JSON result to a Finding.

        An item that cannot be converted raises ``PluginExecutionError``: a
        report item gitleaks wrote is a finding, and skipping it could turn a
        scan GREEN. ``index`` is the item's position in the report, used only
        to identify the item in the error message.
        """
        try:
            # Every field is type-checked here: Finding does not check types,
            # and a wrong-typed value that got through would raise later
            # (e.g. a list Secret in the placeholder check) outside this
            # handler, with an error that may quote the value.
            rule_id = _typed_field(item, "RuleID", str, "", nullable=False)
            file_path = _typed_field(item, "File", str, "", nullable=False)
            if not rule_id or not file_path:
                # Without a file the finding cannot be placed in scope or shown.
                raise ValueError("gitleaks report item has an empty RuleID or File")
            line_number = _typed_field(item, "StartLine", int, None)
            commit = _typed_field(item, "Commit", str, None)
            secret = _typed_field(item, "Secret", str, "")
            match = _typed_field(item, "Match", str, "")
            description = _typed_field(item, "Description", str, "")
            entropy = _typed_field(item, "Entropy", (int, float), 0.0, nullable=False)
            fingerprint = _typed_field(item, "Fingerprint", str, "")

            # gitleaks may return absolute paths; make them relative to root
            if file_path and Path(file_path).is_absolute():
                # A root whose name is not valid UTF-8 appears in the report
                # in its lossy spelling (see _report_spelling).
                for base in (root, Path(_report_spelling(str(root)))):
                    with contextlib.suppress(ValueError):
                        file_path = str(Path(file_path).relative_to(base))
                        break

            return Finding(
                rule_id=rule_id,
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=self._compute_confidence(rule_id, entropy),
                file_path=file_path,
                line_number=line_number,
                commit=commit or None,
                # "Secret" is the extracted secret value; "Match" is the full
                # matched line — we prefer the narrower Secret field
                match=secret or match,
                description=description,
                plugin=self.name,
                metadata={
                    "gitleaks_rule": rule_id,
                    "entropy": entropy,
                    "fingerprint": fingerprint,
                },
            )
        except Exception as exc:
            # The message is content-free: the item's position, the exception
            # type and the type names of known fields. Never a value from the
            # item (any field of a malformed item may hold the secret or
            # author data) and never the exception text (e.g. float() echoes
            # the offending value), which is also why the cause is not chained.
            raise _report_error(
                f"gitleaks report item at index {'?' if index is None else index} "
                f"could not be converted ({type(exc).__name__}: "
                f"{_describe_unconvertible(item)})"
            ) from None
