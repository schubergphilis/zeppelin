"""Gitleaks wrapper plugin for secret scanning.

Wraps the Gitleaks CLI tool (https://github.com/gitleaks/gitleaks) to detect
secrets in a repository. The plugin fails loud: if gitleaks cannot start
(binary absent) it raises ``PluginInitError``; if it started but could not
complete (timeout, error exit, unexpected subprocess error) it raises
``PluginExecutionError``. A configured secret scanner that did not actually
run must never be reported as a clean result — operators opt out explicitly
(``--disable-plugin gitleaks`` on the CLI, or the Settings screen in the TUI).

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
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, ClassVar, NamedTuple

from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.pathutil import escape_undecodable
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

    Anything that is not a regular file — a FIFO, socket or device, directly
    or behind a symlink — cannot be confirmed and is never opened for reading
    in a way that could block: the type is checked first, the open is
    non-blocking, and the type is checked again on the open descriptor.
    """
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return _Held()
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return _Held()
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
        os.close(fd)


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
# carry zero risk. Suppressing them before they enter the pipeline avoids
# noise that erodes user trust.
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

    Configuration (``[plugins.gitleaks]`` in ``.zeppelin.toml``):
        binary         Path to gitleaks binary (default: auto-detect via PATH)
        min_confidence Minimum confidence floor for all findings (default: 0.1).
                       Also accepts ``confidence`` for backward compatibility.
        extra_args     Additional CLI arguments passed to ``gitleaks detect``
        suppress_placeholder_values
                       List of placeholder strings to suppress (case-insensitive).
                       Findings whose matched value — after stripping surrounding
                       quotes and whitespace — matches any entry are dropped before
                       entering the pipeline. Replaces the built-in defaults when
                       set. Set to an empty list to disable suppression.
    """

    name = "gitleaks"
    version = "0.2.2"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False

    def __init__(self) -> None:
        self._binary: str = "gitleaks"
        self._min_confidence: float = 0.1
        self._extra_args: list[str] = []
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
        extra = config.get("extra_args", [])
        self._extra_args = list(extra) if isinstance(extra, (list, tuple)) else []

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
        binary = shutil.which(self._binary)
        if binary is None:
            raise PluginInitError(
                "gitleaks",
                "gitleaks binary not found in PATH; install gitleaks "
                f"(https://github.com/gitleaks/gitleaks), or {_DISABLE_HINT}",
            )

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
        """Invoke gitleaks detect, parse the JSON report, return findings."""
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "gitleaks-report.json"
            cmd = [
                binary,
                "detect",
                "--source",
                str(context.root),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
            ]
            if not context.scan_history:
                cmd.append("--no-git")
            cmd.extend(self._extra_args)

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise PluginExecutionError(
                    "gitleaks",
                    "gitleaks timed out after 300s; the secret scan did not "
                    f"complete. Raise the timeout via extra_args, or {_DISABLE_HINT}",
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
                raise PluginExecutionError(
                    "gitleaks",
                    f"gitleaks exited with code {result.returncode}: "
                    f"{result.stderr.strip()[:500]}",
                )

            if not report_path.exists():
                if result.returncode == 1:
                    # Exit 1 means gitleaks detected leaks but wrote no report
                    # file — the findings are lost. Fail loud rather than report
                    # a silently clean scan.
                    raise PluginExecutionError(
                        "gitleaks",
                        "gitleaks reported findings (exit code 1) but wrote no "
                        "report file; the detected secrets would be lost",
                    )
                # Exit 0 with no report: some gitleaks versions omit the report
                # when there are zero findings — a genuine clean result.
                return []

            findings = self._parse_report(report_path, context.root)
            return self._filter_excluded(findings, context)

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

    def _parse_report(self, report_path: Path, root: Path) -> list[Finding]:
        """Parse gitleaks JSON report and convert to Finding objects."""
        try:
            content = report_path.read_text()
            if not content.strip():
                return []
            raw = json.loads(content)
        except (OSError, json.JSONDecodeError):
            logger.warning("Failed to read gitleaks report from %s", report_path)
            return []

        # gitleaks writes "null" when no findings are found
        if not isinstance(raw, list):
            return []

        findings = []
        suppressed_count = 0
        for item in raw:
            finding = self._convert(item, root)
            if finding is None:
                continue
            if self._is_placeholder_value(finding.match):
                suppressed_count += 1
                logger.debug(
                    "Suppressed placeholder finding: rule=%s file=%s match=%r",
                    finding.rule_id,
                    finding.file_path,
                    finding.redacted_match(),
                )
                continue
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

    def _convert(self, item: dict[str, Any], root: Path) -> Finding | None:
        """Convert a single gitleaks JSON result to a Finding."""
        try:
            file_path = item.get("File", "")
            # gitleaks may return absolute paths; make them relative to root
            if file_path and Path(file_path).is_absolute():
                # A root whose name is not valid UTF-8 appears in the report
                # in its lossy spelling (see _report_spelling).
                for base in (root, Path(_report_spelling(str(root)))):
                    with contextlib.suppress(ValueError):
                        file_path = str(Path(file_path).relative_to(base))
                        break

            return Finding(
                rule_id=item.get("RuleID", "unknown"),
                category=Category.SECRET,
                severity=Severity.CRITICAL,
                confidence=self._compute_confidence(
                    item.get("RuleID", "unknown"),
                    item.get("Entropy", 0.0),
                ),
                file_path=file_path,
                line_number=item.get("StartLine"),
                commit=item.get("Commit") or None,
                # "Secret" is the extracted secret value; "Match" is the full
                # matched line — we prefer the narrower Secret field
                match=item.get("Secret") or item.get("Match", ""),
                description=item.get("Description", ""),
                plugin=self.name,
                metadata={
                    "gitleaks_rule": item.get("RuleID", ""),
                    "entropy": item.get("Entropy", 0.0),
                    "fingerprint": item.get("Fingerprint", ""),
                },
            )
        except Exception:
            logger.warning("Failed to convert gitleaks finding: %r", item)
            return None
