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
import json
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, ClassVar

from zeppelin.models import Category, Finding, ScanContext, Severity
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
    version = "0.2.1"
    categories: ClassVar[list[Category]] = [Category.SECRET]
    supports_cache = False
    # Values printed in reports (see zeppelin.redaction): the gitleaks rule id,
    # the entropy number, and gitleaks' own fingerprint (path, rule and line —
    # it does not contain the secret).
    public_metadata_keys: ClassVar[frozenset[str]] = frozenset(
        {"entropy", "fingerprint", "gitleaks_rule"}
    )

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
        filtered = [f for f in findings if f.file_path in allowed]
        dropped = len(findings) - len(filtered)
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
        for index, item in enumerate(raw):
            finding = self._convert(item, root, index=index)
            if finding is None:
                continue
            if self._is_placeholder_value(finding.match):
                suppressed_count += 1
                logger.debug(
                    "Suppressed placeholder finding: rule=%s file=%s match=%r",
                    _log_safe(finding.rule_id),
                    _log_safe(finding.file_path),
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

    def _convert(
        self, item: dict[str, Any], root: Path, *, index: int | None = None
    ) -> Finding | None:
        """Convert a single gitleaks JSON result to a Finding.

        ``index`` is the item's position in the report, used only to identify
        an item that fails conversion in the warning.
        """
        try:
            # Every field is type-checked here: Finding does not check types,
            # and a wrong-typed value that got through would raise later
            # (e.g. a list Secret in the placeholder check) outside this
            # handler and lose every finding of the report, not just this one.
            rule_id = _typed_field(item, "RuleID", str, "unknown", nullable=False)
            file_path = _typed_field(item, "File", str, "", nullable=False)
            line_number = _typed_field(item, "StartLine", int, None)
            commit = _typed_field(item, "Commit", str, None)
            secret = _typed_field(item, "Secret", str, "")
            match = _typed_field(item, "Match", str, "")
            description = _typed_field(item, "Description", str, "")
            entropy = _typed_field(item, "Entropy", (int, float), 0.0, nullable=False)
            fingerprint = _typed_field(item, "Fingerprint", str, "")

            # gitleaks may return absolute paths; make them relative to root
            if file_path and Path(file_path).is_absolute():
                with contextlib.suppress(ValueError):
                    file_path = str(Path(file_path).relative_to(root))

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
                    "gitleaks_rule": rule_id if "RuleID" in item else "",
                    "entropy": entropy,
                    "fingerprint": fingerprint,
                },
            )
        except Exception as exc:
            # The warning is content-free: the item's position, the exception
            # type and the type names of known fields. Never a value from the
            # item (any field of a malformed item may hold the secret or
            # author data) and never the exception text (e.g. float() echoes
            # the offending value).
            logger.warning(
                "Skipped gitleaks report item at index %s that could not be converted (%s): %s",
                "?" if index is None else index,
                type(exc).__name__,
                _describe_unconvertible(item),
            )
            return None
