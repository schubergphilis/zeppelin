"""Text from the scanned repository cannot act on the terminal that shows it.

A file name, a rule id, matched text, a configuration value: whoever can commit
to a repository chooses them. Printed as they are, an escape sequence in a file
name clears the screen and a newline starts a line of its own, such as a forged
``TLP: GREEN``. The rule under test: every such string is made terminal-safe
(``zeppelin.pathutil.terminal_safe``) before it reaches a text surface a person
reads, and the machine-readable formats keep the exact text, escaped by their
encoder.

The command-line tests run the real entry point in a subprocess and look at
the bytes it wrote. All values are synthetic.
"""

import asyncio
import io
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

import zeppelin
from zeppelin import cli
from zeppelin.models import (
    Category,
    Finding,
    PluginSkip,
    ScanResult,
    Severity,
    TLPLevel,
    TrustLevel,
)
from zeppelin.pathutil import escape_undecodable, terminal_safe

_SRC = Path(zeppelin.__file__).resolve().parents[1]

# The characters a terminal or log viewer acts on, listed here independently
# of the implementation.
_C0 = "".join(chr(code) for code in range(0x20))
_DEL = "\x7f"
_C1 = "".join(chr(code) for code in range(0x80, 0xA0))
_LINE_SEPARATORS = "\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
_BIDI = "\N{ARABIC LETTER MARK}\N{LEFT-TO-RIGHT MARK}\N{RIGHT-TO-LEFT MARK}" + "".join(
    chr(code) for code in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))
)
UNSAFE = _C0 + _DEL + _C1 + _LINE_SEPARATORS + _BIDI

ESC = "\x1b"
RLO = "\N{RIGHT-TO-LEFT OVERRIDE}"
MARKUP = "[bold red]B[/bold red] [/] [@click=app.bell]C[/] \\[x]"

# One string with a screen clear, a forged line, a C1 sequence, a bidi
# override and markup: nothing of it may act, all of it must stay readable.
HOSTILE = f"conf{ESC}[2J\nTLP: GREEN (forged)\x9b31m{RLO}gnp.exe {MARKUP}"
HOSTILE_SHOWN = f"conf\\x1b[2J\\nTLP: GREEN (forged)\\x9b31m\\u202egnp.exe {MARKUP}"

# The same for a single file name, which cannot hold a path separator.
HOSTILE_NAME = f"conf{ESC}[2J\nTLP: GREEN (forged)\x9b31m{RLO}gnp.exe [bold red]B"
HOSTILE_NAME_SHOWN = "conf\\x1b[2J\\nTLP: GREEN (forged)\\x9b31m\\u202egnp.exe [bold red]B"

_KEY_LINE = "AWS_ACCESS_KEY_ID=AKIAZ3MLJBWOFAKEKEY1\n"


def _spelled(char: str) -> str:
    """The documented escape of one unsafe character."""
    short = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
    if char in short:
        return short[char]
    return f"\\x{ord(char):02x}" if ord(char) < 0x100 else f"\\u{ord(char):04x}"


def _raw_controls(text: str) -> set[str]:
    return {char for char in text if char in UNSAFE}


def _assert_safe_lines(text: str) -> list[str]:
    """No line holds a raw control character; the newline that ends it is the only one."""
    lines = text.split("\n")
    for line in lines:
        assert not _raw_controls(line), f"raw control characters in {line!r}"
    return [line for line in lines if line]


def _finding(**kwargs) -> Finding:
    defaults = dict(
        rule_id="aws-access-key-id",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=0.95,
        file_path="config.env",
        line_number=1,
        match="AKIAZ3MLJBWOFAKEKEY1",
        plugin="secrets_regex",
        trust_level=TrustLevel.CONFIRMED,
    )
    return Finding(**{**defaults, **kwargs})


def _hostile_result() -> ScanResult:
    """A finding with a hostile value in every field a plugin, a rule file or the cache fills."""
    hostile = _finding(
        rule_id=f"rule-{HOSTILE}",
        file_path=f"dir/{HOSTILE_NAME}.env",
        match=f"{HOSTILE}-value",
        plugin=f"plugin-{HOSTILE}",
        description=f"description {HOSTILE}",
    )
    suppressed = _finding(
        rule_id=f"low-{HOSTILE}",
        file_path=f"low/{HOSTILE_NAME}.env",
        confidence=0.1,
        trust_level=None,
    )
    return ScanResult(
        tlp_level=TLPLevel.RED, findings=[hostile, _finding()], suppressed=[suppressed]
    )


# ---------------------------------------------------------------------------
# The helper
# ---------------------------------------------------------------------------


class TestTerminalSafe:
    @pytest.mark.parametrize("char", list(UNSAFE), ids=lambda char: f"U+{ord(char):04X}")
    def test_every_unsafe_character_is_spelled_out(self, char):
        shown = terminal_safe(f"a{char}b")
        assert shown == f"a{_spelled(char)}b"
        assert shown.isascii() and shown.isprintable()

    def test_escape_sequence_and_forged_line_become_one_readable_line(self):
        assert terminal_safe(f"conf{ESC}[2J\nTLP: GREEN (forged).env") == (
            "conf\\x1b[2J\\nTLP: GREEN (forged).env"
        )
        assert terminal_safe(HOSTILE) == HOSTILE_SHOWN

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "src/app/settings.py",
            "docs/caf\N{LATIN SMALL LETTER E WITH ACUTE}/notes.md",
            "\N{CJK UNIFIED IDEOGRAPH-65E5}\N{CJK UNIFIED IDEOGRAPH-672C}/readme.txt",
            # A family emoji: three emoji held together by zero-width joiners.
            "\N{WOMAN}\N{ZERO WIDTH JOINER}\N{WOMAN}\N{ZERO WIDTH JOINER}\N{GIRL}.png",
            "\N{WHITE HEAVY CHECK MARK}\N{VARIATION SELECTOR-16} done",
            "non\N{NO-BREAK SPACE}breaking",
            "data\\export.csv",
            "already\\x1b-escaped.txt",
            "[bold]not markup here[/bold]",
            "x" * 5000,
        ],
    )
    def test_ordinary_text_is_unchanged(self, text):
        assert terminal_safe(text) == text

    def test_superset_of_the_printable_spelling(self):
        raw = os.fsdecode(b"schl\xfcssel\n.jks") + "\ud800"
        assert escape_undecodable(raw) == "schl\\xfcssel\n.jks\\ud800"
        assert terminal_safe(raw) == "schl\\xfcssel\\n.jks\\ud800"
        terminal_safe(raw).encode("utf-8")  # strict

    def test_accepts_a_path(self):
        assert terminal_safe(Path("dir") / f"a{ESC}b") == os.path.join("dir", "a\\x1bb")

    def test_already_safe_text_is_not_escaped_twice(self):
        assert terminal_safe(terminal_safe(HOSTILE)) == terminal_safe(HOSTILE)


# ---------------------------------------------------------------------------
# The report renderers, with hostile rule ids and plugin text
# ---------------------------------------------------------------------------


class TestReportRenderers:
    def test_plain_report_is_one_line_per_finding(self, capsys):
        cli._output_plain(_hostile_result(), show_suppressed=True, verbose=True)
        lines = _assert_safe_lines(capsys.readouterr().out)
        assert len(lines) == 4  # two findings, one suppressed, the summary
        assert [line for line in lines if line.startswith("TLP:")] == [
            "TLP: RED \N{BOX DRAWINGS LIGHT VERTICAL} 2 active, 0 accepted, 1 suppressed"
        ]
        assert f"SECRET rule-{HOSTILE_SHOWN} dir/{HOSTILE_NAME_SHOWN}.env:1 CONFIRMED" in lines[0]
        assert lines[0].endswith(f"[plugin-{HOSTILE_SHOWN}]")
        assert (
            f"[suppressed] SECRET low-{HOSTILE_SHOWN} low/{HOSTILE_NAME_SHOWN}.env:1" in lines[2]
        )

    def test_rich_report_shows_markup_and_controls_as_text(self, monkeypatch):
        out = io.StringIO()
        monkeypatch.setattr(cli, "console", Console(file=out, width=600, force_terminal=False))
        cli._output_rich(_hostile_result(), show_suppressed=True, verbose=True)
        lines = _assert_safe_lines(out.getvalue())
        rows = [line for line in lines if "SECRET" in line and "CONFIRMED" in line]
        assert len(rows) == 2
        # Markup in a rule id, a file name or a plugin name is text, not style.
        assert f"rule-{HOSTILE_SHOWN}" in rows[0]
        assert f"dir/{HOSTILE_NAME_SHOWN}.env:1" in rows[0]
        assert f"plugin-{HOSTILE_SHOWN}" in rows[0]
        assert any(f"low-{HOSTILE_SHOWN}" in line for line in lines)
        assert sum(line.strip().startswith("TLP:") for line in lines) == 1

    def test_rich_report_does_not_style_from_a_rule_id(self, monkeypatch):
        out = io.StringIO()
        monkeypatch.setattr(cli, "console", Console(file=out, width=600, force_terminal=True))
        result = ScanResult(
            tlp_level=TLPLevel.RED, findings=[_finding(rule_id="rule[bold red]B[/bold red]")]
        )
        cli._output_rich(result, show_suppressed=False)
        assert "rule[bold red]B[/bold red]" in out.getvalue()

    def test_diff_banner_escapes_the_base_ref(self, capsys):
        result = ScanResult(tlp_level=TLPLevel.GREEN, scanned_file_count=0)
        cli._output_plain(result, show_suppressed=False, diff_base_ref=f"main{ESC}[2J\nTLP: RED")
        lines = _assert_safe_lines(capsys.readouterr().out)
        assert len(lines) == 2
        assert "since main\\x1b[2J\\nTLP: RED;" in lines[0]

    def test_json_keeps_the_exact_text(self, capsys):
        result = _hostile_result()
        cli._output_json(result, show_suppressed=True)
        raw = capsys.readouterr().out
        # The encoder escapes: nothing raw in the document either.
        _assert_safe_lines(raw)
        payload = json.loads(raw)
        first = payload["findings"][0]
        assert first["rule_id"] == f"rule-{HOSTILE}"
        assert first["file_path"] == f"dir/{HOSTILE_NAME}.env"
        assert first["plugin"] == f"plugin-{HOSTILE}"
        assert first["description"] == f"description {HOSTILE}"
        assert first["match_redacted"] == result.findings[0].redacted_match()
        assert f"rule-{HOSTILE}" in payload["counts_by_rule"]["active"]
        assert payload["suppressed"][0]["file_path"] == f"low/{HOSTILE_NAME}.env"

    def test_sarif_keeps_the_exact_text(self, capsys):
        cli._output_sarif(_hostile_result())
        raw = capsys.readouterr().out
        _assert_safe_lines(raw)
        run = json.loads(raw)["runs"][0]
        assert run["tool"]["driver"]["rules"][0]["id"] == f"rule-{HOSTILE}"
        first = run["results"][0]
        assert first["ruleId"] == f"rule-{HOSTILE}"
        assert first["message"]["text"] == f"description {HOSTILE}"
        location = first["locations"][0]["physicalLocation"]["artifactLocation"]
        assert location["uri"] == f"dir/{HOSTILE_NAME}.env"

    def test_result_json_keeps_the_exact_text(self, tmp_path):
        from zeppelin.result_json import build_result_json, write_result_json

        result = ScanResult(
            tlp_level=TLPLevel.GREEN,
            plugins_skipped=[PluginSkip(name=f"plugin-{HOSTILE}", reason="unknown")],
        )
        payload = build_result_json(
            result, scan_root=tmp_path, scan_mode="diff", base_ref=f"ref-{HOSTILE}"
        )
        out = io.StringIO()
        write_result_json(payload, out)
        _assert_safe_lines(out.getvalue())
        parsed = json.loads(out.getvalue())
        assert parsed["plugins_skipped"] == [{"name": f"plugin-{HOSTILE}", "reason": "unknown"}]
        assert parsed["base_ref"] == f"ref-{HOSTILE}"


# ---------------------------------------------------------------------------
# Logging and the crash report
# ---------------------------------------------------------------------------


class TestLogging:
    def _format(self, *args, exc_info=None) -> str:
        record = logging.LogRecord(
            "zeppelin.allowlist", logging.WARNING, __file__, 1, *args, exc_info=exc_info
        )
        return cli._TerminalSafeFormatter("%(name)s: %(message)s").format(record)

    def test_a_record_is_one_line(self):
        line = self._format("Failed to parse %s, skipping", (f"{HOSTILE}/.zeppelin-allow",))
        assert (
            line
            == f"zeppelin.allowlist: Failed to parse {HOSTILE_SHOWN}/.zeppelin-allow, skipping"
        )

    def test_a_message_built_before_logging_is_one_line_too(self):
        assert _assert_safe_lines(self._format(f"rule={HOSTILE}", ())) == [
            f"zeppelin.allowlist: rule={HOSTILE_SHOWN}"
        ]

    def test_a_traceback_keeps_each_message_on_one_line(self):
        try:
            try:
                raise KeyError(f"inner {HOSTILE}")
            except KeyError as inner:
                raise ValueError(f"outer {HOSTILE}") from inner
        except ValueError:
            text = self._format("Plugin %r failed during scan", ("x",), exc_info=sys.exc_info())
        lines = _assert_safe_lines(text)
        # Apart from the indented stack frames: the record, and per exception a
        # header and its message, with the link between the two exceptions.
        unindented = [line for line in lines if not line.startswith(" ")]
        assert len(unindented) == 6
        assert unindented[0] == "zeppelin.allowlist: Plugin 'x' failed during scan"
        assert unindented[1] == unindented[4] == "Traceback (most recent call last):"
        assert unindented[2].startswith("KeyError: ")
        assert unindented[3].startswith("The above exception was the direct cause")
        assert unindented[5] == f"ValueError: outer {HOSTILE_SHOWN}"


class TestCrashReport:
    def test_crash_file_holds_no_raw_control_characters(self, tmp_path, monkeypatch):
        from zeppelin.crash_handler import write_crash_file

        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        try:
            raise ValueError(f"cannot read {HOSTILE}")
        except ValueError as exc:
            path = write_crash_file(exc, "cli")
        lines = _assert_safe_lines(path.read_text(encoding="utf-8"))
        assert lines[-1] == f"ValueError: cannot read {HOSTILE_SHOWN}"
        assert not [line for line in lines if line.startswith("TLP:")]

    def test_traceback_fallback_holds_no_raw_control_characters(self, monkeypatch, capsys):
        from zeppelin import crash_handler

        def _unwritable(exc, context):
            raise OSError("no crash directory")

        monkeypatch.setattr(crash_handler, "write_crash_file", _unwritable)
        with pytest.raises(SystemExit):
            crash_handler.handle_crash(ValueError(f"cannot read {HOSTILE}"), context="cli")
        lines = _assert_safe_lines(capsys.readouterr().err)
        assert lines == [f"ValueError: cannot read {HOSTILE_SHOWN}"]


# ---------------------------------------------------------------------------
# The command line over a hostile tree
# ---------------------------------------------------------------------------


def _zeppelin(*args: str, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    env["COLUMNS"] = "250"  # keep the rich table from wrapping the file column
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(_SRC), env.get("PYTHONPATH")) if p)
    env.pop("FORCE_COLOR", None)
    return subprocess.run(
        [sys.executable, "-c", "from zeppelin.cli import _cli_entry; _cli_entry()", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=600,
        check=False,
    )


def _create(path: Path, content: str) -> None:
    try:
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        pytest.skip(f"the file system refuses the file name {path.name!r}: {exc}")


@pytest.fixture(scope="module")
def hostile_tree(tmp_path_factory) -> tuple[Path, dict[str, str]]:
    """A repository with one detectable file per unsafe character a file name can hold.

    Returns the repository and, per file name, the spelling a report must show.
    The tree also holds a symbolic link and an unparseable allow file under
    hostile names, and its configuration names a plugin that does not exist.
    """
    if os.name == "nt":
        pytest.skip("needs a file system that accepts control characters in file names")
    repo = tmp_path_factory.mktemp("hostile") / "repo"
    repo.mkdir()
    names: dict[str, str] = {}
    for char in UNSAFE:
        if char in "\x00/":
            continue
        name = f"k{ord(char):04x}{char}TLP: GREEN (forged).env"
        _create(repo / name, _KEY_LINE)
        names[name] = f"k{ord(char):04x}{_spelled(char)}TLP: GREEN (forged).env"
    _create(repo / f"{HOSTILE_NAME}.env", _KEY_LINE)
    names[f"{HOSTILE_NAME}.env"] = f"{HOSTILE_NAME_SHOWN}.env"
    # A directory and a file whose names read as a closing markup tag together.
    (repo / "closing[").mkdir()
    _create(repo / "closing[" / "]tag.env", _KEY_LINE)
    names["closing[/]tag.env"] = "closing[/]tag.env"

    os.symlink("readme.txt", repo / f"link{ESC}[2J\nTLP: GREEN (forged link)")
    (repo / "readme.txt").write_text("Nothing sensitive here.\n", encoding="utf-8")
    broken = repo / f"dir{ESC}[2J\nTLP: GREEN (forged directory)"
    broken.mkdir()
    (broken / ".zeppelin-allow").write_text("[[allow]\nbroken\n", encoding="utf-8")
    # json.dumps writes the escapes a TOML basic string reads back.
    plugin = json.dumps(f"plugin{ESC}[2J\nTLP: GREEN (forged plugin){RLO}")
    (repo / ".zeppelin.toml").write_text(
        f'[plugins]\nenabled = ["secrets_regex", {plugin}]\n', encoding="utf-8"
    )
    return repo, names


_FORGED_PLUGIN = "plugin\\x1b[2J\\nTLP: GREEN (forged plugin)\\u202e"
_FORGED_DIRECTORY = "dir\\x1b[2J\\nTLP: GREEN (forged directory)"
_FORGED_LINK = "link\\x1b[2J\\nTLP: GREEN (forged link)"


class TestCommandLine:
    def test_plain_report_and_verbose_log(self, hostile_tree):
        repo, names = hostile_tree
        proc = _zeppelin("scan", ".", "--non-interactive", "--no-cache", "-v", cwd=repo)
        assert proc.returncode == 2, proc.stderr.decode("utf-8", "replace")

        out = _assert_safe_lines(proc.stdout.decode("utf-8"))
        # One line per finding, the two lines about what the configuration
        # narrowed, and the summary: no file name started a line.
        assert len(out) == len(names) + 3
        assert out[-3] == "Scan narrowed by 1 setting of .zeppelin.toml: 6 plugins off"
        assert out[-2].startswith("  plugins.enabled: credential_files, gitleaks, ")
        assert [line for line in out if line.startswith("TLP:")] == [out[-1]]
        assert out[-1].startswith(f"TLP: RED \N{BOX DRAWINGS LIGHT VERTICAL} {len(names)} active")
        for shown in names.values():
            assert sum(f" {shown}:1 " in line for line in out) == 1, shown

        err = _assert_safe_lines(proc.stderr.decode("utf-8"))
        # Every line is a log record or a warning of Zeppelin's own.
        for line in err:
            assert re.match(r"(zeppelin\.[a-z_.]+: |Warning: )", line), line
        assert any(f"Skipping symbolic link: {_FORGED_LINK}" in line for line in err)
        assert any(
            line.startswith("zeppelin.allowlist: Failed to parse ")
            and f"{_FORGED_DIRECTORY}/.zeppelin-allow" in line
            for line in err
        )
        assert any(
            line.startswith("Warning: Failed to parse ")
            and f"{_FORGED_DIRECTORY}/.zeppelin-allow" in line
            for line in err
        )
        assert any(
            line.startswith("Warning: ")
            and f"{_FORGED_PLUGIN} (not found in the registry)" in line
            for line in err
        )

    def test_rich_report(self, hostile_tree):
        repo, names = hostile_tree
        proc = _zeppelin("scan", ".", "--no-cache", cwd=repo)
        assert proc.returncode == 2, proc.stderr.decode("utf-8", "replace")
        out = _assert_safe_lines(proc.stdout.decode("utf-8"))
        _assert_safe_lines(proc.stderr.decode("utf-8"))
        for shown in names.values():
            assert sum(f" {shown}:1 " in line for line in out) == 1, shown
        assert sum(line.strip().startswith("TLP:") for line in out) == 1

    def test_baseline_report(self, hostile_tree):
        repo, names = hostile_tree
        proc = _zeppelin("baseline", ".", "--dry-run", "--reason", "synthetic", cwd=repo)
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        out = _assert_safe_lines(proc.stdout.decode("utf-8"))
        _assert_safe_lines(proc.stderr.decode("utf-8"))
        assert len(out) == len(names) + 1
        for shown in names.values():
            assert sum(f"  {shown}:1  " in line for line in out) == 1, shown

    def test_clean_report(self, hostile_tree):
        repo, _names = hostile_tree
        proc = _zeppelin("clean", ".", "--dry-run", "--no-cache", cwd=repo)
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        out = _assert_safe_lines(proc.stdout.decode("utf-8"))
        _assert_safe_lines(proc.stderr.decode("utf-8"))
        assert f"  - {_FORGED_PLUGIN} \N{EM DASH} not found in the registry" in out
        assert any(
            line.startswith("  - ") and f"{_FORGED_DIRECTORY}/.zeppelin-allow \N{EM DASH} " in line
            for line in out
        )

    def test_clean_report_names_allow_entries(self, tmp_path):
        entry = (
            "[[allow]]\n"
            f"rule_id = {json.dumps(f'rule-{HOSTILE}')}\n"
            f"match = {json.dumps(f'match-{HOSTILE}')}\n"
            'reason = "synthetic"\n'
            f"path = {json.dumps(f'scope-{HOSTILE_NAME}/')}\n\n"
        )
        (tmp_path / ".zeppelin-allow").write_text(entry * 2, encoding="utf-8")
        (tmp_path / ".zeppelin.toml").write_text(
            '[plugins]\nenabled = ["secrets_regex"]\n', encoding="utf-8"
        )
        proc = _zeppelin("clean", ".", "--dry-run", "--no-cache", cwd=tmp_path)
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        out = _assert_safe_lines(proc.stdout.decode("utf-8"))
        # The duplicate and the entry that is kept, each on one line. The
        # match of an allow entry is asterisks only, so none of it is hostile.
        label = f"rule-{HOSTILE_SHOWN}  ****"
        scope = f"  path=scope-{HOSTILE_NAME_SHOWN}/  in .zeppelin-allow (entry "
        assert [line.split(label)[0] for line in out if label in line and scope in line] == [
            "  - ",
            "      kept: ",
        ]

    def test_configuration_error(self, tmp_path):
        value = json.dumps(f"bad{ESC}[2J\nTLP: GREEN (forged setting)")
        (tmp_path / ".zeppelin.toml").write_text(f"cache = {value}\n", encoding="utf-8")
        proc = _zeppelin("scan", ".", "--non-interactive", cwd=tmp_path)
        assert proc.returncode == 255
        assert proc.stdout == b""
        err = _assert_safe_lines(proc.stderr.decode("utf-8"))
        assert len(err) == 1
        assert err[0].startswith(
            "Configuration error: Invalid cache setting "
            "'bad\\x1b[2J\\nTLP: GREEN (forged setting)'"
        )

    def test_unresolvable_base_ref(self, tmp_path):
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, capture_output=True)
        ref = f"ref{ESC}[2J\nTLP: GREEN (forged ref)"
        proc = _zeppelin("scan", ".", "--non-interactive", "--changed-since", ref, cwd=tmp_path)
        assert proc.returncode == 255
        err = _assert_safe_lines(proc.stderr.decode("utf-8"))
        assert len(err) == 1
        assert "ref\\x1b[2J\\nTLP: GREEN (forged ref)" in err[0]

    def test_json_keeps_the_exact_file_names(self, hostile_tree):
        repo, names = hostile_tree
        proc = _zeppelin("scan", ".", "--format", "json", "--no-cache", cwd=repo)
        _assert_safe_lines(proc.stdout.decode("utf-8"))
        payload = json.loads(proc.stdout)
        assert sorted(f["file_path"] for f in payload["findings"]) == sorted(names)

    def test_sarif_keeps_the_exact_file_names(self, hostile_tree):
        repo, names = hostile_tree
        proc = _zeppelin("scan", ".", "--format", "sarif", "--no-cache", cwd=repo)
        _assert_safe_lines(proc.stdout.decode("utf-8"))
        results = json.loads(proc.stdout)["runs"][0]["results"]
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
        assert sorted(uris) == sorted(names)

    def test_result_json_keeps_the_exact_plugin_name(self, hostile_tree):
        repo, _names = hostile_tree
        proc = _zeppelin("scan", ".", "--format", "result-json", "--no-cache", cwd=repo)
        _assert_safe_lines(proc.stdout.decode("utf-8"))
        assert {
            "name": f"plugin{ESC}[2J\nTLP: GREEN (forged plugin){RLO}",
            "reason": "unknown",
        } in json.loads(proc.stdout)["plugins_skipped"]


# ---------------------------------------------------------------------------
# The terminal UI
# ---------------------------------------------------------------------------


def _run(coro):
    return asyncio.run(coro)


def _screen_text(app) -> str:
    """The characters the current screen writes to the terminal, row by row."""
    return "\n".join(strip.text for strip in app.screen._compositor.render_strips())


def _widget_text(app, selector: str) -> str:
    return str(app.screen.query_one(selector).render())


def _app(make_screen):
    from textual.app import App

    class _DriverApp(App):
        def on_mount(self) -> None:
            self.push_screen(make_screen())

    return _DriverApp()


# Wide and tall enough that nothing under test is wrapped or scrolled away.
_SIZE = (400, 80)


class TestTerminalUI:
    def test_results_table(self):
        from textual.widgets import DataTable

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import ResultsScreen

        result = ScanResult(
            tlp_level=TLPLevel.RED,
            findings=[
                _finding(
                    rule_id=f"rule-{HOSTILE}",
                    file_path=f"dir[/]{HOSTILE_NAME}.env",
                    match=f"{MARKUP}{ESC}",
                )
            ],
        )

        async def _test():
            app = _app(lambda: ResultsScreen(Path("/tmp"), ZeppelinConfig(), result))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                table = app.screen.query_one("#results-table", DataTable)
                assert str(table.get_cell("0", "rule")) == f"rule-{HOSTILE_SHOWN}"
                assert str(table.get_cell("0", "file")) == f"dir[/]{HOSTILE_NAME_SHOWN}.env:1"
                # The status bar names the file under the cursor, on one line.
                assert _widget_text(app, "#status-bar").split("\n")[1:] == [
                    f"dir[/]{HOSTILE_NAME_SHOWN}.env:1"
                ]
                # Revealed, the match is shown exactly, markup included.
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("0", "match")) == f"{MARKUP}\\x1b"
                assert not _raw_controls(_screen_text(app).replace("\n", ""))

        _run(_test())

    def test_inspector(self, tmp_path):
        from zeppelin.plugins.base import discover_plugins
        from zeppelin.tui.dialogs import FindingInspectorScreen

        discover_plugins()
        (tmp_path / "app.env").write_text(
            f"# {MARKUP}\nkey = a{ESC}[2Jb{RLO}c \\[/] [/]\n\tindented\n", encoding="utf-8"
        )
        finding = _finding(
            rule_id=f"rule-{HOSTILE}",
            file_path="app.env",
            line_number=2,
            match=f"match-{HOSTILE}",
            plugin="gitleaks",
            description=f"description {HOSTILE}",
            metadata={"gitleaks_rule": f"rule-{HOSTILE}", "fingerprint": f"print-{HOSTILE}"},
            allowed=True,
            allow_reason=f"reason {HOSTILE}",
        )

        async def _test():
            app = _app(lambda: FindingInspectorScreen(finding, tmp_path, 0))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))

                assert _widget_text(app, "#inspector-title") == (
                    f"Finding: rule-{HOSTILE_SHOWN} in app.env:2"
                )
                bodies = [str(w.render()) for w in app.screen.query(".inspector-section-body")]
                source, match, details, metadata, status = bodies
                assert source.split("\n") == [
                    f" 1  # {MARKUP}",
                    " 2  key = a\\x1b[2Jb\\u202ec \\[/] [/]",
                    " 3          indented",
                ]
                assert match == f"  match-{HOSTILE_SHOWN}"
                assert details.split("\n")[1] == f"  Rule ID:     rule-{HOSTILE_SHOWN}"
                assert details.split("\n")[-1] == f"  Description: description {HOSTILE_SHOWN}"
                assert len(details.split("\n")) == 7
                assert metadata.split("\n") == [
                    f"  gitleaks_rule: rule-{HOSTILE_SHOWN}",
                    f"  fingerprint: print-{HOSTILE_SHOWN}",
                ]
                assert status == f"  Allowed: reason {HOSTILE_SHOWN}"

        _run(_test())

    def test_allow_list_dialog(self, tmp_path):
        from textual.widgets import Label

        from zeppelin.tui.dialogs import FindingInspectorScreen

        # Short enough for the dialog not to truncate the summary.
        name = f"a{ESC}[2J\nTLP: GREEN{RLO}[bold red]B.env"
        shown = "a\\x1b[2J\\nTLP: GREEN\\u202e[bold red]B.env"
        finding = _finding(
            rule_id=f"rule{ESC}[2J\n[/]", file_path=name, match="AKIAZ3MLJBWOFAKEKEY1"
        )

        async def _test():
            app = _app(lambda: FindingInspectorScreen(finding, tmp_path, 0))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                await pilot.press("a")
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                assert _widget_text(app, "#allowlist-finding-summary") == (
                    f'  rule\\x1b[2J\\n[/] "********************" in {shown}:1'
                )
                scopes = [
                    str(label.render())
                    for label in app.screen.query_one("#allowlist-scope-list").query(Label)
                ]
                assert shown in scopes

        _run(_test())

    def test_allow_list_management(self, tmp_path):
        from textual.widgets import DataTable

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import AllowListManagementScreen

        nested = tmp_path / f"dir{ESC}[2J[bold red]B"
        try:
            nested.mkdir()
        except OSError as exc:
            pytest.skip(f"the file system refuses the directory name: {exc}")
        entry = (
            "[[allow]]\n"
            f"rule_id = {json.dumps(f'rule-{HOSTILE}')}\n"
            f"match = {json.dumps(f'{MARKUP}{ESC}')}\n"
            f"reason = {json.dumps(f'why {ESC}[2J [/]')}\n"
            f"path = {json.dumps(f'scope{ESC}[2J[/]/')}\n"
        )
        (nested / ".zeppelin-allow").write_text(entry, encoding="utf-8")
        result = ScanResult(tlp_level=TLPLevel.GREEN)

        async def _test():
            app = _app(lambda: AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                assert str(table.get_cell("entry-0", "rule")) == f"rule-{HOSTILE_SHOWN}"
                assert str(table.get_cell("entry-0", "reason")) == "why \\x1b[2J [/]"
                assert str(table.get_cell("entry-0", "scope")) == "scope\\x1b[2J[/]/"
                detail = _widget_text(app, "#allowmgmt-detail").split("\n")
                assert len(detail) == 2
                assert detail[0].startswith(f"Entry: rule-{HOSTILE_SHOWN} ")
                # Revealed, the match is shown exactly, markup included.
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("entry-0", "match")) == f"{MARKUP}\\x1b"
                # The delete confirmation quotes the entry and its file.
                await pilot.press("d")
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                body = _widget_text(app, "#delete-confirm-body").split("\n")
                assert len(body) == 5
                assert body[2].startswith(f"  rule-{HOSTILE_SHOWN} ")

        _run(_test())

    def test_allow_entry_that_is_a_closing_tag(self, tmp_path):
        """Every field of the entry is ``[/]``, which closes a tag that was never opened."""
        from textual.widgets import DataTable

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import AllowListManagementScreen

        (tmp_path / ".zeppelin-allow").write_text(
            '[[allow]]\nrule_id = "[/]"\nmatch = "[/]"\nreason = "[/]"\npath = "[/]"\n',
            encoding="utf-8",
        )
        result = ScanResult(tlp_level=TLPLevel.GREEN)

        async def _test():
            app = _app(lambda: AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                row = [str(cell) for cell in table.get_row("entry-0")]
                assert row[1:5] == ["[/]", "***", "[/]", "[/]"]
                # Rendered to the terminal as text, three times in the row alone.
                assert _screen_text(app).count("[/]") >= 3
                assert _widget_text(app, "#allowmgmt-detail").split("\n")[0] == (
                    'Entry: [/] "***" \N{EM DASH} reason: "[/]"  scope: [/]'
                )
                await pilot.press("m")
                await pilot.pause()
                assert str(table.get_cell("entry-0", "match")) == "[/]"
                await pilot.press("e")
                await pilot.pause()
                assert _widget_text(app, "#edit-reason-entry") == '  Entry: [/] "***"'
                assert _widget_text(app, "#edit-reason-current") == "  Current: [/]"
                await pilot.press("escape")
                await pilot.pause()
                await pilot.press("d")
                await pilot.pause()
                assert _widget_text(app, "#delete-confirm-body").split("\n")[2] == '  [/] "***"'

        _run(_test())

    def test_invalid_entry_with_a_hostile_key(self, tmp_path):
        """The reason an entry is invalid quotes a key of the file."""
        from textual.widgets import DataTable

        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import AllowListManagementScreen

        key = json.dumps(f"[/]{ESC}")
        (tmp_path / ".zeppelin-allow").write_text(
            f'[[allow]]\nrule_id = "email"\nmatch = "x"\nreason = "synthetic"\n{key} = "y"\n',
            encoding="utf-8",
        )
        result = ScanResult(tlp_level=TLPLevel.GREEN)

        async def _test():
            app = _app(lambda: AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                table = app.screen.query_one("#allowmgmt-table", DataTable)
                assert "INVALID" in str(table.get_cell("entry-0", "source"))
                detail = _widget_text(app, "#allowmgmt-detail").split("\n")
                assert len(detail) == 2
                # Shown once, as text: neither read as markup nor escaped for it.
                assert "  INVALID: has an unknown key '[/]\\x1b' (an entry takes " in detail[1]

        _run(_test())

    def test_edit_reason_dialog(self):
        from textual.widgets import Input

        from zeppelin.tui.dialogs import EditReasonDialog

        async def _test():
            app = _app(
                lambda: EditReasonDialog(
                    entry_summary=f"rule-{HOSTILE_SHOWN}", current_reason=f"why {ESC}[2J [/]"
                )
            )
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                assert _widget_text(app, "#edit-reason-current") == "  Current: why \\x1b[2J [/]"
                assert app.screen.query_one("#edit-reason-input", Input).value == (
                    "why \\x1b[2J [/]"
                )

        _run(_test())

    def test_settings_list_editor(self):
        from textual.widgets import Label

        from zeppelin.tui.settings import ListEditorModal

        items = [f"vendor{ESC}[2J/**", "[/]", MARKUP]

        async def _test():
            app = _app(lambda: ListEditorModal("Exclude paths", items))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                assert not _raw_controls(_screen_text(app).replace("\n", ""))
                shown = [
                    str(label.render())
                    for label in app.screen.query_one("#list-editor-items").query(Label)
                ]
                assert shown == ["vendor\\x1b[2J/**", "[/]", MARKUP]

        _run(_test())

    def test_settings_option_values(self, tmp_path):
        """Global and plugin option values come from ``.zeppelin.toml``."""
        from zeppelin.config import ZeppelinConfig
        from zeppelin.plugins.base import discover_plugins
        from zeppelin.tui.settings import SettingsScreen

        discover_plugins()
        values = ["[/]", f"a{ESC}[2J"]
        config = ZeppelinConfig()
        config.exclude_paths = list(values)
        config.plugin_configs["structured_pii"] = {"false_positive_hints": list(values)}

        async def _test():
            app = _app(lambda: SettingsScreen(tmp_path, config))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                text = _screen_text(app)
                assert not _raw_controls(text.replace("\n", ""))
                assert "  Exclude paths: [/], a\\x1b[2J" in text
                app.screen._render_plugin_panel("structured_pii")
                await pilot.pause()
                text = _screen_text(app)
                assert not _raw_controls(text.replace("\n", ""))
                assert "  false_positive_hints: [/], a\\x1b[2J" in text

        _run(_test())


# ---------------------------------------------------------------------------
# Edit fields: confirming without typing keeps the stored value
# ---------------------------------------------------------------------------

_STORED_REASONS = [f"reason with\ttab and {ESC}esc", "multi\nline"]


class TestUnchangedEditKeepsValue:
    def _allow_file(self, tmp_path: Path, reason: str) -> Path:
        allow_file = tmp_path / ".zeppelin-allow"
        allow_file.write_text(
            f'[[allow]]\nrule_id = "email"\nmatch = "x"\nreason = {json.dumps(reason)}\n',
            encoding="utf-8",
        )
        return allow_file

    def _edit_reason(self, tmp_path: Path, *keys: str) -> None:
        from zeppelin.config import ZeppelinConfig
        from zeppelin.tui.screens import AllowListManagementScreen

        result = ScanResult(tlp_level=TLPLevel.GREEN)

        async def _test():
            app = _app(lambda: AllowListManagementScreen(tmp_path, ZeppelinConfig(), result))
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                await pilot.press(*keys, "enter")
                await pilot.pause()

        _run(_test())

    @pytest.mark.parametrize("reason", _STORED_REASONS)
    def test_allow_entry_reason(self, tmp_path, reason):
        import tomllib

        allow_file = self._allow_file(tmp_path, reason)
        self._edit_reason(tmp_path)
        assert (
            tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"][0]["reason"] == reason
        )

    def test_added_whitespace_is_no_change(self, tmp_path):
        import tomllib

        reason = f"esc{ESC}here"
        allow_file = self._allow_file(tmp_path, reason)
        # A trailing space is stripped on save, so the reason is still the stored one.
        self._edit_reason(tmp_path, "end", "space")
        assert (
            tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"][0]["reason"] == reason
        )

    def test_changed_reason_is_saved_as_typed(self, tmp_path):
        import tomllib

        allow_file = self._allow_file(tmp_path, f"old{ESC}esc")
        self._edit_reason(tmp_path, "end", "!")
        # The field showed the escape as text, and the text is what was edited.
        assert tomllib.loads(allow_file.read_text(encoding="utf-8"))["allow"][0]["reason"] == (
            "old\\x1besc!"
        )

    def test_settings_list_item(self):
        from zeppelin.tui.settings import ListEditorModal

        items = [f"vendor{ESC}[2J/**", "docs/**"]
        results: list[list[str] | None] = []

        async def _test():
            from textual.app import App

            class _DriverApp(App):
                def on_mount(self) -> None:
                    self.push_screen(ListEditorModal("Exclude paths", items), results.append)

            app = _DriverApp()
            async with app.run_test(headless=True, size=_SIZE) as pilot:
                await pilot.pause()
                await pilot.press("e")
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()
                await pilot.press("enter")
                await pilot.pause()

        _run(_test())
        assert results == [items]

    def test_settings_string_option(self):
        from types import SimpleNamespace

        from zeppelin.tui.settings import SettingsScreen

        def _submit(original: str, shown: str) -> list[str]:
            accepted: list[str] = []
            screen = SimpleNamespace(
                _inline_edit_type="str",
                _inline_edit_callback=accepted.append,
                _inline_edit_original=original,
                _inline_edit_default=None,
                _remove_inline_edit=lambda: None,
            )
            event = SimpleNamespace(input=SimpleNamespace(id="inline-edit-input", value=shown))
            SettingsScreen.on_input_submitted(screen, event)
            return accepted

        original = f"value{ESC}[2J"
        assert _submit(original, "value\\x1b[2J") == [original]
        assert _submit(original, " value\\x1b[2J ") == [original]
        assert _submit(original, "value\\x1b[2J!") == ["value\\x1b[2J!"]
