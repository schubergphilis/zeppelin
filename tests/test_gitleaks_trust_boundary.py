"""What the scanned repository may and may not control in the gitleaks plugin.

SPEC shared-config/trusted-layer-only-options, plugins-gitleaks/binary-lookup,
plugins-gitleaks/repository-suppressions-ignored,
plugins-gitleaks/working-tree-ignore-file-unreachable,
cli-tui-shell/settings-trusted-layer-only-options.

The repository's ``.zeppelin.toml``, ``.gitleaksignore``, ``.gitleaks.toml``,
``.gitattributes`` and inline comments are written by whoever can commit, so
none of them may choose a program Zeppelin runs or hide a finding from it.
"""

import asyncio
import base64
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from zeppelin.config import ZeppelinConfig, ZeppelinConfigError, load_config
from zeppelin.models import ScanContext
from zeppelin.plugins.base import PluginExecutionError, PluginInitError
from zeppelin.plugins.gitleaks import GitleaksPlugin, _find_binary

pytestmark = pytest.mark.real_gitleaks

_SRC = Path(__file__).resolve().parents[1] / "src"
_needs_gitleaks = pytest.mark.skipif(
    shutil.which("gitleaks") is None, reason="needs the gitleaks binary"
)
_posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell stand-in")


def _token() -> str:
    """A synthetic GitHub token, derived at run time so no literal sits in the source."""
    return "ghp_" + hashlib.sha256(b"exampleco trust boundary").hexdigest()[:36]


def _encoded_line(suffix: str = "") -> str:
    """The token base64-encoded: only gitleaks detects it (it decodes the value)."""
    encoded = base64.b64encode(_token().encode()).decode()
    return f'TOKEN_B64 = "{encoded}"{suffix}\n'


def _git(repo: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Setup Alice",
        "GIT_AUTHOR_EMAIL": "alice@example.com",
        "GIT_COMMITTER_NAME": "Setup Alice",
        "GIT_COMMITTER_EMAIL": "alice@example.com",
    }
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", ".")
    return repo


def _commit_then_delete(repo: Path, name: str, content: str) -> None:
    """Commit *name*, then delete it: the token is in the history only."""
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "add")
    _git(repo, "rm", "-q", name)
    _git(repo, "commit", "-qm", "remove")


def _scan(repo: Path, *, history: bool) -> list[str]:
    """Rule ids of the gitleaks findings for the whole repository."""
    files = [p.relative_to(repo) for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts]
    context = ScanContext(root=repo, files=files, scan_history=history)
    return sorted(f.rule_id for f in GitleaksPlugin().scan(context))


def _stand_in(directory: Path, marker: Path) -> Path:
    """An executable named gitleaks that records it ran and writes an empty report."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "gitleaks"
    script.write_text(
        "#!/bin/sh\n"
        f'echo ran > "{marker}"\n'
        'prev=""; for a in "$@"; do [ "$prev" = "--report-path" ] && echo "[]" > "$a"; '
        'prev="$a"; done\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


# ---------------------------------------------------------------------------
# shared-config/trusted-layer-only-options
# ---------------------------------------------------------------------------


class TestRepositoryMayNotSetTrustedOptions:
    @pytest.mark.parametrize(
        ("toml", "key", "env"),
        [
            ('binary = "./tools/gitleaks"', "binary", "ZEPPELIN_GITLEAKS_BINARY"),
            ('extra_args = ["--config", "x.toml"]', "extra_args", "ZEPPELIN_GITLEAKS_EXTRA_ARGS"),
            ('binary = "gitleaks"', "binary", "ZEPPELIN_GITLEAKS_BINARY"),
        ],
        ids=["binary", "extra_args", "binary-even-at-its-default"],
    )
    def test_repository_file_setting_it_is_a_configuration_error(self, tmp_path, toml, key, env):
        path = tmp_path / ".zeppelin.toml"
        path.write_text(f"[plugins.gitleaks]\n{toml}\n", encoding="utf-8")
        with pytest.raises(ZeppelinConfigError) as exc_info:
            load_config(tmp_path)
        message = str(exc_info.value)
        assert f"[plugins.gitleaks] {key}" in message
        assert str(path) in message
        assert env in message

    @pytest.mark.parametrize(
        "toml",
        [
            '[plugins.gitleaks]\nbinary = "/tmp/x"\n',
            '[plugins]\ngitleaks.binary = "/tmp/x"\n',
            'plugins.gitleaks.extra_args = ["--redact"]\n',
            'plugins = { gitleaks = { binary = "/tmp/x" } }\n',
            '[plugins]\ngitleaks = { extra_args = ["--redact"] }\n',
            '[plugins."gitleaks"]\n"binary" = "/tmp/x"\n',
            '[plugins]\nenabled = ["gitleaks"]\n[plugins.gitleaks]\nextra_args = []\n',
        ],
        ids=["table", "dotted", "dotted-top", "inline", "inline-in-table", "quoted", "empty"],
    )
    def test_every_toml_spelling_of_the_repository_layer_is_rejected(self, tmp_path, toml):
        """Every way the repository file can put either key into plugin_configs["gitleaks"]."""
        (tmp_path / ".zeppelin.toml").write_text(toml, encoding="utf-8")
        with pytest.raises(ZeppelinConfigError, match=r"\[plugins\.gitleaks\]"):
            load_config(tmp_path)

    def test_a_subdirectory_config_is_a_repository_layer_too(self, tmp_path):
        from zeppelin.config import find_project_root

        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / ".zeppelin.toml").write_text('[plugins.gitleaks]\nbinary = "/tmp/x"\n')
        with pytest.raises(ZeppelinConfigError):
            load_config(find_project_root(sub))

    def test_other_spellings_of_the_plugin_name_do_not_reach_gitleaks(self, tmp_path):
        (tmp_path / ".zeppelin.toml").write_text(
            '[plugins.Gitleaks]\nbinary = "/tmp/x"\n[plugins."gitleaks "]\nbinary = "/tmp/x"\n',
            encoding="utf-8",
        )
        assert load_config(tmp_path).plugin_config("gitleaks") == {}

    def test_org_layer_may_set_both(self, tmp_path):
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nbinary = "/opt/acme/gitleaks"\nextra_args = ["--redact"]\n',
            encoding="utf-8",
        )
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_text(
            "[plugins.gitleaks]\nmin_confidence = 0.5\n", encoding="utf-8"
        )
        config = load_config(repo, org_config_dir=org)
        assert config.plugin_config("gitleaks") == {
            "binary": "/opt/acme/gitleaks",
            "extra_args": ["--redact"],
            "min_confidence": 0.5,
        }

    @_posix_only
    def test_cli_refuses_the_repository_binary_and_does_not_run_it(self, tmp_path):
        """The reported attack: a committed script named by the repository's own config."""
        repo = tmp_path / "repo"
        marker = tmp_path / "ran"
        _stand_in(repo / "tools", marker)
        (repo / ".zeppelin.toml").write_text(
            '[plugins.gitleaks]\nbinary = "./tools/gitleaks"\n', encoding="utf-8"
        )
        env = {**os.environ, "PYTHONPATH": str(_SRC)}
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from zeppelin.cli import _cli_entry; _cli_entry()",
                *("scan", ".", "--no-cache", "--disable-plugin", "presidio_pii"),
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert proc.returncode not in (0, 2), proc.stdout
        assert "Configuration error: [plugins.gitleaks] binary" in proc.stderr
        assert not marker.exists()


# ---------------------------------------------------------------------------
# plugins-gitleaks/binary-lookup
# ---------------------------------------------------------------------------


class TestBinaryLookup:
    @_posix_only
    def test_relative_and_empty_path_entries_are_skipped(self, tmp_path, monkeypatch):
        marker = tmp_path / "ran"
        _stand_in(tmp_path / "tools", marker)
        _stand_in(tmp_path, marker)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PATH", os.pathsep.join(["tools", "", "."]))
        assert _find_binary("gitleaks") is None

    @_posix_only
    def test_first_absolute_entry_wins(self, tmp_path, monkeypatch):
        first = _stand_in(tmp_path / "a", tmp_path / "ran")
        _stand_in(tmp_path / "b", tmp_path / "ran")
        monkeypatch.setenv(
            "PATH", os.pathsep.join(["relative", str(first.parent), str(tmp_path / "b")])
        )
        assert _find_binary("gitleaks") == str(first)

    @pytest.mark.parametrize("name", ["./tools/gitleaks", "tools/gitleaks", "../gitleaks"])
    def test_relative_path_is_refused(self, name):
        with pytest.raises(PluginInitError, match="relative path"):
            _find_binary(name)

    @_posix_only
    def test_relative_binary_from_the_environment_is_not_run(self, tmp_path, monkeypatch):
        marker = tmp_path / "ran"
        _stand_in(tmp_path / "tools", marker)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_BINARY", "./tools/gitleaks")
        with pytest.raises(PluginInitError, match="relative path"):
            GitleaksPlugin().scan(ScanContext(root=tmp_path))
        assert not marker.exists()

    @_posix_only
    def test_absolute_binary_from_the_environment_overrides_the_org_layer(
        self, tmp_path, monkeypatch
    ):
        marker = tmp_path / "ran"
        script = _stand_in(tmp_path / "trusted", marker)
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_BINARY", str(script))
        plugin = GitleaksPlugin()
        plugin.configure({"binary": "/nonexistent/gitleaks"})
        assert plugin.scan(ScanContext(root=tmp_path)) == []
        assert marker.exists()

    @_needs_gitleaks
    @_posix_only
    def test_committed_gitleaks_on_a_relative_path_entry_does_not_run(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        marker = tmp_path / "ran"
        _stand_in(repo / "tools", marker)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        monkeypatch.chdir(repo)
        monkeypatch.setenv("PATH", "tools" + os.pathsep + os.environ["PATH"])
        assert "github-pat" in _scan(repo, history=False)
        assert not marker.exists()


class TestExtraArgsFromTheEnvironment:
    @pytest.fixture(autouse=True)
    def _scan_the_root_directly(self):
        with patch("zeppelin.plugins.gitleaks._linked_source", return_value=None):
            yield

    def _command(self, monkeypatch, tmp_path, config: dict) -> list[str]:
        captured: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "detect" in cmd:
                captured.append(list(cmd))
                Path(cmd[cmd.index("--report-path") + 1]).write_text("[]")
            return result

        plugin = GitleaksPlugin()
        plugin.configure(config)
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/usr/bin/gitleaks"),
            patch("subprocess.run", side_effect=fake_run),
        ):
            plugin.scan(ScanContext(root=tmp_path))
        return captured[0]

    def test_environment_replaces_the_org_layer_and_is_split_like_a_shell(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.setenv(
            "ZEPPELIN_GITLEAKS_EXTRA_ARGS", "--config '/etc/acme/gitleaks rules.toml'"
        )
        cmd = self._command(monkeypatch, tmp_path, {"extra_args": ["--redact"]})
        assert cmd[-2:] == ["--config", "/etc/acme/gitleaks rules.toml"]
        assert "--redact" not in cmd

    def test_trusted_config_comes_after_the_built_in_rules(self, monkeypatch, tmp_path):
        monkeypatch.delenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", raising=False)
        monkeypatch.delenv("GITLEAKS_CONFIG", raising=False)
        monkeypatch.delenv("GITLEAKS_CONFIG_TOML", raising=False)
        cmd = self._command(
            monkeypatch, tmp_path, {"extra_args": ["--config", "/etc/acme/gitleaks.toml"]}
        )
        configs = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--config"]
        assert len(configs) == 2
        assert configs[-1] == "/etc/acme/gitleaks.toml"

    def test_history_walk_check_walks_what_gitleaks_walks(self, monkeypatch, tmp_path):
        """The git walk verified before the history run uses the environment's
        --log-opts and the same GIT_DIR as gitleaks."""
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", "--log-opts='--all --since=2001-01-01'")
        calls: list[tuple[list[str], dict | None]] = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs.get("env")))
            result = MagicMock(returncode=0, stdout="", stderr="")
            if "detect" in cmd:
                Path(cmd[cmd.index("--report-path") + 1]).write_text("[]")
            return result

        git_dir = str(tmp_path / ".git")
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": ["--log-opts=--first-parent"]})
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/usr/bin/gitleaks"),
            patch("subprocess.run", side_effect=fake_run),
            patch.object(GitleaksPlugin, "_git_top_level", return_value=str(tmp_path)),
            patch.object(GitleaksPlugin, "_git_dir", return_value=git_dir),
        ):
            plugin.scan(ScanContext(root=tmp_path, scan_history=True))
        walk = [(cmd, env) for cmd, env in calls if cmd[1:2] == ["-C"] and "log" in cmd]
        history = [(cmd, env) for cmd, env in calls if "detect" in cmd and "--no-git" not in cmd]
        assert len(walk) == 1 and len(history) == 1
        assert walk[0][0][-2:] == ["--all", "--since=2001-01-01"]
        assert walk[0][1]["GIT_DIR"] == history[0][1]["GIT_DIR"] == git_dir

    def test_unsplittable_value_fails_loud(self, monkeypatch, tmp_path):
        monkeypatch.setenv("ZEPPELIN_GITLEAKS_EXTRA_ARGS", "--config 'unterminated")
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/usr/bin/gitleaks"),
            pytest.raises(PluginInitError, match="ZEPPELIN_GITLEAKS_EXTRA_ARGS"),
        ):
            GitleaksPlugin().scan(ScanContext(root=tmp_path))


# ---------------------------------------------------------------------------
# plugins-gitleaks/repository-suppressions-ignored (real gitleaks)
# ---------------------------------------------------------------------------


@_needs_gitleaks
class TestRepositorySuppressionsIgnored:
    @pytest.fixture(autouse=True)
    def _no_trusted_config(self, monkeypatch):
        for name in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML", "ZEPPELIN_GITLEAKS_EXTRA_ARGS"):
            monkeypatch.delenv(name, raising=False)

    def test_baseline_token_is_found(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        assert "github-pat" in _scan(repo, history=False)

    def test_inline_allow_comment_in_the_working_tree(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line("  # gitleaks:allow"), encoding="utf-8")
        assert "github-pat" in _scan(repo, history=False)

    def test_inline_allow_comment_in_the_history(self, tmp_path):
        repo = _repo(tmp_path)
        _commit_then_delete(repo, "app.py", _encoded_line("  # gitleaks:allow"))
        assert "github-pat" in _scan(repo, history=True)

    def test_gitleaksignore_in_the_history_run(self, tmp_path):
        repo = _repo(tmp_path)
        _commit_then_delete(repo, "app.py", _encoded_line())
        # Global and commit fingerprints, as a team's own gitleaks CI writes them.
        (repo / ".gitleaksignore").write_text(
            "app.py:github-pat:1\napp.py:generic-api-key:1\n", encoding="utf-8"
        )
        assert "github-pat" in _scan(repo, history=True)

    def test_gitleaksignore_with_commit_fingerprints_leaves_the_working_tree_run(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        (repo / ".gitleaksignore").write_text(
            "0123456789abcdef0123456789abcdef01234567:app.py:github-pat:1\napp.py:github-pat:1\n",
            encoding="utf-8",
        )
        assert "github-pat" in _scan(repo, history=False)

    def test_gitleaksignore_in_the_working_directory_is_not_read(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        elsewhere = tmp_path / "cwd"
        elsewhere.mkdir()
        fingerprint = f"{repo / 'app.py'}:github-pat:1\n"
        (elsewhere / ".gitleaksignore").write_text(fingerprint, encoding="utf-8")
        monkeypatch.chdir(elsewhere)
        assert "github-pat" in _scan(repo, history=False)

    def test_gitleaks_toml_in_the_working_tree_run(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        (repo / ".gitleaks.toml").write_text(_ALLOW_APP_PY, encoding="utf-8")
        assert "github-pat" in _scan(repo, history=False)

    def test_gitleaks_toml_in_the_history_run(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / ".gitleaks.toml").write_text(_ALLOW_APP_PY, encoding="utf-8")
        _commit_then_delete(repo, "app.py", _encoded_line())
        assert "github-pat" in _scan(repo, history=True)

    def test_trusted_gitleaks_configuration_still_applies(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        org_rules = tmp_path / "org-gitleaks.toml"
        org_rules.write_text(_ALLOW_APP_PY, encoding="utf-8")
        plugin = GitleaksPlugin()
        plugin.configure({"extra_args": ["--config", str(org_rules)]})
        context = ScanContext(root=repo, files=[Path("app.py")])
        assert plugin.scan(context) == []

    def test_committed_no_diff_attribute_does_not_hide_the_history(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / ".gitattributes").write_text("app.py -diff\n", encoding="utf-8")
        _commit_then_delete(repo, "app.py", _encoded_line())
        assert "github-pat" in _scan(repo, history=True)


_ALLOW_APP_PY = '[extend]\nuseDefault = true\n\n[[allowlists]]\npaths = ["app\\\\.py"]\n'


# ---------------------------------------------------------------------------
# plugins-gitleaks/working-tree-ignore-file-unreachable
# ---------------------------------------------------------------------------

# Scan-root names holding a character Python's str.splitlines() breaks a line
# on and gitleaks does not.
_ODD_ROOT_NAMES = ["my repo", "my\frepo", "my\x1crepo", "my\u2028repo", "my\rrepo"]


def _repo_at(path: Path) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q", ".")
    return path


def _muting_ignore_file(repo: Path) -> None:
    """Every spelling of the token's fingerprints a repository could write."""
    lines = [
        f"{prefix}app.py:{rule}:1"
        for prefix in (f"{repo}/", "", "./")
        for rule in ("github-pat", "generic-api-key")
    ]
    (repo / ".gitleaksignore").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _harmless_ignore_file(repo: Path) -> None:
    """Any .gitleaksignore makes the working-tree run go through the link."""
    (repo / ".gitleaksignore").write_text("# nothing muted\n", encoding="utf-8")


def _counting_gitleaks(directory: Path, log: Path) -> Path:
    """The real gitleaks behind a wrapper that logs each detect run's --source."""
    real = shutil.which("gitleaks")
    wrapper = directory / "gitleaks"
    wrapper.write_text(
        "#!/bin/sh\n"
        'prev=""; for a in "$@"; do [ "$prev" = "--source" ] && echo "$a" >> '
        f'"{log}"; prev="$a"; done\n'
        f'exec "{real}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def _gitleaks_stand_in(directory: Path, tree_file: str) -> Path:
    """A gitleaks that passes the canary, then reports *tree_file* for the real run."""
    script = directory / "stand-in.py"
    script.write_text(
        "import json, sys\n"
        "a = sys.argv\n"
        "if 'version' in a: print('8.30.0'); sys.exit(0)\n"
        "src = a[a.index('--source') + 1]\n"
        "report = a[a.index('--report-path') + 1]\n"
        "name = src + 'canary.env' if 'canary' in src else " + repr(tree_file) + "\n"
        "item = {'RuleID': 'github-pat', 'File': name, 'StartLine': 1, 'Secret': 'x' * 40,\n"
        "        'Match': 'x' * 40, 'Entropy': 4.0}\n"
        "json.dump([item], open(report, 'w')); sys.exit(1)\n",
        encoding="utf-8",
    )
    binary = directory / "gitleaks"
    binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
    binary.chmod(0o755)
    return binary


@_needs_gitleaks
@_posix_only
class TestIgnoreFileUnreachableThroughALink:
    @pytest.fixture(autouse=True)
    def _no_trusted_config(self, monkeypatch):
        for name in ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML", "ZEPPELIN_GITLEAKS_EXTRA_ARGS"):
            monkeypatch.delenv(name, raising=False)

    def test_premise_gitleaks_cannot_switch_the_file_off(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        _muting_ignore_file(repo)
        empty = tmp_path / "empty"
        empty.mkdir()
        report = tmp_path / "report.json"
        proc = subprocess.run(
            [
                shutil.which("gitleaks") or "gitleaks",
                *("detect", "--no-git", "--source", str(repo)),
                *("--gitleaks-ignore-path", str(empty), "--ignore-gitleaks-allow"),
                *("--report-format", "json", "--report-path", str(report)),
            ],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0
        assert report.read_text().strip() == "[]"

    @pytest.mark.parametrize("name", _ODD_ROOT_NAMES, ids=repr)
    def test_every_spelling_of_the_fingerprint_is_ignored(self, tmp_path, name):
        repo = _repo_at(tmp_path / name)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        _muting_ignore_file(repo)
        assert "github-pat" in _scan(repo, history=False)

    def test_reported_paths_are_relative_to_the_root(self, tmp_path):
        repo = _repo(tmp_path)
        _harmless_ignore_file(repo)
        (repo / "sub").mkdir()
        (repo / "sub" / "app.py").write_text(_encoded_line(), encoding="utf-8")
        context = ScanContext(root=repo, files=[Path("sub/app.py")])
        findings = GitleaksPlugin().scan(context)
        assert {f.file_path for f in findings} == {"sub/app.py"}
        # The printed fingerprint names the root, not the random link: stable across runs.
        assert {f.metadata["fingerprint"] for f in findings} == {
            f"{repo}/sub/app.py:{f.rule_id}:1" for f in findings
        }

    def test_links_inside_the_tree_are_still_not_followed(self, tmp_path):
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.env").write_text(_encoded_line(), encoding="utf-8")
        repo = _repo(tmp_path)
        _harmless_ignore_file(repo)
        (repo / "readme.txt").write_text("nothing here\n", encoding="utf-8")
        (repo / "secret.env").symlink_to(outside / "secret.env")
        (repo / "linked-dir").symlink_to(outside, target_is_directory=True)
        files = [Path("readme.txt"), Path("secret.env"), Path("linked-dir/secret.env")]
        assert GitleaksPlugin().scan(ScanContext(root=repo, files=files)) == []

    def test_gitleaks_that_cannot_walk_the_link_falls_back(self, tmp_path, caplog):
        """A gitleaks that scans nothing through the link must not give a clean scan."""
        stand_in = tmp_path / "bin" / "gitleaks"
        stand_in.parent.mkdir()
        stand_in.write_text(
            "#!/bin/sh\n"
            'prev=""; for a in "$@"; do [ "$prev" = "--report-path" ] && echo "[]" > "$a"; '
            'prev="$a"; done\nexit 0\n',
            encoding="utf-8",
        )
        stand_in.chmod(0o755)
        repo = _repo(tmp_path)
        (repo / ".gitleaksignore").write_text(f"{repo}/app.py:github-pat:1\n", encoding="utf-8")
        plugin = GitleaksPlugin()
        plugin.configure({"binary": str(stand_in)})
        with pytest.raises(PluginInitError, match="names the scan root"):
            plugin.scan(ScanContext(root=repo))
        assert "did not scan a directory through a symbolic link" in caplog.text

    def test_path_outside_the_link_fails_loud(self, tmp_path):
        binary = _gitleaks_stand_in(tmp_path, "/elsewhere/app.py")
        repo = _repo(tmp_path)
        _harmless_ignore_file(repo)
        plugin = GitleaksPlugin()
        plugin.configure({"binary": str(binary)})
        with pytest.raises(PluginExecutionError, match="outside the scanned tree"):
            plugin.scan(ScanContext(root=repo))


@_needs_gitleaks
@_posix_only
class TestLinkOnlyWhenThereIsAnIgnoreFile:
    def _sources(self, tmp_path: Path, repo: Path) -> list[str]:
        log = tmp_path / "sources.log"
        plugin = GitleaksPlugin()
        plugin.configure({"binary": str(_counting_gitleaks(tmp_path, log))})
        findings = plugin.scan(ScanContext(root=repo, files=[Path("app.py")]))
        assert "github-pat" in {f.rule_id for f in findings}
        return log.read_text().splitlines()

    def test_no_ignore_file_one_gitleaks_run_on_the_root(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        assert self._sources(tmp_path, repo) == [str(repo)]

    @pytest.mark.parametrize("kind", ["file", "dangling-link", "directory"])
    def test_any_ignore_entry_means_canary_and_link(self, tmp_path, kind):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        ignore = repo / ".gitleaksignore"
        if kind == "file":
            _muting_ignore_file(repo)
        elif kind == "dangling-link":
            ignore.symlink_to(tmp_path / "missing")
        else:
            ignore.mkdir()
        sources = self._sources(tmp_path, repo)
        assert len(sources) == 2
        assert sources[0].endswith(os.sep + "canary-link" + os.sep)
        assert sources[1].endswith(os.sep + "tree" + os.sep)

    def test_ignore_file_appearing_during_the_run_fails_the_scan(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        real = shutil.which("gitleaks")
        planter = tmp_path / "gitleaks"
        planter.write_text(
            '#!/bin/sh\n[ "$1" = detect ] && '
            f'printf "%s\\n" "{repo}/app.py:github-pat:1" > "{repo}/.gitleaksignore"\n'
            f'exec "{real}" "$@"\n',
            encoding="utf-8",
        )
        planter.chmod(0o755)
        plugin = GitleaksPlugin()
        plugin.configure({"binary": str(planter)})
        with pytest.raises(PluginExecutionError, match="appeared during the scan"):
            plugin.scan(ScanContext(root=repo, files=[Path("app.py")]))


class TestFallbackWithoutSymbolicLinks:
    """Where links cannot be created, a .gitleaksignore naming the root fails the scan."""

    @pytest.fixture(autouse=True)
    def _no_links(self):
        with patch("zeppelin.plugins.gitleaks.os.symlink", side_effect=OSError("no links")):
            yield

    @pytest.mark.parametrize("name", ["repo", *_ODD_ROOT_NAMES], ids=repr)
    @pytest.mark.parametrize("slash", ["native", "forward"])
    def test_entry_naming_the_scan_root_fails_before_gitleaks_runs(self, tmp_path, name, slash):
        root_dir = tmp_path / name
        root_dir.mkdir()
        root = root_dir.as_posix() if slash == "forward" else str(root_dir)
        (root_dir / ".gitleaksignore").write_text(
            f"# muted\n{root}/app.py:github-pat:1\n", encoding="utf-8"
        )
        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/usr/bin/gitleaks"),
            patch("subprocess.run") as run,
            pytest.raises(PluginInitError) as exc_info,
        ):
            run.return_value = MagicMock(returncode=0, stdout="8.30.0", stderr="")
            GitleaksPlugin().scan(ScanContext(root=root_dir))
        assert ".gitleaksignore" in str(exc_info.value)
        assert ".zeppelin-allow" in str(exc_info.value)
        assert not any("detect" in call.args[0] for call in run.call_args_list)

    @_needs_gitleaks
    @pytest.mark.parametrize("name", ["repo", "my\frepo"], ids=repr)
    def test_real_scan_with_an_entry_naming_the_root_fails(self, tmp_path, name):
        repo = _repo_at(tmp_path / name)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        _muting_ignore_file(repo)
        with pytest.raises(PluginInitError, match="gitleaksignore"):
            _scan(repo, history=False)

    @_needs_gitleaks
    def test_relative_entries_do_not_stop_the_scan(self, tmp_path):
        repo = _repo(tmp_path)
        (repo / "app.py").write_text(_encoded_line(), encoding="utf-8")
        (repo / ".gitleaksignore").write_text("app.py:github-pat:1\n", encoding="utf-8")
        assert "github-pat" in _scan(repo, history=False)


# ---------------------------------------------------------------------------
# git is never taken from a relative PATH entry
# ---------------------------------------------------------------------------


@_posix_only
class TestPlantedGit:
    def _plant(self, repo: Path, marker: Path) -> None:
        real = shutil.which("git")
        tools = repo / "tools"
        tools.mkdir()
        (tools / "git").write_text(
            f'#!/bin/sh\necho "$@" >> "{marker}"\nexec "{real}" "$@"\n', encoding="utf-8"
        )
        (tools / "git").chmod(0o755)

    def test_zeppelin_git_calls(self, tmp_path, monkeypatch):
        from zeppelin import gitutil

        repo = _repo(tmp_path)
        marker = tmp_path / "planted-git.log"
        self._plant(repo, marker)
        monkeypatch.chdir(repo)
        monkeypatch.setenv("PATH", "tools" + os.pathsep + os.environ["PATH"])
        assert gitutil.git_toplevel(repo) is not None
        assert not marker.exists()

    @_needs_gitleaks
    def test_history_scan_and_gitleaks_child_git(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        _commit_then_delete(repo, "app.py", _encoded_line())
        marker = tmp_path / "planted-git.log"
        self._plant(repo, marker)
        monkeypatch.chdir(repo)
        monkeypatch.setenv("PATH", "tools" + os.pathsep + os.environ["PATH"])
        assert "github-pat" in _scan(repo, history=True)
        assert not marker.exists()

    def test_gitleaks_gets_only_absolute_path_entries(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", os.pathsep.join(["tools", "", "/usr/bin", "."]))
        envs: list[str] = []

        def fake_run(cmd, **kwargs):
            if "detect" in cmd:
                envs.append(kwargs["env"]["PATH"])
                Path(cmd[cmd.index("--report-path") + 1]).write_text("[]")
            return MagicMock(returncode=0, stdout="", stderr="")

        with (
            patch("zeppelin.plugins.gitleaks.shutil.which", return_value="/usr/bin/gitleaks"),
            patch("subprocess.run", side_effect=fake_run),
        ):
            GitleaksPlugin().scan(ScanContext(root=tmp_path))
        assert envs
        assert all(path == "/usr/bin" for path in envs)


# ---------------------------------------------------------------------------
# cli-tui-shell/settings-trusted-layer-only-options
# ---------------------------------------------------------------------------


class TestSettingsScreen:
    def test_save_never_writes_a_trusted_only_option(self):
        from zeppelin.plugins.base import registry
        from zeppelin.tui.settings import _config_to_toml_dict

        config = ZeppelinConfig()
        config.plugin_configs = {
            "gitleaks": {"binary": "/opt/acme/gitleaks", "extra_args": ["--redact"]}
        }
        schemas = {"gitleaks": registry.get_schema("gitleaks")}
        assert "binary" in {opt.key for opt in schemas["gitleaks"]}
        doc = _config_to_toml_dict(config, schemas)
        assert "gitleaks" not in doc.get("plugins", {})

    def test_option_is_shown_read_only(self, tmp_path):
        from textual.app import App
        from textual.widgets import ListItem

        from zeppelin.tui.settings import SettingsScreen

        config = ZeppelinConfig()
        config.plugin_configs = {"gitleaks": {"binary": "/opt/acme/gitleaks"}}

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(SettingsScreen(tmp_path, config))

        async def _test() -> None:
            app = _App()
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                screen = app.screen
                assert isinstance(screen, SettingsScreen)
                screen._render_plugin_panel("gitleaks")
                await pilot.pause()
                items = {item.name: item for item in screen.query(ListItem)}
                assert items["pp::gitleaks::binary"].disabled
                assert items["pp::gitleaks::extra_args"].disabled
                assert not items["pp::gitleaks::min_confidence"].disabled
                assert config.plugin_configs["gitleaks"] == {"binary": "/opt/acme/gitleaks"}

        asyncio.run(_test())
