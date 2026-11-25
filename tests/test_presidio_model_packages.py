"""Where presidio_pii gets its spaCy models from.

Bound to: openspec/specs/plugins-presidio-pii/spec.md
(installed-models-only, strict-init)

A model is hidden by making ``spacy.util.is_package`` answer False for it:
the plugin, Presidio's download check and ``spacy.load`` all ask that one
function, so nothing has to be uninstalled. Models other than the default are
small packages built in a temporary directory on ``sys.path``.

All names are synthetic.
"""

import asyncio
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from zeppelin.cache import CACHE_FILENAME, ScanCache, compute_config_hash, compute_file_hash
from zeppelin.cli import main
from zeppelin.config import load_config
from zeppelin.models import ScanContext
from zeppelin.plugins import presidio_pii
from zeppelin.plugins.presidio_pii import PresidioPiiPlugin
from zeppelin.scanner import PluginInitError

_NAMES = "Patient: Jan de Vries\nReviewed by Klaus Mueller on Tuesday\n"

_MISSING_DEFAULT_MODEL = (
    "spaCy model en_core_web_lg (language 'en') is not installed, and Zeppelin never "
    "downloads a model during a scan. Install it with "
    "`python -m spacy download en_core_web_lg`, or scan without person-name detection "
    "(CLI: --disable-plugin presidio_pii; TUI: Settings screen)"
)

# ---------------------------------------------------------------------------
# Process starts and network use, as the interpreter reports them
# ---------------------------------------------------------------------------

_WATCHED = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "socket.connect",
        "socket.getaddrinfo",
    }
)
_recording: list[tuple[str, tuple]] | None = None
_hook_installed = False


def _audit(event: str, args: tuple) -> None:
    if _recording is not None and event in _WATCHED:
        _recording.append((event, args))


@pytest.fixture
def side_effects():
    """Every process start and network event from here to the end of the test."""
    global _recording, _hook_installed
    if not _hook_installed:
        # An audit hook cannot be removed; it does nothing while not recording.
        sys.addaudithook(_audit)
        _hook_installed = True
    _recording = []
    try:
        yield _recording
    finally:
        _recording = None


def _started(side_effects: list[tuple[str, tuple]]) -> list[str]:
    """Names of the programs started through ``subprocess``."""
    return [Path(str(args[0])).name for event, args in side_effects if event == "subprocess.Popen"]


def _network(side_effects: list[tuple[str, tuple]]) -> list[tuple[str, tuple]]:
    return [entry for entry in side_effects if entry[0].startswith("socket.")]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def download_calls(monkeypatch):
    """Replace spaCy's downloader in every test of this file.

    A test that hides a model must never reach the real one, which installs a
    package into the environment the tests run in.
    """
    import spacy.cli

    calls: list[tuple] = []
    monkeypatch.setattr(spacy.cli, "download", lambda *args, **kwargs: calls.append(args))
    return calls


@pytest.fixture
def installed(monkeypatch):
    """Override what counts as an installed package: ``installed[name] = False``."""
    import spacy.util

    real = spacy.util.is_package
    answers: dict[str, bool] = {}
    monkeypatch.setattr(spacy.util, "is_package", lambda name: answers.get(name, real(name)))
    return answers


@pytest.fixture
def engine_builds(monkeypatch):
    """Record every NLP engine build instead of performing it."""
    builds: list[tuple] = []

    def _record(models):
        builds.append(models)
        raise AssertionError("the NLP engine must not be built")

    monkeypatch.setattr(presidio_pii, "_shared_nlp_engine", _record)
    return builds


@pytest.fixture
def cold_engine_cache():
    """Keep engines built from test packages out of the process-wide cache."""
    presidio_pii._shared_nlp_engine.cache_clear()
    yield
    presidio_pii._shared_nlp_engine.cache_clear()


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A directory on the import path, standing in for site-packages."""
    path = tmp_path / "site"
    path.mkdir()
    monkeypatch.syspath_prepend(str(path))
    known = set(sys.modules)
    yield path
    for name in set(sys.modules) - known:
        if name.endswith(("_core_news_lg", "_ent_wiki_sm")):
            del sys.modules[name]


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    (path / "notes.txt").write_text(_NAMES, encoding="utf-8")
    return path


_PACKAGE_INIT = """\
from spacy.util import load_model_from_init_py


def load(**overrides):
    return load_model_from_init_py(__file__, **overrides)
"""


def _build_model_package(site: Path, name: str, *, person: str | None = None) -> Path:
    """Install a spaCy model package ``name`` under ``site``; return its data directory.

    The pipeline is blank, or tags ``person`` as PERSON through an entity
    ruler. With its ``dist-info`` next to it the package is what
    ``spacy.util.is_package`` calls installed.
    """
    import spacy

    lang, _, rest = name.partition("_")
    nlp = spacy.blank(lang)
    nlp.meta["name"] = rest
    nlp.meta["version"] = "0.0.0"
    if person is not None:
        nlp.add_pipe("entity_ruler").add_patterns([{"label": "PERSON", "pattern": person}])
    package = site / name
    package.mkdir()
    data = package / f"{name}-0.0.0"
    nlp.to_disk(data)
    shutil.copy(data / "meta.json", package / "meta.json")
    (package / "__init__.py").write_text(_PACKAGE_INIT, encoding="utf-8")
    info = site / f"{name}-0.0.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: 0.0.0\n", encoding="utf-8"
    )
    return data


def _scan_plugin(repo: Path, **config) -> list:
    plugin = PresidioPiiPlugin()
    plugin.configure(config)
    return plugin.scan(ScanContext(root=repo, files=[Path("notes.txt")]))


# ---------------------------------------------------------------------------
# The helpers themselves
# ---------------------------------------------------------------------------


class TestSideEffectRecorder:
    """An empty record only means something if the recorder sees real events."""

    def test_records_a_process_start(self, side_effects):
        subprocess.run([sys.executable, "-c", "pass"], check=True)
        assert _started(side_effects) == [Path(sys.executable).name]

    def test_records_a_name_lookup(self, side_effects):
        socket.getaddrinfo("localhost", 80)
        assert [event for event, _ in _network(side_effects)] == ["socket.getaddrinfo"]

    def test_model_package_builder_makes_an_installed_package(self, site):
        import spacy.util

        assert spacy.util.is_package("nl_core_news_lg") is False
        _build_model_package(site, "nl_core_news_lg")
        assert spacy.util.is_package("nl_core_news_lg") is True


# ---------------------------------------------------------------------------
# installed-models-only: a missing model
# ---------------------------------------------------------------------------


class TestMissingModel:
    """A model that is not an installed package stops the scan; nothing is fetched."""

    def test_default_model_missing(self, repo, installed, download_calls, side_effects):
        """SPEC installed-models-only: default model missing.

        Real Presidio and spaCy: Presidio calls spaCy's downloader for a model
        that is not a package, so the plugin must not hand it one.
        """
        installed["en_core_web_lg"] = False

        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo)

        assert download_calls == []
        assert side_effects == []
        assert exc_info.value.plugin_name == "presidio_pii"
        assert str(exc_info.value) == _MISSING_DEFAULT_MODEL

    def test_no_engine_is_built(self, repo, installed, engine_builds):
        installed["en_core_web_lg"] = False

        with pytest.raises(PluginInitError):
            _scan_plugin(repo)

        assert engine_builds == []

    def test_configured_language_missing(self, repo, installed, download_calls, side_effects):
        """SPEC installed-models-only: a language set in configuration, model missing."""
        installed["en_core_web_lg"] = True
        installed["xx_ent_wiki_sm"] = False

        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["en", "xx"])

        assert download_calls == []
        assert side_effects == []
        message = str(exc_info.value)
        assert message.startswith("spaCy model xx_ent_wiki_sm (language 'xx') is not installed")
        assert "`python -m spacy download xx_ent_wiki_sm`" in message
        assert "en_core_web_lg" not in message

    def test_several_models_missing(self, repo, installed, engine_builds):
        """SPEC installed-models-only: several models missing — one error names them all."""
        installed.update(en_core_web_lg=True, nl_core_news_lg=False, de_core_news_lg=False)

        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["en", "nl", "de"])

        message = str(exc_info.value)
        assert message.startswith(
            "spaCy models nl_core_news_lg (language 'nl'), de_core_news_lg (language 'de') "
            "are not installed"
        )
        assert (
            "Install them with `python -m spacy download nl_core_news_lg` and "
            "`python -m spacy download de_core_news_lg`" in message
        )
        assert "--disable-plugin presidio_pii" in message
        assert "en_core_web_lg" not in message
        assert engine_builds == []

    def test_unknown_but_well_formed_code_is_a_missing_model(self, repo, installed, engine_builds):
        """Three-letter codes are language codes; without a package they are missing."""
        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["grc"])

        assert str(exc_info.value).startswith(
            "spaCy model grc_core_news_lg (language 'grc') is not installed"
        )
        assert engine_builds == []

    @pytest.mark.usefixtures("cold_engine_cache")
    def test_model_installed_after_a_failed_scan(self, repo, site, installed):
        """SPEC installed-models-only: the failure is not remembered by the process."""
        _build_model_package(site, "nl_core_news_lg", person="Jan de Vries")
        installed["nl_core_news_lg"] = False
        plugin = PresidioPiiPlugin()
        plugin.configure({"languages": ["nl"]})
        context = ScanContext(root=repo, files=[Path("notes.txt")])

        with pytest.raises(PluginInitError):
            plugin.scan(context)

        del installed["nl_core_news_lg"]
        assert [finding.match for finding in plugin.scan(context)] == ["Jan de Vries"]


# ---------------------------------------------------------------------------
# installed-models-only: what a languages entry may be
# ---------------------------------------------------------------------------


class TestLanguageEntries:
    """An entry is a language code; nothing else is looked up or loaded."""

    @pytest.fixture
    def lookups(self, monkeypatch):
        import spacy.util

        seen: list[str] = []

        def _record(name):
            seen.append(name)
            return False

        monkeypatch.setattr(spacy.util, "is_package", _record)
        return seen

    @pytest.mark.parametrize(
        "entry",
        [
            "acme",
            "EN",
            "e",
            "en_core_web_lg",
            "blank:en",
            "../models/en",
            "/srv/models/en",
            "en/",
            "",
            " en",
            "en\n",
            "e1",
            "ën",
            7,
            None,
        ],
    )
    def test_entry_that_is_not_a_language_code(self, repo, entry, lookups, engine_builds):
        """SPEC installed-models-only: entry that is not a language code."""
        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["en", entry])

        message = str(exc_info.value)
        assert message.startswith(f"invalid entry {entry!r} in [plugins.presidio_pii] languages")
        assert "\n" not in message
        assert lookups == []
        assert engine_builds == []

    def test_empty_list(self, repo, lookups, engine_builds):
        """SPEC installed-models-only: empty languages list."""
        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=[])

        message = str(exc_info.value)
        assert message.startswith("[plugins.presidio_pii] languages is empty")
        assert "--disable-plugin presidio_pii" in message
        assert lookups == []
        assert engine_builds == []

    @pytest.mark.parametrize(
        "code, model",
        [
            ("en", "en_core_web_lg"),
            ("nl", "nl_core_news_lg"),
            ("de", "de_core_news_lg"),
            ("xx", "xx_ent_wiki_sm"),
            ("fr", "fr_core_news_lg"),
            ("grc", "grc_core_news_lg"),
        ],
    )
    def test_model_name_comes_from_the_code_alone(self, repo, code, model, lookups, engine_builds):
        with pytest.raises(PluginInitError):
            _scan_plugin(repo, languages=[code])

        assert lookups == [model]


# ---------------------------------------------------------------------------
# installed-models-only / strict-init: installed packages
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("cold_engine_cache")
class TestInstalledPackages:
    """Real spaCy packages on the import path, built small."""

    def test_installed_model_for_another_language_is_used(self, repo, site, download_calls):
        """SPEC installed-models-only: installed model for a non-default language is used."""
        _build_model_package(site, "nl_core_news_lg", person="Jan de Vries")

        findings = _scan_plugin(repo, languages=["nl"])

        assert [(finding.rule_id, finding.match) for finding in findings] == [
            ("person-name", "Jan de Vries")
        ]
        assert download_calls == []

    def test_installed_model_that_cannot_be_read(self, repo, site, download_calls):
        """SPEC strict-init: installed model cannot be loaded (OSError)."""
        data = _build_model_package(site, "nl_core_news_lg")
        (data / "config.cfg").unlink()

        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["nl"])

        message = str(exc_info.value)
        assert message.startswith(
            "spaCy model nl_core_news_lg is installed but could not be loaded: "
        )
        assert message.endswith(
            "Reinstall it with `python -m spacy download nl_core_news_lg --force-reinstall`"
        )
        assert "en_core_web_lg" not in message
        assert isinstance(exc_info.value.__cause__, OSError)
        assert download_calls == []

    def test_installed_model_whose_pipeline_cannot_be_built(self, repo, site, download_calls):
        """SPEC strict-init: unexpected init failure, with a real package."""
        data = _build_model_package(site, "nl_core_news_lg")
        (data / "config.cfg").write_text(
            '[nlp]\nlang = "nl"\npipeline = ["absent"]\n\n'
            '[components]\n\n[components.absent]\nfactory = "absent"\n',
            encoding="utf-8",
        )

        with pytest.raises(PluginInitError) as exc_info:
            _scan_plugin(repo, languages=["nl"])

        assert str(exc_info.value).startswith("Presidio NLP engine failed to initialize")
        assert download_calls == []


# ---------------------------------------------------------------------------
# Through the CLI
# ---------------------------------------------------------------------------

_OTHER_PLUGINS = (
    "gitleaks",
    "regex_pii",
    "secrets_regex",
    "credential_files",
    "infrastructure",
    "structured_pii",
)


def _disable(*names: str) -> list[str]:
    return [arg for name in names for arg in ("--disable-plugin", name)]


def _scan(target: Path | str, *args: str):
    return CliRunner().invoke(main, ["scan", str(target), "--non-interactive", *args])


def _error_line(result) -> str:
    """The one stderr line a fatal plugin error prints."""
    lines = [line for line in result.stderr.splitlines() if line.startswith("Error:")]
    assert len(lines) == 1, result.stderr
    return lines[0]


class TestCliMissingModel:
    """SPEC strict-init: missing model in a non-interactive scan."""

    def test_exit_255_empty_stdout_and_no_side_effects(
        self, repo, installed, download_calls, side_effects
    ):
        installed["en_core_web_lg"] = False

        result = _scan(repo, "--no-cache", "--format", "json", *_disable("gitleaks"))

        assert download_calls == []
        assert side_effects == []
        assert result.exit_code == 255
        assert result.stdout == ""
        assert _error_line(result) == (
            f"Error: plugin 'presidio_pii' failed: {_MISSING_DEFAULT_MODEL}"
        )
        assert "Traceback" not in result.stderr

    def test_with_every_default_plugin_enabled(
        self, repo, installed, download_calls, side_effects
    ):
        """gitleaks runs first and starts its own process; nothing else may."""
        installed["en_core_web_lg"] = False

        result = _scan(repo, "--no-cache", "--format", "json")

        assert download_calls == []
        assert _network(side_effects) == []
        assert set(_started(side_effects)) <= {"git", "gitleaks"}
        assert result.exit_code == 255
        assert result.stdout == ""
        assert "spaCy model en_core_web_lg" in _error_line(result)

    def test_language_set_by_the_repository(self, repo, installed, download_calls, side_effects):
        """SPEC installed-models-only: repository-set language whose model is missing."""
        (repo / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nlanguages = ["en", "xx"]\n', encoding="utf-8"
        )
        installed.update(en_core_web_lg=True, xx_ent_wiki_sm=False)

        result = _scan(repo, "--no-cache", "--format", "json", *_disable("gitleaks"))

        assert download_calls == []
        assert side_effects == []
        assert result.exit_code == 255
        assert result.stdout == ""
        line = _error_line(result)
        assert "spaCy model xx_ent_wiki_sm (language 'xx') is not installed" in line
        assert "`python -m spacy download xx_ent_wiki_sm`" in line

    def test_language_set_by_the_org_config(
        self, repo, tmp_path, installed, download_calls, side_effects
    ):
        """SPEC installed-models-only: org-config language whose model is missing."""
        org = tmp_path / "org"
        org.mkdir()
        (org / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nlanguages = ["en", "nl"]\n', encoding="utf-8"
        )
        installed.update(en_core_web_lg=True, nl_core_news_lg=False)

        result = _scan(repo, "--no-cache", "--org-config", str(org), *_disable("gitleaks"))

        assert download_calls == []
        assert side_effects == []
        assert result.exit_code == 255
        line = _error_line(result)
        assert "spaCy model nl_core_news_lg (language 'nl') is not installed" in line
        assert "`python -m spacy download nl_core_news_lg`" in line

    def test_disabling_the_plugin_is_the_way_out(self, repo, installed, download_calls):
        installed["en_core_web_lg"] = False

        result = _scan(repo, "--no-cache", *_disable("presidio_pii", "gitleaks"))

        assert result.exit_code in (0, 1, 2)
        assert "presidio_pii (disabled by --disable-plugin)" in result.stderr
        assert download_calls == []

    def test_failed_scan_writes_no_cache(self, repo, installed):
        installed["en_core_web_lg"] = False

        result = _scan(repo, *_disable("gitleaks"))

        assert result.exit_code == 255
        assert not (repo / CACHE_FILENAME).exists()


class TestCliScanCache:
    """SPEC installed-models-only, boundary "when the check runs"."""

    def _write_cache(self, repo: Path, version: str) -> None:
        cache = ScanCache()
        cache.store(
            "notes.txt",
            "presidio_pii",
            compute_file_hash(repo, Path("notes.txt")),
            version,
            compute_config_hash(load_config(repo).plugin_config("presidio_pii")),
            [],
        )
        cache.save(repo / CACHE_FILENAME)

    def test_results_cached_by_another_version_do_not_answer(self, repo, installed):
        """An entry stored under another plugin version is rescanned, so the check runs."""
        self._write_cache(repo, "0.3.2")
        installed["en_core_web_lg"] = False

        result = _scan(repo, *_disable(*_OTHER_PLUGINS))

        assert result.exit_code == 255
        assert "spaCy model en_core_web_lg" in _error_line(result)

    def test_scan_served_from_the_cache_does_not_invoke_the_plugin(self, repo, installed):
        self._write_cache(repo, PresidioPiiPlugin.version)
        installed["en_core_web_lg"] = False

        result = _scan(repo, *_disable(*_OTHER_PLUGINS))

        assert result.exit_code == 0, result.stderr


class TestCliPlantedModelDirectory:
    """SPEC installed-models-only: a model directory in the scanned repository."""

    @pytest.fixture
    def loads(self, monkeypatch):
        import spacy

        seen: list = []
        real = spacy.load

        def _record(name, **kwargs):
            seen.append(name)
            return real(name, **kwargs)

        monkeypatch.setattr(spacy, "load", _record)
        return seen

    def _plant(self, repo: Path, code: str) -> None:
        import spacy

        spacy.blank("en").to_disk(repo / f"{code}_core_news_lg")
        (repo / ".zeppelin.toml").write_text(
            f'[plugins.presidio_pii]\nlanguages = ["{code}"]\n', encoding="utf-8"
        )

    def test_directory_named_like_a_model_is_not_loaded(
        self, repo, monkeypatch, loads, download_calls
    ):
        """spaCy loads a directory of that name from the working directory if asked."""
        self._plant(repo, "acm")
        monkeypatch.chdir(repo)

        result = _scan(".", "--no-cache", *_disable("gitleaks"))

        assert result.exit_code == 255
        assert "spaCy model acm_core_news_lg (language 'acm') is not installed" in _error_line(
            result
        )
        assert loads == []
        assert download_calls == []

    def test_package_with_metadata_in_the_repository_is_not_installed(
        self, repo, monkeypatch, loads
    ):
        """A complete package in the repository is still not on the import path.

        With its ``dist-info`` the planted model would count as installed if
        the scan put the working directory or the scanned tree on ``sys.path``.
        """
        _build_model_package(repo, "fr_core_news_lg")
        (repo / ".zeppelin.toml").write_text(
            '[plugins.presidio_pii]\nlanguages = ["fr"]\n', encoding="utf-8"
        )
        monkeypatch.chdir(repo)

        result = _scan(".", "--no-cache", *_disable("gitleaks"))

        assert result.exit_code == 255
        assert "spaCy model fr_core_news_lg (language 'fr') is not installed" in _error_line(
            result
        )
        assert loads == []
        assert "fr_core_news_lg" not in sys.modules

    def test_four_letter_name_is_rejected_as_an_entry(self, repo, monkeypatch, loads):
        self._plant(repo, "acme")
        monkeypatch.chdir(repo)

        result = _scan(".", "--no-cache", *_disable("gitleaks"))

        assert result.exit_code == 255
        assert "invalid entry 'acme' in [plugins.presidio_pii] languages" in _error_line(result)
        assert loads == []


# ---------------------------------------------------------------------------
# Through the TUI
# ---------------------------------------------------------------------------


class TestTuiMissingModel:
    """SPEC strict-init: missing model in the interactive TUI."""

    def test_scan_shows_the_install_command_and_returns_to_the_menu(
        self, repo, installed, download_calls
    ):
        pytest.importorskip("textual")
        from zeppelin.tui.app import ZeppelinApp
        from zeppelin.tui.screens import MainMenuScreen

        installed["en_core_web_lg"] = False
        seen: dict = {}

        def _drive(app, *args, **kwargs):
            async def _session():
                async with app.run_test(headless=True, size=(140, 50)) as pilot:
                    await pilot.pause()
                    await pilot.press("1")
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    seen["screen"] = type(app.screen)
                    seen["notes"] = [(n.severity, n.message) for n in app._notifications]

            asyncio.run(_session())

        with patch.object(ZeppelinApp, "run", _drive):
            result = CliRunner().invoke(main, ["interactive", str(repo), *_disable("gitleaks")])

        assert download_calls == []
        assert result.exit_code == 0, result.output
        assert seen["screen"] is MainMenuScreen
        assert seen["notes"] == [
            ("error", f"Plugin 'presidio_pii' failed: {_MISSING_DEFAULT_MODEL}")
        ]
