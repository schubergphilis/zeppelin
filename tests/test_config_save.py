"""Tests for ``zeppelin.config.save_repo_config``, without Textual."""

import os
import subprocess
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

from zeppelin.config import (
    ZeppelinConfigError,
    load_config,
    save_repo_config,
)
from zeppelin.plugins.base import discover_plugins, registry

pytest.importorskip("tomli_w")

_ORG = """\
exclude_paths = ["org-vendor/**"]
false_positive_hints = ["exampleco"]

[thresholds]
low = 0.5

[plugins.infrastructure]
flag_common_defaults = true

[plugins.presidio_pii]
technical_terms = ["orgterm"]
"""


def _schemas() -> dict:
    discover_plugins()
    return {name: registry.get_schema(name) for name in sorted(registry.available)}


def _layers(tmp_path: Path, repo_toml: str, org_toml: str | None = _ORG) -> tuple[Path, Path]:
    org = tmp_path / "org"
    org.mkdir()
    if org_toml is not None:
        (org / ".zeppelin.toml").write_text(org_toml, encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".zeppelin.toml").write_text(repo_toml, encoding="utf-8")
    return repo, org


def _read(repo: Path) -> dict:
    with open(repo / ".zeppelin.toml", "rb") as fh:
        return tomllib.load(fh)


class TestSaveRepoConfig:
    def test_unchanged_save_writes_no_org_value(self, tmp_path):
        repo, org = _layers(tmp_path, 'exclude_paths = ["build/**"]\n')
        config = load_config(repo, org_config_dir=org)

        saved = save_repo_config(repo, config, _schemas(), org_config_dir=org)

        assert saved.path == repo / ".zeppelin.toml"
        assert saved.has_org
        assert (saved.removed, saved.added_inherited, saved.uncleared) == ([], [], [])
        assert _read(repo) == {"exclude_paths": ["build/**"]}

    def test_round_trip_gives_the_same_effective_config(self, tmp_path):
        repo, org = _layers(
            tmp_path,
            "[plugins.structured_pii]\npii_dataset_threshold = 5\n[tui]\nhide_low_trust = true\n",
        )
        config = load_config(repo, org_config_dir=org)
        config.thresholds.low = 0.45
        config.plugin_configs["structured_pii"]["name_confidence"] = 0.6

        save_repo_config(repo, config, _schemas(), org_config_dir=org)

        assert load_config(repo, org_config_dir=org) == config
        before = (repo / ".zeppelin.toml").read_bytes()
        save_repo_config(
            repo, load_config(repo, org_config_dir=org), _schemas(), org_config_dir=org
        )
        assert (repo / ".zeppelin.toml").read_bytes() == before

    def test_reports_removed_override_without_org_layer(self, tmp_path):
        repo, _ = _layers(tmp_path, "[thresholds]\nlow = 0.3\n", org_toml=None)
        config = load_config(repo)
        config.thresholds.low = 0.4

        saved = save_repo_config(repo, config, _schemas())

        assert saved.removed == ["thresholds.low"]
        assert not saved.has_org
        assert "thresholds" not in _read(repo)

    def test_creates_a_missing_file(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        config = load_config(repo)
        config.scan_history = True

        save_repo_config(repo, config, _schemas())

        assert _read(repo) == {"scan_history": True}

    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(b"not = [valid\n", id="invalid-toml"),
            pytest.param(b"exclude_paths = ['\xff']\n", id="invalid-utf8"),
            # tomllib raises RecursionError, outside TOMLDecodeError.
            pytest.param(b"x = " + b"[" * 5000 + b"]" * 5000 + b"\n", id="nested-5000-deep"),
        ],
    )
    def test_unreadable_file_is_refused_with_the_loader_error(self, tmp_path, content):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_bytes(content)
        config = load_config(tmp_path)
        with pytest.raises(ZeppelinConfigError) as loaded:
            load_config(repo)

        with pytest.raises(ZeppelinConfigError) as saved:
            save_repo_config(repo, config, _schemas())

        assert str(saved.value) == f"{loaded.value}. Fix the file, then save again."
        assert (repo / ".zeppelin.toml").read_bytes() == content
        assert [p.name for p in repo.iterdir()] == [".zeppelin.toml"]

    def test_invalid_org_config_is_refused(self, tmp_path):
        repo, org = _layers(tmp_path, 'exclude_paths = ["build/**"]\n')
        config = load_config(repo, org_config_dir=org)
        (org / ".zeppelin.toml").write_text("scan_history = 'yes'\n", encoding="utf-8")

        with pytest.raises(ZeppelinConfigError):
            save_repo_config(repo, config, _schemas(), org_config_dir=org)

        assert _read(repo) == {"exclude_paths": ["build/**"]}


class TestSaveFailsWithoutTouchingTheFile:
    """A save that fails at any step leaves the existing file and directory as they were."""

    _ORIGINAL = (
        b"# hand-written comment\n"
        b'exclude_paths = ["build/**"]\n\n'
        b"[plugins.structured_pii]\npii_dataset_threshold = 5\n\n"
        b"[zz_custom]\nkeep = 'me'\n"
    )

    def _repo(self, tmp_path: Path):
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".zeppelin.toml").write_bytes(self._ORIGINAL)
        config = load_config(repo)
        config.scan_history = True
        return repo, config

    def _assert_untouched(self, repo: Path) -> None:
        assert (repo / ".zeppelin.toml").read_bytes() == self._ORIGINAL
        assert [p.name for p in repo.iterdir()] == [".zeppelin.toml"]

    def test_value_toml_cannot_represent(self, tmp_path):
        repo, config = self._repo(tmp_path)
        config.plugin_configs["structured_pii"]["pii_dataset_threshold"] = {1, 2}

        with pytest.raises(TypeError):
            save_repo_config(repo, config, _schemas())
        self._assert_untouched(repo)

    @pytest.mark.parametrize("step", ["os.fsync", "shutil.copymode", "os.replace"])
    def test_failure_after_the_temporary_file_was_written(self, tmp_path, step):
        repo, config = self._repo(tmp_path)
        module, name = step.split(".")

        with (
            patch(f"zeppelin.config.{module}.{name}", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            save_repo_config(repo, config, _schemas())
        self._assert_untouched(repo)

    def test_failure_while_writing_the_temporary_file(self, tmp_path):
        repo, config = self._repo(tmp_path)
        real_open = open

        class _Broken:
            def __init__(self, f):
                self._f = f

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._f.close()

            def write(self, data):
                self._f.write(data[: len(data) // 2])
                raise OSError("no space left on device")

        def _open(file, mode="r", *args, **kwargs):
            f = real_open(file, mode, *args, **kwargs)
            return _Broken(f) if mode == "xb" else f

        with (
            patch("builtins.open", _open),
            pytest.raises(OSError, match="no space left"),
        ):
            save_repo_config(repo, config, _schemas())
        self._assert_untouched(repo)

    def test_success_keeps_unmanaged_content_but_not_comments(self, tmp_path):
        """What a successful save keeps of a hand-written file."""
        repo, config = self._repo(tmp_path)

        save_repo_config(repo, config, _schemas())

        text = (repo / ".zeppelin.toml").read_text(encoding="utf-8")
        assert "hand-written comment" not in text
        assert list(_read(repo)) == ["exclude_paths", "scan_history", "plugins", "zz_custom"]
        assert _read(repo)["zz_custom"] == {"keep": "me"}
        assert os.stat(repo / ".zeppelin.toml").st_nlink == 1


def test_saving_does_not_import_textual(tmp_path):
    """The save path lives in config.py and works without the TUI framework."""
    repo = tmp_path / "repo"
    repo.mkdir()
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from zeppelin.config import load_config, save_repo_config\n"
        f"repo = Path({str(repo)!r})\n"
        "config = load_config(repo)\n"
        "config.scan_history = True\n"
        "save_repo_config(repo, config, {})\n"
        "assert 'textual' not in sys.modules, 'textual was imported'\n"
    )
    src = Path(__file__).resolve().parent.parent / "src"
    env = {**os.environ, "PYTHONPATH": str(src)}
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False
    )
    assert result.returncode == 0, result.stderr
    assert _read(repo) == {"scan_history": True}


class TestRepoTechnicalTerms:
    """The repository's own technical terms are tracked apart from the effective list."""

    _REPO = '[plugins.presidio_pii]\ntechnical_terms = ["orgterm", "repoterm"]\n'

    def test_load_records_repo_entries_including_org_duplicates(self, tmp_path):
        repo, org = _layers(tmp_path, self._REPO)

        config = load_config(repo, org_config_dir=org)

        assert config.repo_list_entries == {
            ("presidio_pii", "technical_terms"): ["orgterm", "repoterm"]
        }
        terms = config.plugin_configs["presidio_pii"]["technical_terms"]
        assert terms[-2:] == ["orgterm", "repoterm"]
        assert len(terms) > 2

    def test_no_repo_file_records_no_entries(self, tmp_path):
        config = load_config(tmp_path)
        assert config.repo_list_entries == {("presidio_pii", "technical_terms"): []}

    def test_save_writes_the_tracked_entries_not_the_merged_list(self, tmp_path):
        repo, org = _layers(tmp_path, self._REPO)
        config = load_config(repo, org_config_dir=org)
        config.repo_list_entries[("presidio_pii", "technical_terms")] = [
            "repoterm",
            "orgterm",
            "new",
        ]
        config.plugin_configs["presidio_pii"]["technical_terms"].append("new")

        saved = save_repo_config(
            repo,
            config,
            _schemas(),
            org_config_dir=org,
            original=load_config(repo, org_config_dir=org),
        )

        assert _read(repo) == {
            "plugins": {"presidio_pii": {"technical_terms": ["repoterm", "orgterm", "new"]}}
        }
        assert saved.added_inherited == []
        assert load_config(repo, org_config_dir=org).plugin_configs == config.plugin_configs

    def test_inherited_term_added_to_repo_entries_is_reported_not_written(self, tmp_path):
        repo, org = _layers(tmp_path, "")
        original = load_config(repo, org_config_dir=org)
        config = load_config(repo, org_config_dir=org)
        config.repo_list_entries[("presidio_pii", "technical_terms")] = ["orgterm", "new"]
        config.plugin_configs["presidio_pii"]["technical_terms"].append("new")

        saved = save_repo_config(repo, config, _schemas(), org_config_dir=org, original=original)

        assert _read(repo) == {"plugins": {"presidio_pii": {"technical_terms": ["new"]}}}
        assert saved.added_inherited == ["presidio_pii.technical_terms: orgterm"]


class TestReviewFollowUps:
    def test_none_option_value_is_left_out_under_an_org_value(self, tmp_path):
        """A ``None`` default cannot be written; the key is left out and the org value applies."""
        from zeppelin.plugins.base import ConfigOption

        repo, org = _layers(
            tmp_path, "[tui]\nhide_low_trust = true\n", "[plugins.acme_plugin]\ncount = 5\n"
        )
        config = load_config(repo, org_config_dir=org)
        config.plugin_configs["acme_plugin"]["count"] = None
        schemas = {
            "acme_plugin": [ConfigOption(key="count", type="int", default=None, description="")]
        }

        save_repo_config(repo, config, schemas, org_config_dir=org)
        save_repo_config(repo, config, schemas, org_config_dir=org)

        assert _read(repo) == {"tui": {"hide_low_trust": True}}
        assert load_config(repo, org_config_dir=org).plugin_config("acme_plugin") == {"count": 5}

    def test_term_appended_to_the_merged_list_is_written(self, tmp_path):
        """An effective technical term in no layer is the caller's addition and is not lost."""
        config = load_config(tmp_path)
        config.plugin_configs["presidio_pii"]["technical_terms"].append("libterm")

        save_repo_config(tmp_path, config, _schemas())

        assert _read(tmp_path) == {"plugins": {"presidio_pii": {"technical_terms": ["libterm"]}}}
        reloaded = load_config(tmp_path)
        assert reloaded.plugin_configs == config.plugin_configs

    def test_result_has_the_repo_entries_a_reload_records(self, tmp_path):
        repo, org = _layers(tmp_path, "")
        original = load_config(repo, org_config_dir=org)
        config = load_config(repo, org_config_dir=org)
        config.repo_list_entries[("presidio_pii", "technical_terms")] = ["orgterm"]

        saved = save_repo_config(repo, config, _schemas(), org_config_dir=org, original=original)

        assert saved.added_inherited == ["presidio_pii.technical_terms: orgterm"]
        assert saved.repo_list_entries == load_config(repo, org_config_dir=org).repo_list_entries

    def test_reports_a_value_that_now_overrides_the_org(self, tmp_path):
        repo, org = _layers(tmp_path, "")
        config = load_config(repo, org_config_dir=org)
        config.thresholds.low = 0.4

        saved = save_repo_config(repo, config, _schemas(), org_config_dir=org)
        again = save_repo_config(
            repo, load_config(repo, org_config_dir=org), _schemas(), org_config_dir=org
        )

        changed = load_config(repo, org_config_dir=org)
        changed.thresholds.low = 0.45
        changed_again = save_repo_config(repo, changed, _schemas(), org_config_dir=org)

        assert saved.org_overrides == ["thresholds.low = 0.4 (org: 0.5)"]
        assert again.org_overrides == []
        assert changed_again.org_overrides == []

    def test_no_org_layer_reports_no_org_override(self, tmp_path):
        repo, _ = _layers(tmp_path, "", org_toml=None)
        config = load_config(repo)
        config.thresholds.low = 0.3

        assert save_repo_config(repo, config, _schemas()).org_overrides == []


_RLIMIT_SAVE = """
import os, resource, signal, sys
from pathlib import Path
from zeppelin.config import load_config, save_repo_config
repo = Path(sys.argv[1])
config = load_config(repo)
config.thresholds.low = 0.25
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (20, 20))
try:
    save_repo_config(repo, config, {})
except OSError as exc:
    print(exc.errno)
"""


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_FSIZE behaviour is Linux-specific")
def test_failed_in_place_write_of_a_hard_linked_file_restores_it(tmp_path):
    """A hard-linked file is written in place; a write failing part-way restores the old bytes."""
    import errno

    repo = tmp_path / "repo"
    repo.mkdir()
    old = (
        b"# hand written\n[thresholds]\nlow = 0.3\n[tui]\nhide_low_trust = true\n"
        + b"# pad\n" * 300
    )
    (repo / ".zeppelin.toml").write_bytes(old)
    os.link(repo / ".zeppelin.toml", tmp_path / "other-name.toml")
    src = Path(__file__).resolve().parent.parent / "src"

    result = subprocess.run(
        [sys.executable, "-c", _RLIMIT_SAVE, str(repo)],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(src)},
        check=False,
    )

    assert result.stdout.strip() == str(errno.EFBIG), result.stderr
    assert (repo / ".zeppelin.toml").read_bytes() == old
    assert (tmp_path / "other-name.toml").read_bytes() == old
    assert [p.name for p in repo.iterdir()] == [".zeppelin.toml"]
