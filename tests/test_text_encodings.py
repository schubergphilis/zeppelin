"""Text that holds NUL bytes is read by every built-in content plugin.

A file saved as UTF-16 or UTF-32, or with a stray NUL byte, must give the
findings of the same text saved as plain UTF-8: same rules, same lines, same
matches. A real binary that holds the same text gives none.
"""

import codecs
from pathlib import Path

import pytest

from tests import binary_samples
from zeppelin.cache import CACHE_FILENAME
from zeppelin.config import ZeppelinConfig
from zeppelin.fileutil import BINARY, record_unread
from zeppelin.models import AllowSource, ScanContext, TLPLevel
from zeppelin.plugins.base import registry
from zeppelin.scanner import Scanner
from zeppelin.tui.dialogs import _read_source_context

TOKEN = "ghp_ABCDEFghijklmnop1234567890ABCDEF1234"
TOKEN_LINE = "GITHUB_TOKEN=ghp_ABCDEFghijklmnop1234567890ABCDEF1234"

# One realistic file per plugin: (file name, text with Windows line ends).
PLUGIN_FILES = {
    "secrets_regex": (
        "deploy.env",
        f"# deployment\r\n{TOKEN_LINE}\r\n",
    ),
    "regex_pii": (
        "export.txt",
        "Customer export\r\ncontact: jan@devries.nl\r\nbsn: 123456782\r\n",
    ),
    "infrastructure": (
        "hosts.txt",
        "# inventory\r\ndb01 10.1.2.3\r\n",
    ),
    "structured_pii": (
        "people.csv",
        "first_name,last_name\r\nAlice,Jansen\r\n",
    ),
    "credential_files": (
        ".pgpass",
        "# host:port:db:user:password\r\n10.1.2.3:5432:app:app_user:xK9#mP2$vL5nQ@7wR\r\n",
    ),
}

ENCODINGS = {
    "utf-16-le with mark": lambda text: codecs.BOM_UTF16_LE + text.encode("utf-16-le"),
    "utf-16-be with mark": lambda text: codecs.BOM_UTF16_BE + text.encode("utf-16-be"),
    "utf-16-le": lambda text: text.encode("utf-16-le"),
    "utf-16-be": lambda text: text.encode("utf-16-be"),
    "utf-32-le with mark": lambda text: codecs.BOM_UTF32_LE + text.encode("utf-32-le"),
    "utf-32-be with mark": lambda text: codecs.BOM_UTF32_BE + text.encode("utf-32-be"),
    "utf-8 with mark": lambda text: codecs.BOM_UTF8 + text.encode(),
    "trailing NUL": lambda text: text.encode() + b"\x00",
}


def _scan(plugin_name: str, root: Path, name: str, data: bytes) -> list[tuple]:
    """Findings of one plugin for one file, as comparable tuples."""
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_bytes(data)
    plugin = registry.get(plugin_name)
    plugin.configure({})
    findings = plugin.scan(ScanContext(root=root, files=[Path(name)]))
    return sorted((f.rule_id, f.line_number, f.match, len(f.match)) for f in findings)


@pytest.mark.parametrize("plugin_name", sorted(PLUGIN_FILES))
class TestEveryPluginReadsEncodedText:
    def test_plain_text_has_findings(self, tmp_path, plugin_name):
        name, text = PLUGIN_FILES[plugin_name]
        assert _scan(plugin_name, tmp_path, name, text.encode())

    @pytest.mark.parametrize("encoding", sorted(ENCODINGS))
    def test_same_findings_as_plain_text(self, tmp_path, plugin_name, encoding):
        name, text = PLUGIN_FILES[plugin_name]
        plain = _scan(plugin_name, tmp_path / "plain", name, text.encode())
        encoded = _scan(plugin_name, tmp_path / "encoded", name, ENCODINGS[encoding](text))
        assert encoded == plain

    def test_real_binary_with_the_text_inside_has_no_content_findings(self, tmp_path, plugin_name):
        name, text = PLUGIN_FILES[plugin_name]
        (tmp_path / name).write_bytes(binary_samples.png(text))
        plugin = registry.get(plugin_name)
        plugin.configure({})
        with record_unread() as noted:
            findings = plugin.scan(ScanContext(root=tmp_path, files=[Path(name)]))
        assert findings == []
        assert noted == {tmp_path / name: BINARY}


class TestLeadingNulBytes:
    """The reproduction of the reported problem: three bytes in front of a text file."""

    TEXT = f"{TOKEN_LINE}\ncontact=jan@devries.nl\nhost=10.1.2.3\n"
    PLUGINS = ("secrets_regex", "regex_pii", "infrastructure")

    def _result(self, root: Path, data: bytes):
        root.mkdir()
        (root / "settings.dat").write_bytes(data)
        config = ZeppelinConfig(plugins_enabled=list(self.PLUGINS))
        return Scanner(config, cache_mode="off").scan(root)

    def test_findings_are_those_of_the_plain_text(self, tmp_path):
        plain = self._result(tmp_path / "plain", self.TEXT.encode())
        hidden = self._result(tmp_path / "hidden", b"\x00\x01\x02" + self.TEXT.encode())

        def summary(result):
            return sorted((f.rule_id, f.line_number, f.plugin) for f in result.findings)

        assert plain.tlp_level == TLPLevel.RED
        assert {f.plugin for f in plain.findings} == set(self.PLUGINS)
        assert hidden.tlp_level == TLPLevel.RED
        assert summary(hidden) == summary(plain)
        assert hidden.files_not_read == []

    def test_utf16_that_starts_with_text_without_nul_bytes(self, tmp_path):
        """UTF-16 without a mark whose first 512 bytes hold no NUL byte is still decoded."""
        prose = "尊敬的用户您的密码已于三月十二日更改如有疑问请联系客服中心" * 12
        text = prose[:340] + "\r\n" + self.TEXT.replace("\n", "\r\n")
        data = text.encode("utf-16-le")
        assert 0 not in data[:512]
        plain = self._result(tmp_path / "plain", text.encode())
        wide = self._result(tmp_path / "wide", data)

        def summary(result):
            return sorted((f.rule_id, f.line_number, f.plugin) for f in result.findings)

        assert wide.tlp_level == TLPLevel.RED
        assert summary(wide) == summary(plain)
        assert wide.files_not_read == []

    def test_values_separated_by_nul_bytes_stay_apart(self, tmp_path):
        """A file read before: no NUL in its first 512 bytes, NUL-separated values after."""
        values = b"id\x00" + TOKEN.encode() + b"\x00name\x00123456782\x00"
        data = b"x = 1\n" * 100 + values
        spaced = data.replace(b"\x00", b" ")
        with_nuls = self._result(tmp_path / "nul", data)
        with_spaces = self._result(tmp_path / "space", spaced)

        def summary(result):
            return sorted((f.rule_id, f.line_number, f.match) for f in result.findings)

        assert {"github-pat", "bsn"} <= {f.rule_id for f in with_nuls.findings}
        assert summary(with_nuls) == summary(with_spaces)


class TestRereadsUseTheSameDecoding:
    """Rule: one decoding for every re-read."""

    TEXT = (
        "# settings\r\n"
        'contact = jan@devries.nl  # zeppelin: allow(email, reason="synthetic address")\r\n'
    )

    def test_inline_allow_comment_in_a_utf16_file(self, tmp_path):
        (tmp_path / "settings.ini").write_bytes(self.TEXT.encode("utf-16"))
        config = ZeppelinConfig(plugins_enabled=["regex_pii"])
        result = Scanner(config, cache_mode="off").scan(tmp_path)
        (finding,) = [f for f in result.findings if f.rule_id == "email"]
        assert finding.line_number == 2
        assert finding.allowed
        assert finding.allow_source == AllowSource.INLINE
        assert finding.allow_reason == "synthetic address"

    def test_source_view_of_a_utf16_file(self, tmp_path):
        (tmp_path / "settings.ini").write_bytes(self.TEXT.encode("utf-16-le"))
        lines = _read_source_context(tmp_path, "settings.ini", 2)
        assert (2, self.TEXT.splitlines()[1], True) in lines
        assert (1, "# settings", False) in lines

    def test_source_view_of_a_binary_file_does_not_fail(self, tmp_path):
        (tmp_path / "logo.png").write_bytes(binary_samples.png("first\nsecond"))
        assert _read_source_context(tmp_path, "logo.png", 1)


class TestCacheFromBeforeTheChange:
    """Scenario: cache of the previous format is rebuilt."""

    @pytest.mark.parametrize("version", [2, 3])
    def test_cache_of_an_older_format_is_not_replayed(self, tmp_path, version):
        import json

        from zeppelin.cache import compute_config_hash, compute_file_hash

        text = f"{TOKEN_LINE}\r\n"
        (tmp_path / "deploy.env").write_bytes(text.encode("utf-16"))
        old_entry = {
            "file_hash": compute_file_hash(tmp_path, Path("deploy.env")),
            "plugin_version": registry.get("secrets_regex").version,
            "config_hash": compute_config_hash({}),
            "findings": [],
        }
        (tmp_path / CACHE_FILENAME).write_text(
            json.dumps(
                {"version": version, "entries": {"deploy.env": {"secrets_regex": old_entry}}}
            )
        )

        config = ZeppelinConfig(plugins_enabled=["secrets_regex"])
        result = Scanner(config, cache_mode="auto").scan(tmp_path)

        assert result.tlp_level == TLPLevel.RED
        assert json.loads((tmp_path / CACHE_FILENAME).read_text())["version"] == 4
