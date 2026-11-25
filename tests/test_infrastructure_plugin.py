"""Integration tests for the infrastructure plugin as a whole.

Tests exercise the plugin interface contract, configuration handling,
full-file scanning, and false positive regression.  All hostnames, IP
addresses, and cloud identifiers used here are synthetic.
"""

import tempfile
from pathlib import Path

from tests import binary_samples
from zeppelin.models import Category, ScanContext
from zeppelin.plugins.base import ScannerPlugin
from zeppelin.plugins.infrastructure import InfrastructurePlugin

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(tmp: str, files: dict[str, str]) -> ScanContext:
    """Write files to a temp directory and return a ScanContext for them.

    Args:
        tmp: Path to an existing temporary directory.
        files: Mapping of relative filename → text content.

    Returns:
        ScanContext with root set to ``tmp`` and files listing each written file.
    """
    root = Path(tmp)
    rel_paths: list[Path] = []
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        rel_paths.append(Path(name))
    return ScanContext(root=root, files=rel_paths)


# ---------------------------------------------------------------------------
# Plugin interface
# ---------------------------------------------------------------------------


class TestPluginInterface:
    """SPEC plugins-infrastructure/plugin-configuration"""

    def test_satisfies_protocol(self):
        """SPEC plugins-infrastructure/plugin-configuration: protocol compliance."""
        assert isinstance(InfrastructurePlugin(), ScannerPlugin)

    def test_name_and_version(self):
        """SPEC plugins-infrastructure/plugin-configuration: name and version."""
        plugin = InfrastructurePlugin()
        assert plugin.name == "infrastructure"
        assert plugin.version == "0.2.4"

    def test_categories(self):
        """SPEC plugins-infrastructure/plugin-configuration: protocol compliance — categories."""
        plugin = InfrastructurePlugin()
        assert plugin.categories == [Category.INFRASTRUCTURE]


# ---------------------------------------------------------------------------
# Plugin configuration
# ---------------------------------------------------------------------------


class TestPluginConfiguration:
    """SPEC plugins-infrastructure/plugin-configuration"""

    def test_default_config(self):
        """SPEC plugins-infrastructure/plugin-configuration: default config."""
        plugin = InfrastructurePlugin()
        plugin.configure({})  # should not raise

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"infra.tf": "cidr_block = '10.0.0.0/8'"})
            findings = plugin.scan(ctx)
        assert len(findings) >= 1

    def test_enabled_detectors_filter(self):
        """SPEC plugins-infrastructure/plugin-configuration: enabled_detectors restricts output."""
        plugin = InfrastructurePlugin()
        plugin.configure({"enabled_detectors": ["private-ip"]})

        with tempfile.TemporaryDirectory() as tmp:
            # File contains both a private IP and an ARN
            ctx = _make_context(
                tmp,
                {
                    "config.py": (
                        "host = '10.5.6.7'\nrole = 'arn:aws:iam::123456789012:role/TestRole'\n"
                    )
                },
            )
            findings = plugin.scan(ctx)

        rule_ids = {f.rule_id for f in findings}
        assert "private-ip" in rule_ids
        assert "aws-arn" not in rule_ids

    def test_internal_domains_config(self):
        """SPEC plugins-infrastructure/plugin-configuration: internal_domains."""
        plugin = InfrastructurePlugin()
        plugin.configure({"internal_domains": ["*.infra.example-corp.com"]})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(
                tmp,
                {"hosts.yaml": "db_host: db01.infra.example-corp.com"},
            )
            findings = plugin.scan(ctx)

        assert any(f.rule_id == "internal-domain" for f in findings)


# ---------------------------------------------------------------------------
# Plugin scan
# ---------------------------------------------------------------------------


class TestPluginScan:
    """SPEC plugins-infrastructure/plugin-configuration"""

    def test_scan_with_infrastructure_findings(self):
        """SPEC plugins-infrastructure/plugin-configuration: findings have correct metadata."""
        plugin = InfrastructurePlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(
                tmp,
                {
                    "terraform/main.tf": (
                        'cidr_block = "10.20.30.0/24"\n'
                        'role_arn   = "arn:aws:iam::987654321098:role/DeployRole"\n'
                    )
                },
            )
            findings = plugin.scan(ctx)

        assert len(findings) >= 2
        for f in findings:
            assert f.category == Category.INFRASTRUCTURE
            assert f.plugin == "infrastructure"
            assert f.file_path != ""
            assert f.line_number is not None
            assert f.confidence > 0.0

    def test_binary_files_skipped(self):
        """SPEC plugins-infrastructure/plugin-configuration: binary files produce no findings."""
        plugin = InfrastructurePlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            bin_path = Path(tmp) / "data.bin"
            bin_path.write_bytes(binary_samples.png("hosts 10.1.2.3 192.168.5.5"))
            ctx = ScanContext(root=Path(tmp), files=[Path("data.bin")])
            findings = plugin.scan(ctx)

        assert findings == []

    def test_text_with_a_stray_nul_byte_is_scanned(self):
        """SPEC plugins-infrastructure/plugin-configuration: text with a stray NUL byte."""
        plugin = InfrastructurePlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "hosts.dat").write_bytes(b"\x00db01 10.1.2.3\n")
            ctx = ScanContext(root=Path(tmp), files=[Path("hosts.dat")])
            findings = plugin.scan(ctx)

        assert [(f.rule_id, f.match, f.line_number) for f in findings] == [
            ("private-ip", "10.1.2.3", 1)
        ]

    def test_oversized_files_skipped(self):
        """SPEC plugins-infrastructure/plugin-configuration: oversized files are skipped."""
        plugin = InfrastructurePlugin()
        plugin.configure({"max_file_size": 20})  # very small limit

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(
                tmp,
                # Content is well over 20 bytes
                {"config.txt": "host = '10.5.6.7'\n" * 10},
            )
            findings = plugin.scan(ctx)

        assert findings == []

    def test_empty_files_list(self):
        """SPEC plugins-infrastructure/plugin-configuration: empty file list."""
        plugin = InfrastructurePlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=Path(tmp), files=[])
            findings = plugin.scan(ctx)

        assert findings == []


# ---------------------------------------------------------------------------
# False positive regression
# ---------------------------------------------------------------------------


class TestFalsePositiveRegression:
    """SPEC plugins-infrastructure/false-positive-suppression"""

    # fmt: off
    COMMON_CODE_PATTERNS = "\n".join([
        # Loopback and bind-all
        'host = "127.0.0.1"',
        'bind_address = "0.0.0.0"',
        "port = 8080",
        # Large numbers that are not AWS account IDs
        "timeout = 300000000000",
        "timestamp = 1678901234567",
        'order_id = "987654321012"',
        # Reserved/example URLs
        'url = "https://example.com/test/api"',
        'url = "https://myapp.test/v1"',
        # RFC 5737 documentation ranges
        'ip = "192.0.2.1"',
        'cidr = "198.51.100.0/24"',
        # Developer URLs with env-keyword substrings (P1 false positive)
        'docs = "https://developer.mozilla.org/en-US/docs"',
        'docs = "https://testcontainers.org/quickstart"',
        'docs = "https://devcenter.heroku.com/articles"',
        'docs = "https://devops-handbook.example.com"',
        # Java/Python package-style references (P1 false positive)
        "import org.internal.utils.Helper",
        "from pkg.local import Settings",
        "node.internal.cleanup()",
        # Short hostnames that are code references
        'ref = "node.internal"',
        'ref = "pkg.local"',
        # Version-like IPs in Dockerfiles
        "FROM python:3.13.1",
        # Kubernetes docs reference (generic, not a real hostname)
        "# See https://kubernetes.io/docs/concepts/services-networking/",
    ])
    # fmt: on

    def test_common_code_patterns_no_findings(self):
        """SPEC plugins-infrastructure/false-positive-suppression: zero findings."""
        plugin = InfrastructurePlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"app.py": self.COMMON_CODE_PATTERNS})
            findings = plugin.scan(ctx)

        assert findings == [], (
            f"Expected zero findings but got: {[(f.rule_id, f.match) for f in findings]}"
        )
