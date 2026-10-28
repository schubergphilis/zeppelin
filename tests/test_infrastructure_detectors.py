"""Unit tests for each detector in the infrastructure plugin.

Tests exercise detection logic by scanning synthetic text through the full
plugin scan path, using ``enabled_detectors`` to isolate each detector.
All IP addresses, hostnames, ARNs, and identifiers are synthetic and do not
correspond to any real infrastructure.
"""

import tempfile
from pathlib import Path

import pytest

from zeppelin.models import Finding, ScanContext
from zeppelin.plugins.infrastructure import InfrastructurePlugin

# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _scan_text(
    text: str,
    *,
    enabled_detectors: list[str] | None = None,
    internal_domains: list[str] | None = None,
    flag_common_defaults: bool = False,
    flag_well_known_dns: bool = False,
) -> list[Finding]:
    """Write text to a temp file and scan with the infrastructure plugin.

    ``enabled_detectors`` restricts which detectors are active so tests can
    isolate a single detector at a time.  ``internal_domains``,
    ``flag_common_defaults``, and ``flag_well_known_dns`` map directly to
    plugin config keys.
    """
    plugin = InfrastructurePlugin()
    cfg: dict = {}
    if enabled_detectors is not None:
        cfg["enabled_detectors"] = enabled_detectors
    if internal_domains is not None:
        cfg["internal_domains"] = internal_domains
    if flag_common_defaults:
        cfg["flag_common_defaults"] = True
    if flag_well_known_dns:
        cfg["flag_well_known_dns"] = True
    plugin.configure(cfg)

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "test.txt"
        p.write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path("test.txt")])
        return plugin.scan(ctx)


def _rule_ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------------------
# Private IP
# ---------------------------------------------------------------------------


class TestPrivateIp:
    """SPEC plugins-infrastructure/private-ip-detection"""

    def test_10_range_detected(self):
        """SPEC plugins-infrastructure/private-ip-detection: RFC 1918 10.x address detected."""
        findings = _scan_text("host = '10.1.2.3'", enabled_detectors=["private-ip"])
        assert len(findings) == 1
        assert findings[0].rule_id == "private-ip"
        assert findings[0].confidence == pytest.approx(0.95)

    def test_172_16_range_detected(self):
        """SPEC plugins-infrastructure/private-ip-detection: 172.16-31.x boundary."""
        findings = _scan_text("gateway = '172.16.0.5'", enabled_detectors=["private-ip"])
        assert any(f.rule_id == "private-ip" for f in findings)

    def test_172_31_range_detected(self):
        """SPEC plugins-infrastructure/private-ip-detection: 172.16-31.x boundary."""
        findings = _scan_text("addr = '172.31.255.255'", enabled_detectors=["private-ip"])
        assert any(f.rule_id == "private-ip" for f in findings)

    def test_172_32_not_detected(self):
        """SPEC plugins-infrastructure/private-ip-detection: 172.16-31.x boundary."""
        # 172.32.0.1 is NOT in the RFC 1918 172.16.0.0/12 range
        findings = _scan_text("addr = '172.32.0.1'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    def test_192_168_detected(self):
        """SPEC plugins-infrastructure/private-ip-detection: RFC 1918 10.x address detected."""
        findings = _scan_text("ip = '192.168.10.50'", enabled_detectors=["private-ip"])
        assert any(f.rule_id == "private-ip" for f in findings)

    def test_loopback_excluded(self):
        """SPEC plugins-infrastructure/private-ip-detection: excluded ranges — loopback."""
        findings = _scan_text("bind = '127.0.0.1'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    def test_link_local_excluded(self):
        """SPEC plugins-infrastructure/private-ip-detection: excluded ranges — link-local."""
        findings = _scan_text("addr = '169.254.1.1'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    @pytest.mark.parametrize("ip", ["192.0.2.1", "198.51.100.1", "203.0.113.1"])
    def test_rfc5737_excluded(self, ip: str):
        """SPEC plugins-infrastructure/private-ip-detection: excluded ranges — RFC 5737."""
        findings = _scan_text(f"ip = '{ip}'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    def test_broadcast_excluded(self):
        """SPEC plugins-infrastructure/private-ip-detection: excluded ranges — broadcast."""
        findings = _scan_text("bcast = '255.255.255.255'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    def test_zero_excluded(self):
        """SPEC plugins-infrastructure/private-ip-detection: excluded ranges — zero address."""
        findings = _scan_text("addr = '0.0.0.0'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    @pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.1", "192.168.0.1"])
    def test_common_defaults_excluded(self, ip: str):
        """SPEC plugins-infrastructure/private-ip-detection: defaults suppressed."""
        findings = _scan_text(f"ip = '{ip}'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    @pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.1", "192.168.0.1"])
    def test_common_defaults_flagged_when_configured(self, ip: str):
        """SPEC plugins-infrastructure/private-ip-detection: defaults flagged."""
        findings = _scan_text(
            f"ip = '{ip}'",
            enabled_detectors=["private-ip"],
            flag_common_defaults=True,
        )
        assert any(f.rule_id == "private-ip" for f in findings)

    def test_public_ip_not_matched(self):
        """SPEC plugins-infrastructure/private-ip-detection: public IPs not detected as private."""
        findings = _scan_text("dns = '8.8.8.8'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)

    def test_invalid_octet_not_matched(self):
        """SPEC plugins-infrastructure/private-ip-detection: invalid octets not detected."""
        # 256 is an invalid octet value — should not be matched
        findings = _scan_text("addr = '10.256.1.1'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "private-ip" for f in findings)


# ---------------------------------------------------------------------------
# CIDR range
# ---------------------------------------------------------------------------


class TestCidrRange:
    """SPEC plugins-infrastructure/cidr-range-detection"""

    def test_private_cidr_detected(self):
        """SPEC plugins-infrastructure/cidr-range-detection: private CIDR detected."""
        findings = _scan_text("cidr = '10.0.0.0/16'", enabled_detectors=["cidr-range"])
        assert len(findings) == 1
        assert findings[0].rule_id == "cidr-range"
        assert findings[0].confidence == pytest.approx(0.95)

    def test_192_168_cidr_detected(self):
        """SPEC plugins-infrastructure/cidr-range-detection: 192.168.x CIDR detected."""
        findings = _scan_text("subnet = '192.168.1.0/24'", enabled_detectors=["cidr-range"])
        assert any(f.rule_id == "cidr-range" for f in findings)

    def test_loopback_cidr_excluded(self):
        """SPEC plugins-infrastructure/cidr-range-detection: loopback CIDR excluded."""
        findings = _scan_text("lo = '127.0.0.0/8'", enabled_detectors=["cidr-range"])
        assert not any(f.rule_id == "cidr-range" for f in findings)

    def test_rfc5737_cidr_excluded(self):
        """SPEC plugins-infrastructure/cidr-range-detection: documentation CIDR excluded."""
        findings = _scan_text("doc = '192.0.2.0/24'", enabled_detectors=["cidr-range"])
        assert not any(f.rule_id == "cidr-range" for f in findings)

    def test_public_cidr_not_matched(self):
        """SPEC plugins-infrastructure/cidr-range-detection: public not private."""
        findings = _scan_text("net = '8.8.8.0/24'", enabled_detectors=["cidr-range"])
        assert not any(f.rule_id == "cidr-range" for f in findings)


# ---------------------------------------------------------------------------
# AWS ARN
# ---------------------------------------------------------------------------


class TestAwsArn:
    """SPEC plugins-infrastructure/aws-arn-detection"""

    def test_s3_arn_detected(self):
        """SPEC plugins-infrastructure/aws-arn-detection: S3 ARN detected."""
        findings = _scan_text(
            "bucket = 'arn:aws:s3:::my-demo-bucket'", enabled_detectors=["aws-arn"]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "aws-arn"
        assert findings[0].confidence == pytest.approx(0.95)

    def test_s3_arn_match_excludes_trailing_punctuation(self):
        """Match field excludes surrounding quote characters.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "bucket = 'arn:aws:s3:::my-demo-bucket'", enabled_detectors=["aws-arn"]
        )
        assert len(findings) == 1
        assert findings[0].match == "arn:aws:s3:::my-demo-bucket"

    def test_iam_arn_detected(self):
        """SPEC plugins-infrastructure/aws-arn-detection: IAM ARN detected."""
        findings = _scan_text(
            "role = 'arn:aws:iam::123456789012:role/DeployRole'",
            enabled_detectors=["aws-arn"],
        )
        assert any(f.rule_id == "aws-arn" for f in findings)

    def test_china_partition(self):
        """SPEC plugins-infrastructure/aws-arn-detection: China partition detected."""
        findings = _scan_text(
            "bucket = 'arn:aws-cn:s3:::cn-demo-bucket'", enabled_detectors=["aws-arn"]
        )
        assert any(f.rule_id == "aws-arn" for f in findings)

    def test_govcloud_partition(self):
        """SPEC plugins-infrastructure/aws-arn-detection: GovCloud partition detected."""
        findings = _scan_text(
            "bucket = 'arn:aws-us-gov:s3:::gov-demo-bucket'",
            enabled_detectors=["aws-arn"],
        )
        assert any(f.rule_id == "aws-arn" for f in findings)

    def test_invalid_partition_not_matched(self):
        """SPEC plugins-infrastructure/aws-arn-detection: invalid partition rejected."""
        findings = _scan_text("ref = 'arn:notaws:s3:::something'", enabled_detectors=["aws-arn"])
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_s3_arn_terraform_variable_suppressed(self):
        """S3 ARN with Terraform variable suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "arn:aws:s3:::${local.raw_bucket_name}", enabled_detectors=["aws-arn"]
        )
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_s3_arn_terraform_variable_path_suppressed(self):
        """S3 ARN with multiple Terraform variables suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "arn:aws:s3:::${local.bucket}/path/${local.env}/*", enabled_detectors=["aws-arn"]
        )
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_s3_arn_jinja_variable_suppressed(self):
        """S3 ARN with Jinja2/Helm variable suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text("arn:aws:s3:::{{bucket_name}}", enabled_detectors=["aws-arn"])
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_s3_arn_shell_variable_suppressed(self):
        """S3 ARN with shell command substitution suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text("arn:aws:s3:::$(get_bucket)", enabled_detectors=["aws-arn"])
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_s3_arn_real_bucket_flagged(self):
        """S3 ARN with real bucket name still flagged.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text("arn:aws:s3:::my-production-bucket", enabled_detectors=["aws-arn"])
        assert any(f.rule_id == "aws-arn" for f in findings)

    def test_iam_arn_real_account_id_with_variable_resource_flagged(self):
        """IAM ARN with real account ID flagged even with variable resource.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "arn:aws:iam::123456789012:role/${var.role}", enabled_detectors=["aws-arn"]
        )
        assert any(f.rule_id == "aws-arn" for f in findings)

    def test_non_s3_arn_without_account_id_suppressed(self):
        """Non-S3 ARN without account ID suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "arn:aws:states:::aws-sdk:glue:startWorkflowRun", enabled_detectors=["aws-arn"]
        )
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_lambda_arn_without_account_id_suppressed(self):
        """Lambda ARN without account ID suppressed.

        SPEC: plugins-infrastructure/aws-arn-detection
        """
        findings = _scan_text(
            "arn:aws:lambda:eu-west-1::function:my-func", enabled_detectors=["aws-arn"]
        )
        assert not any(f.rule_id == "aws-arn" for f in findings)

    def test_iam_arn_with_account_id_flagged(self):
        """SPEC plugins-infrastructure/aws-arn-detection: IAM ARN with real account ID flagged."""
        findings = _scan_text(
            "arn:aws:iam::123456789012:role/Admin", enabled_detectors=["aws-arn"]
        )
        assert any(f.rule_id == "aws-arn" for f in findings)


# ---------------------------------------------------------------------------
# AWS account ID
# ---------------------------------------------------------------------------


class TestAwsAccountId:
    """SPEC plugins-infrastructure/aws-account-id-detection"""

    def test_with_keyword_context_detected(self):
        """SPEC plugins-infrastructure/aws-account-id-detection: keyword match."""
        findings = _scan_text('account_id = "123456789012"', enabled_detectors=["aws-account-id"])
        assert len(findings) == 1
        assert findings[0].rule_id == "aws-account-id"
        assert findings[0].confidence == pytest.approx(0.85)

    def test_bare_12_digits_not_detected(self):
        """SPEC plugins-infrastructure/aws-account-id-detection: bare number."""
        # A standalone 12-digit number with no context keyword should not match
        findings = _scan_text("123456789012", enabled_detectors=["aws-account-id"])
        assert not any(f.rule_id == "aws-account-id" for f in findings)

    def test_in_arn_context_detected(self):
        """SPEC plugins-infrastructure/aws-account-id-detection: account ID within ARN context."""
        # An ARN embeds the account ID — either the ARN or account_id detector
        # must flag it.  We run both and assert at least one fires.
        findings = _scan_text(
            "role = 'arn:aws:iam::123456789012:role/DeployRole'",
            enabled_detectors=["aws-arn", "aws-account-id"],
        )
        rule_ids = _rule_ids(findings)
        assert "aws-arn" in rule_ids or "aws-account-id" in rule_ids


# ---------------------------------------------------------------------------
# Cloud resource ID
# ---------------------------------------------------------------------------


class TestCloudResourceId:
    """SPEC plugins-infrastructure/cloud-resource-id-detection"""

    def test_ec2_instance_id(self):
        """SPEC plugins-infrastructure/cloud-resource-id-detection: EC2 instance ID detected."""
        findings = _scan_text(
            "instance = 'i-0abcdef1234567890'", enabled_detectors=["cloud-resource-id"]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "cloud-resource-id"
        assert findings[0].confidence == pytest.approx(0.92)

    def test_security_group_id(self):
        """SPEC plugins-infrastructure/cloud-resource-id-detection: security group ID detected."""
        findings = _scan_text("sg = 'sg-12345678'", enabled_detectors=["cloud-resource-id"])
        assert any(f.rule_id == "cloud-resource-id" for f in findings)

    def test_vpc_id(self):
        """SPEC plugins-infrastructure/cloud-resource-id-detection: VPC ID detected."""
        findings = _scan_text("vpc = 'vpc-abcdef01'", enabled_detectors=["cloud-resource-id"])
        assert any(f.rule_id == "cloud-resource-id" for f in findings)

    def test_ami_id(self):
        """SPEC plugins-infrastructure/cloud-resource-id-detection: AMI ID detected."""
        findings = _scan_text(
            "ami = 'ami-0123456789abcdef0'", enabled_detectors=["cloud-resource-id"]
        )
        assert any(f.rule_id == "cloud-resource-id" for f in findings)

    def test_too_short_not_matched(self):
        """SPEC plugins-infrastructure/cloud-resource-id-detection: too short."""
        # Less than 8 hex characters after the prefix — should not match
        findings = _scan_text("ref = 'i-abc'", enabled_detectors=["cloud-resource-id"])
        assert not any(f.rule_id == "cloud-resource-id" for f in findings)


# ---------------------------------------------------------------------------
# Internal hostname
# ---------------------------------------------------------------------------


class TestInternalHostname:
    """SPEC plugins-infrastructure/internal-hostname-detection"""

    def test_dot_internal(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: internal FQDN detected."""
        findings = _scan_text(
            "host = 'server01.corp.internal'", enabled_detectors=["internal-hostname"]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "internal-hostname"
        assert findings[0].confidence == pytest.approx(0.85)

    def test_dot_local(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: .local FQDN detected."""
        findings = _scan_text(
            "svc = 'myapp.office.local'", enabled_detectors=["internal-hostname"]
        )
        assert any(f.rule_id == "internal-hostname" for f in findings)

    def test_dot_corp(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: .corp requires 3+ labels."""
        findings = _scan_text("db = 'db01.corp'", enabled_detectors=["internal-hostname"])
        assert not any(f.rule_id == "internal-hostname" for f in findings)

    def test_dot_corp_fqdn(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: 3-label .corp."""
        findings = _scan_text("db = 'db01.us-east.corp'", enabled_detectors=["internal-hostname"])
        assert any(f.rule_id == "internal-hostname" for f in findings)

    def test_two_label_hostname_not_matched(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: two-label skip."""
        findings = _scan_text("ref = 'node.internal'", enabled_detectors=["internal-hostname"])
        assert not any(f.rule_id == "internal-hostname" for f in findings)

    def test_svc_cluster_local(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: k8s svc."""
        findings = _scan_text(
            "redis_url = 'redis://redis.default.svc.cluster.local:6379'",
            enabled_detectors=["internal-hostname"],
        )
        assert any(f.rule_id == "internal-hostname" for f in findings)

    def test_localhost_excluded(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: localhost variants excluded."""
        findings = _scan_text("host = 'localhost'", enabled_detectors=["internal-hostname"])
        assert not any(f.rule_id == "internal-hostname" for f in findings)

    def test_localhost_local_excluded(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: localhost variants excluded."""
        findings = _scan_text("host = 'localhost.local'", enabled_detectors=["internal-hostname"])
        assert not any(f.rule_id == "internal-hostname" for f in findings)

    def test_localhost_localdomain_excluded(self):
        """SPEC plugins-infrastructure/internal-hostname-detection: localhost variants excluded."""
        findings = _scan_text(
            "host = 'localhost.localdomain'", enabled_detectors=["internal-hostname"]
        )
        assert not any(f.rule_id == "internal-hostname" for f in findings)


# ---------------------------------------------------------------------------
# Environment URL
# ---------------------------------------------------------------------------


class TestEnvUrl:
    """SPEC plugins-infrastructure/env-url-detection"""

    def test_staging_url(self):
        """SPEC plugins-infrastructure/env-url-detection: staging URL detected."""
        findings = _scan_text(
            "endpoint = 'https://staging.myapp.com/api'", enabled_detectors=["env-url"]
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "env-url"
        assert findings[0].confidence == pytest.approx(0.75)

    def test_dev_url(self):
        """SPEC plugins-infrastructure/env-url-detection: dev URL detected."""
        findings = _scan_text("url = 'https://dev.myapp.com'", enabled_detectors=["env-url"])
        assert any(f.rule_id == "env-url" for f in findings)

    def test_example_com_excluded(self):
        """SPEC plugins-infrastructure/env-url-detection: example.com excluded."""
        findings = _scan_text("url = 'https://dev.example.com'", enabled_detectors=["env-url"])
        assert not any(f.rule_id == "env-url" for f in findings)

    def test_rfc2606_excluded(self):
        """SPEC plugins-infrastructure/env-url-detection: reserved TLD excluded."""
        # .test is an RFC 2606 reserved TLD
        findings = _scan_text("url = 'https://myapp.test'", enabled_detectors=["env-url"])
        assert not any(f.rule_id == "env-url" for f in findings)

    def test_no_scheme_not_matched(self):
        """SPEC plugins-infrastructure/env-url-detection: no scheme skip."""
        # Bare hostname without https:// should not be matched by env-url
        findings = _scan_text("host = 'staging.myapp.com'", enabled_detectors=["env-url"])
        assert not any(f.rule_id == "env-url" for f in findings)


# ---------------------------------------------------------------------------
# Internal domain (configured)
# ---------------------------------------------------------------------------


class TestInternalDomain:
    """SPEC plugins-infrastructure/internal-domain-detection"""

    def test_configured_domain_detected(self):
        """SPEC plugins-infrastructure/internal-domain-detection: configured domain detected."""
        findings = _scan_text(
            "url = 'https://api.corp.acme.com/v1'",
            enabled_detectors=["internal-domain"],
            internal_domains=["*.corp.acme.com"],
        )
        assert len(findings) == 1
        assert findings[0].rule_id == "internal-domain"
        assert findings[0].confidence == pytest.approx(0.85)

    def test_non_matching_domain_not_detected(self):
        """SPEC plugins-infrastructure/internal-domain-detection: non-matching."""
        findings = _scan_text(
            "url = 'https://api.corp.other.com/v1'",
            enabled_detectors=["internal-domain"],
            internal_domains=["*.corp.acme.com"],
        )
        assert not any(f.rule_id == "internal-domain" for f in findings)


# ---------------------------------------------------------------------------
# Public IP
# ---------------------------------------------------------------------------


class TestPublicIp:
    """SPEC plugins-infrastructure/public-ip-detection"""

    def test_public_ip_detected(self):
        """SPEC plugins-infrastructure/public-ip-detection: public IP detected."""
        findings = _scan_text("host = '13.84.33.231'", enabled_detectors=["public-ip"])
        assert len(findings) == 1
        assert findings[0].rule_id == "public-ip"

    def test_public_ip_confidence_is_070(self):
        """SPEC plugins-infrastructure/public-ip-detection: confidence 0.70."""
        findings = _scan_text("host = '13.84.33.231'", enabled_detectors=["public-ip"])
        assert findings[0].confidence == pytest.approx(0.70)

    def test_public_ip_google_dns_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: Google DNS excluded by default."""
        findings = _scan_text("dns = '8.8.8.8'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_cloudflare_dns_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: Cloudflare DNS excluded by default."""
        findings = _scan_text("dns = '1.1.1.1'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    @pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1"])
    def test_well_known_dns_flagged_when_configured(self, ip: str):
        """SPEC plugins-infrastructure/public-ip-detection: DNS flagged."""
        findings = _scan_text(
            f"dns = '{ip}'",
            enabled_detectors=["public-ip"],
            flag_well_known_dns=True,
        )
        assert any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_multicast_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: multicast excluded."""
        findings = _scan_text("addr = '224.0.0.1'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_reserved_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: reserved excluded."""
        findings = _scan_text("addr = '240.0.0.1'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_doc_range_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: RFC 5737 excluded."""
        # 192.0.2.x is RFC 5737 documentation range — must not produce a public-ip finding
        findings = _scan_text("ip = '192.0.2.1'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_private_ip_not_detected_as_public(self):
        """SPEC plugins-infrastructure/public-ip-detection: private IP not detected as public."""
        # 10.0.0.5 is RFC 1918 — private-ip must fire, public-ip must not
        findings = _scan_text("host = '10.0.0.5'", enabled_detectors=["private-ip", "public-ip"])
        rule_ids = _rule_ids(findings)
        assert "private-ip" in rule_ids
        assert "public-ip" not in rule_ids

    def test_public_ip_localhost_excluded(self):
        """SPEC plugins-infrastructure/public-ip-detection: loopback excluded."""
        findings = _scan_text("bind = '127.0.0.1'", enabled_detectors=["public-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_can_be_disabled(self):
        """SPEC plugins-infrastructure/plugin-configuration: enabled_detectors restricts output."""
        # With only private-ip enabled, a public IP produces no finding
        findings = _scan_text("host = '13.84.33.231'", enabled_detectors=["private-ip"])
        assert not any(f.rule_id == "public-ip" for f in findings)

    def test_public_ip_enabled_by_default(self):
        """SPEC plugins-infrastructure/public-ip-detection: enabled by default."""
        # Without any enabled_detectors restriction, public IPs are detected
        findings = _scan_text("host = '13.84.33.231'")
        assert any(f.rule_id == "public-ip" for f in findings)


# ---------------------------------------------------------------------------
# Public CIDR
# ---------------------------------------------------------------------------


class TestPublicCidr:
    """SPEC plugins-infrastructure/public-cidr-detection"""

    def test_public_cidr_detected(self):
        """SPEC plugins-infrastructure/public-cidr-detection: public CIDR detected."""
        # 203.0.114.0/24 is NOT an RFC 5737 doc range (doc range is 203.0.113.0/24)
        findings = _scan_text("net = '203.0.114.0/24'", enabled_detectors=["public-cidr"])
        assert len(findings) == 1
        assert findings[0].rule_id == "public-cidr"
        assert findings[0].confidence == pytest.approx(0.75)

    def test_public_cidr_doc_range_excluded(self):
        """SPEC plugins-infrastructure/public-cidr-detection: documentation CIDR excluded."""
        # 192.0.2.0/24 is the RFC 5737 TEST-NET-1 — must be suppressed
        findings = _scan_text("doc = '192.0.2.0/24'", enabled_detectors=["public-cidr"])
        assert not any(f.rule_id == "public-cidr" for f in findings)

    def test_public_cidr_multicast_excluded(self):
        """SPEC plugins-infrastructure/public-cidr-detection: multicast CIDR excluded."""
        findings = _scan_text("mc = '224.0.0.0/4'", enabled_detectors=["public-cidr"])
        assert not any(f.rule_id == "public-cidr" for f in findings)

    def test_private_cidr_not_detected_as_public(self):
        """SPEC plugins-infrastructure/public-cidr-detection: private not public."""
        # 10.0.0.0/8 is RFC 1918 — cidr-range must fire, public-cidr must not
        findings = _scan_text(
            "cidr = '10.0.0.0/8'", enabled_detectors=["cidr-range", "public-cidr"]
        )
        rule_ids = _rule_ids(findings)
        assert "cidr-range" in rule_ids
        assert "public-cidr" not in rule_ids
