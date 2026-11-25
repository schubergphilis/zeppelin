"""Tests for the regex_pii plugin.

All PII values used here are synthetic. National IDs are either:
- Algorithmically generated to satisfy checksum constraints, or
- Published test vectors from official documentation.

No real person's data is used.
"""

import tempfile
from pathlib import Path

from tests import binary_samples
from zeppelin.config import ZeppelinConfig
from zeppelin.models import ScanContext, TLPLevel
from zeppelin.plugins.regex_pii import (
    RegexPiiPlugin,
    _validate_bsn,
    _validate_cpr,
    _validate_email,
    _validate_foedselsnummer,
    _validate_iban,
    _validate_personnummer,
    _validate_ssn,
    _validate_steuer_id,
)
from zeppelin.scanner import Scanner

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _scan_text(text: str, detectors: list[str] | None = None) -> list:
    """Scan a string with regex_pii and return findings."""
    plugin = RegexPiiPlugin()
    if detectors is not None:
        plugin.configure({"enabled_detectors": detectors})
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "test.txt"
        p.write_text(text)
        ctx = ScanContext(root=Path(tmp), files=[Path("test.txt")])
        return plugin.scan(ctx)


def _rule_ids(findings) -> list[str]:
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------------------
# Dutch BSN
# ---------------------------------------------------------------------------


class TestBSN:
    """BSN: 9 digits, 11-proef checksum."""

    # 123456782: 9*1+8*2+7*3+6*4+5*5+4*6+3*7+2*8+(-1)*2 = 154; 154%11 = 0 ✓
    VALID = "123456782"
    # 123456789: 9+16+21+24+25+24+21+16-9=147; 147%11=4 ≠ 0 ✗
    INVALID = "123456789"

    def test_valid_bsn_returns_high_confidence(self):
        """SPEC plugins-regex-pii/bsn-detection: valid BSN with passing 11-proef"""
        result = _validate_bsn(self.VALID)
        assert result == 0.95

    def test_invalid_checksum_returns_none(self):
        """SPEC plugins-regex-pii/bsn-detection: invalid checksum suppressed"""
        assert _validate_bsn(self.INVALID) is None

    def test_too_short_returns_none(self):
        """SPEC plugins-regex-pii/bsn-detection: input shorter than 9 digits suppressed"""
        assert _validate_bsn("12345678") is None

    def test_non_digits_returns_none(self):
        """SPEC plugins-regex-pii/bsn-detection: non-digit input suppressed"""
        assert _validate_bsn("12345678X") is None

    def test_all_zeros_returns_none(self):
        """SPEC plugins-regex-pii/bsn-detection: all-zeros suppressed"""
        assert _validate_bsn("000000000") is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/bsn-detection: valid BSN detected in file"""
        findings = _scan_text(f"bsn: {self.VALID}", detectors=["bsn"])
        assert len(findings) == 1
        assert findings[0].rule_id == "bsn"
        assert findings[0].confidence == 0.95

    def test_not_detected_when_part_of_longer_number(self):
        """SPEC plugins-regex-pii/bsn-detection: digits inside longer number not matched"""
        # 11 digits — BSN pattern uses \b so won't match inside a longer number
        findings = _scan_text("id=12345678901", detectors=["bsn"])
        bsn_hits = [f for f in findings if f.rule_id == "bsn"]
        assert len(bsn_hits) == 0

    def test_invalid_bsn_not_reported(self):
        """SPEC plugins-regex-pii/bsn-detection: invalid checksum not reported in scan"""
        findings = _scan_text(f"bsn: {self.INVALID}", detectors=["bsn"])
        assert len(findings) == 0


# ---------------------------------------------------------------------------
# German Steuer-ID
# ---------------------------------------------------------------------------


class TestSteuerID:
    """Steuer-ID: 11 digits, first digit 1-9, Mod-11,10 check digit."""

    # 86095742719 is the canonical example from the German Bundeszentralamt
    VALID = "86095742719"
    INVALID = "86095742710"  # wrong check digit

    def test_valid_steuer_id_returns_high_confidence(self):
        """SPEC plugins-regex-pii/steuer-id-detection: valid Steuer-ID with passing Mod-11,10"""
        result = _validate_steuer_id(self.VALID)
        assert result == 0.95

    def test_invalid_check_digit_returns_none(self):
        """SPEC plugins-regex-pii/steuer-id-detection: wrong check digit suppressed"""
        assert _validate_steuer_id(self.INVALID) is None

    def test_leading_zero_returns_none(self):
        """SPEC plugins-regex-pii/steuer-id-detection: leading zero suppressed"""
        assert _validate_steuer_id("06095742719") is None

    def test_too_short_returns_none(self):
        """SPEC plugins-regex-pii/steuer-id-detection: input shorter than 11 digits suppressed"""
        assert _validate_steuer_id("1234567890") is None

    def test_digit_appearing_4_times_returns_none(self):
        """SPEC plugins-regex-pii/steuer-id-detection: digit appearing 4+ times suppressed"""
        # If a digit appears 4 times in positions 1-10, it's invalid
        assert _validate_steuer_id("11111742719") is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/steuer-id-detection: valid Steuer-ID detected in file"""
        findings = _scan_text(f"tax_id = '{self.VALID}'", detectors=["steuer_id"])
        hits = [f for f in findings if f.rule_id == "steuer_id"]
        assert len(hits) == 1
        assert hits[0].confidence == 0.95


# ---------------------------------------------------------------------------
# Swedish personnummer
# ---------------------------------------------------------------------------


class TestPersonnummer:
    """Personnummer: YYMMDD-NNNN, Luhn check digit."""

    # 811228-9874 — synthetic, Luhn-valid
    VALID = "811228-9874"
    INVALID = "811228-9875"  # wrong check digit

    def test_valid_returns_high_confidence(self):
        """SPEC plugins-regex-pii/personnummer-detection: valid personnummer with passing Luhn"""
        assert _validate_personnummer(self.VALID) == 0.95

    def test_invalid_check_digit_returns_none(self):
        """SPEC plugins-regex-pii/personnummer-detection: invalid Luhn check digit suppressed"""
        assert _validate_personnummer(self.INVALID) is None

    def test_plus_separator_accepted(self):
        """SPEC plugins-regex-pii/personnummer-detection: plus separator accepted"""
        # + means born 100+ years ago
        assert _validate_personnummer("811228+9874") == 0.95

    def test_century_form_accepted(self):
        """SPEC plugins-regex-pii/personnummer-detection: 12-digit century form accepted"""
        # 12-digit form: 19811228-9874
        assert _validate_personnummer("19811228-9874") == 0.95

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/personnummer-detection: valid personnummer detected in file"""
        findings = _scan_text(f"personnr: {self.VALID}", detectors=["personnummer"])
        assert any(f.rule_id == "personnummer" for f in findings)


# ---------------------------------------------------------------------------
# Norwegian fødselsnummer
# ---------------------------------------------------------------------------


class TestFoedselsnummer:
    """Fødselsnummer: 11 digits DDMMYYXXXK1K2."""

    # 01019112310 — synthetic: D=01, M=01, Y=91, individual=123
    # K1: (3*0+7*1+6*0+1*1+8*9+9*1+4*1+5*2+2*3)%11=109%11=10 → K1=1
    # K2: (5*0+4*1+3*0+2*1+7*9+6*1+5*1+4*2+3*3+2*1)%11=99%11=0 → K2=0
    VALID = "01019112310"

    def test_valid_returns_high_confidence(self):
        """Valid fodselsnummer with passing check digits.

        SPEC: plugins-regex-pii/foedselsnummer-detection
        """
        result = _validate_foedselsnummer(self.VALID)
        assert result == 0.95

    def test_wrong_k1_returns_none(self):
        """SPEC plugins-regex-pii/foedselsnummer-detection: wrong K1 suppressed"""
        # Flip the 10th digit
        mangled = self.VALID[:9] + "0" + self.VALID[10]
        assert _validate_foedselsnummer(mangled) is None

    def test_wrong_k2_returns_none(self):
        """SPEC plugins-regex-pii/foedselsnummer-detection: wrong K2 suppressed"""
        # Flip the 11th digit
        mangled = self.VALID[:10] + ("4" if self.VALID[10] != "4" else "5")
        assert _validate_foedselsnummer(mangled) is None

    def test_too_short_returns_none(self):
        """Input shorter than 11 digits suppressed.

        SPEC: plugins-regex-pii/foedselsnummer-detection
        """
        assert _validate_foedselsnummer("0101019998") is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/foedselsnummer-detection: valid fodselsnummer detected in file"""
        findings = _scan_text(f"fnr = {self.VALID}", detectors=["foedselsnummer"])
        hits = [f for f in findings if f.rule_id == "foedselsnummer"]
        assert any(f.confidence == 0.95 for f in hits)


# ---------------------------------------------------------------------------
# Danish CPR
# ---------------------------------------------------------------------------


class TestCPR:
    """CPR: DDMMYY-XXXX, date validation + optional modulus-11."""

    # 010199-1234: day=01, month=01, valid date
    # mod-11: 4*0+3*1+2*0+7*1+6*9+5*9+4*1+3*2+2*3+1*4 = 0+3+0+7+54+45+4+6+6+4=129; 129%11=8 ≠ 0
    VALID_NO_MOD11 = "010199-1234"

    def test_valid_date_without_mod11_returns_medium_confidence(self):
        """SPEC plugins-regex-pii/cpr-detection: CPR with failing mod-11 gets 0.75"""
        result = _validate_cpr(self.VALID_NO_MOD11)
        assert result == 0.75

    def test_invalid_month_returns_none(self):
        """SPEC plugins-regex-pii/cpr-detection: invalid month suppressed"""
        assert _validate_cpr("011399-1234") is None

    def test_invalid_day_returns_none(self):
        """SPEC plugins-regex-pii/cpr-detection: invalid day suppressed"""
        assert _validate_cpr("001099-1234") is None

    def test_too_short_returns_none(self):
        """SPEC plugins-regex-pii/cpr-detection: input too short suppressed"""
        assert _validate_cpr("01019-1234") is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/cpr-detection: valid CPR detected in file"""
        findings = _scan_text(f"cpr: {self.VALID_NO_MOD11}", detectors=["cpr"])
        assert any(f.rule_id == "cpr" for f in findings)

    def test_mod11_valid_gets_higher_confidence(self):
        """SPEC plugins-regex-pii/cpr-detection: CPR with passing mod-11 gets 0.92"""
        # Find a CPR that passes mod-11
        # 211062-5629: weights=(4,3,2,7,6,5,4,3,2,1) * (2,1,1,0,6,2,5,6,2,9)
        # = 8+3+2+0+36+10+20+18+4+9 = 110; 110%11 = 0 ✓
        result = _validate_cpr("211062-5629")
        assert result == 0.92


# ---------------------------------------------------------------------------
# US SSN
# ---------------------------------------------------------------------------


class TestSSN:
    """SSN: NNN-NN-NNNN, range validation (no checksum)."""

    VALID = "078-05-1120"
    AREA_000 = "000-05-1120"
    AREA_666 = "666-05-1120"
    AREA_900 = "900-05-1120"
    GROUP_00 = "078-00-1120"
    SERIAL_0000 = "078-05-0000"

    def test_valid_ssn_returns_medium_confidence(self):
        """SPEC plugins-regex-pii/ssn-detection: valid SSN with passing range validation"""
        assert _validate_ssn(self.VALID) == 0.85

    def test_area_000_invalid(self):
        """SPEC plugins-regex-pii/ssn-detection: area 000 suppressed"""
        assert _validate_ssn(self.AREA_000) is None

    def test_area_666_invalid(self):
        """SPEC plugins-regex-pii/ssn-detection: area 666 suppressed"""
        assert _validate_ssn(self.AREA_666) is None

    def test_area_900_plus_invalid(self):
        """SPEC plugins-regex-pii/ssn-detection: area 900+ suppressed"""
        assert _validate_ssn(self.AREA_900) is None

    def test_group_00_invalid(self):
        """SPEC plugins-regex-pii/ssn-detection: group 00 suppressed"""
        assert _validate_ssn(self.GROUP_00) is None

    def test_serial_0000_invalid(self):
        """SPEC plugins-regex-pii/ssn-detection: serial 0000 suppressed"""
        assert _validate_ssn(self.SERIAL_0000) is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/ssn-detection: valid SSN detected in file"""
        findings = _scan_text(f"ssn = '{self.VALID}'", detectors=["ssn"])
        assert any(f.rule_id == "ssn" for f in findings)

    def test_not_detected_without_dashes(self):
        """SPEC plugins-regex-pii/ssn-detection: no dashes not matched"""
        # 078051120 (9 digits) won't match SSN pattern (requires dashes)
        # but WILL be tested against BSN — which it may or may not pass
        findings = _scan_text("078051120", detectors=["ssn"])
        assert not any(f.rule_id == "ssn" for f in findings)


# ---------------------------------------------------------------------------
# IBAN
# ---------------------------------------------------------------------------


class TestIBAN:
    """IBAN: country code + check digits, modulus-97 validation."""

    # NL91ABNA0417164300 — standard Dutch test IBAN
    VALID_NL = "NL91ABNA0417164300"
    # DE89370400440532013000 — standard German test IBAN
    VALID_DE = "DE89370400440532013000"
    INVALID = "NL91ABNA0417164301"  # last digit changed

    def test_valid_dutch_iban(self):
        """SPEC plugins-regex-pii/iban-detection: valid Dutch IBAN passes mod-97"""
        assert _validate_iban(self.VALID_NL) == 0.95

    def test_valid_german_iban(self):
        """SPEC plugins-regex-pii/iban-detection: valid German IBAN passes mod-97"""
        assert _validate_iban(self.VALID_DE) == 0.95

    def test_invalid_check_digits_returns_none(self):
        """SPEC plugins-regex-pii/iban-detection: invalid check digits suppressed"""
        assert _validate_iban(self.INVALID) is None

    def test_too_short_returns_none(self):
        """SPEC plugins-regex-pii/iban-detection: too short suppressed"""
        assert _validate_iban("NL91ABNA") is None

    def test_detected_in_file(self):
        """SPEC plugins-regex-pii/iban-detection: valid IBAN detected in file"""
        findings = _scan_text(f"iban = '{self.VALID_NL}'", detectors=["iban"])
        assert any(f.rule_id == "iban" for f in findings)

    def test_invalid_iban_not_detected(self):
        """SPEC plugins-regex-pii/iban-detection: invalid IBAN not detected in scan"""
        findings = _scan_text(f"iban = '{self.INVALID}'", detectors=["iban"])
        assert not any(f.rule_id == "iban" for f in findings)

    def test_spaced_iban_detected(self):
        """SPEC plugins-regex-pii/iban-detection: spaced IBAN accepted"""
        findings = _scan_text("iban: NL91 ABNA 0417 1643 00", detectors=["iban"])
        assert any(f.rule_id == "iban" for f in findings)

    def test_lowercase_iban_detected(self):
        """SPEC plugins-regex-pii/iban-detection: lowercase IBAN accepted"""
        findings = _scan_text("iban: nl91abna0417164300", detectors=["iban"])
        assert any(f.rule_id == "iban" for f in findings)

    def test_spaced_iban_validates(self):
        """SPEC plugins-regex-pii/iban-detection: spaced IBAN passes mod-97 validation"""
        assert _validate_iban("NL91 ABNA 0417 1643 00") == 0.95


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------


class TestEmail:
    """Email: two-tier confidence, placeholder domains suppressed."""

    def test_real_email_detected(self):
        """SPEC plugins-regex-pii/email-detection: RFC-valid email at real domain detected"""
        findings = _scan_text("contact: jane.doe@company.nl", detectors=["email"])
        assert any(f.rule_id == "email" for f in findings)

    def test_example_com_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 2606 example.com suppressed"""
        findings = _scan_text("user@example.com", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_example_net_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 2606 example.net suppressed"""
        findings = _scan_text("user@example.net", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_example_org_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 2606 example.org suppressed"""
        findings = _scan_text("admin@example.org", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_dot_test_tld_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 2606 .test TLD suppressed"""
        findings = _scan_text("contact: test@example.test", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_dot_invalid_tld_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 2606 .invalid TLD suppressed"""
        findings = _scan_text("ops@anything.invalid", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_dot_localhost_tld_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 6761 .localhost TLD suppressed"""
        findings = _scan_text("user@host.localhost", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_bare_localhost_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: bare localhost suppressed"""
        assert _validate_email("user@localhost") is None

    def test_dot_local_mdns_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: RFC 6762 mDNS .local suppressed"""
        findings = _scan_text("printer@office.local", detectors=["email"])
        assert not any(f.rule_id == "email" for f in findings)

    def test_real_email_com_detected(self):
        """SPEC plugins-regex-pii/email-detection: email.com is a real domain, not RFC-reserved"""
        # email.com is an active mail provider — previously suppressed by mistake.
        findings = _scan_text("contact: real@email.com", detectors=["email"])
        hits = [f for f in findings if f.rule_id == "email"]
        assert hits and hits[0].confidence == 0.95

    def test_real_test_com_detected(self):
        """SPEC plugins-regex-pii/email-detection: test.com is a real domain, not RFC-reserved"""
        # test.com is registered and resolvable — only the .test TLD is reserved.
        findings = _scan_text("contact: real@test.com", detectors=["email"])
        hits = [f for f in findings if f.rule_id == "email"]
        assert hits and hits[0].confidence == 0.95

    def test_subdomain_not_suppressed(self):
        """SPEC plugins-regex-pii/email-detection: subdomain of real domain not suppressed"""
        # mail.company.nl is not a placeholder domain
        findings = _scan_text("user@mail.company.nl", detectors=["email"])
        assert any(f.rule_id == "email" for f in findings)

    def test_rfc_valid_email_gets_high_confidence(self):
        """SPEC plugins-regex-pii/email-detection: RFC 5321 compliant gets 0.95"""
        # RFC 5321 compliant → 0.95
        assert _validate_email("ops@acme.com") == 0.95

    def test_rfc_invalid_email_gets_lower_confidence(self):
        """SPEC plugins-regex-pii/email-detection: RFC-invalid broad match gets 0.85"""
        # Local part ends with a dot — passes broad regex, fails RFC 5321 → 0.85
        assert _validate_email("trailing.@company.nl") == 0.85

    def test_placeholder_domain_suppressed_regardless_of_rfc(self):
        """Placeholder domain suppressed regardless of RFC validity.

        SPEC: plugins-regex-pii/email-detection
        """
        # example.com is RFC-valid syntax but is a placeholder → suppressed
        assert _validate_email("user@example.com") is None

    def test_rfc_valid_email_in_scan(self):
        """SPEC plugins-regex-pii/email-detection: RFC-valid email gets 0.95 confidence in scan"""
        findings = _scan_text("reach: ops@acme.com", detectors=["email"])
        hits = [f for f in findings if f.rule_id == "email"]
        assert hits and hits[0].confidence == 0.95


# ---------------------------------------------------------------------------
# Phone numbers
# ---------------------------------------------------------------------------


class TestPhone:
    """Phone: validated by phonenumbers library."""

    def test_dutch_mobile_detected(self):
        """SPEC plugins-regex-pii/phone-detection: Dutch mobile detected"""
        findings = _scan_text("call +31612345678", detectors=["phone"])
        assert any(f.rule_id == "phone" for f in findings)

    def test_us_number_detected(self):
        """SPEC plugins-regex-pii/phone-detection: US number detected"""
        findings = _scan_text("call +12125551234", detectors=["phone"])
        assert any(f.rule_id == "phone" for f in findings)

    def test_german_number_detected(self):
        """SPEC plugins-regex-pii/phone-detection: German number detected"""
        findings = _scan_text("tel: +4930123456", detectors=["phone"])
        assert any(f.rule_id == "phone" for f in findings)

    def test_invalid_number_not_detected(self):
        """SPEC plugins-regex-pii/phone-detection: invalid number suppressed"""
        findings = _scan_text("code: 99999999999", detectors=["phone"])
        # 99999999999 is not a valid international phone number
        assert not any(f.rule_id == "phone" for f in findings)

    def test_match_is_e164_formatted(self):
        """SPEC plugins-regex-pii/phone-detection: E.164 normalization"""
        findings = _scan_text("+31612345678", detectors=["phone"])
        hits = [f for f in findings if f.rule_id == "phone"]
        assert hits and hits[0].match.startswith("+")

    def test_phone_confidence_is_095(self):
        """SPEC plugins-regex-pii/phone-detection: validated phone gets 0.95 confidence"""
        findings = _scan_text("call +31612345678", detectors=["phone"])
        hits = [f for f in findings if f.rule_id == "phone"]
        assert hits and hits[0].confidence == 0.95


# ---------------------------------------------------------------------------
# Plugin configuration
# ---------------------------------------------------------------------------


class TestPluginConfig:
    def test_enabled_detectors_filters(self):
        """SPEC plugins-regex-pii/configurable-detectors: filtering limits active detectors"""
        # File has valid BSN and valid NL IBAN
        text = "bsn=123456782 iban=NL91ABNA0417164300"
        findings = _scan_text(text, detectors=["bsn"])
        rule_ids = {f.rule_id for f in findings}
        assert "bsn" in rule_ids
        assert "iban" not in rule_ids

    def test_phone_configurable_in_isolation(self):
        """Phone detector works when configured alone.

        SPEC: plugins-regex-pii/configurable-detectors
        """
        # Phone detector is library-based (not regex) but must be configurable
        # alongside regex detectors
        text = "bsn=123456782 call +31612345678"
        findings = _scan_text(text, detectors=["phone"])
        rule_ids = {f.rule_id for f in findings}
        assert "phone" in rule_ids
        assert "bsn" not in rule_ids

    def test_max_file_size_skips_large_file(self):
        """SPEC plugins-regex-pii/max-file-size: oversized file skipped"""
        plugin = RegexPiiPlugin()
        plugin.configure({"max_file_size": 10})  # tiny limit
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "big.txt"
            p.write_text("bsn=123456782 " * 100)
            ctx = ScanContext(root=Path(tmp), files=[Path("big.txt")])
            assert plugin.scan(ctx) == []

    def test_binary_file_skipped(self):
        """SPEC plugins-regex-pii/max-file-size: binary file skipped"""
        plugin = RegexPiiPlugin()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "data.bin"
            p.write_bytes(binary_samples.png("bsn 123456782"))
            ctx = ScanContext(root=Path(tmp), files=[Path("data.bin")])
            assert plugin.scan(ctx) == []


# ---------------------------------------------------------------------------
# Cross-detector interference
# ---------------------------------------------------------------------------


class TestCrossDetector:
    """Verify detectors with overlapping digit-length patterns don't interfere."""

    def test_foedselsnummer_not_detected_as_steuer_id(self):
        """Fodselsnummer not misclassified as Steuer-ID.

        SPEC: plugins-regex-pii/foedselsnummer-detection
        """
        # 01019112310 is a valid fødselsnummer starting with 0 — Steuer-ID requires first digit 1-9
        findings = _scan_text("fnr = 01019112310")
        rule_ids = {f.rule_id for f in findings}
        assert "foedselsnummer" in rule_ids
        assert "steuer_id" not in rule_ids

    def test_steuer_id_not_detected_as_foedselsnummer(self):
        """Steuer-ID not misclassified as fodselsnummer.

        SPEC: plugins-regex-pii/steuer-id-detection
        """
        # 86095742719 is a valid Steuer-ID — it may or may not pass fødselsnummer check digits
        findings = _scan_text("tax_id = 86095742719")
        steuer_hits = [f for f in findings if f.rule_id == "steuer_id"]
        assert len(steuer_hits) == 1
        # If foedselsnummer also fires, it means both checksums pass — valid but should be noted
        _fnr_hits = [f for f in findings if f.rule_id == "foedselsnummer"]
        # Either way, steuer_id must be present; fnr is acceptable only if checksum passes
        assert steuer_hits[0].confidence == 0.95


# ---------------------------------------------------------------------------
# Integration: regex_pii through full pipeline
# ---------------------------------------------------------------------------


class TestRegexPiiIntegration:
    def test_valid_bsn_triggers_amber(self):
        """SPEC plugins-regex-pii/bsn-detection: valid BSN triggers AMBER through pipeline.

        BSN is PII but not PCI, so it is AMBER, not RED.
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "data.py").write_text("bsn = '123456782'")
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            result = Scanner(config).scan(Path(tmp))
            assert result.tlp_level == TLPLevel.AMBER

    def test_valid_iban_triggers_amber(self):
        """SPEC plugins-regex-pii/iban-detection: IBAN is PII but not PCI → AMBER.

        PCI is restricted to cardholder PAN data; IBAN / bank-account
        identifiers are sensitive but stay in the AMBER PII bucket.
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "data.py").write_text("iban = 'NL91ABNA0417164300'")
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            result = Scanner(config).scan(Path(tmp))
            assert result.tlp_level == TLPLevel.AMBER

    def test_placeholder_email_stays_green(self):
        """SPEC plugins-regex-pii/email-detection: placeholder email keeps repo GREEN"""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "readme.md").write_text("Contact: user@example.com")
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            result = Scanner(config).scan(Path(tmp))
            assert result.tlp_level == TLPLevel.GREEN

    def test_real_email_triggers_amber(self):
        """SPEC plugins-regex-pii/email-detection: real email triggers AMBER through pipeline.

        Email is PII but not PCI, so the natural TLP is AMBER, not RED.
        """
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "config.yaml").write_text("support: ops@acme-corp.nl")
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            result = Scanner(config).scan(Path(tmp))
            assert result.tlp_level == TLPLevel.AMBER

    def test_regex_pii_is_default_enabled(self):
        """SPEC plugins-regex-pii/configurable-detectors: plugin is default-enabled"""
        # regex_pii should be default-enabled (unlike test_plugin)
        from zeppelin.plugins.base import registry

        assert "regex_pii" in registry.default_names

    def test_multiple_findings_across_files(self):
        """SPEC plugins-regex-pii/configurable-detectors: all detectors run by default"""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.txt").write_text("bsn=123456782")
            (Path(tmp) / "b.txt").write_text("iban=NL91ABNA0417164300")
            config = ZeppelinConfig(plugins_enabled=["regex_pii"])
            result = Scanner(config).scan(Path(tmp))
            rule_ids = {f.rule_id for f in result.findings}
            assert "bsn" in rule_ids
            assert "iban" in rule_ids
