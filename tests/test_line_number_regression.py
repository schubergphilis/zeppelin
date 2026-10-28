"""Characterization tests for per-finding line_number computation.

These tests lock in the CURRENT line numbers emitted by each of the five
call sites that compute ``text[:pos].count("\n") + 1``.  They are the
regression net for the perf-read-alloc-timing refactor (task 4.6), which
will migrate all five sites to a shared ``bisect``-based helper while
remaining byte-identical.

Design constraints:
- Every fixture has at least one finding on a line > 1.
- Every fixture has a finding after one or more blank lines.
- At least one fixture has a finding near EOF.
- Fixtures use anonymized / synthetic data only (no real PII or secrets).

Call sites covered:
1. ``infrastructure.py:621``  — ``text[: m.start()].count("\\n") + 1``
2. ``regex_pii.py:491``       — ``text[: m.start()].count("\\n") + 1`` (_run_detector)
3. ``regex_pii.py:515``       — ``text[: match.start].count("\\n") + 1`` (phonenumbers path)
4. ``secrets_regex.py:1182``  — ``text[:content_start].count("\\n") + 1`` (group-1 offset)
5. ``presidio_pii.py:788``    — ``text[:start].count("\\n") + 1`` — SKIPPED (spaCy/Presidio
                               not installed in this environment; see pytest skip marker)

Presidio note: The presidio_pii call site is structurally different (per-result loop inside
_analyze_text, not per-match finditer).  The skip is intentional — the test marks the site
as uncovered in this env so the refactor author knows to manually verify or run the Presidio
integration suite in a capable environment.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from zeppelin.models import ScanContext

# ---------------------------------------------------------------------------
# Availability probes
# ---------------------------------------------------------------------------

try:
    import spacy
    from presidio_analyzer import AnalyzerEngine  # noqa: F401

    spacy.load("en_core_web_lg")
    _HAS_PRESIDIO = True
except (ImportError, OSError):
    _HAS_PRESIDIO = False

presidio_required = pytest.mark.skipif(
    not _HAS_PRESIDIO,
    reason="presidio + spacy en_core_web_lg not installed — call site 5 not exercised",
)

# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------


def _write_and_scan(plugin, filename: str, text: str) -> list:
    """Write *text* to a temp file and return plugin findings."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        ctx = ScanContext(root=Path(tmp), files=[Path(filename)])
        return plugin.scan(ctx)


# ---------------------------------------------------------------------------
# 1. infrastructure.py:621 — text[: m.start()].count("\n") + 1
# ---------------------------------------------------------------------------


class TestInfrastructureLineNumbers:
    """Characterize line_number for the infrastructure plugin.

    Call site: ``infrastructure.py:621``  ``text[: m.start()].count("\\n") + 1``

    Fixture layout (1-indexed):
      Line 1:  # Terraform configuration
      Line 2:  # Environment: staging
      Line 3:  (blank)
      Line 4:  resource aws_iam_role deploy {
      Line 5:    assume_role_policy = 'arn:aws:iam::123456789012:role/DeployRole'
      Line 6:  }
      Line 7:  (blank)
      Line 8:  (blank)
      Line 9:  # VPC setup -- near end of file
      Line 10: resource aws_subnet primary {
      Line 11:   cidr_block = '10.0.1.0/24'
      Line 12: }

    Expected findings:
      aws-arn    on line 5  (after a blank line)
      private-ip on line 11 (near EOF, after two blank lines)
    """

    # Fixture text — stored as class attribute so the baseline is readable here.
    FIXTURE = (
        "# Terraform configuration\n"
        "# Environment: staging\n"
        "\n"
        "resource aws_iam_role deploy {\n"
        "  assume_role_policy = 'arn:aws:iam::123456789012:role/DeployRole'\n"
        "}\n"
        "\n"
        "\n"
        "# VPC setup -- near end of file\n"
        "resource aws_subnet primary {\n"
        "  cidr_block = '10.0.1.0/24'\n"
        "}\n"
    )

    def _plugin(self):
        from zeppelin.plugins.infrastructure import InfrastructurePlugin

        plugin = InfrastructurePlugin()
        plugin.configure({"enabled_detectors": ["private-ip", "aws-arn"]})
        return plugin

    def test_aws_arn_line_number(self):
        """infrastructure.py:621 — aws-arn finding is on line 5."""
        findings = _write_and_scan(self._plugin(), "main.tf", self.FIXTURE)
        arn_findings = [f for f in findings if f.rule_id == "aws-arn"]
        assert len(arn_findings) >= 1
        assert arn_findings[0].line_number == 5

    def test_private_ip_near_eof_line_number(self):
        """infrastructure.py:621 — private-ip (inside CIDR) near EOF is on line 11."""
        findings = _write_and_scan(self._plugin(), "main.tf", self.FIXTURE)
        ip_findings = [f for f in findings if f.rule_id == "private-ip"]
        assert len(ip_findings) >= 1
        # cidr_block line is line 11; private-ip fires on the host portion of the CIDR
        line_numbers = {f.line_number for f in ip_findings}
        assert 11 in line_numbers

    def test_all_line_numbers_are_exact(self):
        """infrastructure.py:621 — snapshot of all expected (rule_id, line_number) pairs."""
        findings = _write_and_scan(self._plugin(), "main.tf", self.FIXTURE)
        actual = {(f.rule_id, f.line_number) for f in findings}
        # Both expected findings must be present at their exact lines.
        assert ("aws-arn", 5) in actual
        assert ("private-ip", 11) in actual


# ---------------------------------------------------------------------------
# 2. regex_pii.py:491 — text[: m.start()].count("\n") + 1  (_run_detector)
# ---------------------------------------------------------------------------


class TestRegexPiiLineNumbers:
    """Characterize line_number for the regex_pii plugin (_run_detector path).

    Call site: ``regex_pii.py:491``  ``text[: m.start()].count("\\n") + 1``

    Fixture layout (1-indexed):
      Line 1:  # Workforce register
      Line 2:  # Department: Finance
      Line 3:  (blank)
      Line 4:  bsn: 123456782
      Line 5:  email: ops@acme-corp.nl
      Line 6:  (blank)
      Line 7:  (blank)
      Line 8:  # Archived entry near EOF
      Line 9:  bsn: 200000007

    BSN checksums:
      123456782 — 9*1+8*2+7*3+6*4+5*5+4*6+3*7+2*8+(-1)*2=154; 154%11=0 (valid)
      200000007 — 9*2+8*0+7*0+6*0+5*0+4*0+3*0+2*0+(-1)*7=11; 11%11=0 (valid)

    Expected findings:
      bsn   on line 4  (first finding, non-trivial line)
      email on line 5  (adjacent, non-trivial line)
      bsn   on line 9  (near EOF, after two blank lines)
    """

    FIXTURE = (
        "# Workforce register\n"
        "# Department: Finance\n"
        "\n"
        "bsn: 123456782\n"
        "email: ops@acme-corp.nl\n"
        "\n"
        "\n"
        "# Archived entry near EOF\n"
        "bsn: 200000007\n"
    )

    def _plugin(self):
        from zeppelin.plugins.regex_pii import RegexPiiPlugin

        plugin = RegexPiiPlugin()
        plugin.configure({"enabled_detectors": ["bsn", "email"]})
        return plugin

    def test_bsn_line_4(self):
        """regex_pii.py:491 — first BSN is on line 4."""
        findings = _write_and_scan(self._plugin(), "register.txt", self.FIXTURE)
        bsn_findings = sorted(
            [f for f in findings if f.rule_id == "bsn"], key=lambda f: f.line_number
        )
        assert len(bsn_findings) >= 1
        assert bsn_findings[0].line_number == 4

    def test_email_line_5(self):
        """regex_pii.py:491 — email is on line 5."""
        findings = _write_and_scan(self._plugin(), "register.txt", self.FIXTURE)
        email_findings = [f for f in findings if f.rule_id == "email"]
        assert len(email_findings) >= 1
        assert email_findings[0].line_number == 5

    def test_second_bsn_near_eof_line_9(self):
        """regex_pii.py:491 — second BSN (near EOF, after blank lines) is on line 9."""
        findings = _write_and_scan(self._plugin(), "register.txt", self.FIXTURE)
        bsn_findings = sorted(
            [f for f in findings if f.rule_id == "bsn"], key=lambda f: f.line_number
        )
        assert len(bsn_findings) >= 2
        assert bsn_findings[1].line_number == 9

    def test_all_line_numbers_are_exact(self):
        """regex_pii.py:491 — snapshot of all (rule_id, line_number) pairs."""
        findings = _write_and_scan(self._plugin(), "register.txt", self.FIXTURE)
        actual = {(f.rule_id, f.line_number) for f in findings}
        assert ("bsn", 4) in actual
        assert ("email", 5) in actual
        assert ("bsn", 9) in actual


# ---------------------------------------------------------------------------
# 3. regex_pii.py:515 — text[: match.start].count("\n") + 1  (phonenumbers)
# ---------------------------------------------------------------------------


class TestRegexPiiPhoneLineNumbers:
    """Characterize line_number for the phonenumbers path in regex_pii.

    Call site: ``regex_pii.py:515``  ``text[: match.start].count("\\n") + 1``
    Note: ``match.start`` is a property on phonenumbers.PhoneNumberMatch (not a method),
    holding the integer start offset of the match in the text.

    Fixture layout (1-indexed):
      Line 1:  # Contact directory
      Line 2:  # Internal use only
      Line 3:  (blank)
      Line 4:  lead: +31612345678
      Line 5:  manager: +4930123456
      Line 6:  (blank)
      Line 7:  (blank)
      Line 8:  # Remote team
      Line 9:  support: +12125551234

    Expected findings (rule_id=phone):
      line 4  — Dutch mobile (+31612345678)
      line 5  — German number (+4930123456)
      line 9  — US number near EOF (+12125551234)
    """

    FIXTURE = (
        "# Contact directory\n"
        "# Internal use only\n"
        "\n"
        "lead: +31612345678\n"
        "manager: +4930123456\n"
        "\n"
        "\n"
        "# Remote team\n"
        "support: +12125551234\n"
    )

    def _plugin(self):
        from zeppelin.plugins.regex_pii import RegexPiiPlugin

        plugin = RegexPiiPlugin()
        plugin.configure({"enabled_detectors": ["phone"]})
        return plugin

    def _phone_findings(self, findings: list) -> list:
        return sorted(
            [f for f in findings if f.rule_id == "phone"],
            key=lambda f: f.line_number,
        )

    def test_dutch_phone_line_4(self):
        """regex_pii.py:515 — Dutch mobile on line 4."""
        findings = _write_and_scan(self._plugin(), "contacts.txt", self.FIXTURE)
        phone_findings = self._phone_findings(findings)
        assert len(phone_findings) >= 1
        assert phone_findings[0].line_number == 4

    def test_german_phone_line_5(self):
        """regex_pii.py:515 — German number on line 5."""
        findings = _write_and_scan(self._plugin(), "contacts.txt", self.FIXTURE)
        phone_findings = self._phone_findings(findings)
        assert len(phone_findings) >= 2
        assert phone_findings[1].line_number == 5

    def test_us_phone_near_eof_line_9(self):
        """regex_pii.py:515 — US number near EOF (after blank lines) on line 9."""
        findings = _write_and_scan(self._plugin(), "contacts.txt", self.FIXTURE)
        phone_findings = self._phone_findings(findings)
        assert len(phone_findings) >= 3
        assert phone_findings[2].line_number == 9

    def test_all_line_numbers_are_exact(self):
        """regex_pii.py:515 — snapshot of all (rule_id, line_number) pairs."""
        findings = _write_and_scan(self._plugin(), "contacts.txt", self.FIXTURE)
        phone_lines = [f.line_number for f in self._phone_findings(findings)]
        assert phone_lines == [4, 5, 9]


# ---------------------------------------------------------------------------
# 4. secrets_regex.py:1182 — text[:content_start].count("\n") + 1
#
# The ``content_start`` is ``m.start(1)`` when group 1 is present, else
# ``m.start()``.  The hardcoded-secret pattern begins with [^\w] (which
# matches the preceding newline), so group 0 starts one character BEFORE
# group 1.  This means ``content_start`` differs from ``m.start()`` and
# the line number is computed from group 1, not group 0 — the critical
# case that distinguishes this call site from the others.
# ---------------------------------------------------------------------------


class TestSecretsRegexLineNumbers:
    """Characterize line_number for the secrets_regex plugin.

    Call site: ``secrets_regex.py:1182``  ``text[:content_start].count("\\n") + 1``

    The hardcoded-secret pattern has ``[^\\w]`` before group 1, so:
      - ``m.start()`` points to the preceding newline (one line earlier).
      - ``m.start(1)`` / ``content_start`` points to the actual secret line.

    This test specifically verifies that the GROUP-1 offset is used (not group 0),
    since a naive ``m.start()`` would return line 4 and 8 instead of 5 and 9.

    Fixture layout (1-indexed):
      Line 1:  # Application configuration
      Line 2:  (blank)
      Line 3:  DEBUG = False
      Line 4:  (blank)
      Line 5:  secret_key = 'xK9mP2vL5nQ7wR8tY3zA6bC1dE4fG0hJ2kMnOpQrStUvWxYz'
      Line 6:  (blank)
      Line 7:  (blank)
      Line 8:  # Worker config
      Line 9:  api_token = 'hJ5kL9mN3pQ7rS1tU4vW8xY2zA6bC0dE3fG7iJkLmNoPqRs'

    Expected findings (rule_id=hardcoded-secret):
      line 5  — secret_key (group 1 starts at line 5, NOT the preceding blank line 4)
      line 9  — api_token  (group 1 starts at line 9, NOT the preceding comment line 8)
    """

    FIXTURE = (
        "# Application configuration\n"
        "\n"
        "DEBUG = False\n"
        "\n"
        "secret_key = 'xK9mP2vL5nQ7wR8tY3zA6bC1dE4fG0hJ2kMnOpQrStUvWxYz'\n"
        "\n"
        "\n"
        "# Worker config\n"
        "api_token = 'hJ5kL9mN3pQ7rS1tU4vW8xY2zA6bC0dE3fG7iJkLmNoPqRs'\n"
    )

    def _plugin(self):
        from zeppelin.plugins.secrets_regex import SecretsRegexPlugin

        plugin = SecretsRegexPlugin()
        plugin.configure({"enabled_detectors": ["hardcoded-secret"]})
        return plugin

    def test_secret_key_line_5_not_line_4(self):
        """secrets_regex.py:1182 — group-1 offset: secret_key is on line 5 (not 4).

        If the implementation mistakenly uses m.start() (group 0 = preceding newline)
        it would report line 4 instead of 5.  This test catches that regression.
        """
        findings = _write_and_scan(self._plugin(), "config.py", self.FIXTURE)
        hs_findings = sorted(
            [f for f in findings if f.rule_id == "hardcoded-secret"],
            key=lambda f: f.line_number,
        )
        assert len(hs_findings) >= 1
        assert hs_findings[0].line_number == 5

    def test_api_token_near_eof_line_9_not_line_8(self):
        """secrets_regex.py:1182 — group-1 offset: api_token near EOF is on line 9 (not 8).

        If the implementation mistakenly uses m.start() it would report line 8 instead of 9.
        """
        findings = _write_and_scan(self._plugin(), "config.py", self.FIXTURE)
        hs_findings = sorted(
            [f for f in findings if f.rule_id == "hardcoded-secret"],
            key=lambda f: f.line_number,
        )
        assert len(hs_findings) >= 2
        assert hs_findings[1].line_number == 9

    def test_all_line_numbers_are_exact(self):
        """secrets_regex.py:1182 — snapshot of all (rule_id, line_number) pairs."""
        findings = _write_and_scan(self._plugin(), "config.py", self.FIXTURE)
        hs_lines = sorted([f.line_number for f in findings if f.rule_id == "hardcoded-secret"])
        assert hs_lines == [5, 9]


# ---------------------------------------------------------------------------
# 5. presidio_pii.py:788 — text[:start].count("\n") + 1  — SKIPPED
# ---------------------------------------------------------------------------


@presidio_required
class TestPresidioPiiLineNumbers:
    """Characterize line_number for the presidio_pii plugin.

    Call site: ``presidio_pii.py:788``  ``text[:start].count("\\n") + 1``

    SKIPPED in environments without spaCy en_core_web_lg + Presidio.
    When Presidio is available this test must be extended with a multi-line
    fixture that produces PERSON or LOCATION findings at known non-line-1
    positions.

    The migration for this call site is structurally different: Decision 5
    in design.md requires building the index once in ``_analyze_text`` and
    threading it into ``_make_finding`` as a parameter, rather than a lazy
    per-match approach.
    """

    FIXTURE = (
        "# Patient records\n"
        "# Synthetic data only\n"
        "\n"
        "Patient: Thomas Bergmann\n"
        "Referred by: Klaus Mueller\n"
        "\n"
        "\n"
        "# Archived record\n"
        "Contact: Maria Elena Rodriguez\n"
    )

    def _plugin(self):
        from zeppelin.plugins.presidio_pii import PresidioPiiPlugin

        plugin = PresidioPiiPlugin()
        plugin.configure({})
        return plugin

    def test_person_findings_have_correct_line_numbers(self):
        """presidio_pii.py:788 — PERSON findings at non-line-1 positions.

        Fixture layout (1-indexed):
          Line 1:  # Patient records
          Line 2:  # Synthetic data only
          Line 3:  (blank)
          Line 4:  Patient: Thomas Bergmann
          Line 5:  Referred by: Klaus Mueller
          Line 6:  (blank)
          Line 7:  (blank)
          Line 8:  # Archived record
          Line 9:  Contact: Maria Elena Rodriguez

        Expected (rule_id=person-name):
          line 4  — Thomas Bergmann  (Tier 1: context keyword "Patient:")
          line 5  — Klaus Mueller    (Tier 2: 2 significant words)
          line 9  — Maria Elena Rodriguez  (near EOF, after blank lines; Tier 2)
        """
        findings = _write_and_scan(self._plugin(), "records.txt", self.FIXTURE)
        person_findings = sorted(
            [f for f in findings if f.rule_id == "person-name"],
            key=lambda f: f.line_number,
        )
        # All findings must be after line 1 (they are on lines 4, 5, 9)
        assert all(f.line_number > 1 for f in person_findings), (
            f"Expected all person-name findings after line 1, got: "
            f"{[(f.match, f.line_number) for f in person_findings]}"
        )
        line_numbers = [f.line_number for f in person_findings]
        assert line_numbers == [4, 5, 9], (
            f"Expected person-name on lines [4, 5, 9], got {line_numbers} "
            f"(matches: {[f.match for f in person_findings]})"
        )
