"""Integration tests for the structured_pii plugin.

Tests exercise the plugin interface contract, configuration handling,
column classification, value heuristics, pii_dataset flagging, and
full-sample-data scenarios.  All names, addresses, and dates used
here are obviously synthetic — no real PII.

Organized into:
  - TestPluginInterface
  - TestPluginConfiguration
  - TestNameDetection
  - TestAmbiguousNameDetection
  - TestAddressDetection
  - TestDobDetection
  - TestValueHeuristics
  - TestSkippedSubtypes
  - TestPiiDatasetFlag
  - TestCamelCaseHeaders
  - TestNonCsvFiles
  - TestEdgeCases
  - TestOktaUsersIntegration
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from tests import binary_samples
from zeppelin.models import Category, ScanContext, Severity
from zeppelin.plugins.base import ScannerPlugin
from zeppelin.plugins.structured_pii import StructuredPiiPlugin

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_context(tmp: str, files: dict[str, str]) -> ScanContext:
    """Write files to a temp directory and return a ScanContext for them.

    Args:
        tmp: Path to an existing temporary directory.
        files: Mapping of relative filename -> text content.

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
# TestPluginInterface
# ---------------------------------------------------------------------------


class TestPluginInterface:
    """The plugin must satisfy the ScannerPlugin protocol."""

    def test_satisfies_protocol(self):
        assert isinstance(StructuredPiiPlugin(), ScannerPlugin)

    def test_name_and_version(self):
        plugin = StructuredPiiPlugin()
        assert plugin.name == "structured_pii"
        assert plugin.version == "0.2.2"

    def test_categories(self):
        plugin = StructuredPiiPlugin()
        assert plugin.categories == [Category.PII]


# ---------------------------------------------------------------------------
# TestPluginConfiguration
# ---------------------------------------------------------------------------


class TestPluginConfiguration:
    def test_default_config_does_not_raise(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})  # must not raise

    def test_custom_confidence_values_are_used(self):
        plugin = StructuredPiiPlugin()
        plugin.configure(
            {
                "name_confidence": 0.80,
                "name_ambiguous_confidence": 0.10,
                "address_confidence": 0.50,
                "dob_confidence": 0.55,
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,last_name\nAlice,Bakker\n"
            ctx = _make_context(tmp, {"people.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings, "Expected at least one name finding"
        assert all(f.confidence == pytest.approx(0.80) for f in name_findings)

    def test_custom_pii_dataset_threshold_respected(self):
        """A threshold of 2 means 2 PII columns trigger pii_dataset flag."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"pii_dataset_threshold": 2})

        with tempfile.TemporaryDirectory() as tmp:
            # Only 2 PII columns (first_name, last_name) — threshold is 2
            csv_content = "first_name,last_name,amount\nAlice,Bakker,100\n"
            ctx = _make_context(tmp, {"people.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings, "Expected findings"
        assert any(f.metadata.get("pii_dataset") for f in findings)


# ---------------------------------------------------------------------------
# TestNameDetection
# ---------------------------------------------------------------------------


class TestNameDetection:
    """Columns classified as 'name' subtype generate column-inferred-name findings."""

    def test_first_name_and_last_name_columns_generate_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            # email is intentionally included: regex_pii handles it, not structured_pii
            csv_content = "firstName,lastName,email\nJan,de Vries,jan@test.nl\n"
            ctx = _make_context(tmp, {"users.csv": csv_content})
            findings = plugin.scan(ctx)

        rule_ids = {f.rule_id for f in findings}
        assert "column-inferred-name" in rule_ids

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        # firstName (col 0) and lastName (col 1) should both be found
        col_indices = {f.csv_column_index for f in name_findings}
        assert 0 in col_indices, "Expected finding for firstName column (index 0)"
        assert 1 in col_indices, "Expected finding for lastName column (index 1)"

    def test_email_column_not_flagged_by_structured_pii(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "firstName,lastName,email\nJan,de Vries,jan@test.nl\n"
            ctx = _make_context(tmp, {"users.csv": csv_content})
            findings = plugin.scan(ctx)

        # Email is handled by regex_pii — structured_pii must not produce a
        # finding for column index 2 (email)
        email_findings = [f for f in findings if f.csv_column_index == 2]
        assert email_findings == [], "structured_pii must not flag email columns"

    def test_name_finding_rule_id(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nAlice,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings
        assert all(f.rule_id == "column-inferred-name" for f in name_findings)

    def test_name_finding_category_and_severity(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,last_name\nBob,Jansen\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings
        for f in findings:
            assert f.category == Category.PII
            assert f.severity == Severity.HIGH

    def test_name_finding_confidence(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nAlice,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.70) for f in name_findings)

    def test_name_finding_column_index_set_correctly(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "id,first_name,last_name\n1,Alice,Jansen\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        col_indices = {f.csv_column_index for f in findings}
        assert 1 in col_indices, "first_name is column 1"
        assert 2 in col_indices, "last_name is column 2"
        assert 0 not in col_indices, "id column must not be flagged"


# ---------------------------------------------------------------------------
# TestAmbiguousNameDetection
# ---------------------------------------------------------------------------


class TestAmbiguousNameDetection:
    """Columns named just 'name' get name_ambiguous subtype at low confidence."""

    def test_name_column_generates_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "name,value,description\nJan,some_val,notes\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings, "Expected a finding for the 'name' column"

    def test_name_column_confidence_is_low(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "name,value\nJan,x\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [
            f for f in findings if f.rule_id == "column-inferred-name" and f.csv_column_index == 0
        ]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.35) for f in name_findings)


# ---------------------------------------------------------------------------
# TestAddressDetection
# ---------------------------------------------------------------------------


class TestAddressDetection:
    """Address columns (street, city, zip, etc.) generate column-inferred-address findings."""

    def test_address_columns_generate_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "streetAddress,city,zipCode\nKeizersgracht 123,Amsterdam,1017 AB\n"
            ctx = _make_context(tmp, {"addresses.csv": csv_content})
            findings = plugin.scan(ctx)

        rule_ids = {f.rule_id for f in findings}
        assert "column-inferred-address" in rule_ids

    def test_address_finding_confidence(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "city,id\nAmsterdam,1\n"
            ctx = _make_context(tmp, {"cities.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.confidence == pytest.approx(0.60) for f in addr_findings)

    def test_address_finding_rule_id(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "street_address,city\nMain Street 1,Berlin\n"
            ctx = _make_context(tmp, {"addr.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings
        assert all(f.rule_id == "column-inferred-address" for f in findings)

    def test_address_finding_severity(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "city,id\nAmsterdam,1\n"
            ctx = _make_context(tmp, {"cities.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.severity == Severity.MEDIUM for f in addr_findings)


# ---------------------------------------------------------------------------
# TestDobDetection
# ---------------------------------------------------------------------------


class TestDobDetection:
    """DOB columns (date_of_birth, birthday, etc.) generate column-inferred-dob findings."""

    def test_dob_column_generates_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "firstName,date_of_birth\nJan,1990-05-15\n"
            ctx = _make_context(tmp, {"people.csv": csv_content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "column-inferred-dob"]
        assert dob_findings, "Expected a DOB finding"

    def test_dob_finding_confidence(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "date_of_birth,id\n1985-11-22,1\n"
            ctx = _make_context(tmp, {"dob.csv": csv_content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "column-inferred-dob"]
        assert dob_findings
        assert all(f.confidence == pytest.approx(0.65) for f in dob_findings)

    def test_dob_finding_rule_id(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "birthday,id\n1992-03-07,1\n"
            ctx = _make_context(tmp, {"bdays.csv": csv_content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "column-inferred-dob"]
        assert dob_findings
        assert all(f.rule_id == "column-inferred-dob" for f in dob_findings)

    def test_dob_finding_severity(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "date_of_birth,id\n1990-05-15,1\n"
            ctx = _make_context(tmp, {"dob.csv": csv_content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "column-inferred-dob"]
        assert dob_findings
        assert all(f.severity == Severity.MEDIUM for f in dob_findings)


# ---------------------------------------------------------------------------
# TestValueHeuristics
# ---------------------------------------------------------------------------


class TestValueHeuristics:
    """Each subtype has a heuristic to skip non-PII cell values."""

    # --- Name heuristics ---

    def test_empty_cell_in_name_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\n,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_na_in_name_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nN/A,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_test_placeholder_in_name_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nTEST,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_purely_numeric_value_in_name_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\n12345,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_plausible_name_with_letters_generates_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "last_name,id\nde Vries,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings, "Expected a finding for 'de Vries' in last_name column"

    def test_dash_placeholder_in_name_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\n-,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    # --- DOB heuristics ---

    def test_empty_cell_in_dob_column_no_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "date_of_birth,id\n,1\n"
            ctx = _make_context(tmp, {"dob.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_date_with_digits_in_dob_column_generates_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "date_of_birth,id\n1990-05-15,1\n"
            ctx = _make_context(tmp, {"dob.csv": csv_content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "column-inferred-dob"]
        assert dob_findings


# ---------------------------------------------------------------------------
# TestSkippedSubtypes
# ---------------------------------------------------------------------------


class TestSkippedSubtypes:
    """Subtypes handled by regex_pii must not generate findings from structured_pii."""

    def test_email_column_skipped(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "email,id\njan@test.nl,1\n"
            ctx = _make_context(tmp, {"emails.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_phone_column_skipped(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "phone,id\n+31612345678,1\n"
            ctx = _make_context(tmp, {"phones.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_ssn_column_skipped(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "ssn,id\n123-45-6789,1\n"
            ctx = _make_context(tmp, {"ssns.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []


# ---------------------------------------------------------------------------
# TestPiiDatasetFlag
# ---------------------------------------------------------------------------


class TestPiiDatasetFlag:
    """pii_dataset metadata flag is set when PII column count >= threshold (default 3)."""

    def test_five_pii_columns_sets_pii_dataset_flag(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            # 5 PII columns: first_name, last_name, email, phone, city
            # email and phone are skipped by structured_pii but still count
            # toward the PII column count used for the dataset threshold.
            csv_content = (
                "first_name,last_name,email,phone,city\n"
                "Alice,Jansen,alice@test.nl,+31612345678,Amsterdam\n"
            )
            ctx = _make_context(tmp, {"people.csv": csv_content})
            findings = plugin.scan(ctx)

        # Only name and city columns produce findings; all should have pii_dataset=True
        assert findings, "Expected findings from name and address columns"
        for f in findings:
            assert f.metadata.get("pii_dataset") is True, (
                f"Expected pii_dataset=True on finding {f.rule_id} col {f.csv_column_index}"
            )

    def test_two_pii_columns_does_not_set_pii_dataset_flag(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            # Only 2 PII columns — below default threshold of 3
            csv_content = "first_name,email\nAlice,alice@test.nl\n"
            ctx = _make_context(tmp, {"people.csv": csv_content})
            findings = plugin.scan(ctx)

        # first_name column will generate a finding; email is skipped.
        # pii_dataset must NOT be set (only 2 PII columns, threshold is 3).
        for f in findings:
            assert f.metadata.get("pii_dataset") is not True, (
                "pii_dataset flag must not be set with only 2 PII columns"
            )


# ---------------------------------------------------------------------------
# TestCamelCaseHeaders
# ---------------------------------------------------------------------------


class TestCamelCaseHeaders:
    """camelCase headers must be normalized correctly so the registry can classify them."""

    def test_first_name_camel_case_recognized_as_name(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "firstName,id\nAlice,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings, "firstName must be recognized as a name column"
        assert any(f.rule_id == "column-inferred-name" for f in findings)

    def test_street_address_camel_case_recognized_as_address(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "streetAddress,id\nMain Street 1,1\n"
            ctx = _make_context(tmp, {"addr.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings, "streetAddress must be recognized as an address column"
        assert any(f.rule_id == "column-inferred-address" for f in findings)

    def test_mobile_phone_camel_case_skipped(self):
        # mobilePhone normalizes to mobile_phone; "mobile" is a phone subtype
        # which regex_pii handles — structured_pii must not flag it.
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "mobilePhone,id\n+31612345678,1\n"
            ctx = _make_context(tmp, {"phones.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == [], "mobilePhone is a phone subtype — must be skipped"


# ---------------------------------------------------------------------------
# TestNonCsvFiles
# ---------------------------------------------------------------------------


class TestNonStructuredFiles:
    """Non-structured files (not CSV/JSON/YAML) must produce no findings."""

    @pytest.mark.parametrize(
        "filename,content",
        [
            ("app.py", "first_name = 'Alice'\nlast_name = 'Sample'\n"),
            ("readme.txt", "first_name: Alice\nlast_name: Sample\n"),
            ("data.xml", "<first_name>Alice</first_name>\n"),
        ],
    )
    def test_non_structured_file_no_findings(self, filename, content):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {filename: content})
            findings = plugin.scan(ctx)

        assert findings == [], f"Expected no findings for {filename}"

    def test_json_file_now_produces_findings(self):
        """JSON files with PII keys should produce findings (new in v0.2.0)."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            content = '{"first_name": "Alice", "last_name": "Sample"}'
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        assert findings, "JSON files with PII keys should produce findings"
        assert all(f.rule_id == "key-inferred-name" for f in findings)

    def test_yaml_file_now_produces_findings(self):
        """YAML files with PII keys should produce findings (new in v0.2.0)."""
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            content = "first_name: Alice\nlast_name: Sample\n"
            ctx = _make_context(tmp, {"settings.yaml": content})
            findings = plugin.scan(ctx)

        assert findings, "YAML files with PII keys should produce findings"
        assert all(f.rule_id == "key-inferred-name" for f in findings)


# ---------------------------------------------------------------------------
# TestEdgeCases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Edge cases around empty input, binary data, and size limits."""

    def test_csv_with_no_pii_columns_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "order_id,amount,status\n1001,99.99,shipped\n"
            ctx = _make_context(tmp, {"orders.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_all_numeric_first_row_no_findings(self):
        # All-numeric first row means no headers; plugin must return nothing
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "1001,2002,3003\n4004,5005,6006\n"
            ctx = _make_context(tmp, {"noheaders.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_empty_csv_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"empty.csv": ""})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_binary_file_with_csv_extension_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_path = root / "data.csv"
            bin_path.write_bytes(
                binary_samples.zip_archive("first_name,last_name\nAlice,Jansen\n")
            )
            ctx = ScanContext(root=root, files=[Path("data.csv")])
            findings = plugin.scan(ctx)

        assert findings == []

    def test_oversized_file_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({"max_file_size": 20})  # very small limit

        with tempfile.TemporaryDirectory() as tmp:
            # Content exceeds 20 bytes
            csv_content = "first_name,last_name\nAlice,Jansen\nBob,Bakker\n"
            ctx = _make_context(tmp, {"big.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_empty_files_list_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = ScanContext(root=Path(tmp), files=[])
            findings = plugin.scan(ctx)

        assert findings == []

    def test_multiple_data_rows_generate_one_finding_per_row(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nAlice,1\nBob,2\nCarol,3\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        # Three data rows in a name column should generate three findings
        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert len(name_findings) == 3

    def test_finding_line_number_matches_data_row(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nAlice,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings
        # Header is line 1; first data row is line 2
        assert name_findings[0].line_number == 2

    def test_finding_plugin_field_set_correctly(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nAlice,1\n"
            ctx = _make_context(tmp, {"names.csv": csv_content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "column-inferred-name"]
        assert name_findings
        assert all(f.plugin == "structured_pii" for f in name_findings)


# ---------------------------------------------------------------------------
# TestOktaUsersIntegration
# ---------------------------------------------------------------------------


class TestOktaUsersIntegration:
    """Full-sample integration test using an Okta-style user export CSV.

    This simulates a real-world scenario: a CSV exported from an identity
    provider containing a mix of PII, skipped (regex_pii-handled), and
    business columns.
    """

    OKTA_HEADERS = (
        "id,status,created,firstName,lastName,middleName,"
        "email,mobilePhone,streetAddress,city,state,zipCode,"
        "countryCode,department,manager"
    )
    OKTA_DATA_ROW = (
        "00x1abc,ACTIVE,2024-01-15,Jan,de Vries,A,"
        "jan@test.nl,+31612345678,Keizersgracht 123,Amsterdam,NH,1017 AB,"
        "NL,Engineering,mgr@test.nl"
    )

    @pytest.fixture
    def okta_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = f"{self.OKTA_HEADERS}\n{self.OKTA_DATA_ROW}\n"
            ctx = _make_context(tmp, {"okta_users_export.csv": csv_content})
            return plugin.scan(ctx)

    def test_first_name_column_generates_finding(self, okta_findings):
        # firstName -> normalized to first_name -> name subtype
        name_findings = [f for f in okta_findings if f.rule_id == "column-inferred-name"]
        col_indices = {f.csv_column_index for f in name_findings}
        assert 3 in col_indices, "firstName is column index 3"

    def test_last_name_column_generates_finding(self, okta_findings):
        name_findings = [f for f in okta_findings if f.rule_id == "column-inferred-name"]
        col_indices = {f.csv_column_index for f in name_findings}
        assert 4 in col_indices, "lastName is column index 4"

    def test_middle_name_column_generates_finding(self, okta_findings):
        name_findings = [f for f in okta_findings if f.rule_id == "column-inferred-name"]
        col_indices = {f.csv_column_index for f in name_findings}
        assert 5 in col_indices, "middleName is column index 5"

    def test_street_address_column_generates_finding(self, okta_findings):
        addr_findings = [f for f in okta_findings if f.rule_id == "column-inferred-address"]
        col_indices = {f.csv_column_index for f in addr_findings}
        assert 8 in col_indices, "streetAddress is column index 8"

    def test_city_column_generates_finding(self, okta_findings):
        addr_findings = [f for f in okta_findings if f.rule_id == "column-inferred-address"]
        col_indices = {f.csv_column_index for f in addr_findings}
        assert 9 in col_indices, "city is column index 9"

    def test_zip_code_column_generates_finding(self, okta_findings):
        addr_findings = [f for f in okta_findings if f.rule_id == "column-inferred-address"]
        col_indices = {f.csv_column_index for f in addr_findings}
        assert 11 in col_indices, "zipCode is column index 11"

    def test_email_column_not_flagged(self, okta_findings):
        # email (col 6) is handled by regex_pii — structured_pii must skip it
        email_findings = [f for f in okta_findings if f.csv_column_index == 6]
        assert email_findings == [], "email column (index 6) must not be flagged"

    def test_mobile_phone_column_not_flagged(self, okta_findings):
        # mobilePhone (col 7) normalizes to mobile_phone -> phone subtype -> skipped
        phone_findings = [f for f in okta_findings if f.csv_column_index == 7]
        assert phone_findings == [], "mobilePhone column (index 7) must not be flagged"

    def test_pii_dataset_flag_set(self, okta_findings):
        # Many PII columns (well above default threshold of 3) -> pii_dataset=True
        assert okta_findings, "Expected at least one finding"
        for f in okta_findings:
            assert f.metadata.get("pii_dataset") is True, (
                f"Expected pii_dataset=True; got metadata={f.metadata}"
            )

    def test_state_column_not_flagged(self, okta_findings):
        # state (col 10) is intentionally a business header, not PII
        state_findings = [f for f in okta_findings if f.csv_column_index == 10]
        assert state_findings == [], "state column must not be flagged (it is a business header)"

    def test_department_column_not_flagged(self, okta_findings):
        # department (col 13) is not a PII keyword
        dept_findings = [f for f in okta_findings if f.csv_column_index == 13]
        assert dept_findings == [], "department column must not be flagged"

    def test_manager_column_not_flagged(self, okta_findings):
        # manager (col 14) is not a PII keyword
        mgr_findings = [f for f in okta_findings if f.csv_column_index == 14]
        assert mgr_findings == [], "manager column must not be flagged"


# ---------------------------------------------------------------------------
# TestJsonNameDetection
# ---------------------------------------------------------------------------


class TestJsonNameDetection:
    """Tabular JSON (array of objects) with PII keys generates key-inferred findings."""

    @pytest.fixture
    def json_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl"}]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            return plugin.scan(ctx)

    def test_first_name_generates_key_inferred_name(self, json_findings):
        matches = [f.match for f in json_findings if f.rule_id == "key-inferred-name"]
        assert "Jan" in matches, "Expected finding for 'Jan' under first_name key"

    def test_last_name_generates_key_inferred_name(self, json_findings):
        matches = [f.match for f in json_findings if f.rule_id == "key-inferred-name"]
        assert "de Vries" in matches, "Expected finding for 'de Vries' under last_name key"

    def test_email_not_flagged_by_structured_pii(self, json_findings):
        # email is handled by regex_pii — structured_pii must not flag it
        email_findings = [f for f in json_findings if "jan@test.nl" in f.match]
        assert email_findings == [], "structured_pii must not flag email values in JSON"

    def test_confidence_includes_sibling_boost(self, json_findings):
        # first_name, last_name, email = 3 PII keys → sibling_count=3 → boost=0.10
        # name base = 0.70 → final = 0.80
        name_findings = [f for f in json_findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.80) for f in name_findings), (
            "3 PII siblings → boost=0.10 → 0.70 + 0.10 = 0.80"
        )

    def test_co_occurrence_applied_in_metadata(self, json_findings):
        name_findings = [f for f in json_findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.metadata.get("co_occurrence_applied") is True for f in name_findings)

    def test_category_is_pii(self, json_findings):
        assert json_findings
        assert all(f.category == Category.PII for f in json_findings)

    def test_severity_is_high_for_names(self, json_findings):
        name_findings = [f for f in json_findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.severity == Severity.HIGH for f in name_findings)


# ---------------------------------------------------------------------------
# TestYamlNameDetection
# ---------------------------------------------------------------------------


class TestYamlNameDetection:
    """Tabular YAML (sequence of mappings) with PII keys generates key-inferred findings."""

    SIMPLE_YAML = "- first_name: Jan\n  last_name: de Vries\n  email: jan@test.nl\n"

    TEAM_DIRECTORY_YAML = (
        "members:\n"
        "  - first_name: Jan\n"
        "    last_name: de Vries\n"
        "    email: jan@test.nl\n"
        '    phone: "+31612345678"\n'
        "    city: Amsterdam\n"
        '    date_of_birth: "1988-04-12"\n'
    )

    def test_first_name_generates_key_inferred_name(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.SIMPLE_YAML})
            findings = plugin.scan(ctx)

        matches = [f.match for f in findings if f.rule_id == "key-inferred-name"]
        assert "Jan" in matches

    def test_last_name_generates_key_inferred_name(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.SIMPLE_YAML})
            findings = plugin.scan(ctx)

        matches = [f.match for f in findings if f.rule_id == "key-inferred-name"]
        assert "de Vries" in matches

    def test_email_not_flagged_by_structured_pii(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.SIMPLE_YAML})
            findings = plugin.scan(ctx)

        email_findings = [f for f in findings if "jan@test.nl" in f.match]
        assert email_findings == [], "structured_pii must not flag email values in YAML"

    def test_confidence_includes_sibling_boost(self):
        # first_name, last_name, email = 3 PII keys → sibling_count=3 → boost=0.10
        # name base = 0.70 → final = 0.80
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.SIMPLE_YAML})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.80) for f in name_findings)

    def test_team_directory_first_name_finding(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        # first_name → name subtype
        matches = [f.match for f in findings if f.rule_id == "key-inferred-name"]
        assert "Jan" in matches

    def test_team_directory_last_name_finding(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        matches = [f.match for f in findings if f.rule_id == "key-inferred-name"]
        assert "de Vries" in matches

    def test_team_directory_city_finding(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        addr_matches = [f.match for f in findings if f.rule_id == "key-inferred-address"]
        assert "Amsterdam" in addr_matches

    def test_team_directory_dob_finding(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        dob_matches = [f.match for f in findings if f.rule_id == "key-inferred-dob"]
        assert "1988-04-12" in dob_matches

    def test_team_directory_email_not_flagged(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        # email is handled by regex_pii
        email_findings = [f for f in findings if "jan@test.nl" in f.match]
        assert email_findings == []

    def test_team_directory_phone_not_flagged(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"team.yaml": self.TEAM_DIRECTORY_YAML})
            findings = plugin.scan(ctx)

        # phone is handled by regex_pii
        phone_findings = [f for f in findings if "+31612345678" in f.match]
        assert phone_findings == []


# ---------------------------------------------------------------------------
# TestNonTabularJsonYaml
# ---------------------------------------------------------------------------


class TestNonTabularJsonYaml:
    """Non-tabular JSON/YAML (nested dicts) — each mapping is analysed independently."""

    def test_nested_name_key_generates_finding(self):
        # {"admin": {"name": "Jan", "email": "jan@test.nl"}}
        # inner mapping: name(name_ambiguous) + email(email) = 2 PII keys
        # boost = (2-1)*0.05 = 0.05; base = 0.35 → 0.40
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"admin": {"name": "Jan", "email": "jan@test.nl"}}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings, "Expected key-inferred-name finding for 'Jan' under 'name' key"
        assert "Jan" in [f.match for f in name_findings]

    def test_ambiguous_name_key_has_low_base_confidence(self):
        # "name" key → name_ambiguous subtype → base confidence 0.35
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"admin": {"name": "Jan", "email": "jan@test.nl"}}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        # base 0.35 + boost 0.05 (2 PII siblings) = 0.40
        assert all(f.confidence == pytest.approx(0.40) for f in name_findings), (
            "ambiguous 'name' key with 1 email sibling: 0.35 + 0.05 = 0.40"
        )

    def test_co_occurrence_applied_in_nested_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"admin": {"name": "Jan", "email": "jan@test.nl"}}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        assert findings, "Expected at least one finding from nested mapping"
        assert all(f.metadata.get("co_occurrence_applied") is True for f in findings)


# ---------------------------------------------------------------------------
# TestSiblingCoOccurrence
# ---------------------------------------------------------------------------


class TestSiblingCoOccurrence:
    """The sibling boost formula scales with pii_sibling_count and caps at sibling_boost_cap."""

    def _scan_json_mapping(self, mapping_json: str) -> list:
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": mapping_json})
            return plugin.scan(ctx)

    def test_one_pii_key_no_boost(self):
        # name only: pii_sibling_count=1 → boost=0 → 0.35+0=0.35
        findings = self._scan_json_mapping('{"name": "Jan"}')
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.35) for f in name_findings)

    def test_two_pii_keys_boost_005(self):
        # name + email: pii_sibling_count=2 → boost=0.05 → 0.35+0.05=0.40
        findings = self._scan_json_mapping('{"name": "Jan", "email": "jan@test.nl"}')
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.40) for f in name_findings)

    def test_four_pii_keys_boost_015(self):
        # first_name + email + phone + date_of_birth: pii_sibling_count=4 → boost=0.15
        # first_name base=0.70 → 0.70+0.15=0.85
        content = (
            '{"first_name": "Jan", "email": "jan@test.nl",'
            ' "phone": "+31612345678", "date_of_birth": "1980-01-01"}'
        )
        findings = self._scan_json_mapping(content)
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.85) for f in name_findings)

    def test_seven_pii_keys_boost_capped(self):
        # 7 PII keys: boost = min(6*0.05, 0.30) = 0.30 (cap applied)
        # first_name base=0.70 → min(0.70+0.30, 0.95) = 0.95 (also capped at 0.95)
        content = (
            '{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl",'
            ' "phone": "+31612345678", "city": "Amsterdam",'
            ' "date_of_birth": "1980-01-01", "address": "Main St 1"}'
        )
        findings = self._scan_json_mapping(content)
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        # 0.70 + 0.30 = 1.00, capped at 0.95
        assert all(f.confidence == pytest.approx(0.95) for f in name_findings)


# ---------------------------------------------------------------------------
# TestKeyInferredRuleIds
# ---------------------------------------------------------------------------


class TestKeyInferredRuleIds:
    """JSON findings use key-inferred-* rule IDs; never column-inferred-* rule IDs."""

    def test_json_name_uses_key_inferred_rule_id(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[{"first_name": "Alice", "last_name": "Sample"}]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        assert findings
        name_findings = [f for f in findings if "name" in f.rule_id]
        assert all(f.rule_id == "key-inferred-name" for f in name_findings), (
            "JSON findings must use 'key-inferred-name', not 'column-inferred-name'"
        )

    def test_yaml_address_uses_key_inferred_rule_id(self):
        yaml = pytest.importorskip("yaml")  # noqa: F841
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = "city: Amsterdam\nstreet_address: Main Street 1\n"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"location.yaml": content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if "address" in f.rule_id]
        assert addr_findings
        assert all(f.rule_id == "key-inferred-address" for f in addr_findings), (
            "YAML findings must use 'key-inferred-address', not 'column-inferred-address'"
        )

    def test_json_dob_uses_key_inferred_dob_rule_id(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"date_of_birth": "1985-06-15"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"record.json": content})
            findings = plugin.scan(ctx)

        dob_findings = [f for f in findings if f.rule_id == "key-inferred-dob"]
        assert dob_findings, "date_of_birth key must produce key-inferred-dob finding"

    def test_json_findings_never_use_column_inferred_prefix(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[{"first_name": "Alice", "city": "Berlin", "date_of_birth": "1990-01-01"}]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            findings = plugin.scan(ctx)

        assert findings
        assert all(not f.rule_id.startswith("column-inferred-") for f in findings), (
            "JSON findings must never use column-inferred-* rule IDs"
        )


# ---------------------------------------------------------------------------
# TestJsonYamlPiiDatasetFlag
# ---------------------------------------------------------------------------


class TestJsonYamlPiiDatasetFlag:
    """pii_dataset metadata flag is set when pii_sibling_count >= threshold (default 3)."""

    def test_json_five_pii_keys_sets_pii_dataset_flag(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # 5 PII keys: first_name, last_name, email, phone, city
        content = (
            '[{"first_name": "Jan", "last_name": "de Vries",'
            ' "email": "jan@test.nl", "phone": "+31612345678", "city": "Amsterdam"}]'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        assert findings, "Expected findings from name and address keys"
        for f in findings:
            assert f.metadata.get("pii_dataset") is True, (
                f"Expected pii_dataset=True with 5 PII keys; got metadata={f.metadata}"
            )

    def test_json_two_pii_keys_no_pii_dataset_flag(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # Only 2 PII keys — below default threshold of 3
        content = '{"first_name": "Jan", "email": "jan@test.nl"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"minimal.json": content})
            findings = plugin.scan(ctx)

        for f in findings:
            assert f.metadata.get("pii_dataset") is not True, (
                "pii_dataset must not be set with only 2 PII keys"
            )

    def test_yaml_four_pii_keys_sets_pii_dataset_flag(self):
        yaml = pytest.importorskip("yaml")  # noqa: F841
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # 4 PII keys: first_name, last_name, email, date_of_birth
        content = (
            "first_name: Jan\n"
            "last_name: de Vries\n"
            "email: jan@test.nl\n"
            'date_of_birth: "1988-04-12"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"person.yaml": content})
            findings = plugin.scan(ctx)

        assert findings, "Expected findings from name and dob keys"
        for f in findings:
            assert f.metadata.get("pii_dataset") is True, (
                f"Expected pii_dataset=True with 4 PII keys; got metadata={f.metadata}"
            )


# ---------------------------------------------------------------------------
# TestJsonYamlValueHeuristics
# ---------------------------------------------------------------------------


class TestJsonYamlValueHeuristics:
    """The value heuristic filters empty, placeholder, and numeric values from JSON/YAML."""

    def _scan_json(self, content: str) -> list:
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            return plugin.scan(ctx)

    def test_empty_string_under_name_key_no_finding(self):
        findings = self._scan_json('{"first_name": ""}')
        assert findings == []

    def test_na_under_name_key_no_finding(self):
        findings = self._scan_json('{"first_name": "N/A"}')
        assert findings == []

    def test_system_under_name_key_no_finding(self):
        findings = self._scan_json('{"first_name": "SYSTEM"}')
        assert findings == []

    def test_numeric_string_under_name_key_no_finding(self):
        findings = self._scan_json('{"first_name": "12345"}')
        assert findings == []

    def test_plausible_name_under_name_key_generates_finding(self):
        findings = self._scan_json('{"first_name": "Jan"}')
        assert findings, "Expected finding for 'Jan' under first_name key"
        assert any(f.match == "Jan" for f in findings)


# ---------------------------------------------------------------------------
# TestJsonYamlEdgeCases
# ---------------------------------------------------------------------------


class TestJsonYamlEdgeCases:
    """Edge cases for JSON and YAML scanning — invalid input, empty input, deep nesting."""

    def test_malformed_json_no_findings_no_crash(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"first_name": "Jan", "last_name": BROKEN}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"broken.json": content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_malformed_yaml_no_findings_no_crash(self):
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # Invalid YAML: mapping key collision / structural error that reliably
        # triggers yaml.YAMLError without being silently accepted.
        content = "key: [unclosed bracket\n"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"broken.yaml": content})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_deeply_nested_json_with_pii_mapping(self):
        # PII mapping buried 3 levels deep — _walk_mappings must recurse
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = (
            '{"level1": {"level2": {"level3": {"first_name": "Jan", "last_name": "de Vries"}}}}'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"nested.json": content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings, "Findings must be produced even in deeply nested mappings"
        assert any(f.match == "Jan" for f in name_findings)

    def test_empty_json_object_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"empty.json": "{}"})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_empty_yaml_no_findings(self):
        yaml = pytest.importorskip("yaml")  # noqa: F841
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"empty.yaml": ""})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_json_array_of_scalars_no_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"scalars.json": "[1, 2, 3]"})
            findings = plugin.scan(ctx)

        assert findings == []

    def test_minified_json_generates_findings(self):
        # All on one line — line numbers may all be line 1, but findings must be produced
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[{"first_name":"Jan","last_name":"de Vries","email":"jan@test.nl"}]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"minified.json": content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings, "Minified JSON must still produce findings"
        # All keys are on line 1 in minified JSON
        assert all(f.line_number == 1 for f in name_findings)


# ---------------------------------------------------------------------------
# TestDutchJsonKeys
# ---------------------------------------------------------------------------


class TestDutchJsonKeys:
    """AFAS-style Dutch JSON keys are classified correctly via the keyword registry."""

    @pytest.fixture
    def afas_findings(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = (
            '{"Voornaam": "Jan", "Achternaam": "de Vries",'
            ' "Geboortedatum": "1980-03-15", "Woonplaats": "Amsterdam"}'
        )
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"afas_export.json": content})
            return plugin.scan(ctx)

    def test_voornaam_generates_key_inferred_name(self, afas_findings):
        # voornaam normalizes to voornaam → EXACT keyword, subtype=name
        name_findings = [f for f in afas_findings if f.rule_id == "key-inferred-name"]
        matches = [f.match for f in name_findings]
        assert "Jan" in matches, "Voornaam key must produce key-inferred-name finding"

    def test_achternaam_generates_key_inferred_name(self, afas_findings):
        # achternaam is in the EXACT registry with subtype=name
        name_findings = [f for f in afas_findings if f.rule_id == "key-inferred-name"]
        matches = [f.match for f in name_findings]
        assert "de Vries" in matches, "Achternaam key must produce key-inferred-name finding"

    def test_geboortedatum_generates_key_inferred_dob(self, afas_findings):
        dob_findings = [f for f in afas_findings if f.rule_id == "key-inferred-dob"]
        assert dob_findings, "Geboortedatum key must produce key-inferred-dob finding"
        assert any(f.match == "1980-03-15" for f in dob_findings)

    def test_woonplaats_generates_key_inferred_address(self, afas_findings):
        addr_findings = [f for f in afas_findings if f.rule_id == "key-inferred-address"]
        assert addr_findings, "Woonplaats key must produce key-inferred-address finding"
        assert any(f.match == "Amsterdam" for f in addr_findings)

    def test_all_four_dutch_keys_found(self, afas_findings):
        assert len(afas_findings) == 4, (
            f"Expected 4 findings (voornaam, achternaam, geboortedatum, woonplaats);"
            f" got {len(afas_findings)}"
        )


# ---------------------------------------------------------------------------
# TestJsonYamlLineNumbers
# ---------------------------------------------------------------------------


class TestJsonYamlLineNumbers:
    """Line numbers for JSON/YAML findings must be 1-based and point to the key line."""

    def test_json_multiline_line_numbers_are_one_based(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[\n  {\n    "first_name": "Jan",\n    "last_name": "de Vries"\n  }\n]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        # Line numbers must be >= 1 (1-based, never 0)
        assert all(f.line_number is None or f.line_number >= 1 for f in name_findings)

    def test_json_first_name_on_correct_line(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # "first_name" appears on line 3
        content = '[\n  {\n    "first_name": "Jan",\n    "last_name": "de Vries"\n  }\n]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        first_name_findings = [f for f in findings if f.match == "Jan"]
        assert first_name_findings
        assert first_name_findings[0].line_number == 3, (
            "first_name key is on line 3 in the multiline JSON"
        )

    def test_json_last_name_on_correct_line(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # "last_name" appears on line 4
        content = '[\n  {\n    "first_name": "Jan",\n    "last_name": "de Vries"\n  }\n]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        last_name_findings = [f for f in findings if f.match == "de Vries"]
        assert last_name_findings
        assert last_name_findings[0].line_number == 4, (
            "last_name key is on line 4 in the multiline JSON"
        )


# ---------------------------------------------------------------------------
# TestCoOccurrenceAppliedFlag
# ---------------------------------------------------------------------------


class TestCoOccurrenceAppliedFlag:
    """co_occurrence_applied metadata flag distinguishes JSON/YAML from CSV findings."""

    def test_json_findings_have_co_occurrence_applied(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '[{"first_name": "Jan", "last_name": "de Vries"}]'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.json": content})
            findings = plugin.scan(ctx)

        assert findings
        assert all(f.metadata.get("co_occurrence_applied") is True for f in findings), (
            "All JSON findings must have co_occurrence_applied=True"
        )

    def test_yaml_findings_have_co_occurrence_applied(self):
        yaml = pytest.importorskip("yaml")  # noqa: F841
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = "first_name: Jan\nlast_name: de Vries\n"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": content})
            findings = plugin.scan(ctx)

        assert findings
        assert all(f.metadata.get("co_occurrence_applied") is True for f in findings), (
            "All YAML findings must have co_occurrence_applied=True"
        )

    def test_csv_findings_do_not_have_co_occurrence_applied(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = "first_name,last_name\nJan,de Vries\n"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.csv": content})
            findings = plugin.scan(ctx)

        assert findings
        assert all("co_occurrence_applied" not in f.metadata for f in findings), (
            "CSV findings must NOT have co_occurrence_applied (pipeline handles CSV co-occurrence)"
        )


# ---------------------------------------------------------------------------
# TestAddressAmbiguousDetection (gap: address_ambiguous 0.20 untested)
# ---------------------------------------------------------------------------


class TestAddressAmbiguousDetection:
    """The 'address' header maps to address_ambiguous subtype at 0.20 confidence.

    Spec: confidence-by-specificity / Scenario: ambiguous address header confidence
    """

    def test_address_header_generates_finding(self):
        """A bare 'address' column header produces a finding."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "address,id\nKeizersgracht 123,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Expected column-inferred-address finding for 'address' header"

    def test_address_header_confidence_is_020(self):
        """Bare 'address' header gets address_ambiguous subtype at 0.20."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "address,id\nKeizersgracht 123,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.confidence == pytest.approx(0.20) for f in addr_findings), (
            "Bare 'address' header must use address_ambiguous confidence 0.20"
        )

    def test_address_header_severity_is_medium(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "address,id\nKeizersgracht 123,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.severity == Severity.MEDIUM for f in addr_findings)

    def test_address_ambiguous_json_with_sibling_boost(self):
        """In JSON, 'address' key with siblings gets boosted from 0.20 base.

        Spec: sibling-co-occurrence-boost
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        # address + first_name + email = 3 PII keys; boost = (3-1)*0.05 = 0.10
        # address base = 0.20 -> 0.20 + 0.10 = 0.30
        content = '{"address": "Keizersgracht 123", "first_name": "Jan", "email": "jan@test.nl"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "key-inferred-address"]
        assert addr_findings, "Expected key-inferred-address for 'address' key"
        assert all(f.confidence == pytest.approx(0.30) for f in addr_findings), (
            "address_ambiguous(0.20) + 2 siblings * 0.05 = 0.30"
        )

    def test_address_ambiguous_custom_confidence(self):
        """address_ambiguous_confidence is configurable.

        Spec: plugin-configuration
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({"address_ambiguous_confidence": 0.40})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "address,id\nKeizersgracht 123,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.confidence == pytest.approx(0.40) for f in addr_findings)

    def test_addr_header_is_address_ambiguous(self):
        """'addr' header maps to address_ambiguous subtype."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "addr,id\nKeizersgracht 123,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Expected finding for 'addr' header"
        assert all(f.confidence == pytest.approx(0.20) for f in addr_findings), (
            "'addr' is address_ambiguous, confidence must be 0.20"
        )

    def test_zip_header_is_address_ambiguous(self):
        """'zip' header maps to address_ambiguous subtype (not address_postal)."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            # 'zip' is address_ambiguous; use alphanumeric value to pass heuristic
            csv_content = "zip,id\n1017AB,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Expected finding for 'zip' header"
        assert all(f.confidence == pytest.approx(0.20) for f in addr_findings), (
            "'zip' is address_ambiguous, confidence must be 0.20"
        )


# ---------------------------------------------------------------------------
# TestAddressPostalDetection (gap: address_postal completely untested)
# ---------------------------------------------------------------------------


class TestAddressPostalDetection:
    """Postal code headers (postal_code, postcode, zipcode, zip_code) use address_postal
    subtype at 0.60 confidence with the postal code heuristic.

    Spec: csv-column-inferred-detection, confidence-by-specificity, placeholder-suppression
    """

    def test_postal_code_header_generates_finding(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\n1017 AB,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Expected column-inferred-address for 'postal_code' header"

    def test_postal_code_confidence_is_060(self):
        """address_postal subtype uses the address confidence (0.60), not address_ambiguous."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\n1017 AB,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings
        assert all(f.confidence == pytest.approx(0.60) for f in addr_findings)

    @pytest.mark.parametrize(
        "header,value",
        [
            ("postcode", "1017 AB"),
            ("zipcode", "10001"),
            ("zip_code", "10001"),
        ],
    )
    def test_postal_header_variants_generate_finding(self, header, value):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = f"{header},id\n{value},1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, f"Expected finding for '{header}' header"

    def test_purely_numeric_postal_code_accepted(self):
        """Postal codes can be purely numeric (US ZIP 10001, German PLZ 10117).

        Spec: placeholder-suppression / Scenario: numeric postal code accepted
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\n10001,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Purely numeric postal code '10001' must be accepted"

    def test_alphanumeric_postal_code_accepted(self):
        """Dutch postal codes like '1017 AB' are alphanumeric.

        Spec: placeholder-suppression / Scenario: alphanumeric postal code accepted
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\n1017 AB,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "column-inferred-address"]
        assert addr_findings, "Alphanumeric postal code '1017 AB' must be accepted"

    def test_placeholder_postal_code_suppressed(self):
        """Placeholder values are suppressed for postal codes too.

        Spec: placeholder-suppression / Scenario: placeholder postal code suppressed
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\nN/A,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == [], "Placeholder 'N/A' must be suppressed for postal codes"

    def test_empty_postal_code_suppressed(self):
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "postal_code,id\n,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == [], "Empty postal code must be suppressed"

    def test_postal_code_json_key_generates_finding(self):
        """address_postal subtype works for JSON keys too."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        content = '{"postal_code": "1017 AB"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            findings = plugin.scan(ctx)

        addr_findings = [f for f in findings if f.rule_id == "key-inferred-address"]
        assert addr_findings, "Expected key-inferred-address for 'postal_code' JSON key"

    def test_purely_numeric_address_city_suppressed(self):
        """Contrast with postal codes: purely numeric city values ARE suppressed.

        Spec: placeholder-suppression / Scenario: purely numeric address suppressed
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "city,id\n12345,1\n"
            ctx = _make_context(tmp, {"data.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == [], "Purely numeric value in 'city' column must be suppressed"


# ---------------------------------------------------------------------------
# TestSiblingBoostBoundaryConditions (gap: exact cap boundary untested)
# ---------------------------------------------------------------------------


class TestSiblingBoostBoundaryConditions:
    """Boundary conditions for the sibling co-occurrence boost formula.

    Spec: sibling-co-occurrence-boost
    """

    def _scan_json_mapping(self, mapping_json: str) -> list:
        plugin = StructuredPiiPlugin()
        plugin.configure({})
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": mapping_json})
            return plugin.scan(ctx)

    def test_exact_at_cap_seven_siblings(self):
        """7 PII keys: boost = (7-1) * 0.05 = 0.30 = exactly the cap.

        Spec: sibling-co-occurrence-boost / Scenario: exact cap boundary
        """
        # 7 PII keys: first_name, last_name, email, phone, city, date_of_birth, address
        content = (
            '{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl",'
            ' "phone": "+31612345678", "city": "Amsterdam",'
            ' "date_of_birth": "1980-01-01", "address": "Main St 1"}'
        )
        findings = self._scan_json_mapping(content)
        name_findings = [
            f
            for f in findings
            if f.rule_id == "key-inferred-name" and f.match in ("Jan", "de Vries")
        ]
        assert name_findings
        # 0.70 + 0.30 = 1.00, capped at 0.95
        assert all(f.confidence == pytest.approx(0.95) for f in name_findings)

        # address_ambiguous: 0.20 + 0.30 = 0.50
        addr_ambig = [
            f for f in findings if f.rule_id == "key-inferred-address" and f.match == "Main St 1"
        ]
        assert addr_ambig
        assert all(f.confidence == pytest.approx(0.50) for f in addr_ambig)

    def test_one_over_cap_eight_siblings(self):
        """8 PII keys: raw boost = (8-1) * 0.05 = 0.35 > cap, so capped at 0.30.

        Spec: sibling-co-occurrence-boost / Scenario: one over cap boundary
        """
        # 8 PII keys: first_name, last_name, email, phone, city,
        #              date_of_birth, street_address, postal_code
        content = (
            '{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl",'
            ' "phone": "+31612345678", "city": "Amsterdam",'
            ' "date_of_birth": "1980-01-01", "street_address": "Main St 1",'
            ' "postal_code": "1017 AB"}'
        )
        findings = self._scan_json_mapping(content)

        # name base=0.70, boost capped at 0.30 -> min(1.00, 0.95) = 0.95
        name_findings = [
            f
            for f in findings
            if f.rule_id == "key-inferred-name" and f.match in ("Jan", "de Vries")
        ]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.95) for f in name_findings), (
            "8 PII keys: boost capped at 0.30, 0.70+0.30 capped at 0.95"
        )

        # dob base=0.65, boost=0.30 -> min(0.95, 0.95) = 0.95
        dob_findings = [f for f in findings if f.rule_id == "key-inferred-dob"]
        assert dob_findings
        assert all(f.confidence == pytest.approx(0.95) for f in dob_findings), (
            "dob(0.65) + boost(0.30) = 0.95"
        )

    def test_three_pii_keys_boost_010(self):
        """3 PII keys: boost = (3-1) * 0.05 = 0.10.

        Spec: sibling-co-occurrence-boost
        """
        content = '{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl"}'
        findings = self._scan_json_mapping(content)
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        assert all(f.confidence == pytest.approx(0.80) for f in name_findings), (
            "name(0.70) + 2 siblings * 0.05 = 0.80"
        )

    def test_six_pii_keys_boost_025(self):
        """6 PII keys: boost = (6-1) * 0.05 = 0.25 (under cap of 0.30).

        Spec: sibling-co-occurrence-boost
        """
        content = (
            '{"first_name": "Jan", "last_name": "de Vries", "email": "jan@test.nl",'
            ' "phone": "+31612345678", "city": "Amsterdam",'
            ' "date_of_birth": "1980-01-01"}'
        )
        findings = self._scan_json_mapping(content)
        name_findings = [
            f
            for f in findings
            if f.rule_id == "key-inferred-name" and f.match in ("Jan", "de Vries")
        ]
        assert name_findings
        # 0.70 + 0.25 = 0.95 — hits confidence cap exactly
        assert all(f.confidence == pytest.approx(0.95) for f in name_findings), (
            "name(0.70) + boost(0.25) = 0.95"
        )

        # address base=0.60, boost=0.25 -> 0.85
        addr_findings = [f for f in findings if f.rule_id == "key-inferred-address"]
        assert addr_findings
        assert all(f.confidence == pytest.approx(0.85) for f in addr_findings), (
            "address(0.60) + boost(0.25) = 0.85"
        )

    def test_name_ambiguous_with_five_siblings_reaches_review(self):
        """name_ambiguous (0.35) with 5 siblings: boost = 0.20, confidence = 0.55.

        Spec: sibling-co-occurrence-boost
        Demonstrates that ambiguous 'name' key reaches meaningful confidence
        with enough PII context.
        """
        # 5 PII keys: name, email, phone, city, date_of_birth
        content = (
            '{"name": "Jan", "email": "jan@test.nl", "phone": "+31612345678",'
            ' "city": "Amsterdam", "date_of_birth": "1980-01-01"}'
        )
        findings = self._scan_json_mapping(content)
        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert name_findings
        # base 0.35 + (5-1)*0.05 = 0.35 + 0.20 = 0.55
        assert all(f.confidence == pytest.approx(0.55) for f in name_findings), (
            "name_ambiguous(0.35) + 4 siblings * 0.05 = 0.55"
        )

    def test_address_ambiguous_with_six_siblings_reaches_050(self):
        """address_ambiguous (0.20) with 6 siblings: boost = 0.25, confidence = 0.45.

        Spec: sibling-co-occurrence-boost
        Shows that address_ambiguous can cross the low-confidence threshold
        with enough PII siblings.
        """
        # 6 PII keys: address, first_name, last_name, email, phone, date_of_birth
        content = (
            '{"address": "Main St 1", "first_name": "Jan", "last_name": "de Vries",'
            ' "email": "jan@test.nl", "phone": "+31612345678",'
            ' "date_of_birth": "1980-01-01"}'
        )
        findings = self._scan_json_mapping(content)
        addr_findings = [
            f for f in findings if f.rule_id == "key-inferred-address" and f.match == "Main St 1"
        ]
        assert addr_findings, "Expected key-inferred-address for 'address' key"
        # base 0.20 + (6-1)*0.05 = 0.20 + 0.25 = 0.45
        assert all(f.confidence == pytest.approx(0.45) for f in addr_findings), (
            "address_ambiguous(0.20) + 5 siblings * 0.05 = 0.45"
        )


# ---------------------------------------------------------------------------
# TestFalsePositiveHints
# ---------------------------------------------------------------------------


class TestFalsePositiveHints:
    """SPEC: structured_pii.false_positive_hints suppression."""

    def test_json_value_matching_hint_suppressed(self):
        """JSON name key whose value contains a hint word → no finding."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["exampleco"]})

        content = '{"name": "Exampleco Treasury"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        assert findings == [], (
            "'Exampleco Treasury' matches hint 'exampleco' — finding must be suppressed"
        )

    def test_json_value_not_matching_hint_not_suppressed(self):
        """JSON name key whose value does not match any hint word → finding present."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["exampleco"]})

        content = '{"name": "Jan de Vries"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        assert findings, "'Jan de Vries' does not match hint 'exampleco' — finding must remain"

    def test_multi_word_hint_all_words_must_match(self):
        """Multi-word hint requires ALL words present; partial match does not suppress."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["fictitious holdings"]})

        # Only one word of the two-word hint present → must NOT be suppressed
        content_partial = '{"name": "Fictitious"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"partial.json": content_partial})
            findings_partial = plugin.scan(ctx)

        assert findings_partial, (
            "'Fictitious' alone does not satisfy two-word hint 'fictitious holdings' "
            "— finding must remain"
        )

        # Both words present → must be suppressed
        content_full = '{"name": "Fictitious Holdings"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"full.json": content_full})
            findings_full = plugin.scan(ctx)

        assert findings_full == [], (
            "'Fictitious Holdings' satisfies hint 'fictitious holdings' — "
            "finding must be suppressed"
        )

    def test_csv_value_matching_hint_suppressed(self):
        """CSV first_name column cell that matches a hint word → no finding for that cell."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["treasury"]})

        with tempfile.TemporaryDirectory() as tmp:
            csv_content = "first_name,id\nTreasury Support,1\n"
            ctx = _make_context(tmp, {"accounts.csv": csv_content})
            findings = plugin.scan(ctx)

        assert findings == [], (
            "'Treasury Support' matches hint 'treasury' — finding must be suppressed"
        )

    def test_yaml_value_matching_hint_suppressed(self):
        """YAML first_name key whose value matches a hint word → no finding."""
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["exampleco"]})

        content = "first_name: Exampleco\n"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"service.yaml": content})
            findings = plugin.scan(ctx)

        assert findings == [], "'Exampleco' matches hint 'exampleco' — finding must be suppressed"

    def test_hint_matching_is_case_insensitive(self):
        """Hint matching ignores case — uppercase value matches lowercase hint."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["treasury"]})

        content = '{"first_name": "TREASURY"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            findings = plugin.scan(ctx)

        assert findings == [], (
            "'TREASURY' must match hint 'treasury' case-insensitively — finding must be suppressed"
        )

    def test_empty_hints_suppresses_nothing(self):
        """Default config (no hints) leaves all findings intact."""
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        content = '{"name": "Exampleco Treasury"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"config.json": content})
            findings = plugin.scan(ctx)

        assert findings, (
            "With no hints configured, 'Exampleco Treasury' must still produce a finding"
        )

    def test_punctuation_attached_to_token_does_not_match(self):
        """design.md documents that 'Acme, Corp' does NOT match hint 'acme' (comma stays attached).

        Whitespace splitting keeps punctuation joined to its token. 'Acme,' != 'acme'.
        This pins the documented behavior so a future punctuation-stripping cleanup
        cannot silently change suppression semantics.
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["acme"]})

        # Comma attached → token is "acme," which does not equal hint word "acme"
        content = '{"first_name": "Acme, Corp"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"data.json": content})
            findings = plugin.scan(ctx)

        assert findings, (
            "'Acme, Corp' tokenises to {'acme,', 'corp'} — 'acme' (no comma) must NOT match"
        )

    def test_suppressed_key_still_contributes_sibling_boost(self):
        """A suppressed name value still counts as a PII sibling for the co-occurrence boost.

        The sibling count is computed from keys, not values. Suppressing the value of one key
        must not reduce the boost applied to other findings in the same mapping.
        """
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["acme"]})

        # "name" key suppressed (value matches hint), "first_name" key not suppressed.
        # With email as a third PII sibling, first_name gets base 0.70 + 2*0.05 = 0.80.
        content = '{"name": "Acme Corp", "first_name": "Jan", "email": "jan@example.com"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"record.json": content})
            findings = plugin.scan(ctx)

        structured_findings = [f for f in findings if f.plugin == "structured_pii"]
        assert len(structured_findings) == 1, (
            "Only first_name should produce a structured_pii finding "
            f"(name suppressed by hint); got {[f.rule_id for f in structured_findings]}"
        )
        assert structured_findings[0].rule_id == "key-inferred-name"
        # Three PII siblings (name, first_name, email) -> boost = 2 * 0.05 = 0.10
        import pytest as _pytest

        assert structured_findings[0].confidence == _pytest.approx(0.80)

    def test_per_value_suppression_not_per_mapping(self):
        """Suppression fires per value, not per mapping — other keys in same mapping still emit."""
        plugin = StructuredPiiPlugin()
        plugin.configure({"false_positive_hints": ["acme"]})

        # first_name matches hint → suppressed; last_name does not → finding emitted
        content = '{"first_name": "Acme", "last_name": "Jansen"}'
        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"record.json": content})
            findings = plugin.scan(ctx)

        structured_findings = [f for f in findings if f.plugin == "structured_pii"]
        assert len(structured_findings) == 1, (
            "first_name suppressed, last_name must still produce a finding; "
            f"got {[f.rule_id + ':' + f.match for f in structured_findings]}"
        )
        assert structured_findings[0].match == "Jansen"


# ---------------------------------------------------------------------------
# TestMultiDocumentYaml (C21: multi-document YAML produces findings from all docs)
# ---------------------------------------------------------------------------


class TestMultiDocumentYaml:
    """Multi-document YAML files (--- separators) produce findings from every document.

    Spec: plugins-structured-pii/yaml-multi-document-scanning
    """

    MULTI_DOC_YAML = (
        "first_name: Jan\nemail: jan@test.nl\n---\nfirst_name: Maria\nemail: maria@test.nl\n"
    )

    def test_both_documents_produce_findings(self):
        """SPEC plugins-structured-pii/yaml-multi-document-scanning: both docs scanned.

        _scan_yaml uses yaml.safe_load_all which returns an iterator over all
        documents separated by ---. Both must produce findings.
        """
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.MULTI_DOC_YAML})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        matches = {f.match for f in name_findings}
        assert "Jan" in matches, "Expected finding for first_name=Jan in document 1"
        assert "Maria" in matches, "Expected finding for first_name=Maria in document 2"

    def test_finding_count_covers_both_documents(self):
        """SPEC plugins-structured-pii/yaml-multi-document-scanning: finding count spans docs.

        Two documents each with one actionable PII key (first_name) should
        produce at least two name findings total — one per document.
        """
        pytest.importorskip("yaml")
        plugin = StructuredPiiPlugin()
        plugin.configure({})

        with tempfile.TemporaryDirectory() as tmp:
            ctx = _make_context(tmp, {"people.yaml": self.MULTI_DOC_YAML})
            findings = plugin.scan(ctx)

        name_findings = [f for f in findings if f.rule_id == "key-inferred-name"]
        assert len(name_findings) >= 2, (
            "Each YAML document must produce its own findings; "
            f"got {len(name_findings)} name findings for a 2-document file"
        )
