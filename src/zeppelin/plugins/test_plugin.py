"""Test plugin for pipeline validation.

Generates synthetic findings across all categories, severities, and
confidence levels. For development and testing only — not a production
scanner.
"""

from typing import Any, ClassVar

from zeppelin.models import Category, Finding, ScanContext, Severity
from zeppelin.plugins.base import ConfigOption, registry

# Synthetic findings covering the full matrix of categories, severities,
# and confidence levels. Uses obviously fake values only.
_SYNTHETIC_FINDINGS: list[dict[str, Any]] = [
    # CONFIRMED (>= high) SECRET — natural TLP: RED
    {
        "rule_id": "aws-access-key",
        "category": Category.SECRET,
        "severity": Severity.CRITICAL,
        "confidence": 0.95,
        "match": "AKIA1234567890EXAMPLE",
        "description": "Synthetic AWS access key (test fixture)",
    },
    # CONFIRMED (>= high) PII — natural TLP: AMBER (PII is not red unless PCI)
    {
        "rule_id": "bsn",
        "category": Category.PII,
        "severity": Severity.HIGH,
        "confidence": 0.92,
        "match": "123456782",
        "description": "Synthetic Dutch BSN (test fixture)",
    },
    # CONFIRMED (>= high) PII / PCI (cardholder PAN) — natural TLP: RED
    {
        "rule_id": "credit_card",
        "category": Category.PII,
        "severity": Severity.HIGH,
        "confidence": 0.95,
        "match": "4111-1111-1111-1111",
        "description": "Synthetic credit card number (test fixture)",
    },
    # CONFIRMED (>= high) INFRASTRUCTURE — natural TLP: AMBER
    {
        "rule_id": "private-ip",
        "category": Category.INFRASTRUCTURE,
        "severity": Severity.MEDIUM,
        "confidence": 0.91,
        "match": "10.0.0.1",
        "description": "Synthetic private IP address (test fixture)",
    },
    # REVIEW (>= medium, < high) PII — still participates, natural TLP: AMBER
    {
        "rule_id": "ssn",
        "category": Category.PII,
        "severity": Severity.HIGH,
        "confidence": 0.75,
        "match": "078-05-1120",
        "description": "Synthetic US SSN, medium confidence (test fixture)",
    },
    # REVIEW (>= medium, < high) INFRASTRUCTURE — still participates, natural TLP: AMBER
    {
        "rule_id": "internal-hostname",
        "category": Category.INFRASTRUCTURE,
        "severity": Severity.LOW,
        "confidence": 0.72,
        "match": "srv-db-01.internal.example.com",
        "description": "Synthetic internal hostname, medium confidence (test fixture)",
    },
    # LOW (>= low, < medium) PII — reported but no classification impact
    {
        "rule_id": "email",
        "category": Category.PII,
        "severity": Severity.MEDIUM,
        "confidence": 0.55,
        "match": "test@example.com",
        "description": "Synthetic email, low confidence (test fixture)",
    },
    # SUPPRESSED (< low) — hidden unless --show-suppressed
    {
        "rule_id": "custom-keyword",
        "category": Category.CUSTOM,
        "severity": Severity.LOW,
        "confidence": 0.3,
        "match": "project-phoenix",
        "description": "Synthetic custom keyword, below threshold (test fixture)",
    },
    # DUPLICATE of the first finding — tests deduplication.
    # Uses line_number=1 to match the original (Finding.id includes line_number).
    {
        "rule_id": "aws-access-key",
        "category": Category.SECRET,
        "severity": Severity.CRITICAL,
        "confidence": 0.90,
        "match": "AKIA1234567890EXAMPLE",
        "line_number": 1,
        "description": "Duplicate synthetic AWS key from overlapping scanner (test fixture)",
    },
]


class TestPlugin:
    """Synthetic findings generator for pipeline validation.

    Produces a deterministic set of findings across all categories,
    severities, and confidence levels. Configure with ``count`` to
    limit the number of findings generated.
    """

    name = "test_plugin"
    version = "0.1.0"
    categories: ClassVar[list[Category]] = list(Category)

    def __init__(self) -> None:
        self._count: int | None = None

    @classmethod
    def config_schema(cls) -> list[ConfigOption]:
        return [
            ConfigOption(
                key="count",
                type="int",
                default=None,
                description="Limit number of synthetic findings generated",
                min=1,
            ),
        ]

    def configure(self, config: dict[str, Any]) -> None:
        self._count = config.get("count")

    def scan(self, context: ScanContext) -> list[Finding]:
        templates = _SYNTHETIC_FINDINGS
        if self._count is not None:
            templates = templates[: self._count]

        # Use a real file from the scan context if available, otherwise a placeholder
        file_path = str(context.files[0]) if context.files else "synthetic/test_file.py"

        findings = []
        for i, tmpl in enumerate(templates):
            findings.append(
                Finding(
                    rule_id=tmpl["rule_id"],
                    category=tmpl["category"],
                    severity=tmpl["severity"],
                    confidence=tmpl["confidence"],
                    file_path=file_path,
                    line_number=tmpl.get("line_number", i + 1),
                    match=tmpl["match"],
                    description=tmpl["description"],
                    plugin=self.name,
                )
            )
        return findings


registry.register(TestPlugin, default_enabled=False)
