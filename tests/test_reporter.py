"""Tests for the reporting engine."""

from __future__ import annotations

import json

from saseguard.models import (
    AnalysisReport,
    Finding,
    MigrationMapping,
    MigrationReport,
    RiskLevel,
    RiskScore,
    Severity,
    Vendor,
)
from saseguard.reporter import (
    format_analysis_report,
    format_json_report,
    format_migration_report,
)


def _make_report() -> AnalysisReport:
    """Helper to create a test report."""
    return AnalysisReport(
        policy_set_name="Test Policy",
        vendor=Vendor.ZSCALER_ZIA,
        total_rules=10,
        enabled_rules=8,
        findings=[
            Finding(
                finding_id="SG-0001",
                severity=Severity.CRITICAL,
                category="overly-permissive",
                title="Wide open rule",
                description="Rule allows all traffic.",
                affected_rules=["r1"],
                remediation="Restrict the rule.",
            ),
            Finding(
                finding_id="SG-0002",
                severity=Severity.MEDIUM,
                category="logging-disabled",
                title="Logging off",
                description="Logging is disabled.",
                affected_rules=["r2", "r3"],
                remediation="Enable logging.",
            ),
        ],
        risk_score=RiskScore(
            score=65.0,
            level=RiskLevel.HIGH,
            factors=["overly-permissive: 20.0"],
            breakdown={"overly-permissive": 20.0, "logging-disabled": 6.0},
        ),
        best_practice_score=45.0,
        recommendations=["[URGENT] Fix critical issues.", "[HIGH] Restrict rules."],
    )


class TestFormatAnalysisReport:
    """Tests for text report formatting."""

    def test_contains_header(self) -> None:
        report = _make_report()
        text = format_analysis_report(report)
        assert "SASEGuard Policy Analysis Report" in text

    def test_contains_summary(self) -> None:
        report = _make_report()
        text = format_analysis_report(report)
        assert "Test Policy" in text
        assert "zscaler_zia" in text
        assert "10" in text

    def test_contains_risk_score(self) -> None:
        report = _make_report()
        text = format_analysis_report(report)
        assert "65.0" in text
        assert "HIGH" in text

    def test_contains_findings(self) -> None:
        report = _make_report()
        text = format_analysis_report(report)
        assert "SG-0001" in text
        assert "Wide open rule" in text

    def test_contains_recommendations(self) -> None:
        report = _make_report()
        text = format_analysis_report(report)
        assert "[URGENT]" in text


class TestFormatJsonReport:
    """Tests for JSON report formatting."""

    def test_valid_json(self) -> None:
        report = _make_report()
        text = format_json_report(report)
        data = json.loads(text)
        assert data["policy_set_name"] == "Test Policy"

    def test_json_findings(self) -> None:
        report = _make_report()
        text = format_json_report(report)
        data = json.loads(text)
        assert len(data["findings"]) == 2
        assert data["findings"][0]["severity"] == "critical"

    def test_json_risk_score(self) -> None:
        report = _make_report()
        text = format_json_report(report)
        data = json.loads(text)
        assert data["risk_score"]["score"] == 65.0
        assert data["risk_score"]["level"] == "high"


class TestFormatMigrationReport:
    """Tests for migration report formatting."""

    def test_contains_migration_header(self) -> None:
        report = MigrationReport(
            source_vendor=Vendor.ZSCALER_ZIA,
            target_vendor=Vendor.PRISMA_ACCESS,
            mappings=[
                MigrationMapping("r1", Vendor.ZSCALER_ZIA, "p1", Vendor.PRISMA_ACCESS, "exact", 0.95),
                MigrationMapping("r2", Vendor.ZSCALER_ZIA, None, Vendor.PRISMA_ACCESS, "gap", 0.1),
            ],
            gaps=["Rule r2 has no equivalent."],
            warnings=["DLP not configured in target."],
        )
        text = format_migration_report(report)
        assert "Migration Analysis Report" in text
        assert "zscaler_zia" in text
        assert "prisma_access" in text

    def test_contains_gaps(self) -> None:
        report = MigrationReport(
            source_vendor=Vendor.ZSCALER_ZIA,
            target_vendor=Vendor.NETSKOPE,
            mappings=[],
            gaps=["Missing rule X."],
        )
        text = format_migration_report(report)
        assert "Missing rule X" in text

    def test_contains_warnings(self) -> None:
        report = MigrationReport(
            source_vendor=Vendor.ZSCALER_ZIA,
            target_vendor=Vendor.NETSKOPE,
            warnings=["SSL inspection not configured."],
        )
        text = format_migration_report(report)
        assert "SSL inspection" in text
