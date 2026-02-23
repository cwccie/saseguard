"""Tests for policy data models."""

from __future__ import annotations

from saseguard.models import (
    Action,
    AnalysisReport,
    Finding,
    MigrationMapping,
    MigrationReport,
    PolicyRule,
    PolicySet,
    RiskLevel,
    RiskScore,
    Severity,
    Vendor,
)


class TestPolicyRule:
    """Tests for PolicyRule dataclass."""

    def test_default_values(self) -> None:
        rule = PolicyRule(rule_id="r1", name="Test Rule", action=Action.ALLOW)
        assert rule.enabled is True
        assert rule.order == 0
        assert rule.source_addresses == []
        assert rule.ssl_inspection is False
        assert rule.dlp_enabled is False
        assert rule.vendor == Vendor.UNKNOWN

    def test_custom_values(self) -> None:
        rule = PolicyRule(
            rule_id="r2",
            name="Custom",
            action=Action.DENY,
            enabled=False,
            source_addresses=["10.0.0.0/8"],
            applications=["web"],
            vendor=Vendor.ZSCALER_ZIA,
        )
        assert rule.action == Action.DENY
        assert rule.enabled is False
        assert "10.0.0.0/8" in rule.source_addresses


class TestPolicySet:
    """Tests for PolicySet."""

    def test_enabled_rules(self) -> None:
        ps = PolicySet(
            name="test",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(rule_id="1", name="A", action=Action.ALLOW, enabled=True),
                PolicyRule(rule_id="2", name="B", action=Action.DENY, enabled=False),
                PolicyRule(rule_id="3", name="C", action=Action.ALLOW, enabled=True),
            ],
        )
        assert len(ps.enabled_rules) == 2

    def test_has_deny_default_true(self) -> None:
        ps = PolicySet(
            name="test",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(rule_id="1", name="Allow", action=Action.ALLOW),
                PolicyRule(rule_id="2", name="Default Deny", action=Action.DENY),
            ],
        )
        assert ps.has_deny_default is True

    def test_has_deny_default_false_no_rules(self) -> None:
        ps = PolicySet(name="empty", vendor=Vendor.ZSCALER_ZIA, rules=[])
        assert ps.has_deny_default is False

    def test_has_deny_default_false_ends_with_allow(self) -> None:
        ps = PolicySet(
            name="test",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(rule_id="1", name="Allow All", action=Action.ALLOW),
            ],
        )
        assert ps.has_deny_default is False


class TestRiskScore:
    """Tests for RiskScore."""

    def test_from_score_critical(self) -> None:
        rs = RiskScore.from_score(85.0, ["test"])
        assert rs.level == RiskLevel.CRITICAL
        assert rs.score == 85.0

    def test_from_score_high(self) -> None:
        rs = RiskScore.from_score(65.0)
        assert rs.level == RiskLevel.HIGH

    def test_from_score_medium(self) -> None:
        rs = RiskScore.from_score(45.0)
        assert rs.level == RiskLevel.MEDIUM

    def test_from_score_low(self) -> None:
        rs = RiskScore.from_score(25.0)
        assert rs.level == RiskLevel.LOW

    def test_from_score_minimal(self) -> None:
        rs = RiskScore.from_score(10.0)
        assert rs.level == RiskLevel.MINIMAL

    def test_clamping(self) -> None:
        rs = RiskScore.from_score(150.0)
        assert rs.score == 100.0
        rs2 = RiskScore.from_score(-10.0)
        assert rs2.score == 0.0


class TestFinding:
    """Tests for Finding."""

    def test_priority_score(self) -> None:
        f = Finding(
            finding_id="F1",
            severity=Severity.CRITICAL,
            category="test",
            title="Test",
            description="Desc",
        )
        assert f.priority_score == 1

    def test_priority_ordering(self) -> None:
        findings = [
            Finding("F1", Severity.LOW, "a", "A", ""),
            Finding("F2", Severity.CRITICAL, "b", "B", ""),
            Finding("F3", Severity.HIGH, "c", "C", ""),
        ]
        sorted_f = sorted(findings, key=lambda x: x.priority_score)
        assert sorted_f[0].severity == Severity.CRITICAL
        assert sorted_f[-1].severity == Severity.LOW


class TestAnalysisReport:
    """Tests for AnalysisReport."""

    def test_critical_findings(self) -> None:
        report = AnalysisReport(
            policy_set_name="test",
            vendor=Vendor.ZSCALER_ZIA,
            total_rules=5,
            enabled_rules=5,
            findings=[
                Finding("F1", Severity.CRITICAL, "a", "A", ""),
                Finding("F2", Severity.HIGH, "b", "B", ""),
                Finding("F3", Severity.CRITICAL, "c", "C", ""),
            ],
        )
        assert len(report.critical_findings) == 2
        assert len(report.high_findings) == 1


class TestMigrationReport:
    """Tests for MigrationReport."""

    def test_coverage_pct(self) -> None:
        report = MigrationReport(
            source_vendor=Vendor.ZSCALER_ZIA,
            target_vendor=Vendor.PRISMA_ACCESS,
            mappings=[
                MigrationMapping("r1", Vendor.ZSCALER_ZIA, "p1", Vendor.PRISMA_ACCESS, "exact", 0.9),
                MigrationMapping("r2", Vendor.ZSCALER_ZIA, None, Vendor.PRISMA_ACCESS, "gap", 0.1),
                MigrationMapping("r3", Vendor.ZSCALER_ZIA, "p2", Vendor.PRISMA_ACCESS, "partial", 0.6),
            ],
        )
        assert report.coverage_pct == pytest.approx(66.67, rel=0.01)

    def test_empty_coverage(self) -> None:
        report = MigrationReport(
            source_vendor=Vendor.ZSCALER_ZIA,
            target_vendor=Vendor.PRISMA_ACCESS,
        )
        assert report.coverage_pct == 0.0


# Required for approx
import pytest  # noqa: E402
