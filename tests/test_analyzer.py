"""Tests for the policy analysis engine."""

from __future__ import annotations

from saseguard.analyzer import (
    analyze,
    check_best_practices,
    check_deny_default,
    compute_best_practice_score,
    compute_risk_score,
    detect_conflicting_rules,
    detect_overly_permissive,
    detect_shadowed_rules,
)
from saseguard.models import (
    Action,
    Finding,
    PolicyRule,
    PolicySet,
    Severity,
    Vendor,
)


class TestDetectOverlyPermissive:
    """Tests for overly permissive rule detection."""

    def test_detects_wide_open_rule(self) -> None:
        rules = [
            PolicyRule(
                rule_id="open-1",
                name="Allow Everything",
                action=Action.ALLOW,
                enabled=True,
            ),
        ]
        findings = detect_overly_permissive(rules)
        assert len(findings) >= 1
        assert findings[0].category == "overly-permissive"

    def test_ignores_deny_rules(self) -> None:
        rules = [
            PolicyRule(
                rule_id="deny-1",
                name="Deny All",
                action=Action.DENY,
                enabled=True,
            ),
        ]
        findings = detect_overly_permissive(rules)
        assert len(findings) == 0

    def test_ignores_disabled_rules(self) -> None:
        rules = [
            PolicyRule(
                rule_id="off-1",
                name="Disabled Wide Open",
                action=Action.ALLOW,
                enabled=False,
            ),
        ]
        findings = detect_overly_permissive(rules)
        assert len(findings) == 0

    def test_restricted_rule_passes(self) -> None:
        rules = [
            PolicyRule(
                rule_id="ok-1",
                name="Targeted Allow",
                action=Action.ALLOW,
                enabled=True,
                source_addresses=["10.0.0.0/8"],
                destination_addresses=["192.168.1.0/24"],
                applications=["web"],
                source_users=["admin"],
                protocols=["tcp"],
                ports=["443"],
            ),
        ]
        findings = detect_overly_permissive(rules)
        assert len(findings) == 0


class TestDetectShadowedRules:
    """Tests for shadowed rule detection."""

    def test_detects_shadowed_rule(self) -> None:
        rules = [
            PolicyRule(
                rule_id="broad",
                name="Allow All",
                action=Action.ALLOW,
                enabled=True,
                order=1,
            ),
            PolicyRule(
                rule_id="specific",
                name="Allow Specific",
                action=Action.ALLOW,
                enabled=True,
                order=2,
                source_addresses=["10.0.0.1"],
            ),
        ]
        findings = detect_shadowed_rules(rules)
        assert len(findings) == 1
        assert "shadowed" in findings[0].category

    def test_no_shadow_with_different_actions(self) -> None:
        rules = [
            PolicyRule(
                rule_id="allow",
                name="Allow All",
                action=Action.ALLOW,
                enabled=True,
                order=1,
            ),
            PolicyRule(
                rule_id="deny",
                name="Deny Specific",
                action=Action.DENY,
                enabled=True,
                order=2,
                source_addresses=["10.0.0.1"],
            ),
        ]
        findings = detect_shadowed_rules(rules)
        assert len(findings) == 0


class TestDetectConflictingRules:
    """Tests for conflicting rule detection."""

    def test_detects_conflict(self) -> None:
        rules = [
            PolicyRule(
                rule_id="allow-web",
                name="Allow Web",
                action=Action.ALLOW,
                enabled=True,
                applications=["web"],
            ),
            PolicyRule(
                rule_id="deny-web",
                name="Deny Web",
                action=Action.DENY,
                enabled=True,
                applications=["web"],
            ),
        ]
        findings = detect_conflicting_rules(rules)
        assert len(findings) == 1
        assert findings[0].category == "conflicting-rules"

    def test_no_conflict_same_action(self) -> None:
        rules = [
            PolicyRule(
                rule_id="a1",
                name="Allow Web 1",
                action=Action.ALLOW,
                enabled=True,
                applications=["web"],
            ),
            PolicyRule(
                rule_id="a2",
                name="Allow Web 2",
                action=Action.ALLOW,
                enabled=True,
                applications=["web"],
            ),
        ]
        findings = detect_conflicting_rules(rules)
        assert len(findings) == 0


class TestCheckDenyDefault:
    """Tests for deny-default checking."""

    def test_missing_deny_default(self, permissive_policy) -> None:
        findings = check_deny_default(permissive_policy)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_has_deny_default(self, secure_policy) -> None:
        findings = check_deny_default(secure_policy)
        assert len(findings) == 0


class TestCheckBestPractices:
    """Tests for best practice verification."""

    def test_no_dlp_finding(self) -> None:
        rules = [
            PolicyRule(
                rule_id="no-dlp",
                name="No DLP",
                action=Action.ALLOW,
                enabled=True,
                dlp_enabled=False,
            ),
        ]
        findings = check_best_practices(rules)
        categories = [f.category for f in findings]
        assert "dlp-coverage" in categories

    def test_no_ssl_finding(self) -> None:
        rules = [
            PolicyRule(
                rule_id="no-ssl",
                name="No SSL",
                action=Action.ALLOW,
                enabled=True,
                ssl_inspection=False,
            ),
        ]
        findings = check_best_practices(rules)
        categories = [f.category for f in findings]
        assert "ssl-inspection" in categories

    def test_logging_disabled_finding(self) -> None:
        rules = [
            PolicyRule(
                rule_id="no-log",
                name="No Log",
                action=Action.ALLOW,
                enabled=True,
                logging_enabled=False,
            ),
        ]
        findings = check_best_practices(rules)
        categories = [f.category for f in findings]
        assert "logging-disabled" in categories

    def test_bypass_rule_finding(self) -> None:
        rules = [
            PolicyRule(
                rule_id="bypass",
                name="Bypass",
                action=Action.BYPASS,
                enabled=True,
            ),
        ]
        findings = check_best_practices(rules)
        categories = [f.category for f in findings]
        assert "bypass-rules" in categories

    def test_zero_trust_identity_finding(self) -> None:
        rules = [
            PolicyRule(
                rule_id="no-id",
                name="No Identity",
                action=Action.ALLOW,
                enabled=True,
            ),
        ]
        findings = check_best_practices(rules)
        categories = [f.category for f in findings]
        assert "zero-trust-identity" in categories


class TestComputeRiskScore:
    """Tests for risk score computation."""

    def test_clean_policy_low_risk(self, secure_policy) -> None:
        findings: list[Finding] = []
        risk = compute_risk_score(secure_policy, findings)
        assert risk.score < 20.0

    def test_many_findings_high_risk(self, permissive_policy) -> None:
        findings = [
            Finding("F1", Severity.CRITICAL, "a", "A", ""),
            Finding("F2", Severity.CRITICAL, "b", "B", ""),
            Finding("F3", Severity.HIGH, "c", "C", ""),
        ]
        risk = compute_risk_score(permissive_policy, findings)
        assert risk.score >= 40.0


class TestComputeBestPracticeScore:
    """Tests for best practice score."""

    def test_secure_policy_high_score(self, secure_policy) -> None:
        score = compute_best_practice_score(secure_policy)
        assert score >= 75.0

    def test_empty_policy_zero_score(self) -> None:
        ps = PolicySet(name="empty", vendor=Vendor.ZSCALER_ZIA, rules=[])
        score = compute_best_practice_score(ps)
        assert score == 0.0


class TestFullAnalysis:
    """Integration tests for the full analyze pipeline."""

    def test_analyze_permissive(self, permissive_policy) -> None:
        report = analyze(permissive_policy)
        assert report.total_rules == 2
        assert len(report.findings) > 0
        assert report.risk_score is not None
        assert report.risk_score.score > 0

    def test_analyze_secure(self, secure_policy) -> None:
        report = analyze(secure_policy)
        assert report.total_rules == 2
        assert report.risk_score is not None
        assert report.best_practice_score > 0

    def test_analyze_produces_recommendations(self, permissive_policy) -> None:
        report = analyze(permissive_policy)
        assert len(report.recommendations) > 0
