"""Tests for the migration helper."""

from __future__ import annotations

from saseguard.migration import compare_policies
from saseguard.models import Action, PolicyRule, PolicySet, Vendor


class TestComparePolicies:
    """Tests for cross-vendor policy comparison."""

    def test_exact_match(self) -> None:
        source = PolicySet(
            name="Source",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(
                    rule_id="src-1",
                    name="Allow Office365",
                    action=Action.ALLOW,
                    enabled=True,
                    applications=["office365"],
                    source_users=["all-users"],
                    dlp_enabled=True,
                    ssl_inspection=True,
                ),
            ],
        )
        target = PolicySet(
            name="Target",
            vendor=Vendor.PRISMA_ACCESS,
            rules=[
                PolicyRule(
                    rule_id="tgt-1",
                    name="Allow Office365",
                    action=Action.ALLOW,
                    enabled=True,
                    applications=["office365"],
                    source_users=["all-users"],
                    dlp_enabled=True,
                    ssl_inspection=True,
                ),
            ],
        )
        report = compare_policies(source, target)
        assert len(report.mappings) == 1
        assert report.mappings[0].match_type in ("exact", "partial")
        assert report.coverage_pct > 0

    def test_gap_detection(self) -> None:
        source = PolicySet(
            name="Source",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(
                    rule_id="src-1",
                    name="Block Malware",
                    action=Action.BLOCK,
                    enabled=True,
                    url_categories=["malware"],
                    source_addresses=["10.0.0.0/8"],
                ),
                PolicyRule(
                    rule_id="src-2",
                    name="Custom DLP Rule",
                    action=Action.ALLOW,
                    enabled=True,
                    applications=["custom-app-xyz"],
                    source_users=["special-team"],
                    dlp_enabled=True,
                ),
            ],
        )
        target = PolicySet(
            name="Target",
            vendor=Vendor.PRISMA_ACCESS,
            rules=[
                PolicyRule(
                    rule_id="tgt-1",
                    name="Block Threats",
                    action=Action.DENY,
                    enabled=True,
                    url_categories=["malware", "phishing"],
                    source_addresses=["10.0.0.0/8"],
                ),
            ],
        )
        report = compare_policies(source, target)
        assert len(report.mappings) == 2
        # At least one gap expected
        gap_count = sum(1 for m in report.mappings if m.match_type == "gap")
        assert gap_count >= 1
        assert len(report.gaps) >= 1

    def test_feature_gap_warnings(self) -> None:
        source = PolicySet(
            name="Source",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(
                    rule_id="src-1",
                    name="DLP Rule",
                    action=Action.ALLOW,
                    enabled=True,
                    dlp_enabled=True,
                    ssl_inspection=True,
                ),
            ],
        )
        target = PolicySet(
            name="Target",
            vendor=Vendor.NETSKOPE,
            rules=[
                PolicyRule(
                    rule_id="tgt-1",
                    name="Basic Allow",
                    action=Action.ALLOW,
                    enabled=True,
                    dlp_enabled=False,
                    ssl_inspection=False,
                ),
            ],
        )
        report = compare_policies(source, target)
        # Should warn about DLP and SSL gaps
        warning_text = " ".join(report.warnings)
        assert "DLP" in warning_text or "SSL" in warning_text

    def test_empty_target(self) -> None:
        source = PolicySet(
            name="Source",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(rule_id="src-1", name="Rule", action=Action.ALLOW, enabled=True),
            ],
        )
        target = PolicySet(
            name="Target",
            vendor=Vendor.PRISMA_ACCESS,
            rules=[],
        )
        report = compare_policies(source, target)
        assert len(report.gaps) == 1
        assert report.coverage_pct == 0.0

    def test_unmatched_target_warnings(self) -> None:
        source = PolicySet(
            name="Source",
            vendor=Vendor.ZSCALER_ZIA,
            rules=[
                PolicyRule(rule_id="s1", name="Source", action=Action.ALLOW, enabled=True),
            ],
        )
        target = PolicySet(
            name="Target",
            vendor=Vendor.PRISMA_ACCESS,
            rules=[
                PolicyRule(rule_id="t1", name="Target A", action=Action.ALLOW, enabled=True),
                PolicyRule(rule_id="t2", name="Target B", action=Action.DENY, enabled=True),
                PolicyRule(rule_id="t3", name="Target C", action=Action.ALLOW, enabled=True),
            ],
        )
        report = compare_policies(source, target)
        assert len(report.warnings) >= 1
        assert "no source equivalent" in report.warnings[0].lower()
