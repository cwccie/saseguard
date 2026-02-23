"""Tests for policy ingestion and normalization."""

from __future__ import annotations

from saseguard.ingest import detect_vendor, ingest, load_file
from saseguard.models import Action, Vendor


class TestDetectVendor:
    """Tests for vendor auto-detection."""

    def test_zscaler_zia_explicit(self) -> None:
        data = {"vendor": "zscaler", "product": "zia"}
        assert detect_vendor(data) == Vendor.ZSCALER_ZIA

    def test_zscaler_zpa_explicit(self) -> None:
        data = {"vendor": "zscaler", "product": "zpa"}
        assert detect_vendor(data) == Vendor.ZSCALER_ZPA

    def test_prisma_explicit(self) -> None:
        data = {"vendor": "prisma"}
        assert detect_vendor(data) == Vendor.PRISMA_ACCESS

    def test_netskope_explicit(self) -> None:
        data = {"vendor": "netskope"}
        assert detect_vendor(data) == Vendor.NETSKOPE

    def test_zia_heuristic(self) -> None:
        data = {"url_filtering_rules": []}
        assert detect_vendor(data) == Vendor.ZSCALER_ZIA

    def test_zpa_heuristic(self) -> None:
        data = {"access_policies": []}
        assert detect_vendor(data) == Vendor.ZSCALER_ZPA

    def test_netskope_heuristic(self) -> None:
        data = {"real_time_policies": [], "policies": []}
        assert detect_vendor(data) == Vendor.NETSKOPE

    def test_unknown(self) -> None:
        data = {"foo": "bar"}
        assert detect_vendor(data) == Vendor.UNKNOWN


class TestLoadFile:
    """Tests for file loading."""

    def test_load_json(self, write_json) -> None:
        path = write_json({"vendor": "zscaler", "rules": []})
        data = load_file(path)
        assert data["vendor"] == "zscaler"

    def test_load_yaml(self, write_yaml) -> None:
        path = write_yaml({"vendor": "prisma", "rules": []})
        data = load_file(path)
        assert data["vendor"] == "prisma"


class TestIngestZscalerZIA:
    """Tests for Zscaler ZIA ingestion."""

    def test_ingest_zia(self, write_json, sample_zia_policy) -> None:
        path = write_json(sample_zia_policy)
        ps = ingest(path)
        assert ps.vendor == Vendor.ZSCALER_ZIA
        assert ps.name == "Corporate URL Filtering"
        assert len(ps.rules) == 5

    def test_zia_rule_actions(self, write_json, sample_zia_policy) -> None:
        path = write_json(sample_zia_policy)
        ps = ingest(path)
        assert ps.rules[0].action == Action.BLOCK
        assert ps.rules[1].action == Action.ALLOW

    def test_zia_rule_attributes(self, write_json, sample_zia_policy) -> None:
        path = write_json(sample_zia_policy)
        ps = ingest(path)
        rule = ps.rules[1]  # Allow Business Apps
        assert rule.ssl_inspection is True
        assert rule.dlp_enabled is True
        assert "office365" in rule.applications

    def test_zia_deny_default(self, write_json, sample_zia_policy) -> None:
        path = write_json(sample_zia_policy)
        ps = ingest(path)
        assert ps.has_deny_default is True


class TestIngestPrisma:
    """Tests for Prisma Access ingestion."""

    def test_ingest_prisma(self, write_json, sample_prisma_policy) -> None:
        path = write_json(sample_prisma_policy)
        ps = ingest(path)
        assert ps.vendor == Vendor.PRISMA_ACCESS
        assert len(ps.rules) == 3

    def test_prisma_zones(self, write_json, sample_prisma_policy) -> None:
        path = write_json(sample_prisma_policy)
        ps = ingest(path)
        rule = ps.rules[0]
        assert "untrust" in rule.source_zones
        assert "trust" in rule.destination_zones

    def test_prisma_ssl_from_profile(self, write_json, sample_prisma_policy) -> None:
        path = write_json(sample_prisma_policy)
        ps = ingest(path)
        rule = ps.rules[1]  # Allow outbound web
        assert rule.ssl_inspection is True
        assert rule.dlp_enabled is True


class TestIngestNetskope:
    """Tests for Netskope ingestion."""

    def test_ingest_netskope(self, write_json, sample_netskope_policy) -> None:
        path = write_json(sample_netskope_policy)
        ps = ingest(path)
        assert ps.vendor == Vendor.NETSKOPE
        assert len(ps.rules) == 3

    def test_netskope_apps(self, write_json, sample_netskope_policy) -> None:
        path = write_json(sample_netskope_policy)
        ps = ingest(path)
        rule = ps.rules[1]
        assert "Box" in rule.applications
        assert "corporate-box" in rule.applications

    def test_netskope_isolate_action(self, write_json, sample_netskope_policy) -> None:
        path = write_json(sample_netskope_policy)
        ps = ingest(path)
        rule = ps.rules[2]
        assert rule.action == Action.ISOLATE


class TestIngestVendorHint:
    """Tests for vendor hint override."""

    def test_vendor_hint_overrides_detection(self, write_json) -> None:
        data = {
            "vendor": "zscaler",
            "rules": [
                {"id": "1", "name": "Test", "action": "allow"},
            ],
        }
        path = write_json(data)
        ps = ingest(path, vendor_hint=Vendor.PRISMA_ACCESS)
        assert ps.vendor == Vendor.PRISMA_ACCESS

    def test_empty_rules(self, write_json) -> None:
        data = {"vendor": "zscaler", "url_filtering_rules": []}
        path = write_json(data)
        ps = ingest(path)
        assert len(ps.rules) == 0


class TestIngestYaml:
    """Tests for YAML ingestion."""

    def test_yaml_ingestion(self, write_yaml) -> None:
        data = {
            "vendor": "netskope",
            "real_time_policies": [
                {
                    "policy_id": "y1",
                    "name": "YAML Rule",
                    "action": "block",
                    "enabled": True,
                    "app": ["Dropbox"],
                },
            ],
        }
        path = write_yaml(data)
        ps = ingest(path)
        assert ps.vendor == Vendor.NETSKOPE
        assert len(ps.rules) == 1
        assert ps.rules[0].name == "YAML Rule"
