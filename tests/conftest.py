"""Shared test fixtures for SASEGuard tests."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from saseguard.models import Action, PolicyRule, PolicySet, Vendor


@pytest.fixture
def tmp_dir():
    """Provide a temporary directory for test files."""
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


@pytest.fixture
def write_json(tmp_dir: Path):
    """Helper to write a JSON file in the temp directory."""
    def _write(data: dict[str, Any], name: str = "policy.json") -> Path:
        path = tmp_dir / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path
    return _write


@pytest.fixture
def write_yaml(tmp_dir: Path):
    """Helper to write a YAML file in the temp directory."""
    def _write(data: dict[str, Any], name: str = "policy.yaml") -> Path:
        path = tmp_dir / name
        path.write_text(yaml.dump(data), encoding="utf-8")
        return path
    return _write


@pytest.fixture
def sample_zia_policy() -> dict[str, Any]:
    """Sample Zscaler ZIA policy data."""
    return {
        "vendor": "zscaler",
        "product": "zia",
        "name": "Corporate URL Filtering",
        "url_filtering_rules": [
            {
                "id": "zia-001",
                "name": "Block Malware Sites",
                "action": "block",
                "state": "ENABLED",
                "order": 1,
                "url_categories": ["malware", "phishing"],
                "users": ["all"],
                "groups": ["all-employees"],
                "enable_full_logging": True,
                "ssl_inspection": True,
            },
            {
                "id": "zia-002",
                "name": "Allow Business Apps",
                "action": "allow",
                "state": "ENABLED",
                "order": 2,
                "applications": ["office365", "salesforce", "slack"],
                "users": ["all"],
                "groups": ["all-employees"],
                "ssl_inspection": True,
                "dlp_enabled": True,
                "enable_full_logging": True,
            },
            {
                "id": "zia-003",
                "name": "Allow General Web",
                "action": "allow",
                "state": "ENABLED",
                "order": 3,
                "url_categories": ["business", "education", "news"],
                "enable_full_logging": True,
            },
            {
                "id": "zia-004",
                "name": "Block High Risk",
                "action": "block",
                "state": "ENABLED",
                "order": 4,
                "url_categories": ["gambling", "adult", "anonymizer"],
                "enable_full_logging": True,
            },
            {
                "id": "zia-005",
                "name": "Default Deny",
                "action": "block",
                "state": "ENABLED",
                "order": 99,
                "enable_full_logging": True,
            },
        ],
    }


@pytest.fixture
def sample_prisma_policy() -> dict[str, Any]:
    """Sample Prisma Access policy data."""
    return {
        "vendor": "prisma",
        "name": "Branch Office Security",
        "security_rules": [
            {
                "name": "prisma-001",
                "action": "deny",
                "disabled": False,
                "from": ["untrust"],
                "to": ["trust"],
                "source": ["any"],
                "destination": ["any"],
                "application": ["ssh", "telnet"],
                "service": ["any"],
                "log_end": True,
                "description": "Block inbound SSH/Telnet",
            },
            {
                "name": "prisma-002",
                "action": "allow",
                "disabled": False,
                "from": ["trust"],
                "to": ["untrust"],
                "source": ["10.0.0.0/8"],
                "destination": ["any"],
                "source_user": ["domain-users"],
                "application": ["web-browsing", "ssl"],
                "service": ["application-default"],
                "log_end": True,
                "profile_setting": {
                    "decryption": "ssl-decrypt-profile",
                    "data_filtering": "dlp-profile-1",
                },
                "description": "Allow outbound web",
            },
            {
                "name": "prisma-003",
                "action": "allow",
                "disabled": False,
                "from": ["trust"],
                "to": ["untrust"],
                "source": ["10.0.0.0/8"],
                "destination": ["any"],
                "application": ["office365-enterprise-access"],
                "service": ["application-default"],
                "source_user": ["domain-users"],
                "log_end": True,
                "profile_setting": {"data_filtering": "dlp-profile-1"},
                "description": "Allow O365",
            },
        ],
    }


@pytest.fixture
def sample_netskope_policy() -> dict[str, Any]:
    """Sample Netskope policy data."""
    return {
        "vendor": "netskope",
        "name": "Cloud Security Policies",
        "real_time_policies": [
            {
                "policy_id": "ns-001",
                "name": "Block Personal Email Upload",
                "action": "block",
                "enabled": True,
                "priority": 1,
                "app": ["Gmail"],
                "activity": ["upload"],
                "users": ["all"],
                "groups": ["all-employees"],
                "dlp_profile": "pii-ssn-ccn",
                "alert": True,
                "description": "Block PII upload to personal Gmail",
            },
            {
                "policy_id": "ns-002",
                "name": "Allow Corporate Cloud Storage",
                "action": "allow",
                "enabled": True,
                "priority": 2,
                "app": ["Box", "OneDrive"],
                "app_instance": ["corporate-box", "corporate-onedrive"],
                "users": ["all"],
                "groups": ["all-employees"],
                "dlp_profile": "sensitive-data",
                "ssl_decrypt": True,
                "alert": True,
                "description": "Allow corporate cloud storage with DLP",
            },
            {
                "policy_id": "ns-003",
                "name": "Quarantine Unmanaged Devices",
                "action": "quarantine",
                "enabled": True,
                "priority": 3,
                "traffic_type": ["cloud"],
                "users": ["all"],
                "alert": True,
                "description": "Quarantine access from unmanaged devices",
            },
        ],
    }


@pytest.fixture
def permissive_policy() -> PolicySet:
    """A policy set with overly permissive rules for testing."""
    return PolicySet(
        name="Permissive Test",
        vendor=Vendor.ZSCALER_ZIA,
        rules=[
            PolicyRule(
                rule_id="perm-001",
                name="Allow Everything",
                action=Action.ALLOW,
                enabled=True,
                order=1,
            ),
            PolicyRule(
                rule_id="perm-002",
                name="Allow All Users Anywhere",
                action=Action.ALLOW,
                enabled=True,
                order=2,
                source_addresses=["any"],
                destination_addresses=["any"],
            ),
        ],
    )


@pytest.fixture
def secure_policy() -> PolicySet:
    """A well-configured policy set for testing."""
    return PolicySet(
        name="Secure Test",
        vendor=Vendor.PRISMA_ACCESS,
        rules=[
            PolicyRule(
                rule_id="sec-001",
                name="Allow Verified Users to Apps",
                action=Action.ALLOW,
                enabled=True,
                order=1,
                source_addresses=["10.0.0.0/8"],
                destination_addresses=["192.168.1.0/24"],
                source_users=["authenticated-users"],
                source_groups=["engineering"],
                applications=["jira", "confluence"],
                protocols=["tcp"],
                ports=["443"],
                ssl_inspection=True,
                dlp_enabled=True,
                logging_enabled=True,
            ),
            PolicyRule(
                rule_id="sec-002",
                name="Block All Other",
                action=Action.DENY,
                enabled=True,
                order=99,
                logging_enabled=True,
            ),
        ],
    )
