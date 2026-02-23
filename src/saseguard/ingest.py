"""Policy ingestion and normalization for multiple SASE vendors."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

from saseguard.models import Action, PolicyRule, PolicySet, Vendor

logger = logging.getLogger(__name__)

# Mapping vendor-specific action strings to normalized Action enum
_ACTION_MAP: dict[str, Action] = {
    # Zscaler
    "allow": Action.ALLOW,
    "block": Action.BLOCK,
    "caution": Action.CAUTION,
    "isolate": Action.ISOLATE,
    "icap_response": Action.INSPECT,
    # Prisma
    "deny": Action.DENY,
    "drop": Action.DENY,
    "reset-client": Action.DENY,
    "reset-server": Action.DENY,
    "reset-both": Action.DENY,
    # Netskope
    "alert": Action.CAUTION,
    "bypass": Action.BYPASS,
    "redirect": Action.REDIRECT,
    "coach": Action.CAUTION,
    "quarantine": Action.ISOLATE,
}


def load_file(path: Path) -> dict[str, Any]:
    """Load a JSON or YAML policy file."""
    content = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        return yaml.safe_load(content)
    if suffix == ".json":
        return json.loads(content)
    # Try JSON first, then YAML
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        return yaml.safe_load(content)


def detect_vendor(data: dict[str, Any]) -> Vendor:
    """Auto-detect vendor from policy file structure."""
    if "zscaler" in str(data.get("vendor", "")).lower():
        if "zpa" in str(data.get("product", "")).lower():
            return Vendor.ZSCALER_ZPA
        return Vendor.ZSCALER_ZIA
    if "prisma" in str(data.get("vendor", "")).lower():
        return Vendor.PRISMA_ACCESS
    if "netskope" in str(data.get("vendor", "")).lower():
        return Vendor.NETSKOPE

    # Heuristic detection from structure
    keys = set(data.keys())
    if "url_filtering_rules" in keys or "firewall_rules" in keys:
        return Vendor.ZSCALER_ZIA
    if "access_policies" in keys or "app_segments" in keys:
        return Vendor.ZSCALER_ZPA
    if "security_rules" in keys and "zones" in str(data):
        return Vendor.PRISMA_ACCESS
    if "policies" in keys and "real_time_policies" in keys:
        return Vendor.NETSKOPE
    if "steering_policies" in keys or "dlp_profiles" in keys:
        return Vendor.NETSKOPE

    return Vendor.UNKNOWN


def _normalize_action(raw_action: str) -> Action:
    """Normalize a vendor-specific action string."""
    lower = raw_action.strip().lower().replace("-", "_").replace(" ", "_")
    if lower in _ACTION_MAP:
        return _ACTION_MAP[lower]
    # Fallback heuristics
    if "allow" in lower or "permit" in lower or "pass" in lower:
        return Action.ALLOW
    if "deny" in lower or "block" in lower or "drop" in lower or "reject" in lower:
        return Action.DENY
    return Action.ALLOW


def _ensure_list(value: Any) -> list[str]:
    """Coerce a value into a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _parse_zscaler_zia_rule(raw: dict[str, Any], index: int) -> PolicyRule:
    """Parse a Zscaler ZIA rule into normalized form."""
    rule_id = str(raw.get("id", f"zia-{index}"))
    return PolicyRule(
        rule_id=rule_id,
        name=raw.get("name", f"ZIA Rule {index}"),
        action=_normalize_action(str(raw.get("action", "allow"))),
        enabled=raw.get("state", "ENABLED") == "ENABLED",
        order=raw.get("order", index),
        source_addresses=_ensure_list(raw.get("src_ips")),
        destination_addresses=_ensure_list(raw.get("dest_addresses")),
        source_users=_ensure_list(raw.get("users")),
        source_groups=_ensure_list(raw.get("groups")),
        applications=_ensure_list(raw.get("applications")),
        url_categories=_ensure_list(raw.get("url_categories")),
        protocols=_ensure_list(raw.get("protocols")),
        ports=_ensure_list(raw.get("ports")),
        ssl_inspection=raw.get("ssl_inspection", False) is True,
        dlp_enabled=raw.get("dlp_enabled", False) is True
        or bool(raw.get("dlp_dictionaries")),
        logging_enabled=raw.get("enable_full_logging", True) is True,
        description=raw.get("description", ""),
        tags=_ensure_list(raw.get("labels")),
        vendor=Vendor.ZSCALER_ZIA,
        raw_data=raw,
    )


def _parse_zscaler_zpa_rule(raw: dict[str, Any], index: int) -> PolicyRule:
    """Parse a Zscaler ZPA access policy rule."""
    rule_id = str(raw.get("id", f"zpa-{index}"))
    return PolicyRule(
        rule_id=rule_id,
        name=raw.get("name", f"ZPA Rule {index}"),
        action=_normalize_action(str(raw.get("action", "allow"))),
        enabled=raw.get("enabled", True) is True,
        order=raw.get("rule_order", index),
        source_users=_ensure_list(raw.get("conditions", {}).get("users")),
        source_groups=_ensure_list(raw.get("conditions", {}).get("groups")),
        applications=_ensure_list(raw.get("app_segments")),
        source_addresses=_ensure_list(raw.get("conditions", {}).get("client_types")),
        destination_addresses=_ensure_list(raw.get("conditions", {}).get("server_groups")),
        protocols=_ensure_list(raw.get("conditions", {}).get("protocols")),
        description=raw.get("description", ""),
        vendor=Vendor.ZSCALER_ZPA,
        raw_data=raw,
    )


def _parse_prisma_rule(raw: dict[str, Any], index: int) -> PolicyRule:
    """Parse a Palo Alto Prisma Access security rule."""
    rule_id = str(raw.get("name", f"prisma-{index}"))
    return PolicyRule(
        rule_id=rule_id,
        name=raw.get("name", f"Prisma Rule {index}"),
        action=_normalize_action(str(raw.get("action", "allow"))),
        enabled=raw.get("disabled", False) is not True,
        order=index,
        source_zones=_ensure_list(raw.get("from")),
        destination_zones=_ensure_list(raw.get("to")),
        source_addresses=_ensure_list(raw.get("source")),
        destination_addresses=_ensure_list(raw.get("destination")),
        source_users=_ensure_list(raw.get("source_user")),
        applications=_ensure_list(raw.get("application")),
        url_categories=_ensure_list(raw.get("category")),
        protocols=_ensure_list(raw.get("service")),
        ssl_inspection=raw.get("type", "") == "ssl-forward-proxy"
        or bool(raw.get("profile_setting", {}).get("decryption")),
        dlp_enabled=bool(raw.get("profile_setting", {}).get("data_filtering")),
        logging_enabled=raw.get("log_end", True) is True,
        description=raw.get("description", ""),
        tags=_ensure_list(raw.get("tag")),
        vendor=Vendor.PRISMA_ACCESS,
        raw_data=raw,
    )


def _parse_netskope_rule(raw: dict[str, Any], index: int) -> PolicyRule:
    """Parse a Netskope real-time or steering policy rule."""
    rule_id = str(raw.get("policy_id", raw.get("id", f"ns-{index}")))
    return PolicyRule(
        rule_id=rule_id,
        name=raw.get("name", raw.get("policy_name", f"Netskope Rule {index}")),
        action=_normalize_action(str(raw.get("action", "allow"))),
        enabled=raw.get("enabled", True) is True,
        order=raw.get("priority", index),
        source_users=_ensure_list(raw.get("users")),
        source_groups=_ensure_list(raw.get("groups")),
        applications=_ensure_list(raw.get("app"))
        + _ensure_list(raw.get("app_instance")),
        url_categories=_ensure_list(raw.get("category")),
        protocols=_ensure_list(raw.get("traffic_type")),
        dlp_enabled=bool(raw.get("dlp_profile")),
        ssl_inspection=raw.get("ssl_decrypt", False) is True,
        logging_enabled=raw.get("alert", True) is True,
        description=raw.get("description", ""),
        tags=_ensure_list(raw.get("labels")),
        vendor=Vendor.NETSKOPE,
        raw_data=raw,
    )


def _extract_rules_list(data: dict[str, Any], vendor: Vendor) -> list[dict[str, Any]]:
    """Extract the list of raw rules from vendor-specific structures."""
    # Check explicit rules key first
    if "rules" in data:
        return data["rules"]

    if vendor == Vendor.ZSCALER_ZIA:
        for key in ("url_filtering_rules", "firewall_rules", "web_app_rules"):
            if key in data:
                return data[key]
    elif vendor == Vendor.ZSCALER_ZPA:
        for key in ("access_policies", "app_connector_policies", "policies"):
            if key in data:
                val = data[key]
                if isinstance(val, dict) and "rules" in val:
                    return val["rules"]
                if isinstance(val, list):
                    return val
    elif vendor == Vendor.PRISMA_ACCESS:
        for key in ("security_rules", "rules", "entry"):
            if key in data:
                return data[key]
        # Nested under rulebase
        rulebase = data.get("rulebase", {})
        if isinstance(rulebase, dict):
            for key in ("security", "rules", "entry"):
                if key in rulebase:
                    return rulebase[key]
    elif vendor == Vendor.NETSKOPE:
        for key in ("real_time_policies", "policies", "steering_policies"):
            if key in data:
                return data[key]

    # Fallback: if data itself is a list
    if "policies" in data and isinstance(data["policies"], list):
        return data["policies"]

    return []


def ingest(path: Path, vendor_hint: Vendor | None = None) -> PolicySet:
    """Ingest a policy file and return a normalized PolicySet.

    Args:
        path: Path to JSON or YAML policy file.
        vendor_hint: Optional vendor override. Auto-detected if None.

    Returns:
        Normalized PolicySet.
    """
    data = load_file(path)
    vendor = vendor_hint if vendor_hint else detect_vendor(data)

    raw_rules = _extract_rules_list(data, vendor)
    logger.info("Detected vendor=%s, found %d raw rules", vendor.value, len(raw_rules))

    parser_map = {
        Vendor.ZSCALER_ZIA: _parse_zscaler_zia_rule,
        Vendor.ZSCALER_ZPA: _parse_zscaler_zpa_rule,
        Vendor.PRISMA_ACCESS: _parse_prisma_rule,
        Vendor.NETSKOPE: _parse_netskope_rule,
    }
    parser = parser_map.get(vendor, _parse_zscaler_zia_rule)

    rules: list[PolicyRule] = []
    for idx, raw in enumerate(raw_rules):
        try:
            rule = parser(raw, idx)
            rules.append(rule)
        except (KeyError, TypeError, ValueError) as exc:
            logger.warning("Skipping malformed rule at index %d: %s", idx, exc)

    policy_name = data.get("name", data.get("policy_name", path.stem))
    return PolicySet(
        name=str(policy_name),
        vendor=vendor,
        rules=rules,
        metadata={
            "source_file": str(path),
            "total_raw_rules": len(raw_rules),
            "parsed_rules": len(rules),
        },
    )
