"""Normalized policy models for cross-vendor SASE analysis."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Vendor(enum.Enum):
    """Supported SASE vendors."""

    ZSCALER_ZIA = "zscaler_zia"
    ZSCALER_ZPA = "zscaler_zpa"
    PRISMA_ACCESS = "prisma_access"
    NETSKOPE = "netskope"
    UNKNOWN = "unknown"


class Action(enum.Enum):
    """Policy action types."""

    ALLOW = "allow"
    DENY = "deny"
    BLOCK = "block"
    CAUTION = "caution"
    ISOLATE = "isolate"
    INSPECT = "inspect"
    BYPASS = "bypass"
    REDIRECT = "redirect"


class Severity(enum.Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskLevel(enum.Enum):
    """Aggregate risk levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    MINIMAL = "minimal"


@dataclass
class PolicyRule:
    """Normalized policy rule across all vendors."""

    rule_id: str
    name: str
    action: Action
    enabled: bool = True
    order: int = 0
    source_zones: list[str] = field(default_factory=list)
    destination_zones: list[str] = field(default_factory=list)
    source_addresses: list[str] = field(default_factory=list)
    destination_addresses: list[str] = field(default_factory=list)
    source_users: list[str] = field(default_factory=list)
    source_groups: list[str] = field(default_factory=list)
    applications: list[str] = field(default_factory=list)
    url_categories: list[str] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)
    ssl_inspection: bool = False
    dlp_enabled: bool = False
    logging_enabled: bool = True
    description: str = ""
    tags: list[str] = field(default_factory=list)
    vendor: Vendor = Vendor.UNKNOWN
    raw_data: dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicySet:
    """Collection of normalized policy rules from a single vendor."""

    name: str
    vendor: Vendor
    rules: list[PolicyRule] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def enabled_rules(self) -> list[PolicyRule]:
        """Return only enabled rules."""
        return [r for r in self.rules if r.enabled]

    @property
    def has_deny_default(self) -> bool:
        """Check if policy set ends with a deny-all default rule."""
        if not self.rules:
            return False
        last_rule = self.rules[-1]
        return (
            last_rule.action in (Action.DENY, Action.BLOCK)
            and not last_rule.source_addresses
            and not last_rule.destination_addresses
            and not last_rule.applications
        )


@dataclass
class Finding:
    """A single policy analysis finding."""

    finding_id: str
    severity: Severity
    category: str
    title: str
    description: str
    affected_rules: list[str] = field(default_factory=list)
    remediation: str = ""
    cis_reference: str = ""

    @property
    def priority_score(self) -> int:
        """Numeric priority for sorting (lower = more urgent)."""
        mapping = {
            Severity.CRITICAL: 1,
            Severity.HIGH: 2,
            Severity.MEDIUM: 3,
            Severity.LOW: 4,
            Severity.INFO: 5,
        }
        return mapping.get(self.severity, 5)


@dataclass
class RiskScore:
    """Risk score for a policy or policy set."""

    score: float  # 0.0 (safe) to 100.0 (critical)
    level: RiskLevel
    factors: list[str] = field(default_factory=list)
    breakdown: dict[str, float] = field(default_factory=dict)

    @staticmethod
    def from_score(score: float, factors: list[str] | None = None) -> RiskScore:
        """Create a RiskScore from a numeric score."""
        clamped = max(0.0, min(100.0, score))
        if clamped >= 80:
            level = RiskLevel.CRITICAL
        elif clamped >= 60:
            level = RiskLevel.HIGH
        elif clamped >= 40:
            level = RiskLevel.MEDIUM
        elif clamped >= 20:
            level = RiskLevel.LOW
        else:
            level = RiskLevel.MINIMAL
        return RiskScore(score=clamped, level=level, factors=factors or [])


@dataclass
class AnalysisReport:
    """Complete analysis report for a policy set."""

    policy_set_name: str
    vendor: Vendor
    total_rules: int
    enabled_rules: int
    findings: list[Finding] = field(default_factory=list)
    risk_score: RiskScore | None = None
    best_practice_score: float = 0.0
    recommendations: list[str] = field(default_factory=list)

    @property
    def critical_findings(self) -> list[Finding]:
        """Return critical severity findings."""
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def high_findings(self) -> list[Finding]:
        """Return high severity findings."""
        return [f for f in self.findings if f.severity == Severity.HIGH]


@dataclass
class MigrationMapping:
    """Mapping between rules across vendors during migration."""

    source_rule_id: str
    source_vendor: Vendor
    target_rule_id: str | None
    target_vendor: Vendor
    match_type: str  # "exact", "partial", "manual", "gap"
    confidence: float = 0.0
    notes: str = ""


@dataclass
class MigrationReport:
    """Report for policy migration between vendors."""

    source_vendor: Vendor
    target_vendor: Vendor
    mappings: list[MigrationMapping] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def coverage_pct(self) -> float:
        """Percentage of source rules that have target mappings."""
        if not self.mappings:
            return 0.0
        matched = sum(1 for m in self.mappings if m.match_type != "gap")
        return (matched / len(self.mappings)) * 100.0
