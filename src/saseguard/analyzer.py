"""Policy analysis engine - detect issues, score risk, check best practices."""

from __future__ import annotations

import logging

from saseguard.models import (
    Action,
    AnalysisReport,
    Finding,
    PolicyRule,
    PolicySet,
    RiskScore,
    Severity,
)

logger = logging.getLogger(__name__)

# Countries commonly geo-blocked in SASE policies
HIGH_RISK_COUNTRIES = {
    "CN", "RU", "KP", "IR", "SY", "CU", "VE",
    "China", "Russia", "North Korea", "Iran", "Syria", "Cuba", "Venezuela",
}

# Overly broad wildcards and "any" markers
_ANY_MARKERS = {"any", "*", "0.0.0.0/0", "::/0", "all", "Any"}

_FINDING_COUNTER = 0


def _next_finding_id() -> str:
    """Generate a sequential finding ID."""
    global _FINDING_COUNTER  # noqa: PLW0603
    _FINDING_COUNTER += 1
    return f"SG-{_FINDING_COUNTER:04d}"


def _is_any(values: list[str]) -> bool:
    """Check if a field effectively means 'any'."""
    if not values:
        return True
    return any(v.strip() in _ANY_MARKERS for v in values)


def detect_overly_permissive(rules: list[PolicyRule]) -> list[Finding]:
    """Find rules that allow too much traffic."""
    findings: list[Finding] = []
    for rule in rules:
        if rule.action not in (Action.ALLOW, Action.BYPASS):
            continue
        if not rule.enabled:
            continue

        issues: list[str] = []
        if _is_any(rule.source_addresses) and _is_any(rule.destination_addresses):
            issues.append("source and destination are both unrestricted")
        if _is_any(rule.applications) and _is_any(rule.url_categories):
            issues.append("no application or URL category restrictions")
        if _is_any(rule.source_users) and _is_any(rule.source_groups):
            issues.append("no user or group restrictions (violates zero-trust)")
        if _is_any(rule.protocols) and _is_any(rule.ports):
            issues.append("no protocol or port restrictions")

        if len(issues) >= 2:
            severity = Severity.CRITICAL if len(issues) >= 3 else Severity.HIGH
            findings.append(Finding(
                finding_id=_next_finding_id(),
                severity=severity,
                category="overly-permissive",
                title=f"Overly permissive rule: {rule.name}",
                description=(
                    f"Rule '{rule.name}' (ID: {rule.rule_id}) is overly permissive: "
                    + "; ".join(issues) + "."
                ),
                affected_rules=[rule.rule_id],
                remediation=(
                    "Restrict this rule by specifying source/destination addresses, "
                    "applications, user groups, and protocols. Apply least-privilege principles."
                ),
            ))
    return findings


def detect_shadowed_rules(rules: list[PolicyRule]) -> list[Finding]:
    """Find rules that are shadowed by earlier, broader rules."""
    findings: list[Finding] = []
    enabled = [r for r in rules if r.enabled]
    for i, later in enumerate(enabled):
        for earlier in enabled[:i]:
            if earlier.action != later.action:
                continue
            # Check if earlier rule is a superset of later rule
            if (
                _is_any(earlier.source_addresses)
                and _is_any(earlier.destination_addresses)
                and _is_any(earlier.applications)
                and not _is_any(later.source_addresses)
            ):
                findings.append(Finding(
                    finding_id=_next_finding_id(),
                    severity=Severity.MEDIUM,
                    category="shadowed-rule",
                    title=f"Rule '{later.name}' shadowed by '{earlier.name}'",
                    description=(
                        f"Rule '{later.name}' (order {later.order}) is shadowed by the broader "
                        f"rule '{earlier.name}' (order {earlier.order}). "
                        f"The later rule will never match any traffic."
                    ),
                    affected_rules=[later.rule_id, earlier.rule_id],
                    remediation=(
                        "Reorder rules so more specific rules appear before broader ones, "
                        "or remove the shadowed rule if it is redundant."
                    ),
                ))
    return findings


def detect_conflicting_rules(rules: list[PolicyRule]) -> list[Finding]:
    """Find rules with overlapping match criteria but different actions."""
    findings: list[Finding] = []
    enabled = [r for r in rules if r.enabled]
    seen_pairs: set[tuple[str, str]] = set()
    for i, rule_a in enumerate(enabled):
        for rule_b in enabled[i + 1:]:
            pair = tuple(sorted([rule_a.rule_id, rule_b.rule_id]))
            if pair in seen_pairs:
                continue
            if rule_a.action == rule_b.action:
                continue
            # Check for overlap in applications
            apps_overlap = (
                _is_any(rule_a.applications)
                or _is_any(rule_b.applications)
                or bool(set(rule_a.applications) & set(rule_b.applications))
            )
            users_overlap = (
                _is_any(rule_a.source_users)
                or _is_any(rule_b.source_users)
                or bool(set(rule_a.source_users) & set(rule_b.source_users))
            )
            if apps_overlap and users_overlap:
                seen_pairs.add(pair)
                findings.append(Finding(
                    finding_id=_next_finding_id(),
                    severity=Severity.HIGH,
                    category="conflicting-rules",
                    title=f"Conflicting actions: '{rule_a.name}' vs '{rule_b.name}'",
                    description=(
                        f"Rules '{rule_a.name}' ({rule_a.action.value}) and "
                        f"'{rule_b.name}' ({rule_b.action.value}) have overlapping match "
                        f"criteria but different actions. Resolution depends on rule order."
                    ),
                    affected_rules=[rule_a.rule_id, rule_b.rule_id],
                    remediation=(
                        "Review these rules for correct ordering. Ensure the intended action "
                        "takes precedence. Consider merging or deconflicting the match criteria."
                    ),
                ))
    return findings


def check_deny_default(policy_set: PolicySet) -> list[Finding]:
    """Check for missing deny-default at the end of the rule set."""
    findings: list[Finding] = []
    if not policy_set.has_deny_default:
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.CRITICAL,
            category="missing-deny-default",
            title="Missing deny-all default rule",
            description=(
                f"Policy set '{policy_set.name}' does not end with an explicit deny-all rule. "
                "Traffic not matching any rule may be implicitly allowed depending on "
                "the vendor's default behavior."
            ),
            affected_rules=[],
            remediation=(
                "Add an explicit deny-all rule at the end of the policy set to enforce "
                "a default-deny posture consistent with zero-trust principles."
            ),
            cis_reference="CIS SASE Benchmark 1.1 - Default Deny",
        ))
    return findings


def check_best_practices(rules: list[PolicyRule]) -> list[Finding]:
    """Verify SASE best practices across all rules."""
    findings: list[Finding] = []
    enabled = [r for r in rules if r.enabled]
    if not enabled:
        return findings

    # Check DLP coverage
    allow_rules = [r for r in enabled if r.action in (Action.ALLOW, Action.BYPASS)]
    dlp_enabled_count = sum(1 for r in allow_rules if r.dlp_enabled)
    if allow_rules and dlp_enabled_count < len(allow_rules) * 0.5:
        no_dlp = [r.rule_id for r in allow_rules if not r.dlp_enabled]
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.HIGH,
            category="dlp-coverage",
            title="Insufficient DLP coverage on allow rules",
            description=(
                f"Only {dlp_enabled_count}/{len(allow_rules)} allow rules have DLP enabled. "
                "Data loss prevention should cover at least 50% of allow rules."
            ),
            affected_rules=no_dlp[:10],
            remediation="Enable DLP profiles on all allow rules that handle sensitive data.",
        ))

    # Check SSL inspection coverage
    ssl_count = sum(1 for r in allow_rules if r.ssl_inspection)
    if allow_rules and ssl_count < len(allow_rules) * 0.5:
        no_ssl = [r.rule_id for r in allow_rules if not r.ssl_inspection]
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.HIGH,
            category="ssl-inspection",
            title="Insufficient SSL inspection coverage",
            description=(
                f"Only {ssl_count}/{len(allow_rules)} allow rules have SSL inspection. "
                "Encrypted traffic should be inspected to detect threats and data exfiltration."
            ),
            affected_rules=no_ssl[:10],
            remediation=(
                "Enable SSL/TLS inspection on allow rules. Exempt only trusted services "
                "like banking or healthcare that require end-to-end encryption."
            ),
        ))

    # Check logging
    no_log_rules = [r for r in enabled if not r.logging_enabled]
    if no_log_rules:
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.MEDIUM,
            category="logging-disabled",
            title=f"{len(no_log_rules)} rules have logging disabled",
            description=(
                f"Rules without logging: {', '.join(r.name for r in no_log_rules[:5])}. "
                "Logging is essential for forensic analysis and compliance."
            ),
            affected_rules=[r.rule_id for r in no_log_rules],
            remediation="Enable logging on all rules for audit trail and incident response.",
        ))

    # Check bypass rules (SSL bypass is risky)
    bypass_rules = [r for r in enabled if r.action == Action.BYPASS]
    if bypass_rules:
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.MEDIUM,
            category="bypass-rules",
            title=f"{len(bypass_rules)} bypass/exempt rules detected",
            description=(
                "Bypass rules skip security inspection entirely. Each bypass rule "
                "creates a potential blind spot in the security posture."
            ),
            affected_rules=[r.rule_id for r in bypass_rules],
            remediation=(
                "Review each bypass rule for necessity. Minimize exemptions and "
                "ensure bypassed traffic is monitored through alternative means."
            ),
        ))

    # Check zero-trust: rules without user/group restrictions
    no_identity = [
        r for r in allow_rules
        if _is_any(r.source_users) and _is_any(r.source_groups)
    ]
    if no_identity and len(no_identity) > len(allow_rules) * 0.3:
        findings.append(Finding(
            finding_id=_next_finding_id(),
            severity=Severity.HIGH,
            category="zero-trust-identity",
            title="Many allow rules lack identity-based access control",
            description=(
                f"{len(no_identity)}/{len(allow_rules)} allow rules have no user/group "
                "restrictions. Zero-trust requires identity verification for all access."
            ),
            affected_rules=[r.rule_id for r in no_identity[:10]],
            remediation=(
                "Add user or group conditions to allow rules. Implement identity-aware "
                "access policies aligned with zero-trust architecture."
            ),
        ))

    return findings


def compute_risk_score(policy_set: PolicySet, findings: list[Finding]) -> RiskScore:
    """Compute an aggregate risk score based on policy analysis findings.

    Scoring methodology:
    - Base score starts at 0 (clean)
    - Each finding adds weight based on severity
    - Structural issues (no deny-default) add extra penalty
    - Score is capped at 100
    """
    score = 0.0
    factors: list[str] = []
    breakdown: dict[str, float] = {}

    severity_weights = {
        Severity.CRITICAL: 20.0,
        Severity.HIGH: 12.0,
        Severity.MEDIUM: 6.0,
        Severity.LOW: 2.0,
        Severity.INFO: 0.5,
    }

    category_scores: dict[str, float] = {}
    for finding in findings:
        weight = severity_weights.get(finding.severity, 1.0)
        category_scores.setdefault(finding.category, 0.0)
        category_scores[finding.category] += weight

    for category, cat_score in category_scores.items():
        capped = min(cat_score, 30.0)
        score += capped
        breakdown[category] = capped
        factors.append(f"{category}: {capped:.1f}")

    # Bonus penalty for no deny-default
    if not policy_set.has_deny_default:
        score += 10.0
        factors.append("no deny-default: +10.0")
        breakdown["structural-penalty"] = 10.0

    # Ratio of enabled allow vs deny rules
    enabled = policy_set.enabled_rules
    if enabled:
        allow_ratio = sum(
            1 for r in enabled if r.action in (Action.ALLOW, Action.BYPASS)
        ) / len(enabled)
        if allow_ratio > 0.9:
            penalty = (allow_ratio - 0.9) * 50.0
            score += penalty
            factors.append(f"allow-ratio {allow_ratio:.0%}: +{penalty:.1f}")
            breakdown["allow-ratio-penalty"] = penalty

    return RiskScore.from_score(score, factors)


def compute_best_practice_score(policy_set: PolicySet) -> float:
    """Compute a best-practice adherence score from 0-100.

    100 = fully compliant, 0 = no best practices followed.
    """
    checks: list[bool] = []
    enabled = policy_set.enabled_rules
    if not enabled:
        return 0.0

    allow_rules = [r for r in enabled if r.action in (Action.ALLOW, Action.BYPASS)]

    # 1. Deny-default exists
    checks.append(policy_set.has_deny_default)

    # 2. DLP coverage >= 50%
    if allow_rules:
        dlp_pct = sum(1 for r in allow_rules if r.dlp_enabled) / len(allow_rules)
        checks.append(dlp_pct >= 0.5)
    else:
        checks.append(True)

    # 3. SSL inspection >= 50%
    if allow_rules:
        ssl_pct = sum(1 for r in allow_rules if r.ssl_inspection) / len(allow_rules)
        checks.append(ssl_pct >= 0.5)
    else:
        checks.append(True)

    # 4. All rules have logging
    checks.append(all(r.logging_enabled for r in enabled))

    # 5. Identity-based access on most allow rules
    if allow_rules:
        identity_pct = sum(
            1 for r in allow_rules
            if not _is_any(r.source_users) or not _is_any(r.source_groups)
        ) / len(allow_rules)
        checks.append(identity_pct >= 0.7)
    else:
        checks.append(True)

    # 6. No bypass rules
    checks.append(not any(r.action == Action.BYPASS for r in enabled))

    # 7. Reasonable rule count (not too many, not too few)
    checks.append(1 <= len(enabled) <= 500)

    # 8. No disabled rules cluttering the set
    disabled_ratio = 1.0 - (len(enabled) / max(len(policy_set.rules), 1))
    checks.append(disabled_ratio < 0.3)

    return (sum(checks) / len(checks)) * 100.0


def generate_recommendations(
    findings: list[Finding], risk_score: RiskScore
) -> list[str]:
    """Generate prioritized remediation recommendations."""
    recommendations: list[str] = []

    # Sort findings by priority
    sorted_findings = sorted(findings, key=lambda f: f.priority_score)

    if risk_score.level.value in ("critical", "high"):
        recommendations.append(
            f"[URGENT] Overall risk is {risk_score.level.value.upper()}. Immediate remediation required."
        )

    seen_categories: set[str] = set()
    for finding in sorted_findings:
        if finding.category in seen_categories:
            continue
        seen_categories.add(finding.category)
        prefix = f"[{finding.severity.value.upper()}]"
        recommendations.append(f"{prefix} {finding.remediation}")

    return recommendations


def analyze(policy_set: PolicySet) -> AnalysisReport:
    """Run full analysis on a policy set and produce a report.

    Args:
        policy_set: Normalized policy set to analyze.

    Returns:
        Complete AnalysisReport with findings, risk score, and recommendations.
    """
    global _FINDING_COUNTER  # noqa: PLW0603
    _FINDING_COUNTER = 0

    findings: list[Finding] = []
    enabled = policy_set.enabled_rules

    # Run all detectors
    findings.extend(detect_overly_permissive(enabled))
    findings.extend(detect_shadowed_rules(enabled))
    findings.extend(detect_conflicting_rules(enabled))
    findings.extend(check_deny_default(policy_set))
    findings.extend(check_best_practices(enabled))

    # Compute scores
    risk_score = compute_risk_score(policy_set, findings)
    bp_score = compute_best_practice_score(policy_set)
    recommendations = generate_recommendations(findings, risk_score)

    return AnalysisReport(
        policy_set_name=policy_set.name,
        vendor=policy_set.vendor,
        total_rules=len(policy_set.rules),
        enabled_rules=len(enabled),
        findings=findings,
        risk_score=risk_score,
        best_practice_score=bp_score,
        recommendations=recommendations,
    )
