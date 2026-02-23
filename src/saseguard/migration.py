"""Migration helper - compare policies across vendors and identify gaps."""

from __future__ import annotations

import logging
from difflib import SequenceMatcher

from saseguard.models import (
    Action,
    MigrationMapping,
    MigrationReport,
    PolicyRule,
    PolicySet,
)

logger = logging.getLogger(__name__)


def _normalize_for_comparison(values: list[str]) -> frozenset[str]:
    """Normalize a list of values for comparison."""
    return frozenset(v.strip().lower() for v in values if v.strip())


def _action_compatible(a: Action, b: Action) -> bool:
    """Check if two actions are semantically equivalent."""
    allow_set = {Action.ALLOW}
    deny_set = {Action.DENY, Action.BLOCK}
    if a in allow_set and b in allow_set:
        return True
    if a in deny_set and b in deny_set:
        return True
    return a == b


def _compute_rule_similarity(source: PolicyRule, target: PolicyRule) -> float:
    """Compute similarity score between two rules (0.0 to 1.0)."""
    scores: list[float] = []

    # Action compatibility (weight: high)
    if _action_compatible(source.action, target.action):
        scores.append(1.0)
    else:
        scores.append(0.0)

    # Name similarity
    name_ratio = SequenceMatcher(
        None, source.name.lower(), target.name.lower()
    ).ratio()
    scores.append(name_ratio)

    # Application overlap
    src_apps = _normalize_for_comparison(source.applications)
    tgt_apps = _normalize_for_comparison(target.applications)
    if src_apps and tgt_apps:
        overlap = len(src_apps & tgt_apps) / max(len(src_apps | tgt_apps), 1)
        scores.append(overlap)
    elif not src_apps and not tgt_apps:
        scores.append(1.0)
    else:
        scores.append(0.2)

    # User/group overlap
    src_users = _normalize_for_comparison(source.source_users + source.source_groups)
    tgt_users = _normalize_for_comparison(target.source_users + target.source_groups)
    if src_users and tgt_users:
        overlap = len(src_users & tgt_users) / max(len(src_users | tgt_users), 1)
        scores.append(overlap)
    elif not src_users and not tgt_users:
        scores.append(1.0)
    else:
        scores.append(0.3)

    # Address overlap
    src_addrs = _normalize_for_comparison(
        source.source_addresses + source.destination_addresses
    )
    tgt_addrs = _normalize_for_comparison(
        target.source_addresses + target.destination_addresses
    )
    if src_addrs and tgt_addrs:
        overlap = len(src_addrs & tgt_addrs) / max(len(src_addrs | tgt_addrs), 1)
        scores.append(overlap)
    elif not src_addrs and not tgt_addrs:
        scores.append(1.0)
    else:
        scores.append(0.3)

    # DLP and SSL match
    if source.dlp_enabled == target.dlp_enabled:
        scores.append(1.0)
    else:
        scores.append(0.0)

    if source.ssl_inspection == target.ssl_inspection:
        scores.append(1.0)
    else:
        scores.append(0.0)

    # Weighted average (action and apps weigh more)
    weights = [3.0, 1.0, 2.5, 2.0, 1.5, 1.0, 1.0]
    total_weight = sum(weights[:len(scores)])
    weighted_sum = sum(s * w for s, w in zip(scores, weights, strict=False))
    return weighted_sum / total_weight if total_weight > 0 else 0.0


def _classify_match(confidence: float) -> str:
    """Classify match type from confidence score."""
    if confidence >= 0.85:
        return "exact"
    if confidence >= 0.55:
        return "partial"
    if confidence >= 0.35:
        return "manual"
    return "gap"


def compare_policies(source: PolicySet, target: PolicySet) -> MigrationReport:
    """Compare two policy sets and produce a migration mapping.

    Args:
        source: The source (origin) policy set.
        target: The target (destination) policy set.

    Returns:
        MigrationReport with rule mappings, gaps, and warnings.
    """
    mappings: list[MigrationMapping] = []
    gaps: list[str] = []
    warnings: list[str] = []
    used_targets: set[str] = set()

    source_rules = source.enabled_rules
    target_rules = target.enabled_rules

    for src_rule in source_rules:
        best_match: tuple[float, PolicyRule | None] = (0.0, None)

        for tgt_rule in target_rules:
            if tgt_rule.rule_id in used_targets:
                continue
            similarity = _compute_rule_similarity(src_rule, tgt_rule)
            if similarity > best_match[0]:
                best_match = (similarity, tgt_rule)

        confidence, matched_rule = best_match
        match_type = _classify_match(confidence)

        if matched_rule and match_type != "gap":
            used_targets.add(matched_rule.rule_id)
            mappings.append(MigrationMapping(
                source_rule_id=src_rule.rule_id,
                source_vendor=source.vendor,
                target_rule_id=matched_rule.rule_id,
                target_vendor=target.vendor,
                match_type=match_type,
                confidence=confidence,
                notes=_generate_mapping_notes(src_rule, matched_rule, match_type),
            ))
        else:
            mappings.append(MigrationMapping(
                source_rule_id=src_rule.rule_id,
                source_vendor=source.vendor,
                target_rule_id=None,
                target_vendor=target.vendor,
                match_type="gap",
                confidence=confidence,
                notes=f"No equivalent rule found for '{src_rule.name}'",
            ))
            gaps.append(
                f"Source rule '{src_rule.name}' ({src_rule.rule_id}) has no "
                f"equivalent in target policy."
            )

    # Check for unmatched target rules
    unmatched_targets = [
        r for r in target_rules if r.rule_id not in used_targets
    ]
    if unmatched_targets:
        warnings.append(
            f"{len(unmatched_targets)} target rules have no source equivalent: "
            + ", ".join(r.name for r in unmatched_targets[:5])
        )

    # Check for feature gaps
    src_has_dlp = any(r.dlp_enabled for r in source_rules)
    tgt_has_dlp = any(r.dlp_enabled for r in target_rules)
    if src_has_dlp and not tgt_has_dlp:
        warnings.append(
            "Source policy has DLP-enabled rules but target does not. "
            "Ensure DLP profiles are configured in the target platform."
        )

    src_has_ssl = any(r.ssl_inspection for r in source_rules)
    tgt_has_ssl = any(r.ssl_inspection for r in target_rules)
    if src_has_ssl and not tgt_has_ssl:
        warnings.append(
            "Source policy has SSL inspection but target does not. "
            "Configure SSL decryption in the target platform."
        )

    return MigrationReport(
        source_vendor=source.vendor,
        target_vendor=target.vendor,
        mappings=mappings,
        gaps=gaps,
        warnings=warnings,
    )


def _generate_mapping_notes(
    source: PolicyRule, target: PolicyRule, match_type: str
) -> str:
    """Generate notes about differences in a rule mapping."""
    notes_parts: list[str] = []

    if match_type == "partial":
        notes_parts.append("Partial match - review configuration details.")

    if source.action != target.action:
        notes_parts.append(
            f"Action differs: {source.action.value} vs {target.action.value}"
        )

    if source.ssl_inspection != target.ssl_inspection:
        notes_parts.append(
            f"SSL inspection differs: source={source.ssl_inspection}, "
            f"target={target.ssl_inspection}"
        )

    if source.dlp_enabled != target.dlp_enabled:
        notes_parts.append(
            f"DLP differs: source={source.dlp_enabled}, target={target.dlp_enabled}"
        )

    src_apps = _normalize_for_comparison(source.applications)
    tgt_apps = _normalize_for_comparison(target.applications)
    missing_apps = src_apps - tgt_apps
    if missing_apps:
        notes_parts.append(f"Missing apps in target: {', '.join(sorted(missing_apps))}")

    return " | ".join(notes_parts) if notes_parts else "Good match."
