"""Reporting engine - compliance summaries, risk heatmaps, remediation output."""

from __future__ import annotations

import json
import logging
from io import StringIO
from typing import TextIO

from saseguard.models import (
    AnalysisReport,
    MigrationReport,
    Severity,
)

logger = logging.getLogger(__name__)


def _severity_bar(count: int, max_width: int = 40) -> str:
    """Create a text-based bar for severity counts."""
    if count == 0:
        return ""
    width = min(count, max_width)
    return "#" * width + (f" ({count})" if count > max_width else "")


def _risk_indicator(score: float) -> str:
    """Create a text risk indicator."""
    filled = int(score / 5)
    empty = 20 - filled
    return "[" + "X" * filled + "." * empty + f"] {score:.1f}/100"


def format_analysis_report(report: AnalysisReport) -> str:
    """Format an analysis report as a human-readable text report."""
    buf = StringIO()
    _write_analysis_report(buf, report)
    return buf.getvalue()


def _write_analysis_report(out: TextIO, report: AnalysisReport) -> None:
    """Write a formatted analysis report."""
    width = 72
    out.write("=" * width + "\n")
    out.write("  SASEGuard Policy Analysis Report\n")
    out.write("=" * width + "\n\n")

    # Summary
    out.write("SUMMARY\n")
    out.write("-" * width + "\n")
    out.write(f"  Policy Set:      {report.policy_set_name}\n")
    out.write(f"  Vendor:          {report.vendor.value}\n")
    out.write(f"  Total Rules:     {report.total_rules}\n")
    out.write(f"  Enabled Rules:   {report.enabled_rules}\n")
    out.write(f"  Total Findings:  {len(report.findings)}\n")
    out.write("\n")

    # Risk Score
    if report.risk_score:
        out.write("RISK SCORE\n")
        out.write("-" * width + "\n")
        out.write(f"  Overall: {_risk_indicator(report.risk_score.score)}\n")
        out.write(f"  Level:   {report.risk_score.level.value.upper()}\n")
        if report.risk_score.breakdown:
            out.write("  Breakdown:\n")
            for category, value in sorted(
                report.risk_score.breakdown.items(), key=lambda x: -x[1]
            ):
                out.write(f"    {category:30s} {value:6.1f}\n")
        out.write("\n")

    # Best Practice Score
    out.write("BEST PRACTICE ADHERENCE\n")
    out.write("-" * width + "\n")
    out.write(f"  Score: {report.best_practice_score:.0f}/100\n")
    out.write("\n")

    # Findings Heatmap
    out.write("FINDINGS HEATMAP\n")
    out.write("-" * width + "\n")
    severity_counts: dict[Severity, int] = {}
    for finding in report.findings:
        severity_counts.setdefault(finding.severity, 0)
        severity_counts[finding.severity] += 1

    for severity in Severity:
        count = severity_counts.get(severity, 0)
        label = f"  {severity.value.upper():10s}"
        bar = _severity_bar(count)
        if count > 0:
            out.write(f"{label} {bar}\n")
        else:
            out.write(f"{label} (none)\n")
    out.write("\n")

    # Detailed Findings
    if report.findings:
        out.write("DETAILED FINDINGS\n")
        out.write("-" * width + "\n")
        sorted_findings = sorted(report.findings, key=lambda f: f.priority_score)
        for _idx, finding in enumerate(sorted_findings, 1):
            out.write(f"\n  [{finding.severity.value.upper()}] {finding.finding_id}: "
                      f"{finding.title}\n")
            out.write(f"    Category: {finding.category}\n")
            _write_wrapped(out, "Description", finding.description, indent=4)
            if finding.affected_rules:
                out.write(f"    Affected:  {', '.join(finding.affected_rules[:5])}")
                if len(finding.affected_rules) > 5:
                    out.write(f" (+{len(finding.affected_rules) - 5} more)")
                out.write("\n")
            _write_wrapped(out, "Remediation", finding.remediation, indent=4)
            if finding.cis_reference:
                out.write(f"    Reference: {finding.cis_reference}\n")
        out.write("\n")

    # Recommendations
    if report.recommendations:
        out.write("RECOMMENDATIONS (Priority Order)\n")
        out.write("-" * width + "\n")
        for idx, rec in enumerate(report.recommendations, 1):
            out.write(f"  {idx}. {rec}\n")
        out.write("\n")

    out.write("=" * width + "\n")
    out.write("  End of Report\n")
    out.write("=" * width + "\n")


def _write_wrapped(out: TextIO, label: str, text: str, indent: int = 4) -> None:
    """Write a label and wrapped text."""
    prefix = " " * indent
    out.write(f"{prefix}{label}: {text}\n")


def format_migration_report(report: MigrationReport) -> str:
    """Format a migration comparison report."""
    buf = StringIO()
    _write_migration_report(buf, report)
    return buf.getvalue()


def _write_migration_report(out: TextIO, report: MigrationReport) -> None:
    """Write a formatted migration report."""
    width = 72
    out.write("=" * width + "\n")
    out.write("  SASEGuard Migration Analysis Report\n")
    out.write("=" * width + "\n\n")

    out.write("MIGRATION OVERVIEW\n")
    out.write("-" * width + "\n")
    out.write(f"  Source Vendor:  {report.source_vendor.value}\n")
    out.write(f"  Target Vendor:  {report.target_vendor.value}\n")
    out.write(f"  Total Mappings: {len(report.mappings)}\n")
    out.write(f"  Coverage:       {report.coverage_pct:.1f}%\n")
    out.write("\n")

    # Match type breakdown
    match_counts: dict[str, int] = {}
    for mapping in report.mappings:
        match_counts.setdefault(mapping.match_type, 0)
        match_counts[mapping.match_type] += 1

    out.write("MATCH BREAKDOWN\n")
    out.write("-" * width + "\n")
    for match_type in ("exact", "partial", "manual", "gap"):
        count = match_counts.get(match_type, 0)
        bar = _severity_bar(count, max_width=30)
        out.write(f"  {match_type:10s} {bar}\n")
    out.write("\n")

    # Detailed mappings
    if report.mappings:
        out.write("RULE MAPPINGS\n")
        out.write("-" * width + "\n")
        for mapping in report.mappings:
            target_id = mapping.target_rule_id or "(none)"
            out.write(
                f"  {mapping.source_rule_id:20s} -> {target_id:20s} "
                f"[{mapping.match_type:8s}] ({mapping.confidence:.0%})\n"
            )
            if mapping.notes:
                out.write(f"    {mapping.notes}\n")
        out.write("\n")

    # Gaps
    if report.gaps:
        out.write("MIGRATION GAPS\n")
        out.write("-" * width + "\n")
        for gap in report.gaps:
            out.write(f"  - {gap}\n")
        out.write("\n")

    # Warnings
    if report.warnings:
        out.write("WARNINGS\n")
        out.write("-" * width + "\n")
        for warning in report.warnings:
            out.write(f"  - {warning}\n")
        out.write("\n")

    out.write("=" * width + "\n")
    out.write("  End of Migration Report\n")
    out.write("=" * width + "\n")


def format_json_report(report: AnalysisReport) -> str:
    """Export analysis report as JSON."""
    data = {
        "policy_set_name": report.policy_set_name,
        "vendor": report.vendor.value,
        "total_rules": report.total_rules,
        "enabled_rules": report.enabled_rules,
        "best_practice_score": round(report.best_practice_score, 1),
        "risk_score": None,
        "findings": [],
        "recommendations": report.recommendations,
    }

    if report.risk_score:
        data["risk_score"] = {
            "score": round(report.risk_score.score, 1),
            "level": report.risk_score.level.value,
            "factors": report.risk_score.factors,
            "breakdown": {
                k: round(v, 1) for k, v in report.risk_score.breakdown.items()
            },
        }

    for finding in report.findings:
        data["findings"].append({
            "id": finding.finding_id,
            "severity": finding.severity.value,
            "category": finding.category,
            "title": finding.title,
            "description": finding.description,
            "affected_rules": finding.affected_rules,
            "remediation": finding.remediation,
        })

    return json.dumps(data, indent=2)
