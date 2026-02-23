"""SASEGuard CLI - Click-based command interface."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click

from saseguard import __version__
from saseguard.analyzer import analyze
from saseguard.ingest import ingest
from saseguard.migration import compare_policies
from saseguard.models import Vendor
from saseguard.reporter import (
    format_analysis_report,
    format_json_report,
    format_migration_report,
)

VENDOR_CHOICES = {
    "zscaler-zia": Vendor.ZSCALER_ZIA,
    "zscaler-zpa": Vendor.ZSCALER_ZPA,
    "prisma": Vendor.PRISMA_ACCESS,
    "netskope": Vendor.NETSKOPE,
    "auto": None,
}

logger = logging.getLogger("saseguard")


def _setup_logging(verbose: bool) -> None:
    """Configure logging based on verbosity."""
    level = logging.DEBUG if verbose else logging.WARNING
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)


@click.group()
@click.version_option(version=__version__, prog_name="saseguard")
@click.option("-v", "--verbose", is_flag=True, help="Enable verbose output.")
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """SASEGuard - AI-enhanced SASE policy analyzer.

    Analyze, compare, and migrate SASE policies across
    Zscaler, Prisma Access, and Netskope.
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    _setup_logging(verbose)


@cli.command()
@click.argument("policy_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Vendor format (auto-detected if not specified).",
)
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format.",
)
@click.option(
    "-o", "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.pass_context
def analyze_cmd(
    ctx: click.Context,
    policy_file: Path,
    vendor: str,
    output_format: str,
    output: Path | None,
) -> None:
    """Analyze a SASE policy file for security issues.

    Detects overly permissive rules, shadowed rules, conflicting policies,
    missing deny-defaults, and checks against SASE best practices.
    """
    vendor_enum = VENDOR_CHOICES[vendor]
    policy_set = ingest(policy_file, vendor_hint=vendor_enum)

    if not policy_set.rules:
        click.echo("No rules found in policy file.", err=True)
        ctx.exit(1)

    report = analyze(policy_set)

    if output_format == "json":
        result = format_json_report(report)
    else:
        result = format_analysis_report(report)

    if output:
        output.write_text(result, encoding="utf-8")
        click.echo(f"Report written to {output}", err=True)
    else:
        click.echo(result)

    # Exit with non-zero if critical findings
    if report.critical_findings:
        ctx.exit(2)


@cli.command()
@click.argument("source_file", type=click.Path(exists=True, path_type=Path))
@click.argument("target_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--source-vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Source vendor format.",
)
@click.option(
    "--target-vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Target vendor format.",
)
@click.option(
    "-o", "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file.",
)
@click.pass_context
def compare(
    ctx: click.Context,
    source_file: Path,
    target_file: Path,
    source_vendor: str,
    target_vendor: str,
    output: Path | None,
) -> None:
    """Compare two SASE policy files for migration analysis.

    Identifies matching rules, partial matches, and gaps between
    source and target policies across different vendors.
    """
    src_vendor_enum = VENDOR_CHOICES[source_vendor]
    tgt_vendor_enum = VENDOR_CHOICES[target_vendor]

    source_set = ingest(source_file, vendor_hint=src_vendor_enum)
    target_set = ingest(target_file, vendor_hint=tgt_vendor_enum)

    if not source_set.rules:
        click.echo("No rules found in source policy file.", err=True)
        ctx.exit(1)

    migration_report = compare_policies(source_set, target_set)
    result = format_migration_report(migration_report)

    if output:
        output.write_text(result, encoding="utf-8")
        click.echo(f"Report written to {output}", err=True)
    else:
        click.echo(result)


@cli.command()
@click.argument("source_file", type=click.Path(exists=True, path_type=Path))
@click.argument("target_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--source-vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Source vendor format.",
)
@click.option(
    "--target-vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Target vendor format.",
)
@click.option(
    "-o", "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file.",
)
@click.pass_context
def migrate(
    ctx: click.Context,
    source_file: Path,
    target_file: Path,
    source_vendor: str,
    target_vendor: str,
    output: Path | None,
) -> None:
    """Generate a migration plan between two SASE vendors.

    Compares policies and produces actionable migration guidance
    including rule mappings, gaps, and feature differences.
    """
    src_vendor_enum = VENDOR_CHOICES[source_vendor]
    tgt_vendor_enum = VENDOR_CHOICES[target_vendor]

    source_set = ingest(source_file, vendor_hint=src_vendor_enum)
    target_set = ingest(target_file, vendor_hint=tgt_vendor_enum)

    migration_report = compare_policies(source_set, target_set)

    # Produce both migration mapping and analysis of source
    source_analysis = analyze(source_set)
    target_analysis = analyze(target_set)

    buf_parts: list[str] = []
    buf_parts.append(format_migration_report(migration_report))
    buf_parts.append("\n\n")
    buf_parts.append("--- Source Policy Analysis ---\n\n")
    buf_parts.append(format_analysis_report(source_analysis))
    buf_parts.append("\n\n")
    buf_parts.append("--- Target Policy Analysis ---\n\n")
    buf_parts.append(format_analysis_report(target_analysis))

    result = "".join(buf_parts)

    if output:
        output.write_text(result, encoding="utf-8")
        click.echo(f"Migration report written to {output}", err=True)
    else:
        click.echo(result)


@cli.command()
@click.argument("policy_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--vendor",
    type=click.Choice(list(VENDOR_CHOICES.keys())),
    default="auto",
    help="Vendor format.",
)
@click.option(
    "--format", "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format.",
)
@click.option(
    "-o", "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Write output to file.",
)
@click.pass_context
def report(
    ctx: click.Context,
    policy_file: Path,
    vendor: str,
    output_format: str,
    output: Path | None,
) -> None:
    """Generate a comprehensive compliance report.

    Produces a full report including risk scoring, best practice
    adherence, findings heatmap, and prioritized remediation steps.
    """
    vendor_enum = VENDOR_CHOICES[vendor]
    policy_set = ingest(policy_file, vendor_hint=vendor_enum)

    if not policy_set.rules:
        click.echo("No rules found in policy file.", err=True)
        ctx.exit(1)

    analysis = analyze(policy_set)

    if output_format == "json":
        result = format_json_report(analysis)
    else:
        result = format_analysis_report(analysis)

    if output:
        output.write_text(result, encoding="utf-8")
        click.echo(f"Compliance report written to {output}", err=True)
    else:
        click.echo(result)
