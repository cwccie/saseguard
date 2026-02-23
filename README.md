# SASEGuard

AI-enhanced SASE policy analyzer for Zscaler, Prisma Access, and Netskope.

SASEGuard ingests SASE policies from multiple vendors, normalizes them to a common
model, and performs deep analysis to detect security issues, verify best practices,
score risk, and assist with cross-vendor migrations.

## Architecture

```
                          +---------------------+
                          |     CLI Interface    |
                          |  (Click Commands)    |
                          +----------+----------+
                                     |
                    +----------------+----------------+
                    |                |                 |
            +-------v------+ +------v-------+ +------v-------+
            |   analyze    | |   compare    | |   migrate    |
            +-------+------+ +------+-------+ +------+-------+
                    |                |                 |
          +---------v---------+     |        +--------v--------+
          |  Policy Analyzer  |     |        | Migration Helper|
          |                   |     |        |                 |
          | - Permissive      |     |        | - Rule Matching |
          | - Shadowed        |     |        | - Gap Detection |
          | - Conflicting     |     |        | - Feature Diff  |
          | - Best Practices  |     |        +---------+-------+
          | - Risk Scoring    |     |                  |
          +---------+---------+     +--------+---------+
                    |                        |
            +-------v------------------------v-------+
            |          Reporting Engine               |
            |                                         |
            |  - Text Reports    - JSON Export        |
            |  - Risk Heatmap    - Remediation Plan   |
            |  - Compliance      - Migration Map      |
            +-----------------------------------------+
                    |
          +---------v---------+
          | Policy Ingestion  |
          |                   |
          | - Zscaler ZIA/ZPA |
          | - Prisma Access   |
          | - Netskope        |
          | - Auto-Detection  |
          +-------------------+
                    |
          +---------v---------+
          | Normalized Model  |
          |                   |
          | PolicySet         |
          |  +- PolicyRule[]  |
          |  +- Vendor        |
          |  +- Metadata      |
          +-------------------+
```

## Features

**Policy Ingestion** -- Parse SASE policies from JSON and YAML. Supports
Zscaler ZIA/ZPA, Prisma Access, and Netskope formats with automatic vendor
detection. All policies are normalized to a common model for cross-vendor analysis.

**Policy Analysis** -- Detect overly permissive rules, conflicting policies,
shadowed rules, and missing deny-default rules. Each finding includes severity,
affected rules, and actionable remediation guidance.

**Best Practice Checks** -- Verify against SASE best practices including DLP
coverage, SSL inspection, geo-blocking for high-risk countries, identity-based
access control, and zero-trust principles.

**Risk Scoring** -- Per-policy and aggregate risk scores (0-100) based on
permissiveness, exposure surface, and security control coverage. Risk levels
range from MINIMAL to CRITICAL.

**Migration Helper** -- Compare policies across vendors to identify equivalent
rules, partial matches, and coverage gaps. Flags feature differences (DLP, SSL
inspection) that require attention during migration.

**Reporting** -- Compliance summaries, text-based risk heatmaps, prioritized
remediation recommendations, and JSON export for integration with other tools.

## Installation

```bash
pip install saseguard
```

Or install from source:

```bash
git clone https://github.com/cwccie/saseguard.git
cd saseguard
pip install -e ".[dev]"
```

## Quick Start

Analyze a Zscaler ZIA policy file:

```bash
saseguard analyze policy.json
```

Compare two policies for migration:

```bash
saseguard compare zscaler-policy.json prisma-policy.json
```

Generate a migration plan:

```bash
saseguard migrate source.json target.json --source-vendor zscaler-zia --target-vendor prisma
```

Export a JSON compliance report:

```bash
saseguard report policy.yaml --format json -o report.json
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `saseguard analyze <file>` | Analyze a policy file for security issues |
| `saseguard compare <src> <tgt>` | Compare two policy files across vendors |
| `saseguard migrate <src> <tgt>` | Generate a cross-vendor migration plan |
| `saseguard report <file>` | Produce a full compliance report |

### Common Options

- `--vendor` -- Override vendor detection (`zscaler-zia`, `zscaler-zpa`, `prisma`, `netskope`, `auto`)
- `--format` -- Output format (`text`, `json`)
- `-o, --output` -- Write output to a file
- `-v, --verbose` -- Enable debug logging

## Policy File Formats

SASEGuard accepts JSON and YAML files. Vendor detection is automatic based on
file structure, but can be overridden with `--vendor`.

### Zscaler ZIA Example

```json
{
  "vendor": "zscaler",
  "product": "zia",
  "url_filtering_rules": [
    {
      "id": "1",
      "name": "Block Malware",
      "action": "block",
      "state": "ENABLED",
      "url_categories": ["malware", "phishing"],
      "ssl_inspection": true
    }
  ]
}
```

### Prisma Access Example

```json
{
  "vendor": "prisma",
  "security_rules": [
    {
      "name": "Allow Outbound Web",
      "action": "allow",
      "from": ["trust"],
      "to": ["untrust"],
      "source_user": ["domain-users"],
      "application": ["web-browsing", "ssl"]
    }
  ]
}
```

### Netskope Example

```json
{
  "vendor": "netskope",
  "real_time_policies": [
    {
      "policy_id": "1",
      "name": "Block Personal Email Upload",
      "action": "block",
      "app": ["Gmail"],
      "dlp_profile": "pii-ssn-ccn"
    }
  ]
}
```

## Docker

Build and run with Docker:

```bash
docker build -t saseguard .
docker run --rm -v ./policies:/data saseguard analyze /data/policy.json
```

Or use Docker Compose for the full stack:

```bash
docker compose up
```

Services:
- **analyzer** -- Runs policy analysis on mounted policy files
- **api** -- Serves policy files over HTTP (port 8080)
- **dashboard** -- Serves analysis reports (port 8081)

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest -v

# Lint
ruff check src/ tests/

# Run with coverage
pytest --cov=saseguard --cov-report=term-missing
```

## Analysis Categories

| Category | Severity | Description |
|----------|----------|-------------|
| overly-permissive | CRITICAL/HIGH | Rules that allow too much traffic |
| shadowed-rule | MEDIUM | Rules made unreachable by broader rules |
| conflicting-rules | HIGH | Rules with overlapping criteria but different actions |
| missing-deny-default | CRITICAL | No explicit deny-all at end of rule set |
| dlp-coverage | HIGH | Insufficient DLP on allow rules |
| ssl-inspection | HIGH | Insufficient SSL/TLS inspection |
| logging-disabled | MEDIUM | Rules without logging enabled |
| bypass-rules | MEDIUM | Rules that skip security inspection |
| zero-trust-identity | HIGH | Allow rules without identity verification |

## License

MIT License. Copyright (c) 2026 Corey Wade.
