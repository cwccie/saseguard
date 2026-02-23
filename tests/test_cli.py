"""Tests for the CLI interface."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from saseguard.cli import cli


def _write_policy(tmp_path: Path, data: dict) -> Path:
    """Write policy data to a temp file."""
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _sample_zia() -> dict:
    return {
        "vendor": "zscaler",
        "product": "zia",
        "name": "Test ZIA",
        "url_filtering_rules": [
            {
                "id": "1",
                "name": "Allow All",
                "action": "allow",
                "state": "ENABLED",
                "order": 1,
            },
            {
                "id": "2",
                "name": "Block Bad",
                "action": "block",
                "state": "ENABLED",
                "order": 2,
                "url_categories": ["malware"],
                "ssl_inspection": True,
                "dlp_enabled": True,
                "users": ["admin"],
                "groups": ["security"],
            },
        ],
    }


class TestAnalyzeCommand:
    """Tests for the analyze CLI command."""

    def test_analyze_text_output(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, _sample_zia())
        runner = CliRunner()
        result = runner.invoke(cli, ["analyze", str(path)])
        assert "SASEGuard Policy Analysis Report" in result.output

    def test_analyze_json_output(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, _sample_zia())
        runner = CliRunner()
        result = runner.invoke(cli, ["analyze", str(path), "--format", "json"])
        data = json.loads(result.output)
        assert data["vendor"] == "zscaler_zia"
        assert data["total_rules"] == 2

    def test_analyze_vendor_override(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, {"rules": [{"name": "R1", "action": "allow"}]})
        runner = CliRunner()
        result = runner.invoke(cli, ["analyze", str(path), "--vendor", "prisma"])
        assert result.exit_code in (0, 2)  # 2 = critical findings

    def test_analyze_output_file(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, _sample_zia())
        out = tmp_path / "report.txt"
        runner = CliRunner()
        runner.invoke(cli, ["analyze", str(path), "-o", str(out)])
        assert out.exists()
        content = out.read_text(encoding="utf-8")
        assert "SASEGuard" in content

    def test_analyze_empty_policy(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, {"vendor": "zscaler", "url_filtering_rules": []})
        runner = CliRunner()
        result = runner.invoke(cli, ["analyze", str(path)])
        assert result.exit_code == 1


class TestCompareCommand:
    """Tests for the compare CLI command."""

    def test_compare_two_policies(self, tmp_path: Path) -> None:
        src = _write_policy(tmp_path, _sample_zia())
        tgt_data = {
            "vendor": "prisma",
            "security_rules": [
                {"name": "Allow All", "action": "allow"},
            ],
        }
        tgt = tmp_path / "target.json"
        tgt.write_text(json.dumps(tgt_data), encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, ["compare", str(src), str(tgt)])
        assert "Migration Analysis Report" in result.output


class TestMigrateCommand:
    """Tests for the migrate CLI command."""

    def test_migrate_produces_combined_report(self, tmp_path: Path) -> None:
        src = _write_policy(tmp_path, _sample_zia())
        tgt_data = {
            "vendor": "netskope",
            "real_time_policies": [
                {"policy_id": "1", "name": "Allow", "action": "allow", "enabled": True},
            ],
        }
        tgt = tmp_path / "target.json"
        tgt.write_text(json.dumps(tgt_data), encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, ["migrate", str(src), str(tgt)])
        assert "Migration Analysis Report" in result.output
        assert "Source Policy Analysis" in result.output
        assert "Target Policy Analysis" in result.output


class TestReportCommand:
    """Tests for the report CLI command."""

    def test_report_text(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, _sample_zia())
        runner = CliRunner()
        result = runner.invoke(cli, ["report", str(path)])
        assert "SASEGuard Policy Analysis Report" in result.output

    def test_report_json(self, tmp_path: Path) -> None:
        path = _write_policy(tmp_path, _sample_zia())
        runner = CliRunner()
        result = runner.invoke(cli, ["report", str(path), "--format", "json"])
        data = json.loads(result.output)
        assert "risk_score" in data


class TestVersionFlag:
    """Tests for --version flag."""

    def test_version(self) -> None:
        runner = CliRunner()
        result = runner.invoke(cli, ["--version"])
        assert "0.1.0" in result.output
