"""Tests for SecretHawk output module."""

import json

import pytest

from secrethawk.models import Finding, ScanResult, Severity
from secrethawk.output import (
    format_json,
    format_markdown,
    format_result,
    format_sarif,
    format_text,
)


@pytest.fixture
def clean_result():
    return ScanResult(files_scanned=5, lines_scanned=100, scan_duration_ms=42.0)


@pytest.fixture
def findings_result():
    result = ScanResult(files_scanned=3, lines_scanned=50, scan_duration_ms=12.5)
    result.findings = [
        Finding(
            rule_id="aws-access-key",
            description="AWS Access Key ID",
            severity=Severity.CRITICAL,
            file_path="config.py",
            line_number=10,
            line_content='aws_key = "AKIAIO...MPLE"',
            match="AKIAIO...MPLE",
            entropy=4.2,
            commit_hash="abc12345",
            author="testuser",
        ),
        Finding(
            rule_id="github-token",
            description="GitHub PAT",
            severity=Severity.HIGH,
            file_path="secrets.yml",
            line_number=5,
            line_content="token: ghp_abcdef",
            match="ghp_abcdef",
            entropy=3.8,
        ),
    ]
    return result


class TestFormatText:
    """Tests for text formatter."""

    def test_clean_result(self, clean_result):
        output = format_text(clean_result, use_color=False)
        assert "No secrets detected" in output

    def test_findings_result(self, findings_result):
        output = format_text(findings_result, use_color=False)
        assert "Found 2 potential secret" in output
        assert "config.py" in output
        assert "secrets.yml" in output
        assert "CRITICAL" in output
        assert "HIGH" in output

    def test_colored_output(self, findings_result):
        output = format_text(findings_result, use_color=True)
        assert "\033[" in output  # Contains ANSI codes

    def test_no_color_output(self, findings_result):
        output = format_text(findings_result, use_color=False)
        assert "\033[" not in output


class TestFormatJson:
    """Tests for JSON formatter."""

    def test_clean_result(self, clean_result):
        output = format_json(clean_result)
        data = json.loads(output)
        assert data["files_scanned"] == 5
        assert data["lines_scanned"] == 100
        assert data["summary"]["total_findings"] == 0

    def test_findings_result(self, findings_result):
        output = format_json(findings_result)
        data = json.loads(output)
        assert data["summary"]["total_findings"] == 2
        assert len(data["findings"]) == 2

    def test_valid_json(self, findings_result):
        output = format_json(findings_result)
        # Should not raise
        json.loads(output)


class TestFormatSarif:
    """Tests for SARIF formatter."""

    def test_sarif_structure(self, findings_result):
        output = format_sarif(findings_result)
        data = json.loads(output)
        assert data["version"] == "2.1.0"
        assert len(data["runs"]) == 1

    def test_sarif_tool_info(self, findings_result):
        output = format_sarif(findings_result)
        data = json.loads(output)
        tool = data["runs"][0]["tool"]["driver"]
        assert tool["name"] == "SecretHawk"

    def test_sarif_results(self, findings_result):
        output = format_sarif(findings_result)
        data = json.loads(output)
        results = data["runs"][0]["results"]
        assert len(results) == 2

    def test_sarif_severity_mapping(self, findings_result):
        output = format_sarif(findings_result)
        data = json.loads(output)
        results = data["runs"][0]["results"]
        levels = [r["level"] for r in results]
        assert "error" in levels  # CRITICAL maps to error


class TestFormatMarkdown:
    """Tests for Markdown formatter."""

    def test_clean_result(self, clean_result):
        output = format_markdown(clean_result)
        assert "# SecretHawk Scan Report" in output
        assert "No secrets detected" in output

    def test_findings_result(self, findings_result):
        output = format_markdown(findings_result)
        assert "Found 2 potential secret" in output
        assert "| Severity |" in output
        assert "CRITICAL" in output

    def test_markdown_table(self, findings_result):
        output = format_markdown(findings_result)
        assert "|----------|" in output


class TestFormatResult:
    """Tests for the format_result dispatcher."""

    def test_format_text(self, clean_result):
        output = format_result(clean_result, fmt="text", use_color=False)
        assert "No secrets detected" in output

    def test_format_json(self, clean_result):
        output = format_result(clean_result, fmt="json")
        data = json.loads(output)
        assert "files_scanned" in data

    def test_format_sarif(self, clean_result):
        output = format_result(clean_result, fmt="sarif")
        data = json.loads(output)
        assert data["version"] == "2.1.0"

    def test_format_markdown(self, clean_result):
        output = format_result(clean_result, fmt="markdown")
        assert "# SecretHawk Scan Report" in output

    def test_invalid_format(self, clean_result):
        with pytest.raises(ValueError, match="Unknown format"):
            format_result(clean_result, fmt="xml")
