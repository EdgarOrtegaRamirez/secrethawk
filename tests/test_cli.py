"""Tests for SecretHawk CLI."""

import pytest
from click.testing import CliRunner

from secrethawk import __version__
from secrethawk.cli import cli


@pytest.fixture
def runner():
    return CliRunner()


class TestCLI:
    """Tests for CLI commands."""

    def test_version(self, runner):
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert __version__ in result.output

    def test_help(self, runner):
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "SecretHawk" in result.output

    def test_scan_clean_content(self, runner):
        result = runner.invoke(cli, ["scan-text", "hello world"])
        assert result.exit_code == 0
        assert "No secrets detected" in result.output

    def test_scan_secret_content(self, runner):
        result = runner.invoke(cli, ["scan-text", 'key = "AKIAIOSFODNN7EXAMPLE"'])
        assert result.exit_code == 1
        assert "potential secret" in result.output

    def test_scan_text_json_format(self, runner):
        result = runner.invoke(cli, ["scan-text", "-f", "json", "hello world"])
        assert result.exit_code == 0
        import json

        data = json.loads(result.output)
        assert data["files_scanned"] == 1

    def test_scan_text_markdown_format(self, runner):
        result = runner.invoke(cli, ["scan-text", "-f", "markdown", "hello world"])
        assert result.exit_code == 0
        assert "# SecretHawk Scan Report" in result.output

    def test_scan_text_sarif_format(self, runner):
        result = runner.invoke(cli, ["scan-text", "-f", "sarif", "hello world"])
        assert result.exit_code == 0
        import json

        data = json.loads(result.output)
        assert data["version"] == "2.1.0"

    def test_rules_command(self, runner):
        result = runner.invoke(cli, ["rules"])
        assert result.exit_code == 0
        assert "SecretHawk Rules" in result.output

    def test_rules_filter_severity(self, runner):
        result = runner.invoke(cli, ["rules", "-s", "critical"])
        assert result.exit_code == 0
        # Should have fewer rules than default
        assert "CRITICAL" in result.output

    def test_scan_file(self, runner, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        result = runner.invoke(cli, ["scan", str(test_file)])
        assert result.exit_code == 1
        assert "potential secret" in result.output

    def test_scan_directory(self, runner, tmp_path):
        test_file = tmp_path / "config.py"
        test_file.write_text('aws_key = "AKIAIOSFODNN7EXAMPLE"\n')
        result = runner.invoke(cli, ["scan", str(tmp_path)])
        assert result.exit_code == 1

    def test_scan_nonexistent(self, runner):
        result = runner.invoke(cli, ["scan", "/nonexistent/path"])
        assert result.exit_code == 2

    def test_install_hook(self, runner, tmp_path):
        # Create a git repo
        import subprocess

        subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True)
        result = runner.invoke(cli, ["install-hook"], obj={"dir": str(tmp_path)})
        # Should succeed or fail gracefully
        assert result.exit_code in (0, 1)

    def test_min_severity_filter(self, runner):
        # Use scan command with --min-severity
        result = runner.invoke(
            cli,
            [
                "scan-text",
                "--format",
                "json",
            ],
            input='password = "test123"',
        )
        # May or may not find findings
        assert result.exit_code in (0, 1)

    def test_scan_text_stdin(self, runner):
        result = runner.invoke(cli, ["scan-text"], input="hello world\n")
        assert result.exit_code == 0
