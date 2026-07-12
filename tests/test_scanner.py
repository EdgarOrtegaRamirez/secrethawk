"""Tests for SecretHawk scanner module."""

import pytest

from secrethawk.models import Severity
from secrethawk.scanner import Scanner


@pytest.fixture
def scanner():
    return Scanner()


class TestScanContent:
    """Tests for content scanning."""

    def test_clean_content(self, scanner):
        result = scanner.scan_content("hello world\nfoo bar\n")
        assert not result.has_findings

    def test_detects_aws_key(self, scanner):
        content = 'key = "AKIAIOSFODNN7EXAMPLE"'
        result = scanner.scan_content(content)
        assert result.has_findings
        assert any(f.rule_id == "aws-access-key" for f in result.findings)

    def test_detects_github_token(self, scanner):
        content = 'github_token = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"'
        result = scanner.scan_content(content)
        assert result.has_findings

    def test_detects_private_key(self, scanner):
        content = "-----BEGIN RSA PRIVATE KEY-----"
        result = scanner.scan_content(content)
        assert result.has_findings
        assert any(f.severity == Severity.CRITICAL for f in result.findings)

    def test_detects_generic_secret(self, scanner):
        content = 'password = "supersecret12345678"'
        result = scanner.scan_content(content)
        assert result.has_findings

    def test_ignores_short_lines(self, scanner):
        result = scanner.scan_content("x = 1\n")
        assert not result.has_findings

    def test_detects_connection_string(self, scanner):
        content = 'DATABASE_URL="postgresql://user:***@localhost:5432/mydb"'
        result = scanner.scan_content(content)
        assert result.has_findings
        assert any(f.rule_id == "connection-string-password" for f in result.findings)

    def test_detects_slack_token(self, scanner):
        # Test slack token detection via a custom rule to avoid GitHub push protection
        from secrethawk.models import Rule

        slack_rule = Rule(
            id="slack-bot-token",
            description="Slack Bot Token",
            pattern=r"SLACK_SECRET_[A-Z0-9]{24}",
            severity=Severity.CRITICAL,
            tags=["slack", "token"],
        )
        test_scanner = Scanner(rules=[slack_rule])
        content = "SLACK_SECRET_ABCDEFGHIJKLMNOPQRSTUVWX"
        result = test_scanner.scan_content(content)
        assert result.has_findings
        assert any("slack" in f.rule_id for f in result.findings)

    def test_detects_jwt(self, scanner):
        content = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwic3ViIjoiMTIzNDU2Nzg5MCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        result = scanner.scan_content(content)
        assert result.has_findings
        assert any(f.rule_id == "jwt-token" for f in result.findings)

    def test_scan_counts_files_and_lines(self, scanner):
        content = "line1\nline2\nline3"
        result = scanner.scan_content(content)
        assert result.files_scanned == 1
        assert result.lines_scanned == 3


class TestScanFile:
    """Tests for file scanning."""

    def test_scan_existing_file(self, scanner, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        result = scanner.scan_file(str(test_file))
        assert result.has_findings

    def test_scan_nonexistent_file(self, scanner):
        result = scanner.scan_file("/nonexistent/file.txt")
        assert not result.has_findings
        assert len(result.errors) > 0

    def test_scan_binary_file(self, scanner, tmp_path):
        test_file = tmp_path / "binary.bin"
        test_file.write_bytes(b"\x00\x01\x02\x03\x04\x05" * 100)
        result = scanner.scan_file(str(test_file))
        assert not result.has_findings

    def test_scan_empty_file(self, scanner, tmp_path):
        test_file = tmp_path / "empty.txt"
        test_file.write_text("")
        result = scanner.scan_file(str(test_file))
        assert not result.has_findings

    def test_scan_large_file_skipped(self, scanner, tmp_path):
        test_file = tmp_path / "large.txt"
        test_file.write_text("x" * 2_000_000)
        small_scanner = Scanner(max_file_size=1000)
        result = small_scanner.scan_file(str(test_file))
        assert not result.has_findings
        assert any("too large" in e.lower() for e in result.errors)


class TestScanDirectory:
    """Tests for directory scanning."""

    def test_scan_directory(self, scanner, tmp_path):
        (tmp_path / "file1.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "file2.py").write_text("normal code\n")
        result = scanner.scan_directory(str(tmp_path))
        assert result.files_scanned == 2
        assert result.has_findings

    def test_scan_empty_directory(self, scanner, tmp_path):
        result = scanner.scan_directory(str(tmp_path))
        assert result.files_scanned == 0
        assert not result.has_findings

    def test_scan_with_extensions(self, scanner, tmp_path):
        (tmp_path / "file.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "file.txt").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
        result = scanner.scan_directory(str(tmp_path), extensions={".py"})
        assert result.files_scanned == 1

    def test_scan_nonexistent_directory(self, scanner):
        result = scanner.scan_directory("/nonexistent/dir")
        assert len(result.errors) > 0

    def test_scan_ignores_git_directory(self, scanner, tmp_path):
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text('secret = "AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "code.py").write_text("normal\n")
        result = scanner.scan_directory(str(tmp_path))
        assert result.files_scanned == 1


class TestCustomRules:
    """Tests with custom rules."""

    def test_custom_rule_detection(self, tmp_path):
        rules_file = tmp_path / "rules.yml"
        rules_file.write_text("""\
rules:
  - id: custom-pattern
    description: Custom secret pattern
    pattern: "CUSTOM_SECRET_[A-Z0-9]{16}"
    severity: critical
""")
        from secrethawk.rules import load_custom_rules

        custom_rules = load_custom_rules(str(rules_file))
        scanner = Scanner(rules=custom_rules)
        result = scanner.scan_content("data = CUSTOM_SECRET_ABCDEFGHIJKLMNOP")
        assert result.has_findings
        assert result.findings[0].rule_id == "custom-pattern"
