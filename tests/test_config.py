"""Tests for SecretHawk config module."""

from secrethawk.config import ScanConfig, build_rules, find_config, load_config
from secrethawk.models import Severity


class TestFindConfig:
    """Tests for config file discovery."""

    def test_find_config_in_current_dir(self, tmp_path):
        config_file = tmp_path / ".secrethawk.yml"
        config_file.write_text("ignore:\n  - test\n")
        result = find_config(str(tmp_path))
        assert result is not None
        assert result.endswith(".secrethawk.yml")

    def test_no_config_found(self, tmp_path):
        result = find_config(str(tmp_path))
        assert result is None


class TestLoadConfig:
    """Tests for config loading."""

    def test_default_config(self):
        config = load_config("/nonexistent/path")
        assert isinstance(config, ScanConfig)
        assert config.max_file_size == 1_000_000
        assert config.min_entropy == 3.5

    def test_load_valid_config(self, tmp_path):
        config_file = tmp_path / ".secrethawk.yml"
        config_file.write_text("""
ignore:
  - "*.log"
  - "node_modules"
max_file_size: 500000
min_entropy: 4.0
severity_threshold: high
output_format: json
git:
  max_commits: 50
""")
        config = load_config(str(config_file))
        assert "*.log" in config.ignore_patterns
        assert "node_modules" in config.ignore_patterns
        assert config.max_file_size == 500000
        assert config.min_entropy == 4.0
        assert config.severity_threshold == Severity.HIGH
        assert config.output_format == "json"
        assert config.max_commits == 50

    def test_load_invalid_yaml(self, tmp_path):
        config_file = tmp_path / ".secrethawk.yml"
        config_file.write_text("{{invalid yaml}}")
        config = load_config(str(config_file))
        # Should fall back to defaults
        assert isinstance(config, ScanConfig)


class TestBuildRules:
    """Tests for rule building from config."""

    def test_default_rules(self):
        config = ScanConfig()
        rules = build_rules(config)
        assert len(rules) > 0

    def test_disabled_rules(self):
        config = ScanConfig(disabled_rules={"aws-access-key", "github-token"})
        rules = build_rules(config)
        rule_ids = {r.id for r in rules}
        assert "aws-access-key" not in rule_ids
        assert "github-token" not in rule_ids

    def test_custom_rules(self, tmp_path):
        rules_file = tmp_path / "custom.yml"
        rules_file.write_text("""
rules:
  - id: my-rule
    description: My custom rule
    pattern: "CUSTOM_[A-Z0-9]+"
    severity: low
""")
        config = ScanConfig(custom_rules_files=[str(rules_file)])
        rules = build_rules(config)
        rule_ids = {r.id for r in rules}
        assert "my-rule" in rule_ids
