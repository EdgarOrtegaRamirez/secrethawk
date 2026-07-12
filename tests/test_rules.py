"""Tests for SecretHawk rules module."""

import pytest

from secrethawk.models import Severity
from secrethawk.rules import (
    get_builtin_rules,
    get_rules_by_severity,
    get_rules_by_tag,
    load_custom_rules,
)


class TestBuiltinRules:
    """Tests for built-in rules."""

    def test_has_rules(self):
        rules = get_builtin_rules()
        assert len(rules) > 0

    def test_rules_have_ids(self):
        rules = get_builtin_rules()
        for rule in rules:
            assert rule.id
            assert isinstance(rule.id, str)

    def test_rules_have_patterns(self):
        rules = get_builtin_rules()
        for rule in rules:
            assert rule.pattern
            # Verify pattern compiles
            import re

            re.compile(rule.pattern)

    def test_rules_have_severity(self):
        rules = get_builtin_rules()
        for rule in rules:
            assert isinstance(rule.severity, Severity)

    def test_aws_rules_exist(self):
        rules = get_rules_by_tag("aws")
        assert len(rules) >= 2

    def test_github_rules_exist(self):
        rules = get_rules_by_tag("github")
        assert len(rules) >= 3

    def test_slack_rules_exist(self):
        rules = get_rules_by_tag("slack")
        assert len(rules) >= 3

    def test_stripe_rules_exist(self):
        rules = get_rules_by_tag("stripe")
        assert len(rules) >= 3


class TestFilterByTag:
    """Tests for tag-based filtering."""

    def test_filter_by_existing_tag(self):
        rules = get_rules_by_tag("aws")
        for rule in rules:
            assert "aws" in rule.tags

    def test_filter_by_nonexistent_tag(self):
        rules = get_rules_by_tag("nonexistent-tag-12345")
        assert len(rules) == 0


class TestFilterBySeverity:
    """Tests for severity filtering."""

    def test_critical_only(self):
        rules = get_rules_by_severity(Severity.CRITICAL)
        for rule in rules:
            assert rule.severity == Severity.CRITICAL

    def test_high_and_above(self):
        rules = get_rules_by_severity(Severity.HIGH)
        for rule in rules:
            assert rule.severity in (Severity.HIGH, Severity.CRITICAL)

    def test_all_rules(self):
        rules = get_rules_by_severity(Severity.INFO)
        assert len(rules) == len(get_builtin_rules())


class TestCustomRules:
    """Tests for custom rule loading."""

    def test_load_from_yaml(self, tmp_path):
        rules_file = tmp_path / "custom_rules.yml"
        rules_file.write_text("""
rules:
  - id: test-rule
    description: Test rule
    pattern: "test_pattern_[0-9]+"
    severity: high
    tags:
      - test
""")
        rules = load_custom_rules(str(rules_file))
        assert len(rules) == 1
        assert rules[0].id == "test-rule"
        assert rules[0].severity == Severity.HIGH

    def test_invalid_regex_raises(self, tmp_path):
        rules_file = tmp_path / "bad_rules.yml"
        rules_file.write_text("""
rules:
  - id: bad-rule
    description: Bad rule
    pattern: "[invalid("
    severity: medium
""")
        with pytest.raises(ValueError, match="Invalid regex"):
            load_custom_rules(str(rules_file))

    def test_missing_file_raises(self):
        with pytest.raises(ValueError, match="Failed to load"):
            load_custom_rules("/nonexistent/file.yml")

    def test_disabled_rules_not_loaded(self, tmp_path):
        rules_file = tmp_path / "disabled_rules.yml"
        rules_file.write_text("""
rules:
  - id: enabled-rule
    description: Enabled
    pattern: "enabled_[0-9]+"
    severity: low
  - id: disabled-rule
    description: Disabled
    pattern: "disabled_[0-9]+"
    severity: low
    enabled: false
""")
        rules = load_custom_rules(str(rules_file))
        assert len(rules) == 1
        assert rules[0].id == "enabled-rule"
