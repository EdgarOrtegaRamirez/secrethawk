"""Configuration loader for SecretHawk."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import Rule, Severity
from .rules import get_builtin_rules, load_custom_rules

# Default config file locations
CONFIG_FILENAMES = [
    ".secrethawk.yml",
    ".secrethawk.yaml",
    "secrethawk.yml",
    "secrethawk.yaml",
]


@dataclass
class ScanConfig:
    """Configuration for scanning."""

    ignore_patterns: set[str] = field(default_factory=set)
    max_file_size: int = 1_000_000
    min_entropy: float = 3.5
    custom_rules_files: list[str] = field(default_factory=list)
    disabled_rules: set[str] = field(default_factory=set)
    severity_threshold: Severity = Severity.LOW
    output_format: str = "text"
    max_commits: int = 100


def find_config(start_dir: str = ".") -> str | None:
    """Find configuration file starting from a directory.

    Args:
        start_dir: Directory to start searching from.

    Returns:
        Path to config file, or None if not found.
    """
    current = Path(start_dir).resolve()

    while True:
        for filename in CONFIG_FILENAMES:
            config_path = current / filename
            if config_path.exists():
                return str(config_path)

        parent = current.parent
        if parent == current:
            break
        current = parent

    return None


def load_config(config_path: str | None = None) -> ScanConfig:
    """Load configuration from file.

    Args:
        config_path: Path to config file. If None, searches for default config.

    Returns:
        Scan configuration.
    """
    if config_path is None:
        config_path = find_config()

    if config_path is None:
        return ScanConfig()

    try:
        with open(config_path) as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return ScanConfig()

    config = ScanConfig()

    # Ignore patterns
    ignore = data.get("ignore", [])
    if isinstance(ignore, list):
        config.ignore_patterns = set(ignore)
    elif isinstance(ignore, dict):
        for patterns in ignore.values():
            if isinstance(patterns, list):
                config.ignore_patterns.update(patterns)

    # File settings
    config.max_file_size = data.get("max_file_size", 1_000_000)
    config.min_entropy = data.get("min_entropy", 3.5)

    # Custom rules
    rules_config = data.get("rules", {})
    if isinstance(rules_config, dict):
        custom_files = rules_config.get("files", [])
        if isinstance(custom_files, list):
            config.custom_rules_files = custom_files

    # Disabled rules
    disabled = data.get("disabled_rules", [])
    if isinstance(disabled, list):
        config.disabled_rules = set(disabled)

    # Severity threshold
    threshold = data.get("severity_threshold", "low")
    try:
        config.severity_threshold = Severity(threshold)
    except ValueError:
        config.severity_threshold = Severity.LOW

    # Output
    config.output_format = data.get("output_format", "text")

    # Git settings
    git_config = data.get("git", {})
    config.max_commits = git_config.get("max_commits", 100)

    return config


def build_rules(config: ScanConfig) -> list[Rule]:
    """Build the list of rules based on configuration.

    Args:
        config: Scan configuration.

    Returns:
        List of active rules.
    """
    rules = list(get_builtin_rules())

    # Load custom rules
    for rules_file in config.custom_rules_files:
        try:
            custom_rules = load_custom_rules(rules_file)
            rules.extend(custom_rules)
        except (ValueError, OSError):
            pass

    # Filter out disabled rules
    if config.disabled_rules:
        rules = [r for r in rules if r.id not in config.disabled_rules]

    return rules
