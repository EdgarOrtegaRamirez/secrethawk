"""Built-in detection rules for SecretHawk."""

from __future__ import annotations

import re

from .models import Rule, Severity

# High-confidence secret patterns (provider-specific)
BUILTIN_RULES: list[Rule] = [
    # AWS
    Rule(
        id="aws-access-key",
        description="AWS Access Key ID",
        pattern=r"(?:^|[^A-Za-z0-9/+=])(?:AKIA|ABIA|ACCA|ASIA)[A-Za-z0-9]{16}(?:[^A-Za-z0-9/+=]|$)",
        severity=Severity.CRITICAL,
        tags=["aws", "access-key"],
        keywords=["AKIA", "ABIA", "ACCA", "ASIA"],
    ),
    Rule(
        id="aws-secret-key",
        description="AWS Secret Access Key",
        pattern=r"(?i)(?:aws[_\-]?secret[_\-]?access[_\-]?key|aws[_\-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        severity=Severity.CRITICAL,
        tags=["aws", "secret-key"],
        entropy_threshold=4.0,
    ),
    # GitHub
    Rule(
        id="github-token",
        description="GitHub Personal Access Token",
        pattern=r"(?:ghp|gho|ghu|ghs|ghr|ghp|gho)_[A-Za-z0-9]{36,}",
        severity=Severity.CRITICAL,
        tags=["github", "token"],
    ),
    Rule(
        id="github-fine-grained-pat",
        description="GitHub Fine-Grained Personal Access Token",
        pattern=r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59,}",
        severity=Severity.CRITICAL,
        tags=["github", "token"],
    ),
    Rule(
        id="github-oauth",
        description="GitHub OAuth Access Token",
        pattern=r"gho_[A-Za-z0-9]{36,}",
        severity=Severity.HIGH,
        tags=["github", "oauth"],
    ),
    # GitLab
    Rule(
        id="gitlab-token",
        description="GitLab Personal/Project/Pipeline Token",
        pattern=r"glpat-[A-Za-z0-9\-_]{20,}",
        severity=Severity.CRITICAL,
        tags=["gitlab", "token"],
    ),
    Rule(
        id="gitlab-pipeline-token",
        description="GitLab Pipeline Token",
        pattern=r"glptt-[A-Za-z0-9\-_]{20,}",
        severity=Severity.HIGH,
        tags=["gitlab", "token"],
    ),
    Rule(
        id="gitlab-runner-token",
        description="GitLab Runner Token",
        pattern=r"glrt-[A-Za-z0-9\-_]{20,}",
        severity=Severity.HIGH,
        tags=["gitlab", "runner"],
    ),
    # Google
    Rule(
        id="google-api-key",
        description="Google API Key",
        pattern=r"AIza[A-Za-z0-9\-_]{35}",
        severity=Severity.CRITICAL,
        tags=["google", "api-key"],
    ),
    Rule(
        id="google-oauth-id",
        description="Google OAuth Client ID",
        pattern=r"\d{10,12}-[A-Za-z0-9_]{32,}\.apps\.googleusercontent\.com",
        severity=Severity.HIGH,
        tags=["google", "oauth"],
    ),
    # Slack
    Rule(
        id="slack-bot-token",
        description="Slack Bot Token",
        pattern=r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}",
        severity=Severity.CRITICAL,
        tags=["slack", "token"],
    ),
    Rule(
        id="slack-user-token",
        description="Slack User Token",
        pattern=r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}",
        severity=Severity.CRITICAL,
        tags=["slack", "token"],
    ),
    Rule(
        id="slack-webhook",
        description="Slack Webhook URL",
        pattern=r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}",
        severity=Severity.HIGH,
        tags=["slack", "webhook"],
    ),
    # Stripe
    Rule(
        id="stripe-secret-key",
        description="Stripe Secret Key",
        pattern=r"sk_live_[A-Za-z0-9]{24,}",
        severity=Severity.CRITICAL,
        tags=["stripe", "secret-key"],
    ),
    Rule(
        id="stripe-publishable-key",
        description="Stripe Publishable Key",
        pattern=r"pk_live_[A-Za-z0-9]{24,}",
        severity=Severity.MEDIUM,
        tags=["stripe", "publishable-key"],
    ),
    Rule(
        id="stripe-restricted-key",
        description="Stripe Restricted Key",
        pattern=r"rk_live_[A-Za-z0-9]{24,}",
        severity=Severity.HIGH,
        tags=["stripe", "restricted-key"],
    ),
    # Azure
    Rule(
        id="azure-storage-key",
        description="Azure Storage Account Key",
        pattern=r"(?i)(?:account[_\-]?key|storage[_\-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{86,88})['\"]?",
        severity=Severity.CRITICAL,
        tags=["azure", "storage-key"],
    ),
    Rule(
        id="azure-client-secret",
        description="Azure AD Client Secret",
        pattern=r"(?i)(?:client[_\-]?secret|app[_\-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9~._\-]{34,40})['\"]?",
        severity=Severity.CRITICAL,
        tags=["azure", "client-secret"],
    ),
    # Heroku
    Rule(
        id="heroku-api-key",
        description="Heroku API Key",
        pattern=r"(?i)heroku[_\-]?api[_\-]?key\s*[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]?",
        severity=Severity.HIGH,
        tags=["heroku", "api-key"],
    ),
    # npm
    Rule(
        id="npm-token",
        description="npm Access Token",
        pattern=r"npm_[A-Za-z0-9]{36}",
        severity=Severity.CRITICAL,
        tags=["npm", "token"],
    ),
    # PyPI
    Rule(
        id="pypi-token",
        description="PyPI API Token",
        pattern=r"pypi-[A-Za-z0-9\-_]{50,}",
        severity=Severity.CRITICAL,
        tags=["pypi", "token"],
    ),
    # Twilio
    Rule(
        id="twilio-api-key",
        description="Twilio API Key",
        pattern=r"SK[A-Za-z0-9]{32}",
        severity=Severity.HIGH,
        tags=["twilio", "api-key"],
    ),
    # SendGrid
    Rule(
        id="sendgrid-api-key",
        description="SendGrid API Key",
        pattern=r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}",
        severity=Severity.CRITICAL,
        tags=["sendgrid", "api-key"],
    ),
    # OpenAI
    Rule(
        id="openai-api-key",
        description="OpenAI API Key",
        pattern=r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
        severity=Severity.CRITICAL,
        tags=["openai", "api-key"],
    ),
    Rule(
        id="openai-api-key-v2",
        description="OpenAI API Key (new format)",
        pattern=r"sk-(?:proj-)?[A-Za-z0-9\-_]{40,}",
        severity=Severity.CRITICAL,
        tags=["openai", "api-key"],
    ),
    # Anthropic
    Rule(
        id="anthropic-api-key",
        description="Anthropic API Key",
        pattern=r"sk-ant-[A-Za-z0-9\-_]{40,}",
        severity=Severity.CRITICAL,
        tags=["anthropic", "api-key"],
    ),
    # Discord
    Rule(
        id="discord-bot-token",
        description="Discord Bot Token",
        pattern=r"[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}",
        severity=Severity.HIGH,
        tags=["discord", "token"],
    ),
    # Telegram
    Rule(
        id="telegram-bot-token",
        description="Telegram Bot Token",
        pattern=r"\d{8,10}:[A-Za-z0-9_-]{35}",
        severity=Severity.HIGH,
        tags=["telegram", "bot-token"],
    ),
    # Private keys
    Rule(
        id="private-key-pem",
        description="PEM Private Key",
        pattern=r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        severity=Severity.CRITICAL,
        tags=["private-key", "pem"],
    ),
    Rule(
        id="private-key-pkcs8",
        description="PKCS#8 Private Key",
        pattern=r"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        severity=Severity.CRITICAL,
        tags=["private-key", "pkcs8"],
    ),
    # Connection strings
    Rule(
        id="connection-string",
        description="Database Connection String",
        pattern=r"(?i)(?:mysql|postgresql|mongodb|redis|amqp)://[^\s]{10,}",
        severity=Severity.HIGH,
        tags=["connection-string", "database"],
    ),
    Rule(
        id="connection-string-password",
        description="Connection String with Embedded Password",
        pattern=r"(?i)(?:mysql|postgresql|mongodb|redis|amqp)://[^:]+:[^@]+@[^\s]+",
        severity=Severity.CRITICAL,
        tags=["connection-string", "password"],
    ),
    # Generic patterns
    Rule(
        id="generic-secret",
        description="Generic Secret Assignment",
        pattern=r"(?i)(?:secret|password|passwd|pwd|token|api[_\-]?key|auth[_\-]?key|access[_\-]?key|private[_\-]?key)\s*[:=]\s*['\"]([^\s'\"]{8,})['\"]",
        severity=Severity.HIGH,
        tags=["generic", "secret"],
        entropy_threshold=3.5,
    ),
    Rule(
        id="generic-api-key",
        description="Generic API Key Assignment",
        pattern=r"(?i)(?:api[_\-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9\-_]{20,})['\"]",
        severity=Severity.HIGH,
        tags=["generic", "api-key"],
        entropy_threshold=3.5,
    ),
    Rule(
        id="hardcoded-ip",
        description="Hardcoded IP Address with Port",
        pattern=r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b",
        severity=Severity.MEDIUM,
        tags=["generic", "ip-address"],
        filepath_patterns=["*.py", "*.js", "*.ts", "*.go", "*.java"],
    ),
    # JWT
    Rule(
        id="jwt-token",
        description="JSON Web Token",
        pattern=r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+",
        severity=Severity.HIGH,
        tags=["jwt", "token"],
    ),
    # Base64 encoded secrets (high entropy)
    Rule(
        id="base64-secret",
        description="High-Entropy Base64 String",
        pattern=r"[A-Za-z0-9+/]{40,}={0,2}",
        severity=Severity.MEDIUM,
        tags=["base64", "entropy"],
        entropy_threshold=4.5,
    ),
]


def get_builtin_rules() -> list[Rule]:
    """Get all built-in detection rules.

    Returns:
        List of built-in rules.
    """
    return list(BUILTIN_RULES)


def get_rules_by_tag(tag: str) -> list[Rule]:
    """Get rules filtered by tag.

    Args:
        tag: Tag to filter by.

    Returns:
        List of matching rules.
    """
    return [r for r in BUILTIN_RULES if tag in r.tags]


def get_rules_by_severity(severity: Severity) -> list[Rule]:
    """Get rules filtered by severity.

    Args:
        severity: Minimum severity level.

    Returns:
        List of matching rules.
    """
    severity_order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    min_level = severity_order[severity]
    return [r for r in BUILTIN_RULES if severity_order[r.severity] >= min_level]


def load_custom_rules(file_path: str) -> list[Rule]:
    """Load custom rules from a YAML file.

    Args:
        file_path: Path to the YAML rules file.

    Returns:
        List of custom rules.
    """
    import yaml

    try:
        with open(file_path) as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        raise ValueError(f"Failed to load rules from {file_path}: {e}") from e

    rules: list[Rule] = []
    rules_list = data if isinstance(data, list) else data.get("rules", [])

    for item in rules_list:
        rule = Rule(
            id=item.get("id", "custom-unknown"),
            description=item.get("description", "Custom rule"),
            pattern=item.get("pattern", ""),
            severity=Severity(item.get("severity", "medium")),
            entropy_threshold=item.get("entropy_threshold", 0.0),
            tags=item.get("tags", []),
            keywords=item.get("keywords", []),
            filepath_patterns=item.get("filepath_patterns", []),
            enabled=item.get("enabled", True),
        )
        if rule.enabled and rule.pattern:
            # Validate regex
            try:
                re.compile(rule.pattern)
            except re.error as e:
                raise ValueError(f"Invalid regex in rule {rule.id}: {e}") from e
            rules.append(rule)

    return rules
