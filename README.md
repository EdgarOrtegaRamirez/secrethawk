# SecretHawk

Comprehensive secret detection and prevention CLI for developers.

![SecretHawk](https://img.shields.io/badge/SecretHawk-v0.1.0-blue)
![Python](https://img.shields.io/badge/python-3.10+-green)
![License](https://img.shields.io/badge/license-MIT-yellow)

## Features

- **30+ built-in rules** for AWS, GitHub, GitLab, Google, Slack, Stripe, Azure, npm, PyPI, OpenAI, Anthropic, and more
- **Shannon entropy analysis** to detect high-entropy strings that may be secrets
- **Git history scanning** to find secrets in past commits
- **Pre-push hook** installation for automated protection
- **SARIF output** for GitHub Code Scanning integration
- **Custom rules** via YAML configuration
- **Multiple output formats**: text, JSON, SARIF, Markdown
- **False positive reduction** with context-aware scoring
- **Zero dependencies** for the core engine (only CLI extras need pip)

## Quick Start

```bash
# Install
pip install -e .

# Scan a file
secrethawk scan config.py

# Scan a directory
secrethawk scan src/

# Scan git history
secrethawk git-history --max-commits 50

# Scan staged changes
secrethawk staged

# Scan text directly
echo "sk-abc123...def456" | secrethawk scan-text

# Install pre-push hook
secrethawk install-hook
```

## Usage

### Scan Files & Directories

```bash
# Scan current directory
secrethawk scan .

# Scan specific directory with JSON output
secrethawk scan src/ --format json

# Scan only Python files
secrethawk scan . --ext py

# Scan with minimum severity filter
secrethawk scan . --min-severity high
```

### Git Integration

```bash
# Scan last 100 commits
secrethawk git-history

# Scan only commits by specific author
secrethawk git-history --author "John Doe"

# Scan currently staged files
secrethawk staged

# Install pre-push hook
secrethawk install-hook
secrethawk install-hook --force  # Overwrite existing hook
```

### Scan Text Input

```bash
# From command line
secrethawk scan-text "API_KEY=AKIA..."

# From stdin
echo "secret = 'password123'" | secrethawk scan-text

# With JSON output
secrethawk scan-text -f json "token: ghp_abcdef"
```

### Output Formats

```bash
# Plain text (default)
secrethawk scan .

# JSON
secrethawk scan . --format json

# SARIF (for GitHub Code Scanning)
secrethawk scan . --format sarif > results.sarif

# Markdown
secrethawk scan . --format markdown > report.md
```

### Rules

```bash
# List all rules
secrethawk rules

# List only critical rules
secrethawk rules --min-severity critical

# Use custom rules file
secrethawk scan . --config custom-rules.yml
```

## Configuration

Create `.secrethawk.yml` in your project root:

```yaml
# Patterns to ignore
ignore:
  - "*.log"
  - "test/"
  - "fixtures/"

# File settings
max_file_size: 1000000  # bytes
min_entropy: 3.5

# Custom rules
rules:
  files:
    - .secrethawk-rules.yml

# Rules to disable
disabled_rules:
  - hardcoded-ip

# Severity threshold
severity_threshold: low

# Output format
output_format: text

# Git settings
git:
  max_commits: 100
```

### Custom Rules

Create `.secrethawk-rules.yml`:

```yaml
rules:
  - id: internal-api-key
    description: Internal API Key Pattern
    pattern: "INTERNAL_API_[A-Z0-9]{32}"
    severity: critical
    tags:
      - internal
      - api-key

  - id: custom-secret
    description: Custom Secret Pattern
    pattern: "SECRET_[A-Z]+_[0-9]+"
    severity: high
    tags:
      - custom
```

## Detection Rules

### AWS
- AWS Access Key ID (`AKIA...`)
- AWS Secret Access Key

### GitHub
- Personal Access Token (`ghp_...`)
- Fine-Grained PAT (`github_pat_...`)
- OAuth Token (`gho_...`)

### GitLab
- Personal/Project Token (`glpat-...`)
- Pipeline Token (`glptt-...`)
- Runner Token (`glrt-...`)

### Google
- API Key (`AIza...`)
- OAuth Client ID

### Slack
- Bot Token (`xoxb-...`)
- User Token (`xoxp-...`)
- Webhook URL

### Stripe
- Secret Key (`sk_live_...`)
- Restricted Key (`rk_live_...`)

### Other Providers
- npm Token, PyPI Token, SendGrid API Key
- OpenAI, Anthropic, Twilio, Discord, Telegram
- Azure Storage Key, Azure Client Secret
- Heroku API Key

### Generic Patterns
- Private keys (PEM, PKCS#8)
- Database connection strings with passwords
- JWT tokens
- High-entropy Base64 strings
- Generic secret/key assignments

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean - no secrets detected |
| 1 | Secrets detected above severity threshold |
| 2 | Error (file not found, invalid config, etc.) |

## CI/CD Integration

### GitHub Actions

```yaml
- name: Scan for secrets
  run: |
    pip install secrethawk
    secrethawk scan . --format sarif --min-severity medium > results.sarif
    if [ $? -eq 1 ]; then
      echo "Secrets detected!"
      exit 1
    fi

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

### Pre-push Hook

```bash
# Install the hook
secrethawk install-hook

# Now every push is automatically scanned
git push  # Will fail if secrets are detected

# Bypass if needed
git push --no-verify
```

## Architecture

```
secrethawk/
  __init__.py     - Package metadata
  __main__.py     - Entry point
  cli.py          - Click CLI commands
  scanner.py      - Core scanning engine
  entropy.py      - Shannon entropy calculator
  rules.py        - Rule engine and 30+ built-in rules
  git.py          - Git history scanning and hook installation
  output.py       - Output formatters (text, JSON, SARIF, Markdown)
  models.py       - Data models (Finding, Rule, ScanResult)
  config.py       - Configuration loader
```

## Security Notes

- SecretHawk scans for patterns - it does NOT transmit data anywhere
- All processing is local
- No API keys or tokens are sent externally
- The tool itself does not store any secrets

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `pytest`
5. Submit a pull request

## License

MIT License - see [LICENSE](LICENSE) for details.
