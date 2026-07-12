# Security Policy

## Overview
SecretHawk is a security tool designed to detect secrets in codebases. This document describes the security considerations for using SecretHawk.

## Security Features
- **Local Processing**: All scanning is performed locally - no data is transmitted to external services
- **No Secret Storage**: SecretHawk does not store any detected secrets
- **Pattern-Based Detection**: Uses regex patterns and entropy analysis, not cloud-based AI
- **SARIF Output**: Supports GitHub Code Scanning integration for automated security workflows

## Reporting Vulnerabilities
If you discover a security vulnerability in SecretHawk, please report it responsibly:
1. Do NOT open a public GitHub issue
2. Email security concerns to the maintainer
3. Allow time for assessment and patching before disclosure

## Usage Recommendations
1. **Pre-commit Hooks**: Use `secrethawk staged` in pre-commit hooks to catch secrets before they enter version control
2. **Pre-push Hooks**: Install the pre-push hook with `secrethawk install-hook` for an additional safety net
3. **CI/CD Integration**: Run SecretHawk in your CI pipeline with SARIF output for automated security scanning
4. **Regular Scans**: Periodically scan your git history with `secrethawk git-history` to find historical leaks
5. **Custom Rules**: Add organization-specific patterns to detect internal secrets

## False Positives
- High-entropy strings may trigger false positives
- Configure `min_entropy` in `.secrethawk.yml` to adjust sensitivity
- Use `disabled_rules` to turn off rules that are too noisy for your codebase

## Data Privacy
- SecretHawk processes all data locally
- No network requests are made during scanning
- No telemetry or analytics are collected
- All processing happens in your terminal/CI environment

## Limitations
- Pattern-based detection may miss novel or obfuscated secrets
- Entropy analysis works best for base64/hex encoded strings
- Git history scanning requires the git repository to be available locally
- Binary files are skipped to avoid noise
