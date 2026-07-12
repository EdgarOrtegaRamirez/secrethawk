# AGENTS.md

## Project Overview
SecretHawk is a comprehensive secret detection and prevention CLI tool that scans files, directories, and git history for leaked secrets, API keys, tokens, and high-entropy strings.

## Architecture
- **Core Engine**: `scanner.py` - Scans files, directories, and text content
- **Entropy Analysis**: `entropy.py` - Shannon entropy calculation for high-entropy detection
- **Rules Engine**: `rules.py` - 30+ built-in detection rules with pattern matching
- **Git Integration**: `git.py` - Git history scanning and pre-push hook installation
- **Output Formatters**: `output.py` - Text, JSON, SARIF, and Markdown output
- **Configuration**: `config.py` - YAML-based configuration loading
- **CLI**: `cli.py` - Click-based CLI with multiple commands

## Key Commands
- `secrethawk scan <target>` - Scan files or directories
- `secrethawk git-history` - Scan git commit history
- `secrethawk staged` - Scan staged changes
- `secrethawk scan-text` - Scan text input
- `secrethawk install-hook` - Install pre-push hook
- `secrethawk rules` - List detection rules

## Testing
- Run tests: `pytest`
- Run with coverage: `pytest --cov=secrethawk`
- Test specific module: `pytest tests/test_scanner.py`

## Dependencies
- click (CLI framework)
- rich (terminal output)
- pyyaml (configuration)
- pytest (testing)

## Security Considerations
- All processing is local - no data transmission
- No API keys or tokens are sent externally
- The tool scans for patterns but does not store secrets
- Exit code 1 indicates secrets detected (useful for CI/CD)
