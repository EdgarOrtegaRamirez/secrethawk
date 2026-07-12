"""Git history scanning for SecretHawk."""

from __future__ import annotations

import subprocess
from pathlib import Path

from .models import ScanResult
from .scanner import Scanner


def _run_git(args: list[str], cwd: str = ".") -> tuple[int, str, str]:
    """Run a git command.

    Args:
        args: Git command arguments.
        cwd: Working directory.

    Returns:
        Tuple of (return_code, stdout, stderr).
    """
    try:
        result = subprocess.run(
            ["git"] + args,
            capture_output=True,
            text=True,
            cwd=cwd,
            timeout=60,
        )
        return result.returncode, result.stdout, result.stderr
    except FileNotFoundError:
        return 1, "", "git not found"
    except subprocess.TimeoutExpired:
        return 1, "", "git command timed out"


def scan_git_history(
    directory: str = ".",
    scanner: Scanner | None = None,
    max_commits: int = 100,
    author_filter: str | None = None,
) -> ScanResult:
    """Scan git history for secrets.

    This scans the diff of each commit for potential secrets.

    Args:
        directory: Git repository directory.
        scanner: Scanner instance. Uses default if None.
        max_commits: Maximum commits to scan.
        author_filter: Only scan commits by this author.

    Returns:
        Scan result with findings.
    """
    if scanner is None:
        scanner = Scanner()

    result = ScanResult(scan_target=f"git-history ({directory})")

    # Check if this is a git repo
    rc, _, _ = _run_git(["rev-parse", "--git-dir"], cwd=directory)
    if rc != 0:
        result.errors.append(f"Not a git repository: {directory}")
        return result

    # Get commit hashes
    log_args = ["log", f"--max-count={max_commits}", "--format=%H"]
    if author_filter:
        log_args.extend(["--author", author_filter])

    rc, stdout, stderr = _run_git(log_args, cwd=directory)
    if rc != 0:
        result.errors.append(f"Failed to get git log: {stderr}")
        return result

    commits = [c.strip() for c in stdout.strip().split("\n") if c.strip()]

    for commit_hash in commits:
        # Get commit info
        rc, info, _ = _run_git(
            ["log", "-1", "--format=%an|%s", commit_hash],
            cwd=directory,
        )
        author = ""
        message = ""
        if rc == 0 and "|" in info:
            parts = info.split("|", 1)
            author = parts[0]
            message = parts[1] if len(parts) > 1 else ""

        # Get diff for this commit
        rc, diff, _ = _run_git(
            ["diff", f"{commit_hash}~1..{commit_hash}"],
            cwd=directory,
        )
        if rc != 0 or not diff.strip():
            continue

        # Scan the diff
        diff_result = scanner.scan_content(diff, f"commit/{commit_hash}")

        # Enrich findings with git metadata
        for finding in diff_result.findings:
            finding.commit_hash = commit_hash
            finding.author = author
            finding.commit_message = message
            result.findings.append(finding)

        result.files_scanned += 1
        result.lines_scanned += diff_result.lines_scanned

    return result


def scan_git_staged(
    directory: str = ".",
    scanner: Scanner | None = None,
) -> ScanResult:
    """Scan currently staged files for secrets.

    Args:
        directory: Git repository directory.
        scanner: Scanner instance. Uses default if None.

    Returns:
        Scan result with findings.
    """
    if scanner is None:
        scanner = Scanner()

    result = ScanResult(scan_target="git-staged")

    # Get staged diff
    rc, diff, stderr = _run_git(["diff", "--cached", "--diff-filter=ACM"], cwd=directory)
    if rc != 0:
        result.errors.append(f"Failed to get staged diff: {stderr}")
        return result

    if not diff.strip():
        return result

    # Scan the staged diff
    diff_result = scanner.scan_content(diff, "staged-changes")
    result.findings = diff_result.findings
    result.files_scanned = diff_result.files_scanned
    result.lines_scanned = diff_result.lines_scanned

    return result


def install_pre_push_hook(directory: str = ".", force: bool = False) -> tuple[bool, str]:
    """Install a pre-push hook that runs SecretHawk.

    Args:
        directory: Git repository directory.
        force: Overwrite existing hook.

    Returns:
        Tuple of (success, message).
    """
    git_dir = Path(directory) / ".git"
    if not git_dir.exists():
        return False, f"Not a git repository: {directory}"

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(exist_ok=True)

    hook_path = hooks_dir / "pre-push"
    if hook_path.exists() and not force:
        return False, f"Pre-push hook already exists: {hook_path}. Use --force to overwrite."

    hook_content = """#!/bin/bash
# SecretHawk pre-push hook
# Scans staged and recent changes for secrets before pushing.

set -e

echo "🔍 SecretHawk: Scanning for secrets..."

# Run SecretHawk on staged files
if ! secrethawk scan --staged --format text --min-severity high; then
    echo ""
    echo "❌ SecretHawk found potential secrets. Push aborted."
    echo "   Use --no-verify to bypass this check."
    exit 1
fi

echo "✅ SecretHawk: No secrets detected."
exit 0
"""

    hook_path.write_text(hook_content)
    hook_path.chmod(0o755)

    return True, f"Pre-push hook installed: {hook_path}"
