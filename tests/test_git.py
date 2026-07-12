"""Tests for SecretHawk git module."""

import subprocess

import pytest

from secrethawk.git import install_pre_push_hook, scan_git_history, scan_git_staged


@pytest.fixture
def git_repo(tmp_path):
    """Create a temporary git repository."""
    subprocess.run(["git", "init"], cwd=str(tmp_path), capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@test.com"],
        cwd=str(tmp_path),
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=str(tmp_path),
        capture_output=True,
    )
    return tmp_path


def _make_initial_commit(repo):
    """Make an initial commit so git has a HEAD."""
    (repo / "readme.txt").write_text("initial\n")
    subprocess.run(["git", "add", "."], cwd=str(repo), capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=str(repo),
        capture_output=True,
    )


class TestScanGitHistory:
    """Tests for git history scanning."""

    def test_scan_clean_history(self, git_repo):
        _make_initial_commit(git_repo)
        (git_repo / "file.py").write_text("print('hello')\n")
        subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "add file"],
            cwd=str(git_repo),
            capture_output=True,
        )
        result = scan_git_history(str(git_repo))
        assert not result.has_findings

    def test_scan_history_with_secret(self, git_repo):
        _make_initial_commit(git_repo)
        # Second commit with AWS key
        (git_repo / "config.py").write_text('AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "add config"],
            cwd=str(git_repo),
            capture_output=True,
        )
        result = scan_git_history(str(git_repo))
        assert result.finding_count > 0

    def test_scan_non_git_repo(self, tmp_path):
        result = scan_git_history(str(tmp_path))
        assert len(result.errors) > 0

    def test_max_commits_limit(self, git_repo):
        _make_initial_commit(git_repo)
        for i in range(5):
            (git_repo / f"file{i}.py").write_text(f"code_{i}\n")
            subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
            subprocess.run(
                ["git", "commit", "-m", f"commit {i}"],
                cwd=str(git_repo),
                capture_output=True,
            )
        result = scan_git_history(str(git_repo), max_commits=2)
        # Should have scanned at most 2 commits (diffs)
        assert result.files_scanned <= 2

    def test_author_filter(self, git_repo):
        _make_initial_commit(git_repo)
        # Second commit by specific author
        (git_repo / "file.py").write_text("code\n")
        subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "commit by test user", "--author=Test User <test@test.com>"],
            cwd=str(git_repo),
            capture_output=True,
        )
        result = scan_git_history(str(git_repo), author_filter="Test User")
        assert result.files_scanned >= 1

        result = scan_git_history(str(git_repo), author_filter="Other User")
        assert result.files_scanned == 0


class TestScanGitStaged:
    """Tests for staged file scanning."""

    def test_scan_clean_staged(self, git_repo):
        _make_initial_commit(git_repo)
        (git_repo / "file.py").write_text("print('hello')\n")
        subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
        result = scan_git_staged(str(git_repo))
        assert not result.has_findings

    def test_scan_staged_with_secret(self, git_repo):
        _make_initial_commit(git_repo)
        # Add file with secret to staging
        (git_repo / "config.py").write_text('AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        subprocess.run(["git", "add", "."], cwd=str(git_repo), capture_output=True)
        result = scan_git_staged(str(git_repo))
        assert result.has_findings

    def test_scan_staged_non_git_repo(self, tmp_path):
        result = scan_git_staged(str(tmp_path))
        assert len(result.errors) > 0


class TestInstallPrePushHook:
    """Tests for pre-push hook installation."""

    def test_install_hook(self, git_repo):
        success, message = install_pre_push_hook(str(git_repo))
        assert success
        assert "installed" in message.lower()

        # Verify hook file exists
        hook_path = git_repo / ".git" / "hooks" / "pre-push"
        assert hook_path.exists()
        assert hook_path.stat().st_mode & 0o111  # Is executable

    def test_install_hook_already_exists(self, git_repo):
        install_pre_push_hook(str(git_repo))
        success, message = install_pre_push_hook(str(git_repo))
        assert not success
        assert "already exists" in message.lower()

    def test_install_hook_force(self, git_repo):
        install_pre_push_hook(str(git_repo))
        success, message = install_pre_push_hook(str(git_repo), force=True)
        assert success

    def test_install_hook_non_git_repo(self, tmp_path):
        success, message = install_pre_push_hook(str(tmp_path))
        assert not success
