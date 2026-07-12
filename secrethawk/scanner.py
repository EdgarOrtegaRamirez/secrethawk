"""Core scanning engine for SecretHawk."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from .entropy import detect_high_entropy_strings, shannon_entropy
from .models import Finding, Rule, ScanResult, Severity
from .rules import get_builtin_rules

# Files/directories to skip by default
DEFAULT_IGNORES = {
    # Version control
    ".git",
    ".svn",
    ".hg",
    # Dependencies
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    # Build outputs
    "dist",
    "build",
    "target",
    "out",
    # IDE
    ".idea",
    ".vscode",
    "*.swp",
    "*.swo",
    # OS
    ".DS_Store",
    "Thumbs.db",
    # Lock files (high entropy strings are expected)
    "package-lock.json",
    "yarn.lock",
    "go.sum",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    # Minified files
    "*.min.js",
    "*.min.css",
    "*.map",
    # Binary extensions
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.ico",
    "*.svg",
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.eot",
    "*.pyc",
    "*.pyo",
    "*.class",
    "*.o",
    "*.so",
    "*.dll",
    "*.zip",
    "*.tar",
    "*.gz",
    "*.bz2",
    "*.xz",
    "*.7z",
    "*.pdf",
    "*.doc",
    "*.docx",
    "*.xls",
    "*.xlsx",
    "*.exe",
    "*.bin",
    "*.dat",
}


def _should_ignore(path: Path, ignore_patterns: set[str]) -> bool:
    """Check if a path should be ignored.

    Args:
        path: The path to check.
        ignore_patterns: Set of patterns to ignore.

    Returns:
        True if the path should be ignored.
    """
    parts = path.parts
    for part in parts:
        if part in DEFAULT_IGNORES:
            return True
        for pattern in ignore_patterns:
            if pattern.startswith("*"):
                if path.match(pattern):
                    return True
            elif part == pattern:
                return True
    return False


def _read_file_lines(file_path: str, max_lines: int = 0) -> list[str]:
    """Read file lines safely.

    Args:
        file_path: Path to the file.
        max_lines: Maximum lines to read (0 = unlimited).

    Returns:
        List of lines, or empty list on error.
    """
    try:
        with open(file_path, errors="ignore") as f:
            if max_lines > 0:
                lines = []
                for i, line in enumerate(f):
                    if i >= max_lines:
                        break
                    lines.append(line)
                return lines
            return f.readlines()
    except (OSError, UnicodeDecodeError):
        return []


def _is_binary_file(file_path: str) -> bool:
    """Quick check if a file is binary.

    Args:
        file_path: Path to the file.

    Returns:
        True if file appears to be binary.
    """
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(8192)
        # Check for null bytes
        if b"\x00" in chunk:
            return True
        # Check for high ratio of non-printable characters
        non_printable = sum(1 for b in chunk if b < 32 and b not in (9, 10, 13))
        return non_printable / max(len(chunk), 1) > 0.3
    except OSError:
        return True


class Scanner:
    """Core scanning engine."""

    def __init__(
        self,
        rules: list[Rule] | None = None,
        ignore_patterns: set[str] | None = None,
        max_file_size: int = 1_000_000,
        min_entropy: float = 3.5,
    ):
        """Initialize the scanner.

        Args:
            rules: Custom rules to use. If None, uses built-in rules.
            ignore_patterns: Additional patterns to ignore.
            max_file_size: Maximum file size in bytes.
            min_entropy: Minimum entropy for high-entropy detection.
        """
        self.rules = rules if rules is not None else get_builtin_rules()
        self.ignore_patterns = ignore_patterns or set()
        self.max_file_size = max_file_size
        self.min_entropy = min_entropy

        # Pre-compile patterns
        self._compiled_patterns: list[tuple[Rule, re.Pattern]] = []
        for rule in self.rules:
            try:
                compiled = re.compile(rule.pattern)
                self._compiled_patterns.append((rule, compiled))
            except re.error:
                pass  # Skip invalid patterns

    def scan_file(self, file_path: str) -> ScanResult:
        """Scan a single file for secrets.

        Args:
            file_path: Path to the file.

        Returns:
            Scan result with findings.
        """
        result = ScanResult(scan_target=file_path)

        path = Path(file_path)
        if not path.exists():
            result.errors.append(f"File not found: {file_path}")
            return result

        if _should_ignore(path, self.ignore_patterns):
            return result

        if _is_binary_file(file_path):
            return result

        file_size = path.stat().st_size
        if file_size > self.max_file_size:
            result.errors.append(f"File too large ({file_size} bytes): {file_path}")
            return result

        start_time = time.time()
        lines = _read_file_lines(file_path)

        result.files_scanned = 1
        result.lines_scanned = len(lines)

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or len(stripped) < 8:
                continue

            # Rule-based detection
            findings = self._scan_line(stripped, file_path, line_num, lines, line_num)
            result.findings.extend(findings)

            # High-entropy detection (if no rule matched)
            if not findings:
                entropy_findings = self._scan_entropy(stripped, file_path, line_num)
                result.findings.extend(entropy_findings)

        result.scan_duration_ms = (time.time() - start_time) * 1000
        return result

    def scan_directory(
        self,
        directory: str,
        extensions: set[str] | None = None,
        max_files: int = 10000,
    ) -> ScanResult:
        """Scan a directory recursively.

        Args:
            directory: Path to scan.
            extensions: File extensions to include (None = all).
            max_files: Maximum files to scan.

        Returns:
            Combined scan result.
        """
        result = ScanResult(scan_target=directory)
        start_time = time.time()

        dir_path = Path(directory)
        if not dir_path.exists():
            result.errors.append(f"Directory not found: {directory}")
            return result

        files_scanned = 0
        for root, dirs, files in os.walk(dir_path):
            # Skip ignored directories
            dirs[:] = [
                d for d in dirs if d not in DEFAULT_IGNORES and d not in self.ignore_patterns
            ]

            for filename in files:
                if files_scanned >= max_files:
                    result.errors.append(f"Reached max files limit ({max_files})")
                    return result

                file_path = Path(root) / filename

                if extensions and file_path.suffix not in extensions:
                    continue

                if _should_ignore(file_path, self.ignore_patterns):
                    continue

                file_result = self.scan_file(str(file_path))
                result.findings.extend(file_result.findings)
                result.files_scanned += 1
                result.lines_scanned += file_result.lines_scanned
                result.errors.extend(file_result.errors)
                files_scanned += 1

        result.scan_duration_ms = (time.time() - start_time) * 1000
        return result

    def scan_content(
        self,
        content: str,
        filename: str = "<content>",
    ) -> ScanResult:
        """Scan a string content.

        Args:
            content: The content to scan.
            filename: Virtual filename for reporting.

        Returns:
            Scan result.
        """
        result = ScanResult(scan_target=filename)
        start_time = time.time()

        lines = content.split("\n")
        result.files_scanned = 1
        result.lines_scanned = len(lines)

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or len(stripped) < 8:
                continue

            findings = self._scan_line(stripped, filename, line_num, lines, line_num)
            result.findings.extend(findings)

            if not findings:
                entropy_findings = self._scan_entropy(stripped, filename, line_num)
                result.findings.extend(entropy_findings)

        result.scan_duration_ms = (time.time() - start_time) * 1000
        return result

    def _scan_line(
        self,
        line: str,
        file_path: str,
        line_num: int,
        all_lines: list[str],
        context_lines: int,
    ) -> list[Finding]:
        """Scan a single line against all rules.

        Args:
            line: The line to scan.
            file_path: File path for reporting.
            line_num: Line number.
            all_lines: All lines for context.
            context_lines: Number of context lines.

        Returns:
            List of findings.
        """
        findings: list[Finding] = []

        for rule, compiled in self._compiled_patterns:
            match = compiled.search(line)
            if match:
                # Check entropy threshold
                if rule.entropy_threshold > 0:
                    matched_text = match.group()
                    if shannon_entropy(matched_text) < rule.entropy_threshold:
                        continue

                # Get context
                before = ""
                after = ""
                idx = line_num - 1
                if idx > 0 and idx - 1 < len(all_lines):
                    before = all_lines[idx - 1].rstrip()
                if idx + 1 < len(all_lines):
                    after = all_lines[idx + 1].rstrip()

                finding = Finding(
                    rule_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    file_path=file_path,
                    line_number=line_num,
                    line_content=line.rstrip(),
                    match=match.group(),
                    entropy=shannon_entropy(match.group()),
                    context_before=before,
                    context_after=after,
                )
                findings.append(finding)

        return findings

    def _scan_entropy(
        self,
        line: str,
        file_path: str,
        line_num: int,
    ) -> list[Finding]:
        """Scan a line for high-entropy strings.

        Args:
            line: The line to scan.
            file_path: File path for reporting.
            line_num: Line number.

        Returns:
            List of findings.
        """
        findings: list[Finding] = []

        # Only check lines that look like they might contain secrets
        secret_hints = [
            "=",
            ":",
            "key",
            "secret",
            "token",
            "password",
            "api",
            "auth",
            "credential",
            "access",
        ]
        line_lower = line.lower()
        has_hint = any(hint in line_lower for hint in secret_hints)

        if not has_hint:
            return findings

        high_entropy = detect_high_entropy_strings(
            line,
            min_length=16,
            entropy_threshold=self.min_entropy,
        )

        for matched, entropy, _start, _end in high_entropy:
            finding = Finding(
                rule_id="high-entropy-string",
                description=f"High-entropy string detected (entropy: {entropy:.2f})",
                severity=Severity.MEDIUM,
                file_path=file_path,
                line_number=line_num,
                line_content=line.rstrip(),
                match=matched,
                entropy=entropy,
            )
            findings.append(finding)

        return findings
