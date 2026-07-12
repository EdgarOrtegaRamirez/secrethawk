"""Data models for SecretHawk."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.Enum):
    """Severity levels for detected secrets."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(enum.Enum):
    """Types of findings."""

    SECRET = "secret"
    HIGH_ENTROPY = "high_entropy"
    PATTERN_MATCH = "pattern_match"
    GIT_SECRET = "git_secret"


@dataclass
class Rule:
    """A detection rule."""

    id: str
    description: str
    pattern: str
    severity: Severity = Severity.HIGH
    entropy_threshold: float = 0.0
    tags: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    filepath_patterns: list[str] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "description": self.description,
            "pattern": self.pattern,
            "severity": self.severity.value,
            "entropy_threshold": self.entropy_threshold,
            "tags": self.tags,
            "keywords": self.keywords,
            "filepath_patterns": self.filepath_patterns,
            "enabled": self.enabled,
        }


@dataclass
class Finding:
    """A detected secret or vulnerability."""

    rule_id: str
    description: str
    severity: Severity
    file_path: str
    line_number: int
    line_content: str
    match: str
    entropy: float = 0.0
    context_before: str = ""
    context_after: str = ""
    author: str = ""
    commit_hash: str = ""
    commit_message: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content,
            "match": self.match,
            "entropy": self.entropy,
            "context_before": self.context_before,
            "context_after": self.context_after,
            "author": self.author,
            "commit_hash": self.commit_hash,
            "commit_message": self.commit_message,
        }


@dataclass
class ScanResult:
    """Result of a scan operation."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0
    scan_duration_ms: float = 0.0
    scan_target: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            key = f.severity.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "scan_duration_ms": self.scan_duration_ms,
            "scan_target": self.scan_target,
            "errors": self.errors,
            "summary": {
                "total_findings": self.finding_count,
                "severity_counts": self.severity_counts,
            },
        }
