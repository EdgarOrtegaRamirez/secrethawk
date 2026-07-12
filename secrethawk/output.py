"""Output formatters for SecretHawk."""

from __future__ import annotations

import json

from .models import Finding, ScanResult, Severity


def _severity_color(severity: Severity) -> str:
    """Get ANSI color code for severity."""
    colors = {
        Severity.CRITICAL: "\033[91m",  # Red
        Severity.HIGH: "\033[93m",  # Yellow
        Severity.MEDIUM: "\033[96m",  # Cyan
        Severity.LOW: "\033[92m",  # Green
        Severity.INFO: "\033[90m",  # Gray
    }
    return colors.get(severity, "")


RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def format_text(result: ScanResult, use_color: bool = True) -> str:
    """Format scan result as plain text.

    Args:
        result: Scan result to format.
        use_color: Whether to use ANSI colors.

    Returns:
        Formatted text.
    """
    lines: list[str] = []

    if not result.has_findings:
        lines.append("✅ No secrets detected.")
        lines.append(f"   Scanned {result.files_scanned} files, {result.lines_scanned} lines")
        lines.append(f"   Duration: {result.scan_duration_ms:.0f}ms")
        return "\n".join(lines)

    # Header
    severity_counts = result.severity_counts
    counts_str = ", ".join(f"{count} {sev}" for sev, count in sorted(severity_counts.items()))
    lines.append(f"🚨 Found {result.finding_count} potential secret(s): {counts_str}")
    lines.append(f"   Scanned {result.files_scanned} files, {result.lines_scanned} lines")
    lines.append("")

    # Group findings by file
    by_file: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_file.setdefault(f.file_path, []).append(f)

    for file_path, findings in by_file.items():
        if use_color:
            lines.append(f"{BOLD}{file_path}{RESET}")
        else:
            lines.append(file_path)

        for finding in findings:
            sev = finding.severity.value.upper()
            if use_color:
                color = _severity_color(finding.severity)
                lines.append(
                    f"  {color}[{sev}]{RESET} L{finding.line_number}: {finding.description}"
                )
                lines.append(f"  {DIM}  Match: {finding.match[:80]}{RESET}")
            else:
                lines.append(f"  [{sev}] L{finding.line_number}: {finding.description}")
                lines.append(f"    Match: {finding.match[:80]}")

            if finding.commit_hash:
                short_hash = finding.commit_hash[:8]
                if use_color:
                    lines.append(f"  {DIM}  Commit: {short_hash} by {finding.author}{RESET}")
                else:
                    lines.append(f"    Commit: {short_hash} by {finding.author}")

        lines.append("")

    return "\n".join(lines)


def format_json(result: ScanResult, indent: int = 2) -> str:
    """Format scan result as JSON.

    Args:
        result: Scan result to format.
        indent: JSON indentation.

    Returns:
        JSON string.
    """
    return json.dumps(result.to_dict(), indent=indent)


def format_sarif(result: ScanResult) -> str:
    """Format scan result as SARIF (Static Analysis Results Interchange Format).

    SARIF is used by GitHub Code Scanning and other security tools.

    Args:
        result: Scan result to format.

    Returns:
        SARIF JSON string.
    """
    tool = {
        "driver": {
            "name": "SecretHawk",
            "version": "0.1.0",
            "informationUri": "https://github.com/EdgarOrtegaRamirez/secrethawk",
            "rules": [],
        }
    }

    # Build rules list
    rules_seen: dict[str, dict] = {}
    for finding in result.findings:
        if finding.rule_id not in rules_seen:
            rules_seen[finding.rule_id] = {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.description},
                "defaultConfiguration": {
                    "level": _severity_to_sarif_level(finding.severity),
                },
            }
    tool["driver"]["rules"] = list(rules_seen.values())

    runs = [
        {
            "tool": tool,
            "results": [_finding_to_sarif(f) for f in result.findings],
        }
    ]

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }

    return json.dumps(sarif, indent=2)


def _severity_to_sarif_level(severity: Severity) -> str:
    """Convert severity to SARIF level."""
    mapping = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "none",
    }
    return mapping.get(severity, "warning")


def _finding_to_sarif(finding: Finding) -> dict:
    """Convert a finding to SARIF result format."""
    return {
        "ruleId": finding.rule_id,
        "message": {"text": finding.description},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file_path},
                    "region": {"startLine": finding.line_number},
                },
            }
        ],
        "level": _severity_to_sarif_level(finding.severity),
        "fingerprints": {
            "secrethawk/match": finding.match[:64],
        },
    }


def format_markdown(result: ScanResult) -> str:
    """Format scan result as Markdown.

    Args:
        result: Scan result to format.

    Returns:
        Markdown string.
    """
    lines: list[str] = []
    lines.append("# SecretHawk Scan Report")
    lines.append("")

    if not result.has_findings:
        lines.append("✅ **No secrets detected.**")
        lines.append("")
        lines.append(f"- Files scanned: {result.files_scanned}")
        lines.append(f"- Lines scanned: {result.lines_scanned}")
        lines.append(f"- Duration: {result.scan_duration_ms:.0f}ms")
        return "\n".join(lines)

    # Summary
    severity_counts = result.severity_counts
    lines.append("## 🚨 Summary")
    lines.append("")
    lines.append(f"**Found {result.finding_count} potential secret(s)**")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev, count in sorted(severity_counts.items()):
        lines.append(f"| {sev.upper()} | {count} |")
    lines.append("")
    lines.append(f"- Files scanned: {result.files_scanned}")
    lines.append(f"- Lines scanned: {result.lines_scanned}")
    lines.append(f"- Duration: {result.scan_duration_ms:.0f}ms")
    lines.append("")

    # Findings by file
    lines.append("## Findings")
    lines.append("")

    by_file: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_file.setdefault(f.file_path, []).append(f)

    for file_path, findings in by_file.items():
        lines.append(f"### `{file_path}`")
        lines.append("")
        lines.append("| Severity | Line | Rule | Match |")
        lines.append("|----------|------|------|-------|")
        for finding in findings:
            match_short = finding.match[:40] + ("..." if len(finding.match) > 40 else "")
            lines.append(
                f"| {finding.severity.value.upper()} | "
                f"L{finding.line_number} | "
                f"`{finding.rule_id}` | "
                f"`{match_short}` |"
            )
        lines.append("")

    return "\n".join(lines)


FORMATTERS = {
    "text": format_text,
    "json": format_json,
    "sarif": format_sarif,
    "markdown": format_markdown,
}


def format_result(
    result: ScanResult,
    fmt: str = "text",
    use_color: bool = True,
) -> str:
    """Format scan result using the specified format.

    Args:
        result: Scan result to format.
        fmt: Output format (text, json, sarif, markdown).
        use_color: Whether to use ANSI colors (text only).

    Returns:
        Formatted string.

    Raises:
        ValueError: If format is not supported.
    """
    if fmt not in FORMATTERS:
        raise ValueError(f"Unknown format: {fmt}. Supported: {list(FORMATTERS.keys())}")

    formatter = FORMATTERS[fmt]
    if fmt == "text":
        return formatter(result, use_color=use_color)
    return formatter(result)
