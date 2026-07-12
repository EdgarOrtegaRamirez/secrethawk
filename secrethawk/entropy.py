"""Shannon entropy calculator for secret detection."""

from __future__ import annotations

import math
import re


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string.

    Returns a value between 0.0 (no randomness) and ~4.7 (fully random ASCII).
    For base64/hex strings, max is ~5.3 and ~4.0 respectively.

    Args:
        data: The string to analyze.

    Returns:
        Shannon entropy in bits per character.
    """
    if not data:
        return 0.0

    freq: dict[str, int] = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1

    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def detect_high_entropy_strings(
    line: str,
    min_length: int = 16,
    entropy_threshold: float = 4.0,
) -> list[tuple[str, float, int, int]]:
    """Find high-entropy substrings in a line.

    Args:
        line: The line to scan.
        min_length: Minimum string length to consider.
        entropy_threshold: Minimum entropy threshold.

    Returns:
        List of (matched_string, entropy, start_col, end_col) tuples.
    """
    results: list[tuple[str, float, int, int]] = []

    # Match potential secret strings (alphanumeric, base64, hex)
    pattern = re.compile(rf"[A-Za-z0-9+/=_\\-]{{{min_length},}}")

    for match in pattern.finditer(line):
        candidate = match.group()
        entropy = shannon_entropy(candidate)

        if entropy >= entropy_threshold:
            # Filter out common false positives
            if _is_likely_false_positive(candidate):
                continue
            results.append((candidate, entropy, match.start(), match.end()))

    return results


def _is_likely_false_positive(candidate: str) -> bool:
    """Check if a high-entropy string is likely a false positive.

    Args:
        candidate: The string to check.

    Returns:
        True if likely a false positive.
    """
    lower = candidate.lower()

    # Common false positives
    false_positives = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "aaaaaaaa",
        "bbbbbbbb",
        "test",
        "example",
        "dummy",
        "placeholder",
        "xxxx",
        "yyyy",
        "lorem",
        "ipsum",
    ]

    for fp in false_positives:
        if fp in lower:
            return True

    # All same character
    if len(set(candidate)) <= 2:
        return True

    # Common patterns like "abc123" repeated
    return bool(len(candidate) > 20 and len(set(candidate)) < 8)


def calculate_file_entropy(file_path: str) -> float:
    """Calculate the average entropy of a file.

    Args:
        file_path: Path to the file.

    Returns:
        Average Shannon entropy per line.
    """
    try:
        with open(file_path, errors="ignore") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError):
        return 0.0

    if not lines:
        return 0.0

    total_entropy = 0.0
    for line in lines:
        stripped = line.strip()
        if stripped:
            total_entropy += shannon_entropy(stripped)

    return total_entropy / len(lines)
