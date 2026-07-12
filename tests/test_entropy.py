"""Tests for SecretHawk entropy module."""

import pytest

from secrethawk.entropy import (
    _is_likely_false_positive,
    detect_high_entropy_strings,
    shannon_entropy,
)


class TestShannonEntropy:
    """Tests for Shannon entropy calculation."""

    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("a") == 0.0

    def test_repeating_chars(self):
        assert shannon_entropy("aaaa") == 0.0

    def test_two_chars(self):
        result = shannon_entropy("ab")
        assert result == pytest.approx(1.0)

    def test_random_string(self):
        # High entropy for random-looking strings
        result = shannon_entropy("aB3$kL9!mN2@pQ5")
        assert result > 3.0

    def test_all_same(self):
        assert shannon_entropy("aaaaaaaaaa") == 0.0

    def test_mixed_case(self):
        result = shannon_entropy("AbCdEfGhIj")
        assert result > 2.0

    def test_hex_string(self):
        result = shannon_entropy("deadbeef01234567")
        assert result > 2.5

    def test_base64_string(self):
        result = shannon_entropy("SGVsbG8gV29ybGQh")
        assert result > 3.0


class TestDetectHighEntropyStrings:
    """Tests for high-entropy string detection."""

    def test_finds_entropy_in_assignment(self):
        line = 'api_key = "aB3kL9mN2pQ5rT8vX1zC4fH7jM0wE6"'
        results = detect_high_entropy_strings(line, min_length=16, entropy_threshold=3.5)
        assert len(results) >= 1

    def test_ignores_short_strings(self):
        line = 'key = "short"'
        results = detect_high_entropy_strings(line, min_length=16, entropy_threshold=3.5)
        assert len(results) == 0

    def test_ignores_low_entropy(self):
        line = 'name = "aaaaaaaaaaaaaaaa"'
        results = detect_high_entropy_strings(line, min_length=16, entropy_threshold=3.5)
        assert len(results) == 0

    def test_finds_high_entropy(self):
        line = 'token = "k9f8d7s6a5g4h3j2l1q0wertyuiop"'
        results = detect_high_entropy_strings(line, min_length=16, entropy_threshold=3.5)
        assert len(results) >= 1

    def test_returns_entropy_value(self):
        line = 'secret = "aB3kL9mN2pQ5rT8vX1zC4fH7jM0wE6yU2iO4"'
        results = detect_high_entropy_strings(line, min_length=16, entropy_threshold=3.5)
        if results:
            _, entropy, _, _ = results[0]
            assert entropy > 3.5


class TestFalsePositiveFilter:
    """Tests for false positive detection."""

    def test_common_false_positive(self):
        assert _is_likely_false_positive("abcdefghijklmnopqrstuvwxyz") is True

    def test_not_false_positive(self):
        assert _is_likely_false_positive("aB3kL9mN2pQ5rT8vX1zC") is False

    def test_all_same_char(self):
        assert _is_likely_false_positive("aaaaaaaaaaaaaaaa") is True

    def test_two_chars_repeated(self):
        assert _is_likely_false_positive("abababababababab") is True

    def test_test_string(self):
        assert _is_likely_false_positive("test1234567890abcd") is True
