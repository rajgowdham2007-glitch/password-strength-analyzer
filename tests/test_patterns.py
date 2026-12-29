"""Unit tests for the pattern detection engine."""

from __future__ import annotations

import math

from app.patterns import detect_patterns

CHAR_E_94 = math.log2(94)


def _types(password: str) -> set[str]:
    return {p.type for p in detect_patterns(password, CHAR_E_94)}


def test_empty_password_has_no_patterns() -> None:
    assert detect_patterns("", 0.0) == []


def test_exact_common_password_detected() -> None:
    matches = detect_patterns("password123", math.log2(36))
    assert matches
    assert matches[0].type == "common_password"
    assert matches[0].start == 0
    assert matches[0].end == len("password123")


def test_leetspeak_common_password_detected() -> None:
    matches = detect_patterns("P@ssw0rd!", CHAR_E_94)
    assert any(p.type in ("leetspeak", "common_password") for p in matches)
    assert any(p.normalized == "password" for p in matches)


def test_keyboard_walk_and_year() -> None:
    matches = detect_patterns("Qwerty2025!", CHAR_E_94)
    types = {m.type for m in matches}
    assert "keyboard_walk" in types
    assert "date_year" in types


def test_ascending_and_descending_sequences() -> None:
    matches = detect_patterns("abc9876xyz", math.log2(36))
    seq_tokens = [m.token for m in matches if m.type == "sequence"]
    assert "abc" in seq_tokens
    assert "9876" in seq_tokens
    assert "xyz" in seq_tokens


def test_repeated_chars_and_chunks() -> None:
    assert "repeat" in _types("aaaaBBBB")
    matches = detect_patterns("zx9zx9zx9", math.log2(36))
    assert any(m.type == "repeat" and m.token == "zx9zx9zx9" for m in matches)


def test_formatted_date_pattern() -> None:
    matches = detect_patterns("Key#15/08/1998", CHAR_E_94)
    assert any(m.type == "date_year" and m.token == "15/08/1998" for m in matches)


def test_dictionary_word_detected() -> None:
    matches = detect_patterns("Lantern#9", CHAR_E_94)
    assert any(m.type == "dictionary_word" and m.token == "Lantern" for m in matches)
    winter_matches = detect_patterns("Winter#9", CHAR_E_94)
    assert any(m.type == "common_password" and m.token == "Winter" for m in winter_matches)


def test_resolved_spans_never_overlap() -> None:
    matches = detect_patterns("Qwerty12345Password2025!!!", CHAR_E_94)
    for prev, curr in zip(matches, matches[1:]):
        assert prev.end <= curr.start
