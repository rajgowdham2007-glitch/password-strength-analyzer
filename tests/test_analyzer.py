"""Unit tests for the core strength analyzer engine."""

from __future__ import annotations

from app.analyzer import analyze_password


def test_empty_password_response() -> None:
    res = analyze_password("")
    assert res["empty"] is True
    assert res["length"] == 0
    assert res["score"] == 0
    assert res["entropy"]["effective_bits"] == 0.0
    assert res["patterns"] == []


def test_common_password_is_very_weak_with_large_gap() -> None:
    res = analyze_password("password123")
    assert res["empty"] is False
    assert res["level"] == 0
    assert res["label"] == "Very Weak"
    assert res["entropy"]["raw_bits"] > 50.0
    assert res["entropy"]["effective_bits"] < 15.0
    assert res["entropy"]["gap_bits"] > 35.0
    assert "Instant" in res["default_crack_time"]


def test_illusion_gap_for_qwerty_year_symbol() -> None:
    res = analyze_password("Qwerty2025!")
    assert res["entropy"]["raw_bits"] > 65.0
    assert res["entropy"]["effective_bits"] < 28.0
    assert res["level"] == 0


def test_random_strong_password_scores_very_strong() -> None:
    res = analyze_password("k9#Vm2!xQ7&pL4$zR8@n")
    assert res["level"] == 4
    assert res["label"] == "Very Strong"
    assert res["score"] >= 95
    assert res["entropy"]["effective_bits"] > 100.0
    assert res["patterns"] == []
    assert all(chk["passed"] for chk in res["checks"])


def test_passphrase_model_recognized_with_suffix() -> None:
    res = analyze_password("Amber-Lantern-Prairie-Quartz-Velvet42!")
    assert res["is_passphrase"] is True
    assert res["passphrase_words"] == 5
    assert res["level"] >= 3
    assert res["entropy"]["effective_bits"] > 60.0


def test_crack_times_strictly_decrease_as_attack_rate_rises() -> None:
    res = analyze_password("Amber-Lantern-Prairie-Quartz-Velvet")
    times = res["crack_times"]
    assert len(times) == 5
    for slower, faster in zip(times, times[1:]):
        assert slower["guesses_per_second"] < faster["guesses_per_second"]
        assert slower["log10_seconds_effective"] > faster["log10_seconds_effective"]


def test_math_steps_present_and_numbered() -> None:
    res = analyze_password("Winter@1999!")
    steps = res["math_steps"]
    assert len(steps) == 5
    assert [s["step"] for s in steps] == ["1", "2", "3", "4", "5"]


def test_unicode_password_expands_pool() -> None:
    res = analyze_password("Cafe☕Morning!99")
    assert res["charset"]["unicode"] is True
    assert res["charset"]["pool_size"] > 94
