"""Unit tests for the CSPRNG password and passphrase generator."""

from __future__ import annotations

import math
import string

import pytest

from app.generator import _AMBIGUOUS_CHARS, generate_passphrase, generate_password
from app.wordlists import PASSPHRASE_WORDS


def test_password_generator_respects_length_and_classes() -> None:
    res = generate_password(
        length=24,
        include_uppercase=True,
        include_lowercase=True,
        include_digits=True,
        include_symbols=True,
    )
    pwd = res["value"]
    assert len(pwd) == 24
    assert any(c in string.ascii_uppercase for c in pwd)
    assert any(c in string.ascii_lowercase for c in pwd)
    assert any(c in string.digits for c in pwd)
    assert any(c not in string.ascii_letters + string.digits for c in pwd)
    assert res["generator_entropy_bits"] > 120.0


def test_password_generator_excludes_ambiguous_chars() -> None:
    for _ in range(10):
        res = generate_password(length=32, exclude_ambiguous=True)
        assert not any(ch in _AMBIGUOUS_CHARS for ch in res["value"])


def test_password_generator_clamps_bounds() -> None:
    assert len(generate_password(length=2)["value"]) == 8
    assert len(generate_password(length=200)["value"]) == 64


def test_password_generator_requires_at_least_one_class() -> None:
    with pytest.raises(ValueError):
        generate_password(
            include_uppercase=False,
            include_lowercase=False,
            include_digits=False,
            include_symbols=False,
        )


def test_passphrase_generator_word_count_and_exact_entropy() -> None:
    res = generate_passphrase(
        word_count=5,
        separator="-",
        capitalize=True,
        include_number=False,
        include_symbol=False,
    )
    words = res["value"].split("-")
    assert len(words) == 5
    assert all(w[0].isupper() for w in words)
    expected = round(5 * math.log2(len(PASSPHRASE_WORDS)), 2)
    assert res["generator_entropy_bits"] == expected
    assert res["wordlist_size"] == len(PASSPHRASE_WORDS)


def test_passphrase_generator_with_number_and_symbol() -> None:
    res = generate_passphrase(
        word_count=4,
        separator="_",
        capitalize=False,
        include_number=True,
        include_symbol=True,
    )
    phrase = res["value"]
    assert len(phrase.split("_")) == 4
    assert any(c.isdigit() for c in phrase)
    assert any(c in "!@#$%&*?+=" for c in phrase)
    assert res["analysis"]["is_passphrase"] is True
    assert res["analysis"]["passphrase_words"] == 4
