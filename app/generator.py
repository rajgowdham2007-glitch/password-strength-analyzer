"""Cryptographically secure password and Diceware-style passphrase generator.

Uses Python's `secrets` module (backed by the OS CSPRNG) — never `random`.
"""

from __future__ import annotations

import math
import secrets
import string
from typing import Any

from app.analyzer import analyze_password
from app.wordlists import PASSPHRASE_WORDS

_AMBIGUOUS_CHARS = frozenset("0Ol1I|`'\"")
_DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?"


def _secure_shuffle(items: list[str]) -> None:
    """In-place Fisher–Yates shuffle using CSPRNG (`secrets.randbelow`)."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(
    length: int = 20,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict[str, Any]:
    """Generate a CSPRNG random password meeting the requested character rules."""
    length = max(8, min(64, int(length)))

    pools: list[str] = []
    if include_lowercase:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in _AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
    if include_uppercase:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in _AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
    if include_digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in _AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
    if include_symbols:
        chars = _DEFAULT_SYMBOLS
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in _AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)

    if not pools:
        raise ValueError("At least one character set must be selected.")

    combined = "".join(pools)
    # Guarantee at least one character from each enabled pool
    chars_out = [secrets.choice(pool) for pool in pools[:length]]
    while len(chars_out) < length:
        chars_out.append(secrets.choice(combined))
    _secure_shuffle(chars_out)

    password = "".join(chars_out)
    exact_gen_entropy = round(length * math.log2(len(combined)), 2)

    return {
        "value": password,
        "mode": "password",
        "generator_entropy_bits": exact_gen_entropy,
        "pool_size": len(combined),
        "analysis": analyze_password(password),
    }


def generate_passphrase(
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = False,
    include_symbol: bool = False,
) -> dict[str, Any]:
    """Generate a Diceware-style memorable passphrase using `secrets.choice`."""
    word_count = max(3, min(8, int(word_count)))
    allowed_separators = {"-", "_", ".", " ", "/"}
    sep = separator if separator in allowed_separators else "-"

    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]

    entropy = word_count * math.log2(len(PASSPHRASE_WORDS))

    suffix = ""
    if include_number:
        # Pick 2-digit number (10-99) for clean readability -> ~6.49 bits
        num = secrets.randbelow(90) + 10
        suffix += str(num)
        entropy += math.log2(90)
    if include_symbol:
        sym = secrets.choice("!@#$%&*?+=")
        suffix += sym
        entropy += math.log2(10)

    if suffix:
        # Attach suffix to one randomly chosen word (or final word for clean UX)
        words[-1] = words[-1] + suffix

    phrase = sep.join(words)

    return {
        "value": phrase,
        "mode": "passphrase",
        "wordlist_size": len(PASSPHRASE_WORDS),
        "bits_per_word": round(math.log2(len(PASSPHRASE_WORDS)), 2),
        "generator_entropy_bits": round(entropy, 2),
        "analysis": analyze_password(phrase),
    }
