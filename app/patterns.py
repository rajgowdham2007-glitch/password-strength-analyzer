"""Pattern and weakness detection engine for passwords.

Identifies common passwords, dictionary words, leetspeak substitutions,
keyboard walks, ascending/descending sequences, repeated characters or
chunks, and dates/years. Returns non-overlapping character spans so the
frontend can render an interactive Password X-Ray.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from app.wordlists import COMMON_PASSWORDS, COMMON_WORDS

# Standard QWERTY rows + columns + numpad runs
_KEYBOARD_SEQUENCES: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "`1234567890-=",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik,",
    "9ol.",
    "qazwsx",
    "wsxedc",
    "edcrfv",
    "rfvtgb",
    "tgbyhn",
    "yhnujm",
    "789",
    "456",
    "123",
    "7410",
    "8520",
    "9630",
    "159",
    "357",
    "qweasdzxc",
    "1q2w3e4r5t",
)

_LEET_MAP: dict[str, str] = {
    "@": "a",
    "4": "a",
    "8": "b",
    "3": "e",
    "6": "g",
    "9": "g",
    "1": "i",
    "!": "i",
    "|": "l",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
    "2": "z",
}

_LEET_ALT_MAP: dict[str, str] = {
    **_LEET_MAP,
    "1": "l",
}

# Pattern priority when resolving overlapping spans (higher wins).
_PRIORITY: dict[str, int] = {
    "common_password": 100,
    "keyboard_walk": 80,
    "date_year": 75,
    "repeat": 70,
    "sequence": 65,
    "leetspeak": 55,
    "dictionary_word": 50,
}

_YEAR_RE = re.compile(r"(?<!\d)(19\d{2}|20[0-3]\d)(?!\d)")
_COMPACT_DATE_RE = re.compile(
    r"(?<!\d)((?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19\d{2}|20[0-3]\d)?)(?!\d)"
)
_DMY_DATE_RE = re.compile(
    r"(?<!\d)((?:0[1-9]|[12]\d|3[01])[-/.](?:0[1-9]|1[0-2])[-/.](?:\d{2}|\d{4}))(?!\d)"
)
_REPEAT_CHAR_RE = re.compile(r"(.)\1{2,}")


@dataclass(frozen=True)
class PatternMatch:
    """A single detected weakness span within a password."""

    type: str
    label: str
    token: str
    start: int
    end: int
    severity: str
    description: str
    entropy_penalty: float
    normalized: str | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "type": self.type,
            "label": self.label,
            "token": self.token,
            "start": self.start,
            "end": self.end,
            "severity": self.severity,
            "description": self.description,
            "entropy_penalty": round(self.entropy_penalty, 2),
        }
        if self.normalized is not None:
            data["normalized"] = self.normalized
        return data


def _deleet(text: str, use_alt: bool = False) -> str:
    table = _LEET_ALT_MAP if use_alt else _LEET_MAP
    return "".join(table.get(ch.lower(), ch.lower()) for ch in text)


def _has_leet_substitution(original: str, normalized: str) -> bool:
    for orig_ch, norm_ch in zip(original.lower(), normalized):
        if orig_ch != norm_ch and orig_ch in _LEET_MAP:
            return True
    return False


def _detect_common_passwords(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    lower = password.lower()
    if lower in COMMON_PASSWORDS:
        rank = COMMON_PASSWORDS[lower]
        effective_target = min(max(math.log2(rank), 1.0), 10.0)
        penalty = max(char_entropy * len(password) - effective_target, 0.0)
        matches.append(
            PatternMatch(
                type="common_password",
                label="Top Common Password",
                token=password,
                start=0,
                end=len(password),
                severity="high",
                description=(
                    f"Matches #{rank} in the built-in common passwords list. "
                    "Automated credential-stuffing and dictionary attacks try this almost instantly."
                ),
                entropy_penalty=penalty,
            )
        )
        return matches

    # Check exact leetspeak match of a common password (e.g., P@ssw0rd)
    for use_alt in (False, True):
        norm = _deleet(password, use_alt=use_alt)
        if norm in COMMON_PASSWORDS and _has_leet_substitution(password, norm):
            rank = COMMON_PASSWORDS[norm]
            # Leetspeak adds only a small rule-engine overhead (~4-6 bits)
            effective_target = min(max(math.log2(rank) + 4.5, 4.0), 16.0)
            penalty = max(char_entropy * len(password) - effective_target, 0.0)
            matches.append(
                PatternMatch(
                    type="common_password",
                    label="Leetspeak Common Password",
                    token=password,
                    start=0,
                    end=len(password),
                    severity="high",
                    description=(
                        f"De-obfuscates to common password '{norm}' (#{rank}). "
                        "Modern cracking tools apply character-substitution rules automatically."
                    ),
                    entropy_penalty=penalty,
                    normalized=norm,
                )
            )
            return matches

    # Also detect common password with simple trailing/leading digits or single symbol (e.g. P@ssw0rd123!)
    stripped = re.match(r"^([^a-zA-Z]*?)([a-zA-Z@483691!|0$57+2]{4,})([^a-zA-Z]*?)$", password)
    if stripped:
        core_start = stripped.start(2)
        core_end = stripped.end(2)
        core = stripped.group(2)
        for use_alt in (False, True):
            norm = _deleet(core, use_alt=use_alt)
            if norm in COMMON_PASSWORDS and len(core) >= 5:
                rank = COMMON_PASSWORDS[norm]
                if norm == core.lower():
                    label = "Common Password Base"
                    target = min(max(math.log2(rank), 2.0), 10.0)
                    desc = (
                        f"Built directly on the common password '{norm}' (#{rank}). "
                        "Adding digits or symbols at the end barely slows down rule-based crackers."
                    )
                    match_type = "common_password"
                else:
                    label = "Leetspeak Common Base"
                    target = min(max(math.log2(rank) + 4.0, 5.0), 15.0)
                    desc = (
                        f"Uses a predictable leetspeak variant of '{norm}' (#{rank}) as its core. "
                        "Attackers test '@'→'a', '0'→'o', '3'→'e' rules in seconds."
                    )
                    match_type = "leetspeak"
                penalty = max(char_entropy * len(core) - target, 0.0)
                matches.append(
                    PatternMatch(
                        type=match_type,
                        label=label,
                        token=core,
                        start=core_start,
                        end=core_end,
                        severity="high",
                        description=desc,
                        entropy_penalty=penalty,
                        normalized=norm if norm != core.lower() else None,
                    )
                )
                break

    return matches


def _detect_keyboard_walks(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    lower = password.lower()
    all_runs = list(_KEYBOARD_SEQUENCES) + [s[::-1] for s in _KEYBOARD_SEQUENCES]
    n = len(lower)

    i = 0
    while i < n:
        best_len = 0
        best_seq = ""
        for seq in all_runs:
            # Find longest substring starting at i contained in seq
            max_possible = min(n - i, len(seq))
            for length in range(max_possible, 2, -1):
                chunk = lower[i : i + length]
                if chunk in seq:
                    if length > best_len:
                        best_len = length
                        best_seq = chunk
                    break
        if best_len >= 3:
            span_len = best_len
            is_digits_only = best_seq.isdigit()
            is_monotonic_digits = is_digits_only and all(
                abs(ord(best_seq[k + 1]) - ord(best_seq[k])) == 1
                for k in range(len(best_seq) - 1)
            )
            if not is_digits_only or (span_len >= 4 and not is_monotonic_digits):
                # Keyboard walks keep roughly ~3.5 bits to start + ~0.8 bits per extra key
                keep_bits = 3.5 + 0.8 * (span_len - 3)
                penalty = max(char_entropy * span_len - keep_bits, 1.5)
                matches.append(
                    PatternMatch(
                        type="keyboard_walk",
                        label="Keyboard Walk",
                        token=password[i : i + span_len],
                        start=i,
                        end=i + span_len,
                        severity="high" if span_len >= 4 else "medium",
                        description=(
                            f"Adjacent keyboard keys ('{password[i : i + span_len]}'). "
                            "Cracking suites prioritize spatial keyboard paths over random guesses."
                        ),
                        entropy_penalty=penalty,
                    )
                )
                i += span_len
                continue
        i += 1
    return matches


def _detect_sequences(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    n = len(password)
    if n < 3:
        return matches

    i = 0
    while i < n - 2:
        if not password[i].isalnum():
            i += 1
            continue
        diff = ord(password[i + 1].lower()) - ord(password[i].lower())
        if diff not in (1, -1):
            i += 1
            continue
        j = i + 1
        while (
            j + 1 < n
            and password[j + 1].isalnum()
            and password[j + 1].isdigit() == password[i].isdigit()
            and password[j + 1].isalpha() == password[i].isalpha()
            and (ord(password[j + 1].lower()) - ord(password[j].lower())) == diff
        ):
            j += 1
        length = j - i + 1
        if length >= 3:
            direction = "ascending" if diff == 1 else "descending"
            keep_bits = 3.0 + 0.5 * (length - 3)
            penalty = max(char_entropy * length - keep_bits, 1.5)
            token = password[i : j + 1]
            matches.append(
                PatternMatch(
                    type="sequence",
                    label="Predictable Sequence",
                    token=token,
                    start=i,
                    end=j + 1,
                    severity="high" if length >= 4 else "medium",
                    description=(
                        f"Contains an {direction} sequence ('{token}'). "
                        "Sequential runs dramatically shrink the effective search space."
                    ),
                    entropy_penalty=penalty,
                )
            )
            i = j + 1
        else:
            i += 1
    return matches


def _detect_repeats(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    for m in _REPEAT_CHAR_RE.finditer(password):
        token = m.group(0)
        keep_bits = max(char_entropy * 0.9, 1.5)
        penalty = max(char_entropy * len(token) - keep_bits, 2.0)
        matches.append(
            PatternMatch(
                type="repeat",
                label="Repeated Characters",
                token=token,
                start=m.start(),
                end=m.end(),
                severity="high" if len(token) >= 4 else "medium",
                description=(
                    f"The character '{token[0]}' repeats {len(token)} times consecutively. "
                    "Repeating characters adds minimal unpredictability."
                ),
                entropy_penalty=penalty,
            )
        )

    # Detect repeated multi-character chunks (e.g., "abcabc", "passpass", "121212")
    chunk_re = re.compile(r"(.{2,8})\1+")
    for m in chunk_re.finditer(password):
        chunk = m.group(1)
        token = m.group(0)
        if len(set(chunk)) == 1:
            continue  # already handled by _REPEAT_CHAR_RE
        reps = len(token) // len(chunk)
        keep_bits = char_entropy * len(chunk)
        penalty = max(char_entropy * len(token) - keep_bits - 1.0, 2.0)
        matches.append(
            PatternMatch(
                type="repeat",
                label="Repeated Pattern",
                token=token,
                start=m.start(),
                end=m.end(),
                severity="medium",
                description=(
                    f"The block '{chunk}' repeats {reps} times. "
                    "Duplicating a short pattern yields far less entropy than adding new random characters."
                ),
                entropy_penalty=penalty,
            )
        )
    return matches


def _detect_dates_and_years(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    for m in _DMY_DATE_RE.finditer(password):
        token = m.group(1)
        keep_bits = 11.0  # ~2^11..2^14 realistic human dates
        penalty = max(char_entropy * len(token) - keep_bits, 2.0)
        matches.append(
            PatternMatch(
                type="date_year",
                label="Date Pattern",
                token=token,
                start=m.start(1),
                end=m.end(1),
                severity="high",
                description=(
                    f"Looks like a formatted calendar date ('{token}'). "
                    "Dates cover a tiny fraction of all possible digit combinations."
                ),
                entropy_penalty=penalty,
            )
        )

    for m in _YEAR_RE.finditer(password):
        token = m.group(1)
        # ~140 realistic years ≈ 7.1 bits (even less for recent years)
        year = int(token)
        keep_bits = 5.5 if 2015 <= year <= 2030 else 7.2
        penalty = max(char_entropy * len(token) - keep_bits, 2.0)
        matches.append(
            PatternMatch(
                type="date_year",
                label="Year Pattern",
                token=token,
                start=m.start(1),
                end=m.end(1),
                severity="medium",
                description=(
                    f"Contains a recognizable year ('{token}'). "
                    "Attackers commonly append recent years and birth years to dictionary words."
                ),
                entropy_penalty=penalty,
            )
        )

    for m in _COMPACT_DATE_RE.finditer(password):
        token = m.group(1)
        if len(token) == 8:  # mmddyyyy
            keep_bits = 12.0
            penalty = max(char_entropy * len(token) - keep_bits, 4.0)
            matches.append(
                PatternMatch(
                    type="date_year",
                    label="Compact Date",
                    token=token,
                    start=m.start(1),
                    end=m.end(1),
                    severity="high",
                    description=(
                        f"Looks like a compact calendar date ('{token}'). "
                        "Dates are far more predictable than random digits."
                    ),
                    entropy_penalty=penalty,
                )
            )
    return matches


def _detect_dictionary_words(password: str, char_entropy: float) -> list[PatternMatch]:
    matches: list[PatternMatch] = []
    n = len(password)
    if n < 4:
        return matches

    # Build lowercase + two de-leeted views for substring scanning
    views = (
        ("plain", password.lower()),
        ("leet", _deleet(password, use_alt=False)),
        ("leet_alt", _deleet(password, use_alt=True)),
    )

    for mode, text in views:
        i = 0
        while i < n:
            if not text[i].isalpha():
                i += 1
                continue
            max_len = min(14, n - i)
            found = None
            for length in range(max_len, 3, -1):
                candidate = text[i : i + length]
                if not candidate.isalpha():
                    continue
                if candidate in COMMON_WORDS:
                    # Ensure leetspeak matches actually contain at least one substitution
                    raw_slice = password[i : i + length]
                    if mode == "plain":
                        found = (length, candidate, False)
                        break
                    elif _has_leet_substitution(raw_slice, candidate):
                        # Avoid turning pure digits like "1000" into nonsense
                        alpha_count = sum(ch.isalpha() for ch in raw_slice)
                        if alpha_count >= max(2, length - 3):
                            found = (length, candidate, True)
                            break
            if found:
                length, word, is_leet = found
                raw_slice = password[i : i + length]
                # A common dictionary word contributes ~10 bits (top few thousand) + ~3 bits if leetspeak
                base_bits = 9.0 + (2.5 if length >= 7 else 0.0) + (3.5 if is_leet else 0.0)
                penalty = max(char_entropy * length - base_bits, 1.5)
                if is_leet:
                    matches.append(
                        PatternMatch(
                            type="leetspeak",
                            label="Leetspeak Word",
                            token=raw_slice,
                            start=i,
                            end=i + length,
                            severity="medium",
                            description=(
                                f"'{raw_slice}' substitutes characters inside the dictionary word '{word}'. "
                                "Rule-based attackers reverse leetspeak automatically."
                            ),
                            entropy_penalty=penalty,
                            normalized=word,
                        )
                    )
                else:
                    matches.append(
                        PatternMatch(
                            type="dictionary_word",
                            label="Dictionary Word",
                            token=raw_slice,
                            start=i,
                            end=i + length,
                            severity="medium" if length >= 5 else "low",
                            description=(
                                f"Contains the common word '{word}'. "
                                "Single words are easy to guess with wordlists unless combined randomly in a long passphrase."
                            ),
                            entropy_penalty=penalty,
                        )
                    )
                i += length
            else:
                i += 1
    return matches


def detect_patterns(password: str, char_entropy: float) -> list[PatternMatch]:
    """Run all detectors and return cleanly resolved non-overlapping spans."""
    if not password:
        return []

    candidates: list[PatternMatch] = []
    candidates.extend(_detect_common_passwords(password, char_entropy))
    candidates.extend(_detect_keyboard_walks(password, char_entropy))
    candidates.extend(_detect_dates_and_years(password, char_entropy))
    candidates.extend(_detect_repeats(password, char_entropy))
    candidates.extend(_detect_sequences(password, char_entropy))
    candidates.extend(_detect_dictionary_words(password, char_entropy))

    # Prefer higher priority, then longer span, then earlier index.
    candidates.sort(
        key=lambda m: (_PRIORITY.get(m.type, 0), m.end - m.start, -m.start),
        reverse=True,
    )

    selected: list[PatternMatch] = []
    occupied = [False] * len(password)
    for match in candidates:
        if any(occupied[pos] for pos in range(match.start, match.end)):
            continue
        selected.append(match)
        for pos in range(match.start, match.end):
            occupied[pos] = True

    selected.sort(key=lambda m: m.start)
    return selected
