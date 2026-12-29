"""Core password strength analysis engine.

Computes:
- Naive character-pool entropy: E_raw = L * log2(R)
- Pattern-adjusted effective entropy (with passphrase awareness)
- Keyspace size & scientific formatting
- Multi-scenario crack-time estimates (effective vs raw)
- Step-by-step mathematical breakdown for the Cybersecurity Demo Lab
- NIST SP 800-63B inspired policy checks & actionable feedback
"""

from __future__ import annotations

import math
import re
from typing import Any

from app.patterns import PatternMatch, detect_patterns

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"[0-9]")
_SYMBOL_RE = re.compile(r"""[!@#$%^&*()\-_=+\[\]{};:'",.<>?/\\|`~]""")
_SPACE_RE = re.compile(r" ")

# Attack scenarios ordered from slowest (online) to fastest (offline cluster)
ATTACK_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "id": "online_throttled",
        "name": "Online (Rate-Limited)",
        "category": "Online",
        "description": "Web login protected by rate limiting, lockouts, or CAPTCHA.",
        "guesses_per_second": 10.0,
    },
    {
        "id": "online_unthrottled",
        "name": "Online (Unthrottled)",
        "category": "Online",
        "description": "Distributed login attack against an endpoint without rate limiting.",
        "guesses_per_second": 1_000.0,
    },
    {
        "id": "offline_slow_hash",
        "name": "Offline (Argon2id / bcrypt)",
        "category": "Offline",
        "description": "Database breach using modern memory-hard or cost-hardened hashing.",
        "guesses_per_second": 10_000.0,
    },
    {
        "id": "offline_fast_hash",
        "name": "Offline (SHA-256 / NTLM)",
        "category": "Offline",
        "description": "Leaked fast hashes attacked with a multi-GPU Hashcat rig.",
        "guesses_per_second": 100_000_000_000.0,  # 10^11 / sec
    },
    {
        "id": "massive_cluster",
        "name": "Nation-State / ASIC Cluster",
        "category": "Offline",
        "description": "Dedicated hardware cluster cracking unsalted fast hashes.",
        "guesses_per_second": 10_000_000_000_000.0,  # 10^13 / sec
    },
)

HASH_ALGORITHMS_REFERENCE: tuple[dict[str, Any], ...] = (
    {
        "name": "MD5",
        "era": "1992 (Broken)",
        "status": "Unsafe",
        "approx_gpu_rate": "100B+ / sec",
        "guesses_per_second": 120_000_000_000.0,
        "memory_hard": False,
        "note": "Extremely fast and collision-broken. Never use for passwords.",
    },
    {
        "name": "SHA-256",
        "era": "2001 (Fast Hash)",
        "status": "Weak for Passwords",
        "approx_gpu_rate": "25B / sec",
        "guesses_per_second": 25_000_000_000.0,
        "memory_hard": False,
        "note": "Designed for file integrity and TLS, not slow password verification.",
    },
    {
        "name": "PBKDF2-HMAC-SHA256",
        "era": "2000 (Key Stretching)",
        "status": "Acceptable",
        "approx_gpu_rate": "100K–1M / sec",
        "guesses_per_second": 500_000.0,
        "memory_hard": False,
        "note": "Needs high iteration counts (e.g., 600,000+) and unique random salts.",
    },
    {
        "name": "bcrypt",
        "era": "1999 (Adaptive)",
        "status": "Recommended",
        "approx_gpu_rate": "10K–100K / sec",
        "guesses_per_second": 25_000.0,
        "memory_hard": False,
        "note": "Time-tested adaptive cost factor. Watch the 72-byte input length limit.",
    },
    {
        "name": "Argon2id",
        "era": "2015 (PHC Winner)",
        "status": "Best Practice",
        "approx_gpu_rate": "1K–10K / sec",
        "guesses_per_second": 5_000.0,
        "memory_hard": True,
        "note": "Memory-hard and GPU/ASIC resistant. OWASP's top recommendation.",
    },
)

_LEVEL_LABELS: tuple[str, ...] = (
    "Very Weak",
    "Weak",
    "Fair",
    "Strong",
    "Very Strong",
)

_LEVEL_VERDICTS: tuple[str, ...] = (
    "Compromised almost immediately in an automated attack.",
    "Vulnerable to dictionary rules and fast offline cracking.",
    "Reasonable for low-risk accounts, but improvable with length or randomness.",
    "Solid resistance against modern cracking rigs and automated rules.",
    "Exceptional cryptographic strength — impractical to brute-force.",
)


def _format_duration_from_log10(log10_seconds: float) -> str:
    """Format duration cleanly even for astronomical values like 10^40 years."""
    if log10_seconds < -3:
        return "Instant (< 1 ms)"
    if log10_seconds < 0:
        ms = (10 ** log10_seconds) * 1000
        return f"{ms:.0f} ms"

    if log10_seconds < 12:
        seconds = 10 ** log10_seconds
        if seconds < 60:
            return f"{seconds:.1f} sec" if seconds < 10 else f"{seconds:.0f} sec"
        minutes = seconds / 60
        if minutes < 60:
            return f"{minutes:.1f} min" if minutes < 10 else f"{minutes:.0f} min"
        hours = minutes / 60
        if hours < 24:
            return f"{hours:.1f} hrs" if hours < 10 else f"{hours:.0f} hrs"
        days = hours / 24
        if days < 365.25:
            return f"{days:.1f} days" if days < 10 else f"{days:.0f} days"
        years = days / 365.25
        if years < 1_000:
            return f"{years:.1f} years" if years < 10 else f"{years:,.0f} years"
        if years < 1_000_000:
            return f"{years / 1_000:,.1f}K years"
        if years < 1_000_000_000:
            return f"{years / 1_000_000:,.1f}M years"
        return f"{years / 1_000_000_000:,.1f}B years"

    # Astronomical durations: convert log10(seconds) to log10(years)
    log10_years = log10_seconds - math.log10(365.25 * 86400)
    if log10_years < 9:
        years = 10 ** log10_years
        if years < 1_000_000:
            return f"{years:,.0f} years"
        return f"{years / 1_000_000:,.1f}M years"
    if log10_years < 12:
        years = 10 ** log10_years
        return f"{years / 1_000_000_000:,.1f}B years"

    exponent = int(math.floor(log10_years))
    mantissa = 10 ** (log10_years - exponent)
    if exponent > 15:
        return f"~10^{exponent} years"
    return f"{mantissa:.1f} × 10^{exponent} years"


def _format_keyspace(entropy_bits: float) -> tuple[str, float]:
    log10_val = entropy_bits * math.log10(2.0)
    if entropy_bits <= 0:
        return "1", 0.0
    if log10_val < 6:
        return f"{int(round(2 ** entropy_bits)):,}", round(log10_val, 2)
    exponent = int(math.floor(log10_val))
    mantissa = 10 ** (log10_val - exponent)
    if exponent >= 120:
        return f"~10^{exponent}", round(log10_val, 2)
    return f"{mantissa:.2f} × 10^{exponent}", round(log10_val, 2)


def _scale_analogy(log10_seconds_fast_hash: float) -> str:
    log10_years = log10_seconds_fast_hash - math.log10(365.25 * 86400)
    if log10_seconds_fast_hash < -1:
        return "Faster than a human blink."
    if log10_seconds_fast_hash < 2:
        return "Cracked before you finish reading this sentence."
    if log10_seconds_fast_hash < 3.6:
        return "Roughly the time to grab a cup of coffee."
    if log10_seconds_fast_hash < 5.5:
        return "About a workday to a couple of days of GPU time."
    if log10_years < 0:
        return "Weeks to months of dedicated cracking hardware."
    if log10_years < 2:
        return "Comparable to a human lifetime."
    if log10_years < 6:
        return "Longer than recorded human history."
    if log10_years < 10.14:
        return "Millions to billions of years — geological timescale."
    return "Longer than the age of the universe (~13.8 billion years)."


def _is_multiword_passphrase(password: str) -> tuple[bool, int, float]:
    """Detect genuine multi-word passphrases (e.g. 'amber-canvas-horizon-velvet').

    Returns (is_passphrase, unique_word_count, estimated_entropy_bits).
    """
    # Split on common separators: spaces, hyphens, underscores, dots
    parts = [p for p in re.split(r"[\s\-_.]+", password.strip()) if p]
    if len(parts) < 3:
        return False, 0, 0.0

    # Strip leading/trailing digits & symbols (e.g., "Yarrow42!" -> "Yarrow")
    alpha_words = []
    for p in parts:
        cleaned = re.sub(r"^[^A-Za-z]+|[^A-Za-z]+$", "", p)
        if cleaned.isalpha() and len(cleaned) >= 3:
            alpha_words.append(cleaned)
    if len(alpha_words) < 3:
        return False, 0, 0.0

    unique_words = {w.lower() for w in alpha_words}
    if len(unique_words) < 3:
        return False, len(unique_words), 0.0

    # Conservative passphrase word entropy: ~11.2 bits per distinct word for
    # 3 words, ~12.92 bits (EFF long wordlist 7776) when 4+ words are combined.
    bits_per_word = 12.92 if len(unique_words) >= 4 else 11.2
    estimate = len(unique_words) * bits_per_word

    # Add modest bonus for attached digits/symbols or extra non-word tokens
    extra_tokens = len(parts) - len(alpha_words)
    if extra_tokens > 0:
        estimate += min(extra_tokens * 5.0, 12.0)
    if any(ch.isdigit() for ch in password):
        estimate += 3.3
    if any(ch in "!@#$%^&*+=?" for ch in password):
        estimate += 3.8

    # Distinct separators bonus if multiple words are separated cleanly
    if len(unique_words) >= 4:
        seps = set(re.findall(r"[\s\-_.]", password))
        if len(seps) > 1:
            estimate += 2.0

    return True, len(unique_words), estimate


def _level_from_entropy(entropy_bits: float) -> int:
    if entropy_bits < 28:
        return 0
    if entropy_bits < 45:
        return 1
    if entropy_bits < 60:
        return 2
    if entropy_bits < 80:
        return 3
    return 4


def _score_from_entropy(entropy_bits: float) -> int:
    """Map effective entropy smoothly onto a 0–100 score."""
    if entropy_bits <= 0:
        return 0
    if entropy_bits < 28:
        return int(round((entropy_bits / 28.0) * 24))
    if entropy_bits < 45:
        return int(round(25 + ((entropy_bits - 28.0) / 17.0) * 22))
    if entropy_bits < 60:
        return int(round(48 + ((entropy_bits - 45.0) / 15.0) * 21))
    if entropy_bits < 80:
        return int(round(70 + ((entropy_bits - 60.0) / 20.0) * 18))
    return int(min(100, round(89 + min(entropy_bits - 80.0, 48.0) / 48.0 * 11)))


def _build_crack_times(effective_entropy: float, raw_entropy: float) -> list[dict[str, Any]]:
    # Average brute-force crack takes 50% of the keyspace => subtract 1 bit
    avg_eff_bits = max(effective_entropy - 1.0, 0.0)
    avg_raw_bits = max(raw_entropy - 1.0, 0.0)
    log10_2 = math.log10(2.0)

    results: list[dict[str, Any]] = []
    for scenario in ATTACK_SCENARIOS:
        gps = scenario["guesses_per_second"]
        log10_gps = math.log10(gps)
        log10_eff_sec = avg_eff_bits * log10_2 - log10_gps
        log10_raw_sec = avg_raw_bits * log10_2 - log10_gps
        results.append(
            {
                "id": scenario["id"],
                "name": scenario["name"],
                "category": scenario["category"],
                "description": scenario["description"],
                "guesses_per_second": gps,
                "log10_seconds_effective": round(log10_eff_sec, 3),
                "log10_seconds_raw": round(log10_raw_sec, 3),
                "display_effective": _format_duration_from_log10(log10_eff_sec),
                "display_raw": _format_duration_from_log10(log10_raw_sec),
                "seconds_effective_capped": round(min(10 ** min(log10_eff_sec, 18), 1e18), 4),
            }
        )
    return results


def _build_checks(
    password: str,
    charset: dict[str, bool],
    patterns: list[PatternMatch],
    is_passphrase: bool,
) -> list[dict[str, Any]]:
    length = len(password)
    has_common = any(p.type == "common_password" for p in patterns)
    has_walk_or_seq = any(p.type in ("keyboard_walk", "sequence") for p in patterns)
    has_date = any(p.type == "date_year" for p in patterns)
    has_repeat = any(p.type == "repeat" for p in patterns)
    class_count = sum(
        1 for key in ("lowercase", "uppercase", "digits", "symbols") if charset[key]
    )

    return [
        {
            "id": "min_length",
            "label": "At least 8 characters",
            "passed": length >= 8,
            "detail": f"{length} characters entered (NIST SP 800-63B minimum is 8).",
        },
        {
            "id": "recommended_length",
            "label": "12+ characters recommended",
            "passed": length >= 12,
            "detail": (
                "Strong length foundation."
                if length >= 12
                else f"Add {12 - length} more character(s) to reach 12."
            ),
        },
        {
            "id": "diversity",
            "label": "Character diversity (or passphrase)",
            "passed": class_count >= 3 or (is_passphrase and length >= 16),
            "detail": (
                "Passphrase length compensates for simpler characters."
                if is_passphrase and class_count < 3
                else f"{class_count} of 4 standard character classes used."
            ),
        },
        {
            "id": "no_common",
            "label": "Not a common password",
            "passed": not has_common,
            "detail": (
                "Matched a well-known breached/common password."
                if has_common
                else "No match in the offline common passwords list."
            ),
        },
        {
            "id": "no_patterns",
            "label": "No keyboard walks or sequences",
            "passed": not has_walk_or_seq,
            "detail": (
                "Contains a predictable keyboard or sequential run."
                if has_walk_or_seq
                else "No spatial or ascending/descending sequences found."
            ),
        },
        {
            "id": "no_dates_repeats",
            "label": "No dates, years, or repeats",
            "passed": not (has_date or has_repeat),
            "detail": (
                "Contains predictable year/date or repeated characters."
                if (has_date or has_repeat)
                else "No date stamps or repeated character runs detected."
            ),
        },
    ]


def _build_feedback(
    password: str,
    charset: dict[str, bool],
    patterns: list[PatternMatch],
    effective_entropy: float,
    is_passphrase: bool,
) -> list[str]:
    tips: list[str] = []
    if any(p.type == "common_password" for p in patterns):
        tips.append("Replace this immediately — it is a top target in credential-stuffing lists.")
    if any(p.type == "leetspeak" for p in patterns):
        tips.append(
            "Avoid simple leetspeak like '@' for 'a' or '0' for 'o'; cracking rules reverse them automatically."
        )
    if any(p.type == "keyboard_walk" for p in patterns):
        tips.append("Remove adjacent keyboard runs (like 'qwerty' or 'asdf').")
    if any(p.type == "sequence" for p in patterns):
        tips.append("Break up ascending or descending sequences (like '1234' or 'abcd').")
    if any(p.type == "date_year" for p in patterns):
        tips.append("Drop calendar dates and recent years — attackers append them by default.")
    if any(p.type == "repeat" for p in patterns):
        tips.append("Avoid repeating characters or duplicating short chunks.")

    if len(password) < 12:
        tips.append(
            f"Length is your biggest multiplier: extend from {len(password)} to at least 14–16 characters."
        )
    if not is_passphrase and len(password) < 16:
        missing = []
        if not charset["uppercase"]:
            missing.append("uppercase letters")
        if not charset["lowercase"]:
            missing.append("lowercase letters")
        if not charset["digits"]:
            missing.append("digits")
        if not charset["symbols"]:
            missing.append("symbols")
        if missing:
            tips.append(f"Mix in {', '.join(missing)} to widen the character pool.")

    if any(p.type == "dictionary_word" for p in patterns) and not is_passphrase:
        tips.append(
            "Combine 4+ unrelated words (e.g., 'cobalt-lantern-prairie-prism') instead of modifying a single word."
        )

    if effective_entropy >= 80 and not tips:
        tips.append(
            "Strong password! Store it in a password manager and avoid reusing it across sites."
        )
    elif not tips:
        tips.append("Consider adding a few more random characters or an extra word for extra margin.")

    return tips[:5]


def analyze_password(password: str) -> dict[str, Any]:
    """Perform a full security and mathematical analysis on a password string."""
    length = len(password)
    if length == 0:
        return {
            "empty": True,
            "length": 0,
            "unique_chars": 0,
            "score": 0,
            "level": 0,
            "label": "Enter a password",
            "verdict": "Type or select a sample password to inspect its strength and math.",
            "is_passphrase": False,
            "passphrase_words": 0,
            "charset": {
                "lowercase": False,
                "uppercase": False,
                "digits": False,
                "symbols": False,
                "space": False,
                "unicode": False,
                "pool_size": 0,
                "breakdown": [],
            },
            "entropy": {
                "raw_bits": 0.0,
                "effective_bits": 0.0,
                "pattern_penalty_bits": 0.0,
                "repeat_penalty_bits": 0.0,
                "char_entropy_bits": 0.0,
                "gap_bits": 0.0,
            },
            "keyspace": {
                "raw_display": "0",
                "raw_log10": 0.0,
                "effective_display": "0",
                "effective_log10": 0.0,
            },
            "crack_times": _build_crack_times(0.0, 0.0),
            "default_crack_time": "—",
            "scale_analogy": "",
            "patterns": [],
            "checks": [],
            "feedback": [],
            "math_steps": [],
        }

    has_lower = bool(_LOWER_RE.search(password))
    has_upper = bool(_UPPER_RE.search(password))
    has_digit = bool(_DIGIT_RE.search(password))
    has_symbol = bool(_SYMBOL_RE.search(password))
    has_space = bool(_SPACE_RE.search(password))
    has_unicode = any(ord(ch) > 127 for ch in password)

    breakdown: list[dict[str, Any]] = []
    pool_size = 0
    if has_lower:
        pool_size += 26
        breakdown.append({"name": "Lowercase (a–z)", "size": 26})
    if has_upper:
        pool_size += 26
        breakdown.append({"name": "Uppercase (A–Z)", "size": 26})
    if has_digit:
        pool_size += 10
        breakdown.append({"name": "Digits (0–9)", "size": 10})
    if has_symbol:
        pool_size += 32
        breakdown.append({"name": "Symbols (!@#…)", "size": 32})
    if has_space:
        pool_size += 1
        breakdown.append({"name": "Space", "size": 1})
    if has_unicode:
        pool_size += 64
        breakdown.append({"name": "Unicode", "size": 64})
    if pool_size == 0:
        pool_size = 1

    char_entropy = math.log2(pool_size)
    raw_entropy = length * char_entropy

    charset = {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digit,
        "symbols": has_symbol,
        "space": has_space,
        "unicode": has_unicode,
        "pool_size": pool_size,
        "breakdown": breakdown,
    }

    patterns = detect_patterns(password, char_entropy)
    is_passphrase, passphrase_word_count, passphrase_entropy = _is_multiword_passphrase(password)

    raw_pattern_penalty = sum(p.entropy_penalty for p in patterns)

    # Low unique-character diversity penalty (e.g. "a1!a1!a1!" or "ababab")
    unique_chars = len(set(password))
    unique_ratio = unique_chars / length
    repeat_penalty = 0.0
    if length >= 6 and unique_ratio < 0.55:
        repeat_penalty = (0.55 - unique_ratio) * raw_entropy * 0.45

    if is_passphrase and not any(p.type == "common_password" for p in patterns):
        # For true multi-word passphrases, ignore single dictionary word penalties
        # and only apply non-word structural penalties (repeats/sequences/years).
        non_word_penalty = sum(
            p.entropy_penalty for p in patterns if p.type != "dictionary_word"
        )
        effective_entropy = max(min(passphrase_entropy, raw_entropy) - non_word_penalty, 4.0)
        pattern_penalty_applied = max(raw_entropy - effective_entropy, 0.0)
        repeat_penalty = 0.0
        # Keep non-word patterns visible in X-Ray; still show dictionary words as info?
        # Filter out low-severity dictionary word penalties on true passphrases so users aren't confused.
        patterns = [p for p in patterns if p.type != "dictionary_word"]
    else:
        effective_entropy = max(raw_entropy - raw_pattern_penalty - repeat_penalty, 1.0)
        # Hard cap for exact top-list common passwords
        if any(p.type == "common_password" and p.start == 0 and p.end == length for p in patterns):
            max_cap = 16.0 if any(p.normalized for p in patterns) else 10.0
            effective_entropy = min(effective_entropy, max_cap)
        pattern_penalty_applied = raw_pattern_penalty

    effective_entropy = round(effective_entropy, 2)
    raw_entropy = round(raw_entropy, 2)
    pattern_penalty_applied = round(pattern_penalty_applied, 2)
    repeat_penalty = round(repeat_penalty, 2)
    gap_bits = round(max(raw_entropy - effective_entropy, 0.0), 2)

    level = _level_from_entropy(effective_entropy)
    score = _score_from_entropy(effective_entropy)
    crack_times = _build_crack_times(effective_entropy, raw_entropy)
    fast_hash_scenario = next(s for s in crack_times if s["id"] == "offline_fast_hash")

    raw_ks_display, raw_ks_log10 = _format_keyspace(raw_entropy)
    eff_ks_display, eff_ks_log10 = _format_keyspace(effective_entropy)

    # Step-by-step live math trace for the educational Math Lab
    math_steps: list[dict[str, str]] = [
        {
            "step": "1",
            "title": "Measure Character Pool (R)",
            "formula": "R = " + " + ".join(str(b["size"]) for b in breakdown),
            "result": f"{pool_size} possible symbols",
            "explanation": "Sum of every character class detected in the password.",
        },
        {
            "step": "2",
            "title": "Bits per Character",
            "formula": f"log₂({pool_size})",
            "result": f"{char_entropy:.2f} bits / char",
            "explanation": "Theoretical information gained per completely random character.",
        },
        {
            "step": "3",
            "title": "Raw Pool Entropy (Naive)",
            "formula": f"E_raw = {length} × {char_entropy:.2f}",
            "result": f"{raw_entropy:.2f} bits",
            "explanation": "Assumes every character was chosen independently at random.",
        },
    ]

    if is_passphrase and passphrase_word_count >= 3:
        math_steps.append(
            {
                "step": "4",
                "title": "Passphrase Word-Entropy Model",
                "formula": f"{passphrase_word_count} distinct words ≈ {passphrase_entropy:.1f} bits",
                "result": f"{effective_entropy:.2f} bits",
                "explanation": (
                    "Multi-word passphrases are evaluated by word-list combinations "
                    "(like Diceware / xkcd #936), not as naive random characters."
                ),
            }
        )
    else:
        penalty_total = round(pattern_penalty_applied + repeat_penalty, 2)
        math_steps.append(
            {
                "step": "4",
                "title": "Subtract Pattern Penalties",
                "formula": f"E_eff = {raw_entropy:.2f} − {penalty_total:.2f}",
                "result": f"{effective_entropy:.2f} bits",
                "explanation": (
                    "Accounts for common passwords, words, leetspeak, walks, sequences, dates, and repeats."
                    if penalty_total > 0
                    else "No predictable patterns detected — effective strength matches raw entropy."
                ),
            }
        )

    math_steps.append(
        {
            "step": "5",
            "title": "Average Guesses to Crack (50% Keyspace)",
            "formula": f"K / 2 = 2^({effective_entropy:.2f} − 1)",
            "result": f"{eff_ks_display} total keyspace",
            "explanation": "Divide by an attacker's guesses/sec to obtain median time to crack.",
        }
    )

    return {
        "empty": False,
        "length": length,
        "unique_chars": unique_chars,
        "score": score,
        "level": level,
        "label": _LEVEL_LABELS[level],
        "verdict": _LEVEL_VERDICTS[level],
        "is_passphrase": is_passphrase,
        "passphrase_words": passphrase_word_count,
        "charset": charset,
        "entropy": {
            "raw_bits": raw_entropy,
            "effective_bits": effective_entropy,
            "pattern_penalty_bits": pattern_penalty_applied,
            "repeat_penalty_bits": repeat_penalty,
            "char_entropy_bits": round(char_entropy, 2),
            "gap_bits": gap_bits,
        },
        "keyspace": {
            "raw_display": raw_ks_display,
            "raw_log10": raw_ks_log10,
            "effective_display": eff_ks_display,
            "effective_log10": eff_ks_log10,
        },
        "crack_times": crack_times,
        "default_crack_time": fast_hash_scenario["display_effective"],
        "scale_analogy": _scale_analogy(fast_hash_scenario["log10_seconds_effective"]),
        "patterns": [p.to_dict() for p in patterns],
        "checks": _build_checks(password, charset, patterns, is_passphrase),
        "feedback": _build_feedback(password, charset, patterns, effective_entropy, is_passphrase),
        "math_steps": math_steps,
    }
