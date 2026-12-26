"""Combines entropy, pattern checks and zxcvbn into one report."""

import math

from zxcvbn import zxcvbn

from . import patterns, policy, rarity
from .characters import character_groups, pool_size
from .recommendations import build_recommendations
from .wordlist import word_ranks

LABELS = ("Very weak", "Weak", "Fair", "Good", "Strong")


def pool_entropy_bits(password: str) -> float:
    """length x log2(pool). Only accurate if every character was chosen at random."""
    pool = pool_size(password)
    return len(password) * math.log2(pool) if pool else 0.0


def explain_zxcvbn(result: dict) -> dict:
    """How zxcvbn reached its score: the pieces it saw and the total number of guesses."""
    return {
        "guesses_log10": round(math.log10(max(1, int(result["guesses"]))), 2),
        # Each piece also holds the matching text, so only safe fields are copied.
        "pieces": [{"kind": m["pattern"], "start": m["i"], "end": m["j"] + 1,
                    "guesses_log10": round(math.log10(max(1, int(m["guesses"]))), 2)}
                   for m in result["sequence"]],
    }


def analyze(password: str) -> dict:
    if not password:
        raise ValueError("Password is empty")

    result = zxcvbn(password)
    findings = patterns.find_all(password)
    score = result["score"]
    in_wordlist = patterns.lower_same_length(password) in word_ranks()

    # Only numbers and fixed messages are returned. zxcvbn's own result holds the
    # password in several places, so it must never be passed on whole.
    return {
        "length": len(password),
        "groups": character_groups(password),
        "pool_size": pool_size(password),
        "pool_entropy_bits": round(pool_entropy_bits(password), 1),
        "guess_entropy_bits": round(math.log2(max(1, int(result["guesses"]))), 1),
        # False when zxcvbn recognised nothing and treated the whole password as random.
        "zxcvbn_found_pattern": any(m["pattern"] != "bruteforce" for m in result["sequence"]),
        "zxcvbn": explain_zxcvbn(result),
        "fortify": rarity.rate(password),
        "score": score,
        "label": LABELS[score],
        "in_wordlist": in_wordlist,
        "findings": [f.to_dict() for f in findings],
        "policies": policy.compare(password),
        "recommendations": build_recommendations(password, findings, score),
    }
