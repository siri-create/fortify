"""Checks a password against old-style complexity rules and against NIST's rules.

NIST rules: SP 800-63B-4, for a password used without a second factor.
https://pages.nist.gov/800-63-4/sp800-63b/authenticators
"""

from .characters import character_groups
from .wordlist import word_ranks

OLD_MIN_LENGTH = 8
NIST_MIN_LENGTH = 15


def _policy(name: str, rules: list[tuple[str, bool]]) -> dict:
    return {
        "name": name,
        "accepted": all(passed for _, passed in rules),
        "rules": [{"text": text, "passed": passed} for text, passed in rules],
    }


def compare(password: str) -> list[dict]:
    used = character_groups(password)
    old = _policy("Old complexity rules", [
        (f"At least {OLD_MIN_LENGTH} characters", len(password) >= OLD_MIN_LENGTH),
        ("Has a capital letter", used["uppercase"]),
        ("Has a small letter", used["lowercase"]),
        ("Has a digit", used["digits"]),
        ("Has a symbol", used["symbols"]),
    ])
    # NIST compares the whole password with the list, not the words inside it, and
    # forbids rules about character types.
    nist = _policy("Current NIST rules", [
        (f"At least {NIST_MIN_LENGTH} characters", len(password) >= NIST_MIN_LENGTH),
        ("Not on the common password list", password.lower() not in word_ranks()),
    ])
    return [old, nist]
