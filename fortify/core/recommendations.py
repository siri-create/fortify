"""Turns findings into specific advice, most important first."""

from .policy import NIST_MIN_LENGTH

SHORT_LENGTH = 8

ADVICE = {
    "dictionary": "Remove the common word. Attackers try lists of these first.",
    "leetspeak": "Swapping letters for symbols, such as @ or 4 for a, adds very little. "
                 "Cracking tools undo it automatically.",
    "keyboard": "Avoid runs of neighbouring keys. They look random but are common in attack lists.",
    "sequence": "Avoid sequences such as abcd or 1234.",
    "repeat": "Avoid repeated characters or chunks. They add length but few extra guesses.",
    "date": "Remove the date or year. There are few of them, and yours may be public.",
}


def build_recommendations(password: str, findings: list, score: int) -> list[str]:
    advice = []
    whole_match = any(f.kind == "dictionary" and f.start == 0 and f.end == len(password)
                      for f in findings)
    if whole_match:
        advice.append("Do not use this password. It is on the common password list, "
                      "so it would be guessed almost immediately.")

    if len(password) < SHORT_LENGTH:
        advice.append(f"Make it much longer. {len(password)} characters is short enough "
                      "to try every combination.")
    elif len(password) < NIST_MIN_LENGTH:
        advice.append(f"Add {NIST_MIN_LENGTH - len(password)} or more characters to reach "
                      f"{NIST_MIN_LENGTH}, the NIST minimum when a password is your only protection.")

    found_kinds = {f.kind for f in findings}
    for kind, text in ADVICE.items():
        # Strong passphrases are made of words, so telling people to remove one is wrong.
        skip = kind == "dictionary" and (whole_match or score == 4)
        if kind in found_kinds and not skip:
            advice.append(text)

    if score < 3:
        advice.append("Try the passphrase generator below, or let a password manager "
                      "create one for you.")
    else:
        advice.append("Use it for one account only, keep it in a password manager, "
                      "and turn on two-factor authentication.")
    return advice
