"""Works out which types of character a password uses."""

import string

CHARACTER_GROUPS = (
    ("lowercase", string.ascii_lowercase),
    ("uppercase", string.ascii_uppercase),
    ("digits", string.digits),
    ("symbols", string.punctuation + " "),
)
OTHER_POOL = 100   # rough allowance for accents, emoji and other scripts


def character_groups(password: str) -> dict[str, bool]:
    groups = {name: any(c in chars for c in password) for name, chars in CHARACTER_GROUPS}
    known = "".join(chars for _, chars in CHARACTER_GROUPS)
    groups["other"] = any(c not in known for c in password)
    return groups


def pool_size(password: str) -> int:
    """How many different characters an attacker must try in each position."""
    used = character_groups(password)
    size = sum(len(chars) for name, chars in CHARACTER_GROUPS if used[name])
    return size + (OTHER_POOL if used["other"] else 0)
