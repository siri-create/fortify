"""Makes passphrases from randomly chosen words.

The strength comes from the random choices, not from the words being secret. An
attacker is assumed to have the same word list and to know which options were used.
"""

import math
import secrets
from functools import lru_cache

from .wordlist import load_passphrase_words

MIN_WORDS = 4
MAX_WORDS = 7        # 7 long words, hyphens, a digit and a symbol fit in bcrypt's 72 bytes
DEFAULT_WORDS = 6    # the number EFF recommends for most uses
MIN_LETTERS = 4      # there are too few 3-letter words to be useful
MAX_LETTERS = 9      # the longest words in the list
SEPARATOR = "-"
DIGITS = "0123456789"
SYMBOLS = "!@#$%&*?"


@lru_cache(maxsize=None)
def words_with(letters: int | None) -> tuple[str, ...]:
    """The words of exactly this many letters, or every word if letters is None."""
    words = load_passphrase_words()
    if letters is None:
        return words
    return tuple(w for w in words if len(w) == letters and w.isalpha())


def entropy_bits(word_count: int, letters: int | None = None,
                 number: bool = False, symbol: bool = False) -> float:
    """Add up log2(number of equal choices) for every random choice made.

    Capitals are not counted. Every word gets one, so there is nothing to guess.
    """
    bits = word_count * math.log2(len(words_with(letters)))
    if number:     # which digit, and after which word
        bits += math.log2(len(DIGITS) * word_count)
    if symbol:     # which symbol, and after which word
        bits += math.log2(len(SYMBOLS) * word_count)
    return bits


def generate(word_count: int = DEFAULT_WORDS, letters: int | None = None, capitals: bool = False,
             number: bool = False, symbol: bool = False) -> dict:
    if not MIN_WORDS <= word_count <= MAX_WORDS:
        raise ValueError(f"Choose from {MIN_WORDS} to {MAX_WORDS} words")
    if letters is not None and not MIN_LETTERS <= letters <= MAX_LETTERS:
        raise ValueError(f"Choose from {MIN_LETTERS} to {MAX_LETTERS} letters")

    choices = words_with(letters)
    # secrets uses the operating system's secure randomness. The random module is
    # predictable, so it must never be used for passwords.
    chosen = [secrets.choice(choices) for _ in range(word_count)]
    if capitals:
        chosen = [word.capitalize() for word in chosen]
    if number:
        chosen[secrets.randbelow(word_count)] += secrets.choice(DIGITS)
    if symbol:
        chosen[secrets.randbelow(word_count)] += secrets.choice(SYMBOLS)

    return {
        "passphrase": SEPARATOR.join(chosen),
        "word_count": word_count,
        "list_size": len(choices),
        "entropy_bits": round(entropy_bits(word_count, letters, number, symbol), 1),
    }
