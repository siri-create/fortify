"""The Fortify score: how rare a password is, from 0 to 10.

The idea is to find the cheapest way to build the password out of pieces an attacker
already has. A piece is a word from the common password list, a word from the passphrase
list, a pattern such as a date, or a single character. Common pieces are cheap.

Costs are powers of ten: a cost of 3 means 1,000 guesses. Multiplying guesses is then the
same as adding costs. The score is one point for every two powers of ten, up to 10.
"""

import math
from dataclasses import dataclass
from functools import lru_cache

from . import patterns
from .wordlist import load_passphrase_words, load_words, word_ranks

MAX_SCORE = 10
POWERS_PER_POINT = 2
MIN_PIECE = 3             # shortest word that counts as a piece
MIN_COMBINED_COST = 2     # a word joined to something else costs at least 100 guesses
DISGUISE_COST = math.log10(2)     # a capital first letter or swapped symbols: twice the guesses

# Rough number of guesses for a whole pattern, as a power of ten.
PATTERN_COSTS = {
    "date": 5,            # about 100 years of days, written in a few ways
    "year": 2,            # about 100 likely years
    "keyboard": 4,        # start key, direction and length
    "sequence": 3,
}

LABELS = ((2, "Very predictable"), (4, "Predictable"), (6, "Uncommon"), (8, "Rare"), (10, "Very rare"))


@dataclass(frozen=True)
class Piece:
    kind: str             # word, passphrase, date, year, keyboard, sequence, repeat or character
    start: int
    end: int
    cost: float           # power of ten
    rank: int | None = None


@lru_cache(maxsize=1)
def _passphrase_words() -> frozenset[str]:
    return frozenset(load_passphrase_words())


def _character_cost(text: str, position: int) -> float:
    char = text[position]
    if char.isascii() and char.isdigit():
        return 1.0                      # 10 digits
    if char.isascii() and char.isalpha():
        return math.log10(26) if text.islower() or text.isupper() else math.log10(52)
    if char in text[:position]:
        return DISGUISE_COST            # the same separator again adds very little
    return math.log10(33) if char.isascii() else 2.0


def _capitals_cost(original: str) -> float:
    letters = [c for c in original if c.isalpha()]
    if not any(c.isupper() for c in letters):
        return 0.0
    if original.isupper() or original == original.capitalize():
        return DISGUISE_COST
    return DISGUISE_COST * len(letters)      # each letter could be either case


def _word_piece(password: str, readings: list[str], start: int, end: int) -> Piece | None:
    """The cheapest listed word in this position, also trying it with swaps undone."""
    whole = end - start == len(password)
    best = None
    for number, reading in enumerate(readings):
        word = reading[start:end]
        swapped = number > 0
        if swapped and (word == readings[0][start:end] or not any(map(str.isalpha, password[start:end]))):
            continue
        rank = word_ranks().get(word)
        if rank is not None:
            kind, cost = "word", math.log10(rank)
        elif word in _passphrase_words():
            kind, cost = "passphrase", math.log10(len(_passphrase_words()))
        else:
            continue
        cost += _capitals_cost(password[start:end]) + (DISGUISE_COST if swapped else 0)
        if not whole:
            cost = max(cost, MIN_COMBINED_COST)
        if best is None or cost < best.cost:
            best = Piece(kind, start, end, cost, rank)
    return best


def _pattern_pieces(password: str) -> list[Piece]:
    pieces = []
    for find in (patterns.find_dates, patterns.find_keyboard_walks, patterns.find_sequences):
        for f in find(password):
            # The shortest full date has 6 characters, so 4 must be a year on its own.
            kind = "year" if f.kind == "date" and f.end - f.start == 4 else f.kind
            pieces.append(Piece(kind, f.start, f.end, PATTERN_COSTS[kind]))
    for f in patterns.find_repeats(password):
        # A repeat costs one copy of the chunk, times the number of copies.
        text = patterns.lower_same_length(password[f.start:f.end])
        size = next(n for n in range(1, len(text) + 1)
                    if len(text) % n == 0 and text[:n] * (len(text) // n) == text)
        chunk = password[f.start:f.start + size]
        cost = sum(p.cost for p in cheapest_pieces(chunk)) + math.log10(len(text) // size)
        pieces.append(Piece("repeat", f.start, f.end, cost))
    return pieces


def cheapest_pieces(password: str) -> list[Piece]:
    """Split the password into the pieces that need the fewest guesses in total.

    best[n] holds the cheapest way to build the first n characters. Each step adds one
    piece to an answer already worked out, so no split has to be tried twice.
    """
    lowered = patterns.lower_same_length(password)
    readings = [lowered, *(lowered.translate(table) for table in patterns.LEET_TABLES)]
    ending_at: dict[int, list[Piece]] = {n: [] for n in range(1, len(password) + 1)}
    for piece in _pattern_pieces(password):
        ending_at[piece.end].append(piece)

    best: list[tuple[float, list[Piece]]] = [(0.0, [])]
    for end in range(1, len(password) + 1):
        options = ending_at[end]
        options.append(Piece("character", end - 1, end, _character_cost(password, end - 1)))
        for start in range(end - MIN_PIECE + 1):
            word = _word_piece(password, readings, start, end)
            if word:
                options.append(word)
        best.append(min(((best[p.start][0] + p.cost, best[p.start][1] + [p]) for p in options),
                        key=lambda choice: choice[0]))
    return best[-1][1]


def rate(password: str) -> dict:
    pieces = cheapest_pieces(password)
    power = sum(piece.cost for piece in pieces)
    # The tiny extra stops a rounding error turning exactly 4 into 3.999.
    score = min(MAX_SCORE, int(power / POWERS_PER_POINT + 1e-9))
    return {
        "score": score,
        "max_score": MAX_SCORE,
        "label": next(label for limit, label in LABELS if score <= limit),
        "guesses_log10": round(power, 2),
        "list_size": len(load_words()),
        "list_rank": word_ranks().get(patterns.lower_same_length(password)),
        # Positions and costs only, never the text of a piece.
        "pieces": [{"kind": p.kind, "start": p.start, "end": p.end,
                    "rank": p.rank, "guesses_log10": round(p.cost, 2)} for p in pieces],
    }
