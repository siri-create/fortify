"""Loads the two local word lists."""

from functools import lru_cache
from pathlib import Path

DATA_FOLDER = Path(__file__).resolve().parent.parent / "data"


def _read_list(filename: str) -> tuple[str, ...]:
    lines = (DATA_FOLDER / filename).read_text(encoding="utf-8").splitlines()
    return tuple(line.strip() for line in lines if line.strip() and not line.startswith("#"))


@lru_cache(maxsize=1)
def load_words() -> tuple[str, ...]:
    """Common passwords, most common first. The file is read only once."""
    return _read_list("common_passwords.txt")


@lru_cache(maxsize=1)
def word_ranks() -> dict[str, int]:
    """Map each common password, in lowercase, to its position. 1 is the most common."""
    ranks: dict[str, int] = {}
    for rank, word in enumerate(load_words(), start=1):
        ranks.setdefault(word.lower(), rank)
    return ranks


@lru_cache(maxsize=1)
def load_passphrase_words() -> tuple[str, ...]:
    """The EFF list, used only for making passphrases."""
    return _read_list("eff_large_wordlist.txt")
