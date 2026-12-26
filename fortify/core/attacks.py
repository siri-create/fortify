"""Estimates brute-force time and runs small, limited attack simulations.

Safety: these functions only accept a password typed into this app. There is no
code here that takes a username, a website or a network address.
"""

import hashlib
import secrets
import string
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from datetime import date

from zxcvbn import zxcvbn

from . import patterns
from .characters import pool_size
from .wordlist import load_words

MAX_ATTEMPTS = 100_000_000
MAX_SECONDS = 60.0
TIME_CHECK_EVERY = 1_000   # reading the clock on every guess would slow the attack

# The dictionary attack tries every word. Rules multiply the work, so the more guesses a
# rule makes per word, the fewer words it is used on. The most common words come first.
SHAPE_WORDS = 100_000       # simple changes, such as a capital letter
ENDING_WORDS = 10_000       # word or Word, plus each popular ending
LEET_ENDING_WORDS = 1_000   # swapped symbols, plus each popular ending
WIDE_ENDING_WORDS = 1_000   # word or Word, plus every number up to 999

# Assumed attacker speeds, in guesses per second.
# The two GPU figures come from a published hashcat benchmark of one RTX 4090:
# https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd
#   SHA-256: 21,975.5 million per second.
#   bcrypt:  184,000 per second at cost 5. Each extra cost step halves the speed,
#            so cost 12 is 2**7 = 128 times slower: about 1,437 per second.
SCENARIOS = (
    {"id": "online", "name": "Login page with some limiting", "guesses_per_second": 10,
     "basis": "Assumption, not a measurement"},
    {"id": "bcrypt", "name": "Stolen bcrypt hash (cost 12), one GPU",
     "guesses_per_second": 184_000 / 2 ** 7,
     "basis": "hashcat RTX 4090 benchmark, scaled from cost 5 to 12"},
    {"id": "sha256", "name": "Stolen SHA-256 hash, one GPU",
     "guesses_per_second": 21_975_500_000,
     "basis": "hashcat RTX 4090 benchmark"},
)

SECONDS_PER_YEAR = 365.25 * 24 * 3600
AGE_OF_UNIVERSE_YEARS = 1.38e10


def human_time(seconds: float) -> str:
    """Turn seconds into words, for example 7200 into '2 hours'."""
    if seconds < 1:
        return "less than a second"
    years = seconds / SECONDS_PER_YEAR
    if years > AGE_OF_UNIVERSE_YEARS:
        return "longer than the age of the universe"
    for limit, size, name in ((60, 1, "second"), (3600, 60, "minute"),
                              (86400, 3600, "hour"), (SECONDS_PER_YEAR, 86400, "day")):
        if seconds < limit:
            count = round(seconds / size)
            return f"{count} {name}{'' if count == 1 else 's'}"
    for size, name in ((1e9, "billion"), (1e6, "million"), (1e3, "thousand")):
        if years >= size:
            return f"{years / size:.1f} {name} years"
    count = round(years)
    return f"{count} year{'' if count == 1 else 's'}"


def estimate_times(password: str) -> list[dict]:
    """Average cracking time for each scenario, for two kinds of attacker.

    brute force: tries every combination, and on average succeeds halfway through.
    smart:       tries likely passwords first, using zxcvbn's guess estimate.

    The smart figure is deliberately cautious. zxcvbn allows only 10 possibilities for
    each character it does not recognise, so for a truly random password the real
    answer is much closer to the brute-force figure.
    """
    brute_guesses = pool_size(password) ** len(password) / 2
    smart_guesses = float(zxcvbn(password)["guesses"])
    results = []
    for scenario in SCENARIOS:
        rate = scenario["guesses_per_second"]
        # An attacker who tries likely passwords first is never slower than brute force.
        smart_seconds = min(smart_guesses, brute_guesses) / rate
        results.append({
            **scenario,
            "brute_seconds": brute_guesses / rate,
            "brute_time": human_time(brute_guesses / rate),
            "smart_seconds": smart_seconds,
            "smart_time": human_time(smart_seconds),
        })
    return results


# --- Guess generators -------------------------------------------------------

Guess = tuple[str, str]   # (the guess, the name of the rule that made it)

NUMBERS = ("1", "123", "12", "1234", "12345", "123456", "01", "2", "007", "321", "111", "786", "69")
POPULAR_SYMBOLS = "!@#$&*?."
# Every symbol on the keyboard, popular ones first.
SYMBOLS = POPULAR_SYMBOLS + "".join(c for c in string.punctuation if c not in POPULAR_SYMBOLS)
WIDE_SYMBOLS = "!@#$&"
OLDEST_YEAR = 1970
LEET_SWAPS = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})
SIMPLE_LEET_SWAPS = str.maketrans({"a": "@", "o": "0"})

# Each shape is (name, function that changes the word).
PLAIN = ("word", str)
CAPITAL = ("capital first letter", str.capitalize)
LEET_SHAPES = (
    ("letters swapped for symbols", lambda w: w.translate(LEET_SWAPS)),
    ("capital and swapped symbols", lambda w: w.translate(LEET_SWAPS).capitalize()),
    ("some letters swapped", lambda w: w.translate(SIMPLE_LEET_SWAPS)),
    ("capital and some letters swapped",
     lambda w: w.translate(SIMPLE_LEET_SWAPS).capitalize()),
)
SHAPES = (CAPITAL, *LEET_SHAPES, ("all capitals", str.upper),
          ("reversed", lambda w: w[::-1]), ("doubled", lambda w: w * 2))
ENDING_SHAPES = (PLAIN, CAPITAL)


def dictionary_guesses(words: Iterable[str]) -> Iterator[Guess]:
    for word in words:
        yield word, "word as written"


Ending = tuple[str, str]   # (the ending, what it is made of)


def _join(parts: list[Ending], symbols: str) -> Iterator[Ending]:
    """Put a symbol after each part, then before it: 123$ and $123."""
    for part, kind in parts:
        for symbol in symbols:
            yield part + symbol, f"{kind} and symbol"
            yield symbol + part, f"symbol and {kind}"


def popular_endings() -> list[Ending]:
    """Build endings from popular numbers, years and every symbol.

    Combining a few parts covers endings such as 321&, @123 and 2025! without having
    to list each one.
    """
    this_year = date.today().year
    numbers = [(n, "number") for n in NUMBERS]
    years = [(str(y), "year") for y in range(this_year, OLDEST_YEAR - 1, -1)]
    popular = [(s, "symbol") for s in POPULAR_SYMBOLS]
    rare_symbols = SYMBOLS[len(POPULAR_SYMBOLS):]
    rare = [(s, "symbol") for s in rare_symbols]
    # Symbols are combined with recent years only, to keep the total manageable.
    parts = numbers + years[:3]
    return (numbers + popular + years + list(_join(parts, POPULAR_SYMBOLS))
            + rare + list(_join(parts, rare_symbols)))


def wide_endings() -> list[Ending]:
    """Every number of 1 to 3 digits, alone or with a symbol, not already covered."""
    numbers = [(str(n).zfill(width), "number") for width in (1, 2, 3) for n in range(10 ** width)]
    done = {ending for ending, _ in popular_endings()}
    return [e for e in numbers + list(_join(numbers, WIDE_SYMBOLS)) if e[0] not in done]


def _ending_groups() -> tuple:
    """(endings, shapes, how many words) for each group, most promising first."""
    popular = popular_endings()
    return ((popular, ENDING_SHAPES, ENDING_WORDS),
            (popular, LEET_SHAPES, LEET_ENDING_WORDS),
            (wide_endings(), ENDING_SHAPES, WIDE_ENDING_WORDS))


def rule_guesses(words: Sequence[str]) -> Iterator[Guess]:
    """Change each word the way people do. Quick, popular changes come first."""
    for name, change in SHAPES:
        for word in words[:SHAPE_WORDS]:
            yield change(word), name

    for endings, shapes, limit in _ending_groups():
        for ending, kind in endings:
            for name, change in shapes:
                rule = f"{name} + {kind}"
                for word in words[:limit]:
                    yield change(word) + ending, rule


def rule_guess_count(word_count: int) -> int:
    """How many guesses rule_guesses() makes for a list of this length."""
    return len(SHAPES) * min(word_count, SHAPE_WORDS) + sum(
        len(endings) * len(shapes) * min(word_count, limit)
        for endings, shapes, limit in _ending_groups())


# --- Attack runner ----------------------------------------------------------

def run_attack(password: str, guesses: Iterable[Guess],
               max_attempts: int = MAX_ATTEMPTS, max_seconds: float = MAX_SECONDS,
               cancelled: Callable[[], bool] = lambda: False) -> dict:
    """Hash each guess and compare it with the target, as an attacker would.

    The attacker is assumed to have stolen the salt and the SHA-256 hash.
    The matching guess is never returned, because it is the password.
    """
    salt = secrets.token_bytes(16)
    target = hashlib.sha256(salt + password.encode("utf-8")).digest()

    attempts = 0
    outcome, rule = "exhausted", None
    start = time.perf_counter()
    for guess, rule_name in guesses:
        if attempts >= max_attempts:
            outcome = "attempt_limit"
            break
        if attempts % TIME_CHECK_EVERY == 0:
            if cancelled():
                outcome = "cancelled"
                break
            if time.perf_counter() - start >= max_seconds:
                outcome = "time_limit"
                break
        attempts += 1
        digest = hashlib.sha256(salt + guess.encode("utf-8")).digest()
        if digest == target:
            outcome, rule = "cracked", rule_name
            break
    elapsed = time.perf_counter() - start

    return {
        "outcome": outcome,
        "rule": rule,
        "attempts": attempts,
        "seconds": round(elapsed, 4),
        "guesses_per_second": round(attempts / elapsed) if elapsed > 0 else 0,
    }


KIND_NAMES = {
    "dictionary": "a common word", "leetspeak": "a common word with swapped symbols",
    "keyboard": "a keyboard walk", "sequence": "a sequence", "repeat": "a repeat", "date": "a date",
}


def survivor_warning(password: str) -> str | None:
    """Explain why a password that was not cracked may still be easy to guess.

    Without this, a password that falls just outside our small attack looks safe.
    """
    score = zxcvbn(password)["score"]
    if score == 4:
        return None
    findings = patterns.find_all(password)
    if findings:
        names = dict.fromkeys(KIND_NAMES[f.kind] for f in findings)
        covered = {i for f in findings for i in range(f.start, f.end)}
        left = len(password) - len(covered)
        rest = "Nothing else is in it." if left == 0 else (
            f"Only {left} of its {len(password)} characters "
            f"{'falls' if left == 1 else 'fall'} outside those patterns.")
        return (f"It is still predictable. It contains {', '.join(names)}. {rest} "
                "A bigger attack could find it.")
    if score < 3:
        return "It is still weak. It is short enough for an attacker to try every combination."
    return None


_running = threading.Event()     # set this to stop the attack that is running now
_running_lock = threading.Lock()


def _replace_running_attack() -> threading.Event:
    """Stop any earlier attack, so changed passwords do not leave old ones using the processor."""
    global _running
    with _running_lock:
        _running.set()
        _running = threading.Event()
        return _running


def simulate(password: str) -> dict:
    """Run both attacks. The rule attack runs only if the plain dictionary fails."""
    words = load_words()
    stop = _replace_running_attack()
    dictionary = run_attack(password, dictionary_guesses(words), cancelled=stop.is_set)
    rules = None
    if dictionary["outcome"] != "cracked":
        rules = run_attack(password, rule_guesses(words), cancelled=stop.is_set)
    survived = rules is not None and rules["outcome"] != "cracked"
    return {
        "wordlist_size": len(words),
        "rule_words": min(SHAPE_WORDS, len(words)),
        "limits": {"max_attempts": MAX_ATTEMPTS, "max_seconds": MAX_SECONDS},
        "dictionary": dictionary,
        "rules": rules,
        "warning": survivor_warning(password) if survived else None,
        "estimates": estimate_times(password),
    }
