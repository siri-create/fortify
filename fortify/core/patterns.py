"""Finds predictable patterns in a password.

Every finding records WHERE the pattern is (start and end positions), never the
matching text. That way the server's answer does not contain the password.
"""

import re
from dataclasses import asdict, dataclass
from datetime import date

from .wordlist import word_ranks

MIN_RUN = 4        # shortest keyboard walk or sequence worth reporting
MIN_WORD = 4       # shortest dictionary word worth reporting
# Words found INSIDE a password must be in this many most common ones. Rarer entries
# turn up by chance. A whole password is always checked against the full list.
INSIDE_WORD_RANK = 10_000

# Paths a finger can follow on a US QWERTY keyboard.
KEYBOARD_PATHS = (
    "qwertyuiop", "asdfghjkl", "zxcvbnm",             # rows
    "!@#$%^&*()",                                     # shifted number row
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",  # columns
    "1q2w3e4r5t6y7u8i9o0p",                           # zigzag
)
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "01234567890")

# Symbols people swap in for letters. "1" is ambiguous, so both readings are tried.
LEET_BASE = {"@": "a", "4": "a", "3": "e", "0": "o", "$": "s", "5": "s",
             "7": "t", "+": "t", "8": "b", "9": "g", "!": "i"}
LEET_TABLES = (
    str.maketrans({**LEET_BASE, "1": "i"}),
    str.maketrans({**LEET_BASE, "1": "l"}),
)


@dataclass(frozen=True)
class Finding:
    kind: str      # keyboard, sequence, repeat, date, dictionary or leetspeak
    start: int     # position of the first character, counting from 0
    end: int       # position just after the last character
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def lower_same_length(text: str) -> str:
    """Lowercase A to Z only, so positions always match the original text.

    str.lower() can change the length of some non-English text.
    """
    return "".join(c.lower() if c.isascii() else c for c in text)


def _find_runs(text: str, paths: tuple[str, ...]) -> list[tuple[int, int]]:
    """Find the longest pieces of text that follow a path forwards or backwards."""
    all_paths = paths + tuple(path[::-1] for path in paths)
    runs = []
    start = 0
    while start <= len(text) - MIN_RUN:
        end = start + MIN_RUN
        if not any(text[start:end] in path for path in all_paths):
            start += 1
            continue
        while end < len(text) and any(text[start:end + 1] in path for path in all_paths):
            end += 1
        runs.append((start, end))
        start = end
    return runs


def find_keyboard_walks(password: str) -> list[Finding]:
    return [Finding("keyboard", s, e, f"{e - s} keys in a row on the keyboard")
            for s, e in _find_runs(lower_same_length(password), KEYBOARD_PATHS)]


def find_sequences(password: str) -> list[Finding]:
    return [Finding("sequence", s, e, f"{e - s} letters or digits in order")
            for s, e in _find_runs(lower_same_length(password), SEQUENCES)]


def find_repeats(password: str) -> list[Finding]:
    """Find aaa (one character, 3+ times) and abab (a chunk, 2+ times)."""
    text = lower_same_length(password)
    findings = [Finding("repeat", m.start(), m.end(),
                        f"The same character {m.end() - m.start()} times in a row")
                for m in re.finditer(r"(.)\1{2,}", text, re.DOTALL)]
    for m in re.finditer(r"(.{2,}?)\1+", text, re.DOTALL):
        if len(set(m.group(1))) > 1:   # "aaaa" is already covered above
            times = (m.end() - m.start()) // len(m.group(1))
            findings.append(Finding("repeat", m.start(), m.end(),
                                    f"A {len(m.group(1))}-character chunk repeated {times} times"))
    return findings


def _is_real_date(year: str, month: str, day: str) -> bool:
    full_year = int(year)
    if len(year) == 2:
        full_year += 2000 if full_year < 50 else 1900
    if not 1900 <= full_year <= 2099:
        return False
    try:
        date(full_year, int(month), int(day))
        return True
    except ValueError:      # for example month 13 or 31 February
        return False


# (pattern, order of its three number groups). Both separators must match.
_SEP = r"([./_\- ])"
_DATE_FORMS = (
    (r"(?<!\d)(\d{1,2})" + _SEP + r"(\d{1,2})\2(\d{4}|\d{2})(?!\d)", (1, 3, 4)),
    (r"(?<!\d)(\d{4})" + _SEP + r"(\d{1,2})\2(\d{1,2})(?!\d)", (1, 3, 4)),
    (r"(?<!\d)(\d{2})(\d{2})(\d{4})(?!\d)", (1, 2, 3)),
    (r"(?<!\d)(\d{4})(\d{2})(\d{2})(?!\d)", (1, 2, 3)),
    (r"(?<!\d)(\d{2})(\d{2})(\d{2})(?!\d)", (1, 2, 3)),
)


def find_dates(password: str) -> list[Finding]:
    found: dict[tuple[int, int], Finding] = {}
    for pattern, groups in _DATE_FORMS:
        for m in re.finditer(pattern, password, re.ASCII):
            a, b, c = (m.group(g) for g in groups)
            if len(a) == 4:
                possible = _is_real_date(a, b, c)                     # year first
            else:
                possible = (_is_real_date(c, b, a)                    # day month year
                            or _is_real_date(c, a, b)                 # month day year
                            or (len(a) == len(c) == 2
                                and _is_real_date(a, b, c)))          # year month day
            if possible:
                found[m.span()] = Finding("date", *m.span(), "Looks like a date")
    # Whole dates are reported first, so a year inside one is not reported twice.
    for m in re.finditer(r"(?<!\d)(19|20)\d{2}(?!\d)", password, re.ASCII):
        if not any(s <= m.start() and m.end() <= e for s, e in found):
            found[m.span()] = Finding("date", *m.span(), "Looks like a year")
    return list(found.values())


def _find_words(text: str) -> list[tuple[int, int, int]]:
    """Find common words inside text as (start, end, rank), longest first."""
    ranks = word_ranks()
    hits: list[tuple[int, int, int]] = []
    for length in range(len(text), MIN_WORD - 1, -1):
        for start in range(len(text) - length + 1):
            end = start + length
            word = text[start:end]
            overlaps = any(start < e and s < end for s, e, _ in hits)
            if word not in ranks or overlaps:
                continue
            whole = length == len(text)
            if whole or (ranks[word] <= INSIDE_WORD_RANK and not word.isdigit()):
                hits.append((start, end, ranks[word]))
    return hits


def find_dictionary_words(password: str) -> list[Finding]:
    findings = []
    for start, end, rank in _find_words(lower_same_length(password)):
        if end - start == len(password):
            message = f"The whole password is number {rank} on the common password list"
        else:
            message = "Contains a word from the common password list"
        findings.append(Finding("dictionary", start, end, message))
    return findings


def find_leetspeak(password: str) -> list[Finding]:
    """Undo swaps such as @ for a, then look for words that only appear afterwards."""
    text = lower_same_length(password)
    found: dict[tuple[int, int], Finding] = {}
    for table in LEET_TABLES:
        decoded = text.translate(table)
        for start, end, _ in _find_words(decoded):
            original = text[start:end]
            # Need a real swap, and some real letters, so "1234" is not a "word".
            if original != decoded[start:end] and any(c.isalpha() for c in original):
                found[(start, end)] = Finding(
                    "leetspeak", start, end, "A common word with letters swapped for symbols")
    return list(found.values())


def find_all(password: str) -> list[Finding]:
    findings = (find_dictionary_words(password) + find_leetspeak(password)
                + find_keyboard_walks(password) + find_sequences(password)
                + find_repeats(password) + find_dates(password))
    return sorted(findings, key=lambda f: (f.start, f.end, f.kind))
