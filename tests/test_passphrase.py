import math

import pytest

from fortify.core import analyzer, passphrase, policy
from fortify.core.wordlist import load_passphrase_words


def test_word_list_is_complete():
    words = load_passphrase_words()
    assert len(words) == len(set(words)) == 7776


def test_words_come_from_the_list(monkeypatch):
    chosen = iter(["abacus", "zoom", "yo-yo", "abacus"])
    monkeypatch.setattr(passphrase.secrets, "choice", lambda words: next(chosen))
    assert passphrase.generate(4)["passphrase"] == "abacus-zoom-yo-yo-abacus"


def test_choice_is_made_from_the_whole_list(monkeypatch):
    seen = []

    def spy(words):
        seen.append(words)
        return words[0]
    monkeypatch.setattr(passphrase.secrets, "choice", spy)
    passphrase.generate(5)
    assert seen == [load_passphrase_words()] * 5


def test_entropy_matches_eff_figure():
    assert passphrase.generate(6)["entropy_bits"] == 77.5


def test_results_differ():
    assert len({passphrase.generate()["passphrase"] for _ in range(50)}) == 50


def test_longest_result_fits_the_input_limit():
    longest = max(len(word) for word in load_passphrase_words())
    hyphens, digit, symbol = passphrase.MAX_WORDS - 1, 1, 1
    assert passphrase.MAX_WORDS * longest + hyphens + digit + symbol <= 72


def test_result_scores_as_strong():
    assert analyzer.analyze(passphrase.generate()["passphrase"])["score"] == 4


@pytest.mark.parametrize("count", [-1, 0, 3, 8])
def test_word_count_limits(count):
    with pytest.raises(ValueError):
        passphrase.generate(count)


@pytest.mark.parametrize("letters", range(passphrase.MIN_LETTERS, passphrase.MAX_LETTERS + 1))
def test_letters_in_each_word(letters):
    made = passphrase.generate(6, letters=letters)["passphrase"].split("-")
    assert [len(word) for word in made] == [letters] * 6


@pytest.mark.parametrize("letters", [0, 3, 10])
def test_letter_limits(letters):
    with pytest.raises(ValueError):
        passphrase.generate(6, letters=letters)


def test_options_off_by_default():
    made = passphrase.generate(6, letters=5)["passphrase"]
    assert made.replace("-", "").isalpha() and made.islower()


def test_capitals_number_and_symbol():
    for _ in range(50):
        made = passphrase.generate(5, letters=6, capitals=True, number=True, symbol=True)["passphrase"]
        assert sum(c.isupper() for c in made) == 5
        assert sum(c in passphrase.DIGITS for c in made) == 1
        assert sum(c in passphrase.SYMBOLS for c in made) == 1


def test_all_options_satisfy_old_complexity_rules():
    made = passphrase.generate(5, capitals=True, number=True, symbol=True)["passphrase"]
    assert all(p["accepted"] for p in policy.compare(made))


def test_entropy_counts_only_random_choices():
    plain = passphrase.entropy_bits(6)
    assert passphrase.generate(6, capitals=True)["entropy_bits"] == round(plain, 1)
    assert passphrase.entropy_bits(6, number=True) == pytest.approx(plain + math.log2(60))
    assert passphrase.entropy_bits(6, symbol=True) == pytest.approx(plain + math.log2(48))
    assert passphrase.entropy_bits(6, letters=4) < plain
