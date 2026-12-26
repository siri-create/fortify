import math

import pytest

from fortify.core import analyzer, patterns
from fortify.core.wordlist import load_words


def kinds(password):
    return {f.kind for f in patterns.find_all(password)}


def spans(findings):
    return [(f.start, f.end) for f in findings]


# --- entropy ---

@pytest.mark.parametrize("password, pool", [
    ("abc", 26), ("abcABC", 52), ("abc123", 36), ("aB3!", 95), ("é", 100),
])
def test_pool_size(password, pool):
    assert analyzer.pool_size(password) == pool


def test_entropy_formula():
    assert analyzer.pool_entropy_bits("abcdefgh") == pytest.approx(8 * math.log2(26))


# --- patterns ---

@pytest.mark.parametrize("password", ["qwerty", "ASDFGH", "poiuyt", "xx1qaz", "1q2w3e", "!@#$"])
def test_keyboard_walks_found(password):
    assert patterns.find_keyboard_walks(password)


@pytest.mark.parametrize("password", ["were", "tree", "qwe", "plmokn"])
def test_keyboard_walks_not_overreported(password):
    assert not patterns.find_keyboard_walks(password)


def test_sequences():
    assert spans(patterns.find_sequences("xx1234yy")) == [(2, 6)]
    assert patterns.find_sequences("dcba")
    assert not patterns.find_sequences("abd124")


def test_repeats():
    assert spans(patterns.find_repeats("xaaay")) == [(1, 4)]
    assert spans(patterns.find_repeats("abcabc")) == [(0, 6)]
    assert not patterns.find_repeats("hello")


@pytest.mark.parametrize("password", [
    "31121999", "12311999", "19991231", "31-12-1999", "1/2/99", "2024-02-29", "sam1999", "311299",
])
def test_dates_found(password):
    assert patterns.find_dates(password)


@pytest.mark.parametrize("password", ["99999999", "451999876", "123456"])
def test_other_numbers_are_not_dates(password):
    assert not patterns.find_dates(password)


@pytest.mark.parametrize("password", ["2023-02-30", "31/02/1999"])
def test_impossible_date_only_reports_its_year(password):
    assert [f.message for f in patterns.find_dates(password)] == ["Looks like a year"]


def test_year_inside_date_reported_once():
    assert len(patterns.find_dates("31-12-1999")) == 1


def test_dictionary_and_position():
    # The wrapper is not itself a listed password, so only the inside word is found.
    from fortify.core.wordlist import word_ranks
    assert "qxzdragonqxz" not in word_ranks()
    assert spans(patterns.find_dictionary_words("qxzDragonqxz")) == [(3, 9)]
    assert not patterns.find_dictionary_words("vkqzjx")


def test_leetspeak():
    assert spans(patterns.find_leetspeak("P@ssw0rd")) == [(0, 8)]
    assert patterns.find_leetspeak("dr4g0n")
    assert not patterns.find_leetspeak("dragon")      # no swap, so not leetspeak
    assert not patterns.find_leetspeak("73501984")


def test_positions_survive_unusual_unicode():
    # This capital I grows to two characters under str.lower().
    assert spans(patterns.find_dictionary_words("İİdragon")) == [(2, 8)]


# --- full report ---

def test_common_password_is_very_weak():
    report = analyzer.analyze("password")
    assert report["score"] == 0
    assert report["in_wordlist"]
    assert report["recommendations"][0].startswith("Do not use")


def test_random_password_is_strong():
    report = analyzer.analyze("vK9#qLz2!mXw7&Rt")
    assert report["score"] == 4
    assert report["findings"] == []


def test_patterned_password_has_less_real_entropy():
    report = analyzer.analyze("Password123!")
    assert report["guess_entropy_bits"] < report["pool_entropy_bits"] / 2


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        analyzer.analyze("")


@pytest.mark.parametrize("password", ["Tr0ub4dor&3xyz", "Sunshine1999", "zq8!Kp"])
def test_report_never_contains_the_password(password):
    assert password.lower() not in str(analyzer.analyze(password)).lower()


def test_wordlist_is_clean():
    words = load_words()
    assert len(words) == len(set(words)) == 1601991
    assert "password" in words


def test_strong_passphrase_is_not_told_to_remove_words():
    report = analyzer.analyze("water-dragon-senorita-explain-animator-undusted")
    assert "dictionary" in {f["kind"] for f in report["findings"]}
    assert not any("Remove the common word" in tip for tip in report["recommendations"])


def test_rare_list_entries_count_only_as_whole_passwords():
    words = load_words()
    rare = next(w for w in words[50_000:] if w.isalpha() and len(w) >= 8
                and not patterns.find_dictionary_words("~" + w + "~"))
    assert patterns.find_dictionary_words(rare)
