import itertools
from datetime import date

import pytest

from fortify.core import attacks


def test_dictionary_attack_cracks_common_password():
    result = attacks.simulate("dragon")
    assert result["dictionary"]["outcome"] == "cracked"
    assert result["rules"] is None


@pytest.mark.parametrize("password, rule", [
    ("Dragon", "capital first letter"),
    ("P@ssw0rd", None),
    ("nogard", "reversed"),
    ("dragon123", "word + number"),
    ("dragon123$", "word + number and symbol"),
    ("Password123$", "capital first letter + number and symbol"),
    ("password321&", "word + number and symbol"),
    ("Dragon+786", "capital first letter + symbol and number"),
    ("password47#", "word + number and symbol"),
    ("Dragon$908", "capital first letter + symbol and number"),
    ("Dragon@123", "capital first letter + symbol and number"),
    ("P@ssw0rd123$", "capital and some letters swapped + number and symbol"),
    ("Dragon1999", "capital first letter + year"),
])
def test_rule_attack_cracks_common_habits(password, rule):
    result = attacks.run_attack(password, attacks.rule_guesses(["password", "dragon"]))
    assert result["outcome"] == "cracked"
    if rule:
        assert result["rule"] == rule


def test_strong_password_survives_every_guess():
    result = attacks.run_attack("vK9#qLz2!mXw7&Rt", attacks.rule_guesses(["password", "dragon"]))
    assert result["outcome"] == "exhausted"


def test_attempt_limit():
    endless = (("wrong", "test") for _ in itertools.count())
    result = attacks.run_attack("right", endless, max_attempts=100, max_seconds=60)
    assert (result["outcome"], result["attempts"]) == ("attempt_limit", 100)


def test_time_limit():
    endless = (("wrong", "test") for _ in itertools.count())
    result = attacks.run_attack("right", endless, max_attempts=10**12, max_seconds=0.05)
    assert result["outcome"] == "time_limit"
    assert result["seconds"] < 1


def test_result_never_contains_the_password():
    assert "Dragon1999" not in str(attacks.simulate("Dragon1999"))


def test_brute_force_estimate():
    online = attacks.estimate_times("abcd")[0]
    assert online["brute_seconds"] == pytest.approx(26 ** 4 / 2 / 10)


def test_smart_attacker_is_never_slower():
    for password in ("a", "zq", "password", "vK9#qLz2!mXw7&Rt", "é" * 36):
        for row in attacks.estimate_times(password):
            assert row["smart_seconds"] <= row["brute_seconds"]


@pytest.mark.parametrize("seconds, text", [
    (0.2, "less than a second"), (1, "1 second"), (7200, "2 hours"), (172800, "2 days"),
    (3.2e10, "1.0 thousand years"), (1e40, "longer than the age of the universe"),
])
def test_human_time(seconds, text):
    assert attacks.human_time(seconds) == text


def test_simulation_covers_the_whole_list(monkeypatch):
    # Two words only, so this is quick. The rules are limited to the first one.
    monkeypatch.setattr(attacks, "load_words", lambda: ("password", "dragon"))
    monkeypatch.setattr(attacks, "SHAPE_WORDS", 1)
    monkeypatch.setattr(attacks, "ENDING_WORDS", 1)
    monkeypatch.setattr(attacks, "WIDE_ENDING_WORDS", 1)
    result = attacks.simulate("Dragon1!")
    assert result["dictionary"]["attempts"] == 2
    assert result["rules"]["outcome"] == "exhausted"
    assert result["rule_words"] == 1


def test_recent_year_with_symbol():
    year = date.today().year
    result = attacks.run_attack(f"Dragon@{year}", attacks.rule_guesses(["dragon"]))
    assert result["outcome"] == "cracked"


def test_endings_are_all_different():
    endings = [ending for ending, _ in attacks.popular_endings() + attacks.wide_endings()]
    assert len(endings) == len(set(endings))


def test_rule_guess_count(monkeypatch):
    monkeypatch.setattr(attacks, "SHAPE_WORDS", 3)
    monkeypatch.setattr(attacks, "ENDING_WORDS", 2)
    monkeypatch.setattr(attacks, "LEET_ENDING_WORDS", 1)
    words = ["password", "dragon", "monkey", "shadow"]
    assert attacks.rule_guess_count(4) == sum(1 for _ in attacks.rule_guesses(words))


def test_every_guess_fits_inside_the_attempt_limit():
    assert attacks.rule_guess_count(len(attacks.load_words())) < attacks.MAX_ATTEMPTS


@pytest.mark.parametrize("password, text", [
    ("Dragon&&77", "a common word"),
    ("zq8!K", "still weak"),
])
def test_warning_for_predictable_survivors(password, text):
    warning = attacks.survivor_warning(password)
    assert text in warning
    assert password not in warning


def test_no_warning_for_strong_password():
    assert attacks.survivor_warning("vK9#qLz2!mXw7&Rt") is None


def test_new_attack_stops_the_old_one():
    old = attacks._replace_running_attack()
    new = attacks._replace_running_attack()
    assert old.is_set() and not new.is_set()


def test_cancelled_attack_stops():
    endless = (("wrong", "test") for _ in itertools.count())
    assert attacks.run_attack("right", endless, cancelled=lambda: True)["outcome"] == "cancelled"
