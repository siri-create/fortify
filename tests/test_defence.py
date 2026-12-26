import pytest

from fortify.core import defence

WEAK = "password"
STRONG = "vK9#qLz2!mXw7&Rt"


def test_weak_password_falls_instantly_without_defences():
    result = defence.simulate(WEAK)
    assert result["attempts_needed"] < 100
    assert result["no_protection"]["time"] == "less than a second"


def test_rate_limit_slows_the_attacker():
    assert defence.seconds_per_guess(False, 10) == pytest.approx(0.01)
    assert defence.seconds_per_guess(True, 10) == pytest.approx(6)


def test_loose_rate_limit_never_speeds_the_attacker_up():
    assert defence.seconds_per_guess(True, 10_000) == pytest.approx(0.01)


@pytest.mark.parametrize("attempts, locks", [(1, 0), (5, 0), (6, 1), (10, 1), (11, 2)])
def test_lock_starts_only_after_enough_wrong_guesses(attempts, locks):
    seconds = defence.time_to_guess(attempts, 0, True, 5, 15)
    assert seconds == locks * 15 * 60


def test_lockout_does_not_save_a_password_guessed_before_the_lock():
    result = defence.simulate(WEAK, lockout=True, threshold=5, minutes=15)["defended"]
    assert result["time"] == "less than a second"
    assert result["locked_out"] is False
    assert result["under_a_day"] is True


def test_rate_limit_and_lockout_add_up():
    assert defence.time_to_guess(6, 6, True, 5, 15) == 6 * 6 + 15 * 60


def test_guesses_per_day():
    assert defence.guesses_per_day(6, False, 5, 15) == pytest.approx(14_400)
    assert defence.guesses_per_day(0, True, 5, 15) == pytest.approx(480)


def test_two_factor_blocks_even_a_weak_password():
    assert defence.simulate(WEAK, two_factor=True)["defended"]["blocked"] is True


def test_strong_password_survives_even_with_no_defences():
    assert defence.simulate(STRONG)["attempts_needed"] > 10 ** 12


@pytest.mark.parametrize("password", [WEAK, "Dragon2015", STRONG])
def test_result_never_contains_the_password(password):
    assert password not in str(defence.simulate(password, two_factor=True))
