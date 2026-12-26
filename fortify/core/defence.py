"""Login defence simulator.

This is the defender's side of the attack simulation. Instead of a stolen hash,
it imagines an attacker guessing at a live login page, and shows how lockouts,
rate limits and two-factor authentication change how long a break-in would take.

It uses only the password typed into this app, and never contacts a real login.
"""

from zxcvbn import zxcvbn

from .attacks import human_time

# Guesses per second a basic login page allows when nothing is slowing the attacker.
NO_PROTECTION_RATE = 100.0
MAX_ATTEMPTS = 1e18   # cap, so a very strong password still gives a finite answer

# Limits for the options, also enforced in security.py.
MAX_RATE_PER_MIN = 10_000
MAX_LOCKOUT_THRESHOLD = 1_000
MAX_LOCKOUT_MINUTES = 1_440   # one day


def attempts_needed(password: str) -> float:
    """How many guesses a smart online attacker needs, from zxcvbn, capped."""
    return min(float(zxcvbn(password)["guesses"]), MAX_ATTEMPTS)


def seconds_per_guess(rate_limit: bool, rate_per_min: int) -> float:
    """The gap between guesses while the account is not locked."""
    rate = NO_PROTECTION_RATE
    if rate_limit:
        rate = min(rate, rate_per_min / 60)
    return 1 / rate


def time_to_guess(attempts: float, gap: float, lockout: bool, threshold: int, minutes: int) -> float:
    """Seconds until the correct guess, which is guess number `attempts`."""
    seconds = attempts * gap
    if lockout:
        # Only wrong guesses count towards a lock, and the last guess is correct.
        # So a password found within `threshold` guesses never triggers a lock.
        locks = (attempts - 1) // threshold
        seconds += locks * minutes * 60
    return seconds


def guesses_per_day(gap: float, lockout: bool, threshold: int, minutes: int) -> float:
    """The attacker's average over a long attack, including time spent locked out."""
    if lockout:
        return 86_400 * threshold / (threshold * gap + minutes * 60)
    return 86_400 / gap


def simulate(password: str, rate_limit: bool = False, rate_per_min: int = 10,
             lockout: bool = False, threshold: int = 5, minutes: int = 15,
             two_factor: bool = False) -> dict:
    attempts = attempts_needed(password)
    gap = seconds_per_guess(rate_limit, rate_per_min)
    seconds = time_to_guess(attempts, gap, lockout, threshold, minutes)
    return {
        "attempts_needed": round(attempts),
        "no_protection": {"time": human_time(attempts / NO_PROTECTION_RATE)},
        "defended": {
            "blocked": two_factor,
            "guesses_per_day": round(guesses_per_day(gap, lockout, threshold, minutes)),
            "time": human_time(seconds),
            "under_a_day": seconds < 86_400,
            "locked_out": lockout and attempts > threshold,
        },
        "active": {"rate_limit": rate_limit, "lockout": lockout, "two_factor": two_factor},
        "any_defence": rate_limit or lockout or two_factor,
    }
