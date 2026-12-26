"""Checks Have I Been Pwned without revealing the password (k-anonymity).

1. Hash the password with SHA-1, giving 40 hex characters.
2. Send only the first 5 characters.
3. The service returns the endings of every leaked hash that starts with those 5.
4. Compare the other 35 characters here, on this computer.

SHA-1 is used only because the service's data is indexed by it. It is not safe
for storing passwords.
"""

import hashlib

import requests

RANGE_URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT_SECONDS = 5


class BreachCheckError(Exception):
    """The check could not be completed, so the result is unknown."""


def split_hash(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def find_count(body: str, suffix: str) -> int:
    """Read lines such as '0018A45C4D1DEF81644B54AB7F969B88D65:12'."""
    for line in body.splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate.upper() == suffix:
            return int(count)      # padding lines have a count of 0
    return 0


def check(password: str) -> dict:
    prefix, suffix = split_hash(password)
    try:
        response = requests.get(
            RANGE_URL + prefix,
            headers={
                "User-Agent": "Fortify-Password-Analyzer",
                # Adds fake lines so the reply size gives nothing away.
                "Add-Padding": "true",
            },
            timeout=TIMEOUT_SECONDS,
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise BreachCheckError("Unexpected reply from the breach service")
        count = find_count(response.text, suffix)
    except (requests.RequestException, ValueError) as error:
        # Never treat a failed check as "not breached".
        raise BreachCheckError("Could not complete the breach check") from error
    return {"breached": count > 0, "count": count, "sent": prefix}
