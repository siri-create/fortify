"""CSRF protection, rate limiting, security headers and input checks."""

from flask import Flask, current_app, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

from .core.defence import MAX_LOCKOUT_MINUTES, MAX_LOCKOUT_THRESHOLD, MAX_RATE_PER_MIN
from .core.passphrase import MAX_LETTERS, MAX_WORDS, MIN_LETTERS, MIN_WORDS

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=["300 per minute"])

SECURITY_HEADERS = {
    # Only load files from this app. No inline scripts, so injected ones cannot run.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",                    # no clickjacking, for older browsers
    "X-Content-Type-Options": "nosniff",          # trust the declared file type
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",                  # do not keep answers on disk
}


class InputError(ValueError):
    """The request was not usable. The message is safe to show."""


def init_security(app: Flask) -> None:
    limiter.init_app(app)      # first, so requests that fail the CSRF check also count
    csrf.init_app(app)

    @app.after_request
    def add_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response


def read_password() -> str:
    """Take the password from the JSON body and check it.

    Error messages never include what was typed.
    """
    data = request.get_json()
    password = data.get("password") if isinstance(data, dict) else None
    if not isinstance(password, str) or not password:
        raise InputError("Enter a password first.")
    try:
        size = len(password.encode("utf-8"))
    except UnicodeEncodeError:
        raise InputError("The password contains an invalid character.") from None
    limit = current_app.config["MAX_PASSWORD_BYTES"]
    if size > limit:
        raise InputError(f"The password is too long. The limit is {limit} bytes, "
                         "which is 72 ordinary characters.")
    return password


def read_passphrase_options() -> dict:
    """Take the passphrase options from the JSON body and check each one."""
    data = request.get_json()
    if not isinstance(data, dict):
        raise InputError("Choose the passphrase options again.")
    words, letters = data.get("words"), data.get("letters")
    # type() is used because isinstance(True, int) is True in Python.
    if type(words) is not int or not MIN_WORDS <= words <= MAX_WORDS:
        raise InputError(f"Choose from {MIN_WORDS} to {MAX_WORDS} words.")
    if letters is not None and (type(letters) is not int
                                or not MIN_LETTERS <= letters <= MAX_LETTERS):
        raise InputError(f"Choose from {MIN_LETTERS} to {MAX_LETTERS} letters, or any length.")
    options = {"word_count": words, "letters": letters}
    for name in ("capitals", "number", "symbol"):
        options[name] = data.get(name, False)
        if type(options[name]) is not bool:
            raise InputError("Choose the passphrase options again.")
    return options


def _bounded_int(data: dict, name: str, low: int, high: int) -> int:
    value = data.get(name)
    # type() is used because isinstance(True, int) is True in Python.
    if type(value) is not int or not low <= value <= high:
        raise InputError("Choose the defence settings again.")
    return value


def read_defence_options() -> tuple[str, dict]:
    """Take the password and the login-defence settings from the JSON body."""
    password = read_password()
    data = request.get_json()
    if not isinstance(data, dict):
        raise InputError("Choose the defence settings again.")
    options = {}
    for name in ("rate_limit", "lockout", "two_factor"):
        options[name] = data.get(name, False)
        if type(options[name]) is not bool:
            raise InputError("Choose the defence settings again.")
    options["rate_per_min"] = _bounded_int(data, "rate_per_min", 1, MAX_RATE_PER_MIN)
    options["threshold"] = _bounded_int(data, "threshold", 1, MAX_LOCKOUT_THRESHOLD)
    options["minutes"] = _bounded_int(data, "minutes", 1, MAX_LOCKOUT_MINUTES)
    return password, options
